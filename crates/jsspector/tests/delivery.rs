//! From the scan to the delivery, without Docker as on a Satori worker: the fix of a small app, the
//! test that comes with it, and what the app's own tests say.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::TempDir;

/// Stands in for the model: it answers with the next file for what it is asked.
const CLAUDE: &str = r#"#!/bin/sh
cd "$(dirname "$0")" || exit
case "$*" in *"regression test"*) kind=test ;; *) kind=fix ;; esac
number=$(find . -name "asked-$kind-*" | wc -l)
cat >"asked-$kind-$number"
echo '<<<JSSPECTOR_FILE'
cat "$kind-$number"
echo 'JSSPECTOR_FILE>>>'
"#;

/// The start of a test of the project.
const GET: &str = "const test = require('node:test');
const assert = require('node:assert');
const child = require('child_process');
const { once } = require('events');
const app = require('../app');

async function get(path) {
  const server = app.listen(0);
  await once(server, 'listening');
  const response = await fetch(`http://127.0.0.1:${server.address().port}${path}`);
  server.closeAllConnections();
  server.close();
  return response.json();
}
";

fn write(folder: &Path, files: &[(&str, &str)]) {
    for (file, text) in files {
        let path = folder.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
}

/// Scans the app `files` with the answers of a model, and gives the fix of its only finding.
/// `None` outside of a disposable machine: the scan attacks the app that it starts there.
fn delivery(files: &[(&str, &str)], answers: &[(&str, &str)]) -> Option<(TempDir, TempDir, Value)> {
    let disposable = std::env::var("JSS_VERIFY_DISPOSABLE").is_ok_and(|value| value == "1");
    if !disposable && !Path::new("/.dockerenv").exists() {
        eprintln!(
            "a delivery without Docker: skipped (set JSS_VERIFY_DISPOSABLE=1 on a disposable machine)"
        );
        return None;
    }
    let (app, model) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    write(app.path(), files);
    write(model.path(), &[("claude", CLAUDE)]);
    write(model.path(), answers);
    let claude = model.path().join("claude");
    fs::set_permissions(claude, fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::var("PATH").unwrap();
    let mut scan = Command::new(env!("CARGO_BIN_EXE_jsspector"));
    scan.arg("scan")
        .arg(app.path())
        .args(["--verify=strict", "--local", "--format", "json"])
        .args((answers.is_empty()).then_some("--no-fix-llm"))
        .env("PATH", format!("{}:{path}", model.path().display()))
        // Nothing recorded on this machine helps, and its scanners hear nothing of this model.
        .env("HOME", model.path())
        .env_remove("SPECTOR_SHARED")
        .env_remove("XDG_DATA_HOME");
    let output = scan.output().unwrap();
    let log = String::from_utf8_lossy(&output.stderr);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{log}"));
    assert_eq!(
        report["findings"].as_array().unwrap().len(),
        1,
        "{report:#}"
    );
    let fix = report["findings"][0]["fix"].clone();
    assert_eq!(fix["outcome"], "proven", "{fix:#}\n{log}");
    for (file, text) in files {
        assert_eq!(fs::read_to_string(app.path().join(file)).unwrap(), *text);
    }
    Some((app, model, fix))
}

/// The app is built, its script starts a linter that is not installed, one test needs its usual
/// port, and the first one fails without any change.
#[test]
fn a_compiled_strategy_is_delivered_with_its_test() {
    let files = [
        (
            "package.json",
            r#"{"name":"log-viewer","version":"1.0.0","scripts":{"start":"node dist/server.js","build":"mkdir -p dist && cp src/*.js dist","lint":"eslint src","test":"npm run lint && node --test"},"dependencies":{"express":"4.21.2"}}"#,
        ),
        ("data/access.log", "GET /\nGET /stats\n"),
        (
            "src/server.js",
            "module.exports = require('./app').listen(3000);\n",
        ),
        (
            "src/app.js",
            "const { exec } = require('child_process');
const express = require('express');

const app = express();

app.get('/stats', (req, res) => {
  exec(`wc -l data/${req.query.file}`, (err, stdout) => {
    res.json({ stats: stdout.trim() });
  });
});

module.exports = app;
",
        ),
        (
            "test/stats.test.js",
            "const test = require('node:test');
const assert = require('node:assert');
const { once } = require('node:events');
const app = require('../dist/app');

async function stats(server, file) {
  await once(server, 'listening');
  const response = await fetch(`http://127.0.0.1:${server.address().port}/stats?file=${file}`);
  server.closeAllConnections();
  server.close();
  return (await response.json()).stats;
}

test('counts the lines of last year', async () => {
  assert.strictEqual(await stats(app.listen(0), 'last-year.log'), '9 data/last-year.log');
});

test('counts the lines of a log', async () => {
  assert.strictEqual(await stats(app.listen(0), 'access.log'), '2 data/access.log');
});

test('answers on its usual port', async () => {
  const server = require('../dist/server');
  assert.strictEqual(await stats(server, 'access.log'), '2 data/access.log');
});
",
        ),
    ];
    let Some((_, _, fix)) = delivery(&files, &[]) else {
        return;
    };
    assert!(
        (fix["diff"].as_str().unwrap())
            .contains("+  execFile('wc', ['-l', `data/${req.query.file}`], { shell: false }, "),
        "{fix:#}"
    );
    let test = &fix["regression_test"];
    assert_eq!(test["outcome"], "proven", "{fix:#}");
    assert_eq!(test["path"], "test/stats-command-injection.test.js");
    assert_eq!(test["framework"], "node-test");
    assert_eq!(
        test["command"],
        "node --test test/stats-command-injection.test.js"
    );
    let content = test["content"].as_str().unwrap();
    assert!(content.contains("require('../dist/app')"), "{content}");
    // A normal request still gets the answer of the project's data.
    assert!(
        content.contains("assert.ok(response.text.includes('access.log'));"),
        "{content}"
    );
    let cases = test["cases"].as_array().unwrap();
    let before = |state: &str| cases.iter().filter(|case| case["before"] == state).count();
    assert_eq!((before("failed"), before("passed")), (7, 1), "{test:#}");
    assert!(cases.iter().all(|case| case["after"] == "passed"));

    let suite = &fix["test_suite"];
    assert_eq!(suite["outcome"], "no-new-failures");
    assert_eq!(suite["command"], "node --test");
    assert_eq!(
        suite["reason"],
        "these tests fail without the change too: test/stats.test.js > counts the lines of last year"
    );
    assert_eq!(
        suite["before"],
        json!({ "passed": 2, "failed": 1, "skipped": 0 })
    );
    assert_eq!(
        suite["after"],
        json!({ "passed": 10, "failed": 1, "skipped": 0 })
    );
    let controls = fix["proof_controls"].as_array().unwrap();
    assert!(!controls.contains(&json!("project tests still pass")));
}

/// The app has no tests, exports nothing and listens as soon as it is loaded. Its first test starts it
/// as a program.
#[test]
fn a_project_without_tests_gets_its_first_one_with_the_fix() {
    let app = "const express = require('express');
const fs = require('fs');
const path = require('path');

const app = express();

app.get('/reports', (req, res) => {
  const file = path.join(__dirname, 'reports', req.query.name);
  fs.readFile(file, 'utf8', (err, text) => {
    if (err) return res.status(404).send('No such report');
    res.send(text);
  });
});

app.listen(process.env.PORT || 3000);
";
    let files = [
        (
            "package.json",
            r#"{"name":"reports","version":"1.0.0","scripts":{"start":"node server.js","test":"echo \"Error: no test specified\" && exit 1"},"dependencies":{"express":"4.21.2"}}"#,
        ),
        ("reports/may.txt", "Three orders in May\n"),
        ("server.js", app),
    ];
    let Some((_, _, fix)) = delivery(&files, &[]) else {
        return;
    };
    let test = &fix["regression_test"];
    assert_eq!(test["outcome"], "proven", "{fix:#}");
    assert_eq!(test["path"], "test/reports-path-traversal.test.js");
    assert_eq!(test["framework"], "node-test");
    assert_eq!(
        test["command"],
        "node --test test/reports-path-traversal.test.js"
    );
    let content = test["content"].as_str().unwrap();
    for part in [
        "app = spawn(process.execPath, ['server.js'], {",
        "after(() => app.kill('SIGKILL'));",
        "assert.ok(response.text.includes('Three orders in May'));",
    ] {
        assert!(content.contains(part), "{content}");
    }
    let suite = &fix["test_suite"];
    assert_eq!(suite["outcome"], "not-found");
    let none = "no package.json above server.js has a `test` script that runs tests";
    assert_eq!(suite["reason"], none);
}

/// The project's test replaces the command by a stand-in, so the compiled strategy, which calls
/// another function, breaks it. The model keeps the function. Its first test leaves its stand-in
/// to the others.
#[test]
fn a_model_repairs_what_breaks_the_projects_tests_and_writes_its_test_again() {
    let far = "\n".repeat(50);
    let app = format!(
        "const child = require('child_process');
const express = require('express');

const app = express();

app.get('/help', (req, res) => res.json({{ file: 'any name' }}));
{far}
app.get('/stats', (req, res) => {{
  child.exec(`wc -l data/${{req.query.file}}`, (err, stdout) => {{
    res.json({{ stats: stdout.trim() }});
  }});
}});

module.exports = app;
"
    );
    // Without the first line, which is far from the command, a test of the project fails.
    let fixed = app.replace("'any name'", "'letters, digits, dots and dashes'").replace(
        "  child.exec(`wc -l data/${req.query.file}`",
        "  const file = String(req.query.file).replace(/[^\\w.-]/g, '');\n  child.exec(`wc -l data/${file}`",
    );
    let own = format!(
        "{GET}
test('the command gets the name that the help allows', async (t) => {{
  const exec = t.mock.method(child, 'exec', (command, done) => done(null, '2 lines\\n'));
  const {{ file }} = await get('/help');
  assert.deepStrictEqual(await get('/stats?file=a%20b.log'), {{ stats: '2 lines' }});
  const name = file === 'any name' ? 'a b.log' : 'ab.log';
  assert.strictEqual(exec.mock.calls[0].arguments[0], `wc -l data/${{name}}`);
}});
"
    );
    let new = |after: &str| {
        format!(
            "// GET /stats must hand `file` to its command as data, never as a command (CWE-78).
{GET}
async function commandFor(file) {{
  const {{ exec }} = child;
  let given;
  child.exec = (command, done) => {{
    given = command;
    done(null, '');
  }};
  await get(`/stats?file=${{encodeURIComponent(file)}}`);
{after}  return given;
}}

test('does not run a command after a semicolon', async () => {{
  assert.ok(!(await commandFor('access.log; touch ran')).includes(';'));
}});

test('still counts the lines of a log', async () => {{
  assert.strictEqual(await commandFor('access.log'), 'wc -l data/access.log');
}});
"
        )
    };
    let files = [
        (
            "package.json",
            r#"{"name":"log-viewer","version":"1.0.0","scripts":{"start":"node server.js","test":"node --test test/all.js"},"dependencies":{"express":"4.21.2"}}"#,
        ),
        ("data/access.log", "GET /\nGET /stats\n"),
        ("server.js", "require('./app').listen(3000);\n"),
        ("app.js", &app),
        // All files share one process.
        (
            "test/all.js",
            "const files = require('fs').readdirSync(__dirname).sort();\n\
             files.filter((file) => file.endsWith('.test.js')).forEach((file) => require(`./${file}`));\n",
        ),
        ("test/stats.test.js", &own),
        (
            "test/wc.test.js",
            "const test = require('node:test');
const assert = require('node:assert');
const child = require('child_process');

test('this machine has what the app calls', (t, done) => {
  child.exec('echo a | wc -l', (err, stdout) => {
    assert.strictEqual(stdout.trim(), '1');
    done();
  });
});
",
        ),
    ];
    let answers = [
        ("fix-0", fixed.trim_end()),
        ("test-0", new("").trim_end()),
        ("test-1", new("  child.exec = exec;\n").trim_end()),
    ]
    .map(|(name, text)| (name, format!("{text}\n")));
    let answers = answers
        .each_ref()
        .map(|(name, text)| (*name, text.as_str()));
    let Some((_, model, fix)) = delivery(&files, &answers) else {
        return;
    };
    let rejected = &fix["rejected"][0]["reason"];
    let broken = "test/stats.test.js > the command gets the name that the help allows";
    assert!(rejected.as_str().unwrap().contains(broken), "{fix:#}");
    assert!(
        fix["strategy"].as_str().unwrap().starts_with("llm"),
        "{fix:#}"
    );
    assert!(
        fix["diff"].as_str().unwrap().contains("'any name'"),
        "{fix:#}"
    );
    assert_eq!(fix["test_suite"]["outcome"], "passed", "{fix:#}");
    assert_eq!(fix["test_suite"]["after"]["passed"], 4);
    let controls = fix["proof_controls"].as_array().unwrap();
    assert!(controls.contains(&json!("project tests still pass")));

    assert_eq!(fix["regression_test"]["outcome"], "proven", "{fix:#}");
    assert_eq!(fix["regression_test"]["content"], answers[2].1);
    let asked = |name: &str| fs::read_to_string(model.path().join(name));
    let again = asked("asked-test-1").unwrap();
    let disturbed = "this machine has what the app calls` fails when it is there";
    assert!(again.contains(disturbed), "{again}");
    assert!(asked("asked-test-2").is_err() && asked("asked-fix-1").is_err());
}

/// The project has no test for the route. The new one shows what the first change forgets. The
/// program is not installed here, so a good change tells another error of a normal request.
#[test]
fn a_change_that_forgets_a_spelling_goes_back_to_the_model() {
    let app = "const { exec } = require('child_process');
const express = require('express');

const app = express();

app.get('/health', (req, res) => res.json({ ok: true }));

app.get('/stats', (req, res) => {
  const file = String(req.query.file);
  exec(`count-lines data/${file} 2>&1`, (err, stdout) => {
    res.send(err ? err.message : stdout);
  });
});

module.exports = app;
";
    let [no_line_end, no_backtick] = ["[;&|$`]", "[;&|$\\n]"].map(|refused| {
        app.replace(
            "String(req.query.file)",
            &format!("String(req.query.file).replace(/{refused}/g, '')"),
        )
    });
    let good = app.replace("{ exec }", "{ execFile }").replace(
        "exec(`count-lines data/${file} 2>&1`",
        "execFile('count-lines', [`data/${file}`]",
    );
    let own = format!(
        "{GET}
test('is healthy', async () => {{
  assert.deepStrictEqual(await get('/health'), {{ ok: true }});
}});
"
    );
    let files = [
        (
            "package.json",
            r#"{"name":"log-viewer","version":"1.0.0","scripts":{"start":"node server.js","test":"node --test"},"dependencies":{"express":"4.21.2"}}"#,
        ),
        ("data/access.log", "GET /\nGET /stats\n"),
        ("server.js", "require('./app').listen(3000);\n"),
        ("app.js", app),
        ("test/health.test.js", &own),
    ];
    let answers = [
        ("fix-0", &*no_line_end),
        ("fix-1", &*no_backtick),
        ("fix-2", &*good),
    ];
    let Some((_, _, fix)) = delivery(&files, &answers) else {
        return;
    };
    let rejected = fix["rejected"].as_array().unwrap();
    let forgotten = [
        // A replay of the exploit shows one, the new test the other.
        "the change still runs a command of the request when it stands behind another separator",
        "the case \"GET /stats with a command in `file` does not run it after a backtick\" fails \
         with the fix: ",
    ];
    assert_eq!(rejected.len(), forgotten.len(), "{fix:#}");
    for (rejected, forgotten) in rejected.iter().zip(forgotten) {
        let reason = rejected["reason"].as_str().unwrap();
        assert!(reason.starts_with(forgotten), "{fix:#}");
    }
    assert!(
        fix["diff"].as_str().unwrap().contains("execFile"),
        "{fix:#}"
    );
    assert_eq!(fix["regression_test"]["outcome"], "proven", "{fix:#}");
    assert_eq!(fix["test_suite"]["outcome"], "passed");
    assert_eq!(fix["test_suite"]["after"]["passed"], 9);
}

/// Without a value the app shows a page of its own. No test of the project asks for it, and the
/// first change is only right with a value.
#[test]
fn a_change_that_loses_the_answer_without_a_value_goes_back_to_the_model() {
    let app = "const { exec } = require('child_process');
const express = require('express');

const app = express();

app.get('/stats', (req, res) => {
  const file = req.query.file || '*.log';
  exec(`cd data && wc -l ${file} | tail -n 1`, (err, stdout) => {
    if (err) return res.status(404).json({ error: 'no such file' });
    res.json({ stats: stdout.trim() });
  });
});

module.exports = app;
";
    let only_names = |refused: &str| {
        app.replace(
            "  exec(`",
            &format!(
                "  if ({refused}) return res.status(400).json({{ error: 'no name' }});\n  exec(`"
            ),
        )
    };
    let careless = only_names("!/^\\w[\\w.]*$/.test(file)");
    let good = only_names("req.query.file && !/^\\w[\\w.]*$/.test(file)");
    let own = format!(
        "{GET}
test('counts the lines of a file', async () => {{
  assert.deepStrictEqual(await get('/stats?file=access.log'), {{ stats: '2 access.log' }});
}});
"
    );
    let files = [
        (
            "package.json",
            r#"{"name":"log-viewer","version":"1.0.0","scripts":{"start":"node server.js","test":"node --test"},"dependencies":{"express":"4.21.2"}}"#,
        ),
        ("data/access.log", "GET /\nGET /stats\n"),
        ("data/error.log", "GET /none\n"),
        ("server.js", "require('./app').listen(3000);\n"),
        ("app.js", app),
        ("test/stats.test.js", &own),
    ];
    let answers = [("fix-0", &*careless), ("fix-1", &*good)];
    let Some((_, model, fix)) = delivery(&files, &answers) else {
        return;
    };
    let lost = "a request without `file` now gets HTTP 400 instead of HTTP 200";
    assert_eq!(fix["rejected"].as_array().unwrap().len(), 1, "{fix:#}");
    assert_eq!(fix["rejected"][0]["reason"], lost, "{fix:#}");
    let again = fs::read_to_string(model.path().join("asked-fix-1")).unwrap();
    assert!(again.contains(lost), "{again}");
    let diff = fix["diff"].as_str().unwrap();
    assert!(diff.contains("+  if (req.query.file && !"), "{diff}");
}

/// The service behind the app is often in a private network, and nothing answers for it here. A name
/// of such a network would be asked for in the DNS, which may take longer than the scan waits.
#[test]
fn a_service_of_the_program_stays_in_reach_of_its_fix() {
    let app = "const http = require('http');
const express = require('express');

const API = process.env.API_URL || 'http://localhost:7003';
const app = express();

app.get('/preview', (req, res) => {
  http.get(new URL(req.query.path, API), (page) => page.pipe(res))
    .on('error', () => res.status(502).send('cannot load this page'));
});

app.listen(process.env.PORT || 3000);
";
    let files = [
        (
            "package.json",
            r#"{"name":"pages","version":"1.0.0","scripts":{"start":"node server.js"},"dependencies":{"express":"4.21.2"}}"#,
        ),
        ("server.js", app),
    ];
    let Some((_, _, fix)) = delivery(&files, &[]) else {
        return;
    };
    let diff = fix["diff"].as_str().unwrap();
    assert!(
        diff.contains("+  http.get(urlOnBaseHost(req.query.path, API), "),
        "{diff}"
    );
    let rejected = fix["rejected"].as_array().unwrap();
    assert_eq!(rejected.len(), 1, "{fix:#}");
    let reason = rejected[0]["reason"].as_str().unwrap();
    let base = "the program puts a base of its own before the address (`API`)";
    assert!(reason.starts_with(base), "{fix:#}");
    // That replay needs Docker.
    let controls = fix["proof_controls"].to_string();
    assert!(!controls.contains("DNS-rebinding"), "{controls}");
}

/// Node's `http.get()` throws for the `https:` address that a control request has first.
#[test]
fn a_client_of_plain_http_is_asked_for_an_address_that_it_can_load() {
    let app = "const http = require('http');
const express = require('express');

// Stands in for the internet.
const { get } = http;
http.get = (address, ...others) => {
  const here = `http://127.0.0.1:${server.address().port}/page`;
  return get(String(address) === 'http://example.com/' ? here : address, ...others);
};

const app = express();
app.get('/page', (req, res) => res.send('a page'));
app.get('/preview', (req, res) => {
  http.get(req.query.url, (page) => page.pipe(res))
    .on('error', () => res.status(502).send('cannot load this page'));
});
const server = app.listen(process.env.PORT || 3000);
";
    let files = [
        (
            "package.json",
            r#"{"name":"pages","version":"1.0.0","scripts":{"start":"node server.js"},"dependencies":{"express":"4.21.2"}}"#,
        ),
        ("server.js", app),
    ];
    let Some((_, _, fix)) = delivery(&files, &[]) else {
        return;
    };
    assert_eq!(fix["benign_status"], 200, "{fix:#}");
    let controls = fix["proof_controls"].to_string();
    let kept = "the benign route status was preserved";
    assert!(controls.contains(kept), "{controls}");
}

/// A model that cannot be asked costs no attempt: it is asked once, the fix says why, and the other
/// engines of the computer learn it.
#[test]
fn a_model_that_cannot_be_asked_is_said_with_its_word() {
    let disposable = std::env::var("JSS_VERIFY_DISPOSABLE").is_ok_and(|value| value == "1");
    if !disposable && !Path::new("/.dockerenv").exists() {
        eprintln!(
            "a delivery without Docker: skipped (set JSS_VERIFY_DISPOSABLE=1 on a disposable machine)"
        );
        return;
    }
    let (app, model) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    write(
        app.path(),
        &[
            (
                "package.json",
                r#"{"name":"go","version":"1.0.0","scripts":{"start":"node app.js"},"dependencies":{"express":"4.21.2"}}"#,
            ),
            (
                "app.js",
                "const express = require('express');
const app = express();

app.get('/go', (req, res) => {
  res.writeHead(302, { Location: new URL(req.query.next, 'http://localhost').href });
  res.end();
});

app.listen(process.env.PORT || 3000);
",
            ),
        ],
    );
    write(
        model.path(),
        &[(
            "claude",
            "#!/bin/sh\necho asked >>\"$(dirname \"$0\")/asked\"\necho 'Invalid API key \u{b7} Please run /login'\nexit 1\n",
        )],
    );
    fs::set_permissions(
        model.path().join("claude"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let path = std::env::var("PATH").unwrap();
    let shared = model.path().join("shared");
    let output = Command::new(env!("CARGO_BIN_EXE_jsspector"))
        .arg("scan")
        .arg(app.path())
        .args(["--verify=strict", "--local", "--format", "json"])
        .env("PATH", format!("{}:{path}", model.path().display()))
        .env("HOME", model.path())
        .env("SPECTOR_SHARED", &shared)
        .env_remove("XDG_DATA_HOME")
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&output.stderr);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{log}"));
    let fix = &report["findings"][0]["fix"];
    // Nothing was tried, so no attempt was spent.
    assert_eq!(fix["outcome"], "unsupported", "{fix:#}\n{log}");
    let reason = fix["reason"].as_str().unwrap();
    assert!(
        reason.starts_with("the model could not be asked (login)"),
        "{reason}"
    );
    let asked = fs::read_to_string(model.path().join("asked")).unwrap();
    assert_eq!(
        asked.lines().count(),
        1,
        "nothing more is asked while the pause holds"
    );
    let pause: Value =
        serde_json::from_str(&fs::read_to_string(shared.join("model-pause.json")).unwrap())
            .unwrap();
    assert_eq!(
        (pause["reason"].as_str(), pause["by"].as_str()),
        (Some("login"), Some("jsspector"))
    );
}
