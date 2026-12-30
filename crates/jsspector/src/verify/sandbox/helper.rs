//! The verifier's short commands in the container of an app, without a `docker exec` for each.
//!
//! A request is a command there, and so is a look at what it left. With forty verifications at once
//! thirty of them began each second: a third of the verifications waited for one, and a quarter of the
//! processors only started and ended them. One program in the container (`helper.js`) runs them all.
//! Whatever it cannot do, or does not answer, goes the old way.

use super::*;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::ChildStdin;
use std::sync::{Mutex, MutexGuard, PoisonError, mpsc};

pub(super) const HELPER_JS: &str = include_str!("helper.js");
pub(super) const HELPER_FILE: &str = "/jss-helper.js";
/// The app's own options of Node are not the helper's.
const START: &str = "NODE_OPTIONS= exec node /jss-helper.js";
/// How long a program of the verifier takes at most: a request over two protocols and to two addresses.
const ANSWER: Duration = Duration::from_secs(150);
const READY: Duration = Duration::from_secs(20);

/// What is known of a container's helper while nobody uses it.
enum Known {
    Waits(Helper),
    /// Its image has none.
    Missing,
}

static HELPERS: Mutex<BTreeMap<String, Known>> = Mutex::new(BTreeMap::new());

fn helpers() -> MutexGuard<'static, BTreeMap<String, Known>> {
    HELPERS.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Helper {
    child: Child,
    input: ChildStdin,
    answers: mpsc::Receiver<String>,
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Helper {
    /// The helper that `command` starts, or what it said when it did not start.
    fn begin(mut command: Command) -> Result<Self, String> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| error.to_string())?;
        let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
            return Err("no pipes".to_owned());
        };
        let (sender, answers) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(output).lines() {
                if line.is_err() || line.is_ok_and(|line| sender.send(line).is_err()) {
                    break;
                }
            }
        });
        let mut helper = Self {
            child,
            input,
            answers,
        };
        if helper.answers.recv_timeout(READY).as_deref() == Ok("ready") {
            return Ok(helper);
        }
        let _ = helper.child.kill();
        let mut said = String::new();
        if let Some(errors) = helper.child.stderr.take() {
            let _ = errors.take(4096).read_to_string(&mut said);
        }
        Err(said)
    }

    fn ask(&mut self, told: &serde_json::Value) -> Option<Output> {
        writeln!(self.input, "{told}").ok()?;
        self.input.flush().ok()?;
        let line = self.answers.recv_timeout(ANSWER).ok()?;
        let answer: serde_json::Value = serde_json::from_str(&line).ok()?;
        let bytes = |name: &str| -> Option<Vec<u8>> {
            let letters = answer.get(name)?.as_str()?.chars();
            letters.map(|one| u8::try_from(one).ok()).collect()
        };
        Some(Output {
            status: status(answer.get("code")?.as_i64()?),
            stdout: bytes("out")?,
            stderr: bytes("err")?,
        })
    }
}

fn status(code: i64) -> std::process::ExitStatus {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(i32::try_from(code & 0xff).unwrap_or(1) << 8)
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(u32::try_from(code & 0xff).unwrap_or(1))
    }
}

/// The command as the helper is told it, when it is one of the verifier's own short ones.
fn told(cmd: &[&str]) -> Option<serde_json::Value> {
    let hits = super::super::sink_binding::HIT_FILE;
    let request = "/jss-driver.js";
    match cmd {
        ["node", program, spec]
            if [request, "/jss-socket-driver.js", "/jss-mcp-driver.js"].contains(program) =>
        {
            Some(serde_json::json!({"program": program, "arguments": [spec]}))
        }
        ["node", "-e", code] => Some(serde_json::json!({"code": code})),
        ["sh", "-c", script, "sh", spec, token] => {
            let mut looks = [LOOKS, FEW_LOOKS].into_iter();
            let looks = looks.find(|looks| *script == observed_request(*looks))?;
            Some(serde_json::json!({
                "program": request, "arguments": [spec], "hits": hits, "tag": SINK_HIT_TAG, "looks": looks,
                "token": token,
            }))
        }
        ["sh", "-c", script, "sh", token] if *script == await_sink_hit(LOOKS, "$1") => Some(
            serde_json::json!({"look": hits, "tag": SINK_HIT_TAG, "looks": LOOKS, "token": token}),
        ),
        ["sh", "-c", script] if script.strip_prefix("rm -f ") == Some(hits) => {
            Some(serde_json::json!({"remove": hits}))
        }
        ["rm", "-f", file] => Some(serde_json::json!({"remove": file})),
        ["test", "-f", file] => Some(serde_json::json!({"exists": file})),
        ["test", "-e", file] => Some(serde_json::json!({"there": file})),
        ["cat", file] if file.starts_with('/') => Some(serde_json::json!({"read": file})),
        _ => None,
    }
}

/// What the command gives in the container of an app, or `None` when it has to go the old way.
pub(super) fn run(container: &str, cmd: &[&str]) -> Option<Output> {
    answer(container, &told(cmd)?)
}

/// How many requests the marker had for `token`, asked from the container of the app that it stands beside.
/// `None` when nobody answers there: then its log says it.
pub(super) fn count_at_the_marker(container: &str, token: &str) -> Option<usize> {
    let url = format!("http://{}/.jss-count/{token}", payload::MARKER_HOST);
    let output = answer(container, &serde_json::json!({"ask": url}))?;
    let count = String::from_utf8_lossy(&output.stdout).trim().parse();
    count.ok().filter(|_| output.status.success())
}

fn answer(container: &str, told: &serde_json::Value) -> Option<Output> {
    if std::env::var_os("JSS_VERIFY_HELPER").is_some_and(|value| value == "0") {
        return None;
    }
    let known = {
        let mut all = helpers();
        match all.get(container) {
            Some(Known::Missing) => return None,
            // Nobody else has it while it works: another one starts then.
            _ => all.remove(container),
        }
    };
    let waits = match known {
        Some(Known::Waits(mut helper)) => {
            // The app was started anew, or the container is gone.
            let ended = !matches!(helper.child.try_wait(), Ok(None));
            (!ended).then_some(helper)
        }
        _ => None,
    };
    let mut helper = match waits {
        Some(helper) => helper,
        None => {
            let mut command = Command::new("docker");
            command.args(["exec", "-i", container, "sh", "-c", START]);
            match Helper::begin(command) {
                Ok(helper) => helper,
                Err(said) => {
                    if said.contains(HELPER_FILE) || said.contains("not found") {
                        helpers().insert(container.to_owned(), Known::Missing);
                    }
                    // Docker would say it again.
                    let ended = says_it_has_ended(&said);
                    return ended.then(|| Output {
                        status: status(1),
                        stdout: Vec::new(),
                        stderr: said.into_bytes(),
                    });
                }
            }
        }
    };
    let output = helper.ask(told)?;
    helpers().insert(container.to_owned(), Known::Waits(helper));
    Some(output)
}

/// Whether Docker says that a container has ended, or is just doing so.
pub(super) fn says_it_has_ended(said: &str) -> bool {
    [
        "is not running",
        "exec in a stopped state",
        "exec in a stopped container",
    ]
    .iter()
    .any(|words| said.contains(words))
}

/// The container is being removed.
pub(super) fn forget(container: &str) {
    let gone = helpers().remove(container);
    drop(gone);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_helper_knows_only_the_verifiers_own_commands() {
        let hits = crate::verify::sink_binding::HIT_FILE;
        let (request, quick) = (observed_request(LOOKS), observed_request(FEW_LOOKS));
        let await_hit = await_sink_hit(LOOKS, "$1");
        let removes = format!("rm -f {hits}");
        for (cmd, wanted) in [
            (
                vec!["node", "/jss-driver.js", "{}"],
                serde_json::json!({"program": "/jss-driver.js", "arguments": ["{}"]}),
            ),
            (
                vec!["sh", "-c", &request, "sh", "{}", "own"],
                serde_json::json!({
                    "program": "/jss-driver.js", "arguments": ["{}"], "hits": hits, "tag": "__JSS_SINK__",
                    "looks": 10, "token": "own",
                }),
            ),
            (
                vec!["sh", "-c", &quick, "sh", "{}", "own"],
                serde_json::json!({
                    "program": "/jss-driver.js", "arguments": ["{}"], "hits": hits, "tag": "__JSS_SINK__",
                    "looks": 2, "token": "own",
                }),
            ),
            (vec!["node", "-e", "1"], serde_json::json!({"code": "1"})),
            (
                vec!["sh", "-c", &await_hit, "sh", "own"],
                serde_json::json!({"look": hits, "tag": "__JSS_SINK__", "looks": 10, "token": "own"}),
            ),
            (
                vec!["sh", "-c", &removes],
                serde_json::json!({"remove": hits}),
            ),
            (
                vec!["rm", "-f", "/tmp/a"],
                serde_json::json!({"remove": "/tmp/a"}),
            ),
            (vec!["test", "-f", "a"], serde_json::json!({"exists": "a"})),
            (vec!["test", "-e", "a"], serde_json::json!({"there": "a"})),
            (vec!["cat", "/tmp/a"], serde_json::json!({"read": "/tmp/a"})),
        ] {
            assert_eq!(told(&cmd), Some(wanted), "{cmd:?}");
        }
        for other in [
            vec!["sh", "-c", "rm -f /tmp/a"],
            vec!["node", "/app/server.js", "x"],
            vec!["curl", "http://localhost"],
            vec!["cat", "-n"],
            vec!["sh", "-c", "node /jss-driver.js \"$1\"", "sh", "{}", "own"],
            vec!["sh", "-c", "cd /app && npm run build"],
            vec![],
        ] {
            assert_eq!(told(&other), None, "{other:?}");
        }
    }

    /// The helper, started on this computer, beside the commands that it stands for.
    #[test]
    fn the_helper_answers_as_the_commands_do() {
        if Command::new("node").arg("--version").output().is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
        let (script, program, hits) = (at("helper.js"), at("program.js"), at("hits"));
        std::fs::write(&script, HELPER_JS).unwrap();
        std::fs::write(
            &program,
            "const fs = require('fs');\n\
             const [what, more] = process.argv[2].split(' ');\n\
             const hit = () => fs.appendFileSync(process.env.HITS, 'token-1\\ntoken-2\\n');\n\
             if (what === 'hit' || what === 'later') hit();\n\
             if (what === 'late' || what === 'later') require('child_process').spawn('sh', ['-c', 'sleep 0.06; echo token-3 >> ' + process.env.HITS], { detached: true, stdio: 'ignore' }).unref();\n\
             if (what === 'throw') throw new Error('broken');\n\
             process.stderr.write('meta \\u2028\\n');\n\
             process.stdout.write(what === 'large' ? 'x'.repeat(+more) : Buffer.from([0xff, 0, 0xc3, 0xa9, 10]), () => process.exit(what === 'code' ? +more : 0));\n\
             setTimeout(() => {}, 60000);",
        )
        .unwrap();
        let node = |args: &[&str]| {
            let mut command = Command::new("node");
            command
                .args(args)
                .env("HITS", &hits)
                .current_dir(dir.path());
            command
        };
        let mut helper = Helper::begin(node(&[&script])).unwrap();
        // The last two hit the marker that is waited for behind the answer, one of them behind two others.
        for spec in [
            "plain",
            "code 7",
            "large 900000",
            "hit",
            "none",
            "late",
            "later",
        ] {
            let shell = observed_request(LOOKS)
                .replace(crate::verify::sink_binding::HIT_FILE, &hits)
                .replace("/jss-driver.js", &program);
            let here = serde_json::json!({
                "program": program, "arguments": [spec], "hits": hits, "tag": SINK_HIT_TAG,
                "token": "token-3",
            });
            let late = spec.starts_with("late");
            let ask = |helper: &mut Helper| {
                let alone = Command::new("sh")
                    .args(["-c", &shell, "sh", spec, "token-3"])
                    .env("HITS", &hits)
                    .output()
                    .unwrap();
                (helper.ask(&here).unwrap(), alone)
            };
            let seen = |output: &Output| {
                String::from_utf8_lossy(&output.stderr).contains("token-3") == late
            };
            // On a busy computer the hit comes after the last look.
            let mut answers = ask(&mut helper);
            for _ in 0..4 {
                if seen(&answers.0) && seen(&answers.1) {
                    break;
                }
                answers = ask(&mut helper);
            }
            let (answer, alone) = answers;
            assert_eq!(answer, alone, "{spec}");
            assert!(seen(&alone), "{spec}");
        }
        let threw = helper
            .ask(&serde_json::json!({"program": program, "arguments": ["throw"]}))
            .unwrap();
        assert_eq!(threw.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&threw.stderr).contains("broken"));
        let probe =
            "const fs=require('fs');console.log(fs.existsSync('program.js'));process.exit(3)";
        assert_eq!(
            helper.ask(&serde_json::json!({"code": probe})).unwrap(),
            node(&["-e", probe]).output().unwrap()
        );
        std::fs::write(&hits, "one\n\ntwo").unwrap();
        // The marker counts the requests that named a token, and does not count this question.
        let marker = at("marker.js");
        std::fs::write(&marker, MARKER_JS).unwrap();
        let port = available_local_port().unwrap();
        let mut marker = node(&[&marker]);
        marker.env("JSS_MARKER_PORT", port.to_string());
        let mut marker = marker
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut ask = |path: &str| {
            let url = format!("http://127.0.0.1:{port}{path}");
            helper.ask(&serde_json::json!({"ask": url})).unwrap()
        };
        let up = std::time::Instant::now();
        while !ask("/.jss-count/none").status.success() && up.elapsed().as_secs() < 20 {
            std::thread::sleep(Duration::from_millis(50));
        }
        for path in ["/token-1", "/x?of=token-1", "/token-2"] {
            assert!(ask(path).status.success());
        }
        let counts = ["token-1", "token-2", "token-3"].map(|token| {
            let counted = ask(&format!("/.jss-count/{token}"));
            String::from_utf8_lossy(&counted.stdout).into_owned()
        });
        let _ = marker.kill();
        let _ = marker.wait();
        assert_eq!(counts, ["2", "1", "0"]);
        assert!(!ask("/.jss-count/token-1").status.success());
        let look = helper.ask(&serde_json::json!({"look": hits, "tag": "T"}));
        assert_eq!(look.unwrap().stderr, b"Tone\nT\nTtwo\n");
        let whole = helper.ask(&serde_json::json!({"read": hits})).unwrap();
        assert_eq!(
            (whole.status.code(), &whole.stdout[..]),
            (Some(0), &b"one\n\ntwo"[..])
        );
        for (question, code) in [
            ("exists", 0),
            ("there", 0),
            ("remove", 0),
            ("exists", 1),
            ("there", 1),
            ("read", 1),
            ("remove", 0),
        ] {
            let mut asked = serde_json::Map::new();
            asked.insert(question.to_owned(), hits.clone().into());
            let answer = helper.ask(&asked.into()).unwrap();
            assert_eq!(answer.status.code(), Some(code), "{question}");
        }
        // Nothing waits for one that has ended, and one that never began says why.
        helper.child.kill().unwrap();
        assert!(helper.ask(&serde_json::json!({"exists": hits})).is_none());
        let said = Helper::begin(node(&["/jss-no-helper-here.js"]))
            .err()
            .unwrap();
        assert!(said.contains("/jss-no-helper-here.js"), "{said}");
    }
}
