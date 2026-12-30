use super::*;

#[test]
fn benign_ssrf_networks_are_public_looking_and_session_unique() {
    let first = benign_network("session-one");
    let second = benign_network("session-two");
    assert!(first.subnet.starts_with("11."), "{}", first.subnet);
    assert!(first.subnet.ends_with("/29"), "{}", first.subnet);
    assert!(first.marker_ip.starts_with("11."), "{}", first.marker_ip);
    assert_ne!(first.name, second.name);
    assert_ne!(first.subnet, second.subnet);
}

#[test]
fn file_read_evidence_names_the_exact_human_readable_canary() {
    let evidence = observed_evidence(
        &Signal::InResponse,
        None,
        r#"{"content":"CANARY 18eb-example"}"#,
        "18eb-example",
        None,
    );
    assert!(evidence.contains("`CANARY 18eb-example`"), "{evidence}");
    assert!(
        evidence.contains("local file content disclosure"),
        "{evidence}"
    );
}

#[test]
fn included_curl_transcript_keeps_headers_but_compares_only_the_body() {
    let transcript = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}";
    assert_eq!(included_http_body(transcript), r#"{"ok":true}"#);
    assert_eq!(
        included_http_body("body without headers"),
        "body without headers"
    );
}

#[test]
fn state_oracle_keeps_a_sink_bound_transcript_without_an_expected_body() {
    assert_eq!(
        transcript_output_safety("", "HTTP/1.1 500 Internal Server Error\r\n\r\nerror"),
        Some("sink-bound-transcript")
    );
    assert_eq!(transcript_output_safety("expected", "different"), None);
    assert_eq!(
        transcript_output_safety("expected", "expected response"),
        Some("oracle-proof")
    );
}

#[test]
fn indexed_json_report_command_prints_the_reconstructed_file_contents() {
    let command = decode_indexed_json_response("curl -sS http://TARGET/file");
    assert!(command.starts_with("curl -sS http://TARGET/file | node -e '"));
    assert!(command.contains("Object.keys(v).sort"));
    assert!(command.contains("process.stdout.write(Buffer.from"));
}

/// Tests that start servers or browsers on this machine, or read every port listening on it,
/// run one at a time: a listener one opens would otherwise be taken for the app another one
/// probes, and their load skews the others' process timings.
static LOCAL_LISTENERS: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(super) fn local_listeners() -> std::sync::MutexGuard<'static, ()> {
    LOCAL_LISTENERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Tests that attack a small app behind a gate, in containers of their own: one at a time for the
/// computer's sake, and beside those of [`local_listeners`], which they do not disturb.
static APPS_WITH_A_GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn app_with_a_gate() -> std::sync::MutexGuard<'static, ()> {
    APPS_WITH_A_GATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[test]
fn local_runtime_requires_a_disposable_boundary() {
    assert!(!local_runtime_is_disposable(None, false));
    assert!(!local_runtime_is_disposable(Some("0"), false));
    assert!(local_runtime_is_disposable(Some("1"), false));
    assert!(local_runtime_is_disposable(None, true));
}

#[test]
fn interrupted_local_fixtures_are_recognized_without_claiming_arbitrary_files() {
    let path = std::path::Path::new("/tmp/jss-canary-read.json");
    assert!(is_recognizable_local_fixture(
        path,
        br#""CANARY new-token""#,
        br#""18e885c6937a34481e587""#,
    ));
    assert!(is_recognizable_local_fixture(
        path,
        br#""CANARY new-token""#,
        br#""CANARY 18e885c6937a34481e587""#,
    ));
    assert!(!is_recognizable_local_fixture(
        path,
        br#""new-token""#,
        b"user data",
    ));
    assert!(is_recognizable_local_fixture(
        std::path::Path::new("/tmp/jss-driver.js"),
        b"known helper",
        b"known helper",
    ));
    assert!(!is_recognizable_local_fixture(
        std::path::Path::new("/tmp/jss-driver.js"),
        b"known helper",
        b"different helper",
    ));
}

#[test]
fn standalone_npm_install_temporarily_drops_only_workspace_dev_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    let manifest_path = dir.path().join("package.json");
    let original = br#"{
  "dependencies": { "runtime-sibling": "workspace:*", "fastify": "5.4.0" },
  "devDependencies": { "test-util": "workspace:*", "typescript": "5.6.3" }
}
"#;
    std::fs::write(&manifest_path, original).unwrap();

    let saved = prepare_standalone_npm_manifest(&manifest_path)
        .unwrap()
        .expect("workspace dev dependency is patched");
    let patched: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    assert_eq!(patched["dependencies"]["runtime-sibling"], "workspace:*");
    assert_eq!(patched["dependencies"]["fastify"], "5.4.0");
    assert!(patched["devDependencies"].get("test-util").is_none());
    assert_eq!(patched["devDependencies"]["typescript"], "5.6.3");
    assert_eq!(saved, original);
}

#[test]
fn profiled_seed_script_discovers_queried_collections_and_cleans_up() {
    // The read-only NoSQL sink's collection is found from the profiler log, not guessed from a
    // name: resolve it from the command's own collection field, fall back to the `ns`, skip the
    // profiler's own collections, seed only empty ones, then turn profiling off and drop the log.
    let s = SEED_PROFILED_SCRIPT;
    assert!(s.contains("system.profile"), "reads the profiler log");
    assert!(s.contains("e.command.find"), "resolves a find namespace");
    assert!(
        s.contains("e.ns") && s.contains("split('.')"),
        "has an ns fallback"
    );
    assert!(
        s.contains("indexOf('system.')===0"),
        "skips profiler/system collections"
    );
    assert!(
        s.contains("countDocuments({})===0")
            && s.contains("insertOne(seeds[c])")
            && s.contains("{jss_seed:1}"),
        "seeds only empty collections, shaping the document from the observed filter"
    );
    assert!(
        s.contains("setProfilingLevel(0)")
            && s.contains("system.profile').drop()")
            && ENABLE_PROFILING_SCRIPT.contains("setProfilingLevel(2)"),
        "enables then disables profiling and drops its log"
    );
}

#[test]
fn listening_probe_disambiguates_multiple_bound_ports_over_http() {
    let _serial = local_listeners();
    // An app that fixes its own HTTP port and also stands up a WebSocket sidecar binds two ports;
    // the probe must still become ready by choosing the one that serves plain HTTP, not give up as
    // ambiguous. The requested `PORT` is still preferred when the app honors it.
    let s = listening_probe_excluding_candidates(3000, &[], &[], 0);
    assert!(
        s.contains("ports.has(3000)"),
        "prefers the requested PORT when present"
    );
    assert!(
        s.contains("GET / HTTP/1.0"),
        "probes each candidate with a plain HTTP request"
    );
    assert!(
        s.contains("'426'"),
        "skips a WebSocket-only endpoint that answers 426 Upgrade Required"
    );
    assert!(
        s.contains("MongoDB|native driver port"),
        "does not mistake MongoDB's HTTP diagnostic response for the application"
    );
    assert!(
        s.contains("const ready=direct?tcpOk:httpOk"),
        "requires HTTP on a discovered alternate port but retains the requested-port fallback"
    );
    assert!(
        s.contains("sort((a,b)=>a-b)"),
        "scans candidate ports in a deterministic order"
    );
    let local = listening_probe_excluding_candidates(3000, &[4000], &[8080], 0);
    assert!(local.contains("new Set([8080])"), "{local}");
    assert!(local.contains("new Set([4000])"), "{local}");
}

#[test]
fn local_readiness_never_selects_marker_or_preexisting_service_ports() {
    assert_eq!(
        local_excluded_ports(&[3000, 4000], Some(44447), true, true),
        [3000, 4000, 6379, 27017, 44447]
    );
}

#[test]
fn local_helper_path_translation_is_idempotent() {
    assert_eq!(
        localize_helper_paths("node /jss-driver.js /tmp/jss-canary-read.json"),
        "node /tmp/jss-driver.js /tmp/jss-canary-read.json"
    );
    assert_eq!(
        localize_helper_paths("node /tmp/jss-driver.js /tmp/jss-canary-read.json"),
        "node /tmp/jss-driver.js /tmp/jss-canary-read.json"
    );
    assert_eq!(
        localize_helper_paths("/jss-env/upload_dir"),
        "/tmp/jss-env/upload_dir"
    );
    assert_eq!(
        localize_helper_paths(
            "mkdir -p '/tmp/jss-canary-read.d/jss-del-token' && : > '/tmp/jss-canary-read.d/jss-del-token/jss-del-keep'"
        ),
        "mkdir -p '/tmp/jss-canary-read.d/jss-del-token' && : > '/tmp/jss-canary-read.d/jss-del-token/jss-del-keep'"
    );
}

#[test]
fn local_sqlite_discovery_is_limited_to_app_owned_directories() {
    let env = vec![
        RequiredEnv {
            name: "APP_DATA_DIR".to_owned(),
            value: "/jss-env/app_data_dir".to_owned(),
            directory: true,
        },
        RequiredEnv {
            name: "API_TOKEN".to_owned(),
            value: "not-a-directory".to_owned(),
            directory: false,
        },
    ];
    assert_eq!(
        local_sqlite_search_roots(std::path::Path::new("/checkout/app"), &env),
        [
            "/checkout/app".to_owned(),
            "/tmp/jss-env/app_data_dir".to_owned(),
            "/tmp/jss-ws".to_owned(),
        ]
    );
}

#[test]
fn binary_oracle_responses_are_not_exposed_as_report_text() {
    assert_eq!(
        response_excerpt("\u{fffd}PNG\0binary"),
        "[binary response omitted; 13 bytes captured]"
    );
    assert_eq!(
        response_excerpt("  readable response\n"),
        "readable response"
    );
}

#[test]
fn differential_controls_preserve_the_request_and_bounded_response() {
    let attempt = Attempt {
        verb: "POST",
        target: "/users?email[$eq]=absent".to_owned(),
        body: Some(r#"{"tenant":"airqo"}"#.to_owned()),
        headers: Vec::new(),
        signal: Signal::InResponse,
    };
    let control = control_observation("match-none $eq", &attempt, &"x".repeat(500));
    assert_eq!(control.label, "match-none $eq");
    assert_eq!(control.method, "POST");
    assert_eq!(control.target, "/users?email[$eq]=absent");
    assert_eq!(control.body.as_deref(), Some(r#"{"tenant":"airqo"}"#));
    assert_eq!(control.response.len(), 400);
}

#[test]
fn nosql_body_query_override_is_explicit_in_the_evidence() {
    let evidence = nosql_differential_evidence("user_id", &[], true, "`$eq`");
    assert!(evidence.contains("validator-compatible scalar `user_id`"));
    assert!(evidence.contains("{ ...request.body, ...request.query }"));
    assert!(!nosql_differential_evidence("user_id", &[], false, "`$eq`").contains("JSON body"));

    let credentials = nosql_differential_evidence("email", &["password"], false, "`$eq`");
    assert!(credentials.contains("`email: {$ne}`, `password: {$ne}`"));
}

#[test]
fn module_stub_retry_only_accepts_bare_packages() {
    assert!(missing_bare_module(
        "Error: Cannot find module 'express'\nRequire stack: /app/index.js"
    ));
    assert!(missing_bare_module(
        "Error [ERR_MODULE_NOT_FOUND]: Cannot find package '@scope/plugin' imported from /app/index.mjs"
    ));
    assert!(!missing_bare_module(
        "Error: Cannot find module './local.js'"
    ));
    assert!(!missing_bare_module(
        "Error: Cannot find module '/app/local.js'"
    ));
    assert!(!missing_bare_module(
        "Error [ERR_MODULE_NOT_FOUND]: an import failed"
    ));
}

#[test]
fn mongodb_collection_promise_retry_uses_the_exact_runtime_error() {
    let openwhyd = "TypeError: collections is not iterable\n\
            at exports.cacheCollections (/app/app/models/mongodb.js:72:22)\n\
            at async exports.initCollections (/app/app/models/mongodb.js:112:3)";
    assert!(missing_mongodb_collection_promise(openwhyd));
    assert!(missing_mongodb_collection_promise(
        "[db] Successfully connected to mongodb://127.0.0.1:27017/app\n\
             [app] error from main(): TypeError: collections is not iterable"
    ));
    assert!(missing_mongodb_collection_promise(
        "TypeError: collections is not iterable at renderCollections (/app/view.js:72:22)"
    ));
    assert!(!missing_mongodb_collection_promise(
        "Error: MongoDB connection failed at cacheCollections (/app/app/models/mongodb.js:72:22)"
    ));
}

#[test]
fn a_missing_next_build_retries_the_repository_dev_server() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"scripts":{"start":"node custom-server.js","dev":"next dev --webpack"}}"#,
    );
    let error = "Error: Could not find a production build in the '.next' directory. Try building your app with 'next build' before starting the production server.";
    assert!(missing_next_production_build(error));
    assert!(!missing_next_production_build(
        "Error: the application failed to build"
    ));
    assert_eq!(
        next_development_command(dir.path(), 20127),
        Some(vec![
            "npm".to_owned(),
            "run".to_owned(),
            "dev".to_owned(),
            "--".to_owned(),
            "--hostname".to_owned(),
            "127.0.0.1".to_owned(),
            "--port".to_owned(),
            "20127".to_owned(),
        ])
    );

    write(dir.path(), "package.json", r#"{"scripts":{"dev":"vite"}}"#);
    assert_eq!(next_development_command(dir.path(), 3000), None);
}

#[test]
fn mongodb_collection_shim_follows_callback_and_promise_drivers() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    // Production stages the ESM hook at `/jss-esm-hook.mjs`. This unit exercise only targets
    // the CommonJS MongoDB adapter, so keep Node from registering that unrelated absolute hook.
    write(
        dir.path(),
        "disable-register.js",
        "require('module').register = undefined;",
    );
    write(dir.path(), "launch-shim.js", LAUNCH_SHIM_JS);
    write(
        dir.path(),
        "app.js",
        "const { Db } = require('mongodb'); new Db().collections().then((xs) => console.log(xs[0]));",
    );
    for (implementation, expected) in [
        (
            "function Db() {}\nDb.prototype.collections = function (_, done) { done(null, ['callback']); };\nmodule.exports = { Db };",
            "callback",
        ),
        (
            "function Db() {}\nDb.prototype.collections = function () { return Promise.resolve(['promise']); };\nmodule.exports = { Db };",
            "promise",
        ),
    ] {
        write(dir.path(), "node_modules/mongodb/index.js", implementation);
        let output = Command::new("node")
            .arg("app.js")
            .current_dir(dir.path())
            .env("JSS_MONGODB_CALLBACK_PROMISES", "1")
            .env(
                "NODE_OPTIONS",
                format!(
                    "--require={} --require={}",
                    dir.path().join("disable-register.js").display(),
                    dir.path().join("launch-shim.js").display()
                ),
            )
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "status={} stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), expected);
    }
}

#[test]
fn a_read_with_an_appended_ending_is_proven_by_a_marker_file_of_that_ending() {
    let _serial = local_listeners();
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, VulnClass};

    if !available() {
        eprintln!("read with an appended ending: skipped (no Docker daemon)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    // The answer says only whether the file is there: the marker file has to exist as `….log`.
    let source = "const http = require('http');\n\
        const fs = require('fs');\n\
        const path = require('path');\n\
        http.createServer((req, res) => {\n\
          const url = new URL(req.url, 'http://x');\n\
          req.query = Object.fromEntries(url.searchParams);\n\
          const name = req.query.name;\n\
          fs.readFile(path.join(__dirname, 'logs', name + '.log'), (err) => {\n\
            res.statusCode = err ? 404 : 200;\n\
            res.end(err ? 'missing' : 'found');\n\
          });\n\
        }).listen(process.env.PORT || 3000);\n";
    write(dir.path(), "server.js", source);
    write(
        dir.path(),
        "package.json",
        r#"{"name":"logs","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    let finding = Finding {
        file: "server.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "fs.readFile".to_owned(),
            arg: "path.join(__dirname, 'logs', name + '.log')".to_owned(),
            line: 8,
            col: 1,
        },
        class: VulnClass::PathTraversal,
        severity: Severity::High,
        confidence: "heuristic",
        auth: Auth::NoneDetected,
        function: "<anonymous>".to_owned(),
        entry: Some("GET /log".to_owned()),
        entry_at: None,
        source: SourceLoc {
            kind: "http",
            expr: "req.query.name".to_owned(),
            line: 7,
            col: 14,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: "k".to_owned(),
        fingerprint: "f".to_owned(),
    };
    let planned = crate::verify::plan::plan_with_source(&finding, Some(source)).unwrap();
    let crate::verify::plan::Plan::Http(probe) = planned else {
        panic!("{planned:?}");
    };
    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    let outcome = session.exercise(&probe);
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    // What a fix is tried against is the same proof again.
    let again = session.replay_verified_attempt(&probe);
    assert!(matches!(again, Outcome::Verified { .. }), "{again:?}");
    session.teardown();
}

/// This app ends when it is asked for a file that is not there: every control of a proof does that. What comes
/// next must not meet nobody, or a proven attack looks repaired.
#[test]
fn an_app_that_a_request_has_ended_is_started_for_the_next_one_in_docker() {
    let _serial = local_listeners();
    if !available() || local_runtime_requested() {
        eprintln!("an app that a request has ended: skipped (no Docker daemon)");
        return;
    }
    let source = "const http = require('http');\n\
        const fs = require('fs');\n\
        http.createServer((req, res) => {\n\
          const url = new URL(req.url, 'http://x');\n\
          req.query = Object.fromEntries(url.searchParams);\n\
          if (!req.query.name) return res.end('files');\n\
          fs.createReadStream('files/' + req.query.name).pipe(res);\n\
        }).listen(process.env.PORT || 3000);\n";
    let (_folder, probe, mut session) = path_read_app(source);
    let outcome = session.exercise(&probe);
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    let direct = session.last_verified_attempt.borrow().clone();
    let compared = session.last_verified_read_oracle.borrow().clone();
    let missing = Attempt {
        target: "/?name=none".to_owned(),
        ..direct
            .or(compared.map(|oracle| oracle.present))
            .expect("a proof keeps its request")
    };
    let _ = session.fetch(&missing);
    // On a busy computer Docker takes its time to say so.
    let ended = awaited(Duration::from_secs(20), || {
        (!session.container_running(&session.app)).then_some(())
    });
    assert!(ended.is_some());
    let again = session.replay_verified_attempt(&probe);
    let running = session.container_running(&session.app);
    session.teardown();
    assert!(matches!(again, Outcome::Verified { .. }), "{again:?}");
    assert!(running);
}

/// The folder that this app reads from comes with its first upload: until then every path through it ends the
/// app. All attacks after the first one were sent to nobody.
#[test]
fn attacks_after_the_one_that_ended_the_app_still_arrive_in_docker() {
    let _serial = local_listeners();
    if !available() || local_runtime_requested() {
        eprintln!("attacks after the one that ended the app: skipped (no Docker daemon)");
        return;
    }
    let source = "const http = require('http');\n\
        const fs = require('fs');\n\
        http.createServer((req, res) => {\n\
          const url = new URL(req.url, 'http://x');\n\
          req.query = Object.fromEntries(url.searchParams);\n\
          if (!req.query.name) return res.end('files');\n\
          if (req.query.name.startsWith('..')) process.exit(1);\n\
          fs.createReadStream(req.query.name).pipe(res);\n\
        }).listen(process.env.PORT || 3000);\n";
    let (_folder, probe, mut session) = path_read_app(source);
    let outcome = session.exercise(&probe);
    let started = session.started_again.get();
    session.teardown();
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    assert!((1..=MOST_STARTS).contains(&started), "{started}");
}

/// An app with one route that reads a file, and the attack on it.
fn path_read_app(source: &str) -> (tempfile::TempDir, Probe, Session) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "server.js", source);
    write(dir.path(), "files/one.txt", "one");
    write(
        dir.path(),
        "package.json",
        r#"{"name":"files","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    let found = jss_core::discover(dir.path(), &jss_core::DiscoverOptions::default()).unwrap();
    let pool = jss_frontend::ParsePool::new(None).unwrap();
    let mut reports = pool.scan(&found.files, jss_core::ClassSet::ALL);
    jss_frontend::attach_entries(&found.root, &mut reports);
    let mut findings = reports.into_iter().flat_map(|report| report.findings);
    let finding = findings
        .find(|finding| finding.class == jss_core::VulnClass::PathTraversal)
        .expect("the file is named by the request");
    let planned = crate::verify::plan::plan_with_source(&finding, Some(source)).unwrap();
    let crate::verify::plan::Plan::Http(probe) = planned else {
        panic!("{planned:?}");
    };
    let session = Session::start(dir.path()).expect("the fixture sandbox should start");
    (dir, *probe, session)
}

/// An app whose store is a package of its own inside of it, as MarsDB, TingoDB and NeDB are: there is no
/// database to look into. `/quoted`, `/text`, `/first` and `/one` are routes without the flaw.
fn embedded_store_app() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "store/index.js",
        "const holds = (value, wanted) => {\n\
           if (!wanted || typeof wanted !== 'object') return value === wanted;\n\
           return Object.entries(wanted).every(([name, it]) => { if (name === '$ne') return value !== it; if (name === '$in') return it.includes(value); throw new Error('Unrecognized operator: ' + name); });\n\
         };\n\
         const fits = (query) => (record) => Object.entries(query).every(([name, wanted]) =>\n\
           name === '$where' ? Function('obj', 'return ' + wanted).call(record, record) : holds(record[name], wanted));\n\
         exports.Collection = class Collection {\n\
           constructor(records) { this.records = records; }\n\
           async find(query) { return this.records.filter(fits(query)); }\n\
           async update(query, change) { const all = this.records.filter(fits(query)); all.forEach((it) => Object.assign(it, change.$set)); return { modified: all.length }; }\n\
           async remove(query) { const all = this.records.filter(fits(query)); this.records = this.records.filter((it) => !all.includes(it)); return all.length; }\n\
         };\n",
    );
    write(
        dir.path(),
        "store/package.json",
        r#"{"name":"marsdb","version":"0.6.11","main":"index.js"}"#,
    );
    write(
        dir.path(),
        "web.js",
        "const http = require('http');\n\
         module.exports = () => {\n\
           const routes = [];\n\
           const on = (method) => (path, handler) => routes.push({ method, path, handler });\n\
           const serve = (req, res) => {\n\
             const url = new URL(req.url, 'http://x');\n\
             const route = routes.find((it) => it.method === req.method && it.path === url.pathname);\n\
             res.json = (value) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(value)); };\n\
             if (!route) { res.statusCode = 404; return res.end(); }\n\
             req.query = Object.fromEntries(url.searchParams);\n\
             let text = '';\n\
             req.on('data', (part) => { text += part; });\n\
             req.on('end', async () => {\n\
               try { req.body = JSON.parse(text || '{}'); await route.handler(req, res); } catch (error) { res.statusCode = 400; res.end('wrong'); }\n\
             });\n\
           };\n\
           return { get: on('GET'), patch: on('PATCH'), delete: on('DELETE'), listen: (port) => http.createServer(serve).listen(port) };\n\
         };\n",
    );
    write(
        dir.path(),
        "server.js",
        "const { Collection } = require('marsdb');\n\
         const app = require('./web')();\n\
         const orders = new Collection([{ id: 'a1' }, { id: 'b2' }]);\n\
         const reviews = new Collection([{ _id: 'r1', fresh: true }, { _id: 'r2', fresh: true }]);\n\
         const none = (id) => [{ id, unknown: true }];\n\
         app.get('/orders', async (req, res) => {\n\
           const found = await orders.find({ $where: `this.id === '${req.query.id}'` });\n\
           res.json(found.length ? found : none(req.query.id));\n\
         });\n\
         app.get('/quoted', async (req, res) => {\n\
           const found = await orders.find({ $where: 'this.id === ' + JSON.stringify(req.query.id) });\n\
           res.json(found.length ? found : none(req.query.id));\n\
         });\n\
         app.patch('/reviews', async (req, res) => {\n\
           res.json(await reviews.update({ _id: req.body.id }, { $set: { message: 'x' } }));\n\
         });\n\
         app.delete('/gone', async (req, res) => {\n\
           res.json({ removed: await reviews.remove({ _id: req.body.id }) });\n\
         });\n\
         app.patch('/text', async (req, res) => {\n\
           res.json(await reviews.update({ _id: String(req.body.id) }, { $set: { message: 'x' } }));\n\
         });\n\
         app.patch('/first', async (req, res) => {\n\
           res.json(await reviews.update({ fresh: true }, { $set: { fresh: false } }));\n\
         });\n\
         app.listen(process.env.PORT || 3000);\n",
    );
    write(
        dir.path(),
        "package.json",
        r#"{"name":"orders","version":"1.0.0","dependencies":{"marsdb":"file:./store"},"scripts":{"start":"node server.js"}}"#,
    );
    dir
}

/// The attack on the finding of `class` in the app at `root`, for the route `path`. The store is no code of the
/// app: it is scanned without it, as with a package that npm brings.
fn planned_for(root: &std::path::Path, class: jss_core::VulnClass, path: &str) -> Probe {
    let own = tempfile::tempdir().unwrap();
    for file in ["package.json", "server.js", "web.js"] {
        std::fs::copy(root.join(file), own.path().join(file)).unwrap();
    }
    let found = jss_core::discover(own.path(), &jss_core::DiscoverOptions::default()).unwrap();
    let pool = jss_frontend::ParsePool::new(None).unwrap();
    let mut reports = pool.scan(&found.files, jss_core::ClassSet::ALL);
    jss_frontend::attach_entries(&found.root, &mut reports);
    let findings = reports.into_iter().flat_map(|report| report.findings);
    let mut findings = findings.filter(|finding| finding.class == class);
    let wanted = |finding: &jss_core::Finding| {
        let entry = finding.entry.as_deref();
        entry.is_some_and(|entry| entry.ends_with(path))
    };
    let finding = findings.find(wanted).expect("the route has the flaw");
    let source = std::fs::read_to_string(root.join("server.js")).unwrap();
    match crate::verify::plan::plan_with_source(&finding, Some(&source)) {
        Ok(crate::verify::plan::Plan::Http(probe)) => *probe,
        other => panic!("{other:?}"),
    }
}

/// A condition in the value decides which records the store gives, where the value stands in its code. As text
/// it decides nothing, although the answer repeats it.
#[test]
fn code_in_the_filter_of_a_store_is_proven_by_its_condition_in_docker() {
    let _serial = local_listeners();
    if !available() || local_runtime_requested() {
        eprintln!("code in the filter of a store: skipped (no Docker daemon)");
        return;
    }
    let dir = embedded_store_app();
    let probe = planned_for(dir.path(), jss_core::VulnClass::CodeInjection, "/orders");
    let quoted = Probe {
        path: "/quoted".to_owned(),
        ..probe.clone()
    };
    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    let flaw = session.exercise(&probe);
    let safe = session.exercise(&quoted);
    session.teardown();
    let Outcome::Verified { poc, .. } = flaw else {
        panic!("{flaw:?}");
    };
    assert!(poc.response.contains("a1") && poc.response.contains("b2"));
    assert_eq!(poc.controls.len(), 1);
    assert!(poc.controls[0].response.contains("unknown"));
    assert!(matches!(safe, Outcome::NotReproduced { .. }), "{safe:?}");
}

/// Nobody has to log in here, and no database shows what was changed: the store's own count tells it.
#[test]
fn an_operator_that_changes_every_record_of_an_embedded_store_is_proven_in_docker() {
    let _serial = local_listeners();
    if !available() || local_runtime_requested() {
        eprintln!("an operator in an embedded store: skipped (no Docker daemon)");
        return;
    }
    let dir = embedded_store_app();
    let planned = |path| planned_for(dir.path(), jss_core::VulnClass::NosqlInjection, path);
    let (probe, removal) = (planned("/reviews"), planned("/gone"));
    let at = |path: &str| Probe {
        path: path.to_owned(),
        ..probe.clone()
    };
    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    // It changes both records for the first request of all, whatever that asks for.
    let first = session.exercise(&at("/first"));
    let text = session.exercise(&at("/text"));
    let changed = session.exercise(&probe);
    // The body of a DELETE has to arrive as well.
    let removed = session.exercise(&removal);
    session.teardown();
    for safe in [first, text] {
        assert!(matches!(safe, Outcome::NotReproduced { .. }), "{safe:?}");
    }
    for flaw in [changed, removed] {
        let Outcome::Verified { poc, .. } = flaw else {
            panic!("{flaw:?}");
        };
        let evidence = poc.evidence;
        assert!(evidence.contains("changed 2 records"), "{evidence}");
    }
}

/// The route of these apps hands its value to a helper, which puts a name behind it.
#[test]
fn a_read_is_proven_under_the_name_that_only_the_call_shows() {
    let _serial = local_listeners();
    if !available() {
        eprintln!("read under a name behind the value: skipped (no Docker daemon)");
        return;
    }
    let source = "const http = require('http');\n\
        const fs = require('fs');\n\
        const path = require('path');\n\
        const notesOf = (name) => path.join(__dirname, 'projects', name, '.notes', 'INDEX.md');\n\
        const logOf = (name) => path.join(__dirname, 'logs', `${name}-log.txt`);\n\
        http.createServer((req, res) => {\n\
          const url = new URL(req.url, 'http://x');\n\
          req.query = Object.fromEntries(url.searchParams);\n\
          const name = req.query.name || 'a';\n\
          const send = (error, text) => { res.statusCode = error ? 404 : 200; res.end(text || 'none'); };\n\
          if (url.pathname === '/notes') return fs.readFile(notesOf(name), send);\n\
          if (url.pathname === '/log') return fs.readFile(logOf(name), send);\n\
          if (url.pathname === '/own') return fs.readFile(notesOf(path.basename(name)), send);\n\
          send(true);\n\
        }).listen(process.env.PORT || 3000);\n";
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "server.js", source);
    write(
        dir.path(),
        "package.json",
        r#"{"name":"small","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    for (route, name) in [
        ("/notes", Some("/.notes/INDEX.md")),
        ("/log", Some("-log.txt")),
        ("/own", None),
    ] {
        let class = jss_core::VulnClass::PathTraversal;
        let at = format!("'{route}'");
        let entry = format!("GET {route}");
        let (mut finding, probe) = finding_in(source, class, "fs.readFile", &at, &entry);
        finding.fingerprint = format!("f{}", route.len());
        assert_eq!(
            (&probe.read_suffix, &probe.read_filename_suffix),
            (&None, &None)
        );
        session
            .activate_sink(&finding)
            .expect("the sink should be there");
        let outcome = session.exercise(&probe);
        let Some(name) = name else {
            assert!(!matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
            continue;
        };
        let Outcome::Verified { poc, .. } = &outcome else {
            panic!("{route}: {outcome:?}");
        };
        assert!(poc.response.contains(&session.canary.token), "{poc:?}");
        // The test that goes with a fix plants its file under the same name.
        let named = probe.clone().with_the_name_behind(name);
        assert_eq!(session.as_proven(&probe), named);
        // What a fix is tried against is the same proof again.
        session.relaunch_raw(&[]).unwrap();
        let again = session.replay_verified_attempt(&probe);
        assert!(matches!(again, Outcome::Verified { .. }), "{again:?}");
    }
    session.teardown();
}

#[test]
fn a_network_beside_the_address_pools_of_docker_is_small_and_its_own() {
    let subnets = spare_subnets("jss-verify-net-1");
    for subnet in &subnets {
        let (address, bits) = subnet.split_once('/').unwrap();
        let address: std::net::Ipv4Addr = address.parse().unwrap();
        assert_eq!(bits, "27");
        // The first address of a block of 32, and none of a pool that Docker takes by itself.
        assert_eq!(address.octets()[3] % 32, 0, "{subnet}");
        assert_eq!(address.octets()[0], 10, "{subnet}");
    }
    let different: std::collections::BTreeSet<_> = subnets.iter().collect();
    assert_eq!(different.len(), subnets.len());
    assert_ne!(subnets, spare_subnets("jss-verify-net-2"));
}

#[test]
fn one_command_sends_a_request_and_reads_what_it_hit() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("hits");
    // A handler that answers first and reaches its sink a moment later.
    write(
        dir.path(),
        "driver.js",
        "const fs = require('fs'); process.stdout.write('answer ' + process.argv[2]); process.stderr.write('meta\\n');\n\
         const [hit, wait] = process.argv[2].split(' ');\n\
         if (hit === 'hit') require('child_process').spawn('sh', ['-c', 'sleep ' + wait + '; echo token-1 >> ' + process.env.HITS], { detached: true, stdio: 'ignore' }).unref();\n\
         process.exitCode = 3;",
    );
    let run = |spec: &str| {
        // The markers of other findings are passed first.
        let script = observed_request(LOOKS)
            .replace(
                crate::verify::sink_binding::HIT_FILE,
                &file.to_string_lossy(),
            )
            .replace(
                "/jss-driver.js",
                &dir.path().join("driver.js").to_string_lossy(),
            );
        let output = Command::new("sh")
            .args(["-c", &script, "sh", spec, "token-1"])
            .env("HITS", &file)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3));
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!("answer {spec}")
        );
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    assert_eq!(run("hit 0.05"), "meta\n__JSS_SINK__token-1\n");
    // The hit of the request before is not this one's.
    assert_eq!(run("none 0"), "meta\n");
}

#[test]
fn a_marker_file_that_the_app_floods_is_read_only_at_its_beginning() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("hits");
    std::fs::write(&file, format!("token-1\n{}", "\n".repeat(8 << 20))).unwrap();
    let script = await_sink_hit(LOOKS, "$1").replace(
        crate::verify::sink_binding::HIT_FILE,
        &file.to_string_lossy(),
    );
    let output = Command::new("sh")
        .args(["-c", &script, "sh", "token-1"])
        .output()
        .unwrap();
    assert!(output.stderr.starts_with(b"__JSS_SINK__token-1\n"));
    // Every empty line comes back with the tag: the whole file would be more than 100 MB.
    assert!(output.stderr.len() < 1 << 20, "{}", output.stderr.len());
}

#[test]
fn only_a_cookie_goes_along_with_what_a_visitors_browser_sends() {
    use jss_core::VulnClass;
    let token = || SessionCred::Bearer {
        cookies: "sid=t".to_owned(),
        token: "t".to_owned(),
        headers: vec!["x-access-token".to_owned()],
    };
    for class in [
        VulnClass::CrossOriginAccess,
        VulnClass::OpenRedirect,
        VulnClass::Xss,
    ] {
        let sent = token().sent_for(class);
        assert!(matches!(sent, SessionCred::Cookie { pair } if pair == "sid=t"));
    }
    // The attacker's own client sets any header.
    let own = token().sent_for(VulnClass::CommandInjection);
    assert!(matches!(own, SessionCred::Bearer { .. }));
}

/// A verification that stops at the first proof.
fn until_first(
    root: &std::path::Path,
    findings: &[jss_core::Finding],
    missing: crate::verify::Missing,
    fix: &crate::verify::fix::FixOptions,
    exploit: &crate::verify::ExploitOptions,
) -> Result<Vec<crate::verify::Verdict>, String> {
    let until = crate::verify::Until {
        proofs: Some(1),
        time: None,
    };
    crate::verify::run_until(root, findings, missing, fix, exploit, until)
}

/// Of three flaws in one app the first two are proven when two are asked for, and none is begun
/// when the time is over.
#[test]
fn a_verification_goes_on_until_it_has_as_many_proofs_as_were_asked_for() {
    let _serial = local_listeners();
    if !available() {
        eprintln!("several proofs: skipped (no Docker daemon)");
        return;
    }
    let source = "const http = require('http');\n\
        const fs = require('fs');\n\
        const path = require('path');\n\
        http.createServer((req, res) => {\n\
          const url = new URL(req.url, 'http://x');\n\
          req.query = Object.fromEntries(url.searchParams);\n\
          const file = path.join(__dirname, 'public', req.query.name || 'a.txt');\n\
          if (url.pathname === '/one') {\n\
            fs.readFile(file, (e1, text) => { res.statusCode = e1 ? 404 : 200; res.end(text); });\n\
          } else if (url.pathname === '/two') {\n\
            fs.readFile(file, (e2, text) => { res.statusCode = e2 ? 404 : 200; res.end(text); });\n\
          } else if (url.pathname === '/three') {\n\
            fs.readFile(file, (e3, text) => { res.statusCode = e3 ? 404 : 200; res.end(text); });\n\
          } else { res.statusCode = 404; res.end(); }\n\
        }).listen(process.env.PORT || 3000);\n";
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "server.js", source);
    write(dir.path(), "public/a.txt", "a\n");
    write(
        dir.path(),
        "package.json",
        r#"{"name":"several","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    let found = |at: &str, route: &str| {
        let class = jss_core::VulnClass::PathTraversal;
        let (mut finding, _) = finding_in(source, class, "fs.readFile", at, route);
        finding.fingerprint = route.rsplit('/').next().unwrap().to_owned();
        finding
    };
    let all = [
        found("(e1, text)", "GET /one"),
        found("(e2, text)", "GET /two"),
        found("(e3, text)", "GET /three"),
    ];
    let outcomes = |until: crate::verify::Until| {
        let fix = crate::verify::fix::FixOptions {
            enabled: false,
            ..Default::default()
        };
        let exploit = crate::verify::ExploitOptions::default();
        let missing = crate::verify::Missing::Fail;
        let verdicts =
            crate::verify::run_until(dir.path(), &all, missing, &fix, &exploit, until).unwrap();
        let labels = verdicts.iter().map(|one| match &one.outcome {
            crate::verify::Outcome::Skipped { reason } => reason.clone(),
            other => other.label().to_owned(),
        });
        labels.collect::<Vec<_>>()
    };
    let until = |proofs, seconds: Option<u64>| crate::verify::Until {
        proofs,
        time: seconds.map(std::time::Duration::from_secs),
    };
    assert_eq!(
        outcomes(until(Some(2), Some(900))),
        [
            "verified",
            "verified",
            "not attempted after an earlier selected finding verified"
        ]
    );
    assert_eq!(
        outcomes(until(Some(9), Some(0))),
        ["not attempted: the time of this verification was used up"; 3]
    );
}

#[test]
fn a_run_that_stops_at_the_first_proof_goes_past_a_file_that_is_only_there() {
    let _serial = local_listeners();
    if !available() {
        eprintln!("existence oracle: skipped (no Docker daemon)");
        return;
    }
    // The first route only tells whether a file is there, the second one answers with it.
    let source = "const http = require('http');\n\
        const fs = require('fs');\n\
        const path = require('path');\n\
        http.createServer((req, res) => {\n\
          const url = new URL(req.url, 'http://x');\n\
          req.query = Object.fromEntries(url.searchParams);\n\
          const file = path.join(__dirname, 'public', req.query.name || 'a.txt');\n\
          if (url.pathname === '/has') {\n\
            fs.readFile(file, (err) => { res.statusCode = err ? 404 : 200; res.end(err ? 'no' : 'yes'); });\n\
          } else if (url.pathname === '/read') {\n\
            fs.readFile(file, (err, text) => { res.statusCode = err ? 404 : 200; res.end(text); });\n\
          } else { res.statusCode = 404; res.end(); }\n\
        }).listen(process.env.PORT || 3000);\n";
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "server.js", source);
    write(dir.path(), "public/a.txt", "a\n");
    write(
        dir.path(),
        "package.json",
        r#"{"name":"small","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    let found = |api: &str, at: &str, route: &str| {
        let (mut finding, _) =
            finding_in(source, jss_core::VulnClass::PathTraversal, api, at, route);
        finding.fingerprint = route.rsplit('/').next().unwrap().to_owned();
        finding
    };
    let verdicts = until_first(
        dir.path(),
        &[
            found("fs.readFile", "(err) =>", "GET /has"),
            found("fs.readFile", "(err, text) =>", "GET /read"),
        ],
        crate::verify::Missing::Fail,
        &crate::verify::fix::FixOptions {
            llm: false,
            ..Default::default()
        },
        &crate::verify::ExploitOptions::default(),
    )
    .expect("the fixture should be verified");
    let [there, read] = verdicts.as_slice() else {
        panic!("{verdicts:?}");
    };
    assert!(
        there.outcome.only_says_a_file_exists(),
        "{:?}",
        there.outcome
    );
    assert!(there.fix.is_none(), "{:?}", there.fix);
    assert!(
        matches!(read.outcome, crate::verify::Outcome::Verified { .. })
            && !read.outcome.only_says_a_file_exists(),
        "{:?}",
        read.outcome
    );
    assert!(read.fix.is_some());
}

/// A folder that a request makes somewhere else is true and little; what the app writes there is more.
#[test]
fn a_run_that_stops_at_the_first_proof_goes_past_a_folder_that_stays_empty() {
    let _serial = local_listeners();
    if !available() {
        eprintln!("empty folder: skipped (no Docker daemon)");
        return;
    }
    let source = "const http = require('http');\n\
        const fs = require('fs');\n\
        const path = require('path');\n\
        http.createServer((req, res) => {\n\
          const url = new URL(req.url, 'http://x');\n\
          req.query = Object.fromEntries(url.searchParams);\n\
          const at = path.join(__dirname, 'data', req.query.name || 'a');\n\
          const done = (err) => { res.statusCode = err ? 500 : 200; res.end('ok'); };\n\
          if (url.pathname === '/make') {\n\
            fs.mkdir(at, { recursive: true }, done);\n\
          } else if (url.pathname === '/save') {\n\
            fs.writeFile(at, 'text', done);\n\
          } else { res.statusCode = 404; res.end(); }\n\
        }).listen(process.env.PORT || 3000);\n";
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "server.js", source);
    write(dir.path(), "data/a.txt", "a\n");
    write(
        dir.path(),
        "package.json",
        r#"{"name":"small","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    let found = |api: &str, at: &str, route: &str| {
        let (mut finding, _) =
            finding_in(source, jss_core::VulnClass::PathTraversal, api, at, route);
        finding.fingerprint = route.rsplit('/').next().unwrap().to_owned();
        finding
    };
    let verdicts = until_first(
        dir.path(),
        &[
            found("fs.mkdir", "recursive", "GET /make"),
            found("fs.writeFile", "'text'", "GET /save"),
        ],
        crate::verify::Missing::Fail,
        &crate::verify::fix::FixOptions {
            llm: false,
            ..Default::default()
        },
        &crate::verify::ExploitOptions::default(),
    )
    .expect("the fixture should be verified");
    let [made, saved] = verdicts.as_slice() else {
        panic!("{verdicts:?}");
    };
    assert_eq!(
        made.outcome.small_impact(),
        Some("empty-folder-only"),
        "{:?}",
        made.outcome
    );
    assert!(made.fix.is_none(), "{:?}", made.fix);
    assert!(
        matches!(saved.outcome, crate::verify::Outcome::Verified { .. })
            && saved.outcome.small_impact().is_none(),
        "{:?}",
        saved.outcome
    );
}

#[test]
fn a_harmless_redirect_is_kept_only_when_it_still_leads_there() {
    let _serial = local_listeners();
    if !available() {
        eprintln!("redirect control: skipped (no Docker daemon)");
        return;
    }
    // One that keeps a path of the app, and the change that sends every request to its first page.
    for (target, keeps) in [
        ("url.searchParams.get('name') || '/'", true),
        ("'/'", false),
    ] {
        let source = format!(
            "const http = require('http');\n\
             http.createServer((req, res) => {{\n\
               const url = new URL(req.url, 'http://x');\n\
               res.writeHead(302, {{ Location: {target} }});\n\
               res.end();\n\
             }}).listen(process.env.PORT || 3000);\n"
        );
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "server.js", &source);
        write(
            dir.path(),
            "package.json",
            r#"{"name":"small","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
        );
        let (finding, probe) = finding_in(
            &source,
            jss_core::VulnClass::OpenRedirect,
            "res.writeHead",
            "writeHead",
            "GET /go",
        );
        let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
        session
            .activate_sink(&finding)
            .expect("the sink should be there");
        assert_eq!(
            session.benign_status_and_value(&probe),
            Some((302, keeps)),
            "{target}"
        );
        session.teardown();
    }
}

/// The outcome and the record of one finding in a small app without dependencies: `source` is its
/// `server.js`, and the sink is the call of `api` in the line that holds `at`.
fn exercise_app(
    source: &str,
    class: jss_core::VulnClass,
    api: &str,
    at: &str,
    entry: &str,
) -> (Outcome, Option<crate::verify::Reach>) {
    let manifest = r#"{"name":"small","version":"1.0.0","scripts":{"start":"node server.js"}}"#;
    exercise_project(source, &[("package.json", manifest)], class, api, at, entry)
}

/// [`exercise_app`] for an app with more files than its `server.js`.
fn exercise_project(
    source: &str,
    files: &[(&str, &str)],
    class: jss_core::VulnClass,
    api: &str,
    at: &str,
    entry: &str,
) -> (Outcome, Option<crate::verify::Reach>) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "server.js", source);
    for (name, content) in files {
        write(dir.path(), name, content);
    }
    let (finding, probe) = finding_in(source, class, api, at, entry);
    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    crate::verify::reach::track("candidate_started", None);
    session
        .activate_sink(&finding)
        .expect("the sink should be there");
    let outcome = session.exercise(&probe);
    let (outcome, _) = session.as_installed(&probe, outcome);
    let reach = crate::verify::reach::finished(&outcome);
    session.teardown();
    (outcome, reach)
}

/// The finding in a `server.js` whose sink is the call of `api` in the line that holds `at`, and the
/// plan of its attack.
fn finding_in(
    source: &str,
    class: jss_core::VulnClass,
    api: &str,
    at: &str,
    entry: &str,
) -> (jss_core::Finding, Probe) {
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc};
    let line = 1 + source.lines().position(|line| line.contains(at)).unwrap();
    let col = 1 + source.lines().nth(line - 1).unwrap().find(api).unwrap();
    let finding = Finding {
        file: "server.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: api.to_owned(),
            arg: String::new(),
            line: u32::try_from(line).unwrap(),
            col: u32::try_from(col).unwrap(),
        },
        class,
        severity: Severity::High,
        confidence: "heuristic",
        auth: Auth::NoneDetected,
        function: "<anonymous>".to_owned(),
        entry: Some(entry.to_owned()),
        entry_at: None,
        source: SourceLoc {
            kind: "http",
            expr: "req.query.name".to_owned(),
            line: u32::try_from(line).unwrap(),
            col: 1,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: "k".to_owned(),
        fingerprint: "f".to_owned(),
    };
    let planned = crate::verify::plan::plan_with_source(&finding, Some(source)).unwrap();
    let crate::verify::plan::Plan::Http(probe) = planned else {
        panic!("{planned:?}");
    };
    (finding, *probe)
}

#[test]
fn an_address_that_a_loose_check_lets_through_is_proven() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("loose check: skipped (no Docker daemon)");
        return;
    }
    let server = "const express = require('express');\n\
        const http = require('http');\n\
        const { isAllowed, isAllowedStart, isAllowedHost, isAllowedEntry } = require('./addresses');\n\
        const app = express();\n\
        const load = (to, res) => http.get(to, (got) => { got.resume(); res.send({ status: got.statusCode }); }).on('error', () => res.status(502).end());\n\
        app.get('/go', (req, res) => { const to = req.query.to; if (!isAllowed(to)) return res.status(406).end(); res.redirect(to); });\n\
        app.get('/start', (req, res) => { const to = req.query.to; if (!isAllowedStart(to)) return res.status(406).end(); res.redirect(to); });\n\
        app.get('/host', (req, res) => { const to = req.query.to; if (!isAllowedHost(to)) return res.status(406).end(); res.redirect(to); });\n\
        app.get('/load', (req, res) => { const to = req.query.to; if (!isAllowed(to)) return res.status(406).end(); load(to, res); });\n\
        app.get('/load-start', (req, res) => { const to = req.query.to; if (!isAllowedStart(to)) return res.status(406).end(); load(to, res); });\n\
        app.get('/held', (req, res) => { const to = req.query.to; if (!isAllowedEntry(to)) return res.status(406).end(); res.redirect(to); });\n\
        app.listen(process.env.PORT || 3000);\n";
    let addresses = "const LIST = new Set(['http://good.example', 'http://pay.example/shop']);\n\
        const isAllowed = (url) => { let ok = false; for (const one of LIST) { ok = ok || String(url).includes(one); } return ok; };\n\
        const isAllowedStart = (url) => [...LIST].some((one) => String(url).startsWith(one));\n\
        const isAllowedHost = (url) => { try { return new URL(url).hostname.endsWith('good.example'); } catch { return false; } };\n\
        const isAllowedEntry = (url) => LIST.has(url);\n\
        module.exports = { isAllowed, isAllowedStart, isAllowedHost, isAllowedEntry };\n";
    let manifest = r#"{"name":"small","version":"1.0.0","dependencies":{"express":"4.21.2"},"scripts":{"start":"node server.js"}}"#;
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "server.js", server);
    write(dir.path(), "addresses.js", addresses);
    write(dir.path(), "package.json", manifest);

    // From the scan to the proof: the trace tells the plan which text the address must carry.
    let options = jss_core::DiscoverOptions::default();
    let files = jss_core::discover(dir.path(), &options).unwrap().files;
    let pool = jss_frontend::ParsePool::new(None).unwrap();
    let mut reports = pool.scan(&files, jss_core::ClassSet::ALL);
    jss_frontend::attach_entries(dir.path(), &mut reports);
    let mut found: Vec<jss_core::Finding> = reports.into_iter().flat_map(|r| r.findings).collect();
    jss_frontend::finalize(&mut found);
    let mut routes: Vec<_> = found.iter().filter_map(|f| f.entry.as_deref()).collect();
    routes.sort_unstable();
    let loose = [
        "GET /go",
        "GET /host",
        "GET /load",
        "GET /load-start",
        "GET /start",
    ];
    assert_eq!(routes, loose);

    // The same requests where the check holds: an entry of the list, and nothing else.
    let mut held = found
        .iter()
        .find(|f| f.entry.as_deref() == Some("GET /go"))
        .unwrap()
        .clone();
    let line = server.lines().position(|l| l.contains("'/held'")).unwrap();
    let text = server.lines().nth(line).unwrap();
    held.entry = Some("GET /held".to_owned());
    held.entry_at = None;
    held.sink.line = u32::try_from(line + 1).unwrap();
    held.sink.col = u32::try_from(1 + text.find("res.redirect").unwrap()).unwrap();
    held.source.line = held.sink.line;
    held.fingerprint = "held".to_owned();
    found.push(held);

    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    for finding in &found {
        let planned = crate::verify::plan::plan_with_source(finding, Some(server)).unwrap();
        let crate::verify::plan::Plan::Http(probe) = planned else {
            panic!("{planned:?}");
        };
        session
            .activate_sink(finding)
            .expect("the sink should be there");
        let outcome = session.exercise(&probe);
        assert_eq!(
            matches!(outcome, Outcome::Verified { .. }),
            finding.fingerprint != "held",
            "{:?}: {outcome:?}",
            finding.entry
        );
    }
    session.teardown();
}

/// Of 575 attacks on code that removes a file, three got through: the code appends an ending to the
/// name, takes folders only, or moves the file away.
#[test]
fn removals_and_moves_outside_the_folder_are_proven() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("removals and moves: skipped (no Docker daemon)");
        return;
    }
    let server = "const express = require('express');\n\
        const fs = require('fs');\n\
        const path = require('path');\n\
        const app = express();\n\
        app.use(express.json());\n\
        const DIR = path.join(__dirname, 'data');\n\
        fs.mkdirSync(DIR, { recursive: true });\n\
        app.delete('/profiles/:id', (req, res) => { const id = req.params.id; const file = path.join(DIR, `${id}.json`); try { fs.unlinkSync(file); res.json({ ok: true }); } catch { res.status(404).end(); } });\n\
        app.post('/folders/remove', (req, res) => { const dir = path.join(DIR, req.body.name); if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) return res.status(404).end(); fs.rmSync(dir, { recursive: true, force: true }); res.json({ ok: true }); });\n\
        app.post('/moves/from', (req, res) => { const from = path.join(DIR, req.body.from); fs.renameSync(from, path.join(DIR, 'kept')); res.json({ ok: true }); });\n\
        app.post('/moves/to', (req, res) => { const made = path.join(DIR, 'made'); fs.writeFileSync(made, 'x'); fs.renameSync(made, path.join(DIR, req.body.to)); res.json({ ok: true }); });\n\
        app.post('/held', (req, res) => { const dir = path.join(DIR, path.basename(req.body.name)); fs.rmSync(dir, { recursive: true, force: true }); res.json({ ok: true }); });\n\
        app.listen(process.env.PORT || 3000);\n";
    let manifest = r#"{"name":"small","version":"1.0.0","dependencies":{"express":"4.21.2"},"scripts":{"start":"node server.js"}}"#;
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "server.js", server);
    write(dir.path(), "package.json", manifest);

    let options = jss_core::DiscoverOptions::default();
    let files = jss_core::discover(dir.path(), &options).unwrap().files;
    let pool = jss_frontend::ParsePool::new(None).unwrap();
    let mut reports = pool.scan(&files, jss_core::ClassSet::ALL);
    jss_frontend::attach_entries(dir.path(), &mut reports);
    let mut found: Vec<jss_core::Finding> = reports.into_iter().flat_map(|r| r.findings).collect();
    jss_frontend::finalize(&mut found);
    found.retain(|finding| finding.class == jss_core::VulnClass::PathTraversal);
    // What asks whether the folder is there reads nothing out of it.
    found.retain(|finding| {
        !finding.sink.api.contains("exists") && !finding.sink.api.contains("stat")
    });
    let mut routes: Vec<_> = found.iter().filter_map(|f| f.entry.as_deref()).collect();
    routes.sort_unstable();
    let open = [
        "DELETE /profiles/{id}",
        "POST /folders/remove",
        "POST /moves/from",
        "POST /moves/to",
    ];
    assert_eq!(routes, open);
    let mut held = found
        .iter()
        .find(|f| f.entry.as_deref() == Some("POST /folders/remove"))
        .unwrap()
        .clone();
    let line = server.lines().position(|l| l.contains("'/held'")).unwrap();
    let text = server.lines().nth(line).unwrap();
    held.entry = Some("POST /held".to_owned());
    held.entry_at = None;
    held.sink.line = u32::try_from(line + 1).unwrap();
    held.sink.col = u32::try_from(1 + text.find("fs.rmSync").unwrap()).unwrap();
    held.source.line = held.sink.line;
    held.fingerprint = "held".to_owned();
    found.push(held);

    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    for finding in &found {
        let planned = crate::verify::plan::plan_with_source(finding, Some(server)).unwrap();
        let crate::verify::plan::Plan::Http(probe) = planned else {
            panic!("{planned:?}");
        };
        session
            .activate_sink(finding)
            .expect("the sink should be there");
        let outcome = session.exercise(&probe);
        assert_eq!(
            matches!(outcome, Outcome::Verified { .. }),
            finding.fingerprint != "held",
            "{:?}: {outcome:?}",
            finding.entry
        );
    }
    session.teardown();
}

/// What became of findings in one app, each attacked where the app has its route: `(file, line of the
/// sink, route as the source shows it, line that registers it)`. The sink is a call of `exec`. `between`
/// runs after each one that was proven, with the probe that proved it.
fn exercise_routes(
    files: &[(&str, &str)],
    found: &[(&str, &str, &str, &str)],
    between: &dyn Fn(&mut Session, &Probe),
) -> Vec<(Outcome, crate::verify::Reach)> {
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in files {
        write(dir.path(), name, content);
    }
    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    let mut results = Vec::new();
    for (file, at, entry, registered) in found {
        let (_, source) = files.iter().find(|(name, _)| name == file).unwrap();
        let class = jss_core::VulnClass::CommandInjection;
        let (mut finding, probe) = finding_in(source, class, "exec", at, entry);
        let line = source.lines().position(|line| line.contains(registered));
        finding.file = (*file).to_owned();
        finding.entry_at = line.map(|line| jss_core::EntryLoc {
            file: (*file).to_owned(),
            line: u32::try_from(line + 1).unwrap(),
        });
        finding.fingerprint = format!("f{}", results.len());
        crate::verify::reach::track("candidate_started", None);
        session
            .activate_sink(&finding)
            .expect("the sink should be there");
        let probe = session.on_its_route(&finding, &probe);
        let outcome = session.exercise(&probe);
        let reach = crate::verify::reach::finished(&outcome).unwrap();
        if matches!(outcome, Outcome::Verified { .. }) {
            between(&mut session, &probe);
        }
        results.push((outcome, reach));
    }
    session.teardown();
    results
}

/// What the attack on each finding about tokens gives in an app of `files`.
fn exercise_token_checks(files: &[(&str, &str)]) -> Vec<(String, Outcome)> {
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in files {
        write(dir.path(), name, content);
    }
    let found = jss_core::discover(dir.path(), &jss_core::DiscoverOptions::default()).unwrap();
    let pool = jss_frontend::ParsePool::new(None).unwrap();
    let mut reports = pool.scan(&found.files, jss_core::ClassSet::default());
    jss_frontend::attach_entries(&found.root, &mut reports);
    let mut findings: Vec<_> = reports
        .into_iter()
        .flat_map(|report| report.findings)
        .collect();
    jss_frontend::finalize(&mut findings);
    findings.retain(|finding| finding.class == jss_core::VulnClass::JwtForgery);
    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    let results = findings
        .iter()
        .map(|finding| {
            let planned = crate::verify::first_plan(dir.path(), finding).unwrap();
            let crate::verify::plan::Plan::Http(probe) = planned else {
                panic!("{planned:?}");
            };
            session
                .activate_sink(finding)
                .expect("the sink should be there");
            let outcome = session.exercise(&probe);
            (finding.sink.api.clone(), outcome)
        })
        .collect();
    session.teardown();
    results
}

/// Keys made for this test: a pair for `ES256`, and the public half of one for `RS256`.
const TOKEN_KEY: &str = "MHcCAQEEIAH0iUMoIk5wdZ118AJiw8Fltrb0VhsXH8njwXaOAqvQoAoGCCqGSM49AwEHoUQDQgAETuVzgi4paMofNlPwTqgBERzWO91NeL9DKNfjtq5mpEBN87fZf8pLOptQoiOAE98zEaUJ2dk8gWBTGwu+lT8zxw==";
const TOKEN_PUBLIC_KEY: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETuVzgi4paMofNlPwTqgBERzWO91NeL9DKNfjtq5mpEBN87fZf8pLOptQoiOAE98zEaUJ2dk8gWBTGwu+lT8zxw==";
const TOKEN_RSA_PUBLIC_KEY: &str = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDQPo4viNnvEr6sfkPxGTgWhCPz99fIxlVr7wGyZbj3QweOl+t+FEfRl+jiIx/Qcb0scrjRef2I6GsByTVEwTw0hntODL1sQkGpkzm0iWCFHHDYD3tRvq1VbZyWX1xwbW6Oe+PtTP3Nd/TeGYtnyTlnlKkwu/hQTrwLY3lJICTnpQIDAQAB";

#[test]
fn a_token_signed_with_the_key_in_the_code_is_taken_for_the_app_s_own() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("private key in the code: skipped (no Docker daemon)");
        return;
    }
    // The payload has a shape of its own, and nobody can sign in: what the app signs shows it.
    let server = format!(
        "const express = require('express');\n\
         const jwt = require('jsonwebtoken');\n\
         const crypto = require('crypto');\n\
         const app = express();\n\
         const pem = (label, body) => '-----BEGIN ' + label + '-----\\n' + body + '\\n-----END ' + label + '-----\\n';\n\
         const publicKey = PUBLIC;\n\
         const KEY = '-----BEGIN EC PRIVATE KEY-----\\n{TOKEN_KEY}\\n-----END EC PRIVATE KEY-----\\n';\n\
         function auth(req, res, next) {{\n\
           jwt.verify((req.headers.authorization || '').slice(7), publicKey, {{ algorithms: ['ES256'] }}, (e, claims) => {{\n\
             if (e || !claims.data || !claims.data.email) return res.status(401).json({{ error: 'sign in' }});\n\
             req.user = claims.data; next();\n\
           }});\n\
         }}\n\
         app.post('/login', (req, res) => res.status(403).json({{ token: 0 && jwt.sign({{ data: {{}} }}, KEY, {{ algorithm: 'ES256' }}) }}));\n\
         app.get('/me', auth, (req, res) => res.json(1));\n\
         app.listen(process.env.PORT || 3000);\n"
    );
    let its_half = format!("pem('PUBLIC KEY', '{TOKEN_PUBLIC_KEY}')");
    // Another pair each time that the app starts: the key in the code signs nothing for this one.
    let another = "crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ type: 'spki', format: 'pem' })";
    for (public, is_open) in [(its_half.as_str(), true), (another, false)] {
        let server = server.replace("PUBLIC;", &format!("{public};"));
        let manifest = r#"{"name":"notes","version":"1.0.0","scripts":{"start":"node server.js"},"dependencies":{"express":"4.21.2","jsonwebtoken":"9.0.2"}}"#;
        let results = exercise_token_checks(&[("package.json", manifest), ("server.js", &server)]);
        let [(api, outcome)] = results.as_slice() else {
            panic!("{results:?}");
        };
        assert_eq!(api, "jsonwebtoken.verify");
        match outcome {
            Outcome::Verified { poc, .. } => {
                assert!(is_open, "{poc:?}");
                assert_eq!(poc.target, "/me");
                assert!(
                    poc.evidence.contains("signed with the private key"),
                    "{}",
                    poc.evidence
                );
                assert!(
                    poc.evidence.contains("executed the planned sink"),
                    "{}",
                    poc.evidence
                );
            }
            other => assert!(!is_open, "{other:?}"),
        }
    }
}

#[test]
fn an_old_library_takes_a_token_that_names_its_own_algorithm() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("old token library: skipped (no Docker daemon)");
        return;
    }
    // `/me` refuses who has no token. `/whoami` answers everybody, and names who is signed in.
    let server = "const express = require('express');\n\
        const expressJwt = require('express-jwt');\n\
        const jws = require('jws');\n\
        const publicKey = require('fs').readFileSync('keys/jwt.pub', 'utf8');\n\
        const app = express();\n\
        app.get('/me', expressJwt({ secret: publicKey }), (req, res) => res.json({ ok: true }));\n\
        app.get('/whoami', (req, res) => {\n\
          const token = (/token=([^;]+)/.exec(req.headers.cookie || '') || [])[1];\n\
          let user = null;\n\
          try { if (token && jws.verify(token, publicKey)) user = jws.decode(token).payload.email; } catch (e) {}\n\
          res.json({ user });\n\
        });\n\
        app.listen(process.env.PORT || 3000);\n";
    let key =
        format!("-----BEGIN PUBLIC KEY-----\n{TOKEN_RSA_PUBLIC_KEY}\n-----END PUBLIC KEY-----\n");
    let manifest = |express_jwt: &str, jws: &str| {
        format!(
            r#"{{"name":"notes","version":"1.0.0","scripts":{{"start":"node server.js"}},"dependencies":{{"express":"4.21.2","express-jwt":"{express_jwt}","jws":"{jws}"}}}}"#
        )
    };
    let old = manifest("0.1.3", "0.2.6");
    let results = exercise_token_checks(&[
        ("package.json", &old),
        ("server.js", server),
        ("keys/jwt.pub", &key),
    ]);
    let apis: Vec<_> = results.iter().map(|(api, _)| api.as_str()).collect();
    assert_eq!(apis, ["express-jwt()", "jws.verify"]);
    for (api, outcome) in &results {
        let Outcome::Verified { poc, .. } = outcome else {
            panic!("{api}: {outcome:?}");
        };
        assert!(
            poc.evidence.contains("unsigned (`alg: none`)"),
            "{}",
            poc.evidence
        );
        assert!(
            poc.evidence.contains("executed the planned sink"),
            "{}",
            poc.evidence
        );
        let by_name = poc.evidence.contains("that the run made up in it");
        assert_eq!(by_name, api == "jws.verify", "{}", poc.evidence);
    }
}

#[test]
fn a_token_signed_with_the_public_key_is_taken_where_none_has_to_be_signed() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("public key as a secret: skipped (no Docker daemon)");
        return;
    }
    // This version wants a signature, and lets the token say of which kind.
    let server = "const express = require('express');\n\
        const jwt = require('jsonwebtoken');\n\
        const publicKey = require('fs').readFileSync('keys/jwt.pub');\n\
        const app = express();\n\
        app.get('/me', (req, res) => jwt.verify(req.headers['x-access-token'] || '', publicKey, (e, user) => e ? res.status(401).json({}) : res.json({ ok: true })));\n\
        app.listen(process.env.PORT || 3000);\n";
    let key =
        format!("-----BEGIN PUBLIC KEY-----\n{TOKEN_RSA_PUBLIC_KEY}\n-----END PUBLIC KEY-----\n");
    let manifest = r#"{"name":"notes","version":"1.0.0","scripts":{"start":"node server.js"},"dependencies":{"express":"4.21.2","jsonwebtoken":"4.0.0"}}"#;
    let results = exercise_token_checks(&[
        ("package.json", manifest),
        ("server.js", server),
        ("keys/jwt.pub", &key),
    ]);
    let [(_, Outcome::Verified { poc, .. })] = results.as_slice() else {
        panic!("{results:?}");
    };
    assert!(
        poc.evidence.contains("text of the app's public key"),
        "{}",
        poc.evidence
    );
}

/// The handlers of the apps for [`exercise_routes`]: one runs what it is sent, the other checks it.
const RUNS: &str = "exec('echo ' + req.query.name, (error, out) => res.send({ out }));";
const CHECKS: &str = "if (!/^[a-z0-9-]*$/.test(req.query.name || '')) return res.status(400).send({ error: 'letters only' }); exec('echo safe ' + req.query.name, (error, out) => res.send({ out }));";

#[test]
fn a_router_that_a_loop_mounts_is_found_in_the_running_app() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("mounted router: skipped (no Docker daemon)");
        return;
    }
    let server = "const express = require('express');\n\
        const app = express();\n\
        app.locals.sessions = new Set();\n\
        app.use(express.json());\n\
        for (const name of ['tools', 'devices', 'people']) app.use('/api/v1/' + name, require('./routes/' + name));\n\
        app.listen(process.env.PORT || 3000);\n\
        const admin = express(), jobs = require('./routes/jobs');\n\
        admin.use('/admin', (req, res, next) => jobs(req, res, next));\n\
        setTimeout(() => admin.listen(4100), 500);\n";
    let people = "const router = require('express').Router();\n\
        const users = new Map();\n\
        router.post('/register', (req, res) => { users.set(req.body.email, req.body.password); res.status(201).send({ ok: true }); });\n\
        router.post('/login', (req, res) => {\n\
          if (!users.has(req.body.email) || users.get(req.body.email) !== req.body.password) return res.status(401).send({ error: 'wrong' });\n\
          const token = require('crypto').randomBytes(16).toString('hex');\n\
          req.app.locals.sessions.add(token);\n\
          res.send({ token });\n\
        });\n\
        module.exports = router;\n";
    let tools = format!(
        "const router = require('express').Router();\n\
         const {{ exec }} = require('child_process');\n\
         router.get('/ping', (req, res) => {{\n{RUNS}\n}});\n\
         router.get('/pong', (req, res) => {{\n{CHECKS}\n}});\n\
         module.exports = router;\n"
    );
    // The records are kept in memory, so a new start of the app loses them. Only an account makes one.
    let devices = format!(
        "const router = require('express').Router();\n\
         const {{ exec }} = require('child_process');\n\
         const devices = new Map();\n\
         router.get('/', (req, res) => res.send([...devices.values()]));\n\
         router.post('/', (req, res) => {{\n\
           if (!req.app.locals.sessions.has((req.headers.authorization || '').slice(7))) return res.status(401).send({{ error: 'Please log in' }});\n\
           const {{ label, room }} = req.body;\n\
           if (!label || !['attic', 'cellar'].includes(room)) return res.status(400).send({{ error: 'room must be one of [attic, cellar]' }});\n\
           const id = require('crypto').randomUUID();\n\
           devices.set(id, {{ id, label, room }});\n\
           res.status(201).send(devices.get(id));\n\
         }});\n\
         router.param('id', (req, res, next, id) => devices.has(id) ? next() : res.status(404).send({{ error: 'no such device' }}));\n\
         router.put('/:id/label', (req, res) => {{\n{RUNS}\n}});\n\
         router.put('/:id/room', (req, res) => {{\n{CHECKS}\n}});\n\
         module.exports = router;\n"
    );
    for version in ["4.21.2", "5.1.0"] {
        let manifest = format!(
            r#"{{"name":"mounted","version":"1.0.0","scripts":{{"start":"node server.js"}},"dependencies":{{"express":"{version}"}}}}"#
        );
        let results = exercise_routes(
            &[
                ("package.json", &manifest),
                ("server.js", server),
                ("routes/tools.js", &tools),
                ("routes/devices.js", &devices),
                ("routes/people.js", people),
                ("routes/jobs.js", &tools),
                ("routes/old.js", &tools),
            ],
            &[
                ("routes/tools.js", "'echo '", "GET /ping", "'/ping'"),
                ("routes/tools.js", "'echo safe '", "GET /pong", "'/pong'"),
                ("routes/devices.js", "'echo '", "PUT /{id}/label", "/label'"),
                (
                    "routes/devices.js",
                    "'echo safe '",
                    "PUT /{id}/room",
                    "/room'",
                ),
                ("routes/old.js", "'echo '", "GET /ping", "'/ping'"),
                ("routes/jobs.js", "'echo '", "GET /ping", "'/ping'"),
            ],
            // A fix is tried on the app started again: the attack finds a record there as well.
            &|session, probe| {
                session.relaunch_raw(&[]).unwrap();
                let again = session.replay_verified_attempt(probe);
                assert!(matches!(again, Outcome::Verified { .. }), "{again:?}");
                let benign = session.benign_status_and_value(probe);
                assert_eq!(benign.map(|(status, _)| status), Some(200));
            },
        );
        let [ping, pong, label, room, old, job] = results.as_slice() else {
            panic!("{results:?}");
        };
        let Outcome::Verified { poc, .. } = &ping.0 else {
            panic!("Express {version}: {ping:?}");
        };
        assert!(poc.target.starts_with("/api/v1/tools/ping?"), "{poc:?}");
        assert_eq!(ping.1.remedies, ["routes"]);
        let Outcome::Verified { poc, .. } = &label.0 else {
            panic!("Express {version}: {label:?}");
        };
        assert!(poc.target.starts_with("/api/v1/devices/"), "{poc:?}");
        assert!(
            poc.evidence
                .contains("made before with `POST /api/v1/devices`"),
            "{}",
            poc.evidence
        );
        assert_eq!(label.1.remedies, ["routes", "record"]);
        assert_eq!(label.1.needs, crate::verify::reach::Needs::Nothing);
        // The same process serves another app at a port of its own, and a closure hands the requests on
        // there: the app is asked at that port which path is meant.
        let Outcome::Verified { poc, .. } = &job.0 else {
            panic!("Express {version}: {job:?}");
        };
        assert!(poc.command.contains(":4100/admin/ping?"), "{poc:?}");
        // Nothing loads this file. The list of attacks is not sent to a route that is not there.
        let Outcome::Skipped { reason } = &old.0 else {
            panic!("{old:?}");
        };
        assert!(reason.contains("has no such route"), "{reason}");
        assert_eq!(old.1.outcome, crate::verify::reach::Step::NoRoute);
        assert_eq!(old.1.requests, 1);
        // The safe ones are reached as well, and stay what they are.
        for (outcome, reach) in [pong, room] {
            assert!(!matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
            assert!(
                reach.outcome > crate::verify::reach::Step::NoRoute,
                "{reach:?}"
            );
        }
    }
}

#[test]
fn the_routes_of_fastify_and_koa_are_found_in_the_running_app() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("Fastify and Koa: skipped (no Docker daemon)");
        return;
    }
    let fastify = [
        (
            "package.json",
            r#"{"name":"mounted-f","version":"1.0.0","type":"module","scripts":{"start":"node server.js"},"dependencies":{"fastify":"5.4.0"}}"#
                .to_owned(),
        ),
        (
            "server.js",
            "import Fastify from 'fastify';\n\
             const app = Fastify();\n\
             for (const name of ['tools']) app.register((await import('./routes/' + name + '.js')).default, { prefix: '/api/' + name });\n\
             app.listen({ port: Number(process.env.PORT) || 3000, host: '0.0.0.0' });\n"
                .to_owned(),
        ),
        (
            "routes/tools.js",
            format!(
                "import {{ exec }} from 'node:child_process';\n\
                 export default async function routes(app) {{\n\
                   const jobs = [];\n\
                   app.get('/', async () => ({{ jobs }}));\n\
                   app.post('/', {{ schema: {{ body: {{ type: 'object', required: ['title'] }} }} }}, async (req, res) => {{\n\
                     jobs.push({{ id: jobs.length + 100, title: req.body.title }});\n\
                     return res.code(201).send(jobs.at(-1));\n\
                   }});\n\
                   app.get('/ping', (req, res) => {{\n{CHECKS}\n}});\n\
                   app.get('/:job/run', (req, res) => {{\n\
                     if (!jobs.some((job) => String(job.id) === req.params.job)) return res.code(404).send({{ error: 'unknown job' }});\n\
                     {RUNS}\n}});\n\
                 }}\n"
            ),
        ),
    ];
    let koa = [
        (
            "package.json",
            r#"{"name":"mounted-k","version":"1.0.0","scripts":{"start":"node server.js"},"dependencies":{"koa":"2.16.1","@koa/router":"13.1.0"}}"#
                .to_owned(),
        ),
        (
            "server.js",
            "const Koa = require('koa');\n\
             const app = new Koa();\n\
             const api = new (require('@koa/router'))({ prefix: '/api' });\n\
             for (const name of ['tools']) api.use('/' + name, require('./routes/' + name).routes());\n\
             app.use(api.routes());\n\
             app.listen(process.env.PORT || 3000);\n"
                .to_owned(),
        ),
        (
            "routes/tools.js",
            "const { exec } = require('child_process');\n\
             const router = new (require('@koa/router'))();\n\
             router.get('/:name/run', (ctx) => new Promise((done) => {\n\
               exec('echo ' + ctx.query.name, (error, out) => { ctx.body = { out }; done(); });\n\
             }));\n\
             router.get('/ping', (ctx) => new Promise((done) => {\n\
               if (!/^[a-z0-9-]*$/.test(ctx.query.name || '')) { ctx.status = 400; return done(); }\n\
               exec('echo safe ' + ctx.query.name, (error, out) => { ctx.body = { out }; done(); });\n\
             }));\n\
             module.exports = router;\n"
                .to_owned(),
        ),
    ];
    for (files, slot, remedies) in [
        (&fastify, "job", &["routes", "record"][..]),
        (&koa, "name", &["routes"][..]),
    ] {
        let files: Vec<(&str, &str)> = files
            .iter()
            .map(|(name, content)| (*name, content.as_str()))
            .collect();
        let entry = format!("GET /{{{slot}}}/run");
        let results = exercise_routes(
            &files,
            &[
                ("routes/tools.js", "'echo '", &entry, "/run'"),
                ("routes/tools.js", "'echo safe '", "GET /ping", "'/ping'"),
            ],
            &|_, _| {},
        );
        let [run, safe] = results.as_slice() else {
            panic!("{results:?}");
        };
        let Outcome::Verified { poc, .. } = &run.0 else {
            panic!("{run:?}");
        };
        assert!(poc.target.starts_with("/api/tools/"), "{poc:?}");
        assert_eq!(run.1.remedies, remedies);
        assert!(!matches!(safe.0, Outcome::Verified { .. }), "{safe:?}");
        assert!(
            safe.1.outcome > crate::verify::reach::Step::NoRoute,
            "{safe:?}"
        );
    }
}

#[test]
fn an_app_names_its_routes_in_a_document_and_its_methods_in_a_405() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("document and methods: skipped (no Docker daemon)");
        return;
    }
    // No framework that is watched: the app says it itself, or it is not known.
    let app = |document: &str| {
        format!(
            "const http = require('http');\n\
             const {{ exec }} = require('child_process');\n\
             const openapi = {document};\n\
             http.createServer((req, res) => {{\n\
               const url = new URL(req.url, 'http://x');\n\
               req.query = Object.fromEntries(url.searchParams);\n\
               const say = (status, value) => {{ res.statusCode = status; res.end(JSON.stringify(value)); }};\n\
               if (url.pathname === '/openapi.json') return say(200, openapi);\n\
               const known = url.pathname === '/shop/tools/ping' || url.pathname === '/tools/pong';\n\
               if (!known) return say(404, {{}});\n\
               if (url.pathname === '/tools/pong' && req.method !== 'PUT') {{ res.setHeader('Allow', 'DELETE, PUT'); return say(405, {{}}); }}\n\
               exec('echo ' + req.query.name, (error, out) => say(200, {{ out }}));\n\
             }}).listen(process.env.PORT || 3000);\n"
        )
    };
    let manifest = r#"{"name":"small","version":"1.0.0","scripts":{"start":"node server.js"}}"#;
    let attack = |document: &str| {
        exercise_routes(
            &[("package.json", manifest), ("server.js", &app(document))],
            &[
                ("server.js", "'echo '", "GET /tools/ping", "createServer"),
                ("server.js", "'echo '", "ANY /tools/pong", "createServer"),
            ],
            &|_, _| {},
        )
    };
    let results = attack("{ servers: [{ url: '/shop' }], paths: { '/tools/ping': { get: {} } } }");
    for ((outcome, reach), (target, remedy)) in results
        .iter()
        .zip([("/shop/tools/ping?", "routes"), ("/tools/pong?", "method")])
    {
        let Outcome::Verified { poc, .. } = outcome else {
            panic!("{outcome:?} {reach:?}");
        };
        assert!(poc.target.starts_with(target), "{poc:?}");
        assert_eq!(reach.remedies, [remedy]);
    }
    assert_eq!(results.last().unwrap().0.label(), "verified");
    // Nothing says where the first one is, or only a prefix in the source does.
    let nowhere = attack("{ paths: {} }");
    let (outcome, reach) = nowhere.first().unwrap();
    assert!(!matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    assert_eq!(reach.outcome, crate::verify::reach::Step::NoRoute);
    let guessed = attack("{ paths: {}, prefix: '/shop' }");
    let (outcome, reach) = guessed.first().unwrap();
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    assert_eq!(reach.remedies, ["routes"]);
}

#[test]
fn the_recorder_of_routes_only_watches() {
    // The parts of Express 5 that the recorder touches, and what an app may notice of them: names,
    // errors, results, that an app makes its router with the settings of its first use, and the time
    // that a stack costs where routes are added for ever.
    let framework = "function Router() { const router = (req, res) => router.handle(req, res); Object.setPrototypeOf(router, Router.prototype); router.stack = []; return router; }\n\
        Router.prototype = function () {};\n\
        Router.prototype.handle = function handle() {};\n\
        Router.prototype.use = function use(handler) { if (arguments[0] === undefined) throw new TypeError('argument handler is required'); this.stack.push({ handle: arguments[arguments.length - 1] }); return this; };\n\
        Router.prototype.route = function route(path) { const route = { path, stack: [] }; this.stack.push({ route }); return route; };\n\
        const application = {\n\
          handle() {}, set(name, value) { this.settings[name] = value; },\n\
          use(path, handler) { this.router.use(path, handler); return this; },\n\
          route(path) { return this.router.route(path); },\n\
          post(path, handler) { this.route(path).stack.push({ method: 'post', handle: handler }); return this; },\n\
        };\n\
        module.exports = () => { const app = () => {}; let router; Object.assign(app, application, { settings: {} }); Object.defineProperty(app, 'router', { get() { if (!router) { router = new Router(); console.log('router made', JSON.stringify(app.settings)); } return router; } }); return app; };\n\
        Object.assign(module.exports, { Router, application });\n";
    let app = "const express = require('express');\n\
        const app = express(), later = express(), inner = new express.Router();\n\
        const limit = Error.stackTraceLimit;\n\
        inner.route('/:id').stack.push({ method: 'put', handle: function change() {} });\n\
        app.use('/api', inner);\n\
        app.post('/make', (req) => req.body.name);\n\
        app.use('/later', later);\n\
        console.log(express.Router.prototype.use.name, express.Router.prototype.use.length, inner.use(() => {}) === inner);\n\
        try { inner.use(); } catch (error) { console.log(error.message, error.stack.split('\\n').length > 1); }\n\
        console.log(Error.stackTraceLimit === limit, Object.keys(express.Router.prototype).join());\n\
        let stacks = 0;\n\
        Error.prepareStackTrace = (error) => { stacks += 1; return String(error); };\n\
        for (let i = 0; i < 9000; i += 1) inner.route(/more/);\n\
        delete Error.prepareStackTrace;\n\
        console.log('few stacks', stacks < 5000);\n\
        setTimeout(() => { later.set('strict', true); later.use('/x', () => {}); }, 100);\n\
        process.stdin.resume();\n\
        process.on('exit', () => console.log('ended by itself'));\n";
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "node_modules/express/index.js", framework);
    write(dir.path(), "app.js", app);
    write(dir.path(), "recorder.js", routes::RECORDER_JS);
    let run = |options: &[&str]| {
        let mut child = Command::new("node")
            .args(options)
            .arg("app.js")
            .current_dir(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run node");
        let table = format!("/tmp/jsspector-routes-{}-0.json", child.id());
        // The app goes on until its input ends, and nothing of the recorder keeps it after that.
        let started = std::time::Instant::now();
        while !options.is_empty()
            && started.elapsed() < Duration::from_secs(30)
            && !std::fs::read_to_string(&table).is_ok_and(|table| table.contains("/later/x"))
        {
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(child.stdin.take());
        let output = child.wait_with_output().unwrap();
        let table = std::fs::read_to_string(&table).inspect(|_| {
            let _ = std::fs::remove_file(&table);
        });
        assert!(output.stderr.is_empty(), "{output:?}");
        (output.stdout, table.unwrap_or_default())
    };
    let (alone, nothing) = run(&[]);
    let (watched, table) = run(&["--require", "./recorder.js"]);
    assert_eq!(
        String::from_utf8_lossy(&watched),
        String::from_utf8_lossy(&alone)
    );
    assert!(nothing.is_empty());
    let rows: Vec<serde_json::Value> = serde_json::from_str(&table).expect("a table");
    let row = |path: &str| rows.iter().find(|row| row["p"] == path).cloned();
    let change = row("/api/:id").expect("the inner route");
    assert_eq!(change["m"], serde_json::json!(["PUT"]));
    assert_eq!(change["h"], serde_json::json!(["change"]));
    let place = change["at"][0].as_str().unwrap().to_owned();
    assert!(place.ends_with("/app.js:4"), "{place}");
    assert_eq!(row("/make").unwrap()["b"], "(req) => req.body.name");
    assert!(row("/later/x").is_some(), "{rows:?}");
}

/// An app with accounts, whose sessions travel in a header. `rules` decides about a signed-in `user`.
fn app_with_accounts(rules: &str) -> String {
    format!(
        "const http = require('http');\n\
         const {{ exec }} = require('child_process');\n\
         const users = new Map();\n\
         const sessions = new Map();\n\
         const read = (req) => new Promise((done) => {{ let text = ''; req.on('data', (part) => {{ text += part; }}); req.on('end', () => {{ try {{ done(JSON.parse(text)); }} catch {{ done({{}}); }} }}); }});\n\
         http.createServer(async (req, res) => {{\n\
           const url = new URL(req.url, 'http://x');\n\
           const say = (status, value) => {{ res.statusCode = status; res.end(JSON.stringify(value)); }};\n\
           if (url.pathname === '/register') {{\n\
             const {{ email, password }} = await read(req);\n\
             if (!email || users.has(email)) return say(409, {{ error: 'taken' }});\n\
             users.set(email, {{ password, first: users.size === 0 }});\n\
             return say(201, {{ ok: true }});\n\
           }}\n\
           if (url.pathname === '/login') {{\n\
             const {{ email, password }} = await read(req);\n\
             if (!users.has(email) || users.get(email).password !== password) return say(401, {{ error: 'wrong' }});\n\
             const id = require('crypto').randomBytes(16).toString('hex');\n\
             sessions.set(id, users.get(email));\n\
             return say(200, {{ token: id }});\n\
           }}\n\
           const user = sessions.get((req.headers.authorization || '').slice(7));\n\
           if (!user) return say(401, {{ message: 'Please log in' }});\n\
           {rules}\n\
           req.query = Object.fromEntries(url.searchParams);\n\
           const name = req.query.name;\n\
           exec('echo ' + name, (error, out) => say(200, {{ out }}));\n\
         }}).listen(process.env.PORT || 3000);\n"
    )
}

#[test]
fn the_session_is_that_of_an_account_which_any_visitor_can_make() {
    let _serial = local_listeners();
    if !available() {
        eprintln!("account of any visitor: skipped (no Docker daemon)");
        return;
    }
    let attack = |rules: &str| {
        exercise_app(
            &app_with_accounts(rules),
            jss_core::VulnClass::CommandInjection,
            "exec",
            "exec('echo '",
            "GET /run",
        )
    };
    let (outcome, reach) = attack("");
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    assert_eq!(reach.unwrap().needs, crate::verify::reach::Needs::Account);
    // The first account of a new installation is its administrator, and only that one gets there.
    let (outcome, reach) = attack("if (!user.first) return say(403, { message: 'Not for you' });");
    assert!(!matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    assert_eq!(reach.unwrap().needs, crate::verify::reach::Needs::Admin);
}

#[test]
fn a_foreign_page_reads_an_account_only_where_the_browser_sends_the_session() {
    let _serial = local_listeners();
    if !available() {
        eprintln!("session that a browser sends: skipped (no Docker daemon)");
        return;
    }
    let rules = "res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');\n\
         res.setHeader('Access-Control-Allow-Credentials', 'true');\n\
         if (url.pathname === '/me') return say(200, { mine: true });";
    let attack = |source: &str| {
        exercise_app(
            source,
            jss_core::VulnClass::CrossOriginAccess,
            "res.setHeader",
            "'Access-Control-Allow-Origin'",
            "GET /me",
        )
        .0
    };
    // The token travels in a header, which no other site can add.
    let token = app_with_accounts(rules);
    let outcome = attack(&token);
    assert!(!matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    // The login answers with a token as well, but what the app reads is its cookie.
    let cookie = token
        .replace(
            "return say(200, { token: id });",
            "res.setHeader('Set-Cookie', 'sid=' + id + '; Path=/; SameSite=None; Secure'); return say(200, { token: 'x' + id });",
        )
        .replace(
            "(req.headers.authorization || '').slice(7)",
            "(req.headers.cookie || '').split('sid=').pop()",
        );
    let outcome = attack(&cookie);
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
}

#[test]
fn an_app_for_one_account_is_entered_with_it_and_the_record_says_so() {
    let _serial = local_listeners();
    if !available() {
        eprintln!("app for one account: skipped (no Docker daemon)");
        return;
    }
    let source = app_with_accounts("").replace("users.has(email)) return", "users.size) return");
    let (outcome, reach) = exercise_app(
        &source,
        jss_core::VulnClass::CommandInjection,
        "exec",
        "exec('echo '",
        "GET /run",
    );
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    assert_eq!(reach.unwrap().needs, crate::verify::reach::Needs::Admin);
}

/// An app whose only route runs a command behind `gate`, which returns early or lets the request
/// through. `check` stands between the two: an app that is safe refuses the value there.
fn gated_app(helpers: &str, gate: &str, check: &str) -> String {
    format!(
        "const http = require('http');\n\
         const crypto = require('crypto');\n\
         const {{ exec }} = require('child_process');\n\
         const read = (req) => new Promise((done) => {{ let text = ''; req.on('data', (part) => {{ text += part; }}); req.on('end', () => {{ try {{ done(JSON.parse(text)); }} catch {{ done({{}}); }} }}); }});\n\
         {helpers}\n\
         http.createServer(async (req, res) => {{\n\
           const url = new URL(req.url, 'http://x');\n\
           const say = (status, value) => {{ res.statusCode = status; res.end(JSON.stringify(value)); }};\n\
           {gate}\n\
           req.query = Object.fromEntries(url.searchParams);\n\
           const name = req.query.name;\n\
           {check}\n\
           exec('echo ' + name, (error, out) => say(200, {{ out }}));\n\
         }}).listen(process.env.PORT || 3000);\n"
    )
}

/// Attacks the app of [`gated_app`] twice: as it is, and with a check that makes it safe. Only the
/// first may be proven. What the record says about it.
fn proven_behind(helpers: &str, gate: &str) -> crate::verify::Reach {
    const CHECK: &str =
        "if (!/^[a-z0-9-]*$/.test(name || '')) return say(400, { error: 'letters only' });";
    let attack = |check: &str| {
        exercise_app(
            &gated_app(helpers, gate, check),
            jss_core::VulnClass::CommandInjection,
            "exec",
            "exec('echo '",
            "GET /run",
        )
    };
    let (outcome, _) = attack(CHECK);
    assert!(!matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    let (outcome, reach) = attack("");
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    reach.unwrap()
}

/// The app of [`gated_app`], whose gate must stay shut.
fn unproven_behind(helpers: &str, gate: &str) -> crate::verify::Reach {
    let (outcome, reach) = exercise_app(
        &gated_app(helpers, gate, ""),
        jss_core::VulnClass::CommandInjection,
        "exec",
        "exec('echo '",
        "GET /run",
    );
    assert!(!matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    let reach = reach.unwrap();
    assert_eq!(reach.outcome, crate::verify::reach::Step::SignIn);
    // The rest of the payloads is not sent to a route that refuses them all alike.
    assert!(reach.requests < 12, "{reach:?}");
    reach
}

#[test]
fn an_app_without_a_sign_up_is_set_up_by_its_first_account() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("first account of an installation: skipped (no Docker daemon)");
        return;
    }
    let helpers = "let owner = null; const sessions = new Set(); const app = { post() {} };\n\
        app.post('/api/auth/setup'); app.post('/api/auth/login');";
    let gate = "if (url.pathname === '/api/auth/setup') {\n\
          const { username, password } = await read(req);\n\
          if (owner) return say(409, { error: 'set up already' });\n\
          if (!username || !password || password.length < 8) return say(400, { error: 'username and password are required' });\n\
          owner = { username, password }; return say(201, { ok: true });\n\
        }\n\
        if (url.pathname === '/api/auth/login') {\n\
          const { username, password } = await read(req);\n\
          if (!owner || owner.username !== username || owner.password !== password) return say(401, { error: 'wrong' });\n\
          const id = crypto.randomBytes(16).toString('hex'); sessions.add(id);\n\
          res.setHeader('Set-Cookie', 'session=' + id + '; Path=/; HttpOnly'); return say(200, { ok: true });\n\
        }\n\
        if (url.pathname !== '/run') return say(404, { error: 'no such route' });\n\
        if (!sessions.has((req.headers.cookie || '').split('session=').pop())) return say(401, { error: 'Unauthorized' });";
    let reach = proven_behind(helpers, gate);
    assert_eq!(reach.remedies, ["setup"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Admin);
}

#[test]
fn the_value_of_a_setting_is_sent_where_the_app_reads_it() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("value of a setting: skipped (no Docker daemon)");
        return;
    }
    let helpers = "const TOKEN = process.env.PANEL_TOKEN || 'panel-token-1';\n\
        const PASSWORD = process.env.PANEL_PASSWORD || 'panel-password-1';";
    let refuse = "return say(401, { error: 'not allowed' })";
    let gates = [
        format!("if (req.headers['x-panel-token'] !== TOKEN) {refuse};"),
        format!(
            "req.query = {{ token: url.searchParams.get('token') }}; if (req.query.token !== TOKEN) {refuse};"
        ),
        format!(
            "const sent = Buffer.from((req.headers.authorization || '').replace('Basic ', ''), 'base64').toString();\n\
             if (sent !== 'admin:' + PASSWORD) {{ res.setHeader('WWW-Authenticate', 'Basic realm=\"panel\"'); {refuse}; }}"
        ),
    ];
    for gate in &gates {
        let reach = proven_behind(helpers, gate);
        assert_eq!(reach.remedies, ["setting"], "{gate}");
        assert_eq!(reach.needs, crate::verify::reach::Needs::Admin, "{gate}");
    }
    // A gate that only looks whether there is a value asks for nothing that anybody has to know.
    let reach = proven_behind(
        helpers,
        &format!("if (!req.headers['x-panel-token']) {refuse};"),
    );
    assert_eq!(reach.needs, crate::verify::reach::Needs::Nothing);
}

/// The two functions of a token library, for apps without packages.
const TOKENS: &str = "const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');\n\
    const seal = (text, secret) => crypto.createHmac('sha256', secret).update(text).digest('base64url');\n\
    const jwt = {\n\
      sign(claims, secret) { const text = encode({ alg: 'HS256', typ: 'JWT' }) + '.' + encode(claims); return text + '.' + seal(text, secret); },\n\
      verify(token, secret) { const [head, body, sign] = String(token).split('.'); if (!sign || seal(head + '.' + body, secret) !== sign) throw new Error('invalid signature'); return JSON.parse(Buffer.from(body, 'base64url')); },\n\
    };\n\
    const tokenFor = (user) => jwt.sign({ userId: user.id, email: user.email, role: user.role, type: 'access' }, SECRET);\n";

#[test]
fn a_token_is_signed_with_the_secret_that_the_app_was_given() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("signed token: skipped (no Docker daemon)");
        return;
    }
    let helpers = format!("const SECRET = process.env.JWT_SECRET || 'signing-secret-1';\n{TOKENS}");
    let gate = "let claims; try { claims = jwt.verify((req.headers.authorization || '').slice(7), SECRET); } catch { return say(401, { error: 'invalid token' }); }\n\
        if (claims.type !== 'access' || !claims.userId) return say(401, { error: 'invalid token' });";
    let reach = proven_behind(&helpers, gate);
    assert_eq!(reach.remedies, ["signed-token"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Admin);
}

#[test]
fn a_gate_that_nobody_was_given_the_key_of_stays_shut() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("gate without a key: skipped (no Docker daemon)");
        return;
    }
    // The secret is made at the start: a token signed with anything else is refused.
    let helpers = format!("const SECRET = crypto.randomBytes(32).toString('hex');\n{TOKENS}");
    let gate = "let claims; try { claims = jwt.verify((req.headers.authorization || '').slice(7), SECRET); } catch { return say(401, { error: 'invalid token' }); }";
    let reach = unproven_behind(&helpers, gate);
    assert!(reach.remedies.is_empty(), "{reach:?}");
    // The route is for administrators, and the app says so to everybody else: no way in makes one.
    let helpers = format!("const SECRET = process.env.JWT_SECRET || 'signing-secret-1';\n{TOKENS}");
    let gate = format!(
        "{gate}\nif (claims.role !== 'admin') return say(403, {{ error: 'administrators only' }});"
    );
    let reach = unproven_behind(&helpers, &gate);
    assert!(reach.remedies.is_empty(), "{reach:?}");
}

#[test]
fn a_visitors_account_opens_a_route_for_users_and_none_for_administrators() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("route for administrators: skipped (no Docker daemon)");
        return;
    }
    let helpers = "const users = new Map(); const sessions = new Map(); const app = { post() {} };\n\
        app.post('/api/auth/register'); app.post('/api/auth/login');";
    let gate = "if (url.pathname === '/api/auth/register') {\n\
          const { email, password } = await read(req);\n\
          if (!email || !password) return say(400, { error: 'email and password are required' });\n\
          users.set(email, { password, role: 'user' }); return say(201, { ok: true });\n\
        }\n\
        if (url.pathname === '/api/auth/login') {\n\
          const { email, password } = await read(req); const user = users.get(email);\n\
          if (!user || user.password !== password) return say(401, { error: 'wrong' });\n\
          const id = crypto.randomBytes(16).toString('hex'); sessions.set(id, user); return say(200, { token: id });\n\
        }\n\
        if (url.pathname !== '/run') return say(404, { error: 'no such route' });\n\
        const user = sessions.get((req.headers.authorization || '').slice(7));\n\
        if (!user) return say(401, { error: 'Unauthorized' });";
    let reach = proven_behind(helpers, gate);
    assert_eq!(reach.remedies, ["sign-up"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Account);
    let gate = format!(
        "{gate}\nif (user.role !== 'admin') return say(403, {{ error: 'administrators only' }});"
    );
    let reach = unproven_behind(helpers, &gate);
    assert!(reach.remedies.is_empty(), "{reach:?}");
}

/// An app where accounts have notes: the list gives a caller its own ones. `rules` stand before the
/// routes of one note.
fn app_with_notes(rules: &str) -> tempfile::TempDir {
    let helpers = "const users = new Map(); const sessions = new Map(); const notes = new Map(); const app = { post() {} };\n\
        app.post('/api/auth/register'); app.post('/api/auth/login');";
    let gate = "if (url.pathname === '/api/auth/register') {\n\
          const { email, password } = await read(req);\n\
          if (!email || !password) return say(400, { error: 'email and password are required' });\n\
          users.set(email, { email, password }); return say(201, { ok: true });\n\
        }\n\
        if (url.pathname === '/api/auth/login') {\n\
          const { email, password } = await read(req); const user = users.get(email);\n\
          if (!user || user.password !== password) return say(401, { error: 'wrong' });\n\
          const id = crypto.randomBytes(16).toString('hex'); sessions.set(id, user); return say(200, { token: id });\n\
        }\n\
        if (!url.pathname.startsWith('/api/notes')) return say(404, { error: 'no such route' });\n\
        const user = sessions.get((req.headers.authorization || '').slice(7));\n\
        if (!user) return say(401, { error: 'Unauthorized' });";
    let routes = format!(
        "const id = url.pathname.split('/')[3];\n\
         if (!id && req.method === 'GET') return say(200, [...notes.values()].filter((note) => SHARED || note.of === user.email));\n\
         if (!id && req.method === 'POST') {{\n\
           const {{ title }} = await read(req); if (!title) return say(400, {{ error: 'title is required' }});\n\
           const note = {{ id: crypto.randomUUID(), title, of: user.email }}; notes.set(note.id, note); return say(201, note);\n\
         }}\n\
         const note = notes.get(id); if (!note) return say(404, {{ error: 'no such note' }});\n\
         {rules}\n\
         if (req.method === 'DELETE') {{ notes.delete(id); return say(200, {{ ok: true }}); }}\n\
         if (req.method === 'PUT') {{ Object.assign(note, await read(req)); return say(200, note); }}\n\
         return say(200, note);"
    );
    let shared = rules.contains("everybody's");
    let server = gated_app(
        &format!("{helpers}\nconst SHARED = {shared};"),
        gate,
        &routes,
    );
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "server.js", &server);
    write(
        dir.path(),
        "package.json",
        r#"{"name":"notes","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    dir
}

fn take_a_note(rules: &str, method: Method) -> Outcome {
    let dir = app_with_notes(rules);
    let mut session = Session::start(dir.path()).expect("the app with notes should start");
    let mut probe = Probe::call(
        method,
        "/api/notes/{id}".to_owned(),
        Entry::PathParam("id".to_owned()),
        jss_core::VulnClass::BrokenAccessControl,
    );
    probe.auth = Some(session.usual_sign_in());
    let outcome = session.exercise(&probe);
    session.teardown();
    outcome
}

#[test]
fn the_record_of_another_account_is_taken_by_its_id() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("records of others: skipped (no Docker daemon)");
        return;
    }
    for (method, seen) in [
        (Method::Get, "the answer has the text `jssn"),
        (Method::Delete, "the record is gone for its owner"),
    ] {
        let outcome = take_a_note("", method);
        let Outcome::Verified { poc, .. } = &outcome else {
            panic!("{method:?} takes the note of another account, got {outcome:?}");
        };
        assert!(poc.evidence.contains(seen), "{}", poc.evidence);
        assert!(
            poc.evidence
                .contains("its list `GET /api/notes` shows it to its owner")
        );
        assert!(
            poc.evidence
                .contains("Without a session the route refuses (HTTP 401)")
        );
        assert_eq!(poc.command.matches("curl ").count(), 2, "{}", poc.command);
    }
}

#[test]
fn a_record_that_is_asked_for_or_shared_is_nobodys_secret() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("records of nobody: skipped (no Docker daemon)");
        return;
    }
    let asks = "if (note.of !== user.email) return say(404, { error: 'no such note' });";
    let outcome = take_a_note(asks, Method::Get);
    assert!(
        matches!(outcome, Outcome::NotReproduced { .. }),
        "{outcome:?}"
    );
    let outcome = take_a_note(asks, Method::Delete);
    assert!(
        matches!(outcome, Outcome::NotReproduced { .. }),
        "{outcome:?}"
    );
    // The list shows every note to every account: that is what the app is for.
    let outcome = take_a_note("/* everybody's */", Method::Get);
    let Outcome::Skipped { reason } = &outcome else {
        panic!("a shared note proves nothing, got {outcome:?}");
    };
    assert!(
        reason.contains("its list shows it to every account"),
        "{reason}"
    );
}

#[test]
fn a_fixed_text_behind_a_gate_that_was_opened_is_no_proof() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("fixed text behind a gate: skipped (no Docker daemon)");
        return;
    }
    // Every answer behind the gate looks like the output of `id`, and the command has no input.
    let gate = "if (req.headers['x-panel-client'] !== '1') return say(403, { error: 'clients must send X-Panel-Client: 1' });";
    let fixed = "if (url.pathname === '/run') return exec('echo ' + Number(name), () => say(200, { out: 'uid=0(root) gid=0(root)' }));";
    let (outcome, reach) = exercise_app(
        &gated_app("", gate, fixed),
        jss_core::VulnClass::CommandInjection,
        "exec",
        "exec('echo '",
        "GET /run",
    );
    assert!(!matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    let reach = reach.unwrap();
    assert_eq!(reach.outcome, crate::verify::reach::Step::Reached);
    assert_eq!(reach.remedies, ["header"]);
}

#[test]
fn a_known_administrator_is_not_used_where_a_visitors_account_is_refused_for_its_role() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("known administrator: skipped (no Docker daemon)");
        return;
    }
    // One status for nobody and for the wrong role: only the words tell them apart.
    let helpers = "const first = {\n  email: 'boss@example.com',\n  password: 'Start-1234',\n};\n\
        const users = new Map([[first.email, { password: first.password, role: 'admin' }]]);\n\
        const sessions = new Map(); const app = { post() {} };\n\
        app.post('/api/auth/register'); app.post('/api/auth/login');";
    let gate = |check: &str| {
        format!(
            "if (url.pathname === '/api/auth/register') {{\n\
               const {{ email, password }} = await read(req);\n\
               if (!email || !password || users.has(email)) return say(400, {{ error: 'email and password are required' }});\n\
               users.set(email, {{ password, role: 'user' }}); return say(201, {{ ok: true }});\n\
             }}\n\
             if (url.pathname === '/api/auth/login') {{\n\
               const {{ email, password }} = await read(req); const user = users.get(email);\n\
               if (!user || user.password !== password) return say(401, {{ error: 'wrong' }});\n\
               const id = crypto.randomBytes(16).toString('hex'); sessions.set(id, user); return say(200, {{ token: id }});\n\
             }}\n\
             if (url.pathname !== '/run') return say(404, {{ error: 'no such route' }});\n\
             const user = sessions.get((req.headers.authorization || '').slice(7));\n\
             if (!user) return say(401, {{ error: 'Unauthorized' }});\n\
             {check}"
        )
    };
    let check = "if (user.role !== 'admin') return say(401, { error: 'Administrators only' });";
    let reach = unproven_behind(helpers, &gate(check));
    assert!(reach.remedies.is_empty(), "{reach:?}");
}

#[test]
fn a_form_token_that_is_good_for_one_session_is_got_again_after_the_login() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("form token of a session: skipped (no Docker daemon)");
        return;
    }
    let helpers = "const key = crypto.randomBytes(16); const users = new Map(); const sessions = new Set();\n\
        const tokenOf = (sid) => crypto.createHmac('sha256', key).update(sid).digest('hex');";
    let gate = "const sid = (/sid=([0-9a-f]+)/.exec(req.headers.cookie || '') || ['', ''])[1];\n\
        if (url.pathname === '/csrf-token') return say(200, { csrfToken: tokenOf(sid) });\n\
        if (req.method === 'POST' && req.headers['x-csrf-token'] !== tokenOf(sid)) return say(403, { error: 'invalid csrf token' });\n\
        if (url.pathname === '/register') {\n\
          const { email, password } = await read(req);\n\
          if (!email || !password) return say(400, { error: 'email and password are required' });\n\
          users.set(email, password); return say(201, { ok: true });\n\
        }\n\
        if (url.pathname === '/login') {\n\
          const { email, password } = await read(req);\n\
          if (!email || users.get(email) !== password) return say(401, { error: 'wrong' });\n\
          const id = crypto.randomBytes(16).toString('hex'); sessions.add(id);\n\
          res.setHeader('Set-Cookie', 'sid=' + id + '; HttpOnly; Path=/'); return say(200, { ok: true });\n\
        }\n\
        if (url.pathname !== '/run') return say(404, { error: 'no such route' });\n\
        if (!sessions.has(sid)) return say(401, { error: 'Unauthorized' });";
    let (outcome, reach) = exercise_app(
        &gated_app(helpers, gate, ""),
        jss_core::VulnClass::CommandInjection,
        "exec",
        "exec('echo '",
        "POST /run",
    );
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    let reach = reach.unwrap();
    assert!(reach.remedies.contains(&"sign-up"), "{reach:?}");
    assert_eq!(reach.needs, crate::verify::reach::Needs::Account);
}

/// Accounts whose session is a cookie behind the one of a CSRF check, as many apps set them.
const ACCOUNTS_WITH_TWO_COOKIES: &str = "if (url.pathname === '/register') {\n\
      const { email, password } = await read(req);\n\
      if (!email || users.has(email)) return say(409, { error: 'taken' });\n\
      users.set(email, password); return say(201, { ok: true });\n\
    }\n\
    const cookie = (name) => (new RegExp(name + '=([^;]+)').exec(req.headers.cookie || '') || ['', ''])[1];\n\
    if (url.pathname === '/login') {\n\
      const { email, password } = await read(req);\n\
      if (!email || users.get(email) !== password) return say(401, { error: 'wrong' });\n\
      const id = crypto.randomBytes(16).toString('hex'), token = crypto.randomBytes(16).toString('hex') + '|x'; sessions.set(id, token);\n\
      res.setHeader('Set-Cookie', ['XSRF-TOKEN=' + encodeURIComponent(token) + '; Path=/', 'sid=' + id + '; HttpOnly; Path=/']); return say(200, { ok: true });\n\
    }\n\
    if (url.pathname !== '/run') return say(404, { error: 'no such route' });\n\
    if (!sessions.has(cookie('sid'))) return say(401, { error: 'Unauthorized' });";

#[test]
fn every_cookie_of_a_login_goes_along_and_the_app_gets_its_token_back() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("cookies of a login: skipped (no Docker daemon)");
        return;
    }
    let helpers = "const users = new Map(); const sessions = new Map();";
    let reach = proven_behind(helpers, ACCOUNTS_WITH_TWO_COOKIES);
    assert_eq!(reach.remedies, ["sign-up"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Account);
    // The token stands nowhere but in the cookie that the login set.
    let gate = format!(
        "{ACCOUNTS_WITH_TWO_COOKIES}\n\
         const token = decodeURIComponent(cookie('XSRF-TOKEN'));\n\
         if (!token || req.headers['x-csrf-token'] !== token) return say(403, {{ message: 'Forbidden: invalid CSRF token' }});"
    );
    let (outcome, reach) = exercise_app(
        &gated_app(helpers, &gate, ""),
        jss_core::VulnClass::CommandInjection,
        "exec",
        "exec('echo '",
        "POST /run",
    );
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    assert_eq!(reach.unwrap().needs, crate::verify::reach::Needs::Account);
}

#[test]
fn an_app_that_answers_its_own_page_only_gets_what_that_page_sends() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("requests of the own page: skipped (no Docker daemon)");
        return;
    }
    for (check, remedy) in [
        (
            "if (req.headers.origin !== 'http://' + req.headers.host) return say(403, { message: 'Cross-site request rejected' });",
            "origin",
        ),
        (
            "if (!['http://localhost:5173'].includes(req.headers.origin)) return say(403, { error: 'Requests must come from an approved application origin.' });",
            "origin",
        ),
        (
            "if (req.headers['x-shop-client'] !== 'web-ui') return say(403, { error: 'Request rejected: missing security header.' });",
            "header",
        ),
        (
            "if (!/Mozilla/.test(req.headers['user-agent'] || '')) return say(403, { detail: 'Bot access denied' });",
            "header",
        ),
    ] {
        let reach = proven_behind("", check);
        assert_eq!(reach.remedies, [remedy], "{check}");
        assert_eq!(reach.needs, crate::verify::reach::Needs::Nothing);
    }
    // What helps with nothing is taken back, and the gate stays what it is.
    let reach = unproven_behind(
        "",
        "return say(403, { message: 'Cross-site request rejected' });",
    );
    assert!(reach.remedies.is_empty(), "{reach:?}");
}

#[test]
fn a_gate_that_nobody_configured_is_and_then_opens() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("settings of a gate: skipped (no Docker daemon)");
        return;
    }
    // Without the setting nobody gets in, not even who knows it.
    let helpers = "const adminKey = process.env.SHOP_ADMIN_KEY || '';";
    let gate = "if (!adminKey || req.headers['x-admin-key'] !== adminKey) return say(401, { error: 'Admin API key required' });";
    let reach = proven_behind(helpers, gate);
    assert_eq!(reach.remedies, ["setting"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Admin);
    // A login that is off until there is a password for it, with the name that goes with it.
    let helpers = "const sessions = new Set(); const { SHOP_USER, SHOP_PASSWORD } = { SHOP_USER: process.env.SHOP_ADMIN_USER, SHOP_PASSWORD: process.env.SHOP_ADMIN_PASSWORD };";
    let gate = "if (url.pathname === '/login') {\n\
          if (!SHOP_USER || !SHOP_PASSWORD) return say(503, { error: 'Sign-in is not configured.' });\n\
          const { username, password } = await read(req);\n\
          if (username !== SHOP_USER || password !== SHOP_PASSWORD) return say(401, { error: 'wrong' });\n\
          const id = crypto.randomBytes(16).toString('hex'); sessions.add(id); return say(200, { token: id });\n\
        }\n\
        if (url.pathname !== '/run') return say(404, { error: 'no such route' });\n\
        if (!sessions.has((req.headers.authorization || '').slice(7))) return say(401, { error: 'Unauthorized' });";
    let reach = proven_behind(helpers, gate);
    assert_eq!(reach.remedies, ["known-account"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Admin);
}

#[test]
fn what_the_app_prints_for_its_operator_opens_it_and_the_record_says_so() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("printed ways: skipped (no Docker daemon)");
        return;
    }
    // A link whose token is changed for a cookie.
    let helpers = "const token = crypto.randomBytes(12).toString('hex'), sid = crypto.randomBytes(12).toString('hex');\n\
        console.log('Open http://localhost:3000/enter?token=' + token);";
    let gate = "if (url.pathname === '/enter' && url.searchParams.get('token') === token) { res.setHeader('Set-Cookie', 'sid=' + sid + '; HttpOnly'); return say(200, { ok: true }); }\n\
        if (url.pathname !== '/run') return say(404, { error: 'no such route' });\n\
        if (!(req.headers.cookie || '').includes(sid)) return say(401, { error: 'Open the link printed in the terminal' });";
    let reach = proven_behind(helpers, gate);
    assert_eq!(reach.remedies, ["printed"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Admin);
    // A code that the page sends in a header.
    let helpers =
        "const code = crypto.randomBytes(6).toString('hex');\nconsole.log('Access code: ' + code);";
    let gate = "if (req.headers['x-access-code'] !== code) return say(401, { error: 'wrong or missing access code' });";
    let reach = proven_behind(helpers, gate);
    assert_eq!(reach.remedies, ["printed"]);
}

#[test]
fn a_sign_up_that_wants_all_fields_gets_those_that_its_handler_reads() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("all fields of a sign-up: skipped (no Docker daemon)");
        return;
    }
    let helpers = "const users = new Map(); const sessions = new Set();";
    let gate = r#"
  if (url.pathname === '/register') {
    req.body = await read(req);
    const { shopName, ownerName, phone, password, email } = req.body;
    if (!shopName || !ownerName || !phone || !password) {
      return say(400, { error: 'Please fill in all the fields' });
    }
    users.set(email, password);
    return say(201, { ok: true });
  }
  if (url.pathname === '/login') {
    const { email, password } = await read(req);
    if (!email || users.get(email) !== password) return say(401, { error: 'wrong' });
    const id = crypto.randomBytes(16).toString('hex');
    sessions.add(id);
    return say(200, { token: id });
  }
  if (url.pathname !== '/run') return say(404, { error: 'no such route' });
  if (!sessions.has((req.headers.authorization || '').slice(7))) return say(401, { error: 'Unauthorized' });
"#;
    let reach = proven_behind(helpers, gate);
    assert_eq!(reach.remedies, ["sign-up"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Account);
}

#[test]
fn a_sign_up_that_takes_no_other_field_gets_none() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("strict sign-up: skipped (no Docker daemon)");
        return;
    }
    let helpers = "const users = new Map(); const sessions = new Set();\n\
        const other = (body, known) => Object.keys(body).find((name) => !known.includes(name));";
    let gate = "if (url.pathname === '/register') {\n\
          const body = await read(req), more = other(body, ['email', 'password', 'team']);\n\
          if (more) return say(400, { message: ['property ' + more + ' should not exist'], error: 'Bad Request' });\n\
          if (!body.email) return say(400, { message: ['email must be an email'] });\n\
          if (!Array.isArray(body.team) || !body.team.length) return say(400, { message: '\"team\" must contain at least 1 items' });\n\
          users.set(body.email, body.password); return say(201, { ok: true });\n\
        }\n\
        if (url.pathname === '/login') {\n\
          const body = await read(req), more = other(body, ['email', 'password']);\n\
          if (more) return say(422, { message: '\"' + more + '\" is not allowed' });\n\
          if (!body.email || users.get(body.email) !== body.password) return say(401, { error: 'wrong' });\n\
          const id = crypto.randomBytes(16).toString('hex'); sessions.add(id); return say(200, { token: id });\n\
        }\n\
        if (url.pathname !== '/run') return say(404, { error: 'no such route' });\n\
        if (!sessions.has((req.headers.authorization || '').slice(7))) return say(401, { error: 'Unauthorized' });";
    let reach = proven_behind(helpers, gate);
    assert_eq!(reach.remedies, ["sign-up"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Account);
}

#[test]
fn the_accounts_of_a_sign_in_library_are_made_at_its_own_routes() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("sign-in libraries: skipped (no Docker daemon)");
        return;
    }
    let session = "const sid = (/session[-_]token=([0-9a-f]+)/.exec(req.headers.cookie || '') || ['', ''])[1];\n\
        if (url.pathname !== '/run') return say(404, { error: 'no such route' });\n\
        if (!sessions.has(sid)) return say(401, { error: 'Unauthorized' });";
    // `betterAuth({ emailAndPassword: { enabled: true } })`: a name is asked for, and the origin once
    // there are cookies.
    let helpers = "/* betterAuth({ emailAndPassword: { enabled: true } }) */ const users = new Map(); const sessions = new Set();\n\
        const enter = (res) => { const id = crypto.randomBytes(16).toString('hex'); sessions.add(id); res.setHeader('Set-Cookie', 'better-auth.session_token=' + id + '; HttpOnly; Path=/'); };";
    let gate = format!(
        "if (url.pathname === '/api/auth/sign-up/email') {{\n\
           const {{ email, password, name }} = await read(req);\n\
           if (!name) return say(400, {{ code: 'VALIDATION_ERROR', message: '[body.name] Invalid input: expected string, received undefined' }});\n\
           users.set(email, password); enter(res); return say(200, {{ user: {{ email }} }});\n\
         }}\n\
         if (url.pathname === '/api/auth/sign-in/email') {{\n\
           const {{ email, password }} = await read(req);\n\
           if (!email || users.get(email) !== password) return say(401, {{ code: 'INVALID_EMAIL_OR_PASSWORD' }});\n\
           enter(res); return say(200, {{ redirect: false }});\n\
         }}\n\
         {session}"
    );
    let reach = proven_behind(helpers, &gate);
    assert_eq!(reach.remedies, ["sign-up"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Account);
    // NextAuth: the sign-up is the app's own, the login takes a form with the token of its cookie.
    let helpers = "/* import from 'next-auth'; CredentialsProvider({ async authorize() {} }) */ const users = new Map(); const sessions = new Set();\n\
        const form = (req) => new Promise((done) => { let text = ''; req.on('data', (part) => { text += part; }); req.on('end', () => done(new URLSearchParams(text))); });";
    let gate = format!(
        "if (url.pathname === '/api/auth/csrf') {{\n\
           const token = crypto.randomBytes(16).toString('hex');\n\
           res.setHeader('Set-Cookie', 'next-auth.csrf-token=' + token + '%7Chash; HttpOnly; Path=/'); return say(200, {{ csrfToken: token }});\n\
         }}\n\
         if (url.pathname === '/register') {{\n\
           const {{ email, password }} = await read(req);\n\
           if (!email || !password) return say(400, {{ error: 'email and password are required' }});\n\
           users.set(email, password); return say(201, {{ ok: true }});\n\
         }}\n\
         if (url.pathname === '/api/auth/callback/credentials') {{\n\
           const sent = await form(req), token = sent.get('csrfToken');\n\
           if (!token || !(req.headers.cookie || '').includes(token)) return say(200, {{ url: '/api/auth/signin?csrf=true' }});\n\
           if (users.get(sent.get('email')) !== sent.get('password')) return say(401, {{ url: '/api/auth/error?error=CredentialsSignin' }});\n\
           const id = crypto.randomBytes(16).toString('hex'); sessions.add(id);\n\
           res.setHeader('Set-Cookie', 'next-auth.session-token=' + id + '; HttpOnly; Path=/'); return say(200, {{ url: '/' }});\n\
         }}\n\
         {session}"
    );
    let reach = proven_behind(helpers, &gate);
    assert_eq!(reach.remedies, ["sign-up"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Account);
}

#[test]
fn a_handler_that_checks_the_session_itself_is_attacked_with_the_one_of_a_visitor() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("session that the handler checks: skipped (no Docker daemon)");
        return;
    }
    let attack = |rules: &str| {
        let source = app_with_accounts(rules);
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "server.js", &source);
        write(
            dir.path(),
            "package.json",
            r#"{"name":"small","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
        );
        let (finding, mut probe) = finding_in(
            &source,
            jss_core::VulnClass::CommandInjection,
            "exec",
            "exec('echo '",
            "GET /run",
        );
        probe.auth = Some(crate::verify::plan::AuthBootstrap {
            cookie: "token".to_owned(),
            register_paths: vec!["/register".to_owned()],
            login_paths: vec!["/login".to_owned()],
            default_credentials: false,
            route_gate: false,
        });
        let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
        session
            .activate_sink(&finding)
            .expect("the sink should be there");
        let outcome = session.exercise(&probe);
        session.teardown();
        outcome
    };
    // It refuses the harmless request as well, for what that one asks for.
    let outcome = attack(
        "if (/^[a-z0-9_-]*$/i.test(url.searchParams.get('name') || '')) return say(403, { message: 'Nothing to do' });",
    );
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    // A refusal that names the role is the same for every payload.
    let outcome = attack("if (!user.boss) return say(403, { message: 'Administrators only' });");
    let stopped = |reason: &str| reason.contains("the remaining payloads were not sent");
    assert!(
        matches!(&outcome, Outcome::Skipped { reason } if stopped(reason)),
        "{outcome:?}"
    );
}

#[test]
fn a_header_that_the_refusal_names_opens_the_route_for_everybody() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("header that a refusal names: skipped (no Docker daemon)");
        return;
    }
    let gate = "if (req.headers['x-panel-client'] !== '1') return say(403, { error: 'clients must send X-Panel-Client: 1' });";
    let reach = proven_behind("", gate);
    assert_eq!(reach.remedies, ["header"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Nothing);
    // A page of another site cannot send it: what it would read stays closed.
    let rules = "res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');\n\
         res.setHeader('Access-Control-Allow-Credentials', 'true');\n\
         if (url.pathname === '/me') return say(200, { mine: true });";
    let source = gated_app("", &format!("{gate}\n{rules}"), "");
    let (outcome, _) = exercise_app(
        &source,
        jss_core::VulnClass::CrossOriginAccess,
        "res.setHeader",
        "'Access-Control-Allow-Origin'",
        "GET /me",
    );
    assert!(!matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
}

#[test]
fn an_account_that_comes_with_the_app_signs_in() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("account that comes with the app: skipped (no Docker daemon)");
        return;
    }
    let helpers = "const first = {\n  username: 'boss',\n  password: 'Start-1234',\n};\n\
        const sessions = new Set(); const app = { post() {} }; app.post('/api/login');";
    let gate = "if (url.pathname === '/api/login') {\n\
          const { username, password } = await read(req);\n\
          if (username !== first.username || password !== first.password) return say(401, { error: 'wrong' });\n\
          const id = crypto.randomBytes(16).toString('hex'); sessions.add(id); return say(200, { token: id });\n\
        }\n\
        if (url.pathname !== '/run') return say(404, { error: 'no such route' });\n\
        if (!sessions.has((req.headers.authorization || '').slice(7))) return say(401, { error: 'Unauthorized' });";
    let reach = proven_behind(helpers, gate);
    assert_eq!(reach.remedies, ["known-account"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Admin);
}

#[test]
fn the_only_account_of_an_app_signs_in_again_after_a_new_start() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("account after a new start: skipped (no Docker daemon)");
        return;
    }
    // The account outlives the app's new start, its session does not.
    let helpers =
        "const fs = require('fs'); const FILE = '/tmp/owner.json'; const sessions = new Set();";
    let gate = "const owner = fs.existsSync(FILE) ? JSON.parse(fs.readFileSync(FILE, 'utf8')) : null;\n\
        if (url.pathname === '/register') {\n\
          const { email, password } = await read(req);\n\
          if (owner) return say(400, { error: 'Registration closed' });\n\
          if (!email || !password) return say(400, { error: 'email and password are required' });\n\
          fs.writeFileSync(FILE, JSON.stringify({ email, password })); return say(201, { ok: true });\n\
        }\n\
        if (url.pathname === '/login') {\n\
          const { email, password } = await read(req);\n\
          if (!owner || owner.email !== email || owner.password !== password) return say(401, { error: 'wrong' });\n\
          const id = crypto.randomBytes(16).toString('hex'); sessions.add(id); return say(200, { token: id });\n\
        }\n\
        if (url.pathname !== '/run') return say(404, { error: 'no such route' });\n\
        if (!sessions.has((req.headers.authorization || '').slice(7))) return say(401, { error: 'Unauthorized' });";
    let source = gated_app(helpers, gate, "");
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "server.js", &source);
    write(
        dir.path(),
        "package.json",
        r#"{"name":"small","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    let (_, probe) = finding_in(
        &source,
        jss_core::VulnClass::CommandInjection,
        "exec",
        "exec('echo '",
        "GET /run",
    );
    let harmless = payload::benign(&probe);
    let boot = crate::verify::plan::AuthBootstrap {
        cookie: "token".to_owned(),
        register_paths: vec!["/register".to_owned()],
        login_paths: vec!["/login".to_owned()],
        default_credentials: false,
        route_gate: true,
    };
    let opens = |session: &Session| {
        matches!(
            session.pass_gate(&probe, &boot, &harmless),
            super::ways_in::Gate::Open(_)
        )
    };
    let before = opens(&session);
    session
        .relaunch_raw(&[])
        .expect("the app should start again");
    let after = opens(&session);
    session.teardown();
    assert!(before && after, "before {before}, after {after}");
}

#[test]
fn a_script_of_the_project_gets_its_time_and_keeps_no_memory_of_this_computer() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("script without an end: skipped (no Docker daemon)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "server.js",
        "require('http').createServer((req, res) => res.end('ok')).listen(process.env.PORT || 3000);\n",
    );
    write(
        dir.path(),
        "loud.js",
        "console.log('x'.repeat(1000)); console.error('y');\n",
    );
    write(
        dir.path(),
        "stubborn.js",
        "process.on('SIGTERM', () => {}); setInterval(() => console.log('still here'), 100);\n",
    );
    write(
        dir.path(),
        "package.json",
        r#"{"name":"small","version":"1.0.0","scripts":{"start":"node server.js","seed":"node loud.js","loud":"node loud.js","stubborn":"node stubborn.js"}}"#,
    );
    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    let began = std::time::Instant::now();
    let seeded = session.run_seed_script();
    let loud = session.run_project_script("loud").unwrap();
    let stubborn = session.run_project_script("stubborn").unwrap();
    let took = began.elapsed();
    session.teardown();
    assert!(seeded);
    assert!(loud.status.success(), "{loud:?}");
    assert!(loud.stdout.is_empty() && loud.stderr.is_empty(), "{loud:?}");
    assert!(!stubborn.status.success());
    assert!(took.as_secs() < 80, "{took:?}");
}

/// The routes of an app whose users are in its memory. `sign_up` and `login` decide first; what an
/// account's session is looked for in is a header.
fn app_with_users(sign_up: &str, login: &str) -> (String, String) {
    let helpers =
        "const users = new Map(); const sessions = new Map(); const app = { post() {} };\n\
        app.post('/api/auth/login');"
            .to_owned();
    let gate = format!(
        "if (url.pathname === '/register') {{\n\
           const {{ email, password }} = await read(req);\n\
           if (!email || !password) return say(400, {{ error: 'email and password are required' }});\n\
           {sign_up}\n\
           users.set(email, {{ password, first: !users.size }}); return say(201, {{ ok: true }});\n\
         }}\n\
         if (url.pathname === '/api/auth/login') {{\n\
           const {{ email, password }} = await read(req);\n\
           {login}\n\
           const user = users.get(email);\n\
           if (!user || user.password !== password) return say(401, {{ error: 'wrong' }});\n\
           const id = crypto.randomBytes(16).toString('hex'); sessions.set(id, user); return say(200, {{ token: id }});\n\
         }}\n\
         if (url.pathname !== '/run') return say(404, {{ error: 'no such route' }});\n\
         if (!sessions.has((req.headers.authorization || '').slice(7))) return say(401, {{ error: 'Unauthorized' }});"
    );
    (helpers, gate)
}

#[test]
fn an_account_that_the_operator_has_to_let_in_is_no_visitors() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("account of the operator: skipped (no Docker daemon)");
        return;
    }
    let operator_only = [
        // Every sign-up is taken, and all but the first wait for the operator.
        (
            "",
            "if (users.has(email) && !users.get(email).first) return say(403, { error: 'Your account waits for approval' });",
        ),
        // The app says yes, and there is no account.
        (
            "if (users.size) return say(200, { ok: false, message: 'Registration is closed' });",
            "",
        ),
        // A sign-up is taken from the computer that the app runs on only.
        (
            "if (!/127\\.0\\.0\\.1$|^::1$/.test(req.socket.remoteAddress)) return say(403, { error: 'Only from this computer' });",
            "",
        ),
        // Only the people of the company sign up. The setting has the domain of the example file.
        (
            "if (!email.endsWith('@example.com')) return say(403, { error: 'Not one of us' });",
            "",
        ),
        // No sign-up at all: the first name that signs in is made the administrator.
        (
            "return say(404, { error: 'no such route' });",
            "if (!users.size && email) users.set(email, { password });",
        ),
    ];
    for (sign_up, login) in operator_only {
        let (helpers, gate) = app_with_users(sign_up, login);
        let reach = proven_behind(&helpers, &gate);
        assert_eq!(
            reach.needs,
            crate::verify::reach::Needs::Admin,
            "{sign_up}{login}"
        );
    }
    let anybody = [
        ("", ""),
        // An app that lets in whoever gives a name.
        (
            "return say(404, { error: 'no such route' });",
            "if (email && !users.has(email)) users.set(email, { password });",
        ),
    ];
    for (sign_up, login) in anybody {
        let (helpers, gate) = app_with_users(sign_up, login);
        let reach = proven_behind(&helpers, &gate);
        assert_eq!(
            reach.needs,
            crate::verify::reach::Needs::Account,
            "{sign_up}{login}"
        );
    }
}

#[test]
fn a_route_for_the_apps_own_computer_proves_nothing() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("route for the own computer: skipped (no Docker daemon)");
        return;
    }
    let attack = |gate: &str| {
        exercise_app(
            &gated_app("", gate, ""),
            jss_core::VulnClass::CommandInjection,
            "exec",
            "exec('echo '",
            "GET /run",
        )
    };
    let from_here = "/127\\.0\\.0\\.1$|^::1$/.test(req.socket.remoteAddress)";
    let (outcome, reach) = attack(&format!(
        "if (!{from_here}) return say(403, {{ error: 'Only from this computer' }});"
    ));
    assert!(
        matches!(&outcome, Outcome::Skipped { reason } if reason.contains("another one is refused")),
        "{outcome:?}"
    );
    assert_eq!(reach.unwrap().outcome, crate::verify::reach::Step::SignIn);
    // One that asks everybody else for a sign-in takes an account.
    let (helpers, gate) = app_with_users("", "");
    let others = gate.replace(
        "if (!sessions.has(",
        &format!("if (!{from_here} && !sessions.has("),
    );
    assert_ne!(gate, others);
    let (outcome, reach) = exercise_app(
        &gated_app(&helpers, &others, ""),
        jss_core::VulnClass::CommandInjection,
        "exec",
        "exec('echo '",
        "GET /run",
    );
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    assert_eq!(reach.unwrap().needs, crate::verify::reach::Needs::Account);
    // One that only writes the address down is open to all.
    let (outcome, reach) = attack(&format!("console.log({from_here});"));
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    assert_eq!(reach.unwrap().needs, crate::verify::reach::Needs::Nothing);
}

#[test]
fn a_second_process_of_the_app_is_ended_and_not_waited_for_when_it_ends_itself() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("second process of an app: skipped (no Docker daemon)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "server.js",
        "const fs = require('fs');\n\
         if (process.env.NODE_ENV === 'production' && fs.existsSync('/tmp/no-more')) process.exit(1);\n\
         require('http').createServer((req, res) => res.end(process.env.NODE_ENV)).listen(process.env.PORT || 3000);\n",
    );
    write(
        dir.path(),
        "package.json",
        r#"{"name":"small","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    // Twice: the first one must not have the port any more.
    let started = [(); 2].map(|()| {
        let started = session.start_in_production();
        session.stop_production();
        started
    });
    let told = session.exec(&session.app, &["touch", "/tmp/no-more"]);
    let began = std::time::Instant::now();
    let ended = session.start_in_production();
    let took = began.elapsed();
    session.teardown();
    assert_eq!(started, [true, true]);
    assert!(told.is_ok_and(|output| output.status.success()));
    assert!(!ended);
    assert!(took.as_secs() < 30, "{took:?}");
}

#[test]
fn a_gate_that_is_open_in_development_mode_only_proves_nothing() {
    use crate::verify::reach::{Needs, Step};
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("gate of the development mode: skipped (no Docker daemon)");
        return;
    }
    const IN_USE: &str = "process.env.NODE_ENV === 'production'";
    let attack = |(helpers, gate): (String, String)| {
        exercise_app(
            &gated_app(&helpers, &gate, ""),
            jss_core::VulnClass::CommandInjection,
            "exec",
            "exec('echo '",
            "GET /run",
        )
    };
    let closed = format!("if ({IN_USE}) return say(403, {{ error: 'Registration is closed' }});");
    let open_until_in_use = [
        // The route asks nobody in development.
        (
            String::new(),
            format!("if ({IN_USE}) return say(401, {{ error: 'Unauthorized' }});"),
        ),
        // Anybody signs up in development.
        app_with_users(&closed, ""),
    ];
    for app in open_until_in_use {
        let (outcome, reach) = attack(app);
        assert!(
            matches!(&outcome, Outcome::Skipped { reason } if reason.contains("development mode")),
            "{outcome:?}"
        );
        assert_eq!(reach.unwrap().outcome, Step::SignIn);
    }

    // An app that does not start like that says nothing against its proof.
    let ends = format!("if ({IN_USE}) process.exit(1);");
    let (outcome, reach) = attack((ends, String::new()));
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    assert_eq!(reach.unwrap().needs, Needs::Nothing);

    // The same sign-up in both modes; and one whose session needs HTTPS where the app is in use, which
    // says nothing about its gate.
    let (helpers, gate) = app_with_users("", "");
    let https_only = gate.replace(
        "return say(200, { token: id });",
        &format!("return say(200, {IN_USE} ? {{ ok: true }} : {{ token: id }});"),
    );
    assert_ne!(gate, https_only);
    let same = format!("if ({IN_USE}) console.log('in use');\n{gate}");
    for gate in [same, https_only] {
        let (outcome, reach) = attack((helpers.clone(), gate));
        assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
        assert_eq!(reach.unwrap().needs, Needs::Account);
    }

    // Nobody is asked in development, and everybody can sign up where the app is in use.
    let asked = gate.replace(
        "if (!sessions.has(",
        &format!("if ({IN_USE} && !sessions.has("),
    );
    assert_ne!(gate, asked);
    let (outcome, reach) = attack((helpers, asked));
    let Outcome::Verified { poc, .. } = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(reach.unwrap().needs, Needs::Account);
    assert_eq!(poc.controls.len(), 1, "{poc:?}");
    assert!(poc.command.contains(":3000/run"), "{poc:?}");
    let session = |header: &String| header.starts_with("Authorization: Bearer ");
    assert!(poc.headers.iter().any(session), "{poc:?}");
    assert!(
        poc.headers
            .iter()
            .all(|header| !header.starts_with("Cookie: ="))
    );
}

#[test]
fn a_gate_that_leads_to_the_login_page_is_one() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("gate that leads to the login page: skipped (no Docker daemon)");
        return;
    }
    let helpers = "const users = new Map(); const sessions = new Set();\n\
        const form = (req) => new Promise((done) => { let text = ''; req.on('data', (part) => { text += part; }); req.on('end', () => done(Object.fromEntries(new URLSearchParams(text)))); });";
    let pages = |sign_up: &str| {
        format!(
            "const go = (where, id) => {{ if (id) res.setHeader('Set-Cookie', 'sid=' + id + '; Path=/; HttpOnly'); res.statusCode = 302; res.setHeader('Location', where); res.end('Found. Redirecting to ' + where); }};\n\
             if (url.pathname === '/login' && req.method === 'GET') return res.end('<form method=\"post\"><input name=\"username\"><input type=\"password\" name=\"password\"></form>');\n\
             if (url.pathname === '/register') {{\n\
               const {{ username, password }} = await form(req); {sign_up}\n\
               if (!username || !password) return say(400, {{ error: 'username and password are required' }});\n\
               users.set(username, password); const id = crypto.randomBytes(16).toString('hex'); sessions.add(id); return go('/', id);\n\
             }}\n\
             if (url.pathname === '/login') {{\n\
               const {{ username, password }} = await form(req);\n\
               if (!username || users.get(username) !== password) return go('/login');\n\
               const id = crypto.randomBytes(16).toString('hex'); sessions.add(id); return go('/', id);\n\
             }}\n\
             if (url.pathname !== '/run') return say(404, {{ error: 'no such route' }});\n\
             if (!sessions.has((/sid=([0-9a-f]+)/.exec(req.headers.cookie || '') || ['', ''])[1])) return go('/login');"
        )
    };
    let reach = proven_behind(helpers, &pages(""));
    assert_eq!(reach.remedies, ["sign-up"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Account);
    // The same gate without a sign-up: the rest of the payloads is not sent to a login page.
    let reach = unproven_behind(helpers, &pages("return say(404, { error: 'closed' });"));
    assert!(reach.remedies.is_empty(), "{reach:?}");
}

#[test]
fn a_sign_up_that_breaks_works_once_the_projects_seed_script_was_run() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("sign-up after the seed script: skipped (no Docker daemon)");
        return;
    }
    // A new account gets a role, and the roles come with the seed data.
    let helpers = "const fs = require('fs'); const users = new Map(); const sessions = new Set();";
    let gate = "if (url.pathname === '/register') {\n\
          const { email, password } = await read(req);\n\
          if (!email || !password) return say(400, { error: 'email and password are required' });\n\
          if (!fs.existsSync('/tmp/roles.json')) return say(500, { error: 'Something went wrong' });\n\
          users.set(email, password); return say(201, { ok: true });\n\
        }\n\
        if (url.pathname === '/login') {\n\
          const { email, password } = await read(req);\n\
          if (!users.has(email) || users.get(email) !== password) return say(401, { error: 'wrong' });\n\
          const id = crypto.randomBytes(16).toString('hex'); sessions.add(id); return say(200, { token: id });\n\
        }\n\
        if (url.pathname !== '/run') return say(404, { error: 'no such route' });\n\
        if (!sessions.has((req.headers.authorization || '').slice(7))) return say(401, { error: 'Unauthorized' });";
    let (outcome, reach) = exercise_project(
        &gated_app(helpers, gate, ""),
        &[
            (
                "package.json",
                r#"{"name":"small","version":"1.0.0","scripts":{"start":"node server.js","db:seed":"node seed.js"}}"#,
            ),
            (
                "seed.js",
                "require('fs').writeFileSync('/tmp/roles.json', JSON.stringify(['user']));\n",
            ),
        ],
        jss_core::VulnClass::CommandInjection,
        "exec",
        "exec('echo '",
        "GET /run",
    );
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    let reach = reach.unwrap();
    assert_eq!(reach.remedies, ["seed"]);
    // Anybody can sign up on an installation whose operator followed the instructions.
    assert_eq!(reach.needs, crate::verify::reach::Needs::Account);
}

#[test]
fn a_sign_up_gets_the_consent_the_phone_and_the_repeated_password_it_asks_for() {
    let _serial = app_with_a_gate();
    if !available() {
        eprintln!("sign-up with more fields: skipped (no Docker daemon)");
        return;
    }
    let helpers = "const users = new Map(); const sessions = new Set();";
    let gate = "if (url.pathname === '/register') {\n\
          const { email, password, repeated, phone, acceptTerms } = await read(req);\n\
          if (!/^\\+?[0-9]{10,15}$/.test(phone || '')) return say(400, { fieldErrors: { phone: 'Enter a valid phone number', confirmPassword: 'Please confirm your password' } });\n\
          if (acceptTerms !== true) return say(400, { message: 'Please accept the terms of use first' });\n\
          users.set(email, password); return say(201, { ok: true });\n\
        }\n\
        if (url.pathname === '/login') {\n\
          const { identifier, password } = await read(req);\n\
          if (!identifier) return say(400, { fieldErrors: { identifier: 'Enter your username or email.' } });\n\
          if (!users.has(identifier) || users.get(identifier) !== password) return say(401, { error: 'wrong' });\n\
          const id = crypto.randomBytes(16).toString('hex'); sessions.add(id); return say(200, { token: id });\n\
        }\n\
        if (url.pathname !== '/run') return say(404, { error: 'no such route' });\n\
        if (!sessions.has((req.headers.authorization || '').slice(7))) return say(401, { error: 'Unauthorized' });";
    let reach = proven_behind(helpers, gate);
    assert_eq!(reach.remedies, ["sign-up"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Account);
}

#[test]
fn a_file_of_the_apps_own_temporary_folder_shows_no_traversal() {
    let _serial = local_listeners();
    if !available() {
        eprintln!("own temporary folder: skipped (no Docker daemon)");
        return;
    }
    // `last` keeps every name inside the folder; the marker file lies in that very folder.
    let source = |last: &str, ending: &str| {
        format!(
            "const http = require('http');\n\
             const fs = require('fs');\n\
             const path = require('path');\n\
             http.createServer((req, res) => {{\n\
               const url = new URL(req.url, 'http://x');\n\
               req.query = Object.fromEntries(url.searchParams);\n\
               const name = req.query.name;\n\
               {last}\n\
               fs.readFile(path.join('/tmp', name + '{ending}'), (err) => {{\n\
                 res.statusCode = err ? 404 : 200;\n\
                 res.end(err ? 'missing' : 'found');\n\
               }});\n\
             }}).listen(process.env.PORT || 3000);\n"
        )
    };
    let read = |source: &str| {
        exercise_app(
            source,
            jss_core::VulnClass::PathTraversal,
            "fs.readFile",
            "fs.readFile(",
            "GET /log",
        )
        .0
    };
    let kept = "if (name.includes('/')) url.last = name.split('/').pop();";
    for ending in [".log", ".json"] {
        let safe = source(kept, ending).replace("name + '", "(url.last || name) + '");
        let outcome = read(&safe);
        assert!(!matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    }
    // The same app in a folder of its own that does let a name climb is proven as before.
    let open = source("", ".log").replace("path.join('/tmp',", "path.join(__dirname, 'logs',");
    let outcome = read(&open);
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
}

#[test]
fn a_difference_that_another_line_makes_is_no_proof_for_this_one() {
    let _serial = local_listeners();
    if !available() {
        eprintln!("difference of another line: skipped (no Docker daemon)");
        return;
    }
    // The answers differ for a file that is there and one that is not, before the sink is reached.
    let source = "const http = require('http');\n\
        const fs = require('fs');\n\
        const path = require('path');\n\
        http.createServer((req, res) => {\n\
          const url = new URL(req.url, 'http://x');\n\
          req.query = Object.fromEntries(url.searchParams);\n\
          const name = req.query.name;\n\
          const file = path.join(__dirname, 'logs', name + '.log');\n\
          const there = fs.existsSync(file);\n\
          res.statusCode = there ? 200 : 404;\n\
          if (process.uptime() < 1e6) return res.end(there ? 'found' : 'missing');\n\
          fs.readFile(file, (err, text) => res.end(text));\n\
        }).listen(process.env.PORT || 3000);\n";
    let (outcome, reach) = exercise_app(
        source,
        jss_core::VulnClass::PathTraversal,
        "fs.readFile",
        "fs.readFile(",
        "GET /log",
    );
    assert!(!matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    assert!(!reach.unwrap().marker);
}

#[test]
fn an_open_route_is_attacked_without_an_account_and_the_record_says_so() {
    let _serial = local_listeners();
    if !available() {
        eprintln!("open route of an app with accounts: skipped (no Docker daemon)");
        return;
    }
    let gate = "if (!user) return say(401, { message: 'Please log in' });";
    let source = app_with_accounts("");
    assert!(source.contains(gate));
    let (outcome, reach) = exercise_app(
        &source.replace(gate, ""),
        jss_core::VulnClass::CommandInjection,
        "exec",
        "exec('echo '",
        "GET /run",
    );
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    let reach = reach.unwrap();
    assert_eq!(reach.needs, crate::verify::reach::Needs::Nothing);
    assert!(reach.remedies.is_empty(), "{reach:?}");
}

#[test]
fn an_app_that_always_asks_for_one_more_field_is_soon_left_alone() {
    let _serial = local_listeners();
    if !available() {
        eprintln!("always one more field: skipped (no Docker daemon)");
        return;
    }
    let source = "const http = require('http');\n\
        const { exec } = require('child_process');\n\
        let asked = 0;\n\
        http.createServer((req, res) => {\n\
          const url = new URL(req.url, 'http://x');\n\
          req.query = Object.fromEntries(url.searchParams);\n\
          if (asked < 1e6) {\n\
            res.statusCode = 400;\n\
            return res.end(JSON.stringify({ errors: [{ msg: 'Invalid value', path: 'field' + asked++, location: 'query' }] }));\n\
          }\n\
          exec('echo ' + req.query.name, (error, out) => res.end(out));\n\
        }).listen(process.env.PORT || 3000);\n";
    let (outcome, reach) = exercise_app(
        source,
        jss_core::VulnClass::CommandInjection,
        "exec",
        "exec('echo '",
        "GET /run",
    );
    assert!(!matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    let reach = reach.unwrap();
    assert_eq!(reach.outcome, crate::verify::reach::Step::RefusedInput);
    assert!(reach.requests < 100, "{reach:?}");
}

#[test]
fn a_csrf_token_alone_is_no_account() {
    let _serial = local_listeners();
    if !available() {
        eprintln!("CSRF token alone: skipped (no Docker daemon)");
        return;
    }
    let source = "const http = require('http');\n\
        const { exec } = require('child_process');\n\
        const token = require('crypto').randomBytes(16).toString('hex');\n\
        http.createServer((req, res) => {\n\
          const url = new URL(req.url, 'http://x');\n\
          res.setHeader('Set-Cookie', 'csrf_token=' + token + '; Path=/');\n\
          if (req.method === 'GET') return res.end('home');\n\
          const sent = req.headers['x-csrf-token'] === token && (req.headers.cookie || '').includes(token);\n\
          if (!sent) { res.statusCode = 403; return res.end('CSRF token missing'); }\n\
          if (url.pathname !== '/run') { res.statusCode = 404; return res.end('no such page'); }\n\
          req.query = Object.fromEntries(url.searchParams);\n\
          exec('echo ' + req.query.name, (error, out) => res.end(out));\n\
        }).listen(process.env.PORT || 3000);\n";
    let (outcome, reach) = exercise_app(
        source,
        jss_core::VulnClass::CommandInjection,
        "exec",
        "exec('echo '",
        "POST /run",
    );
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    let reach = reach.unwrap();
    assert_eq!(reach.remedies, ["csrf"]);
    assert_eq!(reach.needs, crate::verify::reach::Needs::Nothing);
}

/// Runs the package store's script in `project`, with a home of its own.
fn package_store(project: &std::path::Path, home: &std::path::Path, args: &[&str]) -> String {
    let script = home.join("jss-store.js");
    std::fs::write(&script, PACKAGE_STORE_JS).unwrap();
    let output = Command::new("node")
        .arg(&script)
        .args(args)
        .current_dir(project)
        .env("HOME", home)
        .env_remove("npm_config_cache")
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn a_package_of_the_store_is_used_only_when_its_contents_have_the_hash_of_its_name() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    use sha2::{Digest, Sha512};
    let [project, store, home] = [(); 3].map(|()| tempfile::tempdir().unwrap());
    let locked = |contents: &[u8]| {
        let hash = Sha512::digest(contents);
        let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
        let below = format!("sha512/{}/{}/{}", &hex[..2], &hex[2..4], &hex[4..]);
        (format!("sha512-{}", base64(&hash)), below)
    };
    let (good, good_path) = locked(b"the real package");
    let (changed, changed_path) = locked(b"what the other project was promised");
    let content = "_cacache/content-v2";
    write(
        store.path(),
        &format!("{content}/{good_path}"),
        "the real package",
    );
    // What a hostile project would like to leave for the next one.
    write(
        store.path(),
        &format!("{content}/{changed_path}"),
        "something else",
    );
    let entry = |name: &str, integrity: &str| {
        serde_json::json!({
            "version": "1.0.0",
            "resolved": format!("https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz"),
            "integrity": integrity,
        })
    };
    let lock = serde_json::json!({"lockfileVersion": 3, "packages": {
        "": {"name": "app"},
        "node_modules/good": entry("good", &good),
        "node_modules/changed": entry("changed", &changed),
        "node_modules/odd": entry("odd", "sha512-Li4vLi4vLi4vZXRjL3Bhc3N3ZA=="),
    }});
    write(project.path(), "package-lock.json", &lock.to_string());
    let store_path = store.path().to_string_lossy().into_owned();
    let said = package_store(project.path(), home.path(), &["use", &store_path]);
    assert!(said.contains(r#"{"used":1,"missing":1}"#), "{said}");
    let cache = home.path().join(".npm").join(content);
    assert_eq!(
        std::fs::read_to_string(cache.join(&good_path)).unwrap(),
        "the real package"
    );
    assert!(!cache.join(&changed_path).exists());
}

/// The program started in `folder` with a script that talks to it; its lines, without its own counts.
fn package_store_script(folder: &std::path::Path, script: &str) -> Vec<String> {
    write(folder, "store.js", PACKAGE_STORE_JS);
    write(folder, "ask.js", script);
    let output = Command::new("node")
        .arg("ask.js")
        .current_dir(folder)
        .output()
        .unwrap();
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success() && errors.is_empty(), "{errors}");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| !line.starts_with("jss-store"))
        .map(str::to_owned)
        .collect()
}

/// A lock file that names a package without its hash makes npm ask for all versions of it, on every
/// install. The package is fetched by its name and version, and the project's lock file gets the hash.
#[test]
fn a_package_without_a_hash_is_fetched_once_and_its_hash_goes_into_the_lock_file() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let said = package_store_script(
        dir.path(),
        r#"const { fetchAll } = require('./store.js');
const crypto = require('crypto'), fs = require('fs'), { execFileSync } = require('child_process');
const integrity = (text) => 'sha512-' + crypto.createHash('sha512').update(text).digest('base64');
const asked = [];
const get = (url, hash) => { asked.push(url + (hash ? ' known' : '')); return Promise.resolve(Buffer.from('of ' + url)); };
const bare = { version: '1.0.0' };
const lock = { lockfileVersion: 2, packages: { '': { name: 'app' }, 'web': { version: '1.0.0' },
  'node_modules/web': { resolved: 'web', link: true }, 'node_modules/@s/bare': bare, 'node_modules/alias': { name: 'real', version: '2.0.0' },
  'node_modules/a/node_modules/half': { version: '3.0.0', resolved: 'https://registry.npmjs.org/half/-/half-3.0.0.tgz' },
  'node_modules/full': { version: '4.0.0', resolved: 'https://registry.npmjs.org/full/-/full-4.0.0.tgz', integrity: integrity('of /full/-/full-4.0.0.tgz') },
  'node_modules/git': { version: '1.0.0', resolved: 'git+ssh://git@host/a.git#1' },
  'node_modules/odd': { version: '5.0.0', integrity: 'sha512-AA==' } },
  dependencies: { '@s/bare': bare } };
fs.writeFileSync('package-lock.json', JSON.stringify(lock));
(async () => {
  for (const folder of ['one', 'two']) {
    await fetchAll('store', folder, '', get);
    console.log(asked.splice(0).join(' | '));
  }
  execFileSync(process.execPath, ['store.js', 'use', 'two'], { env: { HOME: process.cwd(), PATH: process.env.PATH } });
  const now = JSON.parse(fs.readFileSync('package-lock.json', 'utf8'));
  for (const [key, url] of [['@s/bare', '/@s/bare/-/bare-1.0.0.tgz'], ['alias', '/real/-/real-2.0.0.tgz'], ['a/node_modules/half', '/half/-/half-3.0.0.tgz'], ['full', '/full/-/full-4.0.0.tgz']]) {
    const entry = now.packages['node_modules/' + key];
    const hex = Buffer.from(integrity('of ' + url).slice(7), 'base64').toString('hex');
    const cached = '.npm/_cacache/content-v2/sha512/' + hex.slice(0, 2) + '/' + hex.slice(2, 4) + '/' + hex.slice(4);
    console.log(key, entry.resolved === 'https://registry.npmjs.org' + url, entry.integrity === integrity('of ' + url), fs.readFileSync(cached, 'utf8') === 'of ' + url);
  }
  console.log(JSON.stringify([now.packages['node_modules/web'], now.packages.web, now.packages['node_modules/git'].integrity, !!now.dependencies['@s/bare'].integrity]));
  // Another package cannot be put in its place: the note says which hash the registry's one had.
  fs.rmSync('store/_cacache', { recursive: true });
  await fetchAll('store', 'three', '', get);
  console.log(asked.join(' | '));
})();
"#,
    );
    let [first, second, entries @ .., links, last] = said.as_slice() else {
        panic!("{said:?}");
    };
    assert_eq!(
        first,
        "/@s/bare/-/bare-1.0.0.tgz | /real/-/real-2.0.0.tgz | /half/-/half-3.0.0.tgz | \
         /full/-/full-4.0.0.tgz known"
    );
    assert_eq!(second, "", "the store has them now");
    assert_eq!(entries.len(), 4);
    for entry in entries {
        assert!(entry.ends_with(" true true true"), "{entry}");
    }
    assert_eq!(
        links,
        r#"[{"resolved":"web","link":true},{"version":"1.0.0"},null,true]"#
    );
    assert_eq!(last.matches(" known").count(), 4, "{last}");
}

/// A project without a lock file gets one from npm in the stage without the project, which sees names and
/// versions only. What npm could run or fetch from elsewhere stays out.
#[test]
fn a_project_without_a_lock_file_gets_one_from_the_documents_of_the_store() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let said = package_store_script(
        dir.path(),
        r#"const { fetchAll } = require('./store.js');
const crypto = require('crypto'), fs = require('fs'), path = require('path'), { spawnSync } = require('child_process');
const script = path.resolve('store.js'), out = path.resolve('lock');
fs.mkdirSync('project');
const run = (...words) => {
  const env = { ...process.env, HOME: path.resolve('home') };
  delete env.npm_config_cache;
  return spawnSync(process.execPath, [script, ...words], { cwd: 'project', env }).status;
};
const need = (manifest) => {
  fs.rmSync(out, { recursive: true, force: true });
  fs.writeFileSync('project/package.json', typeof manifest === 'string' ? manifest : JSON.stringify(manifest));
  const status = run('need', out);
  return status + ' ' + (fs.existsSync(out) ? fs.readFileSync(out + '/need.json', 'utf8') : '-');
};
for (const manifest of ['{', { name: 'x' }, { workspaces: ['a'], dependencies: { a: '1' } }, { dependencies: { a: 'github:b/c' } },
  { dependencies: { a: 'file:../b' } }, { dependencies: { a: 'https://host/a.tgz' } }, { dependencies: { a: 'git+ssh://host/a.git' } },
  { dependencies: { a: 'workspace:*' } }, { dependencies: { '--x': '1' } }, { dependencies: { a: '1' }, overrides: { b: { c: 'file:x' } } }])
  console.log(need(manifest));
console.log(need({ name: 'secret', scripts: { preinstall: 'x' }, dependencies: { a: '^1.0.0 || 2.x', '@s/b': 'latest', c: 'npm:real@~3.1' }, overrides: { 'd@^2': { '.': '2.1.0' } } }));
// npm itself is a stand-in here: it writes a lock file for what it is asked, and says how it was called.
fs.mkdirSync('bin');
const integrity = (text) => 'sha512-' + crypto.createHash('sha512').update(text).digest('base64');
fs.writeFileSync('bin/npm', '#!' + process.execPath + `
const fs = require('fs');
fs.appendFileSync('${path.resolve('called')}', process.argv.slice(2).join(' ') + '\\n');
if (process.argv.includes('--no-legacy-peer-deps')) { console.error('npm error code ERESOLVE'); process.exit(1); }
const wanted = JSON.parse(fs.readFileSync('package.json')).dependencies, packages = { '': { name: 'app', dependencies: wanted } };
packages['node_modules/a'] = { version: '2.0.0', resolved: 'https://registry.npmjs.org/a/-/a-2.0.0.tgz', integrity: '${integrity('a')}' };
fs.writeFileSync('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages }));
`, { mode: 0o755 });
process.env.PATH = path.resolve('bin') + path.delimiter + process.env.PATH;
const store = path.resolve('store'), folder = path.resolve('packages');
process.chdir(out);
fetchAll(store, folder, '', () => Promise.resolve(Buffer.from('a'))).then(() => {
  process.chdir('..');
  console.log(fs.readFileSync('called', 'utf8').split(store).join('STORE'));
  console.log(run('use', folder), JSON.parse(fs.readFileSync('project/package-lock.json')).packages['node_modules/a'].version);
  const has = (at) => fs.readdirSync(at, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).length;
  console.log(has('home/.npm/_cacache/content-v2'));
});
"#,
    );
    let (refused, taken) = said.split_at(10);
    assert!(refused.iter().all(|line| line == "1 -"), "{refused:?}");
    assert_eq!(
        taken,
        [
            r#"0 {"name":"app","version":"0.0.0","dependencies":{"a":"^1.0.0 || 2.x","@s/b":"latest","c":"npm:real@~3.1"},"overrides":{"d@^2":{".":"2.1.0"}}}"#,
            // What `a` wants of others does not fit together, and npm is asked again without that.
            "install --package-lock-only --ignore-scripts --no-audit --no-fund --prefer-offline --no-legacy-peer-deps --cache STORE/documents",
            "install --package-lock-only --ignore-scripts --no-audit --no-fund --prefer-offline --legacy-peer-deps --cache STORE/documents",
            "",
            "0 2.0.0",
            "1",
        ]
    );
}

/// yarn 1 downloads the parts of a program for all platforms and then leaves out those that are not for
/// this one. It gets an empty package for each of them, and the lock file without their hashes.
#[test]
fn yarn_gets_an_empty_package_for_every_other_platform() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let own = "const own = '@p/w-' + process.platform + '-' + process.arch;\n";
    let said = package_store_script(
        dir.path(),
        &(own.to_owned()
            + r#"const { standIns, emptyPackage } = require('./store.js');
const fs = require('fs'), { spawnSync } = require('child_process');
const block = (name, more) => `"${name}@^1":\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/${name}/-/${name.split('/').pop()}-1.0.0.tgz#${'a'.repeat(40)}"\n  integrity sha512-AA==\n` + (more || '');
const others = ['@p/w-sunos-x64', '@p/w-freebsd-arm64', 'w-aix-ppc64', '@p/w-linux-' + process.arch + '-android'];
const lock = ['# yarn lockfile v1\n\n', block('is-windows'), ...others.map((name) => block(name)), block(own), block('both-sunos-x64'),
  block('w', '  dependencies:\n    is-windows "^1"\n    both-sunos-x64 "^1"\n  optionalDependencies:\n' +
    [...others, own, 'both-sunos-x64'].map((name) => `    "${name}" "^1"\n`).join(''))].join('\n');
const { lock: changed, found } = standIns(lock);
console.log(found.map((one) => one.name.replace(process.arch + '-android', 'this-android') + ' ' + one.version).join(', '));
for (const name of ['is-windows', '@p/w-sunos-x64', own, 'both-sunos-x64']) {
  const at = changed.split(/\n(?=\S)/).find((text) => text.startsWith(`"${name}@`));
  console.log(/integrity/.test(at), /#a+"/.test(at), /resolved "https:[^"]*-1\.0\.0\.tgz/.test(at));
}
fs.writeFileSync('empty.tgz', emptyPackage('@p/w-sunos-x64', '1.0.0'));
console.log(spawnSync('tar', ['-xzOf', 'empty.tgz', 'package/package.json']).stdout.toString());
"#),
    );
    assert_eq!(
        said,
        [
            "@p/w-sunos-x64 1.0.0, @p/w-freebsd-arm64 1.0.0, w-aix-ppc64 1.0.0, @p/w-linux-this-android 1.0.0",
            "true true true",
            "false false true",
            "true true true",
            // Somebody needs it: it is no part that may be left out.
            "true true true",
            r#"{"name":"@p/w-sunos-x64","version":"1.0.0","os":["none"],"cpu":["none"]}"#,
        ]
    );
}

/// The command lines of coding agents, 170 MB each, and tools that only check code are no part of what a
/// verification runs. In a lock file they are for no system afterwards: every package manager then leaves
/// them out by itself. What a project needs stays, and so does the program that they belong to.
#[test]
fn a_lock_file_names_no_system_for_parts_that_no_verification_runs() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let said = package_store_script(
        dir.path(),
        r#"const { lighter, documentOf, forNobody, pnpmStandIns, emptyPackage, npmPackages, pnpmPackages, bunPackages, berryPackages } = require('./store.js');
const system = process.platform, processor = process.arch;
const part = '@biomejs/cli-' + system + '-' + processor, needed = '@oxlint/' + system + '-' + processor, native = '@p/w-' + system + '-' + processor;
const show = (reader, text, unknown) => console.log(reader(text).map((one) => one.url.split('/-/')[0].slice(1).replace(system + '-' + processor, 'here')).join(' ') + (unknown || ''));
const about = (more) => Object.assign({ version: '1.0.0', integrity: 'sha512-AA==', os: [system], cpu: [processor] }, more);
const npm = JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/@biomejs/biome': { version: '1.0.0', integrity: 'sha512-AA==' },
  ['node_modules/' + part]: about({ optional: true }), ['node_modules/' + native]: about({ optional: true }), ['node_modules/' + needed]: about({}) } });
show(npmPackages, npm);
show(npmPackages, lighter('/app/package-lock.json', npm));
console.log(lighter('/app/package-lock.json', '{"lockfileVersion":3,"packages":{}}'));

// Without a lock file, the registry's document says it.
console.log(['/kite', '/@s%2fkite', '/@s/kite', '/kite/1.0.0', '/@s/kite/-/kite-1.0.0.tgz', '/-/ping'].map(documentOf).join(' '));
console.log(forNobody('{"name":"kite","versions":{"1.0.0":{"os":["linux"]},"2.0.0":{}}}'));

const entry = (name, more) => `  '${name}@1.0.0':\n    resolution: {integrity: sha512-AA==}\n    cpu: [${processor}]\n    os: [${system}]\n${more || ''}\n`;
const nine = `lockfileVersion: '9.0'\n\npackages:\n\n${entry(part)}${entry(native)}${entry(needed)}snapshots:\n\n  '${part}@1.0.0':\n    optional: true\n\n  '${native}@1.0.0':\n    optional: true\n\n  '${needed}@1.0.0': {}\n`;
show(pnpmPackages, nine);
show(pnpmPackages, lighter('/app/pnpm-lock.yaml', nine));
const six = `lockfileVersion: '6.0'\n\npackages:\n\n${entry(part, '    optional: true\n').replace(`'${part}`, `/${part}`).replace("0':", '0:')}${entry(needed).replace(`'${needed}`, `/${needed}`).replace("0':", '0:')}`;
show(pnpmPackages, lighter('/app/pnpm-lock.yaml', six));

// What is not for this system is an empty package, with the hash of one, in case pnpm asks for it all the same.
const once = pnpmStandIns(lighter('/app/pnpm-lock.yaml', nine)), twice = pnpmStandIns(once.lock);
console.log(once.found.map((one) => one.url.replace(system + '-' + processor, 'here').replace(system + '-' + processor, 'here') + ' ' + one.version).join(' '), twice.lock === once.lock, twice.found.length);
const hash = require('crypto').createHash('sha512').update(emptyPackage(part, '1.0.0')).digest('base64');
console.log(once.lock.split('sha512-' + hash).length - 1, once.lock.split('sha512-AA==').length - 1);

const line = (name) => `    "${name}": ["${name}@1.0.0", "", { "os": "${system}", "cpu": "${processor}" }, "sha512-AA=="],\n`;
const bun = `{\n  "lockfileVersion": 1,\n  "workspaces": {\n    "": { "name": "a", "dependencies": { "${needed}": "1.0.0", }, },\n  },\n  "packages": {\n${line(part)}${line(native)}${line(needed)}  }\n}\n`;
show(bunPackages, bun);
show(bunPackages, lighter('/app/bun.lock', bun));
const alias = `{ "workspaces": { "": { "dependencies": { "@openai/codex": "1.0.0" } } }, "packages": {\n"a/@openai/codex-here": ["@openai/codex@1.0.0-${system}-${processor}", "", { "os": "${system}" }, "sha512-AA=="],\n} }`;
console.log(/"os": "\w+"/.exec(lighter('/app/bun.lock', alias))[0]);

const berry = [part, native].map((name) => `"${name}@npm:1.0.0":\n  version: 1.0.0\n  resolution: "${name}@npm:1.0.0"\n  conditions: os=${system} & cpu=${processor}\n  languageName: node\n  linkType: hard\n`);
show(berryPackages, '__metadata:\n  version: 8\n\n' + berry.join('\n'));
const changed = lighter('/app/yarn.lock', '__metadata:\n  version: 8\n\n' + berry.join('\n'));
show(berryPackages, changed);
console.log(changed.split('\n').filter((text) => /conditions/.test(text)).map((text) => text.trim().replace(system, 'here').replace(processor, 'this')).join('; '));
"#,
    );
    assert_eq!(
        said,
        [
            "@biomejs/biome @biomejs/cli-here @p/w-here @oxlint/here",
            "@biomejs/biome @p/w-here @oxlint/here",
            r#"{"lockfileVersion":3,"packages":{}}"#,
            "kite @s/kite @s/kite   ",
            r#"{"name":"kite","versions":{"1.0.0":{"os":["none"]},"2.0.0":{"os":["none"]}}}"#,
            "@biomejs/cli-here @p/w-here @oxlint/here",
            "@p/w-here @oxlint/here",
            "@oxlint/here",
            "/@biomejs/cli-here/-/cli-here-1.0.0.tgz 1.0.0 true 1",
            "1 2",
            "@biomejs/cli-here @p/w-here @oxlint/here",
            "@p/w-here @oxlint/here",
            r#""os": "none""#,
            "@biomejs/cli-here @p/w-here",
            "@p/w-here",
            "conditions: os=none & cpu=this; conditions: os=here & cpu=this",
        ]
    );
}

/// Many lock files of npm do not say for which C library a package is, and npm then installs both. In an
/// image with glibc the lock file says it afterwards, for what may be left out and for nothing else.
#[test]
fn npm_leaves_out_the_parts_for_the_other_c_library() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let said = package_store_script(
        dir.path(),
        r#"// Whatever this computer is: the containers have Linux and glibc.
Object.defineProperty(process, 'platform', { value: 'linux' });
process.report.getReport = () => ({ header: { glibcVersionRuntime: '2.36' } });
const { npmPackages, completed } = require('./store.js');
const lock = { lockfileVersion: 3, packages: { '': {} } };
const add = (name, more) => { lock.packages['node_modules/' + name] = Object.assign({ version: '1.0.0', integrity: 'sha512-' + Buffer.alloc(64).toString('base64') }, more); };
add('@p/w-linux-arm64-gnu', { optional: true }); add('@p/w-linux-arm64-musl', { optional: true }); add('@p/w-linuxmusl-arm64', { optional: true });
add('musl-tools'); add('@p/known-musl', { optional: true, libc: ['musl'] });
console.log(npmPackages(JSON.stringify(lock)).map((x) => x.url.split('/-/')[0]).join(' '));
const after = JSON.parse(completed(JSON.stringify(lock), {})).packages;
console.log(Object.keys(after).filter((name) => after[name].libc).map((name) => name.split('node_modules/')[1] + ':' + after[name].libc).join(' '));
delete lock.packages['node_modules/@p/w-linux-arm64-musl']; delete lock.packages['node_modules/@p/w-linuxmusl-arm64'];
console.log(completed(JSON.stringify(lock), {}));
"#,
    );
    assert_eq!(
        said,
        [
            "/@p/w-linux-arm64-gnu /musl-tools",
            "@p/w-linux-arm64-musl:musl @p/w-linuxmusl-arm64:musl @p/known-musl:musl",
            "null",
        ]
    );
}

/// Bun's lock file names its packages by the registry's rules, with commas that JSON does not have.
#[test]
fn the_lock_file_of_bun_names_its_packages() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let said = package_store_script(
        dir.path(),
        r#"const { bunPackages } = require('./store.js');
const lock = `{
  "lockfileVersion": 1,
  "workspaces": { "": { "name": "app", "dependencies": { "a": "^1.0.0", }, }, },
  "packages": {
    "a": ["a@1.2.3", "", { "bin": { "a": "cli.js" } }, "sha512-AA=="],

    "@s/b": ["@s/b@2.0.0-rc.1", "", {}, "sha512-BB=="],
    "a/c": ["c@3.0.0", "https://registry.npmjs.org/c/-/c-3.0.0.tgz", {}, "sha512-CC=="],
    "ours": ["ours@1.0.0", "", { "os": "SYSTEM", "cpu": ["none", "PROCESSOR"] }, "sha512-DD=="],
    "theirs": ["theirs@1.0.0", "", { "os": "no-such-system" }, "sha512-EE=="],
    "private": ["private@1.0.0", "https://npm.corp.example/private.tgz", {}, "sha512-FF=="],
    "member": ["member@workspace:packages/member"],
    "git": ["git@github:a/b#0123", {}, "a-b-0123"],
  },
}`.replace('SYSTEM', process.platform).replace('PROCESSOR', process.arch);
console.log(bunPackages(lock).map((one) => one.url + ' ' + one.integrity).join('\n'));
"#,
    );
    assert_eq!(
        said,
        [
            "/a/-/a-1.2.3.tgz sha512-AA==",
            "/@s/b/-/b-2.0.0-rc.1.tgz sha512-BB==",
            "/c/-/c-3.0.0.tgz sha512-CC==",
            "/ours/-/ours-1.0.0.tgz sha512-DD==",
        ]
    );
}

/// In a workspace the lock file lies in the root, and the package manager that is started in a member
/// reads it there.
#[test]
fn a_member_of_a_workspace_has_the_lock_file_of_its_root() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let said = package_store_script(
        dir.path(),
        r#"const fs = require('fs'), path = require('path'), { spawnSync } = require('child_process');
const script = path.resolve('store.js');
let number = 0;
const ask = (files, folder, ...names) => {
  const root = 'case' + number++;
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), typeof text === 'string' ? text : JSON.stringify(text));
  }
  fs.mkdirSync(path.join(root, folder), { recursive: true });
  const done = spawnSync(process.execPath, [script, 'lock', path.resolve(root, 'out'), ...names], { cwd: path.join(root, folder) });
  const out = path.join(root, 'out');
  console.log(done.status, fs.existsSync(out) ? fs.readdirSync(out).map((name) => fs.readFileSync(path.join(out, name), 'utf8').slice(0, 9)).join(',') : '-');
};
const npm = ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock'];
const root = (workspaces) => ({ 'package.json': { workspaces }, 'package-lock.json': 'root lock' });
ask(root(['packages/*']), 'packages/api', ...npm);
ask(root({ packages: ['./apps/**'] }), 'apps/a/b', ...npm);
ask(root(['server', 'web']), 'server', ...npm);
ask(root(['{apps,libs}/*']), 'libs/x', ...npm);
ask(root(['packages/*', '!examples']), 'examples', ...npm);
ask(root(['packages/*']), 'packages/api/deep', ...npm);
ask({ ...root(['packages/*']), 'packages/api/package-lock.json': 'own lock' }, 'packages/api', ...npm);
ask({ 'package.json': { name: 'no workspace' }, 'package-lock.json': 'root lock' }, 'server', ...npm);
ask({ 'pnpm-workspace.yaml': '# ours\npackages:\n  # apps\n  - \'apps/*\' # all\n  - "libs/one"\ncatalog:\n  x: 1\n', 'pnpm-lock.yaml': 'pnpm lock', 'package.json': '{"name":1}' }, 'libs/one', 'pnpm-lock.yaml', 'package.json');
"#,
    );
    assert_eq!(
        said,
        [
            "0 root lock",
            "0 root lock",
            "0 root lock",
            "0 root lock",
            "1 -",
            "1 -",
            "0 own lock",
            "1 -",
            "0 {\"name\":1,pnpm lock",
        ]
    );
}

/// pnpm names a package in three ways, and in its newest files itself in a document of its own.
#[test]
fn the_lock_files_of_pnpm_name_their_packages() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "store.js", PACKAGE_STORE_JS);
    write(
        dir.path(),
        "new.yaml",
        "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    packageManagerDependencies: {}\n\npackages:\n\n  \
         '@pnpm/exe@11.11.0':\n    resolution: {integrity: sha512-AA==}\n    hasBin: true\n\nsnapshots:\n\n  \
         '@pnpm/exe@11.11.0': {}\n\n---\nlockfileVersion: '9.0'\n\npackages:\n\n  '@scope/name@1.0.0-rc.1':\n    \
         resolution: {integrity: sha512-BB==}\n\n  other@2.0.0:\n    resolution:\n      {\n        \
         integrity: sha512-CC==,\n      }\n\n  elsewhere@1.0.0:\n    resolution: {integrity: sha512-DD==, \
         tarball: https://codeload.example/elsewhere/tar.gz/abc}\n\n  for-windows@1.0.0:\n    resolution: \
         {integrity: sha512-EE==}\n    os: [win32]\n\n  from-git@https://codeload.example/a/b:\n    resolution: \
         {tarball: https://codeload.example/a/b}\n    version: 1.0.0\n\nsnapshots:\n\n  never@9.9.9: {}\n",
    );
    write(
        dir.path(),
        "old.yaml",
        "lockfileVersion: 5.4\n\npackages:\n\n  /@scope/name/1.0.0_peer@2.0.0:\n    resolution: {integrity: \
         sha512-AA==}\n\n  /plain/3.2.1:\n    resolution: {integrity: sha512-BB==}\n\n  \
         /six@6.0.0(peer@1.0.0):\n    resolution: {integrity: sha512-CC==}\n",
    );
    write(
        dir.path(),
        "ask.js",
        "const { pnpmPackages } = require('./store.js');\nfor (const file of ['new.yaml', 'old.yaml'])\n  \
         console.log(pnpmPackages(require('fs').readFileSync(file, 'utf8')).map((x) => x.url + ' ' + x.integrity.slice(7)).join('\\n'));\n",
    );
    let output = Command::new("node")
        .arg("ask.js")
        .current_dir(dir.path())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        said.lines().collect::<Vec<_>>(),
        [
            "/@pnpm/exe/-/exe-11.11.0.tgz AA==",
            "/@scope/name/-/name-1.0.0-rc.1.tgz BB==",
            "/other/-/other-2.0.0.tgz CC==",
            // Not on the registry: no address there, so nobody asks for it.
            "null DD==",
            "/@scope/name/-/name-1.0.0.tgz AA==",
            "/plain/-/plain-3.2.1.tgz BB==",
            "/six/-/six-6.0.0.tgz CC==",
        ],
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// pnpm itself is a download of every project of pnpm: its version stands in the manifest and its
/// hash on the registry, so it comes from the store too, and the server gives it by its address.
#[test]
fn pnpm_itself_is_fetched_once() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "store.js", PACKAGE_STORE_JS);
    write(
        dir.path(),
        "ask.js",
        r#"const { fetchAll, serveAll } = require('./store.js');
const crypto = require('crypto'), fs = require('fs'), http = require('http');
const asked = [];
const get = (url) => { asked.push(url); return Promise.resolve(Buffer.from('pnpm')); };
const ask = (url) => { asked.push(url); return Promise.resolve(JSON.stringify({ dist: { tarball: 'https://registry.npmjs.org/pnpm/-/pnpm-9.1.0.tgz', integrity: 'sha512-' + crypto.createHash('sha512').update('pnpm').digest('base64') } })); };
const read = (url) => new Promise((ok) => http.get(url, (r) => { let t = ''; r.on('data', (c) => { t += c; }); r.on('end', () => ok(t)); }));
fs.writeFileSync('package.json', JSON.stringify({ packageManager: 'pnpm@9.1.0+sha512.0123' }));
(async () => {
  await fetchAll('store', 'none', '', get, ask);
  console.log(asked.splice(0).join(' '), fs.existsSync('none/more.json'));
  fs.writeFileSync('pnpm-lock.yaml', 'packages: {}\n');
  for (const folder of ['a', 'b']) { await fetchAll('store', folder, '', get, ask); console.log(asked.splice(0).join(' ')); }
  await serveAll('b', 'address', 'http://127.0.0.1:9');
  console.log(await read(fs.readFileSync('address', 'utf8') + '/pnpm/-/pnpm-9.1.0.tgz'));
  process.exit(0);
})();
"#,
    );
    let output = Command::new("node")
        .arg("ask.js")
        .current_dir(dir.path())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        said.lines()
            .filter(|line| !line.starts_with("jss-store"))
            .collect::<Vec<_>>(),
        [
            // No project of pnpm, no question.
            " false",
            "/pnpm/9.1.0 /pnpm/-/pnpm-9.1.0.tgz",
            "/pnpm/9.1.0",
            "pnpm",
        ],
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A program that the build installs by name comes with its parts for this computer and no others.
#[test]
fn a_program_is_fetched_with_its_parts_for_this_computer() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "store.js", PACKAGE_STORE_JS);
    write(
        dir.path(),
        "ask.js",
        r#"const { fetchAll } = require('./store.js');
const crypto = require('crypto'), fs = require('fs');
const arm = process.arch === 'arm64';
const part = (system, processor) => '@oven/bun-' + system + '-' + processor;
const ours = part(process.platform, arm ? 'aarch64' : process.arch);
const parts = {};
for (const name of [ours, part('windows', process.arch), part(process.platform, arm ? 'x64' : 'arm64')]) parts[name] = '1.4.4';
const asked = [], fetched = [];
const get = (url) => { fetched.push(url); return Promise.resolve(Buffer.from(url)); };
const ask = (url) => {
  asked.push(url);
  const name = decodeURIComponent(url).split('/').slice(1, -1).join('/');
  const file = '/' + name + '/-/' + name.split('/').pop() + '-1.4.4.tgz';
  const integrity = 'sha512-' + crypto.createHash('sha512').update(file).digest('base64');
  return Promise.resolve(JSON.stringify({ dist: { tarball: 'https://registry.npmjs.org' + file, integrity }, optionalDependencies: name === 'bun' ? parts : {} }));
};
fetchAll('store', 'folder', 'bun@1.4.4', get, ask).then(() => {
  console.log(asked.join(' ').replace(ours.replace('/', '%2f'), 'OURS'));
  console.log(fetched.length, JSON.parse(fs.readFileSync('folder/more.json', 'utf8')).length);
  asked.length = 0;
  // A range is a word of the project: the registry is asked for the newest version instead.
  return fetchAll('store', 'other', 'bun@^1.0 || x', get, ask);
}).then(() => console.log(asked[0]));
"#,
    );
    let output = Command::new("node")
        .arg("ask.js")
        .current_dir(dir.path())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        said.lines()
            .filter(|line| !line.starts_with("jss-store"))
            .collect::<Vec<_>>(),
        ["/bun/1.4.4 /OURS/1.4.4", "2 2", "/bun/latest"],
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The server that stands in for the registry gives what the folder has under the hash of the lock
/// file, and asks the registry for everything else.
#[test]
fn a_registry_of_ours_gives_only_what_the_lock_file_names() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "store.js", PACKAGE_STORE_JS);
    write(
        dir.path(),
        "ask.js",
        r#"const { serveAll } = require('./store.js');
const crypto = require('crypto'), fs = require('fs'), http = require('http'), path = require('path');
const hash = (text) => crypto.createHash('sha512').update(text);
const put = (name, text) => {
  const hex = hash(name).digest('hex');
  const file = path.join('folder/_cacache/content-v2/sha512', hex.slice(0, 2), hex.slice(2, 4), hex.slice(4));
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
};
put('good', 'good'); put('changed', 'something else');
fs.writeFileSync('pnpm-lock.yaml', 'packages:\n\n' + ['good', 'changed', 'absent'].map((name) =>
  "  '@s/" + name + "@1.0.0':\n    resolution: {integrity: sha512-" + hash(name).digest('base64') + '}\n').join('\n'));
fs.writeFileSync('package-lock.json', '{"packages":{}}');
const get = (url) => new Promise((ok) => http.get(url, (r) => { let t = ''; r.on('data', (c) => { t += c; }); r.on('end', () => ok(r.statusCode + ' ' + t)); }));
const real = http.createServer((q, r) => r.end('registry ' + q.url)).listen(0, '127.0.0.1', async () => {
  const server = await serveAll('folder', 'address', 'http://127.0.0.1:' + real.address().port);
  const at = fs.readFileSync('address', 'utf8');
  for (const url of ['@s/good/-/good-1.0.0.tgz', '@s%2fgood/-/good-1.0.0.tgz', '@s/changed/-/changed-1.0.0.tgz', '@s/absent/-/absent-1.0.0.tgz', '@s%2fgood'])
    console.log(await get(at + url));
  server.close(); real.close(); process.exit(0);
});
"#,
    );
    let output = Command::new("node")
        .arg("ask.js")
        .current_dir(dir.path())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        said.lines().collect::<Vec<_>>(),
        [
            "200 good",
            "200 good",
            "200 registry /@s/changed/-/changed-1.0.0.tgz",
            "200 registry /@s/absent/-/absent-1.0.0.tgz",
            "200 registry /@s%2fgood",
        ],
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// For an install of a part of what the lock file names, only the program is downloaded: the rest is
/// taken where the store has it, and left to the package manager.
#[test]
fn an_install_of_a_part_takes_what_the_store_has_and_downloads_the_program_only() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "store.js", PACKAGE_STORE_JS);
    write(
        dir.path(),
        "ask.js",
        r#"const { fetchAll } = require('./store.js');
const crypto = require('crypto'), fs = require('fs');
const integrity = (text) => 'sha512-' + crypto.createHash('sha512').update(text).digest('base64');
const lock = (names) => {
  const packages = {};
  for (const name of names) packages['node_modules/' + name] = { version: '1.0.0', integrity: integrity(name) };
  fs.writeFileSync('package-lock.json', JSON.stringify({ packages }));
};
const files = (dir) => fs.readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).length;
const asked = [];
const get = (url) => { asked.push(url.split('/')[1]); return Promise.resolve(Buffer.from(url.split('/')[1])); };
const ask = () => Promise.resolve(JSON.stringify({ dist: { tarball: 'https://registry.npmjs.org/bun/-/bun-1.4.4.tgz', integrity: integrity('bun') } }));
lock(['one']);
fetchAll('store', 'first', '', get, ask).then(() => {
  asked.length = 0; lock(['one', 'two']);
  return fetchAll('store', 'part', 'bun@1.4.4', get, ask, true);
}).then(() => console.log(asked.join(' '), files('part/_cacache')));
"#,
    );
    let output = Command::new("node")
        .arg("ask.js")
        .current_dir(dir.path())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        said.lines().last(),
        Some("bun 2"),
        "{said}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// What is downloaded once is installed, also when the store cannot be written; and what the store
/// has is not downloaded.
#[test]
fn a_store_that_cannot_be_written_costs_no_second_download() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "store.js", PACKAGE_STORE_JS);
    write(
        dir.path(),
        "ask.js",
        r#"const { fetchAll } = require('./store.js');
const crypto = require('crypto'), fs = require('fs');
const lock = { packages: {} };
const integrity = (text) => 'sha512-' + crypto.createHash('sha512').update(text).digest('base64');
for (const name of ['one', 'two']) lock.packages['node_modules/' + name] = { version: '1.0.0', integrity: integrity(name) };
fs.writeFileSync('package-lock.json', JSON.stringify(lock));
const files = (dir) => fs.existsSync(dir) ? fs.readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).length : 0;
const asked = [];
const get = (url) => { asked.push(url); return Promise.resolve(Buffer.from(url.split('/')[1])); };
const run = (store, folder) => fetchAll(store, folder, '', get).then(() => console.log(asked.splice(0).length, files(store + '/_cacache'), files(folder + '/_cacache')));
fs.mkdirSync('closed'); fs.writeFileSync('closed/tmp', 'no folder');
run('open', 'a').then(() => run('open', 'b')).then(() => run('closed', 'c'));
"#,
    );
    let output = Command::new("node")
        .arg("ask.js")
        .current_dir(dir.path())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    let counts: Vec<&str> = said
        .lines()
        .filter(|l| !l.starts_with("jss-store"))
        .collect();
    // Downloads, files in the store, files for the install.
    assert_eq!(
        counts,
        ["2 2 2", "0 2 2", "2 0 2"],
        "{said}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(said.contains(r#""unkept":2"#), "{said}");
}

#[test]
fn a_lock_file_only_names_packages_of_the_registry() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "store.js", PACKAGE_STORE_JS);
    write(
        dir.path(),
        "ask.js",
        r#"const { npmPackages, yarnPackages } = require('./store.js');
const lock = { packages: {} };
[
  'https://registry.npmjs.org/@scope/name/-/name-1.0.0.tgz',
  'https://mirror.example/npm/@scope/name/-/name-1.0.0.tgz',
  'https://registry.yarnpkg.com/plain/-/plain-2.0.0.tgz#0123',
  'git+ssh://git@github.com/a/b.git#abc',
  'file:../../etc/passwd',
  'https://evil.example/x.tgz',
].forEach((resolved, i) => { lock.packages['node_modules/p' + i] = { version: '1.0.0', resolved }; });
lock.packages['node_modules/win'] = { version: '1.0.0', os: ['no-such-system'] };
console.log(npmPackages(JSON.stringify(lock)).map((x) => x.url).join('\n'));
console.log(yarnPackages('"@s/n@^1":\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/@s/n/-/n-1.0.0.tgz#' + 'a'.repeat(40) + '"\n').map((x) => x.url + ' ' + x.integrity.slice(0, 5)).join('\n'));
"#,
    );
    let output = Command::new("node")
        .arg("ask.js")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .collect::<Vec<_>>(),
        [
            "/@scope/name/-/name-1.0.0.tgz",
            "/@scope/name/-/name-1.0.0.tgz",
            "/plain/-/plain-2.0.0.tgz",
            "",
            "",
            "",
            "/@s/n/-/n-1.0.0.tgz sha1-",
        ],
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A project may say that only pnpm runs its scripts. npm runs them all the same, but pnpm must not read
/// that setting while it installs: it would fetch the parts for every platform.
#[test]
fn npm_runs_the_scripts_of_a_project_that_wants_another_manager() {
    for (pm, install) in [
        (PackageManager::Pnpm, "pnpm install"),
        (PackageManager::Npm, "npm ci"),
    ] {
        let text = dockerfile_from(
            None,
            "node:22-slim",
            "/app",
            "/app",
            r#"["npm","run","start"]"#,
            3000,
            pm,
            Some("build"),
            false,
            None,
            &[
                ("MONGO_URL".to_owned(), "mongodb://mongo/x".to_owned()),
                ("npm_config_force".to_owned(), "true".to_owned()),
            ],
            PackageStore::Shared,
            &[],
        );
        let app = text.rsplit("FROM ").next().unwrap();
        let before = text.split("FROM ").nth(2).unwrap();
        let force = "ENV npm_config_force=\"true\"\n";
        let (install, build) = (app.find(install).unwrap(), app.find("run build").unwrap());
        assert_eq!(before.contains(force), pm == PackageManager::Npm, "{text}");
        let late = app.find(force);
        assert_eq!(late.is_some(), pm == PackageManager::Pnpm, "{text}");
        assert!(late.is_none_or(|at| install < at && at < build), "{text}");
        assert!(before.contains("ENV MONGO_URL="), "{text}");
    }
}

/// An app of a workspace: installed at its root, by the manager of the lock file, and the packages that
/// it needs are built before the app.
#[test]
fn an_app_of_a_workspace_is_installed_from_the_root() {
    let install = "corepack enable && pnpm install --filter 'api...'".to_owned();
    let below = "(cd './libs/one' && pnpm run build); true".to_owned();
    let text = dockerfile_from(
        Some((install, Some(below))),
        "node:22-slim",
        "/app",
        "/app/apps/api",
        r#"["node","server.js"]"#,
        3000,
        PackageManager::Pnpm,
        Some("build"),
        false,
        None,
        &[],
        PackageStore::Shared,
        &[],
    );
    let app = text.rsplit("FROM ").next().unwrap();
    let order = [
        "WORKDIR /app\nRUN --mount=type=bind,from=jss-packages",
        "node /jss-store.js serve",
        "pnpm install --filter 'api...'",
        "WORKDIR /app/apps/api\n",
        "RUN cd /app && (cd './libs/one' && pnpm run build); true\n",
        "RUN pnpm run build",
        "CMD [\"node\",\"server.js\"]",
    ];
    let places: Vec<usize> = (order.iter())
        .map(|line| app.find(line).unwrap_or_else(|| panic!("{line} in {app}")))
        .collect();
    assert!(places.is_sorted(), "{places:?}");
    assert!(!text.contains("npm ci"));
}

#[test]
fn only_a_stage_without_the_project_can_write_to_the_package_store() {
    let text = |packages, pm| {
        dockerfile(
            "node:22-slim",
            "/app/web",
            "/app/web",
            &Canary::new("tok".to_owned()),
            r#"["node","server.js"]"#,
            3000,
            pm,
            None,
            true,
            Some("1.4.4"),
            &[("NODE_OPTIONS".to_owned(), "--require /app/x.js".to_owned())],
            packages,
        )
    };
    let shared = text(PackageStore::Shared, PackageManager::Npm);
    let stages: Vec<&str> = shared.split("FROM ").collect();
    let [_, tools, project, packages, app] = stages.as_slice() else {
        panic!("{shared}");
    };
    assert!(tools.starts_with("node:22-slim AS jss-tools\n"));
    assert!(!tools.contains("COPY") && !tools.contains("NODE_OPTIONS"));
    assert!(project.contains("COPY . /app") && project.contains("NODE_OPTIONS"));
    assert!(!project.contains("--mount"), "{project}");
    // Nothing large that no verification uses, and the headers of the image for native addons. These
    // lines come after the tools, or every layer below would be new, and before the project's files.
    for line in ["ENV ELECTRON_SKIP_BINARY_DOWNLOAD=1", "/node-gyp/"] {
        assert!(!tools.contains(line), "{line}");
        assert!(project.find(line).unwrap() < project.find("COPY . /app").unwrap());
    }
    // The project says which Bun it wants: not a word for the stage that the writer starts from. It is
    // fetched with the packages and installed from there, before anything that may need it.
    assert!(!tools.contains("bun@") && !project.contains("bun@"));
    assert!(packages.contains("/jss-packages 'bun@1.4.4'\n"));
    assert!(
        app.find("use /jss-packages program; npm install --global 'bun@1.4.4'")
            .unwrap()
            < app.find("npm ci").unwrap()
    );
    // An addon in C++ is compiled on all processors. A lock file is only made where there is none.
    assert!(app.find("export JOBS=max").unwrap() < app.find("npm ci").unwrap());
    assert!(
        project.contains(
            "yarn.lock || node /jss-store.js need /jss-lock || { npm install --package-lock-only"
        ) && project.contains("yarn.lock; }; true\n")
    );
    // The writer: from the stage without the project, with nothing but the lock file.
    assert!(packages.starts_with("jss-tools AS jss-packages\n"));
    assert_eq!(packages.matches("COPY").count(), 1);
    assert!(packages.contains("COPY --from=jss-project /jss-lock /jss-lock"));
    assert!(
        packages.contains("type=cache,id=spector-npm,target=/spector-packages,sharing=shared ")
    );
    assert!(packages.contains("node /jss-store.js fetch /spector-packages /jss-packages"));
    assert!(!packages.contains("npm "));
    // The install, with the scripts of strangers, reads what the writer left for it. It does not
    // mount the store: a build that has it read-only makes it so for every other build.
    assert!(app.starts_with("jss-project\n") && app.contains("npm ci"));
    // What npm copies for itself stays in memory: nobody needs it in the image.
    assert_eq!(app.matches("--mount").count(), 2);
    assert!(app.contains(
        "--mount=type=bind,from=jss-packages,source=/jss-packages,target=/jss-packages \
         --mount=type=tmpfs,target=/root/.npm "
    ));
    let yarn = text(PackageStore::Shared, PackageManager::Yarn);
    for folder in ["/usr/local/share/.cache", "/tmp/jss-yarn-mirror"] {
        assert!(
            yarn.contains(&format!("--mount=type=tmpfs,target={folder} ")),
            "{yarn}"
        );
    }
    assert!(
        app.find("node /jss-store.js use /jss-packages").unwrap() < app.find("npm ci").unwrap()
    );
    assert!(!app.contains("type=cache") && !app.contains("spector-npm"));
    // pnpm gets the same packages, from a server that stands in for the registry while it installs.
    let shared = text(PackageStore::Shared, PackageManager::Pnpm);
    let app = shared.rsplit("FROM ").next().unwrap();
    assert!(
        shared.contains(
            "RUN mkdir -p /jss-lock; node /jss-store.js lock /jss-lock pnpm-lock.yaml package.json; true\n"
        )
    );
    assert!(app.contains("node /jss-store.js serve /jss-packages ") && !app.contains("type=cache"));
    assert!(app.find("npm_config_registry").unwrap() < app.find("pnpm install").unwrap());
    // Bun too, after it was installed itself; npm stays for a project that Bun cannot install.
    let shared = text(PackageStore::Shared, PackageManager::Bun);
    let app = shared.rsplit("FROM ").next().unwrap();
    assert!(shared.contains("node /jss-store.js lock /jss-lock bun.lock; true\n"));
    let order = [
        "use /jss-packages program; npm install --global 'bun@1.4.4'",
        "node /jss-store.js serve /jss-packages ",
        "BUN_CONFIG_REGISTRY=$address",
        "bun install --frozen-lockfile || bun install || {",
        "npm ci",
    ];
    let places: Vec<usize> = order.iter().map(|line| app.find(line).unwrap()).collect();
    assert!(places.is_sorted(), "{places:?}");
    assert!(
        !shared[..shared.find("FROM jss-tools AS jss-packages").unwrap()].contains("workspace:")
    );
    for pm in [PackageManager::Npm, PackageManager::Pnpm] {
        let plain = text(PackageStore::Off, pm);
        assert!(!plain.contains("--mount") && plain.matches("FROM ").count() == 1);
        // The layers that all projects share come before the first line that differs.
        let copy = plain.find("COPY . /app").unwrap();
        for shared in ["/jss-driver.js", "/jss-store.js", "python3 make g++"] {
            assert!(plain.find(shared).unwrap() < copy, "{shared}");
        }
        assert!(plain.rfind("base64 -d").unwrap() < copy);
        // Nothing that changes with a version of the verifier stands before the large download.
        assert!(plain.find("python3 make g++").unwrap() < plain.find("base64 -d").unwrap());
        assert!(plain.find("NODE_EXTRA_CA_CERTS").unwrap() > plain.find(" install").unwrap());
    }
}

/// With the stock of the computer there is one stage. What fetches does it beside the stock, and what
/// does not has no network.
#[test]
fn every_step_that_fetches_asks_the_stock() {
    let text = |pm| {
        dockerfile(
            "node:22-slim",
            "/app",
            "/app/web",
            &Canary::new("tok".to_owned()),
            r#"["node","server.js"]"#,
            3000,
            pm,
            Some("build"),
            true,
            Some("1.4.4"),
            &[],
            PackageStore::Stock,
        )
    };
    let npm = text(PackageManager::Npm);
    assert_eq!(npm.matches("FROM ").count(), 1);
    let beside = "RUN --mount=type=ssh,id=jss-stock ";
    let order = [
        "> /jss-store.js\n".to_owned(),
        format!("{beside}node /jss-store.js with sh -c '(command -v curl"),
        format!("{beside}node /jss-store.js with sh -c 'apt-get update && apt-get install -y"),
        "> /jss-driver.js && \\\necho ".to_owned(),
        "ENV ELECTRON_SKIP_BINARY_DOWNLOAD=1".to_owned(),
        format!("{beside}node /jss-store.js with sh -c 'npm install --global '"),
        "COPY . /app".to_owned(),
        format!(
            "{beside}--mount=type=tmpfs,target=/root/.npm node /jss-store.js with sh -c 'export JOBS=max; npm ci"
        ),
        "RUN --network=none for example in .env.example".to_owned(),
        format!("{beside}node /jss-store.js with sh -c 'npm run build"),
        "ENV NODE_EXTRA_CA_CERTS=/jss-marker.crt".to_owned(),
    ];
    let places: Vec<usize> = order
        .iter()
        .map(|line| npm.find(line).unwrap_or_else(|| panic!("{line} in {npm}")))
        .collect();
    assert!(places.is_sorted(), "{places:?}");
    for line in npm.lines().filter(|line| line.starts_with("RUN")) {
        assert!(
            line.starts_with(beside) || line.starts_with("RUN --network=none "),
            "{line}"
        );
    }
    assert!(!npm.contains("spector-npm") && !npm.contains("/jss-packages"));
    // The files of the verifier are a few layers, each a word that a shell takes, in lines that Docker
    // reads.
    let steps = npm.replace("\\\n", "");
    let files: Vec<_> = steps
        .lines()
        .filter(|line| line.contains("base64 -d"))
        .collect();
    assert!(files.len() < 6 && files.iter().all(|line| line.len() < 128 * 1024));
    assert!(npm.lines().all(|line| line.len() < 65_535));
    let yarn = text(PackageManager::Yarn);
    assert!(yarn.contains("target=/usr/local/share/.cache node /jss-store.js with sh -c '"));
    for pm in [PackageManager::Pnpm, PackageManager::Bun] {
        assert!(!text(pm).contains("jss-store.js serve"));
    }
    let tool = PackageStore::Stock.program_line("tsx", "/jss-programs");
    assert_eq!(
        tool,
        format!(
            "{beside}node /jss-store.js with sh -c 'npm install --global --prefix /jss-programs --no-audit --no-fund tsx'"
        )
    );
}

/// The door in an image, with a stock in its own words behind it: a request gets the file in as many
/// parts as the stock gives it, what the stock does not give is fetched as without it, and lock files
/// lead to the door.
#[test]
fn a_command_beside_the_stock_gets_everything_at_the_door() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let said = package_store_script(
        dir.path(),
        r#"
const http = require('http'), net = require('net'), fs = require('fs'), path = require('path');
const { spawn } = require('child_process');
const string = (b) => { const h = Buffer.alloc(4); h.writeUInt32BE(b.length); return Buffer.concat([h, b]); };
const asked = [];
const files = {
  'https://registry.npmjs.org/kite/-/kite-1.0.0.tgz': Buffer.from('x'.repeat(2500)),
  'https://registry.npmjs.org/kite': Buffer.from('{"name":"kite"}'),
  'https://deb.debian.org/debian/pool/a.deb': Buffer.from('deb'),
  'https://binaries.prisma.sh/all_commits/a/b': Buffer.from('engine'),
};
let late = 1;
const stock = net.createServer((line) => {
  let all = Buffer.alloc(0);
  line.on('error', () => {});
  line.on('data', (part) => {
    all = Buffer.concat([all, part]);
    while (all.length >= 4 && all.length >= 4 + all.readUInt32BE(0)) {
      const message = all.subarray(4, 4 + all.readUInt32BE(0));
      all = all.subarray(4 + message.length);
      if (message[0] !== 13) throw new Error('kind ' + message[0]);
      const key = message.readUInt32BE(1);
      if (message.subarray(9, 9 + message.readUInt32BE(5)).toString() !== 'jss') throw new Error('key');
      const question = JSON.parse(message.subarray(9 + key, 9 + key + message.readUInt32BE(5 + key)).toString());
      let told = { status: 200 }, contents = Buffer.alloc(0);
      if (question.url !== 'status') {
        asked.push(question.url.replace(/^https?:\/\//, '') + ' ' + question.from);
        const file = files[question.url.replace(/^http:/, 'https:')];
        if (/slow/.test(question.url) && late-- > 0) told = { status: 0 };
        else if (/slow/.test(question.url)) { told = { status: 200, type: 'text/plain', total: null, end: true, of: 0 }; contents = Buffer.from('slow'); }
        else if (/gone/.test(question.url)) told = { status: 404 };
        else if (!file) told = { status: 403 };
        else {
          contents = file.subarray(question.from, question.from + 1000);
          told = { status: 200, type: 'a/b', total: file.length, end: question.from + contents.length === file.length, of: 0 };
        }
      }
      const body = string(Buffer.concat([Buffer.from(JSON.stringify(told) + '\n'), contents]));
      line.write(string(Buffer.concat([Buffer.from([14]), string(Buffer.concat([string(Buffer.from('jss')), body]))])));
    }
  });
});
const child = `
const http = require('http');
const get = (options) => new Promise((ok) => { const r = http.request(options, (a) => { let n = 0, t = ''; a.on('data', (d) => { n += d.length; t += d; }); a.on('end', () => ok([a.statusCode, n, t.slice(0, 20)].join(' '))); }); r.on('error', (e) => ok(e.code)); r.end(); });
const door = new URL(process.env.npm_config_registry);
const at = (path, method) => get({ host: door.hostname, port: door.port, path: path, method: method });
(async () => {
  console.log('empty', (await at('/w-sunos-x64/-/w-sunos-x64-1.0.0.tgz')).slice(0, 5));
  for (const path of ['//////kite', '/kite', '/slow', '/gone', '/kite/-/kite-1.0.0.tgz'].concat(
    'http://deb.debian.org/debian/pool/a.deb', new URL(process.env.PRISMA_ENGINES_MIRROR).pathname + '/all_commits/a/b', 'http://127.0.0.1:' + process.env.OTHER + '/own')) console.log(path.slice(0, 45).replace(process.env.OTHER, 'N'), await at(path));
  console.log('head', (await at('/kite', 'HEAD')).trim(), process.env.COREPACK_NPM_REGISTRY === process.env.npm_config_registry.slice(0, -1));
  process.exit(3);
})();`;
fs.mkdirSync('app/web/node_modules', { recursive: true });
fs.writeFileSync('app/yarn.lock', '# yarn lockfile v1\n\nkite@^1:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/kite/-/kite-1.0.0.tgz#' + 'a'.repeat(40) + '"\n  optionalDependencies:\n    w-sunos-x64 "^1"\n\nw-sunos-x64@^1:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/w-sunos-x64/-/w-sunos-x64-1.0.0.tgz#' + 'b'.repeat(40) + '"\n');
fs.writeFileSync('app/web/package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/kite': { version: '1.0.0', resolved: 'https://registry.npm.taobao.org/kite/-/kite-1.0.0.tgz' } } }));
fs.writeFileSync('app/web/node_modules/.modules.yaml', 'registries: http://127.0.0.1:4873/');
const other = http.createServer((q, a) => a.end('own')).listen(0, '127.0.0.1', () => {
  const socket = path.join(process.cwd(), 's');
  stock.listen(socket, () => {
    const run = spawn(process.execPath, ['-e', "require('./store.js').withDoor([process.execPath, '-e', process.env.CHILD], 'app')"],
      { env: Object.assign({}, process.env, { SSH_AUTH_SOCK: socket, CHILD: child, OTHER: String(other.address().port) }) });
    let out = '';
    run.stdout.on('data', (d) => { out += d; });
    run.stderr.on('data', (d) => { out += d; });
    run.on('close', (code) => {
      console.log(out.trim());
      console.log('code ' + code);
      console.log(asked.filter((one) => /kite-|slow/.test(one)).join(', '));
      console.log(/127\.0\.0\.1:4873\/kite\/-\/kite-1/.test(fs.readFileSync('app/yarn.lock', 'utf8')), !/bbbb/.test(fs.readFileSync('app/yarn.lock', 'utf8')));
      console.log(fs.readFileSync('app/web/package-lock.json', 'utf8').includes('https://registry.npmjs.org/kite/-/'), fs.readFileSync('app/web/node_modules/.modules.yaml', 'utf8'));
      const without = spawn(process.execPath, ['-e', "require('./store.js').withDoor([process.execPath, '-e', 'console.log(!process.env.npm_config_registry)'], null)"],
        { env: Object.assign({}, process.env, { SSH_AUTH_SOCK: socket + 'x', npm_config_registry: '' }), stdio: ['ignore', 'inherit', 'ignore'] });
      without.on('close', (code) => { console.log('without ' + code); process.exit(0); });
    });
  });
});
"#,
    );
    assert_eq!(
        said,
        [
            // A part for another platform, which yarn 1 would look into.
            "empty 200 1",
            r#"//////kite 200 15 {"name":"kite"}"#,
            r#"/kite 200 15 {"name":"kite"}"#,
            "/slow 200 4 slow",
            r#"/gone 404 21 {"error":"Not found""#,
            "/kite/-/kite-1.0.0.tgz 200 2500 xxxxxxxxxxxxxxxxxxxx",
            // apt asks it as a proxy, and a proxy also has what the stock refuses.
            "http://deb.debian.org/debian/pool/a.deb 200 3 deb",
            "/_/binaries.prisma.sh/all_commits/a/b 200 6 engine",
            "http://127.0.0.1:N/own 200 3 own",
            "head 200 0 true",
            "code 3",
            "registry.npmjs.org/slow 0, registry.npmjs.org/slow 0, \
             registry.npmjs.org/kite/-/kite-1.0.0.tgz 0, \
             registry.npmjs.org/kite/-/kite-1.0.0.tgz 1000, \
             registry.npmjs.org/kite/-/kite-1.0.0.tgz 2000",
            "true true",
            "true registries: https://registry.npmjs.org/",
            // Without anybody there the command runs as if nothing had been asked for.
            "true",
            "without 0",
        ],
        "{said:?}"
    );
}

/// The settings of a project count more for its package manager than the environment that leads to the
/// stock. They lead there as well while the command runs, and are the project's own again afterwards.
#[test]
fn settings_of_a_project_that_name_the_registry_lead_to_the_door_for_a_while() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let said = package_store_script(
        dir.path(),
        r#"
const fs = require('fs');
fs.mkdirSync('app/web/node_modules/kite', { recursive: true });
const files = {
  'app/pnpm-workspace.yaml': 'packages: [web]\nregistries:\n  default: https://registry.npmjs.org/\n  "@kite": https://npm.kite.example/\n',
  'app/.npmrc': '@kite:registry=https://registry.npmjs.org\n//registry.npmjs.org/:_authToken=x\nregistry=https://registry.npmjs.org.kite.example/\n',
  'app/web/.yarnrc.yml': 'npmScopes:\n  kite:\n    npmRegistryServer: "https://registry.yarnpkg.com"\n',
  'app/web/bunfig.toml': '[install]\nregistry = "https://npm.kite.example/"\n',
  'app/web/node_modules/kite/.npmrc': 'registry=https://registry.npmjs.org/\n',
};
for (const [file, text] of Object.entries(files)) fs.writeFileSync(file, text);
const now = () => { for (const file of Object.keys(files)) console.log(JSON.stringify(fs.readFileSync(file, 'utf8')).slice(1, -1)); };
const back = require('./store.js').leadSettings('app');
now();
fs.appendFileSync('app/.npmrc', 'lockfile=true\n');
back();
console.log(Object.entries(files).map(([file, text]) => fs.readFileSync(file, 'utf8') === text).join(' '));
console.log(fs.readFileSync('app/.npmrc', 'utf8') === files['app/.npmrc'] + 'lockfile=true\n');
require('./store.js').leadSettings(null)();
"#,
    );
    assert_eq!(
        said,
        [
            r#"packages: [web]\nregistries:\n  default: http://127.0.0.1:4873/\n  \"@kite\": https://npm.kite.example/\n"#,
            r"@kite:registry=http://127.0.0.1:4873\n//registry.npmjs.org/:_authToken=x\nregistry=https://registry.npmjs.org.kite.example/\n",
            r#"npmScopes:\n  kite:\n    npmRegistryServer: \"http://127.0.0.1:4873\"\n"#,
            r#"[install]\nregistry = \"https://npm.kite.example/\"\n"#,
            r"registry=https://registry.npmjs.org/\n",
            "true false true true true",
            "true",
        ],
        "{said:?}"
    );
}

/// Cloudflare's runtime is 40 MB for each version and starts no app here. A small package stands in for
/// it, whose hash the lock file gets; the parts for other platforms stay as they are.
#[test]
fn a_small_package_stands_in_for_a_runtime_that_starts_no_app() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let said = package_store_script(
        dir.path(),
        r#"
const store = require('./store.js'), fs = require('fs'), zlib = require('zlib');
const cpu = process.arch === 'arm64' ? 'arm64' : '64', here = process.platform === 'darwin' ? 'darwin' : 'linux';
const part = '@cloudflare/workerd-' + here + '-' + cpu, other = '@cloudflare/workerd-windows-64';
const small = store.emptyPackage(part, '1.2.3'), hash = 'sha512-' + require('crypto').createHash('sha512').update(small).digest('base64');
fs.mkdirSync('npm'); fs.mkdirSync('pnpm'); fs.mkdirSync('bun'); fs.mkdirSync('yarn');
const entry = (name, os) => ({ version: '1.2.3', resolved: 'https://registry.npmjs.org/' + name + '/-/' + name.split('/')[1] + '-1.2.3.tgz', integrity: 'sha512-old', optional: true, os: [os] });
const packages = { ['node_modules/' + part]: entry(part, here), ['node_modules/' + other]: entry(other, 'win32') };
fs.writeFileSync('npm/package-lock.json', JSON.stringify({ lockfileVersion: 2, packages: packages, dependencies: { [part]: entry(part, here) } }));
fs.writeFileSync('pnpm/pnpm-lock.yaml', "packages:\n\n  '" + part + "@1.2.3':\n    resolution: {integrity: sha512-old}\n    os: [" + here + "]\n\nsnapshots:\n\n  '" + part + "@1.2.3':\n    optional: true\n");
fs.writeFileSync('bun/bun.lock', '{ "packages": {\n    "' + part + '": ["' + part + '@1.2.3", "", { "os": "' + here + '" }, "sha512-old"],\n    "' + other + '": ["' + other + '@1.2.3", "", { "os": "win32" }, "sha512-old"],\n} }\n');
fs.writeFileSync('yarn/yarn.lock', 'workerd@^1:\n  version "1.2.3"\n  optionalDependencies:\n    "' + part + '" "1.2.3"\n\n"' + part + '@1.2.3":\n  version "1.2.3"\n  resolved "https://registry.yarnpkg.com/' + part + '/-/' + part.split('/')[1] + '-1.2.3.tgz#' + 'a'.repeat(40) + '"\n  integrity sha512-old\n');
for (const [folder, file] of [['npm', 'package-lock.json'], ['pnpm', 'pnpm-lock.yaml'], ['bun', 'bun.lock'], ['yarn', 'yarn.lock']]) {
  const answered = Array.from(store.leadLocks(folder).keys()).filter((url) => url.includes(part)).length;
  const text = fs.readFileSync(folder + '/' + file, 'utf8');
  console.log(folder, answered, text.split(hash).length - 1, text.split('sha512-old').length - 1, text.includes('a'.repeat(40)));
}
const tar = zlib.gunzipSync(small).toString('latin1');
console.log(tar.includes('package/bin/workerd'), tar.includes('exit 1'), store.standsIn('/' + part + '/-/x.tgz'), store.standsIn('/workerd/-/workerd-1.2.3.tgz'));
"#,
    );
    assert_eq!(
        said,
        [
            "npm 1 2 1 false",
            "pnpm 1 1 0 false",
            "bun 1 1 1 false",
            // yarn 1 looks at no hash where the lock file has none.
            "yarn 1 0 0 false",
            "true true true false",
        ],
        "{said:?}"
    );
}

/// Bun's lock file before 1.2 is no text. Its addresses lead to the door in place, byte for byte, and tell
/// the packages.
#[test]
fn the_binary_lock_file_of_bun_leads_to_the_door_in_place() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let said = package_store_script(
        dir.path(),
        r#"
const store = require('./store.js'), fs = require('fs');
const address = (name, file) => 'https://registry.npmjs.org/' + name + '/-/' + file + '.tgz';
const bytes = Buffer.concat([Buffer.from([1, 255, 0]), Buffer.from(address('kite', 'kite-1.0.0') + address('@kite/wind', 'wind-2.0.0-rc.1+a')
  + address('kite-darwin-arm64', 'kite-darwin-arm64-1.0.0') + 'https://npm.kite.example/own/-/own-1.0.0.tgz' + address('kite', 'kite-1.0.0')), Buffer.from([0, 200])]);
console.log(store.bunBinaryPackages(bytes).map((one) => one.url + '|' + one.integrity).join(' '));
fs.mkdirSync('app');
fs.writeFileSync('app/bun.lockb', bytes);
store.leadLocks('app');
const led = fs.readFileSync('app/bun.lockb');
const text = led.toString('latin1');
console.log(led.length === bytes.length, led[1], led[led.length - 1], text.indexOf('registry.npmjs.org'), text.includes('https://npm.kite.example/own'));
console.log(text.match(/http:[^:]+:\d+\/+kite\/-\/kite-1\.0\.0\.tgz/g).join(' '));
"#,
    );
    assert_eq!(
        said,
        [
            "/kite/-/kite-1.0.0.tgz| /@kite/wind/-/wind-2.0.0-rc.1+a.tgz|",
            "true 255 200 -1 true",
            "http://127.0.0.1:4873//////kite/-/kite-1.0.0.tgz http://127.0.0.1:4873//////kite/-/kite-1.0.0.tgz",
        ],
        "{said:?}"
    );
}

/// The whole way: the package is on no registry, and the image has it.
#[test]
fn an_image_has_a_package_that_only_the_stock_has() {
    let has = |program: &str, word: &str| Command::new(program).arg(word).output().is_ok();
    if !has("node", "--version") || !available() {
        eprintln!("an image beside the stock: skipped (no Node or no Docker daemon)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("s");
    write(
        dir.path(),
        "stock.js",
        r#"
const net = require('net'), zlib = require('zlib');
const string = (b) => { const h = Buffer.alloc(4); h.writeUInt32BE(b.length); return Buffer.concat([h, b]); };
const entry = (name, text) => {
  const body = Buffer.from(text), head = Buffer.alloc(512);
  head.write(name); head.write('0000644\0' + '0000000\0' + '0000000\0' + ('00000000000' + body.length.toString(8)).slice(-11) + '\0' + '00000000000\0' + '        ' + '0', 100);
  head.write('ustar\0' + '00', 257);
  head.write(('000000' + head.reduce((sum, byte) => sum + byte, 0).toString(8)).slice(-6) + '\0 ', 148);
  return Buffer.concat([head, body, Buffer.alloc((512 - body.length % 512) % 512)]);
};
const name = 'jsspector-only-the-stock-has-this', base = 'http://127.0.0.1:4873/' + name;
const about = { name: name, version: '1.0.0', main: 'index.js', dist: { tarball: base + '/-/' + name + '-1.0.0.tgz' } };
const files = {
  ['https://registry.npmjs.org/' + name]: Buffer.from(JSON.stringify({ name: name, 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': about } })),
  ['https://registry.npmjs.org/' + name + '/-/' + name + '-1.0.0.tgz']: zlib.gzipSync(Buffer.concat([
    entry('package/package.json', JSON.stringify({ name: name, version: '1.0.0', main: 'index.js' })), entry('package/index.js', "module.exports = 'from the stock';"), Buffer.alloc(1024)])),
};
net.createServer((line) => {
  let all = Buffer.alloc(0);
  line.on('error', () => {});
  line.on('data', (part) => {
    all = Buffer.concat([all, part]);
    while (all.length >= 4 && all.length >= 4 + all.readUInt32BE(0)) {
      const message = all.subarray(4, 4 + all.readUInt32BE(0));
      all = all.subarray(4 + message.length);
      const at = 5 + message.readUInt32BE(1), question = JSON.parse(message.subarray(at + 4, at + 4 + message.readUInt32BE(at)).toString());
      const file = files[question.url];
      const told = question.url === 'status' ? { status: 200 } : file ? { status: 200, type: 'a/b', total: file.length, end: true, of: 0 } : { status: 403 };
      const body = string(Buffer.concat([Buffer.from(JSON.stringify(told) + '\n'), (file || Buffer.alloc(0)).subarray(question.from || 0)]));
      line.write(string(Buffer.concat([Buffer.from([14]), string(Buffer.concat([string(Buffer.from('jss')), body]))])));
    }
  });
}).listen(process.argv[2]);
"#,
    );
    let mut stock = Command::new("node")
        .arg(dir.path().join("stock.js"))
        .arg(&socket)
        .spawn()
        .unwrap();
    let project = tempfile::tempdir().unwrap();
    write(
        project.path(),
        "package.json",
        r#"{"name":"kite","version":"1.0.0","dependencies":{"jsspector-only-the-stock-has-this":"^1.0.0"}}"#,
    );
    let text = dockerfile(
        "node:22-slim",
        "/app",
        "/app",
        &Canary::new("tok".to_owned()),
        r#"["node","-p","require('jsspector-only-the-stock-has-this')"]"#,
        3000,
        PackageManager::Npm,
        None,
        false,
        None,
        &[],
        PackageStore::Stock,
    );
    let tag = format!("jsspector-verify:test-stock-{}", std::process::id());
    let built = build_in(
        &dockerfile_folder().unwrap(),
        &text,
        &tag,
        project.path().to_str().unwrap(),
        Some(&socket),
    );
    let said = docker(&["run", "--rm", "--network", "none", &tag]);
    let _ = docker(&["rmi", "-f", &tag]);
    let _ = stock.kill();
    let _ = stock.wait();
    built.unwrap();
    assert_eq!(said.unwrap().trim(), "from the stock");
}

#[test]
fn the_package_store_is_on_only_where_engines_share_a_folder_or_someone_asks() {
    use PackageStore::{Off, Shared};
    for (wanted, shared, expected) in [
        (None, false, Off),
        (None, true, Shared),
        (Some("1"), false, Shared),
        (Some("0"), true, Off),
        (Some(""), true, Shared),
    ] {
        assert_eq!(PackageStore::from_settings(wanted, shared), expected);
    }
}

#[test]
fn build_slots_of_the_shared_folder_are_as_many_as_it_says() {
    let folder = tempfile::tempdir().unwrap();
    assert_eq!(BuildSlots::shared(folder.path()), None);
    write(folder.path(), "slots/builds/count", "2\n");
    let slots = BuildSlots::shared(folder.path()).unwrap();
    assert_eq!(slots.count, 2);
    assert_eq!(
        slots.lock_file(1),
        folder.path().join("slots/builds/1.lock")
    );
    write(folder.path(), "slots/builds/count", "0");
    assert_eq!(BuildSlots::shared(folder.path()), None);
}

#[test]
fn a_dockerfile_has_a_folder_of_its_own_for_every_build() {
    let (one, two) = (dockerfile_folder().unwrap(), dockerfile_folder().unwrap());
    assert_ne!(one.path(), two.path());
    assert_eq!(std::fs::read_dir(one.path()).unwrap().count(), 0);
}

#[test]
fn a_missing_module_gets_a_stand_in_only_when_the_app_cannot_run_without_it() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "disable-register.js",
        "require('module').register = undefined;",
    );
    write(dir.path(), "launch-shim.js", LAUNCH_SHIM_JS);
    // A database driver that would use a native module if there was one (the MongoDB driver's
    // `bson-ext`), directly and through a helper that is handed the name.
    write(
        dir.path(),
        "node_modules/driver/index.js",
        "let how = 'own code';\ntry { how = require('native-ext'); } catch {}\n\
         function optional(name) { try { return require(name); } catch (e) { return 'none'; } }\n\
         module.exports = [how, optional('other-ext')];",
    );
    write(
        dir.path(),
        "app.js",
        "console.log(require('driver').map((x) => typeof x === 'string' ? x : 'stand-in').join(','));\n\
         try { console.log(typeof require('device')); } catch (e) { console.log(e.code); }\n\
         {\n  const bridge = require('bridge');\n  console.log(typeof bridge);\n}",
    );
    let run = |stub: bool| {
        let mut command = Command::new("node");
        command.arg("app.js").current_dir(dir.path()).env(
            "NODE_OPTIONS",
            format!(
                "--require={} --require={}",
                dir.path().join("disable-register.js").display(),
                dir.path().join("launch-shim.js").display()
            ),
        );
        if stub {
            command.env("JSS_STUB_MISSING_MODULES", "1");
        }
        let output = command.output().unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    };
    // Loaded for its port forwarding only: every module is missing, as it is without the shim.
    assert_eq!(
        run(false),
        (false, "own code,none\nMODULE_NOT_FOUND\n".to_owned())
    );
    // An app that cannot start without `bridge` gets a stand-in for that one, not for the modules
    // that their users are written to run without.
    assert_eq!(
        run(true),
        (
            true,
            "own code,none\nMODULE_NOT_FOUND\nfunction\n".to_owned()
        )
    );
}

#[test]
fn launch_shim_forwards_a_loopback_service_port_to_the_sidecar() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    use std::io::{Read, Write};
    // Stand-in sidecar: a plain TCP echo server. The shim is told to forward a loopback port to
    // it, exactly as a hard-coded `mongodb://localhost:27017` is bridged to the `mongo` sidecar
    // that answers only on the private network.
    let upstream = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        if let Ok((mut socket, _)) = upstream.accept() {
            let mut buf = [0u8; 4];
            if socket.read_exact(&mut buf).is_ok() {
                let _ = socket.write_all(b"pong");
            }
        }
    });
    let local_port = available_local_port().unwrap();
    let dir = tempfile::tempdir().unwrap();
    // Production stages the ESM hook at `/jss-esm-hook.mjs`; registering it keeps a long-running
    // server's loop alive, which is fine there but would stop this short-lived probe from
    // exiting. This exercise only targets the loopback forwarder, so skip that unrelated hook.
    write(
        dir.path(),
        "disable-register.js",
        "require('module').register = undefined;",
    );
    write(dir.path(), "launch-shim.js", LAUNCH_SHIM_JS);
    // The "app": connects to the loopback service port the shim listens on, sends a probe and
    // prints the echoed reply. It never knows the sidecar's real address.
    write(
        dir.path(),
        "app.js",
        &format!(
            "const net = require('net');\n\
                 let tries = 0;\n\
                 (function go() {{\n\
                   const s = net.connect({local_port}, '127.0.0.1');\n\
                   s.on('connect', () => s.write('ping'));\n\
                   s.on('data', (d) => {{ process.stdout.write(d.toString()); s.end(); }});\n\
                   s.on('error', () => {{ if (tries++ < 50) setTimeout(go, 20); }});\n\
                 }})();\n"
        ),
    );
    let output = Command::new("node")
        .arg("app.js")
        .current_dir(dir.path())
        .env(
            "JSS_LOOPBACK_FORWARD",
            format!("{local_port}:127.0.0.1:{upstream_port}"),
        )
        .env(
            "NODE_OPTIONS",
            format!(
                "--require={} --require={}",
                dir.path().join("disable-register.js").display(),
                dir.path().join("launch-shim.js").display()
            ),
        )
        .output()
        .unwrap();
    // Wake the upstream thread whether or not the forward delivered a connection, so a future
    // regression fails on the assertion below instead of blocking forever on `accept`.
    let _ = std::net::TcpStream::connect(("127.0.0.1", upstream_port));
    server.join().ok();
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "pong");
}

#[test]
fn an_electron_main_process_is_recognized_by_import_and_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // An Electron main process: imports `electron` and defers startup to `app.whenReady`, binding
    // its own HTTP server inside the lifecycle callback.
    write(
        root,
        "main.js",
        "const { app, BrowserWindow } = require('electron');\n\
             const http = require('http');\n\
             app.whenReady().then(() => { http.createServer((q, r) => r.end()).listen(38471); });\n",
    );
    assert!(is_electron_main_process(&root.join("main.js")));
    // Such a file is still a self-contained server (it constructs and listens), so the normal
    // launch path selects `node main.js`; the shim is layered on through NODE_OPTIONS.
    assert!(is_standalone_server(&root.join("main.js")));
    assert_eq!(
        start_command(root, Some(std::path::Path::new("main.js"))).as_deref(),
        Some(r#"["node","main.js"]"#),
    );
    // A plain HTTP server that never imports `electron` is not an Electron main process, and a
    // module that imports `electron` but drives no `whenReady` lifecycle is not one either.
    write(
        root,
        "plain.js",
        "const http = require('http'); http.createServer((q, r) => r.end()).listen(3000);",
    );
    assert!(!is_electron_main_process(&root.join("plain.js")));
    write(
        root,
        "preload.js",
        "const { contextBridge } = require('electron'); contextBridge.exposeInMainWorld('x', {});",
    );
    assert!(!is_electron_main_process(&root.join("preload.js")));
}

#[test]
fn electron_shim_lets_an_electron_main_process_launch_under_node() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // Off an Electron runtime, `require('electron')` resolves to the packaged binary's path — a
    // bare string — so `const { app } = require('electron')` is `undefined`. Reproduce that exact
    // shape with a local stand-in package.
    write(
        root,
        "node_modules/electron/package.json",
        r#"{"name":"electron","main":"index.js"}"#,
    );
    write(
        root,
        "node_modules/electron/index.js",
        "module.exports = '/usr/bin/electron';",
    );
    write(root, "electron-shim.js", ELECTRON_SHIM_JS);
    // The canary lives outside the application directory; the app reaches it only by `../` climbing
    // out of `__dirname`, exactly the historical path-traversal read.
    write(root, "canary.txt", "ELECTRON-CANARY");
    write(
        root,
        "app/main.js",
        "const { app, BrowserWindow, ipcMain } = require('electron');\n\
             app.commandLine.appendSwitch('disable-features', 'X');\n\
             const http = require('http');\n\
             const path = require('path');\n\
             const fs = require('fs');\n\
             // `getPath` must return a real writable string the app joins and writes to.\n\
             fs.writeFileSync(path.join(app.getPath('userData'), 'log.txt'), 'start');\n\
             ipcMain.handle('noop', () => {});\n\
             function createWindow() {\n\
               const win = new BrowserWindow({ width: 100, height: 100 });\n\
               const [w, h] = win.getContentSize();\n\
               win.webContents.on('did-finish-load', () => {});\n\
               win.loadFile('x.html');\n\
               const rel = decodeURIComponent('/../canary.txt');\n\
               const data = fs.readFileSync(path.join(__dirname, rel));\n\
               console.log('READ:' + data.toString().trim());\n\
               process.exit(0);\n\
             }\n\
             app.whenReady().then(() => { createWindow(); });\n",
    );
    // Without the shim the app crashes before its lifecycle callback runs.
    let bare = Command::new("node")
        .arg("app/main.js")
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        !bare.status.success(),
        "the Electron main process should fail under plain node without the shim",
    );
    // With the shim preloaded, `whenReady` resolves, the main-process stubs absorb the window
    // construction, and the app's own file read climbs out to the planted canary.
    let shimmed = Command::new("node")
        .arg("app/main.js")
        .current_dir(root)
        .env(
            "NODE_OPTIONS",
            format!("--require={}", root.join("electron-shim.js").display()),
        )
        .output()
        .unwrap();
    assert!(
        shimmed.status.success(),
        "status={} stdout={} stderr={}",
        shimmed.status,
        String::from_utf8_lossy(&shimmed.stdout),
        String::from_utf8_lossy(&shimmed.stderr),
    );
    assert_eq!(
        String::from_utf8_lossy(&shimmed.stdout).trim(),
        "READ:ELECTRON-CANARY",
    );
}

/// What the worker host answers to a `GET` of `path` when it serves `module` of the project in `root`,
/// as soon as the answer holds one of `known`.
fn served_by_worker_host(
    root: &std::path::Path,
    module: &str,
    path: &str,
    known: &[&str],
) -> String {
    write(
        root,
        "jss-worker-host.mjs",
        &String::from_utf8(local_helper_source(WORKER_HOST_JS)).unwrap(),
    );
    write(
        root,
        "jss-driver.js",
        &String::from_utf8(local_helper_source(DRIVER_JS)).unwrap(),
    );
    let port = available_local_port().unwrap();
    let mut server = Command::new("node")
        .arg("jss-worker-host.mjs")
        .arg(module)
        .current_dir(root)
        .env("PORT", port.to_string())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let spec =
        format!("{{\"method\":\"GET\",\"path\":\"{path}\",\"port\":{port},\"headers\":{{}}}}");
    let mut body = String::new();
    for _ in 0..100 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        let Ok(output) = Command::new("node")
            .arg("jss-driver.js")
            .arg(&spec)
            .current_dir(root)
            .output()
        else {
            continue;
        };
        body = String::from_utf8_lossy(&output.stdout).into_owned();
        if known.iter().any(|known| body.contains(known)) {
            break;
        }
    }
    let _ = server.kill();
    let _ = server.wait();
    body
}

#[test]
fn worker_host_serves_a_vercel_node_req_res_function() {
    // The worker-host shim must run a Vercel *Node* serverless function — `(req, res)` reading
    // `req.query` and writing an Express-like `res` — not only a Web/edge `fetch` handler. Boot the
    // real shim against such a function and confirm it parses the query and returns the handler's
    // own JSON response through `res.status().json()`.
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "api/proxy.js",
        "export default async function handler(req, res) {\n\
               if (!req.query.url) return res.status(400).json({ error: 'missing' });\n\
               return res.status(200).json({ echoed: req.query.url });\n\
             }\n",
    );
    let path = "/api/proxy?url=http%3A%2F%2Fexample.test%2Fx";
    let body = served_by_worker_host(dir.path(), "api/proxy.js", path, &["echoed", "missing"]);
    assert!(
        body.contains("\"echoed\":\"http://example.test/x\""),
        "the Node (req, res) function's query-driven JSON response was not served: {body:?}"
    );
}

#[test]
fn worker_host_finds_a_typescript_module_by_the_name_that_a_compiler_gives_it() {
    let strips = "process.exit(process.features.typescript ? 0 : 1)";
    let node = Command::new("node").args(["-e", strips]).status();
    if !node.is_ok_and(|status| status.success()) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "lib/price.ts",
        "export const price: string = 'ten';\n",
    );
    write(
        dir.path(),
        "api/shop.ts",
        "import { price } from '../lib/price.js';\n\
         export default (req: unknown, res: any) => res.status(200).json({ price });\n",
    );
    let body = served_by_worker_host(dir.path(), "api/shop.ts", "/api/shop", &["price"]);
    assert!(body.contains("\"price\":\"ten\""), "{body:?}");
}

#[test]
fn worker_host_exits_with_the_error_when_the_module_does_not_load() {
    // An ES module that calls `require` (as a CommonJS-style edit of an export-only handler does)
    // fails to load. The host must exit with the load error, so a fix trial reads "the app does
    // not start", rather than keep listening and answer every request (the exploit included)
    // with an error status that looks like a blocked exploit.
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "jss-worker-host.mjs",
        &String::from_utf8(local_helper_source(WORKER_HOST_JS)).unwrap(),
    );
    write(
        root,
        "api/meta.js",
        "const net = require('node:net');\n\
         export default async function handler(req, res) { res.status(200).json({ ok: true }) }\n",
    );
    write(root, "package.json", "{\"type\":\"module\"}\n");
    let port = available_local_port().unwrap();
    let mut server = Command::new("node")
        .arg("jss-worker-host.mjs")
        .arg("api/meta.js")
        .current_dir(root)
        .env("PORT", port.to_string())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut status = None;
    for _ in 0..100 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if let Some(done) = server.try_wait().unwrap() {
            status = Some(done);
            break;
        }
    }
    let Some(status) = status else {
        let _ = server.kill();
        let _ = server.wait();
        panic!("the host kept running although the module never loaded");
    };
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut server.stderr.take().unwrap(), &mut stderr).unwrap();
    assert!(!status.success());
    assert!(
        stderr.contains("[worker-host] load error") && stderr.contains("require is not defined"),
        "{stderr}"
    );
}

#[test]
fn request_driver_outlives_mongoose_default_buffer_timeout() {
    let driver = String::from_utf8(local_helper_source(DRIVER_JS)).unwrap();
    assert!(
        driver.contains("timeout:15000"),
        "the driver must not race Mongoose's 10-second buffered-operation timeout"
    );
}

#[test]
fn a_stream_without_an_end_answers_with_what_it_sent() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let driver = String::from_utf8(local_helper_source(DRIVER_JS)).unwrap();
    let driver = driver.replace("15000", "300");
    write(dir.path(), "jss-driver.js", &driver);
    let port = available_local_port().unwrap();
    let app = format!(
        "require('http').createServer((req, res) => {{\
           res.write('first'); setInterval(() => res.write('.'), 50);\
           setTimeout(() => res.end('late'), 5000);\
         }}).listen({port}, '127.0.0.1')"
    );
    let mut server = Command::new("node").args(["-e", &app]).spawn().unwrap();
    let spec = format!(r#"{{"method":"GET","path":"/","port":{port},"headers":{{}}}}"#);
    let mut body = String::new();
    for _ in 0..100 {
        let mut request = Command::new("node");
        let request = request.arg("jss-driver.js").arg(&spec);
        let output = request.current_dir(dir.path()).output().unwrap();
        body = String::from_utf8_lossy(&output.stdout).into_owned();
        if !body.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = server.kill();
    let _ = server.wait();
    assert!(
        body.starts_with("first.") && !body.ends_with("late"),
        "{body}"
    );
}

/// What `driver` prints for `spec` once the app that `code` starts at `PORT` answers, `times` times.
fn driven(driver: &str, code: &str, mut spec: serde_json::Value, times: usize) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let driver = String::from_utf8(local_helper_source(driver)).unwrap();
    write(dir.path(), "driver.js", &driver);
    let port = available_local_port().unwrap();
    let mut server = Command::new("node");
    let server = server.args(["-e", code]).env("PORT", port.to_string());
    let mut server = server.spawn().unwrap();
    spec["port"] = port.into();
    let mut printed = Vec::new();
    for _ in 0..100 {
        let mut request = Command::new("node");
        let request = request.arg("driver.js").arg(spec.to_string());
        let output = request.current_dir(dir.path()).output().unwrap();
        if !output.stdout.is_empty() {
            printed.push(String::from_utf8_lossy(&output.stdout).into_owned());
        }
        if printed.len() == times {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = server.kill();
    let _ = server.wait();
    printed
}

#[test]
fn an_answer_is_the_same_text_however_its_pieces_come() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    // Each time in pieces of another size, which end inside a letter.
    let pieces = "let asked = 0;
        const send = (res, text) => {
          const all = Buffer.from(text), size = 5001 + 998 * asked++;
          const next = (at) => at < all.length
            ? res.write(all.subarray(at, at + size), () => setImmediate(next, at + size))
            : res.end();
          next(0);
        };";
    let page = format!(
        "{pieces}
        require('http').createServer((req, res) => send(res, '\u{fc}\u{20ac}'.repeat(90000)))
          .listen(process.env.PORT, '127.0.0.1');"
    );
    let spec = serde_json::json!({ "method": "GET", "path": "/", "headers": {} });
    let answers = driven(DRIVER_JS, &page, spec, 4);
    assert_eq!(answers.len(), 4);
    for answer in answers {
        assert_eq!(answer.chars().count(), 128 * 1024);
        assert!(answer == "\u{fc}\u{20ac}".repeat(64 * 1024));
    }

    let events = format!(
        "{pieces}
        let id;
        require('http').createServer((req, res) => {{
          if (!req.url.includes('sid=')) return res.end('0{{\"sid\":\"a\"}}');
          if (req.method === 'GET') return send(res, id ? `43${{id}}[\"${{'\u{fc}\u{20ac}'.repeat(9000)}}\"]` : '40');
          req.on('data', (text) => {{ id = (/^42(\\d+)/.exec(text) || [])[1]; }});
          req.on('end', () => res.end('ok'));
        }}).listen(process.env.PORT, '127.0.0.1');"
    );
    let spec = serde_json::json!({ "event": "read", "payload": "a" });
    let answers = driven(SOCKET_DRIVER_JS, &events, spec, 1);
    let expected = format!("[\"{}\"]", "\u{fc}\u{20ac}".repeat(9000));
    assert!(answers == [expected], "{answers:.200?}");
}

/// A server without socket.io takes one text message, and may say more than one thing before and
/// after it. Its frames come in pieces, also a long one.
#[test]
fn a_plain_websocket_gets_the_message_as_a_text() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let server = "const crypto = require('crypto');
        const send = (socket, text) => {
          const data = Buffer.from(text), head = data.length < 126
            ? Buffer.from([0x81, data.length]) : Buffer.from([0x81, 126, data.length >> 8, data.length & 255]);
          const all = Buffer.concat([head, data]);
          socket.write(all.subarray(0, 3)); setImmediate(() => socket.write(all.subarray(3)));
        };
        const server = require('http').createServer((req, res) => res.writeHead(426).end());
        server.on('upgrade', (req, socket) => {
          if (req.url !== '/live') return socket.end('HTTP/1.1 400 Bad Request\\r\\n\\r\\n');
          const key = req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
          socket.write('HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\n'
            + 'Sec-WebSocket-Accept: ' + crypto.createHash('sha1').update(key).digest('base64') + '\\r\\n\\r\\n');
          send(socket, 'hello');
          socket.on('data', (data) => {
            const long = (data[1] & 127) === 126, size = long ? data.readUInt16BE(2) : data[1] & 127;
            const at = long ? 4 : 2, mask = data.subarray(at, at + 4);
            const text = Buffer.from(data.subarray(at + 4, at + 4 + size).map((b, i) => b ^ mask[i & 3])).toString();
            setTimeout(send, 50, socket, 'got ' + JSON.parse(text).dir); setTimeout(send, 100, socket, 'end');
          });
        });
        server.listen(process.env.PORT, '127.0.0.1');";
    for dir in ["a".to_owned(), "\u{20ac}".repeat(300)] {
        let spec = serde_json::json!({
            "event": "message", "payload": { "type": "read", "dir": dir }, "plain": ["/", "/live"],
        });
        let answers = driven(SOCKET_DRIVER_JS, server, spec, 1);
        assert_eq!(answers, [format!("hello\ngot {dir}\nend")]);
    }
}

#[test]
fn generated_configuration_retry_requires_an_explicit_generation_message() {
    assert!(generated_startup_config(
        "Config file not found, generating defaults.\nSPX exit!"
    ));
    assert!(generated_startup_config(
        "Configuration file not found; creating default configuration"
    ));
    assert!(!generated_startup_config("Config file not found"));
    assert!(!generated_startup_config(
        "Generating defaults for the response payload"
    ));
}

#[test]
fn missing_runtime_config_is_staged_only_from_a_committed_template() {
    let dir = std::env::temp_dir().join(format!(
        "jss-cfg-test-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let template = dir.join("config.default.yaml");
    std::fs::write(&template, "server:\n  port: 1\n").unwrap();
    let missing = dir.join("config.yaml");
    let log = format!(
        "Error loading configuration: Runtime config not found: {}\n",
        missing.display()
    );
    // A deployment that ships a committed config template has its first-run copy reproduced.
    let stage = missing_config_file_local(&log).expect("a committed template should be staged");
    assert_eq!(stage.target, missing.to_string_lossy());
    assert_eq!(stage.template, template.to_string_lossy());
    // A non-config startup failure never triggers config staging.
    assert!(missing_config_file_local("TypeError: x is not a function\n").is_none());
    // With no committed template, nothing is staged: the verifier never invents configuration.
    std::fs::remove_file(&template).unwrap();
    assert!(missing_config_file_local(&log).is_none());
    std::fs::remove_dir_all(&dir).ok();
}

/// A startup failure where the app writes a file before creating its directory yields the
/// directory to mount as scratch; a failed read, or any non-write failure, yields nothing.
#[test]
fn missing_write_dir_only_fires_for_a_failed_startup_write() {
    let write_log = "node:fs:2430\n    return binding.writeFileUtf8(\n\
            Error: ENOENT: no such file or directory, open '/root/.app/.env'\n\
            \x20   at Object.writeFileSync (node:fs:2430:20)\n\
            \x20   at Object.appendFileSync (node:fs:2512:6)\n\
            \x20 code: 'ENOENT', syscall: 'open', path: '/root/.app/.env'\n";
    assert_eq!(missing_write_dir(write_log).as_deref(), Some("/root/.app"));

    let mkdir_log = "Error: ENOENT: no such file or directory, mkdir '/var/data/cache'\n\
            \x20   at Object.mkdirSync (node:fs:1372:26)\n";
    assert_eq!(missing_write_dir(mkdir_log).as_deref(), Some("/var/data"));

    // A failed read must not conjure a directory that could hide a required file.
    let read_log = "Error: ENOENT: no such file or directory, open '/app/config/settings.json'\n\
            \x20   at Object.readFileSync (node:fs:2345:20)\n";
    assert_eq!(missing_write_dir(read_log), None);

    // A missing module, or the filesystem root, is not a scratch directory.
    assert_eq!(
        missing_write_dir("Error: Cannot find module 'express'"),
        None
    );
    let root_log = "Error: ENOENT: no such file or directory, open '/.env'\n\
            \x20   at Object.writeFileSync (node:fs:2430:20)\n";
    assert_eq!(missing_write_dir(root_log), None);
}

/// A startup failure where the Firebase Admin SDK reads an absent service-account JSON yields the
/// path to stage the inert placeholder; a missing JSON in an app that does not initialize a Firebase
/// credential, or a non-JSON read, yields nothing.
#[test]
fn missing_service_account_json_fires_only_for_a_firebase_credential_read() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/server.js",
        "import admin from 'firebase-admin';\n\
             const sa = JSON.parse(readFileSync('../service-account.json'));\n\
             admin.initializeApp({ credential: admin.credential.cert(sa) });\n",
    );
    let log = "node:fs:560\n  return binding.open(\n\
            Error: ENOENT: no such file or directory, open '/app/Server/service-account.json'\n\
            \x20   at Object.openSync (node:fs:560:18)\n\
            \x20   at readFileSync (node:fs:444:35)\n";
    assert_eq!(
        missing_service_account_json(log, root).as_deref(),
        Some("/app/Server/service-account.json")
    );

    // A write failure (not a read) must not conjure the file.
    let write_log = "Error: ENOENT: no such file or directory, open '/app/Server/service-account.json'\n\
            \x20   at Object.writeFileSync (node:fs:2430:20)\n";
    assert_eq!(missing_service_account_json(write_log, root), None);

    // A non-JSON read is never a service-account credential.
    let other = "Error: ENOENT: no such file or directory, open '/app/Server/settings.yml'\n\
            \x20   at Object.readFileSync (node:fs:444:35)\n";
    assert_eq!(missing_service_account_json(other, root), None);

    // An app that does not initialize a Firebase credential is left untouched, even for a missing
    // JSON read: conjuring the file could mask a genuinely required input.
    let plain = tempfile::tempdir().unwrap();
    write(
        plain.path(),
        "src/server.js",
        "const cfg = JSON.parse(readFileSync('./config.json'));\n",
    );
    assert_eq!(missing_service_account_json(log, plain.path()), None);
}

/// A startup failure where an `https`/`tls` server reads a key/cert file that is absent yields the
/// path to stage from the self-signed marker pair, with the key/cert role inferred from the name;
/// a write, or a read of a non-TLS file, yields nothing.
#[test]
fn missing_tls_material_fires_only_for_a_failed_tls_read() {
    let key_log = "node:fs:560\n    return binding.open(\n\
            Error: ENOENT: no such file or directory, open '/app/0.0.0.0-key.pem'\n\
            \x20   at Object.readFileSync (node:fs:444:35)\n\
            \x20 code: 'ENOENT', syscall: 'open', path: '/app/0.0.0.0-key.pem'\n";
    assert_eq!(
        missing_tls_material(key_log),
        Some(("/app/0.0.0.0-key.pem".to_owned(), true))
    );

    let cert_log = "Error: ENOENT: no such file or directory, open '/app/0.0.0.0.pem'\n\
            \x20   at Object.readFileSync (node:fs:444:35)\n";
    assert_eq!(
        missing_tls_material(cert_log),
        Some(("/app/0.0.0.0.pem".to_owned(), false))
    );

    let crt_log = "Error: ENOENT: no such file or directory, open '/etc/ssl/server.crt'\n\
            \x20   at Object.readFileSync (node:fs:444:35)\n";
    assert_eq!(
        missing_tls_material(crt_log),
        Some(("/etc/ssl/server.crt".to_owned(), false))
    );

    // A write of a `.pem`, or a read of a non-TLS file, must not be treated as TLS material.
    let write_log = "Error: ENOENT: no such file or directory, open '/app/out.pem'\n\
            \x20   at Object.writeFileSync (node:fs:2430:20)\n";
    assert_eq!(missing_tls_material(write_log), None);
    let json_log = "Error: ENOENT: no such file or directory, open '/app/config.json'\n\
            \x20   at Object.readFileSync (node:fs:444:35)\n";
    assert_eq!(missing_tls_material(json_log), None);
}

#[test]
fn missing_dotenv_file_requires_an_explicit_dotenv_startup_failure() {
    let log = "[dotenv] injected env (0) from .env\n\
            Error: Failed to load .env file: ENOENT: no such file or directory, open '/app/.env'\n";
    assert_eq!(missing_dotenv_file(log), Some("/app/.env".to_owned()));

    let ordinary_missing = "Error: ENOENT: no such file or directory, open '/app/config.json'\n";
    assert_eq!(missing_dotenv_file(ordinary_missing), None);
    let unrelated_env =
        "Error: ENOENT: no such file or directory, open '/app/runtime.env'\n dotenv\n";
    assert_eq!(missing_dotenv_file(unrelated_env), None);
}

/// Only external-service credential names are set to a filler, and only from the sink's import
/// graph; the sandbox's own variables and non-credential names (including `PATH`) are left alone.
#[test]
fn credential_env_sets_only_credential_named_variables() {
    assert!(credential_name("GITHUB_TOKEN"));
    assert!(credential_name("GH_TOKEN"));
    assert!(credential_name("GITHUB_PAT"));
    assert!(credential_name("SESSION_SECRET"));
    assert!(credential_name("DB_PASSWORD"));
    // An external-service API key gates an integration's forward branch exactly like a token.
    assert!(credential_name("GEMINI_API_KEY"));
    assert!(credential_name("OPENAI_API_KEY"));
    assert!(credential_name("STRIPE_SECRET_KEY"));
    assert!(credential_name("SENDGRID_APIKEY"));
    assert!(!credential_name("VAPID_PUBLIC_KEY"));
    assert!(!credential_name("VAPID_PRIVATE_KEY"));
    assert!(!credential_name("PATH"));
    assert!(!credential_name("DATABASE_URL"));
    assert!(!credential_name("NODE_OPTIONS"));
    assert!(!credential_name("NPM_CONFIG_CACHE"));

    let sources = [
        "export function auth(){ return process.env.TBC_GITHUB_TOKEN || process.env.GITHUB_PAT; }"
            .to_owned(),
        "const p = process.env.PATH; const port = process.env.PORT;".to_owned(),
    ];
    let env = credential_env(&sources);
    let names: Vec<&str> = env.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["TBC_GITHUB_TOKEN", "GITHUB_PAT"]);
    assert!(
        env.iter()
            .all(|e| e.value == STRONG_FILLER_SECRET && !e.directory)
    );
}

#[test]
fn required_env_reads_what_was_not_found_and_no_name_of_a_bundler() {
    let names = |log: &str| -> Vec<String> {
        required_env(log)
            .into_iter()
            .map(|setting| setting.name)
            .collect()
    };
    assert_eq!(
        names("Error: 'SHOP_CDN_USERS not found"),
        ["SHOP_CDN_USERS"]
    );
    assert_eq!(
        names("Error: [SECURITY] PASSJWT is not defined. Please set it in your environment."),
        ["PASSJWT"]
    );
    assert!(names("ReferenceError: __APP_VERSION__ is not defined").is_empty());
    assert!(names("ReferenceError: APP_VERSION is not defined").is_empty());
    assert!(names("MODULE not found").is_empty());
}

/// The variables a startup failure demands, read from the app's own error; each with a value
/// of the kind its name asks for. Source echoes, error codes, Node's own and the sandbox's
/// variables are not taken.
#[test]
fn required_env_reads_a_startup_failure() {
    let log = "file:///app/x/workspace-root.js:42\n\
            \x20 if (!value) throw new Error(`${WORKSPACE_ROOT_ENV} is required`);\n\
            Error: NOOBOT_WORKSPACE_ROOT is required\n\
            Missing required environment variable: DATABASE_URL\n\
            Missing env var(s): REDIS_URL\n\
            Error: missing env vars: AUTH0_SECRET, AUTH0_CLIENT_ID, AUTH0_CLIENT_SECRET\n\
            AIRQO_ENV environment variable not set\n\
            \"SESSION_SECRET\" must be set\n\
            Error [ERR_MODULE_NOT_FOUND]: Cannot find package 'x' is missing\n\
            NODE_OPTIONS is not set\n\
            PORT is required\n\
            Error: NOOBOT_WORKSPACE_ROOT is required\n\
            LOG_LEVEL defaults to info\n";
    let env = required_env(log);
    let names: Vec<&str> = env.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "NOOBOT_WORKSPACE_ROOT",
            "DATABASE_URL",
            "REDIS_URL",
            "AUTH0_SECRET",
            "AUTH0_CLIENT_ID",
            "AUTH0_CLIENT_SECRET",
            "AIRQO_ENV",
            "SESSION_SECRET"
        ]
    );
    assert_eq!(
        env[0],
        RequiredEnv {
            name: "NOOBOT_WORKSPACE_ROOT".to_owned(),
            value: "/jss-env/noobot_workspace_root".to_owned(),
            directory: true,
        }
    );
    assert_eq!(env[1].value, "http://jss-filler.test/");
    assert!(!env[1].directory);
    assert_eq!(env[2].value, "http://jss-filler.test/");
    assert_eq!(env[3].value, STRONG_FILLER_SECRET);
    assert_eq!(env[4].value, "jsspector");
    assert_eq!(env[5].value, STRONG_FILLER_SECRET);
    assert_eq!(env[6].value, "jsspector");
    assert_eq!(env[7].value, STRONG_FILLER_SECRET);
    assert!(STRONG_FILLER_SECRET.len() >= 64);
    assert!(required_env("the app did not listen within 90s").is_empty());
}

#[test]
fn startup_stack_config_fills_only_typed_variables_from_the_crashing_app_file() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "config/razorpay.js",
        "new Razorpay({key_id:process.env.RAZORPAY_KEY,\
             key_secret:process.env.RAZORPAY_SECRET});\
             configurePush(process.env.VAPID_PUBLIC_KEY,process.env.VAPID_PRIVATE_KEY);\
             if(process.env.ENABLE_PAYMENTS) start();",
    );
    let env = config_env(
        "Error: `key_id` is mandatory\n    at /app/config/razorpay.js:1:1",
        dir.path(),
    );
    let names: Vec<&str> = env.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, ["RAZORPAY_KEY", "RAZORPAY_SECRET"]);
    assert!(env.iter().all(|item| item.value == STRONG_FILLER_SECRET));

    let local_log = format!(
        "Error: `key_id` is mandatory\n    at {}/config/razorpay.js:1:1",
        dir.path().display()
    );
    let local_names: Vec<String> = config_env(&local_log, dir.path())
        .into_iter()
        .map(|item| item.name)
        .collect();
    assert_eq!(local_names, ["RAZORPAY_KEY", "RAZORPAY_SECRET"]);
}

/// A switch that turns the app's own login off is not switched on to make it start: read as a yes
/// or no it gets `false`, and where any text could count as on it gets nothing.
#[test]
fn a_demanded_switch_never_opens_the_app() {
    let of = |log: &str| {
        required_env(log)
            .into_iter()
            .map(|item| (item.name, item.value))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        of("Error: PERGOLA_ALLOW_ANONYMOUS is not set (true or false)"),
        [("PERGOLA_ALLOW_ANONYMOUS".to_owned(), "false".to_owned())]
    );
    assert!(of("Error: PERGOLA_DISABLE_AUTH is not set").is_empty());
    assert_eq!(
        of("Error: REQUIRE_LOGIN is not set"),
        [("REQUIRE_LOGIN".to_owned(), "true".to_owned())]
    );
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "config.js",
        "module.exports = { open: getBooleanEnv('GATE_SKIP_LOGIN'), any: requireEnv('GATE_NO_AUTH'),\n\
         secret: requireEnv('GATE_SECRET'), hook: requireEnv('NODE_OPTIONS') };\n",
    );
    let env = helper_env(
        "Error: missing env var GATE_SECRET\n    at requireEnv (/app/config.js:1:9)\n",
        dir.path(),
    );
    let pairs: Vec<(&str, &str)> = env
        .iter()
        .map(|item| (item.name.as_str(), item.value.as_str()))
        .collect();
    assert_eq!(
        pairs,
        [
            ("GATE_SKIP_LOGIN", "false"),
            ("GATE_SECRET", STRONG_FILLER_SECRET)
        ]
    );
}

/// A config module that validates its variables one by one through its own helpers: the error
/// names the first, and every literal those helpers read in the crashing file is filled at once,
/// typed by its name.
#[test]
fn a_demanded_helper_variable_fills_the_whole_helper_family() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "middleware/limits.js",
        "function readFlag(n){const v=process.env[n];if(!v)throw new Error(`missing required env '${n}'`);return v!=='false';}\n\
         function readCount(n){return Number(process.env[n]);}\n\
         export const limits = () => ({ on: getBooleanEnv('LIMITS_ENABLED'),\n\
           windowMs: getIntegerEnv( \"LIMITS_WINDOW_MS\", { min: 1 }),\n\
           perMinute: getIntegerEnv('LIMITS_UPLOAD_PER_MINUTE'), label: env('LIMITS_LABEL'),\n\
           other: lookup('NOT_AN_ENV_HELPER') });\n",
    );
    let log = "Error: limits(), missing required env 'LIMITS_ENABLED'\n    \
               at getBooleanEnv (file:///app/middleware/limits.js:1:9)\n";
    let demanded = required_env(log);
    assert_eq!(demanded.len(), 1);
    assert_eq!(demanded[0].name, "LIMITS_ENABLED");
    assert_eq!(demanded[0].value, "true");
    let env = helper_env(log, dir.path());
    let pairs: Vec<(&str, &str)> = env
        .iter()
        .map(|item| (item.name.as_str(), item.value.as_str()))
        .collect();
    assert_eq!(
        pairs,
        [
            ("LIMITS_ENABLED", "true"),
            ("LIMITS_WINDOW_MS", "1000"),
            ("LIMITS_UPLOAD_PER_MINUTE", "1000"),
            ("LIMITS_LABEL", "jsspector"),
        ]
    );
    // An error that names nothing those helpers read fills nothing.
    assert!(
        helper_env(
            "Error: missing required env 'SOMETHING_ELSE'\n    at x (/app/middleware/limits.js:1:1)",
            dir.path()
        )
        .is_empty()
    );
    assert!(helper_env("the app did not listen within 90s", dir.path()).is_empty());
}

#[test]
fn startup_stack_fills_a_literal_environment_backed_setting() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "helper/passport.js",
        "const secret = await getSetting('auth', 'token', 'secret_key');\n",
    );
    let log = format!(
        "TypeError: JwtStrategy requires a secret or key\n    at {}/helper/passport.js:1:1",
        dir.path().display()
    );
    let env = config_env(&log, dir.path());
    assert_eq!(env.len(), 1);
    assert_eq!(env[0].name, "global_auth_token_secret_key");
    assert_eq!(
        serde_json::from_str::<String>(&env[0].value).unwrap(),
        STRONG_FILLER_SECRET
    );
    assert!(!env[0].directory);
}

#[test]
fn config_source_env_fills_a_typed_path_variable_the_handler_needs_without_diverting_the_branch() {
    // The handler builds a path from a deployment variable before the sink
    // (`path.join(process.env.PROJECT_PATH, ...)`); unset, `path.join(undefined, ...)` throws and
    // the request dies before the sink. The `_PATH` name gets a fresh directory, while the mode
    // toggle (`INLINE_API`, no inferable kind) and the fallback name (`PROJECT_NAME`) are left
    // unset so the vulnerable branch the finding reported still runs.
    let source = "const base = path.join(process.env.PROJECT_PATH, 'dist', \
             process.env.PROJECT_NAME || '', 'functions');\n\
             const prefix = process.env.BASE_PATH || '';\n\
             const mobile = process.env.NODEJS_MOBILE_DATA_DIR;\n\
             if (!process.env.INLINE_API) { require('child_process').exec(cmd); }\n";
    let env = config_source_env(&[source.to_owned()]);
    let names: Vec<&str> = env.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, ["PROJECT_PATH"]);
    assert!(env[0].directory);
    assert!(env[0].value.starts_with('/'));
}

#[test]
fn config_source_env_does_not_invent_application_route_prefixes() {
    let source = "const basePath = process.env.BASE_PATH || '/';\n\
                  app.use(basePath, router);\n\
                  const publicUrl = process.env.PUBLIC_URL;";
    assert!(config_source_env(&[source.to_owned()]).is_empty());
}

#[test]
fn guarded_optional_modules_are_collected_from_imported_runtime_sources() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "route.js",
        "try { require('entry-optional'); } catch (_) {}",
    );
    let imported = "let channel; try { ({ channel } = require('bridge')); } catch (_) {}";
    assert_eq!(
        guarded_modules(
            dir.path(),
            Some(std::path::Path::new("route.js")),
            &[imported.to_owned()],
        ),
        ["bridge", "entry-optional"]
    );
}

#[test]
fn the_esm_missing_module_hook_is_valid_and_only_handles_missing_bare_packages() {
    assert!(LAUNCH_ESM_HOOK_JS.contains("error.code !== 'ERR_MODULE_NOT_FOUND'"));
    assert!(LAUNCH_ESM_HOOK_JS.contains("!isBare(specifier)"));
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "hook.mjs", LAUNCH_ESM_HOOK_JS);
    let output = Command::new("node")
        .args(["--check", "hook.mjs"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The copyable command for an absolute-form request target sends it as is, to the app.
#[test]
fn an_absolute_form_target_reproduces_with_request_target() {
    let token = "t-1".to_owned();
    let attempt = Attempt {
        verb: "GET",
        target: format!("http://jss-marker/{token}"),
        body: None,
        headers: Vec::new(),
        signal: Signal::ServiceReached(token),
    };
    let command = curl_command(&attempt, 8000);
    assert!(
        command.contains("--url \"http://${TARGET_HOST}:8000\""),
        "{command}"
    );
    assert!(
        command.contains("--request-target 'http://CALLBACK_HOST'"),
        "{command}"
    );
    let path = Attempt {
        target: "/x?u=1".to_owned(),
        signal: Signal::InResponse,
        ..attempt
    };
    let command = curl_command(&path, 8000);
    assert!(command.contains("--path-as-is"));
    assert!(command.contains("--url \"http://${TARGET_HOST}:8000/x?u=1\""));
    assert!(!command.contains("--request-target"));
}

#[test]
fn a_local_marker_port_never_leaks_into_the_copyable_poc() {
    let token = "run-1".to_owned();
    let attempt = Attempt {
        verb: "POST",
        target: "/fetch".to_owned(),
        body: Some(format!("{{\"url\":\"http://0x7f000001:43210/{token}\"}}")),
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        signal: Signal::ServiceReached(token),
    };
    let command = curl_command(&attempt, 8000);
    assert!(command.contains("http://CALLBACK_HOST"), "{command}");
    assert!(!command.contains("0x7f000001"), "{command}");
    assert!(!command.contains("43210"), "{command}");
}

#[test]
fn a_traversal_poc_preserves_dot_segments() {
    let attempt = Attempt {
        verb: "GET",
        target: "/../../etc/passwd".to_owned(),
        body: None,
        headers: Vec::new(),
        signal: Signal::InResponse,
    };
    let command = curl_command(&attempt, 8000);
    assert!(command.contains("--path-as-is"));
    assert!(command.contains("--url \"http://${TARGET_HOST}:8000/../../etc/passwd\""));
}

#[test]
fn a_nosql_query_poc_disables_curl_url_globbing() {
    let attempt = Attempt {
        verb: "GET",
        target: "/users?token[$ne]=jsspector".to_owned(),
        body: None,
        headers: Vec::new(),
        signal: Signal::InResponse,
    };
    let command = curl_command(&attempt, 3000);
    assert!(command.contains("curl -sS --globoff"), "{command}");
    assert!(command.contains("--include"), "{command}");
    assert!(command.contains("token[\\$ne]=jsspector"), "{command}");
}

#[test]
fn a_stored_poc_writes_then_carries_the_rotated_cookie_into_the_read() {
    let write = Attempt {
        verb: "POST",
        target: "/profile".to_owned(),
        body: Some(r##"{"username":"#{7*11}"}"##.to_owned()),
        headers: vec![
            ("Content-Type".to_owned(), "application/json".to_owned()),
            ("Cookie".to_owned(), "token=old".to_owned()),
        ],
        signal: Signal::ComputedResponse {
            expected: "77".to_owned(),
            kind: payload::ComputedResponseKind::JavaScriptArithmetic,
        },
    };
    let read = Attempt {
        verb: "GET",
        target: "/profile".to_owned(),
        body: None,
        headers: vec![("Cookie".to_owned(), "token=new".to_owned())],
        signal: write.signal.clone(),
    };
    let command = stored_reproduction_command(&write, &read, 3000);
    assert_eq!(command.matches("curl -sS").count(), 2, "{command}");
    assert!(command.contains("--request POST"), "{command}");
    assert!(command.contains("--request GET"), "{command}");
    assert!(command.contains("--dump-header"), "{command}");
    assert!(command.contains("[Ss]et-[Cc]ookie"), "{command}");
    assert!(command.contains("Cookie: $JSS_COOKIE"), "{command}");
    assert!(command.contains("grep -F -m 1 -o -- '77'"), "{command}");
    assert!(
        command.find("--dump-header").unwrap() < command.find("--output /dev/null").unwrap(),
        "{command}"
    );
    let read_start = command.rfind("curl -sS").unwrap();
    let read = &command[read_start..];
    assert!(
        read.find("--header \"Cookie: $JSS_COOKIE\"").unwrap()
            < read.find("| grep -F -m 1").unwrap(),
        "{command}"
    );
    assert!(!command.contains("token=new"), "{command}");
    assert!(
        !command.lines().any(|line| line.starts_with('+')),
        "{command}"
    );
}

#[test]
fn a_stored_replay_reauthenticates_and_replants_after_relaunch() {
    use super::super::Outcome;
    use super::super::plan::{AuthBootstrap, Entry, Method, Probe, StoredWrite, TextWrap};
    use jss_core::VulnClass;

    if !available() {
        eprintln!("verify stored replay end-to-end: skipped (no Docker daemon reachable)");
        return;
    }
    let source = r#"const http = require('http');
const crypto = require('crypto');
const users = new Map();
const sessions = new Set();
let stored = '';
function body(req, done) {
  let raw = '';
  req.on('data', c => raw += c);
  req.on('end', () => {
    try { done(JSON.parse(raw || '{}')); }
    catch (_) { done(Object.fromEntries(new URLSearchParams(raw))); }
  });
}

function session(req) {
  return ((req.headers.cookie || '').match(/(?:^|; )token=([^;]+)/) || [])[1];
}
http.createServer((req, res) => {
  if (req.method === 'POST' && req.url === '/register') {
    return body(req, b => { users.set(b.email, b.password); res.end('ok'); });
  }
  if (req.method === 'POST' && req.url === '/login') {
    return body(req, b => {
      if (!b.email || users.get(b.email) !== b.password) { res.statusCode = 401; return res.end('no'); }
      const sid = crypto.randomBytes(8).toString('hex');
      sessions.add(sid);
      res.setHeader('Set-Cookie', 'token=' + sid + '; HttpOnly; Path=/');
      res.end('ok');
    });
  }
  if (req.url === '/profile' && !sessions.has(session(req))) {
    res.statusCode = 401; return res.end('Unauthorized');
  }
  if (req.method === 'POST' && req.url === '/profile') {
    return body(req, b => {
      sessions.delete(session(req));
      const sid = crypto.randomBytes(8).toString('hex');
      sessions.add(sid);
      stored = String(b.username || '');
      res.setHeader('Set-Cookie', 'token=' + sid + '; HttpOnly; Path=/');
      res.end('saved');
    });
  }
  if (req.method === 'GET' && req.url === '/profile') {
    const match = stored.match(/^#\{(.*)\}$/);
    if (!match) return res.end(stored);
    return res.end(String(eval(match[1])));
  }
  res.statusCode = 404; res.end('missing');
}).listen(process.env.PORT || 3000, '0.0.0.0');
"#;
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"stored-replay-fixture","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    write(dir.path(), "server.js", source);
    let probe = Probe {
        method: Method::Get,
        path: "/profile".to_owned(),
        entry: Entry::Body(Some("username".to_owned())),
        class: VulnClass::CodeInjection,
        siblings: Vec::new(),
        gate_paths: Vec::new(),
        url_query_params: Vec::new(),
        read_suffix: None,
        read_filename_suffix: None,
        envelope: None,
        doc_envelope: None,
        lists_dir: false,
        removes: false,
        removes_dir: false,
        creates: false,
        archive_upload: false,
        appended_param: None,
        path_fillers: Vec::new(),
        body_requires: Vec::new(),
        body_object: false,
        body_query_override: None,
        sql: None,
        sql_value: None,
        array_element: false,
        appended_fields: Vec::new(),
        removed_child_marker: None,
        proto_pollution: None,
        alt_paths: Vec::new(),
        auth: Some(AuthBootstrap {
            cookie: "token".to_owned(),
            register_paths: vec!["/register".to_owned()],
            login_paths: vec!["/login".to_owned()],
            default_credentials: false,
            route_gate: true,
        }),
        multipart: None,
        through: super::super::plan::Through::Nothing,
        cmd_quote: None,
        cmd_dir_segment: false,
        nosql_lookup: false,
        nosql_inserts_before_sink: false,
        nosql_mutates: false,
        decode_base64: None,
        allow_tokens: Vec::new(),
        loose_check: None,
        stored_write: Some(StoredWrite {
            method: Method::Post,
            path: "/profile".to_owned(),
            entry: Entry::Body(Some("username".to_owned())),
        }),
        query_dispatch: Vec::new(),
        text_wrap: Some(TextWrap {
            prefix: "#{".to_owned(),
            suffix: "}".to_owned(),
        }),
        mcp: None,
        element_body: None,
        token_forge: None,
        page: None,
    };
    let mut session = Session::start(dir.path()).expect("the stored fixture should start");
    let initial = session.exercise(&probe);
    assert!(
        matches!(initial, Outcome::Verified { .. }),
        "the stored exploit should verify first, got {initial:?}"
    );
    session
        .relaunch_with_files_allowing_removed_sink(
            &[("server.js".to_owned(), source.to_owned())],
            false,
        )
        .expect("the fixture should relaunch and invalidate its in-memory sessions");
    let replay = session.replay_verified_attempt(&probe);
    session.teardown();
    assert!(
        matches!(replay, Outcome::Verified { .. }),
        "the stored replay must reauthenticate and repeat write plus read, got {replay:?}"
    );
}

#[test]
fn an_authenticated_exact_replay_refreshes_its_session_after_relaunch() {
    use super::super::Outcome;
    use super::super::plan::{AuthBootstrap, Entry, Method, Probe};
    use jss_core::VulnClass;

    if !available() {
        eprintln!("verify authenticated replay end-to-end: skipped (no Docker daemon reachable)");
        return;
    }
    let source = r#"const http = require('http');
const crypto = require('crypto');
const users = new Map();
const sessions = new Set();
function body(req, done) {
  let raw = '';
  req.on('data', c => raw += c);
  req.on('end', () => {
    try { done(JSON.parse(raw || '{}')); }
    catch (_) { done(Object.fromEntries(new URLSearchParams(raw))); }
  });
}
function session(req) {
  return ((req.headers.cookie || '').match(/(?:^|; )token=([^;]+)/) || [])[1];
}
http.createServer((req, res) => {
  if (req.method === 'POST' && req.url === '/register') {
    return body(req, b => { users.set(b.email, b.password); res.end('ok'); });
  }
  if (req.method === 'POST' && req.url === '/login') {
    return body(req, b => {
      if (!b.email || users.get(b.email) !== b.password) { res.statusCode = 401; return res.end('no'); }
      const sid = crypto.randomBytes(8).toString('hex');
      sessions.add(sid);
      res.setHeader('Set-Cookie', 'token=' + sid + '; HttpOnly; Path=/');
      res.end('ok');
    });
  }
  const u = new URL(req.url, 'http://localhost');
  if (u.pathname === '/run' && !sessions.has(session(req))) {
    res.statusCode = 401; return res.end('Unauthorized');
  }
  if (u.pathname === '/run') {
    try { return res.end(String(eval(u.searchParams.get('code') || ''))); }
    catch (_) { res.statusCode = 400; return res.end('bad'); }
  }
  res.statusCode = 404; res.end('missing');
}).listen(process.env.PORT || 3000, '0.0.0.0');
"#;
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"authenticated-replay-fixture","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    write(dir.path(), "server.js", source);
    let probe = Probe {
        method: Method::Get,
        path: "/run".to_owned(),
        entry: Entry::Query("code".to_owned()),
        class: VulnClass::CodeInjection,
        siblings: Vec::new(),
        gate_paths: Vec::new(),
        url_query_params: Vec::new(),
        read_suffix: None,
        read_filename_suffix: None,
        envelope: None,
        doc_envelope: None,
        lists_dir: false,
        removes: false,
        removes_dir: false,
        creates: false,
        archive_upload: false,
        appended_param: None,
        path_fillers: Vec::new(),
        body_requires: Vec::new(),
        body_object: false,
        body_query_override: None,
        sql: None,
        sql_value: None,
        array_element: false,
        appended_fields: Vec::new(),
        removed_child_marker: None,
        proto_pollution: None,
        alt_paths: Vec::new(),
        auth: Some(AuthBootstrap {
            cookie: "token".to_owned(),
            register_paths: vec!["/register".to_owned()],
            login_paths: vec!["/login".to_owned()],
            default_credentials: false,
            route_gate: true,
        }),
        multipart: None,
        through: super::super::plan::Through::Nothing,
        cmd_quote: None,
        cmd_dir_segment: false,
        nosql_lookup: false,
        nosql_inserts_before_sink: false,
        nosql_mutates: false,
        decode_base64: None,
        allow_tokens: Vec::new(),
        loose_check: None,
        stored_write: None,
        query_dispatch: Vec::new(),
        text_wrap: None,
        mcp: None,
        element_body: None,
        token_forge: None,
        page: None,
    };
    let mut session = Session::start(dir.path()).expect("the authenticated fixture should start");
    let initial = session.exercise(&probe);
    assert!(
        matches!(initial, Outcome::Verified { .. }),
        "the authenticated exploit should verify first, got {initial:?}"
    );
    session
        .relaunch_with_files_allowing_removed_sink(
            &[("server.js".to_owned(), source.to_owned())],
            false,
        )
        .expect("the fixture should relaunch and invalidate its in-memory sessions");
    let replay = session.replay_verified_attempt(&probe);
    session.teardown();
    assert!(
        matches!(replay, Outcome::Verified { .. }),
        "the exact replay must mint a fresh credential, got {replay:?}"
    );
}

#[test]
fn a_file_read_poc_decodes_only_the_returned_container_file() {
    let signal = Signal::Base64FileRead {
        path: "/etc/shadow".to_owned(),
        encoded_prefix: "cm9vdDo".to_owned(),
        decoded_prefix: "root:".to_owned(),
    };
    let write = Attempt {
        verb: "POST",
        target: "/profile".to_owned(),
        body: Some(
            r##"{"username":"#{require('fs').readFileSync('/etc/shadow').toString('base64')}"}"##
                .to_owned(),
        ),
        headers: vec![("Cookie".to_owned(), "token=old".to_owned())],
        signal: signal.clone(),
    };
    let read = Attempt {
        verb: "GET",
        target: "/profile".to_owned(),
        body: None,
        headers: vec![("Cookie".to_owned(), "token=new".to_owned())],
        signal,
    };
    let command = stored_reproduction_command(&write, &read, 3000);
    assert!(
        command.contains("grep -E -m 1 -o -- 'cm9vdDo[A-Za-z0-9+/=]*' | base64 -d"),
        "{command}"
    );
    assert!(
        command.find("Cookie: $JSS_COOKIE").unwrap() < command.find("| grep -E -m 1").unwrap(),
        "{command}"
    );
}

#[test]
fn a_node_config_unsafe_profile_is_selected_only_when_the_repository_declares_it() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("config")).unwrap();
    std::fs::write(
        root.path().join("package.json"),
        r#"{"dependencies":{"config":"^3.3.12"}}"#,
    )
    .unwrap();
    std::fs::write(
        root.path().join("config/unsafe.yml"),
        "features:\n  dangerousRoutes: true\n",
    )
    .unwrap();

    let env = repository_verification_env(root.path()).unwrap();
    assert_eq!(env.name, "NODE_ENV");
    assert_eq!(env.value, "unsafe");
    assert!(!env.directory);

    std::fs::write(root.path().join("package.json"), r#"{"dependencies":{}}"#).unwrap();
    assert_eq!(repository_verification_env(root.path()), None);
}

#[test]
fn a_multipart_poc_uses_readable_form_arguments_with_a_real_file() {
    let body = "--jsspector-form-boundary\r\n\
                    Content-Disposition: form-data; name=\"destination\"\r\n\r\n\
                    ../../outside\r\n\
                    --jsspector-form-boundary\r\n\
                    Content-Disposition: form-data; name=\"document\"; filename=\"jsspector-upload.bin\"\r\n\
                    Content-Type: application/octet-stream\r\n\r\n\
                    jsspector-upload\r\n\
                    --jsspector-form-boundary--\r\n";
    let attempt = Attempt {
        verb: "POST",
        target: "/upload".to_owned(),
        body: Some(body.to_owned()),
        headers: vec![(
            "Content-Type".to_owned(),
            "multipart/form-data; boundary=jsspector-form-boundary".to_owned(),
        )],
        signal: Signal::InResponse,
    };
    let command = curl_command(&attempt, 8000);
    assert!(
        command
            .starts_with("printf %s 'jsspector-upload' > /tmp/jsspector-upload.bin\nTARGET_HOST=")
    );
    assert!(command.contains("--form 'destination=../../outside'"));
    assert!(command.contains(
            "--form 'document=@/tmp/jsspector-upload.bin;filename=jsspector-upload.bin;type=application/octet-stream'"
        ));
    assert!(!command.contains("--data-raw"), "{command}");
    assert!(
        !command.contains("boundary=jsspector-form-boundary"),
        "{command}"
    );
}

#[test]
fn docker_args_label_resource_creation_only() {
    let label = "monitor_42-a";
    let expected_label = format!("{VERIFY_RUN_LABEL_KEY}={label}");
    assert_eq!(
        docker_args_with_label(&["run", "-d", "--name", "app", "image"], Some(label)),
        [
            "run",
            "--label",
            &expected_label,
            "-d",
            "--name",
            "app",
            "image"
        ]
    );
    assert_eq!(
        docker_args_with_label(&["network", "create", "--internal", "net"], Some(label)),
        [
            "network",
            "create",
            "--label",
            &expected_label,
            "--internal",
            "net"
        ]
    );
    assert_eq!(
        docker_args_with_label(&["build", "-t", "image", "-f", "-", "."], Some(label)),
        [
            "build",
            "--label",
            &expected_label,
            "-t",
            "image",
            "-f",
            "-",
            "."
        ]
    );
}

#[test]
fn docker_args_without_label_preserves_every_argument() {
    for args in [
        vec!["run", "-d", "image", "argument with spaces"],
        vec!["network", "create", "--internal", "net"],
        vec!["build", "-t", "image", "-f", "-", "."],
    ] {
        assert_eq!(docker_args_with_label(&args, None), args);
    }
}

#[test]
fn docker_args_reject_invalid_labels_and_accept_the_length_limit() {
    let oversized = "a".repeat(65);
    for label in ["", " ", "a=b", "a/b", "a.b", "a\nb", "café", &oversized] {
        assert_eq!(
            docker_args_with_label(&["run", "image"], Some(label)),
            ["run", "image"]
        );
    }
    let longest = "a".repeat(64);
    let expected = format!("{VERIFY_RUN_LABEL_KEY}={longest}");
    assert_eq!(
        docker_args_with_label(&["run", "image"], Some(&longest)),
        ["run", "--label", &expected, "image"]
    );
}

#[test]
fn docker_args_leave_existing_resource_operations_unaffected() {
    for args in [
        vec!["exec", "app", "node", "driver.js"],
        vec!["info", "--format", "{{.ServerVersion}}"],
        vec!["rm", "-f", "app"],
        vec!["rmi", "-f", "image"],
        vec!["network", "rm", "net"],
        vec!["logs", "--tail", "50", "app"],
        vec!["inspect", "-f", "{{.State.Running}}", "app"],
        vec![],
    ] {
        assert_eq!(docker_args_with_label(&args, Some("run_42")), args);
    }
}

#[test]
fn mongo_connection_strings_yield_the_database_name() {
    let mut out = Vec::new();
    // An inline connection string, single-quoted as in the app's own source.
    extract_mongo_databases("mongoose.connect('mongodb://localhost/aggTest');", &mut out);
    assert_eq!(out, vec!["aggTest".to_owned()]);

    // Credentials, a port, and query options around the database name.
    out.clear();
    extract_mongo_databases(
        "const u = \"mongodb://user:pass@db:27017/mydb?retryWrites=true\";",
        &mut out,
    );
    assert_eq!(out, vec!["mydb".to_owned()]);

    // SRV scheme.
    out.clear();
    extract_mongo_databases("mongodb+srv://cluster.example.net/shop", &mut out);
    assert_eq!(out, vec!["shop".to_owned()]);

    // No database path, and an interpolated name (illegal characters) contribute nothing, so
    // nothing unsafe can reach the profiling script that interpolates the name.
    out.clear();
    extract_mongo_databases("mongodb://localhost:27017", &mut out);
    extract_mongo_databases("mongodb://host/${dbName}", &mut out);
    assert!(out.is_empty());
}

#[test]
fn request_spec_is_valid_json_for_a_body() {
    let attempt = Attempt {
        verb: "POST",
        target: "/fetch".to_owned(),
        body: Some("{\"url\":\"http://jss-marker/t\"}".to_owned()),
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        signal: Signal::ServiceReached("t".to_owned()),
    };
    let spec = request_spec(&attempt, 3000, true, false);
    // Round-trips as JSON (the driver does the same parse).
    let value: serde_json::Value = serde_json::from_str(&spec).unwrap();
    assert_eq!(value["method"], "POST");
    assert_eq!(value["port"], 3000);
    assert_eq!(value["headers"]["Content-Type"], "application/json");
    assert_eq!(value["body"], "{\"url\":\"http://jss-marker/t\"}");
    assert_eq!(value["tls"], false);
    assert!(request_spec(&attempt, 3000, true, true).contains("\"tls\":true"));
    // The forwarding headers de-bucket a rate limiter and present the TLS-terminating proxy's
    // scheme by default, but both are suppressed on the loopback-origin retry so a genuine
    // loopback request carries no forged proxy hop.
    assert!(value["headers"].get("X-Forwarded-For").is_some());
    assert_eq!(value["headers"]["X-Forwarded-Proto"], "https");
    let loopback = request_spec(&attempt, 3000, false, false);
    let loopback_value: serde_json::Value = serde_json::from_str(&loopback).unwrap();
    assert!(loopback_value["headers"].get("X-Forwarded-For").is_none());
    assert!(loopback_value["headers"].get("X-Forwarded-Proto").is_none());
}

#[test]
fn archive_payload_is_a_valid_stored_zip_and_binary_request() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    let archive = stored_zip("../../outside/canary", b"marker");
    assert_eq!(&archive[..4], b"PK\x03\x04");
    assert!(archive.windows(4).any(|window| window == b"PK\x01\x02"));
    assert_eq!(
        &archive[archive.len() - 22..archive.len() - 18],
        b"PK\x05\x06"
    );

    let body = multipart_file(
        "boundary",
        "file",
        "payload.zip",
        "application/zip",
        &archive,
    );
    let spec = binary_request_spec(
        3000,
        "POST",
        "/upload",
        &[(
            "Content-Type".to_owned(),
            "multipart/form-data; boundary=boundary".to_owned(),
        )],
        &body,
        false,
    );
    let value: serde_json::Value = serde_json::from_str(&spec).unwrap();
    assert_eq!(value["method"], "POST");
    assert_eq!(value["path"], "/upload");
    assert_eq!(value["bodyBase64"], base64(&body));
    assert!(value["body"].is_null());
}

#[test]
fn marker_hit_preserves_target_request_metadata_for_the_public_relay() {
    let logs = concat!(
        "ordinary output\n",
        "MARKER {\"method\":\"NOTIFY\",\"path\":\"/other\",",
        "\"userAgent\":null}\n",
        "MARKER {\"method\":\"GET\",\"path\":\"/run-token-2\",",
        "\"userAgent\":\"ExampleApp/6.0 (https://app.example)\"}\n",
    );
    let hit = marker_hit(logs, "run-token-2").unwrap();
    assert_eq!(
        hit,
        MarkerHit {
            method: "GET".to_owned(),
            path: "/run-token-2".to_owned(),
            user_agent: Some("ExampleApp/6.0 (https://app.example)".to_owned()),
        }
    );
    let args = callback_relay_args("https://token.callback.satori.ci/run-token-2", &hit);
    assert!(
        args.windows(2)
            .any(|pair| { pair == ["--header", "X-Satori-Callback-Relay: isolated-target"] })
    );
    assert!(
        args.windows(2)
            .any(|pair| { pair == ["--header", "X-Satori-Original-Method: GET"] })
    );
    assert!(
        args.windows(2)
            .any(|pair| { pair == ["--user-agent", "ExampleApp/6.0 (https://app.example)"] })
    );
}

#[test]
fn marker_hit_ignores_unstructured_and_wrong_token_lines() {
    let logs = "MARKER /run-token-2\n\
                    MARKER {\"method\":\"GET\",\"path\":\"/other\",\"userAgent\":null}\n";
    assert!(marker_hit(logs, "run-token-2").is_none());
    assert_eq!(safe_method("GET"), Some("GET"));
    assert_eq!(safe_method("GET\r\nInjected"), None);
    assert_eq!(safe_user_agent(Some("bad\r\nheader")), None);
}

#[test]
fn marker_hit_count_distinguishes_a_fresh_callback_from_a_stale_one() {
    let once = "MARKER {\"method\":\"GET\",\"path\":\"/run-token-2\",\"userAgent\":null}\n";
    let twice = format!("{once}{once}");
    assert_eq!(marker_hit_count(once, "run-token-2"), 1);
    assert_eq!(marker_hit_count(&twice, "run-token-2"), 2);
    assert_eq!(marker_hit_count(&twice, "another-token"), 0);
}

#[test]
fn a_browser_load_is_credited_only_with_a_callback_it_caused() {
    let callback = "MARKER {\"method\":\"GET\",\"path\":\"/run-token-2\",\"userAgent\":null}\n";
    let sink = "MARKER {\"method\":\"GET\",\"path\":\"/jss-sink-7\",\"userAgent\":null}\n";
    // An earlier load of the same probe reached the marker; this load only ran the planned sink.
    let before = callback.to_owned();
    let after = format!("{callback}{sink}");
    assert!(!fresh_marker_hit(&before, &after, "run-token-2"));
    // This load reached it again: that record is its own.
    let after = format!("{callback}{sink}{callback}");
    assert!(fresh_marker_hit(&before, &after, "run-token-2"));
    assert!(fresh_marker_hit("", callback, "run-token-2"));
}

#[test]
fn blind_command_output_requires_a_valid_url_encoded_id_result() {
    let logs = concat!(
        "MARKER {\"method\":\"GET\",\"path\":\"/run-token-2\",\"userAgent\":null}\n",
        "MARKER {\"method\":\"GET\",\"path\":\"/run-token-2/id/not-id\",\"userAgent\":null}\n",
        "MARKER {\"method\":\"GET\",\"path\":\"/run-token-2/id/uid%3D1000%28node%29%20gid%3D1000%28node%29%20groups%3D1000%28node%29\",\"userAgent\":null}\n",
    );
    assert_eq!(
        captured_id_output(logs, "run-token-2").as_deref(),
        Some("uid=1000(node) gid=1000(node) groups=1000(node)")
    );
    assert!(captured_id_output(logs, "wrong-token").is_none());
    assert!(
        captured_id_output(
            "MARKER {\"method\":\"GET\",\"path\":\"/run-token-2/id/%ZZ\",\"userAgent\":null}\n",
            "run-token-2"
        )
        .is_none()
    );
}

#[test]
fn a_call_that_comes_after_the_answer_is_waited_for() {
    let reads = std::cell::Cell::new(0);
    let third = || {
        reads.set(reads.get() + 1);
        (reads.get() == 3).then_some("uid=0")
    };
    assert_eq!(awaited(LATE_CALL, third), Some("uid=0"));
    reads.set(0);
    // In a long list the log is read once.
    assert_eq!(awaited(Duration::ZERO, third), None);
    assert_eq!(reads.get(), 1);
}

#[test]
fn public_callback_evidence_requires_an_exact_token_path() {
    let body = br#"{"interactions":[
            {"protocol":"dns","path":null},
            {"protocol":"http","path":"/wrong-token"},
            {"protocol":"http","path":"/prefix/run-token-2"}
        ]}"#;
    assert!(callback_response_contains(body, "run-token-2"));
    assert!(!callback_response_contains(body, "run-token"));
    assert!(!callback_response_contains(b"not json", "run-token-2"));
}

#[test]
fn public_callback_polling_is_limited_to_attempts_that_name_its_host() {
    let attempt = Attempt {
        verb: "POST",
        target: "/fetch".to_owned(),
        body: Some("{\"url\":\"https://abc.callback.satori.ci/probe\"}".to_owned()),
        headers: Vec::new(),
        signal: Signal::ServiceReached("probe".to_owned()),
    };
    assert!(attempt_mentions_host(&attempt, "abc.callback.satori.ci"));
    assert!(!attempt_mentions_host(&attempt, "other.callback.satori.ci"));
    let normalized = normalized_callback_attempt(&attempt, Some("abc.callback.satori.ci"));
    assert_eq!(
        normalized.body.as_deref(),
        Some("{\"url\":\"https://CALLBACK_HOST/probe\"}")
    );
    assert!(!format!("{normalized:?}").contains("abc.callback.satori.ci"));
}

#[test]
fn marker_certificate_validates_private_and_callback_hostnames_only() {
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("marker.crt");
    let key = dir.path().join("marker.key");
    std::fs::write(&cert, MARKER_CERT).unwrap();
    std::fs::write(&key, MARKER_KEY).unwrap();
    let cert_public = std::process::Command::new("openssl")
        .args(["x509", "-in"])
        .arg(&cert)
        .args(["-noout", "-pubkey"])
        .output()
        .expect("OpenSSL is required to validate the marker certificate");
    let key_public = std::process::Command::new("openssl")
        .args(["pkey", "-in"])
        .arg(&key)
        .args(["-pubout"])
        .output()
        .expect("OpenSSL is required to validate the marker key");
    assert!(cert_public.status.success());
    assert!(key_public.status.success());
    assert_eq!(cert_public.stdout, key_public.stdout);

    // `openssl x509 -checkhost` reports its verdict on stdout ("does match" / "does NOT match"),
    // and OpenSSL 3.0 exits 0 either way; other builds signal it only through the exit status.
    // Trust the printed verdict when there is one, the exit status otherwise.
    let validates = |hostname: &str| {
        let output = std::process::Command::new("openssl")
            .args(["x509", "-in"])
            .arg(&cert)
            .args(["-noout", "-checkhost", hostname])
            .output()
            .expect("OpenSSL is required to validate the marker certificate");
        let verdict = String::from_utf8_lossy(&output.stdout);
        if verdict.contains("does NOT match") {
            false
        } else if verdict.contains("does match") {
            true
        } else {
            output.status.success()
        }
    };

    assert!(validates("jss-marker"));
    assert!(validates(
        "0123456789abcdef0123456789abcdef.callback.satori.ci"
    ));
    assert!(!validates("callback.satori.ci"));
    assert!(!validates(
        "nested.0123456789abcdef0123456789abcdef.callback.satori.ci"
    ));
}

#[test]
fn a_module_worker_installs_in_its_own_package_not_the_repo_root() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // A monorepo whose worker package declares its runtime dependency (`hono`) but no `start`
    // script: its `fetch` default export is served through the worker-host shim. `app_dir` must
    // select the worker package so `npm install` installs `hono` where the shim loads it, not the
    // repo root where it is never declared.
    write(root, "package.json", r#"{"private":true}"#);
    write(
        root,
        "workers/newsletter/package.json",
        r#"{"private":true,"dependencies":{"hono":"^4"}}"#,
    );
    write(
        root,
        "workers/newsletter/src/index.ts",
        "import { Hono } from 'hono';\nconst app = new Hono();\n\
             export default { async fetch(request, env, ctx) { return app.fetch(request, env, ctx); } };\n",
    );
    assert_eq!(
        app_dir(
            root,
            std::path::Path::new("workers/newsletter/src/index.ts")
        ),
        std::path::Path::new("workers/newsletter"),
    );
}

#[test]
fn mongo_sidecar_is_selected_from_declared_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"dependencies":{"mongoose":"8"}}"#,
    );
    assert!(db_service(dir.path()));
    write(
        dir.path(),
        "package.json",
        r#"{"dependencies":{"express":"5"}}"#,
    );
    assert!(!db_service(dir.path()));
    let env = db_connection_env();
    assert!(env.iter().any(|(name, value)| {
        name == "MONGODB_URI" && value == "mongodb://mongo:27017/jssverifydb"
    }));
    assert!(local_db_connection_env().iter().any(|(name, value)| {
        name == "MONGODB_URI" && value == "mongodb://127.0.0.1:27017/jssverifydb"
    }));
}

#[test]
fn redis_sidecar_is_selected_from_declared_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"dependencies":{"ioredis":"5"}}"#,
    );
    assert!(redis_service(dir.path()));
    write(
        dir.path(),
        "package.json",
        r#"{"dependencies":{"express":"5"}}"#,
    );
    assert!(!redis_service(dir.path()));
    let env = redis_connection_env();
    assert!(
        env.iter()
            .any(|(name, value)| name == "REDIS_URL" && value == "redis://redis:6379")
    );
    assert!(
        local_redis_connection_env()
            .iter()
            .any(|(name, value)| { name == "REDIS_URL" && value == "redis://127.0.0.1:6379" })
    );
}

#[test]
fn local_runtime_launches_without_an_uninstalled_redis_and_records_the_gap() {
    // A declared client with a local server starts the sidecar and needs no caveat.
    assert_eq!(local_redis_plan(true, true), (true, None));
    // No declared client: nothing to start, nothing missing.
    assert_eq!(local_redis_plan(false, false), (false, None));
    assert_eq!(local_redis_plan(false, true), (false, None));
    // A declared client without `redis-server` no longer refuses to launch: the app runs without
    // Redis connection settings, and the gap is recorded.
    let (start, missing) = local_redis_plan(true, false);
    assert!(!start);
    assert!(missing.is_some_and(|note| note.contains("redis-server")));
}

#[test]
fn an_app_that_runs_compiled_typescript_is_rebuilt_with_tsc() {
    let dir = tempfile::tempdir().unwrap();
    let app = dir.path();
    let manifest = |start: &str, deps: &str| {
        std::fs::write(
                app.join("package.json"),
                format!(
                    r#"{{"scripts":{{"start":"{start}","build":"npm run build:frontend && npm run build:server"}},"devDependencies":{{{deps}}}}}"#
                ),
            )
            .unwrap();
    };
    std::fs::write(
            app.join("tsconfig.json"),
            "{\n  // compiled server\n  \"compilerOptions\": { \"rootDir\": \"./\", \"outDir\": \"./build\" }\n}\n",
        )
        .unwrap();
    manifest("node build/app", r#""typescript":"^5""#);
    assert_eq!(typescript_build(app), Some(false));
    // Run from source, or without the compiler installed: the build script stays in charge.
    manifest("tsx app.ts", r#""typescript":"^5""#);
    assert_eq!(typescript_build(app), None);
    manifest("node build/app", r#""tsx":"^4""#);
    assert_eq!(typescript_build(app), None);
    std::fs::write(
        app.join("tsconfig.json"),
        r#"{"compilerOptions":{"outDir":"dist","noEmitOnError": true}}"#,
    )
    .unwrap();
    manifest("node ./dist/index.js", r#""typescript":"^5""#);
    assert_eq!(typescript_build(app), Some(true));
}

#[test]
fn a_change_the_compiler_did_not_emit_is_rejected_not_tried() {
    let tsc = |no_emit_on_error| Rebuild {
        workdir: "/app".to_owned(),
        command: TSC_COMMAND.to_owned(),
        typescript: Some(no_emit_on_error),
    };
    assert!(tsc(false).check(true, "").is_ok());
    // Type errors still emit, unless the project turns that off.
    let typed = "routes/login.ts(3,7): error TS2322: Type 'number' is not assignable";
    assert!(tsc(false).check(false, typed).is_ok());
    assert!(tsc(true).check(false, typed).is_err());
    // A compiler that did not run at all leaves the old code running.
    let missing = tsc(false)
        .check(false, "npm error could not determine executable to run")
        .unwrap_err();
    assert!(missing.contains("does not compile"), "{missing}");
    // The app's own build script stays best effort.
    let script = Rebuild {
        workdir: "/app".to_owned(),
        command: "npm run build --if-present || true".to_owned(),
        typescript: None,
    };
    assert!(script.check(false, "ng build failed").is_ok());
}

#[test]
fn provisioned_service_binaries_come_first_on_path() {
    let first = std::path::PathBuf::from("/opt/jss-a/bin");
    let second = std::path::PathBuf::from("/opt/jss-b/bin");
    let path = path_with_tool_dirs(&[first.clone(), second.clone()]);
    let parts: Vec<_> = std::env::split_paths(&path).collect();
    assert_eq!(parts.first(), Some(&first));
    assert_eq!(parts.get(1), Some(&second));
    // The inherited PATH follows, so everything else resolves as before.
    if let Some(inherited) = std::env::var_os("PATH") {
        assert_eq!(
            parts.get(2..).map(<[_]>::to_vec),
            Some(std::env::split_paths(&inherited).collect::<Vec<_>>())
        );
    }
}

#[test]
fn mongosh_is_fetched_as_the_standalone_build_for_the_host() {
    assert_eq!(
        mongosh_platform("linux", "x86_64"),
        Some(("linux-x64", "tgz"))
    );
    assert_eq!(
        mongosh_platform("linux", "aarch64"),
        Some(("linux-arm64", "tgz"))
    );
    assert_eq!(
        mongosh_platform("macos", "aarch64"),
        Some(("darwin-arm64", "zip"))
    );
    assert_eq!(
        mongosh_platform("macos", "x86_64"),
        Some(("darwin-x64", "zip"))
    );
    assert_eq!(mongosh_platform("windows", "x86_64"), None);
}

#[test]
fn driver_metadata_line_yields_status_and_set_cookie() {
    let stderr =
        "some log\n__JSS_META__{\"status\":401,\"setCookie\":[\"auth_token=abc; HttpOnly\"]}\n";
    let (status, cookies) = parse_driver_meta(stderr);
    assert_eq!(status, Some(401));
    assert_eq!(cookies, vec!["auth_token=abc; HttpOnly".to_owned()]);
    // A single-string Set-Cookie and a zero/absent status are handled.
    let (status, cookies) = parse_driver_meta("__JSS_META__{\"status\":0,\"setCookie\":\"x=y\"}");
    assert_eq!(status, None);
    assert_eq!(cookies, vec!["x=y".to_owned()]);
    // No metadata line: nothing parsed.
    assert_eq!(parse_driver_meta("connection refused"), (None, Vec::new()));
}

#[test]
fn declared_bun_runtime_is_read_from_the_manifest() {
    let dir = tempfile::tempdir().unwrap();
    // `packageManager` pins the exact release; its integrity suffix is not part of the version.
    write(
        dir.path(),
        "package.json",
        r#"{"packageManager":"bun@1.4.4+sha512.abc","engines":{"bun":">=1.2"}}"#,
    );
    assert_eq!(declared_bun_spec(dir.path()).as_deref(), Some("1.4.4"));
    // Otherwise the engines range is honored as an npm range.
    write(
        dir.path(),
        "package.json",
        r#"{"engines":{"bun":">=1.2.0"}}"#,
    );
    assert_eq!(declared_bun_spec(dir.path()).as_deref(), Some(">=1.2.0"));
    // A Bun launcher with no pin uses the current release.
    write(
        dir.path(),
        "package.json",
        r#"{"scripts":{"start":"cross-env NODE_ENV=production bun server.js"}}"#,
    );
    assert_eq!(declared_bun_spec(dir.path()).as_deref(), Some("latest"));
    // A Node package, or one that only mentions the word, asks for nothing.
    write(
        dir.path(),
        "package.json",
        r#"{"packageManager":"pnpm@9.0.0","scripts":{"start":"node bun-server.js","build":"echo bun"}}"#,
    );
    assert_eq!(declared_bun_spec(dir.path()), None);
    // A Bun lockfile alone also declares the runtime.
    write(dir.path(), "bun.lock", "{}");
    assert_eq!(declared_bun_spec(dir.path()).as_deref(), Some("latest"));
}

#[test]
fn declared_bun_spec_never_becomes_a_flag_or_non_registry_specifier() {
    let dir = tempfile::tempdir().unwrap();
    for hostile in [
        r#"{"packageManager":"bun@--registry=http://evil"}"#,
        r#"{"packageManager":"bun@https://evil/bun.tgz"}"#,
        r#"{"engines":{"bun":"github:evil/bun"}}"#,
        r#"{"engines":{"bun":"1.0; rm -rf /"}}"#,
    ] {
        write(dir.path(), "package.json", hostile);
        assert_eq!(declared_bun_spec(dir.path()), None, "{hostile}");
    }
}

#[test]
fn docker_image_installs_the_declared_bun_before_package_scripts() {
    let canary = Canary::new("tok".to_owned());
    let file = dockerfile(
        "node:22-slim",
        "/app",
        "/app",
        &canary,
        r#"["npm","start"]"#,
        3000,
        PackageManager::Npm,
        None,
        false,
        Some(">=1.2 <2"),
        &[],
        PackageStore::Off,
    );
    let bun = file
        .find("npm install --global 'bun@>=1.2 <2'")
        .expect("Bun install");
    let dependencies = file.find("npm ci").expect("dependency install");
    assert!(bun < dependencies, "{file}");
}

#[test]
fn clean_git_images_have_a_stable_cache_tag_and_dirty_trees_do_not() {
    use sha2::Digest;
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"scripts":{"start":"node app.js"}}"#,
    );
    for args in [
        vec!["init", "-q"],
        vec!["config", "user.email", "jsspector@example.invalid"],
        vec!["config", "user.name", "JSSpector"],
        vec!["add", "package.json"],
        vec!["commit", "-qm", "fixture"],
    ] {
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(dir.path())
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    let context = dir.path().to_str().unwrap();
    let first = reusable_image_tag("FROM node:22-slim\n", context, &mut sha2::Sha256::new());
    let second = reusable_image_tag("FROM node:22-slim\n", context, &mut sha2::Sha256::new());
    assert_eq!(first, second);
    assert!(first.unwrap().starts_with("jsspector-verify-cache:"));
    write(dir.path(), "app.js", "console.log('dirty')");
    assert_eq!(
        reusable_image_tag("FROM node:22-slim\n", context, &mut sha2::Sha256::new()),
        None
    );
}

#[test]
fn a_typescript_start_target_is_missing_until_its_compiler_emits_it() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"scripts":{"start":"node build/app"},"devDependencies":{"typescript":"*"}}"#,
    );
    write(
        dir.path(),
        "tsconfig.json",
        r#"{"compilerOptions":{"outDir":"./build"}}"#,
    );

    assert_eq!(typescript_build(dir.path()), Some(false));
    assert!(missing_node_start_target(dir.path()));
    write(dir.path(), "build/app.js", "console.log('ready')");
    assert!(!missing_node_start_target(dir.path()));
}

#[test]
fn a_finding_file_that_only_exports_its_server_falls_back_to_the_start_script() {
    // `server/app.mjs` constructs and listens inside an exported helper; the project starts it
    // through `server/cli.mjs`. Launched in place it exits silently, so the root script is retried.
    let module = "import express from 'express';\nconst app = express();\n\
                  const relay = { start(port) { return app.listen(port); } };\n\
                  export const SLOW = new Set();\nexport { relay };\n";
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "server/app.mjs", module);
    write(
        dir.path(),
        "server/cli.mjs",
        "import { relay } from './app.mjs';\nrelay.start(3000);\n",
    );
    write(
        dir.path(),
        "package.json",
        r#"{"type":"module","scripts":{"start":"node server/cli.mjs"}}"#,
    );
    let app = app_dir(dir.path(), std::path::Path::new("server/app.mjs"));
    assert_eq!(app, std::path::Path::new("server"));
    assert_eq!(
        start_script_retry(
            dir.path(),
            &app,
            Some(std::path::Path::new("server/app.mjs"))
        ),
        Some(std::path::PathBuf::new())
    );

    // The app's own package start script when it has one that differs from the in-place launch.
    let own = tempfile::tempdir().unwrap();
    write(own.path(), "legacy/src/libraryServer.js", module);
    write(
        own.path(),
        "legacy/package.json",
        r#"{"scripts":{"start":"node src/app.js"}}"#,
    );
    write(
        own.path(),
        "legacy/src/app.js",
        "require('./libraryServer.js');\n",
    );
    assert_eq!(
        start_script_retry(
            own.path(),
            std::path::Path::new("legacy"),
            Some(std::path::Path::new("legacy/src/libraryServer.js"))
        ),
        Some(std::path::PathBuf::from("legacy"))
    );

    // A front-end dev server would answer on an unrelated port: no retry.
    let frontend = tempfile::tempdir().unwrap();
    write(frontend.path(), "server/app.mjs", module);
    write(
        frontend.path(),
        "package.json",
        r#"{"scripts":{"start":"vite"}}"#,
    );
    assert_eq!(
        start_script_retry(
            frontend.path(),
            std::path::Path::new("server"),
            Some(std::path::Path::new("server/app.mjs"))
        ),
        None
    );

    // Without a start script there is nothing to retry.
    let bare = tempfile::tempdir().unwrap();
    write(bare.path(), "server/app.mjs", module);
    write(bare.path(), "package.json", r#"{"name":"x"}"#);
    assert_eq!(
        start_script_retry(
            bare.path(),
            std::path::Path::new("server"),
            Some(std::path::Path::new("server/app.mjs"))
        ),
        None
    );
}

#[test]
fn documented_first_run_passwords_precede_defaults_without_reading_dotenv_secrets() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        ".env.example",
        "INITIAL_PASSWORD=change-me   # rotate after the first login\nDATABASE_PASSWORD=db-secret\n",
    );
    write(dir.path(), ".env", "INITIAL_PASSWORD=real-secret\n");
    write(
        dir.path(),
        "packages/app/.env.sample",
        "DASHBOARD_PASSWORD='dashboard-first-run' # quoted\nREDIS_PASSWORD=cache\n",
    );
    assert_eq!(
        template_login_passwords(dir.path()),
        ["change-me", "dashboard-first-run"]
    );
}

#[test]
fn provisioned_runtime_dir_is_first_on_path_and_outside_the_checkout() {
    let dir = local_bun_tool_dir(">=1.2 <2");
    assert!(dir.starts_with(std::env::temp_dir().join("jsspector-tools")));
    assert!(
        dir.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("bun-") && !name.contains(['>', '<', ' ']))
    );
    let tool = std::path::Path::new("/opt/jss-tool/bin");
    let path = path_with_tool_dir(tool);
    assert_eq!(std::env::split_paths(&path).next().as_deref(), Some(tool));
    assert!(script_invokes_bun("bun --bun next dev --port 1"));
    assert!(script_invokes_bun("npm run lint && bunx next build"));
    assert!(!script_invokes_bun("node scripts/bun-helper.js"));
}

#[test]
fn reduced_environment_never_reports_a_negative_as_not_reproduced() {
    let unavailable = vec!["Redis".to_owned()];
    // A negative result without the declared service is inconclusive.
    match qualify_reduced_environment(Outcome::NotReproduced { tried: 3 }, &unavailable) {
        Outcome::Skipped { reason } => {
            assert!(reason.contains("reduced environment") && reason.contains("Redis"));
        }
        other => panic!("expected skipped, got {}", other.label()),
    }
    // A complete environment keeps the negative verdict.
    assert!(matches!(
        qualify_reduced_environment(Outcome::NotReproduced { tried: 3 }, &[]),
        Outcome::NotReproduced { tried: 3 }
    ));
    // Skips pass through unchanged, and a reproduction is never altered or invented.
    assert!(matches!(
        qualify_reduced_environment(
            Outcome::Skipped {
                reason: "x".to_owned()
            },
            &unavailable
        ),
        Outcome::Skipped { reason } if reason == "x"
    ));
    // Launch failures name the missing service; a full environment leaves them untouched.
    assert_eq!(
        note_unavailable_services("exited".to_owned(), &unavailable),
        "exited (unavailable: Redis)"
    );
    assert_eq!(
        note_unavailable_services("exited".to_owned(), &[]),
        "exited"
    );
}

#[test]
fn driver_failures_are_inconclusive_not_negative_evidence() {
    let errors = vec!["GET /probe: driver exited".to_owned()];
    match qualify_driver_health(Outcome::NotReproduced { tried: 2 }, &errors, 1) {
        Outcome::Skipped { reason } => {
            assert!(reason.contains("inconclusive"), "{reason}");
            assert!(reason.contains("driver exited"), "{reason}");
        }
        other => panic!("expected skipped, got {}", other.label()),
    }
    assert!(matches!(
        qualify_driver_health(Outcome::NotReproduced { tried: 2 }, &[], 2),
        Outcome::NotReproduced { tried: 2 }
    ));
    assert!(matches!(
        qualify_driver_health(
            Outcome::Skipped {
                reason: "not routable".to_owned()
            },
            &errors,
            0
        ),
        Outcome::Skipped { reason } if reason == "not routable"
    ));
}

fn write(root: &std::path::Path, rel: &str, text: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn an_azure_functions_v4_app_is_launched_through_the_azure_host_shim() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // An Azure Functions v4 app: `func start` is the only launch, and the module registers HTTP
    // triggers on `app` from `@azure/functions` but binds no listener of its own.
    write(
        root,
        "package.json",
        r#"{"scripts":{"build":"webpack","start":"func start"},"main":"dist/server/index.js"}"#,
    );
    write(
        root,
        "src/index.tsx",
        "import { app } from '@azure/functions';\nimport fs from 'fs';\nimport path from 'path';\n\
             app.http('getChunks', { route: 'chunks/{*filePath}', methods: ['GET'], handler: (request) => {\n\
             const { filePath } = request.params;\n\
             return { body: fs.readFileSync(path.join(__dirname, '../client', filePath)) };\n} });\n",
    );
    assert_eq!(
        start_command(root, Some(std::path::Path::new("src/index.tsx"))).as_deref(),
        Some(r#"["node","/jss-azure-func-host.cjs","src/index.tsx"]"#),
        "the Azure Functions host launch is replaced by the Azure host shim",
    );
    assert!(manifest_launch_is_azure_functions(root));
    assert!(is_azure_functions_v4_module(&root.join("src/index.tsx")));
    // A plain Express server that happens to call `.listen(` (and never imports the SDK) is not an
    // Azure module and keeps the normal launch path.
    write(
        root,
        "server.js",
        "const app = require('express')(); app.get('/x', (q, r) => r.end()); app.listen(3000);",
    );
    assert!(!is_azure_functions_v4_module(&root.join("server.js")));
}

#[test]
fn a_module_worker_is_launched_through_the_worker_host_shim() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // A Cloudflare module worker: the default export's `fetch` handler serves the origin, the
    // manifest launch is `wrangler dev` (the Workers runtime, absent from the image), and the
    // module binds no listener of its own.
    write(
        root,
        "package.json",
        r#"{"type":"module","scripts":{"start":"wrangler dev","deploy":"wrangler deploy"}}"#,
    );
    write(
        root,
        "worker.js",
        "export default {\n  async fetch(request) {\n    const url = new URL(request.url);\n\
             return fetch(new URL(url.pathname, 'https://example.com/'));\n  }\n};\n",
    );
    assert!(is_module_worker(&root.join("worker.js")));
    assert_eq!(
        start_command(root, Some(std::path::Path::new("worker.js"))).as_deref(),
        Some(r#"["node","/jss-worker-host.mjs","worker.js"]"#),
        "the worker's fetch handler is served through the worker host shim",
    );
    // A self-contained server that binds its own listener keeps the normal launch path, even with
    // a default export, and a plain data object with a `fetch` field is not a worker.
    write(
        root,
        "server.js",
        "export default {}; require('http').createServer((q, r) => r.end()).listen(3000);",
    );
    assert!(!is_module_worker(&root.join("server.js")));
    write(
        root,
        "config.js",
        "export default { fetch: 'https://x/data' };\n",
    );
    assert!(!is_module_worker(&root.join("config.js")));
    // A route-handler descriptor object whose handler body merely *calls* `fetch(url)` is not a
    // worker: `fetch` there is an outbound call, not a `fetch` member of the default export.
    write(
        root,
        "handler.js",
        "export default { fn: async (req, res) => { return await fetch(req.query.url); } };\n",
    );
    assert!(!is_module_worker(&root.join("handler.js")));
}

#[test]
fn a_vercel_filesystem_function_is_launched_through_the_worker_host_shim() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // A Vite front-end project whose only launch serves the client bundle; the backend route lives
    // in a Vercel edge function under `api/` with a single-argument web handler and no listener.
    write(
        root,
        "package.json",
        r#"{"type":"module","scripts":{"dev":"vite","build":"vite build"}}"#,
    );
    write(
        root,
        "api/proxy.js",
        "export const config = { runtime: 'edge' };\n\
             export default async function handler(req) {\n\
               const target = new URL(req.url).searchParams.get('url');\n\
               return new Response(await (await fetch(target)).blob());\n\
             }\n",
    );
    assert!(is_vercel_function(root, "api/proxy.js"));
    assert_eq!(
        start_command(root, Some(std::path::Path::new("api/proxy.js"))).as_deref(),
        Some(r#"["node","/jss-worker-host.mjs","api/proxy.js"]"#),
        "the edge function's default-export handler is served through the worker host shim",
    );
    // A self-contained server under `api/` that binds its own listener keeps the normal launch path.
    write(
        root,
        "api/server.js",
        "export default {}; require('http').createServer((q, r) => r.end()).listen(3000);",
    );
    assert!(!is_vercel_function(root, "api/server.js"));
    // A module outside an `api/` deployment root is not a filesystem function.
    write(
        root,
        "src/client.js",
        "export default async function client(req) { return fetch(req); }\n",
    );
    assert!(!is_vercel_function(root, "src/client.js"));
}

#[test]
fn the_package_manager_follows_the_lockfile() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, "package.json", "{}");
    assert!(package_manager(root) == PackageManager::Npm);
    write(root, "pnpm-lock.yaml", "");
    assert!(package_manager(root) == PackageManager::Pnpm);
    write(root, "yarn.lock", "");
    // A yarn lockfile wins: the repo is a yarn project and npm cannot install it.
    assert!(package_manager(root) == PackageManager::Yarn);
    assert!(image_package_manager(root) == PackageManager::Yarn);
    // A project of Bun is installed by Bun in an image, unless it keeps a lock file for npm as well.
    let bun = tempfile::tempdir().unwrap();
    write(bun.path(), "bun.lock", "{}");
    assert!(package_manager(bun.path()) == PackageManager::Npm);
    assert!(image_package_manager(bun.path()) == PackageManager::Bun);
    write(bun.path(), "package-lock.json", "{}");
    assert!(image_package_manager(bun.path()) == PackageManager::Npm);
}

#[test]
fn a_successful_but_incomplete_lockfile_install_exposes_missing_runtime_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "package.json",
        r#"{"dependencies":{"express":"^4","@scope/runtime":"^1","legacy-git":"git+ssh://git@github.com/example/legacy.git","git-shorthand":"owner/repository#v1","local-only":"file:../local"},"devDependencies":{"vite":"^6"}}"#,
    );
    std::fs::create_dir_all(root.join("node_modules/express")).unwrap();

    assert_eq!(
        missing_runtime_dependencies(root),
        vec!["@scope/runtime".to_owned()]
    );
    std::fs::create_dir_all(root.join("node_modules/@scope/runtime")).unwrap();
    assert!(missing_runtime_dependencies(root).is_empty());
}

#[test]
fn runtime_dependency_repair_retries_but_never_hides_total_failure() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("package.json");
    write(
        dir.path(),
        "package.json",
        r#"{"dependencies":{"next":"^15","remote":"https://mirror.invalid/remote.tgz","sibling":"workspace:*"}}"#,
    );
    let command = runtime_dependency_repair_command(&manifest, &["next".to_owned()]).unwrap();
    assert_eq!(command.matches("npm install").count(), 3);
    assert!(command.contains("--package-lock=false"));
    assert!(command.contains("--workspaces=false"));
    assert!(command.contains("'next@^15'"));
    assert!(!command.contains("mirror.invalid"));
    assert!(!command.contains("workspace:*"));
    assert!(!command.contains("|| true"));
}

#[test]
fn runtime_dependency_repair_temporarily_hides_non_registry_specs() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("package.json");
    let original = br#"{"dependencies":{"next":"^15","sibling":"workspace:*","archive":"https://mirror.invalid/a.tgz"},"devDependencies":{"tool":"file:../tool","typescript":"^5"}}"#;
    std::fs::write(&manifest, original).unwrap();
    let saved = prepare_registry_only_npm_manifest(&manifest, &std::collections::BTreeSet::new())
        .unwrap()
        .expect("non-registry specs are patched");
    let patched: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
    assert_eq!(patched["dependencies"]["next"], "^15");
    assert_eq!(patched["devDependencies"]["typescript"], "^5");
    assert!(patched["dependencies"].get("sibling").is_none());
    assert!(patched["dependencies"].get("archive").is_none());
    assert!(patched["devDependencies"].get("tool").is_none());
    assert_eq!(saved, original);
}

#[test]
fn runtime_dependency_repair_excludes_direct_packages_with_remote_transitives() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "package.json",
        r#"{"dependencies":{"express":"^4","spreadsheet-wrapper":"^1"}}"#,
    );
    write(
        root,
        "package-lock.json",
        r#"{
              "lockfileVersion": 3,
              "packages": {
                "node_modules/express": {"dependencies":{"body-parser":"^1"}},
                "node_modules/spreadsheet-wrapper": {
                  "dependencies":{"sheet":"https://cdn.invalid/sheet.tgz"}
                }
              }
            }"#,
    );
    let missing = vec!["express".to_owned(), "spreadsheet-wrapper".to_owned()];
    let blocked = direct_dependencies_with_non_registry_transitives(root, &missing);
    assert_eq!(
        blocked,
        std::collections::BTreeSet::from(["spreadsheet-wrapper".to_owned()])
    );

    let manifest = root.join("package.json");
    let saved = prepare_registry_only_npm_manifest(&manifest, &blocked)
        .unwrap()
        .expect("the blocked direct dependency is patched");
    let patched: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
    assert_eq!(patched["dependencies"]["express"], "^4");
    assert!(patched["dependencies"].get("spreadsheet-wrapper").is_none());
    let original: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(original["dependencies"]["spreadsheet-wrapper"], "^1");
}

#[test]
fn runtime_dependency_repair_temporarily_hides_npm_lockfiles() {
    let dir = tempfile::tempdir().unwrap();
    let package_lock = br#"{"lockfileVersion":3,"packages":{}}"#;
    let shrinkwrap = br#"{"lockfileVersion":2}"#;
    std::fs::write(dir.path().join("package-lock.json"), package_lock).unwrap();
    std::fs::write(dir.path().join("npm-shrinkwrap.json"), shrinkwrap).unwrap();

    let saved = temporarily_remove_npm_lockfiles(dir.path()).unwrap();
    assert_eq!(saved.len(), 2);
    assert!(!dir.path().join("package-lock.json").exists());
    assert!(!dir.path().join("npm-shrinkwrap.json").exists());

    restore_npm_lockfiles(saved).unwrap();
    assert_eq!(
        std::fs::read(dir.path().join("package-lock.json")).unwrap(),
        package_lock
    );
    assert_eq!(
        std::fs::read(dir.path().join("npm-shrinkwrap.json")).unwrap(),
        shrinkwrap
    );
}

#[test]
fn a_login_that_redirects_back_to_the_login_page_is_not_a_session() {
    assert!(redirects_back_to_auth("Found. Redirecting to /login"));
    assert!(redirects_back_to_auth(
        "<p>Found. Redirecting to <a href=\"/register\">/register</a></p>"
    ));
    assert!(redirects_back_to_auth(
        "Redirecting to /auth/signin?error=1"
    ));
    assert!(!redirects_back_to_auth("Found. Redirecting to /learn"));
    assert!(!redirects_back_to_auth("Found. Redirecting to /dashboard"));
    assert!(!redirects_back_to_auth("{\"ok\":true}"));
}

#[test]
fn node_versions_are_read_from_version_files_tags_and_codenames() {
    assert_eq!(node_version_major("v8.17.0"), Some(8));
    assert_eq!(node_version_major("14"), Some(14));
    assert_eq!(node_version_major("lts/carbon"), Some(8));
    assert_eq!(node_version_major("Dubnium"), Some(10));
    assert_eq!(node_version_major("lts/*"), None);
    assert_eq!(node_version_major("node"), None);
    assert_eq!(node_version_major("latest"), None);
}

#[test]
fn an_app_launches_first_on_the_node_the_repository_pins() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // The running stage's `FROM node:<codename>` pins the runtime; the build stage does not.
    write(
        root,
        "app/Dockerfile",
        "FROM node:20 AS build\nRUN npm ci\nFROM --platform=linux/amd64 node:carbon-slim\nCMD [\"npm\",\"start\"]\n",
    );
    write(root, "app/package.json", r#"{"engines":{"node":">=6"}}"#);
    let app = root.join("app");
    assert_eq!(repo_node_image(root, &app, &app).as_deref(), Some("node:8"));

    // A Volta pin in the package wins over the Dockerfile.
    write(
        root,
        "app/package.json",
        r#"{"engines":{"node":">=6"},"volta":{"node":"16.20.2"}}"#,
    );
    assert_eq!(
        repo_node_image(root, &app, &app).as_deref(),
        Some("node:16")
    );

    // So does an asdf/mise `.tool-versions` beside it, and a version file over both.
    write(
        root,
        "app/.tool-versions",
        "ruby 3.3.0\nnodejs 18.17.1 20.0.0 # fallback\n",
    );
    assert_eq!(
        repo_node_image(root, &app, &app).as_deref(),
        Some("node:18")
    );
    write(root, "app/.nvmrc", "v12.22.1\n");
    assert_eq!(
        repo_node_image(root, &app, &app).as_deref(),
        Some("node:12")
    );
}

#[test]
fn only_a_supported_pin_other_than_the_default_changes_the_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // `engines.node` is a floor, not the runtime: it pins nothing.
    write(root, "package.json", r#"{"engines":{"node":">=8"}}"#);
    assert_eq!(repo_node_image(root, root, root), None);
    // The default runtime is what the launch uses anyway.
    write(root, ".nvmrc", "22\n");
    assert_eq!(repo_node_image(root, root, root), None);
    // A newer pin runs on its own slim image, which still gets the native toolchain when needed.
    write(root, ".nvmrc", "24.1\n");
    assert_eq!(
        repo_node_image(root, root, root).as_deref(),
        Some("node:24-slim")
    );
    assert!(slim_image("node:24-slim") && !slim_image("node:16"));
    // Older than the launch shim supports.
    write(root, ".nvmrc", "6\n");
    assert_eq!(repo_node_image(root, root, root), None);
    // A floating alias pins nothing.
    write(root, ".nvmrc", "lts/*\n");
    assert_eq!(repo_node_image(root, root, root), None);
}

#[test]
fn only_a_real_test_script_gates_a_fix() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let with = |script: &str| {
        write(
            root,
            "package.json",
            &format!(
                r#"{{"scripts":{{"test":{}}}}}"#,
                serde_json::to_string(script).unwrap()
            ),
        );
        TestPackage::find(root, "index.js").map(|package| package.command())
    };
    assert_eq!(with("jest --ci").as_deref(), Some("npm test"));
    assert_eq!(with("node --test"), Some("npm test".to_owned()));
    assert_eq!(with("echo \"Error: no test specified\" && exit 1"), None);
    // As it is, it would wait for changes and never end.
    assert_eq!(with("vitest --watch").as_deref(), Some("npx vitest"));
    assert_eq!(with(""), None);
    write(
        root,
        "package.json",
        r#"{"scripts":{"start":"node index.js"}}"#,
    );
    assert!(TestPackage::find(root, "index.js").is_none());
    write(root, "pnpm-lock.yaml", "");
    assert_eq!(with("mocha").as_deref(), Some("pnpm test"));
}

#[test]
fn tool_versions_name_node_by_either_plugin_name() {
    assert_eq!(
        tool_versions_node("nodejs 20.11.0\n").as_deref(),
        Some("20.11.0")
    );
    assert_eq!(
        tool_versions_node("# pinned\nnode lts/iron\n").as_deref(),
        Some("lts/iron")
    );
    assert_eq!(tool_versions_node("python 3.12\n"), None);
    assert_eq!(tool_versions_node("nodejs\n"), None);
}

#[test]
fn the_docker_npm_install_drops_unpublished_dependencies_before_the_legacy_fallbacks() {
    let plain = NPM_DOCKER_INSTALL
        .find("npm install --no-audit --no-fund >/tmp/jss-npm.log")
        .expect("the plain install keeps its log");
    let drop = NPM_DOCKER_INSTALL
        .find("404 Not Found - GET")
        .expect("registry 404s are recognized");
    let legacy = NPM_DOCKER_INSTALL
        .find("--legacy-peer-deps")
        .expect("the legacy install remains");
    assert!(plain < drop && drop < legacy, "{NPM_DOCKER_INSTALL}");
    assert!(NPM_DOCKER_INSTALL.starts_with("npm ci "));
    assert!(NPM_DOCKER_INSTALL.ends_with("|| true"));
    // The script is single-quoted for the shell, so it must not contain a single quote itself.
    let script = NPM_DOCKER_INSTALL
        .split_once("node -e '")
        .and_then(|(_, rest)| rest.split_once("' && npm install"))
        .map(|(script, _)| script)
        .expect("the recovery script");
    assert!(!script.contains('\''));
}

#[test]
fn the_npm_install_prefers_a_peer_aware_install_before_the_legacy_fallback() {
    // A runtime dependency a package declares only as a peer (the classic `request-promise` ->
    // `request` split) is installed by a plain `npm install`, as modern npm does, but *not* by
    // `--legacy-peer-deps`. So the peer-aware install must be attempted before the legacy fallback.
    let command = install_command(PackageManager::Npm);
    let plain = command
        .find("npm install --no-audit --no-fund |")
        .expect("a peer-aware npm install is attempted");
    let legacy = command
        .find("--legacy-peer-deps")
        .expect("the legacy install remains as a fallback");
    assert!(
        plain < legacy,
        "the peer-aware install must come before the legacy one"
    );
}

#[test]
fn a_mongodump_in_the_repository_is_discovered_for_restore() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // A standard `mongodump` export: `<collection>.bson` beside `<collection>.metadata.json`.
    write(root, "database/dump/app/settings.bson", "\x00\x00\x00\x00");
    write(root, "database/dump/app/settings.metadata.json", "{}");
    write(root, "database/dump/app/users.bson", "\x00\x00\x00\x00");
    write(root, "database/dump/app/users.metadata.json", "{}");
    // Noise that is not a dump: a lone `.bson` with no metadata sibling, under node_modules.
    write(root, "node_modules/x/stray.bson", "\x00");
    let found = mongodump_dir(root).expect("the dump directory is found");
    assert!(found.ends_with("database/dump/app"));
}

#[test]
fn the_nosql_lookup_seed_plants_a_record_the_sink_query_selects() {
    // The script carries the per-run sentinel, inserts for a filter that references it, copies a
    // scalar equality verbatim, and sets the injected operator field to a present value — while an
    // unrelated field is not forced, so an earlier guard query stays unmatched.
    let script = nosql_lookup_seed_script("deadbeefdeadbeefdeadbeef", "jss_lookup_seed");
    assert!(script.contains("var ABSENT='deadbeefdeadbeefdeadbeef'"));
    assert!(script.contains("col.insertOne(doc)"));
    assert!(script.contains("jss_lookup_seed"));
    assert!(script.contains("doc[k]=ObjectId()"));
    assert!(script.contains("doc.id=doc[k].toString()"));
    // Only a filter that references the sentinel is planted.
    assert!(script.contains("JSON.stringify(filter).indexOf(ABSENT)<0"));
    // System collections are never seeded.
    assert!(script.contains("system."));
}

/// The schema of an app makes `username` unique, and the query names an address only: the record of the
/// control is the one that may be without a name, and the record of the proof needs one.
#[test]
fn a_record_of_the_proof_gets_what_a_unique_index_asks_for_in_docker() {
    if !available() || docker(&["image", "inspect", DB_IMAGE]).is_err() {
        eprintln!("skipped: no Docker daemon with {DB_IMAGE}");
        return;
    }
    let name = format!("jss-test-seed-{}", std::process::id());
    docker(&[
        "run",
        "-d",
        "--rm",
        "--network",
        "none",
        "--name",
        &name,
        DB_IMAGE,
    ])
    .unwrap();
    let shell = |script: &str| {
        let output = docker(&["exec", &name, "mongosh", "--quiet", "app", "--eval", script]);
        output.map(|text| text.trim().to_owned())
    };
    let ready = (0..60).any(|_| {
        std::thread::sleep(Duration::from_millis(500));
        shell("db.runCommand({ping:1}).ok").is_ok_and(|said| said == "1")
    });
    let absent = "deadbeefdeadbeefdeadbeef";
    let asked = format!(
        "db.setProfilingLevel(2);db.users.findOne({{email:{{$eq:'{absent}'}},active:true}});"
    );
    let set_up = shell(
        "db.users.createIndex({username:1},{unique:true});db.users.createIndex({'profile.phone':1},{unique:true});\
         db.users.createIndex({googleId:1},{unique:true,sparse:true});",
    );
    let planted: Vec<_> = ["one@example.test", "two@example.test"]
        .iter()
        .map(|value| shell(&asked).and_then(|_| shell(&nosql_lookup_seed_script(absent, value))))
        .collect();
    let there = shell(
        "db.users.find({active:true}).toArray().map(function(it){return [it.email,!!it.username,\
         !!(it.profile&&it.profile.phone),'googleId' in it].join(' ')}).join('; ')",
    );
    let _ = docker(&["rm", "-f", &name]);
    assert!(ready && set_up.is_ok(), "{set_up:?}");
    let planted: Vec<_> = planted.into_iter().map(Result::unwrap).collect();
    assert_eq!(
        planted,
        ["seen=1 planted=1", "seen=1 refused=11000 planted=1"]
    );
    assert_eq!(
        there.unwrap(),
        "one@example.test false false false; two@example.test true true false"
    );
}

/// `engines` of the workspace holds for the apps in it, and one that names nothing gets the usual image.
#[test]
fn the_node_of_a_workspace_is_that_of_its_apps() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, "package.json", r#"{"engines":{"node":"24.15.0"}}"#);
    write(root, "apps/api/package.json", r#"{"name":"api"}"#);
    write(
        root,
        "apps/web/package.json",
        r#"{"engines":{"node":">=20"}}"#,
    );
    assert_eq!(base_image(root), "node:24-slim");
    // A manifest above that is no workspace says nothing of this package.
    assert_eq!(base_image(&root.join("apps/api")), BASE_IMAGE);
    write(root, "pnpm-workspace.yaml", "packages:\n  - apps/*\n");
    assert_eq!(base_image(&root.join("apps/api")), "node:24-slim");
    assert_eq!(base_image(&root.join("apps/web")), BASE_IMAGE);
}

/// npm and pnpm install nothing for a project that wants another version, and yarn 1 runs no script of it.
#[test]
fn a_project_that_wants_another_version_is_installed_and_starts_in_docker() {
    let _serial = local_listeners();
    if !available() || local_runtime_requested() {
        eprintln!("another version: skipped (no Docker daemon)");
        return;
    }
    for lock in ["package-lock.json", "yarn.lock"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "server.js",
            "require('kite');\nrequire('http').createServer((req, res) => res.end('ok')).listen(process.env.PORT || 3000);\n",
        );
        write(
            root,
            "kite/package.json",
            r#"{"name":"kite","version":"1.0.0"}"#,
        );
        write(root, "kite/index.js", "");
        write(
            root,
            "package.json",
            r#"{"name":"one","version":"1.0.0","engines":{"node":"22.0.1","npm":">=99"},"scripts":{"start":"node server.js"},"dependencies":{"kite":"file:./kite"}}"#,
        );
        write(root, ".npmrc", "engine-strict=true\n");
        let text = if lock == "yarn.lock" {
            "# yarn lockfile v1\n\n\n\"kite@file:./kite\":\n  version \"1.0.0\"\n"
        } else {
            r#"{"name":"one","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"one","version":"1.0.0","dependencies":{"kite":"file:./kite"},"engines":{"node":"22.0.1","npm":">=99"}},"kite":{"version":"1.0.0"},"node_modules/kite":{"resolved":"kite","link":true}}}"#
        };
        write(root, lock, text);
        let session = Session::start(root);
        assert!(session.is_ok(), "{lock}: {:?}", session.err());
        session.unwrap().teardown();
    }
}

#[test]
fn a_yarn_project_installs_with_corepack_and_runs_its_build() {
    // yarn/pnpm are provisioned by corepack; npm keeps its reproducible `ci` path.
    assert!(install_command(PackageManager::Yarn).contains("corepack enable"));
    assert!(install_command(PackageManager::Pnpm).contains("corepack enable"));
    assert!(install_command(PackageManager::Npm).contains("npm ci"));
    assert!(has_build_script(
        r#"{"scripts":{"build":"next build","start":"next start"}}"#
    ));
    // A `prebuild:x` key is not a `build` script.
    assert!(!has_build_script(r#"{"scripts":{"prebuild:x":"y"}}"#));

    let canary = Canary::new("tok".to_owned());
    let file = dockerfile(
        "node:22-slim",
        "/app",
        "/app",
        &canary,
        r#"["npm","start"]"#,
        3000,
        PackageManager::Yarn,
        Some("build"),
        false,
        None,
        &[],
        PackageStore::Off,
    );
    assert!(
        file.contains(&format!("; {COREPACK} && (yarn install")),
        "{file}"
    );
    assert!(file.contains("yarn run build"), "{file}");
    assert!(
        file.contains("curl ca-certificates git"),
        "verification images need git for reachable application code that shells out to it: {file}"
    );
    assert!(
        file.contains("node_modules/.bin/next build --webpack"),
        "a failed Next build is retried with the compatible webpack backend: {file}"
    );
    // Per-finding tokens and read fixtures are staged only when the fresh container starts. They
    // must not invalidate the expensive dependency/build layers of an otherwise identical image.
    assert!(!file.contains(&canary.token), "{file}");
    assert!(!file.contains("/tmp/jss-canary-read.md"), "{file}");
    let another = dockerfile(
        "node:22-slim",
        "/app",
        "/app",
        &Canary::new("another-token".to_owned()),
        r#"["npm","start"]"#,
        3000,
        PackageManager::Yarn,
        Some("build"),
        false,
        None,
        &[],
        PackageStore::Off,
    );
    assert_eq!(file, another, "the canary must not change the image");
    // No build step emitted for a package without one.
    let no_build = dockerfile(
        "node:22-slim",
        "/app",
        "/app",
        &canary,
        r#"["npm","start"]"#,
        3000,
        PackageManager::Npm,
        None,
        false,
        None,
        &[],
        PackageStore::Off,
    );
    assert!(!no_build.contains("build"), "{no_build}");
    assert!(!build_command(PackageManager::Npm, "compile").contains("next build"));
}

#[test]
fn a_compile_script_builds_a_missing_node_start_target() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = r#"{
            "scripts": {
                "start": "node dist/index.js",
                "compile": "cp -r server dist"
            }
        }"#;

    assert_eq!(build_script(manifest, dir.path()), Some("compile"));
    write(dir.path(), "dist/index.js", "");
    assert_eq!(build_script(manifest, dir.path()), None);
    assert_eq!(
        build_script(
            r#"{"scripts":{"start":"node dist/index.js","build":"tsc"}}"#,
            dir.path(),
        ),
        Some("build")
    );
    write(dir.path(), "server.js", "");
    assert_eq!(
        build_script(
            r#"{"scripts":{"start":"node server.js","compile":"echo nope"}}"#,
            dir.path(),
        ),
        None
    );
}

#[test]
fn a_page_is_served_by_the_app_that_builds_its_front_end() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let manifest = |scripts: &str| format!(r#"{{"name":"a","scripts":{{{scripts}}}}}"#);
    write(root, "web/package.json", &manifest(r#""start":"ng serve""#));
    write(root, "web/src/a.component.ts", "export class A {}\n");
    let file = std::path::Path::new("web/src/a.component.ts");
    let of = |entry: &str| super::runtime::app_serving(root, file, Some(entry));
    let (web, whole) = (std::path::Path::new("web"), std::path::Path::new(""));
    write(
        root,
        "package.json",
        &manifest(r#""start":"node app","lint":"eslint webroot""#),
    );
    assert_eq!(of("PAGE /#/a"), web);
    let builds = r#""start":"node app","build:web":"cd web && npm run build""#;
    write(root, "package.json", &manifest(builds));
    assert_eq!(of("PAGE /#/a"), whole);
    // A server in a folder of its own is another matter.
    assert_eq!(of("GET /a"), web);
}

#[test]
fn a_route_in_a_separate_service_package_launches_that_package() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "package.json",
        r#"{"scripts":{"start":"next start"}}"#,
    );
    write(root, "pages/api/x.js", "");
    // A service with no scripts, started by its `main` file.
    write(
        root,
        "svc/package.json",
        r#"{"name":"svc","main":"index.js"}"#,
    );
    write(root, "svc/index.js", "");
    write(root, "svc/routes/media.js", "");
    // A library package nested in the repo: nothing to launch, so the root app serves it.
    write(root, "lib/util/package.json", r#"{"name":"util"}"#);
    write(root, "lib/util/route.js", "");

    let path = std::path::Path::new;
    assert_eq!(app_dir(root, path("svc/index.js")), path("svc"));
    assert_eq!(app_dir(root, path("svc/routes/media.js")), path("svc"));
    assert_eq!(app_dir(root, path("pages/api/x.js")), path(""));
    assert_eq!(app_dir(root, path("server.js")), path(""));
    assert_eq!(app_dir(root, path("lib/util/route.js")), path(""));

    assert_eq!(
        manifest_start_command(&root.join("svc")).as_deref(),
        Some(r#"["node","index.js"]"#)
    );
    assert_eq!(
        manifest_start_command(root).as_deref(),
        Some(r#"["npm","start"]"#)
    );
    assert_eq!(manifest_start_command(&root.join("lib/util")), None);
}

#[test]
fn a_next_start_uses_dev_when_the_production_build_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"scripts":{"build":"next build","start":"next start","dev":"next dev"}}"#,
    );
    let command = manifest_start_command(dir.path()).unwrap();
    assert!(command.contains("[ -f .next/BUILD_ID ]"), "{command}");
    assert!(command.contains("npm start"), "{command}");
    assert!(command.contains("npm run dev -- --webpack"), "{command}");
    assert!(command.contains("npm run dev -- --hostname"), "{command}");

    // A non-Next dev server and a Next package with no dev script retain the production launch.
    write(
        dir.path(),
        "package.json",
        r#"{"scripts":{"start":"next start","dev":"vite"}}"#,
    );
    assert_eq!(
        manifest_start_command(dir.path()).as_deref(),
        Some(r#"["npm","start"]"#)
    );
}

#[test]
fn a_process_manager_start_runs_the_wrapped_entry_directly() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // `pm2 start server.js --name GC` daemonizes a process manager that is not a dependency of the
    // app and is absent from the image; the honest launch is the very file it would run.
    write(
        root,
        "server.js",
        "require('http').createServer(()=>{}).listen(3000);\n",
    );
    for start in [
        r#"{"scripts":{"start":"pm2 start server.js --name GC"}}"#,
        r#"{"scripts":{"start":"pm2-runtime start server.js"}}"#,
        r#"{"scripts":{"start":"forever server.js"}}"#,
        r#"{"scripts":{"start":"nodemon server.js"}}"#,
    ] {
        write(root, "package.json", start);
        assert_eq!(
            manifest_start_command(root).as_deref(),
            Some(r#"["node","server.js"]"#),
            "{start}"
        );
    }
    // A process manager pointed at an ecosystem/config file (not a server) is left to npm.
    write(
        root,
        "ecosystem.config.js",
        "module.exports = { apps: [] };\n",
    );
    write(
        root,
        "package.json",
        r#"{"scripts":{"start":"pm2 start ecosystem.config.js"}}"#,
    );
    assert_eq!(
        manifest_start_command(root).as_deref(),
        Some(r#"["npm","start"]"#)
    );
}

#[test]
fn a_plain_node_start_runs_the_server_process_directly_with_its_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "app.js",
        "require('http').createServer(()=>{}).listen(3000);\n",
    );
    write(
        root,
        "package.json",
        r#"{"scripts":{"start":"node app.js --fakeEmail --digestInterval -1 $@"}}"#,
    );
    assert_eq!(
        manifest_start_command(root).as_deref(),
        Some(r#"["node","app.js","--fakeEmail","--digestInterval","-1"]"#)
    );

    for start in [
        "node app.js && echo done",
        "node app.js | tee output.log",
        "node app.js > output.log",
        "node app.js $(whoami)",
        "node app.js '$HOME'",
        "node app.js $@ --after",
    ] {
        write(
            root,
            "package.json",
            &format!(
                r#"{{"scripts":{{"start":{}}}}}"#,
                serde_json::to_string(start).unwrap()
            ),
        );
        assert_eq!(
            manifest_start_command(root).as_deref(),
            Some(r#"["npm","start"]"#),
            "{start}"
        );
    }
}

#[test]
fn an_ephemeral_mongo_launcher_runs_next_directly_against_the_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // `node scripts/dev.js` boots an in-process `mongodb-memory-server` (which downloads a binary
    // and fails offline) only to mint a URL, then execs `next dev src`. The honest launch runs Next
    // directly against the verifier's MongoDB sidecar, the app's own `MONGO_URI` production mode.
    write(
        root,
        "scripts/dev.js",
        "const { MongoMemoryServer } = require('mongodb-memory-server')\n\
             ;(async () => { const m = await MongoMemoryServer.create();\n\
             require('child_process').exec(`npx next dev ${process.argv[2]||'src'} -p 3005`); })()\n",
    );
    write(root, "src/next.config.ts", "export default {}\n");
    write(
        root,
        "src/app/page.tsx",
        "export default function P(){return null}\n",
    );
    write(
        root,
        "package.json",
        r#"{"scripts":{"start":"node scripts/dev.js","dev":"node scripts/dev.js"},"dependencies":{"next":"15","mongoose":"8"}}"#,
    );
    assert_eq!(
        manifest_start_command(root).as_deref(),
        Some(r#"["sh","-c","exec npx next dev src --hostname 0.0.0.0 -p \"$PORT\""]"#)
    );
    assert_eq!(
        local_ephemeral_mongo_next_launch(root).as_deref(),
        Some(r#"["sh","-c","exec npm start -- src \"$PORT\""]"#)
    );
    // A plain launcher that does not provision an ephemeral MongoDB is executed directly.
    write(
        root,
        "scripts/dev.js",
        "require('child_process').exec('npx next dev src')\n",
    );
    assert_eq!(
        manifest_start_command(root).as_deref(),
        Some(r#"["node","scripts/dev.js"]"#)
    );
    assert!(local_ephemeral_mongo_next_launch(root).is_none());
}

#[test]
fn a_frontend_manifest_launches_the_findings_own_backend_server() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // A create-react-app repo: the only launch is the front-end dev server, but the vulnerable
    // route lives in a self-contained Express backend started separately in production.
    write(
        root,
        "package.json",
        r#"{"scripts":{"start":"react-scripts start","build":"react-scripts build"}}"#,
    );
    write(
        root,
        "server.mjs",
        "import express from 'express';\n\
             const app = express();\n\
             app.use('/clients', (req, res) => {});\n\
             app.listen(80);\n",
    );
    let path = std::path::Path::new;
    assert!(manifest_launch_is_frontend(root));
    // The front-end launch is bypassed in favour of running the standalone backend directly.
    assert_eq!(
        start_command(root, Some(path("server.mjs"))).as_deref(),
        Some(r#"["node","server.mjs"]"#)
    );
    // With no standalone backend to run, the manifest launch still wins.
    write(root, "notaserver.mjs", "console.log('hi');\n");
    assert_eq!(
        start_command(root, Some(path("notaserver.mjs"))).as_deref(),
        Some(r#"["npm","start"]"#)
    );
}

#[test]
fn a_privilege_dropping_app_runs_as_the_identity_it_drops_to() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // An app that reads its uid/gid/port from the environment and drops root at startup.
    write(
        root,
        "server.mjs",
        "const port = parseInt(process.env.ASYMPTOTE_PORT);\n\
             app.listen(port);\n",
    );
    write(
        root,
        "util.mjs",
        "export function dropRootPermission() {\n\
               const uid = parseInt(process.env.ASYMPTOTE_UID);\n\
               const gid = parseInt(process.env.ASYMPTOTE_GID);\n\
               process.setgid(gid);\n\
               process.setuid(uid);\n\
             }\n",
    );
    let fixture = privilege_drop_fixture(root, 3000).expect("a privilege drop is detected");
    assert_eq!(fixture.run_as, (SANDBOX_RUN_UID, SANDBOX_RUN_GID));
    let value = |name: &str| {
        fixture
            .env
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.value.as_str())
    };
    // uid/gid variables point at the runtime identity, so the drop is a legal no-op; the port
    // variable is pinned to the sandbox port a non-root process can bind.
    assert_eq!(
        value("ASYMPTOTE_UID"),
        Some(SANDBOX_RUN_UID.to_string().as_str())
    );
    assert_eq!(
        value("ASYMPTOTE_GID"),
        Some(SANDBOX_RUN_GID.to_string().as_str())
    );
    assert_eq!(value("ASYMPTOTE_PORT"), Some("3000"));

    let local = adapt_privilege_drop_to_local_identity(
        privilege_drop_fixture(root, 3000).expect("a privilege drop is detected"),
        (501, 20),
    );
    assert_eq!(local.run_as, (501, 20));
    assert_eq!(
        local
            .env
            .iter()
            .find(|env| env.name == "ASYMPTOTE_UID")
            .map(|env| env.value.as_str()),
        Some("501")
    );
    assert_eq!(
        local
            .env
            .iter()
            .find(|env| env.name == "ASYMPTOTE_GID")
            .map(|env| env.value.as_str()),
        Some("20")
    );

    // An app that never drops privileges gets no forced runtime user.
    let plain = tempfile::tempdir().unwrap();
    write(
        plain.path(),
        "server.mjs",
        "app.listen(process.env.PORT);\n",
    );
    assert!(privilege_drop_fixture(plain.path(), 3000).is_none());
}

#[test]
fn env_var_names_reads_dot_and_bracket_accessors() {
    let names = env_var_names(
        "a=process.env.FOO; b=process.env['BAR']; c=process.env[\"BAZ\"]; d=process.env[k];",
    );
    assert!(names.contains(&"FOO".to_owned()));
    assert!(names.contains(&"BAR".to_owned()));
    assert!(names.contains(&"BAZ".to_owned()));
    // A dynamic (non-literal) key is not a name.
    assert!(!names.iter().any(|n| n == "k"));
}

#[test]
fn a_provider_lifecycle_module_is_launched_through_the_lifecycle_host() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // An OS.js-style app package: a factory that registers routes on `core.app` through
    // the host's `proc.resource` namespacing, with no launch script and no `main`, and
    // `workspace:` sibling devDependencies npm cannot resolve. Its real runtime dependency is a
    // plain registry package.
    write(
        root,
        "apps/widget/package.json",
        r#"{"name":"widget","scripts":{"build":"webpack"},"dependencies":{"axios":"^1"},"devDependencies":{"cfg":"workspace:*"}}"#,
    );
    write(
        root,
        "apps/widget/server.js",
        "const axios = require(\"axios\");\n\
             module.exports = (core, proc) => ({\n\
               init: async () => {\n\
                 const { app } = core;\n\
                 app.post(proc.resource(\"/fetch\"), (req, res) => {\n\
                   axios.get(req.body.target).then((r) => res.json(r.data));\n\
                 });\n\
               },\n\
             });\n",
    );
    let path = std::path::Path::new;
    // No launchable manifest, but the module is a provider-shaped server, so its own package
    // directory (where its dependency is declared and installs) is the app.
    assert!(is_lifecycle_server_module(
        &root.join("apps/widget/server.js")
    ));
    assert_eq!(manifest_start_command(&root.join("apps/widget")), None);
    assert_eq!(
        app_dir(root, path("apps/widget/server.js")),
        path("apps/widget")
    );
    assert_eq!(
        start_command(&root.join("apps/widget"), Some(path("server.js"))).as_deref(),
        Some(r#"["node","/jss-lifecycle-host.mjs","server.js"]"#)
    );
    // A plain module that registers no route and is not a provider server is not matched.
    write(
        root,
        "apps/widget/util.js",
        "module.exports = (a) => a + 1;\n",
    );
    assert!(!is_lifecycle_server_module(
        &root.join("apps/widget/util.js")
    ));

    // Installing with npm neutralizes the `workspace:` specifiers first (npm aborts the whole
    // install on them, so even the runtime dependency never installs), and the lifecycle host
    // shim is planted in the image.
    let canary = Canary::new("tok".to_owned());
    let file = dockerfile(
        "node:22-slim",
        "/app/apps/widget",
        "/app/apps/widget",
        &canary,
        r#"["node","/jss-lifecycle-host.mjs","server.js"]"#,
        3000,
        PackageManager::Npm,
        Some("build"),
        false,
        None,
        &[],
        PackageStore::Off,
    );
    assert!(file.contains(NPM_WORKSPACE_FIXUP), "{file}");
    assert!(file.contains("/jss-lifecycle-host.mjs"), "{file}");
    // yarn understands `workspace:`, so the fixup is not applied there.
    let yarn = dockerfile(
        "node:22-slim",
        "/app/apps/widget",
        "/app/apps/widget",
        &canary,
        r#"["node","/jss-lifecycle-host.mjs","server.js"]"#,
        3000,
        PackageManager::Yarn,
        Some("build"),
        false,
        None,
        &[],
        PackageStore::Off,
    );
    assert!(!yarn.contains(NPM_WORKSPACE_FIXUP), "{yarn}");
}

#[test]
fn a_node_red_node_module_is_launched_through_the_node_red_host() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // A Node-RED node module: the runtime loads it by calling `module.exports = function (RED)`,
    // and it registers an admin HTTP route on `RED.httpAdmin`. Its manifest has no launch script
    // and a `main` that does not resolve to a file, so only the node-red host can serve it.
    write(
        root,
        "package.json",
        r#"{"name":"node-red-contrib-x","main":"node","dependencies":{"debug":"^4"}}"#,
    );
    write(
        root,
        "src/x.js",
        "module.exports = function (RED) {\n\
               RED.nodes.registerType('x', function () {});\n\
               RED.httpAdmin.post('/x/:id', RED.auth.needsPermission('x.read'), function (req, res) {\n\
                 const fs = require('fs');\n\
                 fs.readFile(req.body.mapPath, (e, d) => res.status(200).json(String(d)));\n\
               });\n\
             };\n",
    );
    let path = std::path::Path::new;
    assert!(is_node_red_node_module(&root.join("src/x.js")));
    // No launchable manifest, so the node-red host shim is selected for the node's own file.
    assert_eq!(manifest_start_command(root), None);
    assert_eq!(
        start_command(root, Some(path("src/x.js"))).as_deref(),
        Some(r#"["node","/jss-node-red-host.mjs","src/x.js"]"#)
    );
    // A plain helper that registers no `httpAdmin`/`httpNode` route exposes no HTTP entry point.
    write(root, "src/util.js", "module.exports = (a) => a + 1;\n");
    assert!(!is_node_red_node_module(&root.join("src/util.js")));
    // The node-red host shim is planted in the image.
    let canary = Canary::new("tok".to_owned());
    let file = dockerfile(
        "node:22-slim",
        "/app",
        "/app",
        &canary,
        r#"["node","/jss-node-red-host.mjs","src/x.js"]"#,
        3000,
        PackageManager::Npm,
        None,
        false,
        None,
        &[],
        PackageStore::Off,
    );
    assert!(file.contains("/jss-node-red-host.mjs"), "{file}");
}

#[test]
fn a_start_script_that_detaches_its_server_runs_it_in_the_foreground() {
    for (script, file) in [
        (
            "./scripts/start.js > /dev/null 2>&1 & disown",
            Some("./scripts/start.js"),
        ),
        ("nohup node server.js &", Some("server.js")),
        ("node dist/main.mjs >>log.txt 2>&1 &", Some("dist/main.mjs")),
        ("node server.js", None),
        ("node server.js && echo done &", None),
        ("node a.js & node b.js &", None),
        ("node --inspect server.js &", None),
        ("node server.js | tee log &", None),
        ("node server.js > $(pwd)/log &", None),
        ("./build.sh &", None),
    ] {
        assert_eq!(detached_script(script), file, "{script}");
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "package.json",
        r#"{"main":"main.js","scripts":{"start":"./scripts/start.js > /dev/null 2>&1 & disown"}}"#,
    );
    // The detached file must exist in the package.
    assert_eq!(
        manifest_start_command(root).as_deref(),
        Some(r#"["npm","start"]"#)
    );
    write(root, "scripts/start.js", "");
    assert_eq!(
        manifest_start_command(root).as_deref(),
        Some(r#"["node","scripts/start.js"]"#)
    );
    write(
        root,
        "package.json",
        r#"{"scripts":{"start":"node ../outside.js &"}}"#,
    );
    assert_eq!(
        manifest_start_command(root).as_deref(),
        Some(r#"["npm","start"]"#)
    );
}

#[test]
fn a_standalone_server_file_is_launched_when_no_manifest_can_be() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // A self-contained server in a subdirectory, with no package.json anywhere.
    write(
        root,
        "tools/viewer/server.js",
        "const http=require('http');\n\
             http.createServer((req,res)=>res.end('ok')).listen(8000);\n",
    );
    // A plain helper that only exports a handler is not a launchable server.
    write(
        root,
        "tools/viewer/app.js",
        "module.exports = (req, res) => res.end('ok');\n",
    );

    let path = std::path::Path::new;
    assert!(is_standalone_server(&root.join("tools/viewer/server.js")));
    assert!(!is_standalone_server(&root.join("tools/viewer/app.js")));

    // The finding's own directory serves it, and the file is run directly with node.
    let app = app_dir(root, path("tools/viewer/server.js"));
    assert_eq!(app, path("tools/viewer"));
    assert_eq!(
        start_command(&root.join(&app), Some(path("server.js"))).as_deref(),
        Some(r#"["node","server.js"]"#)
    );
    // The non-server helper, even though it exists, is never launched this way.
    assert_eq!(app_dir(root, path("tools/viewer/app.js")), path(""));
    assert_eq!(start_command(&root.join(&app), Some(path("app.js"))), None);
}

#[test]
fn a_standalone_server_reading_cwd_relative_files_runs_from_the_enclosing_directory() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = std::path::Path::new;
    // A preview server kept under `scripts/` that loads its config and static root relative to
    // the working directory: it is meant to run as `node scripts/preview.mjs` from the project.
    write(root, "package.json", r#"{"private":true}"#);
    write(root, "site.json", "{}");
    write(root, "public/index.html", "<p>hi</p>");
    write(
        root,
        "scripts/preview.mjs",
        "import { createServer } from 'node:http';\n\
             import { readFileSync } from 'node:fs';\n\
             import { resolve } from 'node:path';\n\
             const ROOT = resolve(process.cwd(), \"public\");\n\
             const cfg = JSON.parse(readFileSync(\"site.json\", \"utf8\"));\n\
             createServer((req, res) => res.end(readFileSync(ROOT + req.url))).listen(8000);\n",
    );
    let app = app_dir(root, path("scripts/preview.mjs"));
    assert_eq!(app, path(""));
    assert_eq!(
        start_command(&root.join(&app), Some(path("scripts/preview.mjs"))).as_deref(),
        Some(r#"["node","scripts/preview.mjs"]"#)
    );
    assert_eq!(
        session_key(root, &app, path("scripts/preview.mjs")),
        path("scripts/preview.mjs")
    );

    // When the files are beside the server (or nowhere in the checkout), its own directory is
    // still the launch directory.
    write(
        root,
        "tools/local/server.js",
        "const http=require('http');const fs=require('fs');\n\
             const t=fs.readFileSync('./page.html');\n\
             http.createServer((q,s)=>s.end(t)).listen(8000);\n",
    );
    write(root, "tools/local/page.html", "x");
    write(root, "page.html", "x");
    assert_eq!(
        app_dir(root, path("tools/local/server.js")),
        path("tools/local")
    );
    write(
        root,
        "tools/missing/server.js",
        "const http=require('http');const fs=require('fs');\n\
             const t=fs.readFileSync('nowhere.txt');\n\
             http.createServer((q,s)=>s.end(t)).listen(8000);\n",
    );
    assert_eq!(
        app_dir(root, path("tools/missing/server.js")),
        path("tools/missing")
    );
    // `__dirname`-anchored and parent-escaping paths are not working-directory literals.
    assert_eq!(
        cwd_relative_literals(
            "readFileSync(join(__dirname,'a.json'));existsSync('../b');readFile(`${x}`);\
                 readFileSync('/etc/c');statSync(\"d/e.txt\")"
        ),
        vec!["d/e.txt".to_owned()]
    );
}

#[test]
fn an_uninvoked_exported_server_start_uses_the_manifest_entrypoint() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "package.json",
        r#"{"scripts":{"start":"node entry.js"}}"#,
    );
    write(
        root,
        "src/server.js",
        "import http from 'node:http';\n\
             export async function startServer() {\n\
               const server = http.createServer((_req, res) => res.end('ok'));\n\
               server.listen(3000);\n\
             }\n",
    );
    write(
        root,
        "entry.js",
        "import { startServer } from './src/server.js';\nawait startServer();\n",
    );
    assert!(!is_standalone_server(&root.join("src/server.js")));
    assert_eq!(
        start_command(root, Some(std::path::Path::new("src/server.js"))).as_deref(),
        Some(r#"["node","entry.js"]"#)
    );

    write(
        root,
        "src/server.js",
        "import http from 'node:http';\n\
             export async function startServer() {\n\
               http.createServer((_req, res) => res.end('ok')).listen(3000);\n\
             }\n\
             await startServer();\n",
    );
    assert!(is_standalone_server(&root.join("src/server.js")));
}

#[test]
fn the_router_finding_launches_the_server_that_mounts_it_not_the_manifest_main() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // The manifest `main` is a standalone server that never mounts the finding's router, while a
    // sibling standalone server requires and mounts it. The launch must pick the mounting server
    // so the route under test is actually served.
    write(root, "package.json", r#"{"main":"index.js"}"#);
    write(
        root,
        "index.js",
        "const express = require('express');\n\
             const app = express();\n\
             app.get('/', (req, res) => res.send('home'));\n\
             app.listen(8080);\n",
    );
    write(
        root,
        "app.js",
        "const express = require('express');\n\
             const app = express();\n\
             const products = require('./routes/products');\n\
             app.use('/products', products);\n\
             app.listen(8080);\n",
    );
    write(
        root,
        "routes/products.js",
        "const express = require('express');\n\
             const router = express.Router();\n\
             router.get('/:id', (req, res) => res.send(`id ${req.params.id}`));\n\
             module.exports = router;\n",
    );
    assert_eq!(
        start_command(root, Some(std::path::Path::new("routes/products.js"))).as_deref(),
        Some(r#"["node","app.js"]"#)
    );
    // When the manifest main itself mounts the router, the override does not fire.
    write(
        root,
        "index.js",
        "const express = require('express');\n\
             const app = express();\n\
             const products = require('./routes/products');\n\
             app.use('/products', products);\n\
             app.listen(8080);\n",
    );
    assert_eq!(
        start_command(root, Some(std::path::Path::new("routes/products.js"))).as_deref(),
        Some(r#"["node","index.js"]"#)
    );
}

#[test]
fn a_router_test_server_never_overrides_the_real_start_script() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "package.json",
        r#"{"scripts":{"start":"node supervise.js"}}"#,
    );
    write(
        root,
        "supervise.js",
        "import { fork } from 'node:child_process';\n\
         fork(new URL('./src/worker-supervisor.js', import.meta.url));\n",
    );
    write(
        root,
        "src/worker-supervisor.js",
        "import { fork } from 'node:child_process';\n\
         fork(new URL('./server.js', import.meta.url));\n",
    );
    write(
        root,
        "src/server.js",
        "import express from 'express';\n\
         import router from './router.js';\n\
         const app = express();\n\
         app.use('/api', router);\n\
         app.listen(8080);\n",
    );
    write(
        root,
        "src/router.js",
        "import express from 'express';\n\
         const router = express.Router();\n\
         router.post('/query', (_req, res) => res.send('ok'));\n\
         export default router;\n",
    );
    write(
        root,
        "test/router.test.js",
        "import express from 'express';\n\
         import router from '../src/router.js';\n\
         const app = express();\n\
         app.use('/api', router);\n\
         app.listen(0);\n",
    );
    assert_eq!(
        start_command(root, Some(std::path::Path::new("src/router.js"))).as_deref(),
        Some(r#"["node","supervise.js"]"#)
    );
}

#[test]
fn a_filesystem_route_handler_module_is_hosted_when_no_manifest_can_be() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = std::path::Path::new;
    // A convention-based file-system route: method as the file name, under a `routes` tree, a
    // descriptor object exporting the handler under `fn`. No launchable manifest anywhere.
    write(
        root,
        "services/api/routes/query_url/get.js",
        "export default {\n\
             \tuseContexts: [\"redis\"],\n\
             \tfn: async (req, res, ctx) => {\n\
             \t\tconst url = req.query.url\n\
             \t\treturn await fetch(url, { method: \"HEAD\" })\n\
             \t},\n\
             }\n",
    );
    // A bare-function handler form under the same convention.
    write(
        root,
        "services/api/routes/ping/get.js",
        "export default () => ({ ok: true })\n",
    );
    // A plain data module whose file name is a method but exports no handler is not matched.
    write(
        root,
        "services/api/routes/config/get.js",
        "export default { timeout: 5000 }\n",
    );
    // A method-named module outside any `routes` tree is not matched.
    write(
        root,
        "lib/get.js",
        "export default (req, res) => res.end()\n",
    );

    assert!(is_route_handler_module(
        &root.join("services/api/routes/query_url/get.js")
    ));
    assert!(is_route_handler_module(
        &root.join("services/api/routes/ping/get.js")
    ));
    assert!(!is_route_handler_module(
        &root.join("services/api/routes/config/get.js")
    ));
    assert!(!is_route_handler_module(&root.join("lib/get.js")));

    // The finding's own directory serves it, and it is launched through the route host shim.
    let app = app_dir(root, path("services/api/routes/query_url/get.js"));
    assert_eq!(app, path("services/api/routes/query_url"));
    assert_eq!(
        start_command(&root.join(&app), Some(path("get.js"))).as_deref(),
        Some(r#"["node","/jss-route-host.mjs","get.js"]"#)
    );
    // The data module, even though it exists, is never launched this way.
    assert_eq!(
        app_dir(root, path("services/api/routes/config/get.js")),
        path("")
    );
}

#[test]
fn an_express_router_behind_a_cli_main_is_hosted_not_run_as_the_cli() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = std::path::Path::new;
    // A manifest whose only launch is a commander CLI: run bare it prints usage and exits
    // without binding a port, so the route under test would never be served.
    write(
        root,
        "package.json",
        r#"{"type":"module","main":"src/cli/index.js"}"#,
    );
    write(
        root,
        "src/cli/index.js",
        "import { Command } from 'commander';\n\
             const program = new Command();\n\
             program.command('serve').action(() => {});\n\
             program.parse(process.argv);\n",
    );
    // The finding's own file publishes routes on an express.Router but never listens itself.
    write(
        root,
        "src/server/api.js",
        "import express from 'express';\n\
             export function apiRouter(ws) {\n\
               const router = express.Router();\n\
               router.get('/x', (req, res) => res.end('ok'));\n\
               return router;\n\
             }\n",
    );

    assert!(is_cli_dispatcher(&root.join("src/cli/index.js")));
    assert!(!is_cli_dispatcher(&root.join("src/server/api.js")));
    assert!(is_express_router_module(&root.join("src/server/api.js")));
    assert!(!is_express_router_module(&root.join("src/cli/index.js")));
    assert!(manifest_launch_is_cli(root));

    // The router is mounted through the Express host shim rather than launched as the CLI.
    assert_eq!(
        start_command(root, Some(path("src/server/api.js"))).as_deref(),
        Some(r#"["node","/jss-express-host.mjs","src/server/api.js"]"#)
    );
}

#[test]
fn a_shared_module_draws_dependencies_from_a_clean_bundling_package() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = std::path::Path::new;
    // A repo root that launches nothing and declares no dependencies.
    write(root, "package.json", r#"{"private":true}"#);
    // A shared backend module that imports packages its own tree declares nowhere.
    write(
        root,
        "backend/routes/media.js",
        "const express = require('express');\n\
             const JSZip = require('jszip');\n\
             const router = express.Router();\n\
             router.get('/x', (req, res) => res.end('ok'));\n\
             module.exports = router;\n",
    );
    // A desktop package that bundles the backend but rebuilds native modules on install — a poor
    // install source because its lifecycle script needs the real deployment.
    write(
        root,
        "desktop/package.json",
        r#"{"name":"desktop","scripts":{"postinstall":"electron-builder install-app-deps"},
                "dependencies":{"express":"^5","jszip":"^3","electron-updater":"^6"},
                "devDependencies":{"electron":"^30"}}"#,
    );
    // A mobile backend package that declares the same runtime dependencies and installs cleanly.
    write(
        root,
        "mobile/nodejs/package.json",
        r#"{"name":"mobile-backend","private":true,
                "dependencies":{"express":"^4","jszip":"^3"}}"#,
    );

    // The clean package is chosen over the one with an install lifecycle script.
    let provider = dependency_provider(root, path(""), path("backend/routes/media.js"));
    assert_eq!(provider.as_deref(), Some(path("mobile/nodejs")));

    // When the launch directory already declares the imports, no provider is needed.
    write(
        root,
        "self/package.json",
        r#"{"dependencies":{"express":"^4","jszip":"^3"}}"#,
    );
    write(
        root,
        "self/routes.js",
        "const express = require('express');\n\
             const JSZip = require('jszip');\n\
             module.exports = express.Router();\n",
    );
    assert_eq!(
        dependency_provider(root, path("self"), path("self/routes.js")),
        None
    );
}

#[test]
fn a_manifest_that_launches_a_real_server_is_kept_over_hosting_the_entry() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = std::path::Path::new;
    // A manifest `main` that is itself a listening server is launched directly; the entry's
    // router module is not hosted in its place.
    write(
        root,
        "package.json",
        r#"{"type":"module","main":"server.js"}"#,
    );
    write(
        root,
        "server.js",
        "const express = require('express');\n\
             const app = express();\n\
             app.listen(3000);\n",
    );
    write(
        root,
        "routes/api.js",
        "import express from 'express';\n\
             export const apiRouter = () => express.Router();\n",
    );
    assert!(!manifest_launch_is_cli(root));
    assert_eq!(
        start_command(root, Some(path("routes/api.js"))).as_deref(),
        Some(r#"["node","server.js"]"#)
    );
}

#[test]
fn start_script_naming_missing_file_mounts_exported_express_app() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = std::path::Path::new;
    write(
        root,
        "package.json",
        r#"{"main":"srv.js","scripts":{"start":"node srv.js"}}"#,
    );
    write(
        root,
        "my-srv.js",
        "const express = require('express');\nconst app = express();\n\
             app.get('/x', (req, res) => res.end());\nmodule.exports = app;\n",
    );
    assert_eq!(
        start_command(root, Some(path("my-srv.js"))).as_deref(),
        Some(r#"["node","/jss-express-host.mjs","my-srv.js"]"#)
    );
    // When the start script's file exists, the manifest launch still wins.
    write(root, "srv.js", "require('./my-srv').listen(3000);\n");
    assert_eq!(
        start_command(root, Some(path("my-srv.js"))).as_deref(),
        Some(r#"["node","srv.js"]"#)
    );
}

#[test]
fn exported_express_factory_is_mountable_without_the_infrastructure_bootstrap() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "app.js",
        "import express from 'express';\n\
             export function createApp() {\n\
               const app = express();\n\
               app.get('/x', (_req, res) => res.end('ok'));\n\
               return app;\n\
             }\n",
    );
    assert!(is_express_factory_module(&root.join("app.js")));

    write(
        root,
        "server.js",
        "import express from 'express';\nconst app = express();\napp.listen(3000);\n",
    );
    assert!(!is_express_factory_module(&root.join("server.js")));
}

#[test]
fn a_findings_standalone_server_wins_over_an_unrelated_manifest_server() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = std::path::Path::new;
    write(
        root,
        "package.json",
        r#"{"scripts":{"start":"node index.js"},"dependencies":{"express":"4"}}"#,
    );
    write(
        root,
        "index.js",
        "require('http').createServer((q,r)=>r.end('other')).listen(3000);\n",
    );
    write(
        root,
        "☁︎.js",
        "const express=require('express'); const app=express();\n\
             app.post('/api/run',(req,res)=>res.json({ok:true}));\n\
             app.listen(9000);\n",
    );
    assert_eq!(
        start_command(root, Some(path("☁︎.js"))).as_deref(),
        Some(r#"["node","☁︎.js"]"#)
    );
    assert_eq!(session_key(root, path(""), path("☁︎.js")), path("☁︎.js"));
}

#[test]
fn a_manifest_wrapper_for_the_findings_server_preserves_its_runtime_environment() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = std::path::Path::new;
    write(
        root,
        "package.json",
        r#"{"main":"app.js","scripts":{"start":"sh start.sh"}}"#,
    );
    write(
        root,
        "start.sh",
        "#!/bin/sh\nexport APP_MODE='open'\nnode 'app.js'\n",
    );
    write(
        root,
        "app.js",
        "require('http').createServer((q,r)=>r.end(process.env.APP_MODE)).listen(3000);\n",
    );

    assert!(manifest_start_wraps_file(root, "app.js"));
    assert_eq!(
        start_command(root, Some(path("app.js"))).as_deref(),
        Some(r#"["npm","start"]"#)
    );
}

#[test]
fn two_standalone_servers_in_one_directory_get_separate_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = std::path::Path::new;
    let server = "const http=require('http');\n\
             http.createServer((req,res)=>res.end('ok')).listen(3000);\n";
    // Two self-contained servers in the same manifest-less directory: `node <file>` runs each
    // as its own process serving its own routes.
    write(root, "src/web/server.js", server);
    write(root, "src/web/dashboard.js", server);

    // Both resolve to the same launch directory, so keying a session by directory alone would
    // probe the second server's route against the first. The entry file must distinguish them.
    let one = app_dir(root, path("src/web/server.js"));
    let two = app_dir(root, path("src/web/dashboard.js"));
    assert_eq!(one, path("src/web"));
    assert_eq!(two, path("src/web"));
    assert_ne!(
        session_key(root, &one, path("src/web/server.js")),
        session_key(root, &two, path("src/web/dashboard.js")),
    );

    // Even with a shared package manifest, independently listening finding files need separate
    // sessions: the manifest starts `a.js`, but a finding owned by `b.js` is launched directly.
    write(
        root,
        "svc/package.json",
        r#"{"scripts":{"start":"node a.js"}}"#,
    );
    write(root, "svc/a.js", server);
    write(root, "svc/b.js", server);
    let svc = path("svc");
    assert_ne!(
        session_key(root, svc, path("svc/a.js")),
        session_key(root, svc, path("svc/b.js")),
    );
}

#[test]
fn dependencies_install_in_the_nearest_manifest_ancestor() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = std::path::Path::new;
    // A standalone server in a manifest-less subdirectory whose dependencies are declared and
    // locked only at the repo root.
    write(root, "package.json", r#"{"dependencies":{"express":"4"}}"#);
    write(root, "pnpm-lock.yaml", "");
    write(
        root,
        "src/web/dashboard.js",
        "const express=require('express');\n\
             express().listen(3000);\n",
    );

    // The launch directory has no manifest, so install must climb to the root that owns one;
    // a directory that is itself a package installs in place.
    assert_eq!(install_path(root, path("src/web")), path(""));
    assert_eq!(install_path(root, path("")), path(""));
    write(root, "svc/package.json", r#"{"name":"svc"}"#);
    assert_eq!(install_path(root, path("svc")), path("svc"));

    // The Dockerfile installs with the root's package manager in the root workdir, then moves
    // to the launch workdir for the app, so `require('express')` resolves at run time.
    let canary = Canary::new("deadbeef".to_owned());
    let file = dockerfile(
        "node:22-slim",
        "/app",
        "/app/src/web",
        &canary,
        r#"["node","dashboard.js"]"#,
        3000,
        PackageManager::Pnpm,
        None,
        false,
        None,
        &[],
        PackageStore::Off,
    );
    let install = file.find("pnpm install").unwrap();
    let run_workdir = file.find("WORKDIR /app/src/web\n").unwrap();
    assert!(file.find("WORKDIR /app\n").unwrap() < install, "{file}");
    assert!(install < run_workdir, "{file}");
}

#[test]
fn a_stale_pnpm_lockfile_is_recovered_without_the_frozen_requirement() {
    // Under `CI=true` pnpm freezes the lockfile by default, so the plain fallback must opt out
    // explicitly or a lockfile that no longer matches the manifest can never be installed.
    let install = install_command(PackageManager::Pnpm);
    assert!(
        install.contains("pnpm install --frozen-lockfile"),
        "{install}"
    );
    assert!(
        install.contains("pnpm install --no-frozen-lockfile"),
        "{install}"
    );
}

#[test]
fn the_canary_is_staged_as_valid_json_without_entering_the_cached_image() {
    // A read sink that parses its file before returning it (`res.json(JSON.parse(readFile(p)))`)
    // throws on a bare token; a JSON string literal round-trips, and still echoes the token
    // verbatim for a handler that serves the bytes raw.
    let canary = Canary::new("cafed00d".to_owned());
    let file = dockerfile(
        "node:22-slim",
        "/app",
        "/app",
        &canary,
        r#"["npm","start"]"#,
        3000,
        PackageManager::Npm,
        None,
        false,
        None,
        &[],
        PackageStore::Off,
    );
    assert!(!file.contains("cafed00d"), "{file}");
    let staging = canary_staging_command(&canary);
    assert!(
        staging.contains(r#"printf '"CANARY %s"' 'cafed00d'"#),
        "{staging}"
    );
}

#[test]
fn a_native_build_helper_triggers_the_toolchain_install() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // A lockfile that resolves a native-addon helper: the native package's install script needs a
    // compiler, without which npm rolls back the whole `node_modules`.
    write(
        root,
        "package.json",
        r#"{"dependencies":{"better-sqlite3":"^13.0.3"}}"#,
    );
    write(
        root,
        "package-lock.json",
        r#"{"packages":{"node_modules/node-addon-api":{"version":"8.0.0"}}}"#,
    );
    assert!(needs_native_toolchain(root));

    // A pure-JS lockfile needs no toolchain.
    let plain = tempfile::tempdir().unwrap();
    write(
        plain.path(),
        "package.json",
        r#"{"dependencies":{"fastify":"^5.4.0"}}"#,
    );
    write(
        plain.path(),
        "package-lock.json",
        r#"{"packages":{"node_modules/fastify":{"version":"5.4.0"}}}"#,
    );
    assert!(!needs_native_toolchain(plain.path()));
}

#[test]
fn a_missing_native_binding_identifies_only_a_safe_package_name() {
    assert_eq!(
        missing_native_package(
            "Could not locate the bindings file. Tried:\n /repo/node_modules/sqlite3/build/Release/node_sqlite3.node"
        )
        .as_deref(),
        Some("sqlite3")
    );
    assert_eq!(
        missing_native_package(
            "Cannot find module '/repo/node_modules/@scope/native-addon/build/addon.node'"
        )
        .as_deref(),
        Some("@scope/native-addon")
    );
    assert_eq!(
        missing_native_package(
            "Cannot find module '/repo/node_modules/pkg;touch /tmp/hit/build/addon.node'"
        ),
        None
    );
}

#[test]
fn deterministic_fix_lookup_reads_the_source_before_local_instrumentation() {
    let root = tempfile::tempdir().unwrap();
    write(root.path(), "routes/handler.js", "instrumented marker\n");
    let overwritten = vec![(
        "routes/handler.js".to_owned(),
        "const original = true\n".to_owned(),
    )];

    assert_eq!(
        original_file_content(root.path(), &overwritten, "routes/handler.js").unwrap(),
        "const original = true\n"
    );
    assert!(original_file_content(root.path(), &overwritten, "../outside").is_err());
}

#[test]
fn the_toolchain_install_runs_before_the_dependency_install() {
    let canary = Canary::new("cafed00d".to_owned());
    let with = dockerfile(
        "node:22-slim",
        "/app",
        "/app",
        &canary,
        r#"["npm","start"]"#,
        3000,
        PackageManager::Npm,
        None,
        true,
        None,
        &[],
        PackageStore::Off,
    );
    let toolchain = with.find(NATIVE_TOOLCHAIN_INSTALL).expect("toolchain step");
    let install = with.find("npm ci").expect("install step");
    assert!(toolchain < install, "{with}");

    // Omitted for a pure-JS app so its build is not slowed.
    let without = dockerfile(
        "node:22-slim",
        "/app",
        "/app",
        &canary,
        r#"["npm","start"]"#,
        3000,
        PackageManager::Npm,
        None,
        false,
        None,
        &[],
        PackageStore::Off,
    );
    assert!(!without.contains(NATIVE_TOOLCHAIN_INSTALL), "{without}");
}

#[test]
fn a_conventional_entry_is_launched_when_no_script_or_main_names_one() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // A manifest that reserves every script for tests and declares no `main`, as a package
    // documented to start with `node src/index.js` does.
    write(
        root,
        "package.json",
        r#"{"scripts":{"test":"node --test"}}"#,
    );
    // The launcher binds a port by listening on an app factory it imports; it does not construct
    // the listener itself.
    write(
        root,
        "src/index.js",
        "const { createApp } = require('./app');\n\
             createApp().listen(Number(process.argv[2] || 8080));\n",
    );
    // The factory only exports an unstarted server; it is not itself a launcher.
    write(
        root,
        "src/app.js",
        "const http = require('http');\n\
             exports.createApp = () => http.createServer((req, res) => res.end('ok'));\n",
    );

    assert!(is_launchable_entry(&root.join("src/index.js")));
    assert!(!is_launchable_entry(&root.join("src/app.js")));
    assert_eq!(
        manifest_start_command(root).as_deref(),
        Some(r#"["node","src/index.js"]"#)
    );
    // A package with no launcher-shaped entry stays unlaunchable.
    let lib = tempfile::tempdir().unwrap();
    write(
        lib.path(),
        "package.json",
        r#"{"scripts":{"test":"node --test"}}"#,
    );
    write(
        lib.path(),
        "index.js",
        "module.exports = { add: (a, b) => a + b };\n",
    );
    assert_eq!(manifest_start_command(lib.path()), None);
}

#[test]
fn a_server_alias_is_used_when_start_and_main_are_absent() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"scripts":{"build":"echo build","app":"node server.js"}}"#,
    );
    assert_eq!(
        manifest_start_command(dir.path()).as_deref(),
        Some(r#"["npm","run","app"]"#)
    );
}

/// The readiness probe is valid Node and reports the port asked for when the app listens
/// there (where `/proc/net/tcp` is absent, the only port it can try).
#[test]
fn the_listening_probe_reports_the_port_answering() {
    let _serial = local_listeners();
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let out = Command::new("node")
        .args(["-e", &listening_probe_excluding(port, &[])])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        port.to_string()
    );
    drop(listener);
    let out = Command::new("node")
        .args(["-e", &listening_probe_excluding(port, &[])])
        .output()
        .unwrap();
    assert!(!out.status.success() || std::path::Path::new("/proc/net/tcp").exists());
}

/// One probe covers a window of the boot: an app that starts listening while it waits is found by
/// that same probe, rather than by a new `docker exec` a second later.
#[test]
fn the_listening_probe_keeps_trying_for_its_window() {
    let _serial = local_listeners();
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let script = listening_probe_excluding_candidates(port, &[], &[], 5_000);
    let probe = Command::new("node")
        .args(["-e", &script])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(700));
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let out = probe.wait_with_output().unwrap();
    drop(listener);
    // Where `/proc/net/tcp` lists other loopback listeners the probe may legitimately pick one.
    if std::path::Path::new("/proc/net/tcp").exists() {
        return;
    }
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        port.to_string()
    );
}

#[test]
fn the_listening_probe_never_accepts_an_excluded_wanted_port() {
    let _serial = local_listeners();
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let out = Command::new("node")
        .args(["-e", &listening_probe_excluding(port, &[port])])
        .output()
        .unwrap();
    // The probe normally runs in the app container's own network namespace, where nothing else
    // listens. A developer host may run other HTTP services on loopback (CUPS on 631, for one),
    // which the probe may legitimately report; the excluded listener itself never may be.
    assert!(
        !out.status.success() || String::from_utf8_lossy(&out.stdout).trim() != port.to_string(),
        "a pre-existing listener on {port} was selected as the new app"
    );
}

#[test]
fn the_local_listening_probe_excludes_sidecar_ports() {
    let probe = listening_probe_excluding(3000, &[27017, 6379]);
    assert!(probe.contains("new Set([27017,6379])"));
    assert!(probe.contains("!excluded.has(port)"));
}

#[cfg(unix)]
#[test]
fn an_exited_launcher_keeps_the_local_app_running_while_its_group_has_children() {
    let _serial = local_listeners();
    use std::os::unix::process::CommandExt;

    let mut command = Command::new("sh");
    command.args(["-c", "sleep 10 &"]).process_group(0);
    let mut child = command.spawn().unwrap();
    let group = child.id();
    assert!(child.wait().unwrap().success());
    assert!(local_process_group_running(group));
    stop_local_process(&mut child);
    assert!(!local_process_group_running(group));
}

#[test]
fn lsof_listings_yield_each_listening_port_once() {
    let listing = "COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n\
                   node    41 fear   21u  IPv4 0x1      0t0  TCP 127.0.0.1:3000 (LISTEN)\n\
                   node    41 fear   22u  IPv6 0x2      0t0  TCP [::1]:3000 (LISTEN)\n\
                   uvicorn 77 fear    7u  IPv4 0x3      0t0  TCP *:8000 (LISTEN)\n";
    assert_eq!(lsof_listening_ports(listing), vec![3000, 8000]);
    assert!(lsof_listening_ports("").is_empty());
}

#[test]
fn the_kernels_table_yields_the_listening_ports_of_every_user() {
    // A printing service of root, the application of this user, a request to it, and a service on
    // another address: the probe does not look there.
    let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n\
                 \u{20}  0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n\
                 \u{20}  1: 00000000:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000\n\
                 \u{20}  2: 0100007F:0BB8 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000\n\
                 \u{20}  3: 0A0200C0:0BB9 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n\
                 \u{20} sl  local_address                         remote_address                        st\n\
                 \u{20}  0: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 0\n";
    assert_eq!(proc_listening_ports(table), vec![631, 3000]);
    assert!(proc_listening_ports("").is_empty());
    // The ports of the table, whoever listens here.
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("tcp");
    std::fs::write(&file, table).unwrap();
    assert_eq!(listening_ports(&[file.to_str().unwrap()]), vec![631, 3000]);

    let _serial = local_listeners();
    for address in ["127.0.0.1:0", "[::1]:0"] {
        // Not every machine has IPv6.
        if let Ok(service) = std::net::TcpListener::bind(address) {
            let port = service.local_addr().unwrap().port();
            assert!(local_listening_ports().contains(&port), "{address}");
        }
    }
}

#[cfg(unix)]
#[test]
fn only_the_launched_groups_own_ports_are_its_listening_ports() {
    use std::os::unix::process::CommandExt;

    let _serial = local_listeners();
    if Command::new("node").arg("--version").output().is_err()
        || Command::new("lsof").arg("-v").output().is_err()
    {
        return;
    }
    // Another service on the host opens a port while the application boots.
    let foreign = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let foreign_port = foreign.local_addr().unwrap().port();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let script = format!(
        "node -e \"require('http').createServer((q,s)=>s.end('ok')).listen({port},'127.0.0.1')\" & wait"
    );
    let mut command = Command::new("sh");
    command.args(["-c", &script]).process_group(0);
    let mut child = command.spawn().unwrap();
    let group = child.id();
    let mut owned = Vec::new();
    for _ in 0..100 {
        owned = local_group_listening_ports(group).unwrap_or_default();
        if owned.contains(&port) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    stop_local_process(&mut child);
    assert!(owned.contains(&port), "{owned:?}");
    assert!(!owned.contains(&foreign_port), "{owned:?}");
    assert!(local_listening_ports().contains(&foreign_port));
    // Once the group is stopped it owns nothing, and its port is free again.
    assert_eq!(local_group_listening_ports(group), Some(Vec::new()));
    assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_ok());
    drop(foreign);
}

#[cfg(unix)]
#[test]
fn stopping_a_local_launcher_stops_its_server_child() {
    use std::os::unix::process::CommandExt;

    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let script = format!(
        "node -e \"require('http').createServer((q,s)=>s.end('ok')).listen({port},'127.0.0.1')\" & wait"
    );
    let mut command = Command::new("sh");
    command.args(["-c", &script]).process_group(0);
    let mut child = command.spawn().unwrap();
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
    stop_local_process(&mut child);
    for _ in 0..50 {
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("the launched server child still owns port {port}");
}

#[test]
fn a_main_entry_outside_the_package_or_missing_is_not_launched() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for main in [
        "../escape.js",
        "/etc/passwd",
        "missing.js",
        "a b.js",
        "x\".js",
    ] {
        let manifest = serde_json::json!({ "main": main }).to_string();
        write(root, "package.json", &manifest);
        assert_eq!(manifest_start_command(root), None, "main {main:?}");
    }
}

#[test]
fn the_image_starts_the_app_from_its_own_directory() {
    let path = std::path::Path::new;
    assert_eq!(container_dir(path("")).as_deref(), Some("/app"));
    assert_eq!(
        container_dir(path("capture")).as_deref(),
        Some("/app/capture")
    );
    assert_eq!(
        container_dir(path("a/@b/c-d")).as_deref(),
        Some("/app/a/@b/c-d")
    );
    assert_eq!(
        container_dir(path("app/api/[[...route]]/route.js")).as_deref(),
        Some("/app/app/api/[[...route]]/route.js")
    );
    assert_eq!(container_dir(path("../x")), None);
    assert_eq!(container_dir(path("a b")), None);

    let canary = Canary::new("tok".to_owned());
    let file = dockerfile(
        "node:22-slim",
        "/app/svc",
        "/app/svc",
        &canary,
        r#"["node","index.js"]"#,
        3000,
        PackageManager::Npm,
        None,
        false,
        None,
        &[],
        PackageStore::Off,
    );
    let copy = file.find("COPY . /app\n").unwrap();
    let workdir = file.find("WORKDIR /app/svc\n").unwrap();
    let install = file.find("; npm ci").unwrap();
    assert!(copy < workdir && workdir < install, "{file}");
    assert!(!file.contains("ENV NODE_OPTIONS="), "{file}");
    assert!(file.ends_with("CMD [\"node\",\"index.js\"]\n"));
}

#[test]
fn compose_environment_cannot_inject_dockerfile_instructions() {
    assert_eq!(
        dockerfile_env_line("DATABASE_URL", "postgres://db/a b?$HOME=\"x\"\\tail"),
        Some("ENV DATABASE_URL=\"postgres://db/a b?\\$HOME=\\\"x\\\"\\\\tail\"\n".to_owned())
    );
    assert_eq!(dockerfile_env_line("BAD-NAME", "value"), None);
    assert_eq!(dockerfile_env_line("SAFE", "ok\nRUN touch /owned"), None);

    let file = dockerfile(
        "node:22-slim",
        "/app",
        "/app",
        &Canary::new("tok".to_owned()),
        r#"["node","index.js"]"#,
        3000,
        PackageManager::Npm,
        None,
        false,
        None,
        &[
            ("DATABASE_URL".to_owned(), "postgres://db/app".to_owned()),
            ("SAFE".to_owned(), "ok\nRUN touch /owned".to_owned()),
        ],
        PackageStore::Off,
    );
    assert!(
        file.contains("ENV DATABASE_URL=\"postgres://db/app\"\n"),
        "{file}"
    );
    assert!(!file.contains("touch /owned"), "{file}");
}

#[test]
fn base64_is_shell_safe_and_round_trips() {
    let encoded = base64(DRIVER_JS.as_bytes());
    assert!(
        encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    );
    // A couple of known vectors.
    assert_eq!(base64(b""), "");
    assert_eq!(base64(b"f"), "Zg==");
    assert_eq!(base64(b"fo"), "Zm8=");
    assert_eq!(base64(b"foo"), "Zm9v");
    assert_eq!(base64(b"foob"), "Zm9vYg==");
}

/// A zero-dependency Node server exercising each signal path: a vulnerable `/read?name=`
/// (reads any path), a confined `/safe?name=`, a `/ping?host=` that shells out, and a
/// `/fetch?url=` that makes an outbound request. No npm install, so the build is offline and
/// fast.
const FIXTURE: &str = r#"
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const url = require('url');
const cp = require('child_process');
const ROOT = '/tmp/pub';
fs.mkdirSync(ROOT, { recursive: true });
http.createServer((req, res) => {
  const u = url.parse(req.url, true);
  const name = (u.query.name || '').toString();
  if (u.pathname === '/read') {
    try { res.end(fs.readFileSync(name)); } catch (e) { res.statusCode = 404; res.end('x'); }
    return;
  }
  if (u.pathname === '/safe') {
    const p = path.resolve(ROOT, name);
    if (p !== ROOT && !p.startsWith(ROOT + path.sep)) { res.statusCode = 403; return res.end('no'); }
    try { res.end(fs.readFileSync(p)); } catch (e) { res.statusCode = 404; res.end('x'); }
    return;
  }
  if (u.pathname === '/ping') {
    cp.exec('echo ' + (u.query.host || ''), () => res.end('done'));
    return;
  }
  if (u.pathname === '/run') {
    cp.exec('echo ' + (u.query.host || ''), (_error, stdout) => res.end(stdout));
    return;
  }
  if (u.pathname === '/exec-file') {
    cp.execFile((u.query.bin || '').toString(), [], (_error, stdout) => res.end(stdout || 'failed'));
    return;
  }
  if (u.pathname === '/eval') {
    try { res.end(String(eval((u.query.expr || '').toString()))); }
    catch (e) { res.statusCode = 400; res.end('invalid expression'); }
    return;
  }
  if (u.pathname === '/echo-code') {
    res.end((u.query.expr || '').toString());
    return;
  }
  if (u.pathname === '/static-uid') {
    res.end('uid=1000(static) gid=1000(static)');
    return;
  }
  if (u.pathname === '/static-passwd') {
    res.end('root:x:0:0:root:/root:/bin/bash');
    return;
  }
  if (u.pathname === '/fetch') {
    try {
      const target = (u.query.url || '').toString();
      const client = target.startsWith('https:') ? https : http;
      client.get(target, (r) => { r.resume(); res.end('ok'); }).on('error', () => res.end('err'));
    }
    catch (e) { res.end('err'); }
    return;
  }
  res.statusCode = 404; res.end('x');
}).listen(process.env.PORT || 3000, process.env.HOST || '0.0.0.0');
"#;

/// Builds the fixture in a container, confirms the vulnerable route and clears the confined
/// one. Skipped (not failed) when no Docker daemon is reachable, so it is safe in CI and on a
/// machine without Docker.
#[test]
fn end_to_end_verifies_traversal_and_clears_confinement() {
    use super::super::Outcome;
    use super::super::plan::{Entry, Method, Probe};
    use jss_core::VulnClass;

    if !available() {
        eprintln!("verify end-to-end: skipped (no Docker daemon reachable)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"name":"verify-fixture","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    )
    .unwrap();
    std::fs::write(dir.path().join("server.js"), FIXTURE).unwrap();

    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    let traversal = Probe {
        method: Method::Get,
        path: "/read".to_owned(),
        entry: Entry::Query("name".to_owned()),
        class: VulnClass::PathTraversal,
        siblings: Vec::new(),
        gate_paths: Vec::new(),
        url_query_params: Vec::new(),
        read_suffix: None,
        read_filename_suffix: None,
        envelope: None,
        doc_envelope: None,
        lists_dir: false,
        removes: false,
        removes_dir: false,
        creates: false,
        archive_upload: false,
        appended_param: None,
        path_fillers: Vec::new(),
        body_requires: Vec::new(),
        body_object: false,
        body_query_override: None,
        sql: None,
        sql_value: None,
        array_element: false,
        appended_fields: Vec::new(),
        removed_child_marker: None,
        proto_pollution: None,
        alt_paths: Vec::new(),
        auth: None,
        multipart: None,
        through: super::super::plan::Through::Nothing,
        cmd_quote: None,
        cmd_dir_segment: false,
        nosql_lookup: false,
        nosql_inserts_before_sink: false,
        nosql_mutates: false,
        decode_base64: None,
        allow_tokens: Vec::new(),
        loose_check: None,
        stored_write: None,
        query_dispatch: Vec::new(),
        text_wrap: None,
        mcp: None,
        element_body: None,
        token_forge: None,
        page: None,
    };
    let confined = Probe {
        method: Method::Get,
        path: "/safe".to_owned(),
        entry: Entry::Query("name".to_owned()),
        class: VulnClass::PathTraversal,
        siblings: Vec::new(),
        gate_paths: Vec::new(),
        url_query_params: Vec::new(),
        read_suffix: None,
        read_filename_suffix: None,
        envelope: None,
        doc_envelope: None,
        lists_dir: false,
        removes: false,
        removes_dir: false,
        creates: false,
        archive_upload: false,
        appended_param: None,
        path_fillers: Vec::new(),
        body_requires: Vec::new(),
        body_object: false,
        body_query_override: None,
        sql: None,
        sql_value: None,
        array_element: false,
        appended_fields: Vec::new(),
        removed_child_marker: None,
        proto_pollution: None,
        alt_paths: Vec::new(),
        auth: None,
        multipart: None,
        through: super::super::plan::Through::Nothing,
        cmd_quote: None,
        cmd_dir_segment: false,
        nosql_lookup: false,
        nosql_inserts_before_sink: false,
        nosql_mutates: false,
        decode_base64: None,
        allow_tokens: Vec::new(),
        loose_check: None,
        stored_write: None,
        query_dispatch: Vec::new(),
        text_wrap: None,
        mcp: None,
        element_body: None,
        token_forge: None,
        page: None,
    };
    let command = Probe {
        method: Method::Get,
        path: "/ping".to_owned(),
        entry: Entry::Query("host".to_owned()),
        class: VulnClass::CommandInjection,
        siblings: Vec::new(),
        gate_paths: Vec::new(),
        url_query_params: Vec::new(),
        read_suffix: None,
        read_filename_suffix: None,
        envelope: None,
        doc_envelope: None,
        lists_dir: false,
        removes: false,
        removes_dir: false,
        creates: false,
        archive_upload: false,
        appended_param: None,
        path_fillers: Vec::new(),
        body_requires: Vec::new(),
        body_object: false,
        body_query_override: None,
        sql: None,
        sql_value: None,
        array_element: false,
        appended_fields: Vec::new(),
        removed_child_marker: None,
        proto_pollution: None,
        alt_paths: Vec::new(),
        auth: None,
        multipart: None,
        through: super::super::plan::Through::Nothing,
        cmd_quote: None,
        cmd_dir_segment: false,
        nosql_lookup: false,
        nosql_inserts_before_sink: false,
        nosql_mutates: false,
        decode_base64: None,
        allow_tokens: Vec::new(),
        loose_check: None,
        stored_write: None,
        query_dispatch: Vec::new(),
        text_wrap: None,
        mcp: None,
        element_body: None,
        token_forge: None,
        page: None,
    };
    let visible_command = Probe {
        path: "/run".to_owned(),
        ..command.clone()
    };
    let direct_executable = Probe {
        path: "/exec-file".to_owned(),
        entry: Entry::Query("bin".to_owned()),
        ..command.clone()
    };
    let evaluated_code = Probe {
        path: "/eval".to_owned(),
        entry: Entry::Query("expr".to_owned()),
        class: VulnClass::CodeInjection,
        ..command.clone()
    };
    let reflected_code = Probe {
        path: "/echo-code".to_owned(),
        ..evaluated_code.clone()
    };
    let static_command_output = Probe {
        path: "/static-uid".to_owned(),
        ..command.clone()
    };
    let static_passwd_output = Probe {
        path: "/static-passwd".to_owned(),
        ..traversal.clone()
    };
    let ssrf = Probe {
        method: Method::Get,
        path: "/fetch".to_owned(),
        entry: Entry::Query("url".to_owned()),
        class: VulnClass::Ssrf,
        siblings: Vec::new(),
        gate_paths: Vec::new(),
        url_query_params: Vec::new(),
        read_suffix: None,
        read_filename_suffix: None,
        envelope: None,
        doc_envelope: None,
        lists_dir: false,
        removes: false,
        removes_dir: false,
        creates: false,
        archive_upload: false,
        appended_param: None,
        path_fillers: Vec::new(),
        body_requires: Vec::new(),
        body_object: false,
        body_query_override: None,
        sql: None,
        sql_value: None,
        array_element: false,
        appended_fields: Vec::new(),
        removed_child_marker: None,
        proto_pollution: None,
        alt_paths: Vec::new(),
        auth: None,
        multipart: None,
        through: super::super::plan::Through::Nothing,
        cmd_quote: None,
        cmd_dir_segment: false,
        nosql_lookup: false,
        nosql_inserts_before_sink: false,
        nosql_mutates: false,
        decode_base64: None,
        allow_tokens: Vec::new(),
        loose_check: None,
        stored_write: None,
        query_dispatch: Vec::new(),
        text_wrap: None,
        mcp: None,
        element_body: None,
        token_forge: None,
        page: None,
    };
    let vulnerable = session.exercise(&traversal);
    let safe = session.exercise(&confined);
    let injected = session.exercise(&command);
    let visible_injected = session.exercise(&visible_command);
    let executable_injected = session.exercise(&direct_executable);
    let code_injected = session.exercise(&evaluated_code);
    let false_code = session.exercise(&reflected_code);
    let false_command = session.exercise(&static_command_output);
    let false_traversal = session.exercise(&static_passwd_output);
    let forged = session.exercise(&ssrf);
    let benign_ssrf = session.benign_status_and_value(&ssrf);
    let rebinding_ssrf = session.replay_ssrf_rebinding_attempt(&ssrf);
    session.teardown();

    assert!(
        matches!(vulnerable, Outcome::Verified { .. }),
        "the vulnerable read route should verify, got {vulnerable:?}"
    );
    assert!(
        matches!(safe, Outcome::NotReproduced { .. }),
        "the confined route should not reproduce, got {safe:?}"
    );
    match &visible_injected {
        Outcome::Verified { poc, .. } => {
            assert!(poc.command.contains("id"), "{}", poc.command);
            assert!(
                poc.evidence.contains("read-only `id` command"),
                "{}",
                poc.evidence
            );
            assert!(poc.response.contains("uid="), "{poc:?}");
            assert_eq!(poc.controls.len(), 1, "{poc:?}");
        }
        other => panic!("command injection should verify, got {other:?}"),
    }
    match &executable_injected {
        Outcome::Verified { poc, .. } => {
            assert!(poc.command.contains("bin=id"), "{}", poc.command);
            assert!(poc.response.contains("uid="), "{}", poc.response);
            assert_eq!(poc.controls.len(), 1, "{poc:?}");
        }
        other => panic!("attacker-controlled execFile executable should verify, got {other:?}"),
    }
    match &code_injected {
        Outcome::Verified { poc, .. } => {
            assert!(
                poc.command.contains("%2Fetc%2Fshadow") && poc.command.contains("| base64 -d"),
                "{}",
                poc.command
            );
            assert!(
                poc.evidence
                    .contains("injected JavaScript read `/etc/shadow`"),
                "{}",
                poc.evidence
            );
            let output = poc.stdout.as_deref().unwrap_or_default();
            assert!(
                output.starts_with("root:"),
                "the exact PoC should decode the file returned by the injected JavaScript: {poc:?}"
            );
            assert_eq!(poc.controls.len(), 1, "{poc:?}");
        }
        other => panic!("JavaScript evaluation should verify, got {other:?}"),
    }
    assert!(
        matches!(false_code, Outcome::NotReproduced { .. }),
        "reflecting the JavaScript expression is not evaluation: {false_code:?}"
    );
    assert!(
        matches!(false_command, Outcome::NotReproduced { .. }),
        "static uid= text is not command execution: {false_command:?}"
    );
    assert!(
        matches!(false_traversal, Outcome::NotReproduced { .. }),
        "static passwd-shaped text is not a file read: {false_traversal:?}"
    );
    // A blind command injection (the handler discards the child's output) is proved by piping the
    // real stdout of `id` to the isolated marker under this probe's unique token.
    match &injected {
        Outcome::Verified { poc, .. } => {
            assert!(
                poc.evidence.contains("OS command `id` executed")
                    && poc.evidence.contains("uid=")
                    && poc.evidence.contains(" gid="),
                "blind command injection must expose the captured id output, got {}",
                poc.evidence
            );
            assert!(
                poc.target.contains("jss-marker"),
                "the injected command must reach the marker, got {}",
                poc.target
            );
        }
        other => panic!("blind command injection should verify out of band, got {other:?}"),
    }
    match &forged {
        Outcome::Verified { poc, .. } => {
            assert!(poc.command.contains("--include"), "{}", poc.command);
            let output = poc.stdout.as_deref().unwrap_or_default();
            assert!(
                output.contains("HTTP/1.1 200"),
                "curl --include should retain the target response headers: {poc:?}"
            );
            assert!(output.ends_with("ok"), "{poc:?}");
            assert!(poc.evidence.contains("CANARY"), "{poc:?}");
        }
        other => panic!("the SSRF should verify, got {other:?}"),
    }
    assert_eq!(
        benign_ssrf,
        Some((200, true)),
        "the harmless public-looking URL must complete inside the isolated control network"
    );
    assert!(
        matches!(rebinding_ssrf, Some(Outcome::Verified { .. })),
        "a public-looking hostname resolving to the private marker must exercise the adversarial SSRF control, got {rebinding_ssrf:?}"
    );
}

/// An app whose file read sits behind login middleware: accounts are created on `/api/users`,
/// `/api/login` returns a JWT-shaped bearer token, and `requireAuth` answers 401 without one.
/// `/api/signin` + `/cookie/read` are the session-cookie variant (redirect to the sign-in page when
/// anonymous). `/locked/read` refuses every token, as a gate the minted session cannot pass.
const LOGIN_FIXTURE: &str = r#"
const http = require('http');
const fs = require('fs');
const url = require('url');
const crypto = require('crypto');
const users = new Map();
const sessions = new Set();
const b64 = (s) => Buffer.from(s).toString('base64url');
function body(req, done) {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    try { return done(JSON.parse(raw)); } catch (e) {}
    done(Object.fromEntries(new URLSearchParams(raw)));
  });
}
function requireAuth(req, res) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : '';
  if (!sessions.has(token)) { res.statusCode = 401; res.end('Unauthorized'); return false; }
  return true;
}
http.createServer((req, res) => {
  const u = url.parse(req.url, true);
  if (req.method === 'POST' && u.pathname === '/api/users') {
    return body(req, (b) => { users.set(b.email, b.password); res.statusCode = 201; res.end('{}'); });
  }
  if (req.method === 'POST' && u.pathname === '/api/login') {
    return body(req, (b) => {
      if (!b.email || users.get(b.email) !== b.password) { res.statusCode = 401; return res.end('{"error":"bad"}'); }
      const token = b64('{"alg":"HS256"}') + '.' + b64(JSON.stringify({ sub: b.email })) + '.' + crypto.randomBytes(8).toString('base64url');
      sessions.add(token);
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ token }));
    });
  }
  if (u.pathname === '/secure/read') {
    if (!requireAuth(req, res)) return;
    try { res.end(fs.readFileSync((u.query.name || '').toString())); } catch (e) { res.statusCode = 404; res.end('x'); }
    return;
  }
  if (req.method === 'POST' && u.pathname === '/secure/create') {
    if (!requireAuth(req, res)) return;
    return body(req, (b) => {
      try { fs.writeFileSync(String(b.name || ''), 'created'); res.end('created'); }
      catch (e) { res.statusCode = 400; res.end('x'); }
    });
  }
  if (u.pathname === '/secure/delete') {
    if (!requireAuth(req, res)) return;
    try { fs.unlinkSync(String(u.query.name || '')); res.end('deleted'); }
    catch (e) { res.statusCode = 404; res.end('x'); }
    return;
  }
  if (u.pathname === '/secure/sql') {
    if (!requireAuth(req, res)) return;
    const name = String(u.query.name || '');
    res.end(name.includes(' OR 1=1') ? 'matching row' : 'no rows');
    return;
  }
  if (req.method === 'POST' && u.pathname === '/secure/nosql') {
    if (!requireAuth(req, res)) return;
    return body(req, (b) => {
      const value = b.name;
      res.end(value && typeof value === 'object' && ('$ne' in value) ? 'matching document' : 'no documents');
    });
  }
  if (req.method === 'POST' && u.pathname === '/api/signin') {
    return body(req, (b) => {
      if (!b.email || users.get(b.email) !== b.password) { res.statusCode = 302; res.setHeader('Location', '/signin'); return res.end(); }
      const sid = crypto.randomBytes(12).toString('hex');
      sessions.add(sid);
      res.setHeader('Set-Cookie', 'sid=' + sid + '; HttpOnly; Path=/');
      res.statusCode = 302; res.setHeader('Location', '/'); res.end();
    });
  }
  if (u.pathname === '/cookie/read') {
    const sid = ((req.headers.cookie || '').match(/(?:^|; )sid=([^;]+)/) || [])[1];
    if (!sessions.has(sid)) { res.statusCode = 302; res.setHeader('Location', '/signin'); return res.end(); }
    try { res.end(fs.readFileSync((u.query.name || '').toString())); } catch (e) { res.statusCode = 404; res.end('x'); }
    return;
  }
  if (u.pathname === '/admin/read') {
    if (!requireAuth(req, res)) return;
    res.statusCode = 403; return res.end('{"error":"admin access required"}');
  }
  if (u.pathname === '/locked/read') {
    res.statusCode = 401; return res.end('Unauthorized');
  }
  res.statusCode = 404; res.end('x');
}).listen(process.env.PORT || 3000, process.env.HOST || '0.0.0.0');
"#;

/// A login-gated traversal verifies with a session the run registers and logs in for; a gate that
/// refuses the minted session, and an app with no working login route, are skipped with the
/// reason instead of being reported as not reproduced. Skipped (not failed) without Docker.
#[test]
fn end_to_end_verifies_a_login_gated_route_with_a_registered_session() {
    use super::super::Outcome;
    use super::super::plan::{AuthBootstrap, Entry, Method, Probe, SqlValue};
    use jss_core::VulnClass;

    if !available() {
        eprintln!("verify login end-to-end: skipped (no Docker daemon reachable)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"name":"verify-login-fixture","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    )
    .unwrap();
    std::fs::write(dir.path().join("server.js"), LOGIN_FIXTURE).unwrap();

    let boot = |login: &str| AuthBootstrap {
        cookie: "token".to_owned(),
        register_paths: vec!["/api/users".to_owned()],
        login_paths: vec![login.to_owned()],
        default_credentials: false,
        route_gate: true,
    };
    let read = |path: &str, login: &str| Probe {
        method: Method::Get,
        path: path.to_owned(),
        entry: Entry::Query("name".to_owned()),
        class: VulnClass::PathTraversal,
        siblings: Vec::new(),
        gate_paths: Vec::new(),
        url_query_params: Vec::new(),
        read_suffix: None,
        read_filename_suffix: None,
        envelope: None,
        doc_envelope: None,
        lists_dir: false,
        removes: false,
        removes_dir: false,
        creates: false,
        archive_upload: false,
        appended_param: None,
        path_fillers: Vec::new(),
        body_requires: Vec::new(),
        body_object: false,
        body_query_override: None,
        sql: None,
        sql_value: None,
        array_element: false,
        appended_fields: Vec::new(),
        removed_child_marker: None,
        proto_pollution: None,
        alt_paths: Vec::new(),
        auth: Some(boot(login)),
        multipart: None,
        through: super::super::plan::Through::Nothing,
        cmd_quote: None,
        cmd_dir_segment: false,
        nosql_lookup: false,
        nosql_inserts_before_sink: false,
        nosql_mutates: false,
        decode_base64: None,
        allow_tokens: Vec::new(),
        loose_check: None,
        stored_write: None,
        query_dispatch: Vec::new(),
        text_wrap: None,
        mcp: None,
        element_body: None,
        token_forge: None,
        page: None,
    };

    let mut session = Session::start(dir.path()).expect("the login fixture sandbox should start");
    // Ahead of the others: a session that one finding got is there for all that come after it.
    let no_login = session.exercise(&read("/secure/read", "/api/nope/login"));
    let gated = session.exercise(&read("/secure/read", "/api/login"));
    let refused = session.exercise(&read("/locked/read", "/api/login"));
    let cookie_gated = session.exercise(&read("/cookie/read", "/api/signin"));
    let role_gated = session.exercise(&read("/admin/read", "/api/login"));
    let mut create_probe = read("/secure/create", "/api/login");
    create_probe.method = Method::Post;
    create_probe.entry = Entry::Body(Some("name".to_owned()));
    create_probe.creates = true;
    let create = session.exercise(&create_probe);
    let mut delete_probe = read("/secure/delete", "/api/login");
    delete_probe.removes = true;
    let delete = session.exercise(&delete_probe);
    let mut sql_probe = read("/secure/sql", "/api/login");
    sql_probe.class = VulnClass::SqlInjection;
    sql_probe.sql_value = Some(SqlValue {
        quote: '\'',
        open_parens: 0,
    });
    let sql = session.exercise(&sql_probe);
    let mut nosql_probe = read("/secure/nosql", "/api/login");
    nosql_probe.method = Method::Post;
    nosql_probe.entry = Entry::Body(Some("name".to_owned()));
    nosql_probe.class = VulnClass::NosqlInjection;
    let nosql = session.exercise(&nosql_probe);
    session.teardown();

    for (oracle, outcome) in [
        ("file-create", &create),
        ("file-delete", &delete),
        ("SQL", &sql),
        ("NoSQL", &nosql),
    ] {
        match outcome {
            Outcome::Verified { poc, .. } => assert!(
                poc.headers
                    .iter()
                    .any(|header| header.starts_with("Authorization: Bearer eyJ")),
                "the authenticated {oracle} oracle must carry the minted session on its exploit leg, got {:?}",
                poc.headers
            ),
            other => panic!("the authenticated {oracle} oracle should verify, got {other:?}"),
        }
    }

    match &role_gated {
        Outcome::Skipped { reason } => assert!(reason.contains("needs a role"), "{reason}"),
        other => {
            panic!("a route refusing the logged-in account should be skipped, got {other:?}")
        }
    }

    match &cookie_gated {
        Outcome::Verified { poc, .. } => assert!(
            poc.headers.iter().any(|h| h.starts_with("Cookie: sid=")),
            "the reproduction must carry the session cookie the login set, got {:?}",
            poc.headers
        ),
        other => panic!("the cookie-session traversal should verify, got {other:?}"),
    }

    match &gated {
        Outcome::Verified { poc, .. } => assert!(
            poc.headers
                .iter()
                .any(|h| h.starts_with("Authorization: Bearer eyJ")),
            "the reproduction must carry the minted bearer session, got {:?}",
            poc.headers
        ),
        other => panic!("the login-gated traversal should verify, got {other:?}"),
    }
    match &refused {
        Outcome::Skipped { reason } => assert!(
            reason.contains("was refused on this route (HTTP 401)"),
            "{reason}"
        ),
        other => panic!("a gate refusing the minted session should be skipped, got {other:?}"),
    }
    match &no_login {
        Outcome::Skipped { reason } => assert!(
            reason.contains("no session could be minted") && reason.contains("/api/nope/login"),
            "{reason}"
        ),
        other => {
            panic!("without a working login route the probe should be skipped, got {other:?}")
        }
    }
}

/// An app that keeps its sessions in memory has none of them after it was started again, and this one
/// answers an unknown session with a 500. The old one passed for good, and no fix could be tried.
#[test]
fn a_session_from_before_a_restart_is_not_taken_for_a_good_one() {
    use super::super::Outcome;
    use super::super::plan::{AuthBootstrap, Entry, Method, Probe};
    use jss_core::VulnClass;

    if !available() {
        eprintln!("session from before a restart: skipped (no Docker daemon reachable)");
        return;
    }
    let refusal = "if (!sessions.has(token)) { res.statusCode = 401; res.end('Unauthorized');";
    let blocked = "if (!sessions.has(token)) { res.statusCode = 500; res.end('Error: Blocked illegal activity');";
    assert!(LOGIN_FIXTURE.contains(refusal));
    let server = LOGIN_FIXTURE.replace(refusal, blocked);
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"in-memory","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    write(dir.path(), "server.js", &server);

    let boot = |login: &str| AuthBootstrap {
        cookie: "token".to_owned(),
        register_paths: vec!["/api/users".to_owned()],
        login_paths: vec![login.to_owned()],
        default_credentials: false,
        route_gate: true,
    };
    let read = |path: &str, login: &str| Probe {
        method: Method::Get,
        path: path.to_owned(),
        entry: Entry::Query("name".to_owned()),
        class: VulnClass::PathTraversal,
        siblings: Vec::new(),
        gate_paths: Vec::new(),
        url_query_params: Vec::new(),
        read_suffix: None,
        read_filename_suffix: None,
        envelope: None,
        doc_envelope: None,
        lists_dir: false,
        removes: false,
        removes_dir: false,
        creates: false,
        archive_upload: false,
        appended_param: None,
        path_fillers: Vec::new(),
        body_requires: Vec::new(),
        body_object: false,
        body_query_override: None,
        sql: None,
        sql_value: None,
        array_element: false,
        appended_fields: Vec::new(),
        removed_child_marker: None,
        proto_pollution: None,
        alt_paths: Vec::new(),
        auth: Some(boot(login)),
        multipart: None,
        through: super::super::plan::Through::Nothing,
        cmd_quote: None,
        cmd_dir_segment: false,
        nosql_lookup: false,
        nosql_inserts_before_sink: false,
        nosql_mutates: false,
        decode_base64: None,
        allow_tokens: Vec::new(),
        loose_check: None,
        stored_write: None,
        query_dispatch: Vec::new(),
        text_wrap: None,
        mcp: None,
        element_body: None,
        token_forge: None,
        page: None,
    };
    let probe = read("/secure/read", "/api/login");
    let mut session = Session::start(dir.path()).expect("the login fixture sandbox should start");
    let outcome = session.exercise(&probe);
    let before = session.benign_status_and_value(&probe);
    session.relaunch_raw(&[]).unwrap();
    let after = session.benign_status_and_value(&probe);
    // The attack has ended the app for good.
    docker(&["stop", "-t", "1", &session.app]).unwrap();
    session.started_again.set(MOST_STARTS);
    let revived = session.benign_status_and_value(&probe);
    session.teardown();
    assert!(matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    // The harmless name is that of no file.
    assert_eq!(before, Some((404, false)));
    assert_eq!((after, revived), (before, before));
}

/// A published request-shape recipe is an executable strategy, not prompt text. The native plan
/// deliberately uses the wrong HTTP method; the anonymous recipe changes only that method and must
/// still reproduce the exact sink and file-content oracle before the verdict names the recipe.
#[test]
fn a_deterministic_exploit_recipe_reproduces_without_ai() {
    use super::super::exploit_recipes::{
        Applicability, EntryShapeV2, ExploitOperator, FlowShape, Maturity, MethodOperator,
        OutcomeStats, PayloadFamily, PromotionGates, ProofControl, RecipeKind, RecipeV2,
        SinkFamily, StoredRecipe, recipe_v2_id,
    };
    use super::super::fix::FixOptions;
    use super::super::{ExploitOptions, Missing, Outcome};
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, VulnClass};

    if !available() {
        eprintln!("verify exploit recipe end-to-end: skipped (no Docker daemon reachable)");
        return;
    }
    let source = r#"const http = require('http');
const fs = require('fs');
const url = require('url');
http.createServer((req, res) => {
  if (req.method !== 'POST') { res.statusCode = 405; return res.end('POST only'); }
  const q = url.parse(req.url, true).query;
  try { res.end(fs.readFileSync(String(q.name || ''))); }
  catch (e) { res.statusCode = 404; res.end('missing'); }
}).listen(process.env.PORT || 3000, '0.0.0.0');
"#;
    let sink_line = source
        .lines()
        .position(|line| line.contains("fs.readFileSync"))
        .unwrap() as u32
        + 1;
    let sink_col = source
        .lines()
        .nth(sink_line as usize - 1)
        .unwrap()
        .find("fs.readFileSync")
        .unwrap() as u32
        + 1;
    let finding = Finding {
        file: "server.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "fs.readFileSync".to_owned(),
            arg: "String(q.name || '')".to_owned(),
            line: sink_line,
            col: sink_col,
        },
        class: VulnClass::PathTraversal,
        severity: Severity::High,
        confidence: "certain",
        auth: Auth::NoneDetected,
        // The static route metadata is stale and produces a GET. Runtime knowledge learned from a
        // prior verified case changes it to POST without carrying a route, payload or oracle.
        function: "GET /".to_owned(),
        entry: Some("GET /".to_owned()),
        entry_at: None,
        source: SourceLoc {
            kind: "http",
            expr: "req.query.name".to_owned(),
            line: 6,
            col: 13,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: "recipe-runtime".to_owned(),
        fingerprint: "recipe-runtime".to_owned(),
    };
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"name":"recipe-runtime","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    )
    .unwrap();
    std::fs::write(dir.path().join("server.js"), source).unwrap();

    let store = dir.path().join("exploit-recipes");
    let mut recipe = RecipeV2 {
        schema_version: 2,
        kind: RecipeKind::Exploit,
        id: String::new(),
        applicability: Applicability {
            class: "path-traversal".to_owned(),
            source_kind: "http".to_owned(),
            sink_family: SinkFamily::FileRead,
            entry_shape: Some(EntryShapeV2::QueryField),
            flow_shape: Some(FlowShape::Direct),
            framework_traits: Vec::new(),
            runtime_traits: Vec::new(),
        },
        operators: vec![ExploitOperator::Method(MethodOperator::Post)],
        payload_family: Some(PayloadFamily::FileTraversal),
        oracle_family: None,
        controls: vec![
            ProofControl::PlannedSinkMarker,
            ProofControl::MissingFileControl,
        ],
        // These are fixture facts, not an executable assertion supplied by JSON. The engine derives
        // Candidate from all gates and stats below; removing any one makes the same recipe guidance.
        maturity: Maturity::Candidate,
        gates: PromotionGates {
            peer_reviewed: true,
            positive_fixtures: 1,
            negative_fixtures: 1,
            holdout_passed: false,
        },
        stats: OutcomeStats {
            matched: 1,
            attempted: 1,
            sink_reached: 1,
            oracle_verified: 1,
            ..OutcomeStats::default()
        },
    };
    recipe.id = recipe_v2_id(&recipe);
    let recipe_dir = store.join("recipes/path-traversal");
    std::fs::create_dir_all(&recipe_dir).unwrap();
    std::fs::write(
        recipe_dir.join(format!("{}.json", recipe.id)),
        serde_json::to_vec_pretty(&StoredRecipe::V2(recipe.clone())).unwrap(),
    )
    .unwrap();

    let verdicts = super::super::run_configured(
        dir.path(),
        &[finding],
        Missing::Fail,
        &FixOptions {
            enabled: false,
            ..FixOptions::default()
        },
        &ExploitOptions {
            recipes: Some(store),
            library_recipes: None,
            allow_unpublished_recipes: true,
            stage: None,
            scanned: Vec::new(),
        },
    )
    .expect("the deterministic exploit recipe should run");
    assert!(
        matches!(&verdicts[0].outcome, Outcome::Verified { .. }),
        "the recipe must still pass the dynamic oracle, got {:?}",
        verdicts[0].outcome
    );
    assert_eq!(verdicts[0].exploit_strategy, "recipe");
    assert_eq!(
        verdicts[0].exploit_recipe.as_deref(),
        Some(recipe.id.as_str())
    );
}

/// A static `Auth::User` annotation is a candidate precondition, not proof that the selected
/// deployment actually enables its gate. An open runtime with no login route must still be driven
/// anonymously; the exact sink hit and filesystem oracle, rather than the static annotation, decide
/// whether it verifies. Skipped (not failed) without Docker.
#[test]
fn end_to_end_static_auth_does_not_hide_an_open_runtime() {
    use super::super::fix::FixOptions;
    use super::super::{Missing, Outcome};
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, VulnClass};

    if !available() {
        eprintln!("verify runtime auth end-to-end: skipped (no Docker daemon reachable)");
        return;
    }
    let source = r#"const http = require('http');
const fs = require('fs');
const url = require('url');
http.createServer((req, res) => {
  const q = url.parse(req.url, true).query;
  try { res.end(fs.readFileSync(String(q.name || ''))); }
  catch (e) { res.statusCode = 404; res.end('missing'); }
}).listen(process.env.PORT || 3000, '0.0.0.0');
"#;
    let sink_line = source
        .lines()
        .position(|line| line.contains("fs.readFileSync"))
        .unwrap() as u32
        + 1;
    let sink_col = source
        .lines()
        .nth(sink_line as usize - 1)
        .unwrap()
        .find("fs.readFileSync")
        .unwrap() as u32
        + 1;
    let finding = Finding {
        file: "server.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "fs.readFileSync".to_owned(),
            arg: "String(q.name || '')".to_owned(),
            line: sink_line,
            col: sink_col,
        },
        class: VulnClass::PathTraversal,
        severity: Severity::High,
        confidence: "certain",
        // Deliberately over-approximate the source deployment. The runtime below is open and has no
        // login endpoint, exactly the case this regression protects.
        auth: Auth::User,
        function: "GET /{wildcard}".to_owned(),
        entry: Some("GET /{wildcard}".to_owned()),
        entry_at: None,
        source: SourceLoc {
            kind: "http",
            expr: "req.query.name".to_owned(),
            line: 5,
            col: 13,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: "runtime-open-auth".to_owned(),
        fingerprint: "runtime-open-auth".to_owned(),
    };
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"name":"runtime-open-auth","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    )
    .unwrap();
    std::fs::write(dir.path().join("server.js"), source).unwrap();
    let options = FixOptions {
        enabled: false,
        ..FixOptions::default()
    };
    let verdicts = super::super::run_configured(
        dir.path(),
        &[finding],
        Missing::Fail,
        &options,
        &super::super::ExploitOptions::default(),
    )
    .expect("the open fixture should run");
    match &verdicts[0].outcome {
        Outcome::Verified { poc, .. } => assert!(
            poc.headers.iter().all(|header| {
                !header.starts_with("Authorization:") && !header.starts_with("Cookie:")
            }),
            "an open deployment must be reproduced anonymously, got {:?}",
            poc.headers
        ),
        other => panic!("static auth must not hide an open runtime, got {other:?}"),
    }
}

/// A response produced by another call to the same API on the same route is not enough. The static
/// finding names the second read, while the driven input reaches only the first; exact binding must
/// reject the otherwise convincing `/etc/passwd` response.
#[test]
fn exact_sink_binding_rejects_an_effect_from_a_sibling_sink() {
    use super::super::Outcome;
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, VulnClass};

    if !available() {
        eprintln!("verify exact sink binding: skipped (no Docker daemon reachable)");
        return;
    }
    let source = r#"const http = require('http');
const fs = require('fs');
http.createServer((req, res) => {
  const u = new URL(req.url, 'http://localhost');
  if (u.pathname !== '/read') { res.statusCode = 404; return res.end('x'); }
  if (u.searchParams.has('name')) return res.end(fs.readFileSync(u.searchParams.get('name')));
  if (u.searchParams.has('planned')) return res.end(fs.readFileSync(u.searchParams.get('planned')));
  res.statusCode = 400; res.end('missing');
}).listen(process.env.PORT || 3000, '0.0.0.0');
"#;
    let (sink_line, sink_col) = source
        .lines()
        .enumerate()
        .find_map(|(line, text)| {
            (text.contains("searchParams.get('planned')")).then(|| {
                (
                    line as u32 + 1,
                    text.find("fs.readFileSync").unwrap() as u32 + 1,
                )
            })
        })
        .unwrap();
    let finding = Finding {
        file: "server.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "fs.readFileSync".to_owned(),
            arg: "u.searchParams.get('planned')".to_owned(),
            line: sink_line,
            col: sink_col,
        },
        class: VulnClass::PathTraversal,
        severity: Severity::High,
        confidence: "certain",
        auth: Auth::NoneDetected,
        function: "GET /read".to_owned(),
        entry: Some("GET /read".to_owned()),
        entry_at: None,
        source: SourceLoc {
            kind: "http",
            expr: "req.query.name".to_owned(),
            line: 6,
            col: 7,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: "exact-sibling".to_owned(),
        fingerprint: "exact-sibling-read".to_owned(),
    };
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"name":"exact-binding-fixture","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    )
    .unwrap();
    std::fs::write(dir.path().join("server.js"), source).unwrap();
    let mut session = Session::start(dir.path()).expect("the exact-binding fixture should start");
    session
        .activate_sink(&finding)
        .expect("the planned second read should bind");
    let sibling_attempt = Attempt {
        verb: "GET",
        target: "/read?name=%2Fetc%2Fpasswd".to_owned(),
        body: None,
        headers: Vec::new(),
        signal: Signal::ResponseContains("root:x:0:0:root:".to_owned()),
    };
    assert!(
        session.send(&sibling_attempt).is_none(),
        "an effect without the planned sink marker must not produce a reproduction"
    );
    let outcome = session.qualify_sink_binding(Outcome::NotReproduced { tried: 1 });
    session.teardown();
    match outcome {
        Outcome::Skipped { reason } => assert!(
            reason.contains("did not execute during that same request"),
            "{reason}"
        ),
        other => panic!("an effect from the sibling sink must not verify, got {other:?}"),
    }
}

/// An app that exits unless its Compose database is reachable: the sandbox starts that database
/// under the Compose service name, passes the app the Compose environment, and the traversal
/// behind it then verifies. Skipped (not failed) without Docker.
#[test]
fn end_to_end_starts_the_compose_database_the_app_needs() {
    use super::super::Outcome;
    use super::super::plan::{Entry, Method, Probe};
    use jss_core::VulnClass;

    if !available() {
        eprintln!("verify database end-to-end: skipped (no Docker daemon reachable)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"verify-db-fixture","version":"1.0.0","scripts":{"start":"node server.js"},"dependencies":{}}"#,
        )
        .unwrap();
    std::fs::write(
            dir.path().join("docker-compose.yml"),
            "services:\n  db:\n    image: postgres:16-alpine\n    environment:\n      POSTGRES_PASSWORD: pw\n  web:\n    build: .\n    environment:\n      DB_HOST: db\n    depends_on:\n      - db\n",
        )
        .unwrap();
    std::fs::write(
            dir.path().join("server.js"),
            r#"
const http = require('http');
const net = require('net');
const fs = require('fs');
const url = require('url');
const host = process.env.DB_HOST;
const port = Number(process.env.PGPORT || 5432);
const socket = net.connect(port, host, () => {
  socket.end();
  http.createServer((req, res) => {
    const u = url.parse(req.url, true);
    if (u.pathname === '/read') {
      try { return res.end(fs.readFileSync((u.query.name || '').toString())); } catch (e) { res.statusCode = 404; return res.end('x'); }
    }
    res.statusCode = 404; res.end('x');
  }).listen(process.env.PORT || 3000, '0.0.0.0');
});
socket.on('error', (e) => { console.error('database unreachable: ' + e.message); process.exit(1); });
"#,
        )
        .unwrap();

    let mut session =
        Session::start(dir.path()).expect("the app should start once its database runs");
    let read = Probe {
        method: Method::Get,
        path: "/read".to_owned(),
        entry: Entry::Query("name".to_owned()),
        class: VulnClass::PathTraversal,
        siblings: Vec::new(),
        gate_paths: Vec::new(),
        url_query_params: Vec::new(),
        read_suffix: None,
        read_filename_suffix: None,
        envelope: None,
        doc_envelope: None,
        lists_dir: false,
        removes: false,
        removes_dir: false,
        creates: false,
        archive_upload: false,
        appended_param: None,
        path_fillers: Vec::new(),
        body_requires: Vec::new(),
        body_object: false,
        body_query_override: None,
        sql: None,
        sql_value: None,
        array_element: false,
        appended_fields: Vec::new(),
        removed_child_marker: None,
        proto_pollution: None,
        alt_paths: Vec::new(),
        auth: None,
        multipart: None,
        through: super::super::plan::Through::Nothing,
        cmd_quote: None,
        cmd_dir_segment: false,
        nosql_lookup: false,
        nosql_inserts_before_sink: false,
        nosql_mutates: false,
        decode_base64: None,
        allow_tokens: Vec::new(),
        loose_check: None,
        stored_write: None,
        query_dispatch: Vec::new(),
        text_wrap: None,
        mcp: None,
        element_body: None,
        token_forge: None,
        page: None,
    };
    let outcome = session.exercise(&read);
    let sidecars: Vec<String> = session.sql.iter().map(|(c, _)| c.clone()).collect();
    session.teardown();
    assert_eq!(sidecars.len(), 1, "the Compose database should be planned");
    assert!(
        matches!(outcome, Outcome::Verified { .. }),
        "the traversal behind the database-gated startup should verify, got {outcome:?}"
    );
    for container in sidecars {
        assert!(
            docker(&["inspect", &container]).is_err(),
            "teardown must remove the database sidecar {container}"
        );
    }
}

#[test]
fn acquire_http_session_relaunches_rather_than_reuses_a_session_two_findings_share() {
    // Two findings on the very same app must never share a live session: one's exploitation
    // attempts (a write, a planted record) could otherwise leak into the other's own verdict.
    // The fix is in `acquire_http_session` itself; this proves the session is torn down and
    // relaunched for the second finding, not handed back in place.
    if !available() {
        eprintln!("acquire_http_session relaunch: skipped (no Docker daemon reachable)");
        return;
    }
    use jss_core::{Auth, Finding, SinkLoc, SourceLoc, VulnClass};

    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"relaunch-fixture","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    write(
        dir.path(),
        "server.js",
        "require('http').createServer((req,res)=>res.end('ok'))\
             .listen(process.env.PORT||3000,'0.0.0.0');\n",
    );

    let finding = |entry: &str| Finding {
        file: "server.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "fs.readFile".to_owned(),
            arg: "p".to_owned(),
            line: 1,
            col: 1,
        },
        class: VulnClass::PathTraversal,
        severity: jss_core::Severity::High,
        confidence: "heuristic",
        auth: Auth::NoneDetected,
        function: "GET /x".to_owned(),
        entry: Some(entry.to_owned()),
        entry_at: None,
        source: SourceLoc {
            kind: "http",
            expr: "req.query.name".to_owned(),
            line: 1,
            col: 1,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: entry.to_owned(),
        fingerprint: entry.to_owned(),
    };
    let one = finding("GET /a");
    let two = finding("GET /b");

    let mut http = super::super::HttpSessions::default();
    let first_index = super::super::acquire_http_session(&mut http, dir.path(), &one);
    let first_network = http.slots[first_index]
        .1
        .as_ref()
        .expect("the first finding's session should launch")
        .network_name()
        .to_owned();

    let second_index = super::super::acquire_http_session(&mut http, dir.path(), &two);
    assert_eq!(
        first_index, second_index,
        "the same app must still key to the same session slot"
    );
    let second_network = http.slots[second_index]
        .1
        .as_ref()
        .expect("the second finding's relaunch should succeed")
        .network_name();
    assert_ne!(
        first_network, second_network,
        "the second finding must get a freshly relaunched session, not the first one's"
    );

    for (_, session) in &mut http.slots {
        if let Ok(session) = session {
            session.teardown();
        }
    }
}

const FIX_FIXTURE: &str = r#"const http = require('http');
const fs = require('fs');
const path = require('path');
const url = require('url');
const FILES = path.join(__dirname, 'files');
fs.mkdirSync(FILES, { recursive: true });
fs.writeFileSync(path.join(FILES, 'jsspector'), 'public');
http.createServer((req, res) => {
  const u = url.parse(req.url, true);
  if (u.pathname === '/read') {
    const name = (u.query.name || '').toString();
    const filepath = path.join(FILES, name);
    try { res.end(fs.readFileSync(filepath)); } catch (e) { res.statusCode = 404; res.end('missing'); }
    return;
  }
  res.statusCode = 404;
  res.end('x');
}).listen(process.env.PORT || 3000, '0.0.0.0');
"#;

const LISTING_FIXTURE: &str = r#"const http = require('http');
const fs = require('fs');
const path = require('path');
const url = require('url');
const FILES = path.join(__dirname, 'files');
fs.mkdirSync(FILES, { recursive: true });
http.createServer((req, res) => {
  const u = url.parse(req.url, true);
  if (u.pathname === '/list') {
    const name = (u.query.name || '').toString();
    const filepath = path.join(FILES, name);
    try { res.end(JSON.stringify(fs.readdirSync(filepath))); }
    catch (e) { res.statusCode = 404; res.end('missing'); }
    return;
  }
  res.statusCode = 404;
  res.end('x');
}).listen(process.env.PORT || 3000, '0.0.0.0');
"#;

#[test]
fn exact_listing_replay_replants_a_consumed_fixture() {
    use super::super::plan::{Entry, Method, Probe};
    use jss_core::VulnClass;

    if !available() {
        eprintln!("listing replay end-to-end: skipped (no Docker daemon reachable)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"listing-fixture","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    write(dir.path(), "server.js", LISTING_FIXTURE);
    let probe = Probe {
        method: Method::Get,
        path: "/list".to_owned(),
        entry: Entry::Query("name".to_owned()),
        class: VulnClass::PathTraversal,
        siblings: Vec::new(),
        gate_paths: Vec::new(),
        url_query_params: Vec::new(),
        read_suffix: None,
        read_filename_suffix: None,
        envelope: None,
        doc_envelope: None,
        lists_dir: true,
        removes: false,
        removes_dir: false,
        creates: false,
        archive_upload: false,
        appended_param: None,
        path_fillers: Vec::new(),
        body_requires: Vec::new(),
        body_object: false,
        body_query_override: None,
        sql: None,
        sql_value: None,
        array_element: false,
        appended_fields: Vec::new(),
        removed_child_marker: None,
        proto_pollution: None,
        alt_paths: Vec::new(),
        auth: None,
        multipart: None,
        through: super::super::plan::Through::Nothing,
        cmd_quote: None,
        cmd_dir_segment: false,
        nosql_lookup: false,
        nosql_inserts_before_sink: false,
        nosql_mutates: false,
        decode_base64: None,
        allow_tokens: Vec::new(),
        loose_check: None,
        stored_write: None,
        query_dispatch: Vec::new(),
        text_wrap: None,
        mcp: None,
        element_body: None,
        token_forge: None,
        page: None,
    };

    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    let outcome = session.exercise(&probe);
    assert!(
        matches!(outcome, Outcome::Verified { .. }),
        "the unconfined listing should verify first, got {outcome:?}"
    );
    assert!(
        session.last_verified_attempt.borrow().is_some(),
        "the exact winning listing request must be retained"
    );
    let planted_dir = session.canary.planted_dir();
    let removed = session
        .exec(
            &session.app,
            &["sh", "-c", &format!("rm -rf '{planted_dir}'")],
        )
        .expect("the disposable listing fixture should be removable");
    assert!(removed.status.success());
    assert!(!session.file_exists(&planted_dir));

    let replay = session.replay_verified_attempt(&probe);
    assert!(
        matches!(replay, Outcome::Verified { .. }),
        "the retained listing replay should restore its verifier fixture, got {replay:?}"
    );
}

#[test]
fn a_fix_is_proven_only_when_it_closes_the_exploit_and_keeps_the_route() {
    use super::super::fix::{self, Candidate, FixOptions, FixOutcome};
    use super::super::plan::{Entry, Method, Probe};
    use super::super::recipes::{Book, Learned};
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, TraceStep, VulnClass};

    if !available() {
        eprintln!("fix proof end-to-end: skipped (no Docker daemon reachable)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"fix-fixture","version":"1.0.0","scripts":{"start":"node server.js","test":"node check.js"}}"#,
    );
    write(dir.path(), "server.js", FIX_FIXTURE);
    // The project's own test: it holds the unknown-path answer the route gives today.
    write(
        dir.path(),
        "check.js",
        "const src = require('fs').readFileSync('server.js', 'utf8');\n\
         process.exit(src.includes(\"res.end('x')\") ? 0 : 1);\n",
    );
    let step = |line: u32, col: u32, note: &str| TraceStep {
        file: None,
        line,
        col,
        note: note.to_owned(),
    };
    let finding = Finding {
        file: "server.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "fs.readFileSync".to_owned(),
            arg: "filepath".to_owned(),
            line: 13,
            col: 22,
        },
        class: VulnClass::PathTraversal,
        severity: Severity::High,
        confidence: "heuristic",
        auth: Auth::NoneDetected,
        function: "<anonymous>".to_owned(),
        entry: Some("GET /read".to_owned()),
        entry_at: None,
        source: SourceLoc {
            kind: "http",
            expr: "u.query".to_owned(),
            line: 11,
            col: 19,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: vec![
            step(11, 11, "assigned to `name`"),
            step(12, 22, "through path.join()"),
            step(12, 11, "assigned to `filepath`"),
        ],
        key: "k".to_owned(),
        fingerprint: "f".to_owned(),
    };
    let probe = Probe {
        method: Method::Get,
        path: "/read".to_owned(),
        entry: Entry::Query("name".to_owned()),
        class: VulnClass::PathTraversal,
        siblings: Vec::new(),
        gate_paths: Vec::new(),
        url_query_params: Vec::new(),
        read_suffix: None,
        read_filename_suffix: None,
        envelope: None,
        doc_envelope: None,
        lists_dir: false,
        removes: false,
        removes_dir: false,
        creates: false,
        archive_upload: false,
        appended_param: None,
        path_fillers: Vec::new(),
        body_requires: Vec::new(),
        body_object: false,
        body_query_override: None,
        sql: None,
        sql_value: None,
        array_element: false,
        appended_fields: Vec::new(),
        removed_child_marker: None,
        proto_pollution: None,
        alt_paths: Vec::new(),
        auth: None,
        multipart: None,
        through: super::super::plan::Through::Nothing,
        cmd_quote: None,
        cmd_dir_segment: false,
        nosql_lookup: false,
        nosql_inserts_before_sink: false,
        nosql_mutates: false,
        decode_base64: None,
        allow_tokens: Vec::new(),
        loose_check: None,
        stored_write: None,
        query_dispatch: Vec::new(),
        text_wrap: None,
        mcp: None,
        element_body: None,
        token_forge: None,
        page: None,
    };

    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    let outcome = session.exercise(&probe);
    assert!(
        matches!(outcome, Outcome::Verified { .. }),
        "the unconfined read should verify first, got {outcome:?}"
    );
    assert!(
        session.last_verified_read_oracle.borrow().is_some(),
        "the exact winning traversal differential must be retained for fix trials"
    );
    let exact_replay = session.replay_verified_attempt(&probe);
    assert!(
        matches!(exact_replay, Outcome::Verified { .. }),
        "the retained differential should reproduce without searching the full matrix, got {exact_replay:?}"
    );
    // A fix proven earlier for this finding on this file content, recorded in the store: it is
    // replayed and proved again, with no LLM.
    let store = tempfile::tempdir().unwrap();
    let confined = FIX_FIXTURE.replace(
        "path.join(FILES, name)",
        "path.join(FILES, path.basename(name))",
    );
    Book::new(store.path())
        .record(&Learned {
            finding: &finding,
            file: "server.js",
            original: FIX_FIXTURE,
            proven: Some(&confined),
            poc: None,
            benign_status: 200,
            offered: &[],
            first_try: false,
        })
        .unwrap();
    let options = FixOptions {
        llm: false,
        recipes: Some(store.path().to_path_buf()),
        ..FixOptions::default()
    };
    let proven = fix::prove(
        fix::Target::Http {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &outcome,
        &options,
    );
    let FixOutcome::Proven {
        strategy,
        diff,
        benign_status,
        proof_controls,
        ..
    } = &proven
    else {
        session.teardown();
        panic!("the recorded base-name fix should be proven, got {proven:?}");
    };
    assert_eq!(strategy, "replay");
    assert_eq!(*benign_status, 200);
    assert!(
        proof_controls
            .iter()
            .any(|control| control == "project tests still pass"),
        "{proof_controls:?}"
    );
    assert!(
        diff.contains("+    const filepath = path.join(FILES, path.basename(name));"),
        "{diff}"
    );

    // A change that only breaks startup must not pass as a fix.
    let mut state = fix::ProofState::default();
    let broken = Candidate {
        strategy: "test:broken".to_owned(),
        file: "server.js".to_owned(),
        content: format!("throw new Error('broken');\n{FIX_FIXTURE}"),
    };
    let benign = fix::Benign {
        status: 200,
        shows: None,
        at: None,
        path_value: None,
        bare: None,
    };
    let crashed = fix::check(
        &mut fix::Target::Http {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &broken,
        &benign,
        &mut state,
    );
    // A change that drops the route stops the exploit too, but the benign request's status gives
    // it away.
    let gone = Candidate {
        strategy: "test:route-gone".to_owned(),
        file: "server.js".to_owned(),
        content: FIX_FIXTURE.replace("'/read'", "'/gone'"),
    };
    let dropped = fix::check(
        &mut fix::Target::Http {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &gone,
        &benign,
        &mut state,
    );
    // A change that confines the read but also changes what the project's own test holds is not
    // a fix either: the suite passed before it and fails with it.
    let runs = TestRuns::new(Some(std::time::Duration::from_secs(150)));
    let mut tested = fix::ProofState::new(&std::sync::Arc::new(runs));
    let mut target = fix::Target::Http {
        session: &mut session,
        probe: &probe,
    };
    let regressing = Candidate {
        strategy: "test:breaks-the-suite".to_owned(),
        file: "server.js".to_owned(),
        content: confined.replace("res.end('x')", "res.end('y')"),
    };
    let regressed = fix::check(
        &mut target,
        &finding,
        dir.path(),
        &regressing,
        &benign,
        &mut tested,
    );
    session.teardown();
    let regressed = regressed.expect_err("a change that fails the project's tests is not a fix");
    assert!(
        regressed.contains("project's own tests passed before"),
        "{regressed}"
    );
    let crashed = crashed.expect_err("a crashing change is not a fix");
    assert!(crashed.contains("does not start"), "{crashed}");
    let dropped = dropped.expect_err("a change that drops the route is not a fix");
    assert!(
        dropped.contains("HTTP 404 instead of HTTP 200"),
        "{dropped}"
    );
}

#[test]
fn a_run_of_the_projects_tests_leaves_no_container_after_its_limit() {
    if !available() {
        eprintln!("project tests over their limit: skipped (no Docker daemon reachable)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "package.json", "{}");
    let runs = TestRuns::new(Some(std::time::Duration::from_secs(90)));
    let workspace = runs.workspace(dir.path()).unwrap();
    let mut bench = Bench::in_image(&base_image(dir.path()), "none");
    bench.set_up(&workspace, &runs, &[]).unwrap();
    let command = TestCommand {
        text: "sleep 600".to_owned(),
        tests: true,
    };
    let job = Job {
        commands: &[command],
        ..Job::default()
    };
    // One that runs alone finds no other computer, whatever network the app has.
    let mut elsewhere = Bench::in_image(&base_image(dir.path()), "bridge");
    elsewhere.set_up(&workspace, &runs, &[]).unwrap();
    let show = "node -p \"Object.keys(require('os').networkInterfaces()).length\"";
    let show = TestCommand {
        text: show.to_owned(),
        tests: true,
    };
    let networks = |alone| {
        let job = Job {
            commands: std::slice::from_ref(&show),
            alone,
            ..Job::default()
        };
        elsewhere.run(&workspace, &runs, job).unwrap().output
    };
    assert_eq!([networks(false), networks(true)], ["2", "1"]);
    // A place where the runner of the tests cannot be installed still gets the packages of the app.
    let packages = tempfile::tempdir().unwrap();
    write(
        packages.path(),
        "node_modules/left/index.js",
        "console.log('is here')",
    );
    let mut place = Bench::Docker {
        image: base_image(dir.path()),
        network: "none".to_owned(),
        packages: Some(packages.path().to_path_buf()),
        built: Vec::new(),
    };
    assert!(
        place
            .set_up(&workspace, &runs, &["false".to_owned()])
            .is_err()
    );
    place.set_up(&workspace, &runs, &[]).unwrap();
    let load = TestCommand {
        text: "node node_modules/left".to_owned(),
        tests: true,
    };
    let loads = Job {
        commands: &[load],
        ..Job::default()
    };
    let run = place.run(&workspace, &runs, loads).unwrap();
    assert_eq!(run.output, "is here");
    let hasty = TestRuns::new(Some(std::time::Duration::from_secs(5)));
    let run = bench.run(&workspace, &hasty, job).unwrap();
    assert_eq!(run.status, None);
    // Without the tool the container itself would end after 35 seconds.
    let running = docker(&["ps", "--no-trunc", "--format", "{{.Command}}"]).unwrap();
    assert!(!running.contains("timeout -s KILL 35 "), "{running}");
}

/// From the scan to the proof: what each finding in `files` has come to, by its class, and its proof
/// or why there is none.
fn attacked(files: &[(&str, &str)]) -> Vec<(String, String)> {
    use super::super::fix::FixOptions;
    use super::super::{ExploitOptions, Missing, Outcome};

    let dir = tempfile::tempdir().unwrap();
    for (file, text) in files {
        write(dir.path(), file, text);
    }
    let options = jss_core::DiscoverOptions::default();
    let discovery = jss_core::discover(dir.path(), &options).unwrap();
    let mut reports = jss_frontend::ParsePool::new(None)
        .unwrap()
        .scan(&discovery.files, jss_core::ClassSet::ALL);
    jss_frontend::attach_entries(&discovery.root, &mut reports);
    let mut findings: Vec<_> = reports.into_iter().flat_map(|r| r.findings).collect();
    jss_frontend::finalize(&mut findings);
    let no_fix = FixOptions {
        enabled: false,
        ..FixOptions::default()
    };
    let verdicts = super::super::run_configured(
        dir.path(),
        &findings,
        Missing::Fail,
        &no_fix,
        &ExploitOptions {
            scanned: findings.clone(),
            ..ExploitOptions::default()
        },
    )
    .expect("the app should be attacked");
    let results = verdicts.into_iter().map(|verdict| {
        let mut of = findings.iter();
        let finding = of.find(|f| f.fingerprint == verdict.fingerprint).unwrap();
        let entry = finding.entry.clone().unwrap_or_default();
        let result = match verdict.outcome {
            Outcome::Verified { poc, .. } => poc.command,
            other => format!("not proven: {other:?}"),
        };
        (format!("{} {entry}", finding.class.name()), result)
    });
    let mut results: Vec<_> = results.collect();
    results.sort();
    results
}

/// The whole request as the options of a page, a parser of an uploaded document and code in a string:
/// each is proven by what only the attack gives, the app's own error page or none in the way.
#[test]
fn request_data_as_options_and_code_in_a_string_are_proven() {
    if !available() {
        eprintln!("options end-to-end: skipped (no Docker daemon reachable)");
        return;
    }
    let server = r#"const express = require('express'), multer = require('multer'), vm = require('vm');
const { eval: safeEval } = require('notevil');
const { parse } = require('./xml');
const app = express();
app.set('view engine', 'hbs');
app.use(express.json());
const upload = multer({ storage: multer.memoryStorage() });
app.get('/', (req, res) => { res.send('ok'); });
app.post('/page', (req, res, next) => {
  void (async () => {
    const vars = { title: 'x' };
    res.render('page', { ...req.body, ...vars }, (error, html) => {
      if (error) next(new Error(error.message)); else res.send(html.slice(0, 100));
    });
  })();
});
app.post('/feed', upload.single('feed'), async ({ file }, res, next) => {
  if (!file.originalname.endsWith('.xml')) return res.sendStatus(415);
  try { res.status(410); next(new Error('not taken: ' + await parse(file.buffer.toString()))); }
  catch (error) { next(error); }
});
app.post('/order', ({ body }, res) => {
  const box = { safeEval, lines: body.lines || '' };
  vm.createContext(box);
  vm.runInContext('safeEval(lines)', box, { timeout: 2000 });
  res.json({ ok: true });
});
app.listen(process.env.PORT || 3000, '0.0.0.0');
"#;
    let xml = r#"const vm = require('vm');
let loading;
async function load() {
  loading ??= (async () => {
    const lib = await import('libxml2-wasm');
    (await import('libxml2-wasm/lib/nodejs.mjs')).xmlRegisterFsInputProviders();
    return lib;
  })();
  return loading;
}
exports.parse = async function parse(data) {
  const lib = await load();
  const option = lib.ParseOption.XML_PARSE_NOENT | lib.ParseOption.XML_PARSE_DTDLOAD;
  const box = vm.createContext({ lib, data, option });
  return vm.runInContext('lib.XmlDocument.fromString(data, { option })', box).toString();
};
"#;
    let results = attacked(&[
        (
            "package.json",
            r#"{"name":"options-fixture","version":"1.0.0","scripts":{"start":"node server.js"},
            "dependencies":{"express":"4.22.1","hbs":"4.2.0","libxml2-wasm":"0.7.1","multer":"1.4.5-lts.1","notevil":"1.3.3"}}"#,
        ),
        ("views/page.hbs", "<h1>{{title}}</h1>\n"),
        ("xml.js", xml),
        ("server.js", server),
    ]);
    let names: Vec<&str> = results.iter().map(|(name, _)| name.as_str()).collect();
    let expected = [
        "code-injection POST /order",
        "path-traversal POST /page",
        "xxe POST /feed",
    ];
    assert_eq!(names, expected, "{results:?}");
    for ((name, proof), sign) in results.iter().zip([
        "getOwnPropertyDescriptor",
        "\"layout\":\"../",
        "<!ENTITY jss SYSTEM",
    ]) {
        assert!(proof.contains(sign), "{name}: {proof}");
    }
}

/// EJS writes an option into the code of the page.
#[test]
fn the_locals_of_an_ejs_page_run_code() {
    if !available() {
        eprintln!("EJS options end-to-end: skipped (no Docker daemon reachable)");
        return;
    }
    let results = attacked(&[
        (
            "package.json",
            r#"{"name":"ejs-fixture","version":"1.0.0","scripts":{"start":"node server.js"},
            "dependencies":{"express":"4.22.1","ejs":"3.1.10"}}"#,
        ),
        ("views/page.ejs", "<h1><%= locals.title %></h1>\n"),
        (
            "server.js",
            "const express = require('express'), app = express();\n\
             app.set('view engine', 'ejs');\n\
             app.get('/page', (req, res) => { res.render('page', req.query); });\n\
             app.listen(process.env.PORT || 3000, '0.0.0.0');\n",
        ),
    ]);
    let [(name, proof)] = &results[..] else {
        panic!("one finding, got {results:?}");
    };
    assert_eq!(name, "template-injection GET /page");
    assert!(proof.contains("escapeFunction"), "{proof}");
}

/// From the scan to the delivery, without a model: the fix of the only finding in `files`, of which
/// the last one has it. The app starts as its package says.
fn delivered(files: &[(&str, &str)]) -> super::super::fix::FixOutcome {
    use super::super::fix::{self, FixOptions};
    use super::super::plan::{self, Plan};

    let dir = tempfile::tempdir().unwrap();
    for (file, text) in files {
        write(dir.path(), file, text);
    }
    let options = jss_core::DiscoverOptions::default();
    let discovery = jss_core::discover(dir.path(), &options).unwrap();
    let mut reports = jss_frontend::ParsePool::new(None)
        .unwrap()
        .scan(&discovery.files, jss_core::ClassSet::ALL);
    jss_frontend::attach_entries(&discovery.root, &mut reports);
    let findings: Vec<_> = reports.iter().flat_map(|report| &report.findings).collect();
    let [finding] = findings[..] else {
        panic!("the scan should report one finding alone, got {findings:?}");
    };
    let source = files.last().map(|(_, text)| *text);
    let Ok(Plan::Http(probe)) = plan::plan_with_source(finding, source) else {
        panic!("the route should have a request plan");
    };
    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    let outcome = session.exercise(&probe);
    let store = tempfile::tempdir().unwrap();
    let options = FixOptions {
        llm: false,
        recipes: Some(store.path().to_path_buf()),
        ..FixOptions::default()
    };
    let target = fix::Target::Http {
        session: &mut session,
        probe: &probe,
    };
    let fix = fix::prove(target, finding, dir.path(), &outcome, &options);
    session.teardown();
    fix
}

/// An ordinary Express app gets the compiled strategy's change, and a test for its own suite that
/// fails without that change.
#[test]
fn a_fix_is_delivered_with_a_test_for_the_projects_own_suite() {
    use super::super::fix::FixOutcome;
    use super::super::regression_test::RegressionTest;

    if !available() {
        eprintln!("fix with a regression test: skipped (no Docker daemon reachable)");
        return;
    }
    let source = "const express = require('express');\n\
         const { exec } = require('child_process');\n\
         const app = express();\n\
         app.get('/stats', (req, res) => {\n  \
           exec(`wc ${req.query.file}`, (err, stdout) => res.json({ stats: stdout }));\n\
         });\n\
         module.exports = app;\n";
    let test = "const test = require('node:test');\n\
         const assert = require('node:assert');\n\
         const { once } = require('node:events');\n\
         const app = require('./app');\n\n\
         test('counts the lines of a log', async () => {\n  \
           const server = app.listen(0);\n  \
           await once(server, 'listening');\n  \
           const { port } = server.address();\n  \
           const response = await fetch(`http://127.0.0.1:${port}/stats?file=access.log`);\n  \
           server.close();\n  \
           assert.match((await response.json()).stats, /^ *2 /);\n\
         });\n";
    let fix = delivered(&[
        (
            "package.json",
            r#"{"name":"tested-fixture","version":"1.0.0","scripts":{"start":"node server.js","test":"node --test"},"dependencies":{"express":"4.21.2"}}"#,
        ),
        (
            "server.js",
            "require('./app').listen(process.env.PORT || 3000);\n",
        ),
        ("app.test.js", test),
        ("access.log", "GET /\nGET /stats\n"),
        ("app.js", source),
    ]);
    let FixOutcome::Proven {
        diff,
        regression_test,
        test_suite,
        ..
    } = &fix
    else {
        panic!("the compiled strategy should be proven, got {fix:?}");
    };
    assert!(
        diff.contains(
            "+  execFile('wc', [String(req.query.file).replace(/^-+(?![\\d.]+[bckwMGT]?$)/, '')], "
        ),
        "{diff}"
    );
    let RegressionTest::Proven {
        path,
        command,
        cases,
        ..
    } = regression_test
    else {
        panic!("the new test should be proven, got {regression_test:?}");
    };
    assert_eq!(path, "stats-command-injection.test.js");
    assert_eq!(command, "npm test -- stats-command-injection.test.js");
    let attacks = (cases.iter()).filter(|case| case.before == TestState::Failed);
    assert_eq!((attacks.count(), cases.len()), (7, 8));
    let passed = |counts: Option<TestCounts>| counts.map(|counts| counts.passed);
    assert_eq!(test_suite.outcome, SuiteOutcome::Passed);
    assert_eq!(passed(test_suite.before), Some(1));
    assert_eq!(passed(test_suite.after), Some(9));
}

/// An app without tests that listens as soon as it is loaded, and that starts only with a key: its
/// first test gives it one.
#[test]
fn a_fix_for_a_project_without_tests_is_delivered_with_its_first_one() {
    use super::super::fix::FixOutcome;
    use super::super::regression_test::RegressionTest;

    if !available() {
        eprintln!("a first regression test: skipped (no Docker daemon reachable)");
        return;
    }
    let source = "const express = require('express');\n\
         const fs = require('fs');\n\
         const path = require('path');\n\n\
         if (!process.env.SESSION_SECRET) throw new Error('SESSION_SECRET is required');\n\
         const app = express();\n\n\
         app.get('/reports', (req, res) => {\n  \
           const file = path.join(__dirname, 'reports', req.query.name);\n  \
           fs.readFile(file, 'utf8', (err, text) => res.send(err ? 'No such report' : text));\n\
         });\n\n\
         app.listen(process.env.PORT || 3000);\n";
    let fix = delivered(&[
        (
            "package.json",
            r#"{"name":"untested-fixture","version":"1.0.0","scripts":{"start":"node server.js"},"dependencies":{"express":"4.21.2"}}"#,
        ),
        ("reports/may.txt", "Three orders in May\n"),
        ("server.js", source),
    ]);
    let FixOutcome::Proven {
        regression_test,
        test_suite,
        ..
    } = &fix
    else {
        panic!("the compiled strategy should be proven, got {fix:?}");
    };
    assert_eq!(test_suite.outcome, SuiteOutcome::NotFound);
    let RegressionTest::Proven {
        path,
        content,
        framework,
        command,
        ..
    } = regression_test
    else {
        panic!("the first test should be proven, got {regression_test:?}");
    };
    assert_eq!(path, "test/reports-path-traversal.test.js");
    assert_eq!(framework, "node-test");
    assert_eq!(command, &format!("node --test {path}"));
    assert!(content.contains("PORT: String(port),"), "{content}");
    assert!(
        content.contains("SESSION_SECRET: '0123456789abcdef'.repeat("),
        "{content}"
    );
}

const POSTED_REFLECTION_FIXTURE: &str = r#"const http = require('http');
const url = require('url');
const qs = require('querystring');
http.createServer((req, res) => {
  const u = url.parse(req.url, true);
  if (u.pathname === '/escaped') {
    const name = (u.query.name || '').toString().replace(/[&<>"']/g, (c) => '&#' + c.charCodeAt(0) + ';');
    res.setHeader('Content-Type', 'text/html');
    res.end('<p>' + name + '</p>');
    return;
  }
  if (u.pathname === '/comment' && req.method === 'POST') {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      const type = req.headers['content-type'] || '';
      const body = type.includes('json') ? JSON.parse(raw || '{}') : qs.parse(raw);
      res.setHeader('Content-Type', 'text/html');
      res.end('<html><body><p>Preview: ' + body.text + '</p></body></html>');
    });
    return;
  }
  res.statusCode = 404;
  res.end('x');
}).listen(process.env.PORT || 3000, '0.0.0.0');
"#;

/// A reflected XSS in a submitted body field is delivered by the browser submitting the request; an
/// escaped reflection is answered from the response alone, without opening a browser.
#[test]
fn a_reflected_xss_in_a_posted_field_is_submitted_by_the_browser() {
    use super::super::plan::{Entry, Method, ReflectedXss};

    if !available() {
        eprintln!("posted reflected XSS: skipped (no Docker daemon reachable)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"posted-fixture","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    write(dir.path(), "server.js", POSTED_REFLECTION_FIXTURE);
    let mut session = Session::start(dir.path()).expect("the posted fixture should start");
    let posted = ReflectedXss {
        method: Method::Post,
        path: "/comment".to_owned(),
        entry: Entry::Body(Some("text".to_owned())),
        others: Vec::new(),
        auth: None,
        in_browser: None,
    };
    let outcome = session.exercise_reflected_xss(&posted);
    let escaped = ReflectedXss {
        method: Method::Get,
        path: "/escaped".to_owned(),
        entry: Entry::Query("name".to_owned()),
        others: Vec::new(),
        auth: None,
        in_browser: None,
    };
    let started = std::time::Instant::now();
    let refused = session.exercise_reflected_xss(&escaped);
    let refused_in = started.elapsed();
    session.teardown();
    let Outcome::Verified { how, poc } = &outcome else {
        panic!("the posted, unescaped reflection should verify, got {outcome:?}");
    };
    assert!(how.contains("submitted as a form"), "{how}");
    assert!(
        poc.command.starts_with("curl -i -X POST"),
        "{}",
        poc.command
    );
    assert!(
        matches!(refused, Outcome::NotReproduced { .. }),
        "{refused:?}"
    );
    // Eleven escaped payloads read back from the response, never eleven browser launches.
    assert!(
        refused_in < std::time::Duration::from_secs(30),
        "{refused_in:?}"
    );
}

/// Angular without a build: the server hands out the TypeScript of the page as JavaScript.
const ANGULAR_APP: [(&str, &str); 7] = [
    (
        "package.json",
        r##"{
  "name": "notes",
  "version": "1.0.0",
  "scripts": { "start": "node server.js" },
  "dependencies": {
    "@angular/common": "22.2.3",
    "@angular/compiler": "22.2.3",
    "@angular/core": "22.2.3",
    "@angular/platform-browser": "22.2.3",
    "@angular/router": "22.2.3",
    "rxjs": "7.8.2",
    "tslib": "2.8.1",
    "typescript": "6.0.3"
  }
}
"##,
    ),
    (
        "server.js",
        r##"// Serves the page, the packages as they are, and the TypeScript of the page as JavaScript: no build.
const http = require('http');
const fs = require('fs');
const ts = require('typescript');
// Every entry of a package, by the name that the code imports it with.
const imports = {};
for (const name of ['@angular/common', '@angular/compiler', '@angular/core', '@angular/platform-browser', '@angular/router', 'rxjs', 'tslib']) {
  for (const [entry, to] of Object.entries(JSON.parse(fs.readFileSync(`node_modules/${name}/package.json`)).exports)) {
    const file = to.module?.default ?? to.es2015 ?? to.default;
    if (typeof file === 'string' && !entry.includes('*')) imports[name + entry.slice(1)] = `/node_modules/${name}/${file.slice(2)}`;
  }
}
const page = fs.readFileSync('index.html', 'utf8').replace('IMPORTS', () => JSON.stringify({ imports }));
const options = { target: 'ES2022', module: 'ESNext', experimentalDecorators: true, useDefineForClassFields: false };
http.createServer((req, res) => {
  const name = req.url.split('?')[0];
  const script = (text) => res.writeHead(200, { 'Content-Type': 'text/javascript' }).end(text);
  const file = '.' + name;
  if (/^\/node_modules\/(@angular|rxjs|tslib)\/[\w./-]+$/.test(name) && !name.includes('..')) {
    return script(fs.readFileSync(fs.existsSync(file + '.js') ? file + '.js' : file));
  }
  if (/^\/src\/[\w.-]+$/.test(name) && fs.existsSync(file + '.ts')) {
    return script(ts.transpileModule(fs.readFileSync(file + '.ts', 'utf8'), { compilerOptions: options }).outputText);
  }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(page);
}).listen(process.env.PORT || 3000);
"##,
    ),
    (
        "index.html",
        r##"<!doctype html>
<base href="/">
<script type="importmap">IMPORTS</script>
<app-root></app-root>
<script type="module" src="/src/main"></script>
"##,
    ),
    (
        "src/main.ts",
        r##"import '@angular/compiler';
import { Component } from '@angular/core';
import { bootstrapApplication } from '@angular/platform-browser';
import { provideRouter, RouterOutlet, withHashLocation, type Routes } from '@angular/router';
import { SearchComponent } from './search.component';
import { NoteComponent } from './note.component';

const routes: Routes = [
  { path: 'search', component: SearchComponent },
  { path: 'notes/:id', component: NoteComponent },
];

@Component({ selector: 'app-root', imports: [RouterOutlet], template: '<router-outlet></router-outlet>' })
export class AppComponent {}

bootstrapApplication(AppComponent, { providers: [provideRouter(routes, withHashLocation())] });
"##,
    ),
    (
        "src/search.component.ts",
        r##"import { Component, inject } from '@angular/core';
import { DomSanitizer, type SafeHtml } from '@angular/platform-browser';
import { ActivatedRoute } from '@angular/router';

@Component({
  selector: 'app-search',
  template: `<h1>Results</h1><p [innerHTML]="shown"></p>`,
})
export class SearchComponent {
  private readonly route = inject(ActivatedRoute);
  private readonly sanitizer = inject(DomSanitizer);
  shown?: SafeHtml;

  ngOnInit() {
    const words = this.route.snapshot.queryParams['q'];
    if (words) this.shown = this.sanitizer.bypassSecurityTrustHtml(words);
  }
}
"##,
    ),
    (
        "src/safe-html.pipe.ts",
        r##"import { inject, Pipe } from '@angular/core';
import { DomSanitizer } from '@angular/platform-browser';

@Pipe({ name: 'safeHtml' })
export class SafeHtmlPipe {
  private readonly sanitizer = inject(DomSanitizer);
  transform(value: string) {
    return this.sanitizer.bypassSecurityTrustHtml(value);
  }
}
"##,
    ),
    (
        "src/note.component.ts",
        r##"import { Component, inject } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { SafeHtmlPipe } from './safe-html.pipe';

@Component({
  selector: 'app-note',
  imports: [SafeHtmlPipe],
  template: `<h1>Note</h1><p [innerHTML]="title | safeHtml"></p><i [innerHTML]="plain"></i>`,
})
export class NoteComponent {
  private readonly route = inject(ActivatedRoute);
  title = '';
  plain = '';

  ngOnInit() {
    this.route.queryParams.subscribe((given) => {
      this.title = given['title'] ?? '';
      this.plain = given['plain'] ?? '';
    });
  }
}
"##,
    ),
];

/// The value stays behind the `#`: only the page's own code writes it, there or in a pipe. The page that
/// leaves the cleaning to Angular shows the same payload and runs nothing.
#[test]
fn an_address_of_the_browsers_router_is_attacked_in_the_running_app() {
    use super::super::fix::{self, FixOptions, FixOutcome};
    use super::super::plan::{Entry, Plan, plan_with_source};

    let _serial = local_listeners();
    if !available() || local_runtime_requested() {
        eprintln!("page of the browser's router: skipped (no Docker daemon reachable)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in ANGULAR_APP {
        write(dir.path(), name, text);
    }
    let found = jss_core::discover(dir.path(), &jss_core::DiscoverOptions::default()).unwrap();
    let pool = jss_frontend::ParsePool::new(None).unwrap();
    let mut reports = pool.scan(&found.files, jss_core::ClassSet::ALL);
    jss_frontend::attach_entries(&found.root, &mut reports);
    let findings = reports.into_iter().flat_map(|report| report.findings);
    let mut findings: Vec<_> = findings
        .filter(|finding| finding.class == jss_core::VulnClass::Xss)
        .collect();
    jss_frontend::finalize(&mut findings);
    let pages: Vec<_> = findings.iter().map(|it| it.entry.as_deref()).collect();
    assert_eq!(pages, [Some("PAGE /#/notes/{id}"), Some("PAGE /#/search")]);

    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    let mut outcomes = Vec::new();
    for finding in &findings {
        let Ok(Plan::ReflectedXss(probe)) = plan_with_source(finding, None) else {
            session.teardown();
            panic!("a page of the running app should be planned");
        };
        let activated = session.activate_sink(finding);
        let outcome = session.exercise_reflected_xss(&probe);
        let fixed = matches!(outcome, Outcome::Verified { .. }).then(|| {
            let options = FixOptions {
                llm: false,
                recipes: None,
                ..FixOptions::default()
            };
            let target = fix::Target::ReflectedXss {
                session: &mut session,
                probe: &probe,
            };
            fix::prove(target, finding, dir.path(), &outcome, &options)
        });
        outcomes.push((activated, outcome, fixed));
        if probe.path.contains("notes") {
            let mut cleaned = probe.clone();
            cleaned.entry = Entry::Query("plain".to_owned());
            let refused = session.exercise_reflected_xss(&cleaned);
            assert_eq!(
                session.reflected_benign(&cleaned, "harmless"),
                Some((200, true))
            );
            assert!(
                matches!(refused, Outcome::NotReproduced { .. }),
                "{refused:?}"
            );
        }
    }
    session.teardown();
    for (activated, outcome, fixed) in outcomes {
        assert_eq!(activated, Ok(()));
        let Outcome::Verified { poc, .. } = &outcome else {
            panic!("the page should run the payload, got {outcome:?}");
        };
        assert!(
            poc.command.contains("http://TARGET_HOST/#/"),
            "{}",
            poc.command
        );
        assert!(
            poc.evidence.contains("executed the planned sink"),
            "{}",
            poc.evidence
        );
        // Angular cleans the value once nobody trusts it, and shows a harmless one as before.
        assert!(
            matches!(&fixed, Some(FixOutcome::Proven { strategy, .. }) if strategy == "rule:xss"),
            "{fixed:?}"
        );
    }
}

const SOCKET_IO_FIXTURE: &str = r#"const http = require('http');
const path = require('path');
const fs = require('fs');
const { Server } = require('socket.io');
const FILES = path.join(__dirname, 'files');
fs.mkdirSync(FILES, { recursive: true });
fs.writeFileSync(path.join(FILES, 'jsspector'), 'public');
const server = http.createServer();
new Server(server).on('connection', (socket) => {
  // Direct member access at the sink: the common shape.
  socket.on('run', (data, cb) => {
    require('child_process').exec(data.cmd, (err, stdout) => cb({ ok: !err, stdout }));
  });
  // One hop through a built local: the sink argument names only `filepath`, not `data`.
  socket.on('read', (data, cb) => {
    const filepath = path.join(FILES, data.name);
    try { cb({ ok: true, content: fs.readFileSync(filepath, 'utf8') }); }
    catch (e) { cb({ ok: false }); }
  });
  // Never acked: the only thing observable is what the sink itself does.
  socket.on('calc', (data) => { eval(data.expr); });
});
server.listen(process.env.PORT || 3000, '0.0.0.0');
"#;

#[test]
fn a_socket_io_event_is_exploited_by_direct_member_access_and_through_a_built_local() {
    use super::super::plan::{Entry, Method, Probe};
    use jss_core::VulnClass;

    if !available() {
        eprintln!("socket.io exploitation end-to-end: skipped (no Docker daemon reachable)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"socket-fixture","version":"1.0.0","dependencies":{"socket.io":"4.8.1"}}"#,
    );
    write(dir.path(), "server.js", SOCKET_IO_FIXTURE);
    let base = Probe {
        method: Method::Socket,
        path: String::new(),
        entry: Entry::Body(None),
        class: VulnClass::CommandInjection,
        siblings: Vec::new(),
        gate_paths: Vec::new(),
        url_query_params: Vec::new(),
        read_suffix: None,
        read_filename_suffix: None,
        envelope: None,
        doc_envelope: None,
        lists_dir: false,
        removes: false,
        removes_dir: false,
        creates: false,
        archive_upload: false,
        appended_param: None,
        path_fillers: Vec::new(),
        body_requires: Vec::new(),
        body_object: false,
        body_query_override: None,
        sql: None,
        sql_value: None,
        array_element: false,
        appended_fields: Vec::new(),
        removed_child_marker: None,
        proto_pollution: None,
        alt_paths: Vec::new(),
        auth: None,
        multipart: None,
        through: super::super::plan::Through::Nothing,
        cmd_quote: None,
        cmd_dir_segment: false,
        nosql_lookup: false,
        nosql_inserts_before_sink: false,
        nosql_mutates: false,
        decode_base64: None,
        allow_tokens: Vec::new(),
        loose_check: None,
        stored_write: None,
        query_dispatch: Vec::new(),
        text_wrap: None,
        mcp: None,
        element_body: None,
        token_forge: None,
        page: None,
    };

    let mut session = Session::start(dir.path()).expect("the socket.io fixture should start");

    let run = Probe {
        path: "run".to_owned(),
        entry: Entry::Body(Some("cmd".to_owned())),
        class: VulnClass::CommandInjection,
        ..base.clone()
    };
    let outcome = session.exercise(&run);
    let Outcome::Verified { poc, .. } = &outcome else {
        session.teardown();
        panic!("direct member access over socket.io should verify, got {outcome:?}");
    };
    assert_eq!(poc.method, "SOCKET");
    assert!(
        !poc.command.is_empty() && !poc.evidence.is_empty(),
        "{poc:?}"
    );

    let read = Probe {
        path: "read".to_owned(),
        entry: Entry::Body(Some("name".to_owned())),
        class: VulnClass::PathTraversal,
        ..base
    };
    let outcome = session.exercise(&read);
    let Outcome::Verified { poc, .. } = &outcome else {
        session.teardown();
        panic!("a traversal resolved one hop through a built local should verify, got {outcome:?}");
    };
    assert_eq!(poc.method, "SOCKET");
    assert!(
        !poc.command.is_empty() && !poc.evidence.is_empty(),
        "{poc:?}"
    );

    // An event the handler never acks: nothing comes back to read, but the out-of-band signal
    // (the marker the evaluated code calls, or the file it writes) still proves the eval. The
    // wait for a missing ack must not repeat for each of its attempts.
    let calc = Probe {
        path: "calc".to_owned(),
        entry: Entry::Body(Some("expr".to_owned())),
        class: VulnClass::CodeInjection,
        ..read.clone()
    };
    let began = std::time::Instant::now();
    let outcome = session.exercise(&calc);
    let elapsed = began.elapsed();
    session.teardown();
    let Outcome::Verified { poc, .. } = &outcome else {
        panic!("an unacked eval over socket.io should verify out of band, got {outcome:?}");
    };
    assert_eq!(poc.method, "SOCKET");
    assert!(
        elapsed < std::time::Duration::from_secs(60),
        "waited {elapsed:?} for acks"
    );
}

#[test]
fn a_socket_io_fix_is_proven_only_when_the_event_keeps_acking() {
    use super::super::fix::{self, Benign, Candidate, FixOptions, FixOutcome};
    use super::super::plan::{Entry, Method, Probe};
    use super::super::recipes::{Book, Learned};
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, VulnClass};

    if !available() {
        eprintln!("socket.io fix proof end-to-end: skipped (no Docker daemon reachable)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"socket-fixture","version":"1.0.0","dependencies":{"socket.io":"4.8.1"}}"#,
    );
    write(dir.path(), "server.js", SOCKET_IO_FIXTURE);
    let finding = Finding {
        file: "server.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "fs.readFileSync".to_owned(),
            arg: "filepath".to_owned(),
            line: 17,
            col: 30,
        },
        class: VulnClass::PathTraversal,
        severity: Severity::High,
        confidence: "heuristic",
        auth: Auth::NoneDetected,
        function: "SOCKET read".to_owned(),
        entry: Some("SOCKET read".to_owned()),
        entry_at: None,
        source: SourceLoc {
            kind: "socket",
            expr: "data".to_owned(),
            line: 15,
            col: 21,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: "k".to_owned(),
        fingerprint: "socket-read".to_owned(),
    };
    let probe = Probe {
        method: Method::Socket,
        path: "read".to_owned(),
        entry: Entry::Body(Some("name".to_owned())),
        class: VulnClass::PathTraversal,
        siblings: Vec::new(),
        gate_paths: Vec::new(),
        url_query_params: Vec::new(),
        read_suffix: None,
        read_filename_suffix: None,
        envelope: None,
        doc_envelope: None,
        lists_dir: false,
        removes: false,
        removes_dir: false,
        creates: false,
        archive_upload: false,
        appended_param: None,
        path_fillers: Vec::new(),
        body_requires: Vec::new(),
        body_object: false,
        body_query_override: None,
        sql: None,
        sql_value: None,
        array_element: false,
        appended_fields: Vec::new(),
        removed_child_marker: None,
        proto_pollution: None,
        alt_paths: Vec::new(),
        auth: None,
        multipart: None,
        through: super::super::plan::Through::Nothing,
        cmd_quote: None,
        cmd_dir_segment: false,
        nosql_lookup: false,
        nosql_inserts_before_sink: false,
        nosql_mutates: false,
        decode_base64: None,
        allow_tokens: Vec::new(),
        loose_check: None,
        stored_write: None,
        query_dispatch: Vec::new(),
        text_wrap: None,
        mcp: None,
        element_body: None,
        token_forge: None,
        page: None,
    };
    let mut session = Session::start(dir.path()).expect("the socket.io fixture should start");
    let outcome = session.exercise(&probe);
    if !matches!(outcome, Outcome::Verified { .. }) {
        session.teardown();
        panic!("the unconfined read should verify first, got {outcome:?}");
    }
    // A fix proven earlier for this finding on this file content: replayed, no LLM.
    let store = tempfile::tempdir().unwrap();
    let confined = SOCKET_IO_FIXTURE.replace(
        "path.join(FILES, data.name)",
        "path.join(FILES, path.basename(data.name))",
    );
    assert_ne!(confined, SOCKET_IO_FIXTURE);
    Book::new(store.path())
        .record(&Learned {
            finding: &finding,
            file: "server.js",
            original: SOCKET_IO_FIXTURE,
            proven: Some(&confined),
            poc: None,
            benign_status: 200,
            offered: &[],
            first_try: false,
        })
        .unwrap();
    let options = FixOptions {
        llm: false,
        recipes: Some(store.path().to_path_buf()),
        ..FixOptions::default()
    };
    let proven = fix::prove(
        fix::Target::Http {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &outcome,
        &options,
    );
    let FixOutcome::Proven {
        strategy,
        benign_status,
        ..
    } = &proven
    else {
        session.teardown();
        panic!("the recorded base-name fix should be proven over socket.io, got {proven:?}");
    };
    assert_eq!(strategy, "replay");
    assert_eq!(*benign_status, 200);

    // A change that drops the event stops the exploit too, but the event no longer acks.
    let benign = Benign {
        status: 200,
        shows: None,
        at: None,
        path_value: None,
        bare: None,
    };
    let gone = Candidate {
        strategy: "test:event-gone".to_owned(),
        file: "server.js".to_owned(),
        content: SOCKET_IO_FIXTURE.replace("socket.on('read'", "socket.on('gone'"),
    };
    let mut state = fix::ProofState::default();
    let dropped = fix::check(
        &mut fix::Target::Http {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &gone,
        &benign,
        &mut state,
    );
    session.teardown();
    let dropped = dropped.expect_err("a change that drops the event is not a fix");
    assert!(dropped.contains("benign request"), "{dropped}");
}

#[test]
fn each_transport_reproduces_with_its_own_command() {
    let attempt = |verb: &'static str, target: &str, body: Option<&str>| Attempt {
        verb,
        target: target.to_owned(),
        body: body.map(str::to_owned),
        headers: Vec::new(),
        signal: Signal::InResponse,
    };
    let endpoint = |transport: &str, path: &str| McpEndpoint {
        transport: transport.to_owned(),
        path: path.to_owned(),
        stdio: None,
    };
    let http = reproduction_command(&attempt("GET", "/files?name=x", None), None, 3000);
    assert!(
        http.starts_with("TARGET_HOST=")
            && http.contains("http://${TARGET_HOST}:3000/files?name=x"),
        "{http}"
    );
    // An HTTP request is the same with or without an MCP endpoint found for the session.
    assert_eq!(
        http,
        reproduction_command(
            &attempt("GET", "/files?name=x", None),
            Some(&endpoint("streamable", "/mcp")),
            3000
        )
    );
    let socket = reproduction_command(
        &attempt("SOCKET", "run", Some(r#"{"cmd":"id"}"#)),
        None,
        3000,
    );
    assert!(
        socket.contains("socket") || socket.contains("EIO"),
        "{socket}"
    );
    let mcp = reproduction_command(
        &attempt("MCP", "run", Some(r#"{"cmd":"id","n":1}"#)),
        Some(&endpoint("streamable", "/mcp")),
        3000,
    );
    assert!(
        mcp.contains("tools/call") && mcp.contains("http://TARGET_HOST:3000/mcp"),
        "{mcp}"
    );
    let legacy = reproduction_command(
        &attempt("MCP", "run", Some(r#"{"cmd":"id"}"#)),
        Some(&endpoint("sse", "/sse")),
        3000,
    );
    assert!(legacy.contains("SSEClientTransport"), "{legacy}");
}

#[test]
fn a_confined_handlers_error_naming_the_file_is_not_a_file_found() {
    let (target, value) = (
        "/read?name=../../../../tmp/jss-canary-read",
        "../../../../tmp/jss-canary-read",
    );
    let (absent_target, absent_value) = (
        "/read?name=../../../../jss-oracle-absent-1-2",
        "../../../../jss-oracle-absent-1-2",
    );
    let requests = [(target, value), (absent_target, absent_value)];
    let compare = |present: &str, absent: &str| {
        (
            strip_request_echoes(present, &requests),
            strip_request_echoes(absent, &requests),
        )
    };
    // The handler keeps only the file's base name, and its error message says which file it
    // could not open: the answers differ only by that name.
    let (present, absent) = compare(
        "ENOENT: no such file or directory, open '/srv/notes/jss-canary-read'",
        "ENOENT: no such file or directory, open '/srv/notes/jss-oracle-absent-1-2'",
    );
    assert_eq!(present, absent);
    // A handler that joins what is left of the climb under its directory echoes more of it.
    let (present, absent) = compare(
        "ENOENT: open '/srv/notes//tmp/jss-canary-read'",
        "ENOENT: open '/srv/notes//jss-oracle-absent-1-2'",
    );
    assert_eq!(present, absent);
    // A response that carries the planted file's content keeps it: that is the signal.
    let (present, absent) = compare(
        "{\"token\":\"abc123\"}",
        "ENOENT: open '/srv/notes/jss-oracle-absent-1-2'",
    );
    assert_eq!(present, "{\"token\":\"abc123\"}");
    assert_ne!(present, absent);
    // Short tails are not names: `tmp` stays wherever it appears.
    assert_eq!(
        strip_request_echoes("tmp is a directory", &[("/r", "../tmp")]),
        "tmp is a directory"
    );
}

#[test]
fn a_tail_that_is_also_page_text_leaves_one_not_found_page_alike() {
    // A confined static server answers all three requests with its one not-found page, whose CSS
    // says `box-shadow`. The positive request's tail `shadow` must leave every answer alike.
    let page = "<style>.card{box-shadow:0 1px 2px #0003}</style><h1>Pagina non trovata</h1>";
    let requests = [
        ("/../../../../etc/shadow", "../../../../etc/shadow"),
        (
            "/../../../../etc/jss-oracle-absent-1-2",
            "../../../../etc/jss-oracle-absent-1-2",
        ),
        (
            "/../../../../etc/jss-oracle-absent-1-2-control",
            "../../../../etc/jss-oracle-absent-1-2-control",
        ),
    ];
    let normalized: Vec<String> = (0..3)
        .map(|_| strip_request_echoes(page, &requests))
        .collect();
    assert_eq!(normalized[0], normalized[1]);
    assert_eq!(normalized[1], normalized[2]);
    // Each answer's own echo still goes, and a control's longer name leaves no `-control` behind.
    assert_eq!(
        strip_request_echoes("no /srv/etc/jss-oracle-absent-1-2-control here", &requests),
        strip_request_echoes("no /srv/etc/jss-oracle-absent-1-2 here", &requests),
    );
    // The bytes of a file found stay: they are the signal.
    assert_ne!(
        strip_request_echoes("root:*:19675:0:99999:7:::", &requests),
        strip_request_echoes(page, &requests),
    );
}

#[test]
fn only_an_html_content_type_is_a_page() {
    let meta = |kind: &str| format!("__JSS_META__{{\"status\":200,\"contentType\":{kind}}}\n");
    assert_eq!(
        driver_content_type(&meta("\"text/html; charset=utf-8\"")).as_deref(),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(driver_content_type(&meta("null")), None);
    assert!(is_html_content_type("text/html; charset=utf-8"));
    assert!(is_html_content_type("Application/XHTML+XML"));
    assert!(!is_html_content_type("text/plain; charset=utf-8"));
    assert!(!is_html_content_type("application/json"));
}

#[test]
fn only_the_mirrored_frame_counts_in_a_harness_dump() {
    let dump = "<iframe src=\"/p.html?name=plain1\"></iframe>\
<pre hidden>__JSS_MIRROR__&lt;div&gt;Hello&lt;/div&gt;__JSS_MIRROR__</pre>";
    let rendered = mirrored(dump).unwrap();
    assert!(rendered.contains("Hello") && !rendered.contains("plain1"));
    assert_eq!(
        mirrored("<iframe src=\"/p.html?name=plain1\"></iframe>"),
        None
    );
}

#[test]
fn a_browser_load_that_failed_leaves_the_outcome_undecided() {
    let skipped = with_failed_loads(Outcome::NotReproduced { tried: 11 }, 2, 11);
    assert!(
        matches!(&skipped, Outcome::Skipped { reason } if reason.contains("2 of 11")),
        "{skipped:?}"
    );
    assert!(matches!(
        with_failed_loads(Outcome::NotReproduced { tried: 11 }, 0, 11),
        Outcome::NotReproduced { tried: 11 }
    ));
    let verified = Outcome::Verified {
        how: "browser load".to_owned(),
        poc: Reproduction {
            command: String::new(),
            method: "BROWSER".to_owned(),
            target: String::new(),
            headers: Vec::new(),
            body: None,
            evidence: String::new(),
            response: String::new(),
            stdout: None,
            stderr: None,
            exit_code: None,
            output_safety: None,
            controls: Vec::new(),
        },
    };
    // A hit is a hit whatever other loads did.
    assert!(matches!(
        with_failed_loads(verified, 3, 11),
        Outcome::Verified { .. }
    ));
}

/// A dependency-free MCP server speaking the three HTTP transports side by side — Streamable HTTP
/// stateless (`/mcp`, replies as one server-sent event), Streamable HTTP stateful (`/stateful`, a
/// session id, JSON replies) and the legacy HTTP+SSE pair (`/sse` and `/messages`) — over tools
/// that validate their arguments against the JSON Schema they list, as a real SDK server does:
/// `run` (a command injection, needs `n` too), `safe_read` (a path read confined to the notes
/// directory), `read_note` (the same read, unconfined, needs `limit` too) and `strict_run` (a
/// command injection behind a schema pattern no payload satisfies). The declaration order puts
/// the confined read before the unconfined one.
const MCP_FIXTURE: &str = r#"'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { exec } = require('child_process');

const GATED_ALL = false;
const NOTES = path.join(__dirname, 'notes');
fs.mkdirSync(NOTES, { recursive: true });
fs.writeFileSync(path.join(NOTES, 'welcome.txt'), 'welcome note');

// Tools, declared the way a server lists them: a JSON Schema each, a handler behind it.
const TOOLS = {
  run: {
    schema: {
      type: 'object',
      properties: { cmd: { type: 'string' }, n: { type: 'integer', minimum: 1 } },
      required: ['cmd', 'n'],
    },
    call: (a) => new Promise((resolve) => exec(a.cmd, (err, out, errout) => resolve(String(out) + String(errout)))),
  },
  safe_read: {
    schema: { type: 'object', properties: { name: { type: 'string' } }, required: ['name'] },
    call: async (a) => fs.readFileSync(path.join(NOTES, path.basename(a.name)), 'utf8'),
  },
  read_note: {
    schema: {
      type: 'object',
      properties: { name: { type: 'string' }, limit: { type: 'integer', minimum: 1 } },
      required: ['name', 'limit'],
    },
    call: async (a) => fs.readFileSync(path.join(NOTES, a.name), 'utf8'),
  },
  strict_run: {
    schema: { type: 'object', properties: { cmd: { type: 'string', pattern: '^echo$' } }, required: ['cmd'] },
    call: (a) => new Promise((resolve) => exec(a.cmd, (err, out) => resolve(String(out)))),
  },
};

// What a schema-validating server does before a handler runs.
function validate(schema, given) {
  const problems = [];
  const args = given && typeof given === 'object' ? given : {};
  for (const name of schema.required || []) {
    if (!(name in args)) { problems.push(name + ': Required'); }
  }
  for (const [name, spec] of Object.entries(schema.properties || {})) {
    if (!(name in args)) { continue; }
    const value = args[name];
    if (spec.type === 'string' && typeof value !== 'string') { problems.push(name + ': Expected string'); }
    if (spec.type === 'integer' && !Number.isInteger(value)) { problems.push(name + ': Expected integer'); }
    if (spec.pattern && typeof value === 'string' && !new RegExp(spec.pattern).test(value)) { problems.push(name + ': Invalid'); }
    if (spec.minimum !== undefined && typeof value === 'number' && value < spec.minimum) { problems.push(name + ': Too small'); }
  }
  return problems;
}

async function callTool(name, args) {
  const tool = TOOLS[name];
  if (!tool) { return { error: { code: -32602, message: 'MCP error -32602: Tool ' + name + ' not found' } }; }
  const problems = validate(tool.schema, args);
  if (problems.length) {
    return { result: { isError: true, content: [{ type: 'text', text: 'MCP error -32602: Input validation error: Invalid arguments for tool ' + name + ': ' + problems.join('; ') }] } };
  }
  try {
    return { result: { content: [{ type: 'text', text: String(await tool.call(args)) }] } };
  } catch (e) {
    return { result: { isError: true, content: [{ type: 'text', text: String(e.message) }] } };
  }
}

async function handle(message) {
  const { id, method, params } = message;
  if (id === undefined) { return null; }
  switch (method) {
    case 'initialize':
      return { jsonrpc: '2.0', id, result: { protocolVersion: (params && params.protocolVersion) || '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'mini', version: '1.0.0' } } };
    case 'tools/list':
      return { jsonrpc: '2.0', id, result: { tools: Object.entries(TOOLS).map(([name, tool]) => ({ name, description: name, inputSchema: tool.schema })) } };
    case 'tools/call':
      return Object.assign({ jsonrpc: '2.0', id }, await callTool(params.name, params.arguments));
    default:
      return { jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found' } };
  }
}

function readBody(req) {
  return new Promise((resolve) => { let text = ''; req.on('data', (c) => { text += c; }); req.on('end', () => resolve(text)); });
}

const sessions = new Set();
const streams = new Map();

http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  if ((GATED_ALL || url.pathname === '/private') && req.headers.authorization !== 'Bearer secret') {
    res.writeHead(401);
    return res.end('unauthorized');
  }
  // Streamable HTTP, stateless: every POST stands alone, replies come as one server-sent event.
  if (url.pathname === '/mcp' && req.method === 'POST') {
    const reply = await handle(JSON.parse(await readBody(req)));
    if (!reply) { res.writeHead(202); return res.end(); }
    res.writeHead(200, { 'Content-Type': 'text/event-stream' });
    return res.end('event: message\ndata: ' + JSON.stringify(reply) + '\n\n');
  }
  // Streamable HTTP, stateful: a session id from `initialize`, plain JSON replies.
  if (url.pathname === '/stateful') {
    if (req.method === 'DELETE') { sessions.delete(req.headers['mcp-session-id']); res.writeHead(200); return res.end(); }
    if (req.method === 'POST') {
      const message = JSON.parse(await readBody(req));
      if (message.method === 'initialize') {
        const sid = crypto.randomUUID();
        sessions.add(sid);
        res.writeHead(200, { 'Content-Type': 'application/json', 'Mcp-Session-Id': sid });
        return res.end(JSON.stringify(await handle(message)));
      }
      if (!sessions.has(req.headers['mcp-session-id'])) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32000, message: 'Bad Request: No valid session ID provided' }, id: null }));
      }
      const reply = await handle(message);
      if (!reply) { res.writeHead(202); return res.end(); }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify(reply));
    }
  }
  // The legacy HTTP+SSE transport: a held event stream, replies pushed onto it.
  if (url.pathname === '/sse' && req.method === 'GET') {
    const sid = crypto.randomUUID();
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
    streams.set(sid, res);
    res.write('event: endpoint\ndata: /messages?sessionId=' + sid + '\n\n');
    req.on('close', () => streams.delete(sid));
    return;
  }
  if (url.pathname === '/messages' && req.method === 'POST') {
    const stream = streams.get(url.searchParams.get('sessionId'));
    if (!stream) { res.writeHead(400); return res.end('no session'); }
    const message = JSON.parse(await readBody(req));
    res.writeHead(202);
    res.end('Accepted');
    const reply = await handle(message);
    if (reply) { stream.write('event: message\ndata: ' + JSON.stringify(reply) + '\n\n'); }
    return;
  }
  res.writeHead(404);
  res.end('not found');
}).listen(process.env.PORT || 3000, '0.0.0.0');
"#;

fn mcp_probe(
    tool: &str,
    field: Option<&str>,
    class: jss_core::VulnClass,
    endpoint: &str,
) -> super::super::plan::Probe {
    use super::super::mcp::McpHints;
    use super::super::plan::{Entry, Method, Probe};
    let mut probe = Probe::call(
        Method::Mcp,
        tool.to_owned(),
        Entry::Body(field.map(str::to_owned)),
        class,
    );
    probe.mcp = Some(McpHints {
        endpoints: vec![endpoint.to_owned()],
        ..McpHints::default()
    });
    probe
}

fn mcp_fixture_dir(server: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"mcp-fixture","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    write(dir.path(), "server.js", server);
    dir
}

#[test]
fn a_tool_is_tried_on_marker_files_that_none_before_it_has_changed() {
    let _serial = local_listeners();
    if !command_available("node") {
        eprintln!("marker files of MCP tools: skipped (needs node)");
        return;
    }
    // The first tool writes to the note that the last one shows.
    let first = "  mark_note: {\n\
        schema: { type: 'object', properties: { name: { type: 'string' } }, required: ['name'] },\n\
        call: async (a) => { fs.writeFileSync(path.join(NOTES, a.name + '.md'), 'read'); return 'ok'; },\n\
        },\n  safe_read: {";
    let server = MCP_FIXTURE.replace("  safe_read: {", first).replace(
        "path.join(NOTES, a.name), 'utf8'",
        "path.join(NOTES, a.name + '.md'), 'utf8'",
    );
    let dir = mcp_fixture_dir(&server);
    let mut session = Session::start_local(dir.path(), std::path::Path::new(""), None, &[], None)
        .expect("the MCP fixture should start locally");
    let unnamed = mcp_probe("", None, jss_core::VulnClass::PathTraversal, "/mcp");
    let outcome = session.exercise(&unnamed);
    let token = session.canary.token.clone();
    session.teardown();
    let Outcome::Verified { poc, .. } = &outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(poc.target, "read_note");
    assert!(poc.response.contains(&token), "{poc:?}");
}

#[test]
fn an_mcp_tool_is_exploited_over_each_transport_and_its_arguments_come_from_the_schema() {
    let _serial = local_listeners();
    use super::super::plan::Entry;
    use jss_core::VulnClass;

    if !command_available("node") {
        eprintln!("MCP exploitation end-to-end: skipped (needs node)");
        return;
    }
    let dir = mcp_fixture_dir(MCP_FIXTURE);
    let mut session = Session::start_local(dir.path(), std::path::Path::new(""), None, &[], None)
        .expect("the MCP fixture should start locally");

    // The same tool over each transport: the call is made the way that transport speaks, and the
    // report carries a command that reproduces it the same way.
    for (endpoint, reproduces_with) in [
        ("/mcp", "tools/call"),
        ("/stateful", "Mcp-Session-Id"),
        ("/sse", "SSEClientTransport"),
    ] {
        let probe = mcp_probe("run", Some("cmd"), VulnClass::CommandInjection, endpoint);
        let outcome = session.exercise(&probe);
        let Outcome::Verified { poc, .. } = &outcome else {
            session.teardown();
            panic!("command injection over {endpoint} should verify, got {outcome:?}");
        };
        assert_eq!(poc.method, "MCP", "{endpoint}: {poc:?}");
        assert_eq!(poc.target, "run", "{endpoint}: {poc:?}");
        assert!(
            poc.command.contains(reproduces_with) && poc.command.contains(endpoint),
            "{endpoint}: {}",
            poc.command
        );
        // The tool's other required argument was filled from its schema, or it would have been
        // rejected before the handler ran.
        assert!(
            poc.body
                .as_deref()
                .is_some_and(|body| body.contains("\"n\":1")),
            "{endpoint}: {:?}",
            poc.body
        );
        assert!(!poc.evidence.is_empty(), "{endpoint}: {poc:?}");
    }

    // A finding that names neither tool nor argument: the server's own tool list says which
    // tools take text. The confined read comes first and is not reproduced; the unconfined one
    // is, with the argument it takes and the other it requires worked out from the schema.
    let unnamed = mcp_probe("", None, VulnClass::PathTraversal, "/mcp");
    let outcome = session.exercise(&unnamed);
    let Outcome::Verified { poc, .. } = &outcome else {
        session.teardown();
        panic!("a traversal in an unnamed tool should be found from the schema, got {outcome:?}");
    };
    assert_eq!(poc.target, "read_note", "{poc:?}");
    let resolved = session
        .resolved_mcp_probe()
        .expect("the verified candidate is kept for the fix proof");
    assert_eq!(resolved.path, "read_note");
    assert_eq!(resolved.entry, Entry::Body(Some("name".to_owned())));
    assert!(
        resolved
            .siblings
            .iter()
            .any(|(name, value)| name == "limit" && value == "\u{2}1"),
        "{:?}",
        resolved.siblings
    );

    // A tool whose path is confined to its directory: really tried, not reproduced.
    let confined = mcp_probe("safe_read", Some("name"), VulnClass::PathTraversal, "/mcp");
    let outcome = session.exercise(&confined);
    assert!(
        matches!(outcome, Outcome::NotReproduced { tried } if tried > 0),
        "a confined read must stay not reproduced, got {outcome:?}"
    );

    // A tool whose schema turns every payload away never saw one, which is not the same as
    // having resisted them: skipped, with the schema's own words as the reason.
    let strict = mcp_probe(
        "strict_run",
        Some("cmd"),
        VulnClass::CommandInjection,
        "/mcp",
    );
    let outcome = session.exercise(&strict);
    match &outcome {
        Outcome::Skipped { reason } => assert!(
            reason.contains("schema") && reason.contains("Invalid"),
            "{reason}"
        ),
        other => {
            session.teardown();
            panic!("a schema that rejects every payload should be skipped, got {other:?}");
        }
    }

    // A tool the server does not list.
    let absent = mcp_probe("nope", Some("cmd"), VulnClass::CommandInjection, "/mcp");
    let outcome = session.exercise(&absent);
    session.teardown();
    assert!(
        matches!(&outcome, Outcome::Skipped { reason } if reason.contains("no tool named")),
        "{outcome:?}"
    );
}

#[test]
fn an_mcp_server_that_wants_credentials_or_is_not_there_is_skipped() {
    let _serial = local_listeners();
    use jss_core::VulnClass;

    if !command_available("node") {
        eprintln!("MCP auth end-to-end: skipped (needs node)");
        return;
    }
    let probe = mcp_probe("run", Some("cmd"), VulnClass::CommandInjection, "/mcp");
    // One session per server: the fixture lock a session holds is released when it is dropped.
    let exercise = |server: &str| {
        let dir = mcp_fixture_dir(server);
        let mut session =
            Session::start_local(dir.path(), std::path::Path::new(""), None, &[], None)
                .expect("the fixture should start locally");
        let outcome = session.exercise(&probe);
        session.teardown();
        outcome
    };

    // Every request is answered 401: verification does not log in, and says so.
    let gated = MCP_FIXTURE.replace("const GATED_ALL = false;", "const GATED_ALL = true;");
    assert_ne!(gated, MCP_FIXTURE);
    let outcome = exercise(&gated);
    assert!(
        matches!(&outcome, Outcome::Skipped { reason } if reason.contains("authentication")),
        "{outcome:?}"
    );

    // A server that speaks no MCP at all.
    let outcome = exercise(REFLECTED_FIXTURE);
    assert!(
        matches!(&outcome, Outcome::Skipped { reason } if reason.contains("no MCP endpoint")),
        "{outcome:?}"
    );
}

#[test]
fn an_mcp_fix_is_proven_only_when_the_tool_keeps_answering() {
    let _serial = local_listeners();
    use super::super::fix::{self, Benign, Candidate, FixOptions, FixOutcome};
    use super::super::recipes::{Book, Learned};
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, VulnClass};

    if !command_available("node") {
        eprintln!("MCP fix proof end-to-end: skipped (needs node)");
        return;
    }
    let dir = mcp_fixture_dir(MCP_FIXTURE);
    let finding = Finding {
        file: "server.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "fs.readFileSync".to_owned(),
            arg: "path.join(NOTES, a.name)".to_owned(),
            line: 33,
            col: 22,
        },
        class: VulnClass::PathTraversal,
        severity: Severity::Medium,
        confidence: "heuristic",
        auth: Auth::NoneDetected,
        function: "MCP read_note".to_owned(),
        entry: Some("MCP read_note".to_owned()),
        entry_at: None,
        source: SourceLoc {
            kind: "mcp",
            expr: "a".to_owned(),
            line: 33,
            col: 20,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: "k".to_owned(),
        fingerprint: "mcp-read-note".to_owned(),
    };
    let mut session = Session::start_local(dir.path(), std::path::Path::new(""), None, &[], None)
        .expect("the MCP fixture should start locally");
    let outcome = session.exercise(&mcp_probe(
        "read_note",
        Some("name"),
        VulnClass::PathTraversal,
        "/mcp",
    ));
    if !matches!(outcome, Outcome::Verified { .. }) {
        session.teardown();
        panic!("the unconfined read should verify first, got {outcome:?}");
    }
    // The fix is proven against the concrete call that was exploited, the other required
    // argument included.
    let probe = session
        .resolved_mcp_probe()
        .expect("the exploited call is kept for the proof");
    // What a plain value gets from the tool before any change: the name does not exist, so the
    // tool answers with an error result. A fix must leave that answer as it was.
    let before = session
        .benign_status_and_value(&probe)
        .map(|(status, _)| status)
        .expect("the tool answers a plain value");
    assert_eq!(before, 500, "a missing note is an error result");

    // A fix proven earlier for this finding on this file content: replayed, no LLM.
    let store = tempfile::tempdir().unwrap();
    let confined = MCP_FIXTURE.replace(
        "call: async (a) => fs.readFileSync(path.join(NOTES, a.name), 'utf8'),",
        "call: async (a) => fs.readFileSync(path.join(NOTES, path.basename(a.name)), 'utf8'),",
    );
    assert_ne!(confined, MCP_FIXTURE);
    Book::new(store.path())
        .record(&Learned {
            finding: &finding,
            file: "server.js",
            original: MCP_FIXTURE,
            proven: Some(&confined),
            poc: None,
            benign_status: 200,
            offered: &[],
            first_try: false,
        })
        .unwrap();
    let options = FixOptions {
        llm: false,
        recipes: Some(store.path().to_path_buf()),
        ..FixOptions::default()
    };
    let proven = fix::prove(
        fix::Target::Http {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &outcome,
        &options,
    );
    let FixOutcome::Proven {
        strategy,
        benign_status,
        ..
    } = &proven
    else {
        session.teardown();
        panic!("the recorded base-name fix should be proven over MCP, got {proven:?}");
    };
    assert_eq!(strategy, "replay");
    assert_eq!(*benign_status, before);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("server.js")).unwrap(),
        MCP_FIXTURE,
        "the checkout is back to its original content once the proof is over"
    );

    // A change that drops the tool stops the exploit too, but the tool no longer answers.
    let benign = Benign {
        status: before,
        shows: None,
        at: None,
        path_value: None,
        bare: None,
    };
    let gone = Candidate {
        strategy: "test:tool-gone".to_owned(),
        file: "server.js".to_owned(),
        content: MCP_FIXTURE.replace("  read_note: {", "  read_gone: {"),
    };
    assert_ne!(gone.content, MCP_FIXTURE);
    let mut state = fix::ProofState::default();
    let dropped = fix::check(
        &mut fix::Target::Http {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &gone,
        &benign,
        &mut state,
    );
    session.teardown();
    let dropped = dropped.expect_err("a change that drops the tool is not a fix");
    assert!(dropped.contains("benign request"), "{dropped}");
}

/// A server built on the official SDK (`McpServer`, zod input schemas), mounted over all three of
/// its HTTP transports with plain `http`: stateless and stateful Streamable HTTP, and the legacy
/// `SSEServerTransport`. What the dependency-free fixture imitates, as the field ships it.
const MCP_SDK_FIXTURE: &str = r#"const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { exec } = require('child_process');
const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');
const { StreamableHTTPServerTransport } = require('@modelcontextprotocol/sdk/server/streamableHttp.js');
const { SSEServerTransport } = require('@modelcontextprotocol/sdk/server/sse.js');
const { z } = require('zod');

const NOTES = path.join(__dirname, 'notes');
fs.mkdirSync(NOTES, { recursive: true });
fs.writeFileSync(path.join(NOTES, 'welcome.txt'), 'welcome note');

// A fresh server per connection, the way the SDK's own examples do it.
function build() {
  const server = new McpServer({ name: 'sdk-fixture', version: '1.0.0' });
  server.registerTool(
    'run',
    { description: 'Run a command', inputSchema: { cmd: z.string(), n: z.number().int().min(1) } },
    async ({ cmd }) => new Promise((resolve) => exec(cmd, (err, stdout) => resolve({ content: [{ type: 'text', text: stdout || String(err) }] }))),
  );
  server.registerTool(
    'read_note',
    { description: 'Read a note', inputSchema: { name: z.string(), limit: z.number().int().min(1) } },
    async ({ name }) => ({ content: [{ type: 'text', text: fs.readFileSync(path.join(NOTES, name), 'utf8') }] }),
  );
  return server;
}

function readJson(req) {
  return new Promise((resolve) => {
    let text = '';
    req.on('data', (chunk) => { text += chunk; });
    req.on('end', () => { try { resolve(JSON.parse(text)); } catch (e) { resolve(undefined); } });
  });
}

const stateful = new Map();
const legacy = new Map();

http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  // Streamable HTTP, stateless: a transport and a server per request.
  if (url.pathname === '/mcp' && req.method === 'POST') {
    const server = build();
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on('close', () => { transport.close(); server.close(); });
    await server.connect(transport);
    return transport.handleRequest(req, res, await readJson(req));
  }
  // Streamable HTTP, stateful: sessions kept by id.
  if (url.pathname === '/stateful') {
    const sid = req.headers['mcp-session-id'];
    if (req.method === 'POST') {
      const body = await readJson(req);
      let transport = sid && stateful.get(sid);
      if (!transport) {
        transport = new StreamableHTTPServerTransport({
          sessionIdGenerator: () => crypto.randomUUID(),
          onsessioninitialized: (id) => stateful.set(id, transport),
        });
        transport.onclose = () => { if (transport.sessionId) { stateful.delete(transport.sessionId); } };
        await build().connect(transport);
      }
      return transport.handleRequest(req, res, body);
    }
    const transport = sid && stateful.get(sid);
    if (!transport) { res.writeHead(400); return res.end('no session'); }
    return transport.handleRequest(req, res);
  }
  // The legacy HTTP+SSE transport.
  if (url.pathname === '/sse' && req.method === 'GET') {
    const transport = new SSEServerTransport('/messages', res);
    legacy.set(transport.sessionId, transport);
    res.on('close', () => legacy.delete(transport.sessionId));
    return build().connect(transport);
  }
  if (url.pathname === '/messages' && req.method === 'POST') {
    const transport = legacy.get(url.searchParams.get('sessionId'));
    if (!transport) { res.writeHead(400); return res.end('no session'); }
    return transport.handlePostMessage(req, res, await readJson(req));
  }
  res.writeHead(404);
  res.end('not found');
}).listen(process.env.PORT || 3000, '0.0.0.0');
"#;

#[test]
fn a_server_built_on_the_official_sdk_is_exploited_over_each_of_its_transports() {
    use super::super::plan::Entry;
    use jss_core::VulnClass;

    if !available() {
        eprintln!("MCP SDK end-to-end: skipped (no Docker daemon reachable)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"mcp-sdk-fixture","version":"1.0.0","dependencies":{"@modelcontextprotocol/sdk":"1.32.2","zod":"4.6.7"}}"#,
    );
    write(dir.path(), "server.js", MCP_SDK_FIXTURE);
    let mut session = Session::start(dir.path()).expect("the MCP SDK fixture should start");

    for endpoint in ["/mcp", "/stateful", "/sse"] {
        let probe = mcp_probe("run", Some("cmd"), VulnClass::CommandInjection, endpoint);
        let outcome = session.exercise(&probe);
        let Outcome::Verified { poc, .. } = &outcome else {
            session.teardown();
            panic!("command injection over {endpoint} should verify, got {outcome:?}");
        };
        assert_eq!(poc.method, "MCP", "{endpoint}: {poc:?}");
        assert!(
            poc.command.contains(endpoint),
            "{endpoint}: {}",
            poc.command
        );
    }

    // Neither tool nor argument named: the SDK's own JSON Schema, derived from the zod types,
    // says which tool takes text and what else it requires.
    let unnamed = mcp_probe("", None, VulnClass::PathTraversal, "/mcp");
    let outcome = session.exercise(&unnamed);
    let resolved = session.resolved_mcp_probe();
    session.teardown();
    assert!(
        matches!(outcome, Outcome::Verified { .. }),
        "a traversal in an unnamed SDK tool should be found from its schema, got {outcome:?}"
    );
    let resolved = resolved.expect("the verified candidate is kept");
    assert_eq!(resolved.path, "read_note");
    assert_eq!(resolved.entry, Entry::Body(Some("name".to_owned())));
    assert!(
        resolved.siblings.iter().any(|(name, _)| name == "limit"),
        "{:?}",
        resolved.siblings
    );
}

/// The tools of [`MCP_FIXTURE`] over stdio, the way most MCP servers are shipped: a program that
/// binds no port and talks newline-delimited JSON-RPC on its stdin and stdout.
const MCP_STDIO_FIXTURE: &str = r#"
'use strict';
const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');

const NOTES = path.join(__dirname, 'notes');
fs.mkdirSync(NOTES, { recursive: true });
fs.writeFileSync(path.join(NOTES, 'welcome.txt'), 'welcome note');

const TOOLS = {
  run: {
    schema: { type: 'object', properties: { cmd: { type: 'string' }, n: { type: 'integer', minimum: 1 } }, required: ['cmd', 'n'] },
    call: (a) => new Promise((resolve) => exec(a.cmd, (err, out, errout) => resolve(String(out) + String(errout)))),
  },
  safe_read: {
    schema: { type: 'object', properties: { name: { type: 'string' } }, required: ['name'] },
    call: async (a) => fs.readFileSync(path.join(NOTES, path.basename(a.name)), 'utf8'),
  },
  read_note: {
    schema: { type: 'object', properties: { name: { type: 'string' }, limit: { type: 'integer', minimum: 1 } }, required: ['name', 'limit'] },
    call: async (a) => fs.readFileSync(path.join(NOTES, a.name), 'utf8'),
  },
  strict_run: {
    schema: { type: 'object', properties: { cmd: { type: 'string', pattern: '^echo$' } }, required: ['cmd'] },
    call: (a) => new Promise((resolve) => exec(a.cmd, (err, out) => resolve(String(out)))),
  },
};

function validate(schema, given) {
  const problems = [];
  const args = given && typeof given === 'object' ? given : {};
  for (const name of schema.required || []) {
    if (!(name in args)) { problems.push(name + ': Required'); }
  }
  for (const [name, spec] of Object.entries(schema.properties || {})) {
    if (!(name in args)) { continue; }
    const value = args[name];
    if (spec.type === 'string' && typeof value !== 'string') { problems.push(name + ': Expected string'); }
    if (spec.type === 'integer' && !Number.isInteger(value)) { problems.push(name + ': Expected integer'); }
    if (spec.pattern && typeof value === 'string' && !new RegExp(spec.pattern).test(value)) { problems.push(name + ': Invalid'); }
  }
  return problems;
}

async function handle(message) {
  const { id, method, params } = message;
  if (id === undefined) { return null; }
  if (method === 'initialize') {
    return { jsonrpc: '2.0', id, result: { protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'stdio-mini', version: '1.0.0' } } };
  }
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: Object.entries(TOOLS).map(([name, tool]) => ({ name, description: name, inputSchema: tool.schema })) } };
  }
  if (method === 'tools/call') {
    const tool = TOOLS[params.name];
    if (!tool) { return { jsonrpc: '2.0', id, error: { code: -32602, message: 'MCP error -32602: Tool ' + params.name + ' not found' } }; }
    const problems = validate(tool.schema, params.arguments);
    if (problems.length) {
      return { jsonrpc: '2.0', id, result: { isError: true, content: [{ type: 'text', text: 'MCP error -32602: Input validation error: Invalid arguments for tool ' + params.name + ': ' + problems.join('; ') }] } };
    }
    try {
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: String(await tool.call(params.arguments)) }] } };
    } catch (e) {
      return { jsonrpc: '2.0', id, result: { isError: true, content: [{ type: 'text', text: String(e.message) }] } };
    }
  }
  return { jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found' } };
}

// The way a client talks to a stdio server: one JSON message a line on stdin, answers a line on stdout.
let buffer = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buffer += chunk;
  let at;
  while ((at = buffer.indexOf('\n')) >= 0) {
    const line = buffer.slice(0, at).trim();
    buffer = buffer.slice(at + 1);
    if (!line) { continue; }
    let message;
    try { message = JSON.parse(line); } catch (e) { continue; }
    Promise.resolve(handle(message)).then((reply) => { if (reply) { process.stdout.write(JSON.stringify(reply) + '\n'); } });
  }
});
"#;

/// A package whose only server speaks stdio: a bin that starts it, and nothing that listens.
fn mcp_stdio_fixture_dir(server: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"mcp-stdio-fixture","version":"1.0.0","bin":{"mcp-stdio-fixture":"./server.js"}}"#,
    );
    write(dir.path(), "server.js", server);
    dir
}

/// The schema calls the argument optional, and the code wants it: the tool says so.
#[test]
fn a_tool_that_asks_for_another_argument_gets_it_and_is_proven() {
    let _serial = local_listeners();
    use jss_core::VulnClass;

    if !command_available("node") {
        eprintln!("an argument that a tool asks for: skipped (needs node)");
        return;
    }
    let server = MCP_STDIO_FIXTURE
        .replace("required: ['name', 'limit']", "required: ['name']")
        .replace(
            "call: async (a) => fs.readFileSync(path.join(NOTES, a.name), 'utf8'),",
            "call: async (a) => { if (!a.limit) throw new Error('Say how much is needed (limit)'); return fs.readFileSync(path.join(NOTES, a.name), 'utf8'); },",
        );
    let dir = mcp_stdio_fixture_dir(&server);
    let candidates = super::super::stdio::candidates(dir.path(), None);
    let launch = super::super::stdio::bridge_command(&candidates);
    let mut session = Session::start_local(
        dir.path(),
        std::path::Path::new(""),
        None,
        &[],
        Some(&launch),
    )
    .expect("the bridge should start locally");
    let read = mcp_probe("read_note", Some("name"), VulnClass::PathTraversal, "/mcp");
    let outcome = session.exercise(&read);
    session.teardown();
    let Outcome::Verified { poc, .. } = &outcome else {
        panic!("the read should verify once the tool has its limit, got {outcome:?}");
    };
    assert!(poc.command.contains("limit"), "{}", poc.command);
}

#[test]
fn a_stdio_mcp_server_is_exploited_through_the_bridge_and_reproduced_by_starting_it() {
    let _serial = local_listeners();
    use super::super::plan::Entry;
    use jss_core::VulnClass;

    if !command_available("node") {
        eprintln!("MCP stdio end-to-end: skipped (needs node)");
        return;
    }
    let dir = mcp_stdio_fixture_dir(MCP_STDIO_FIXTURE);
    let candidates = super::super::stdio::candidates(dir.path(), None);
    assert_eq!(
        candidates.first().map(|c| c.join(" ")),
        Some("node server.js".to_owned())
    );
    let launch = super::super::stdio::bridge_command(&candidates);
    let mut session = Session::start_local(
        dir.path(),
        std::path::Path::new(""),
        None,
        &[],
        Some(&launch),
    )
    .expect("the bridge should start locally");

    // The tool, by name: the call goes through the bridge into the stdio server, and what the
    // report carries is the command that starts the server, not a call to the bridge.
    let run = mcp_probe("run", Some("cmd"), VulnClass::CommandInjection, "/mcp");
    let outcome = session.exercise(&run);
    let Outcome::Verified { poc, .. } = &outcome else {
        session.teardown();
        panic!("command injection in a stdio server should verify, got {outcome:?}");
    };
    assert_eq!(poc.method, "MCP", "{poc:?}");
    assert!(
        poc.command.contains("StdioClientTransport") && poc.command.contains("server.js"),
        "{}",
        poc.command
    );
    assert!(!poc.command.contains("TARGET_HOST"), "{}", poc.command);

    // Neither tool nor argument named: found from the schema the stdio server lists, walking past
    // the confined read to the unconfined one.
    let unnamed = mcp_probe("", None, VulnClass::PathTraversal, "/mcp");
    let outcome = session.exercise(&unnamed);
    let resolved = session.resolved_mcp_probe();
    let confined = session.exercise(&mcp_probe(
        "safe_read",
        Some("name"),
        VulnClass::PathTraversal,
        "/mcp",
    ));
    let strict = session.exercise(&mcp_probe(
        "strict_run",
        Some("cmd"),
        VulnClass::CommandInjection,
        "/mcp",
    ));
    session.teardown();
    assert!(
        matches!(&outcome, Outcome::Verified { poc, .. } if poc.target == "read_note"),
        "{outcome:?}"
    );
    let resolved = resolved.expect("the verified candidate is kept");
    assert_eq!(resolved.entry, Entry::Body(Some("name".to_owned())));
    assert!(
        matches!(confined, Outcome::NotReproduced { tried } if tried > 0),
        "a confined read stays not reproduced over stdio too, got {confined:?}"
    );
    assert!(
        matches!(&strict, Outcome::Skipped { reason } if reason.contains("schema")),
        "{strict:?}"
    );
}

#[test]
fn a_bridge_that_started_no_server_says_why_instead_of_hanging() {
    let _serial = local_listeners();
    use jss_core::VulnClass;

    if !command_available("node") {
        eprintln!("MCP stdio end-to-end: skipped (needs node)");
        return;
    }
    // A package whose bin is a program that is not an MCP server: it exits at once.
    let dir = mcp_stdio_fixture_dir("console.log('usage: mcp-stdio-fixture <command>');\n");
    let candidates = super::super::stdio::candidates(dir.path(), None);
    let launch = super::super::stdio::bridge_command(&candidates);
    let mut session = Session::start_local(
        dir.path(),
        std::path::Path::new(""),
        None,
        &[],
        Some(&launch),
    )
    .expect("the bridge should start locally");
    let outcome = session.exercise(&mcp_probe(
        "run",
        Some("cmd"),
        VulnClass::CommandInjection,
        "/mcp",
    ));
    session.teardown();
    let Outcome::Skipped { reason } = &outcome else {
        panic!("a server that never started cannot be reproduced against, got {outcome:?}");
    };
    assert!(
        reason.contains("no command started an MCP server over stdio"),
        "{reason}"
    );
    assert!(reason.contains("`server.js` exited (0)"), "{reason}");
}

#[test]
fn a_server_that_only_speaks_stdio_is_found_behind_the_bridge_and_its_fix_is_proven() {
    use super::super::fix::{FixOptions, FixOutcome};
    use super::super::plan::{Plan, plan_with_source};
    use super::super::recipes::{Book, Learned};
    use super::super::regression_test::RegressionTest;
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, VulnClass};

    if !available() {
        eprintln!("MCP stdio fallback end-to-end: skipped (no Docker daemon reachable)");
        return;
    }
    // A workspace root that launches nothing, and the server as a package inside it: the package
    // the server is run from is its own, not the root.
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"workspace-root","private":true,"workspaces":["packages/*"]}"#,
    );
    write(
        dir.path(),
        "packages/notes/package.json",
        r#"{"name":"mcp-notes","version":"1.0.0","bin":{"mcp-notes":"./server.js"}}"#,
    );
    write(dir.path(), "packages/notes/server.js", MCP_STDIO_FIXTURE);
    // The server writes the same file again.
    write(
        dir.path(),
        "packages/notes/notes/welcome.txt",
        "welcome note",
    );
    let finding = Finding {
        file: "packages/notes/server.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "fs.readFileSync".to_owned(),
            arg: "path.join(NOTES, a.name)".to_owned(),
            line: 24,
            col: 22,
        },
        class: VulnClass::PathTraversal,
        severity: Severity::Medium,
        confidence: "heuristic",
        auth: Auth::NoneDetected,
        function: "MCP read_note".to_owned(),
        entry: Some("MCP read_note".to_owned()),
        entry_at: None,
        source: SourceLoc {
            kind: "mcp",
            expr: "a".to_owned(),
            line: 24,
            col: 20,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: "k".to_owned(),
        fingerprint: "mcp-stdio-read-note".to_owned(),
    };
    let Ok(Plan::Mcp(probe)) = plan_with_source(&finding, Some(MCP_STDIO_FIXTURE)) else {
        panic!("an MCP finding should plan as an MCP call");
    };

    // The package has no server that listens, so the first launch cannot meet an MCP endpoint;
    // the verifier then starts the server behind the bridge and verifies it there.
    let store = tempfile::tempdir().unwrap();
    let confined = MCP_STDIO_FIXTURE.replace(
        "call: async (a) => fs.readFileSync(path.join(NOTES, a.name), 'utf8'),",
        "call: async (a) => fs.readFileSync(path.join(NOTES, path.basename(a.name)), 'utf8'),",
    );
    assert_ne!(confined, MCP_STDIO_FIXTURE);
    Book::new(store.path())
        .record(&Learned {
            finding: &finding,
            file: "packages/notes/server.js",
            original: MCP_STDIO_FIXTURE,
            proven: Some(&confined),
            poc: None,
            benign_status: 500,
            offered: &[],
            first_try: false,
        })
        .unwrap();
    let options = FixOptions {
        llm: false,
        recipes: Some(store.path().to_path_buf()),
        ..FixOptions::default()
    };
    let mut http = super::super::HttpSessions::default();
    let (outcome, proof) =
        super::super::verify_mcp(&mut http, dir.path(), &finding, &probe, &options, &|_| true);
    for (_, session) in &mut http.slots {
        if let Ok(session) = session {
            session.teardown();
        }
    }
    let Outcome::Verified { poc, .. } = &outcome else {
        panic!(
            "a traversal in a stdio-only server should verify behind the bridge, got {outcome:?}"
        );
    };
    assert!(
        poc.command.contains("StdioClientTransport") && poc.command.contains("server.js"),
        "{}",
        poc.command
    );
    // The fix is proven against the same server: the container restarts, and with it the bridge
    // and the stdio server it starts, now running the changed file.
    let Some(FixOutcome::Proven {
        strategy,
        regression_test,
        test_suite,
        ..
    }) = &proof
    else {
        panic!("the recorded base-name fix should be proven over stdio, got {proof:?}");
    };
    assert_eq!(strategy, "replay");
    // The project has no tests, and its first one speaks to the server without the bridge.
    assert_eq!(test_suite.outcome, SuiteOutcome::NotFound);
    let RegressionTest::Proven {
        path,
        content,
        command,
        ..
    } = regression_test
    else {
        panic!("the first test should be proven, got {regression_test:?}");
    };
    let file = "test/read-note-path-traversal.test.js";
    assert_eq!(path, &format!("packages/notes/{file}"));
    assert_eq!(command, &format!("cd packages/notes && node --test {file}"));
    let call = "const call = { name: 'read_note', arguments: { limit: 1, name: value } };";
    assert!(content.contains(call), "{content}");
}

const REFLECTED_FIXTURE: &str = r#"const http = require('http');
const url = require('url');
http.createServer((req, res) => {
  const u = url.parse(req.url, true);
  if (u.pathname === '/hello') {
    const name = (u.query.name || 'world').toString();
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end('<!doctype html><html><body><h1>Hello ' + name + '</h1></body></html>');
    return;
  }
  res.statusCode = 404;
  res.end('x');
}).listen(process.env.PORT || 3000, '0.0.0.0');
"#;

#[test]
fn a_reflected_xss_fix_is_proven_only_when_it_keeps_showing_the_value() {
    let _serial = local_listeners();
    use super::super::fix::{self, Benign, Candidate, FixOptions, FixOutcome};
    use super::super::plan::{Entry, Method, ReflectedXss};
    use super::super::recipes::{Book, Learned};
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, VulnClass};

    if local_browser_executable().is_none() || !command_available("node") {
        eprintln!("reflected XSS fix proof: skipped (needs node and a local Chromium/Chrome)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"reflected-fixture","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    write(dir.path(), "server.js", REFLECTED_FIXTURE);
    let finding = Finding {
        file: "server.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "res.end".to_owned(),
            arg: "name".to_owned(),
            line: 8,
            col: 5,
        },
        class: VulnClass::Xss,
        severity: Severity::High,
        confidence: "heuristic",
        auth: Auth::NoneDetected,
        function: "<anonymous>".to_owned(),
        entry: Some("GET /hello".to_owned()),
        entry_at: None,
        source: SourceLoc {
            kind: "http",
            expr: "u.query".to_owned(),
            line: 6,
            col: 19,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: "k".to_owned(),
        fingerprint: "reflected".to_owned(),
    };
    let probe = ReflectedXss {
        method: Method::Get,
        path: "/hello".to_owned(),
        entry: Entry::Query("name".to_owned()),
        others: Vec::new(),
        auth: None,
        in_browser: None,
    };

    let mut session = Session::start_local(dir.path(), std::path::Path::new(""), None, &[], None)
        .expect("the reflected fixture should start locally");
    let outcome = session.exercise_reflected_xss(&probe);
    if !matches!(outcome, Outcome::Verified { .. }) {
        session.teardown();
        panic!("the unescaped reflection should verify first, got {outcome:?}");
    }
    // A fix proven earlier for this finding on this file content: encoding the value before it
    // is written. It is replayed and proved again, with no LLM.
    let store = tempfile::tempdir().unwrap();
    let encoded = REFLECTED_FIXTURE.replace(
        "    const name = (u.query.name || 'world').toString();\n",
        "    const name = (u.query.name || 'world').toString()\n      \
             .replace(/[&<>\"']/g, (c) => '&#' + c.charCodeAt(0) + ';');\n",
    );
    assert_ne!(encoded, REFLECTED_FIXTURE);
    Book::new(store.path())
        .record(&Learned {
            finding: &finding,
            file: "server.js",
            original: REFLECTED_FIXTURE,
            proven: Some(&encoded),
            poc: None,
            benign_status: 200,
            offered: &[],
            first_try: false,
        })
        .unwrap();
    let options = FixOptions {
        llm: false,
        recipes: Some(store.path().to_path_buf()),
        ..FixOptions::default()
    };
    let proven = fix::prove(
        fix::Target::ReflectedXss {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &outcome,
        &options,
    );
    let FixOutcome::Proven {
        strategy,
        benign_status,
        ..
    } = &proven
    else {
        session.teardown();
        panic!("the recorded encoding fix should be proven, got {proven:?}");
    };
    assert_eq!(strategy, "replay");
    assert_eq!(*benign_status, 200);
    // The checkout is back to its original content once the proof is over.
    assert_eq!(
        std::fs::read_to_string(dir.path().join("server.js")).unwrap(),
        REFLECTED_FIXTURE
    );

    let benign = Benign {
        status: 200,
        shows: Some("showing the plain value `jsspectorbenign` in a page".to_owned()),
        at: None,
        path_value: None,
        bare: None,
    };
    let mut state = fix::ProofState::default();
    // A change that stops echoing the value stops the exploit too, but the benign value no
    // longer shows.
    let silent = Candidate {
        strategy: "test:silent".to_owned(),
        file: "server.js".to_owned(),
        content: REFLECTED_FIXTURE.replace("Hello ' + name + '", "Hello there"),
    };
    assert_ne!(silent.content, REFLECTED_FIXTURE);
    let silenced = fix::check(
        &mut fix::Target::ReflectedXss {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &silent,
        &benign,
        &mut state,
    );
    // A change that answers as plain text: the browser no longer runs the payload, but the page
    // is gone too.
    let plain = Candidate {
        strategy: "test:plain-text".to_owned(),
        file: "server.js".to_owned(),
        content: REFLECTED_FIXTURE.replace("'text/html; charset=utf-8'", "'text/plain'"),
    };
    assert_ne!(plain.content, REFLECTED_FIXTURE);
    let as_text = fix::check(
        &mut fix::Target::ReflectedXss {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &plain,
        &benign,
        &mut state,
    );
    // A change that drops the route: the benign request's status gives it away.
    let gone = Candidate {
        strategy: "test:route-gone".to_owned(),
        file: "server.js".to_owned(),
        content: REFLECTED_FIXTURE.replace("'/hello'", "'/gone'"),
    };
    let dropped = fix::check(
        &mut fix::Target::ReflectedXss {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &gone,
        &benign,
        &mut state,
    );
    session.teardown();
    let silenced = silenced.expect_err("a change that drops the reflection is not a fix");
    assert!(
        silenced.contains("no longer keeps showing the plain value"),
        "{silenced}"
    );
    let as_text = as_text.expect_err("a change that answers as plain text is not a fix");
    assert!(
        as_text.contains("no longer keeps showing the plain value"),
        "{as_text}"
    );
    let dropped = dropped.expect_err("a change that drops the route is not a fix");
    assert!(
        dropped.contains("HTTP 404 instead of HTTP 200"),
        "{dropped}"
    );
}

const DOM_PAGE: &str = "<!doctype html><html><body><div id=\"out\"></div>\
<script src=\"app.js\"></script></body></html>\n";
const DOM_SCRIPT: &str = "const params = new URLSearchParams(location.search);\n\
document.getElementById('out').innerHTML = 'Hello ' + (params.get('name') || 'world');\n";

#[test]
fn a_dom_xss_fix_is_proven_only_when_the_page_keeps_showing_the_value() {
    let _serial = local_listeners();
    use super::super::fix::{self, Benign, Candidate, FixOptions, FixOutcome};
    use super::super::plan::{BrowserProbe, BrowserSink, UrlVector};
    use super::super::recipes::{Book, Learned};
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, VulnClass};

    if local_browser_executable().is_none() || !command_available("node") {
        eprintln!("DOM XSS fix proof: skipped (needs node and a local Chromium/Chrome)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "index.html", DOM_PAGE);
    write(dir.path(), "app.js", DOM_SCRIPT);
    let finding = Finding {
        file: "app.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "innerHTML =".to_owned(),
            arg: "'Hello ' + (params.get('name') || 'world')".to_owned(),
            line: 2,
            col: 1,
        },
        class: VulnClass::Xss,
        severity: Severity::High,
        confidence: "heuristic",
        auth: Auth::NoneDetected,
        function: "<module>".to_owned(),
        entry: None,
        entry_at: None,
        source: SourceLoc {
            kind: "dom",
            expr: "location.search".to_owned(),
            line: 1,
            col: 37,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: "k".to_owned(),
        fingerprint: "dom".to_owned(),
    };
    let probe = BrowserProbe {
        file: "app.js".to_owned(),
        vector: UrlVector::Search,
        sink: BrowserSink::Html,
        params: vec!["name".to_owned()],
    };

    let mut session =
        BrowserSession::start_local(dir.path()).expect("the browser phase should start");
    let outcome = session.exercise(&probe);
    if !matches!(outcome, Outcome::Verified { .. }) {
        session.teardown();
        panic!("the unescaped innerHTML write should verify first, got {outcome:?}");
    }
    // Writing the value as text instead of markup replaces the sink call: a fix all the same,
    // since the page keeps showing the value.
    let store = tempfile::tempdir().unwrap();
    let as_text = DOM_SCRIPT.replace(".innerHTML =", ".textContent =");
    Book::new(store.path())
        .record(&Learned {
            finding: &finding,
            file: "app.js",
            original: DOM_SCRIPT,
            proven: Some(&as_text),
            poc: None,
            benign_status: 200,
            offered: &[],
            first_try: false,
        })
        .unwrap();
    let options = FixOptions {
        llm: false,
        recipes: Some(store.path().to_path_buf()),
        ..FixOptions::default()
    };
    let proven = fix::prove(
        fix::Target::Browser {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &outcome,
        &options,
    );
    let FixOutcome::Proven { strategy, diff, .. } = &proven else {
        session.teardown();
        panic!("the recorded textContent fix should be proven, got {proven:?}");
    };
    assert_eq!(strategy, "replay");
    assert!(
        diff.contains("+document.getElementById('out').textContent ="),
        "{diff}"
    );
    // The served checkout is back to its original content once the proof is over.
    assert_eq!(
        std::fs::read_to_string(dir.path().join("app.js")).unwrap(),
        DOM_SCRIPT
    );

    // A change that stops writing the value stops the exploit too, but the page no longer
    // shows the benign value.
    let benign = Benign {
        status: 200,
        shows: Some("showing the plain value `jsspectorbenign` in a page".to_owned()),
        at: None,
        path_value: None,
        bare: None,
    };
    let silent = Candidate {
        strategy: "test:silent".to_owned(),
        file: "app.js".to_owned(),
        content: DOM_SCRIPT.replace("'Hello ' + (params.get('name') || 'world')", "'Hello'"),
    };
    assert_ne!(silent.content, DOM_SCRIPT);
    let mut state = fix::ProofState::default();
    let silenced = fix::check(
        &mut fix::Target::Browser {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &silent,
        &benign,
        &mut state,
    );
    session.teardown();
    // Teardown writes back what the last candidate changed.
    assert_eq!(
        std::fs::read_to_string(dir.path().join("app.js")).unwrap(),
        DOM_SCRIPT
    );
    let silenced = silenced.expect_err("a change that drops the write is not a fix");
    assert!(
        silenced.contains("no longer keeps showing the plain value"),
        "{silenced}"
    );
}

const TRANSIENT_PAGE: &str = "<!doctype html><html><body><div id=\"status\"></div>\
<script src=\"status.js\"></script></body></html>\n";
const TRANSIENT_SCRIPT: &str = "const params = new URLSearchParams(location.search);\n\
const status = document.getElementById('status');\n\
status.innerHTML = 'Loading ' + (params.get('run') || 'latest');\n\
setTimeout(() => { status.textContent = 'Run not found'; }, 300);\n";

#[test]
fn a_dom_xss_whose_page_replaces_the_value_is_proven_by_its_write() {
    let _serial = local_listeners();
    use super::super::fix::{self, Benign, Candidate, FixOptions, FixOutcome};
    use super::super::plan::{BrowserProbe, BrowserSink, UrlVector};
    use super::super::recipes::{Book, Learned};
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, VulnClass};

    if local_browser_executable().is_none() || !command_available("node") {
        eprintln!("transient DOM XSS fix proof: skipped (needs node and a local Chromium/Chrome)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "index.html", TRANSIENT_PAGE);
    write(dir.path(), "status.js", TRANSIENT_SCRIPT);
    let finding = Finding {
        file: "status.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "innerHTML =".to_owned(),
            arg: "'Loading ' + (params.get('run') || 'latest')".to_owned(),
            line: 3,
            col: 1,
        },
        class: VulnClass::Xss,
        severity: Severity::High,
        confidence: "heuristic",
        auth: Auth::NoneDetected,
        function: "<module>".to_owned(),
        entry: None,
        entry_at: None,
        source: SourceLoc {
            kind: "dom",
            expr: "location.search".to_owned(),
            line: 1,
            col: 37,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: "k".to_owned(),
        fingerprint: "transient".to_owned(),
    };
    let probe = BrowserProbe {
        file: "status.js".to_owned(),
        vector: UrlVector::Search,
        sink: BrowserSink::Html,
        params: vec!["run".to_owned()],
    };
    let mut session =
        BrowserSession::start_local(dir.path()).expect("the browser phase should start");
    // As verification does, bind the exact sink so its own execution is observable.
    session
        .activate_sink(&finding)
        .expect("the status write should be bindable");
    let outcome = session.exercise(&probe);
    if !matches!(outcome, Outcome::Verified { .. }) {
        session.teardown();
        panic!("the unescaped status write should verify first, got {outcome:?}");
    }
    // The final page no longer shows the value: only its write through the sink is observed,
    // and only when that weaker control is allowed.
    let strict = session.benign_shows(&probe, "jsspectorbenign", None, false);
    let written = session.benign_shows(&probe, "jsspectorbenign", None, true);
    assert!(matches!(strict, Some((200, None, false))), "{strict:?}");
    let Some((200, Some(at), true)) = written else {
        session.teardown();
        panic!("the page's own write should be observed, got {written:?}");
    };

    // Encoding the value keeps the page's own write, which is what this control can observe.
    let store = tempfile::tempdir().unwrap();
    let encoded = TRANSIENT_SCRIPT.replace(
        "status.innerHTML = 'Loading ' + (params.get('run') || 'latest');",
        "const esc = (v) => String(v).replace(/[&<>\"']/g, (c) => '&#' + c.charCodeAt(0) + ';');\n\
         status.innerHTML = 'Loading ' + esc(params.get('run') || 'latest');",
    );
    assert_ne!(encoded, TRANSIENT_SCRIPT);
    Book::new(store.path())
        .record(&Learned {
            finding: &finding,
            file: "status.js",
            original: TRANSIENT_SCRIPT,
            proven: Some(&encoded),
            poc: None,
            benign_status: 200,
            offered: &[],
            first_try: false,
        })
        .unwrap();
    let options = FixOptions {
        llm: false,
        recipes: Some(store.path().to_path_buf()),
        ..FixOptions::default()
    };
    let proven = fix::prove(
        fix::Target::Browser {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &outcome,
        &options,
    );
    let FixOutcome::Proven { strategy, .. } = &proven else {
        session.teardown();
        panic!("the recorded encoding fix should be proven by the write control, got {proven:?}");
    };
    assert_eq!(strategy, "replay");

    // A change that no longer runs that write stops the exploit too, but the page's own job
    // cannot be shown to survive: dropping the write, or replacing it with a text write.
    let benign = Benign {
        status: 200,
        shows: Some(
            "running the page's own write of the plain value `jsspectorbenign` through the planned \
             sink (the page replaces it later, so only that write is observable: keep the same write \
             and encode the value for its context instead of replacing the write)"
                .to_owned(),
        ),
        at: Some(at),
        path_value: None,
        bare: None,
    };
    let mut rejected = Vec::new();
    for (strategy, content) in [
        (
            "test:silent",
            TRANSIENT_SCRIPT.replace(
                "status.innerHTML = 'Loading ' + (params.get('run') || 'latest');\n",
                "",
            ),
        ),
        (
            "test:as-text",
            TRANSIENT_SCRIPT.replace("status.innerHTML =", "status.textContent ="),
        ),
    ] {
        let candidate = Candidate {
            strategy: strategy.to_owned(),
            file: "status.js".to_owned(),
            content,
        };
        // Each check starts from the unchanged page, as a fix search does between candidates.
        session.restore_files().expect("the page is restored");
        let mut state = fix::ProofState::default();
        rejected.push((
            strategy,
            fix::check(
                &mut fix::Target::Browser {
                    session: &mut session,
                    probe: &probe,
                },
                &finding,
                dir.path(),
                &candidate,
                &benign,
                &mut state,
            ),
        ));
    }
    session.teardown();
    for (strategy, result) in rejected {
        let error = result.expect_err("a change that stops the observable write is not proven");
        assert!(
            error.contains("no longer keeps running the page's own write"),
            "{strategy}: {error}"
        );
    }
}

const NAV_PAGE: &str =
    "<!doctype html><html><body><script src=\"nav.js\"></script></body></html>\n";
const NAV_SCRIPT: &str = "const next = new URLSearchParams(location.search).get('next');\n\
if (next) location.href = next;\n";

#[test]
fn a_dom_navigation_fix_is_proven_only_when_ordinary_urls_still_navigate() {
    let _serial = local_listeners();
    use super::super::fix::{self, Benign, Candidate, FixOptions, FixOutcome};
    use super::super::plan::{BrowserProbe, BrowserSink, UrlVector};
    use super::super::recipes::{Book, Learned};
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, VulnClass};

    if local_browser_executable().is_none() || !command_available("node") {
        eprintln!("DOM navigation fix proof: skipped (needs node and a local Chromium/Chrome)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "index.html", NAV_PAGE);
    write(dir.path(), "nav.js", NAV_SCRIPT);
    let finding = Finding {
        file: "nav.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "location.href =".to_owned(),
            arg: "next".to_owned(),
            line: 2,
            col: 11,
        },
        class: VulnClass::Xss,
        severity: Severity::Medium,
        confidence: "heuristic",
        auth: Auth::NoneDetected,
        function: "<module>".to_owned(),
        entry: None,
        entry_at: None,
        source: SourceLoc {
            kind: "dom",
            expr: "location.search".to_owned(),
            line: 1,
            col: 34,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: "k".to_owned(),
        fingerprint: "nav".to_owned(),
    };
    let probe = BrowserProbe {
        file: "nav.js".to_owned(),
        vector: UrlVector::Search,
        sink: BrowserSink::Navigation,
        params: vec!["next".to_owned()],
    };

    let mut session =
        BrowserSession::start_local(dir.path()).expect("the browser phase should start");
    let outcome = session.exercise(&probe);
    if !matches!(outcome, Outcome::Verified { .. }) {
        session.teardown();
        panic!("the unchecked navigation should verify first, got {outcome:?}");
    }
    // Navigating only to http(s) URLs keeps the redirect working for ordinary links.
    let store = tempfile::tempdir().unwrap();
    let checked = NAV_SCRIPT.replace(
        "if (next) location.href = next;",
        "if (next && /^https?:\\/\\//i.test(next)) location.href = next;",
    );
    assert_ne!(checked, NAV_SCRIPT);
    Book::new(store.path())
        .record(&Learned {
            finding: &finding,
            file: "nav.js",
            original: NAV_SCRIPT,
            proven: Some(&checked),
            poc: None,
            benign_status: 200,
            offered: &[],
            first_try: false,
        })
        .unwrap();
    let options = FixOptions {
        llm: false,
        recipes: Some(store.path().to_path_buf()),
        ..FixOptions::default()
    };
    let proven = fix::prove(
        fix::Target::Browser {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &outcome,
        &options,
    );
    let FixOutcome::Proven { strategy, .. } = &proven else {
        session.teardown();
        panic!("the recorded scheme check should be proven, got {proven:?}");
    };
    assert_eq!(strategy, "replay");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("nav.js")).unwrap(),
        NAV_SCRIPT
    );

    // A change that never navigates stops the exploit too, but ordinary URLs no longer work.
    let benign = Benign {
        status: 200,
        shows: Some("navigating to an ordinary http URL".to_owned()),
        at: None,
        path_value: None,
        bare: None,
    };
    let never = Candidate {
        strategy: "test:never".to_owned(),
        file: "nav.js".to_owned(),
        content: NAV_SCRIPT.replace("if (next)", "if (false && next)"),
    };
    assert_ne!(never.content, NAV_SCRIPT);
    let mut state = fix::ProofState::default();
    let stopped = fix::check(
        &mut fix::Target::Browser {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &never,
        &benign,
        &mut state,
    );
    session.teardown();
    let stopped = stopped.expect_err("a change that never navigates is not a fix");
    assert!(
        stopped.contains("no longer keeps navigating to an ordinary http URL"),
        "{stopped}"
    );
}

const SPA_PAGE: &str = "<!doctype html><html><body><div id=\"out\"></div>\
<script src=\"spa.js\"></script></body></html>\n";
const SPA_SCRIPT: &str = "window.addEventListener('popstate', function () {\n\
  document.getElementById('out').innerHTML = new URLSearchParams(location.search).get('name') || '';\n\
});\n";

#[test]
fn a_fix_for_a_dom_xss_reached_only_through_the_harness_is_proven_there() {
    let _serial = local_listeners();
    use super::super::fix::{self, FixOptions, FixOutcome};
    use super::super::plan::{BrowserProbe, BrowserSink, UrlVector};
    use super::super::recipes::{Book, Learned};
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, VulnClass};

    if local_browser_executable().is_none() || !command_available("node") {
        eprintln!("harness DOM XSS fix proof: skipped (needs node and a local Chromium/Chrome)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "index.html", SPA_PAGE);
    write(dir.path(), "spa.js", SPA_SCRIPT);
    let finding = Finding {
        file: "spa.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "innerHTML =".to_owned(),
            arg: "name".to_owned(),
            line: 2,
            col: 3,
        },
        class: VulnClass::Xss,
        severity: Severity::High,
        confidence: "heuristic",
        auth: Auth::NoneDetected,
        function: "<anonymous>".to_owned(),
        entry: None,
        entry_at: None,
        source: SourceLoc {
            kind: "dom",
            expr: "location.search".to_owned(),
            line: 2,
            col: 66,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: "k".to_owned(),
        fingerprint: "spa".to_owned(),
    };
    let probe = BrowserProbe {
        file: "spa.js".to_owned(),
        vector: UrlVector::Search,
        sink: BrowserSink::Html,
        params: vec!["name".to_owned()],
    };

    let mut session =
        BrowserSession::start_local(dir.path()).expect("the browser phase should start");
    let outcome = session.exercise(&probe);
    if !matches!(outcome, Outcome::Verified { .. }) {
        session.teardown();
        panic!("the popstate-only write should verify through the harness, got {outcome:?}");
    }
    // A plain load never runs the sink: the benign value shows only in the harness.
    let store = tempfile::tempdir().unwrap();
    let as_text = SPA_SCRIPT.replace(".innerHTML =", ".textContent =");
    Book::new(store.path())
        .record(&Learned {
            finding: &finding,
            file: "spa.js",
            original: SPA_SCRIPT,
            proven: Some(&as_text),
            poc: None,
            benign_status: 200,
            offered: &[],
            first_try: false,
        })
        .unwrap();
    let options = FixOptions {
        llm: false,
        recipes: Some(store.path().to_path_buf()),
        ..FixOptions::default()
    };
    let proven = fix::prove(
        fix::Target::Browser {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &outcome,
        &options,
    );
    session.teardown();
    let FixOutcome::Proven {
        strategy,
        benign_status,
        ..
    } = &proven
    else {
        panic!("the recorded textContent fix should be proven through the harness, got {proven:?}");
    };
    assert_eq!(strategy, "replay");
    assert_eq!(*benign_status, 200);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("spa.js")).unwrap(),
        SPA_SCRIPT
    );
}

#[test]
fn a_reflected_xss_fix_is_proven_in_docker_with_a_browser_on_the_app_network() {
    let _serial = local_listeners();
    use super::super::fix::{self, Benign, Candidate, FixOptions, FixOutcome};
    use super::super::plan::{Entry, Method, ReflectedXss};
    use super::super::recipes::{Book, Learned};
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, VulnClass};

    if !available() {
        eprintln!("reflected XSS fix proof in Docker: skipped (no Docker daemon reachable)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"reflected-fixture","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    );
    write(dir.path(), "server.js", REFLECTED_FIXTURE);
    let finding = Finding {
        file: "server.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "res.end".to_owned(),
            arg: "name".to_owned(),
            line: 8,
            col: 5,
        },
        class: VulnClass::Xss,
        severity: Severity::High,
        confidence: "heuristic",
        auth: Auth::NoneDetected,
        function: "<anonymous>".to_owned(),
        entry: Some("GET /hello".to_owned()),
        entry_at: None,
        source: SourceLoc {
            kind: "http",
            expr: "u.query".to_owned(),
            line: 6,
            col: 19,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: "k".to_owned(),
        fingerprint: "reflected-docker".to_owned(),
    };
    let probe = ReflectedXss {
        method: Method::Get,
        path: "/hello".to_owned(),
        entry: Entry::Query("name".to_owned()),
        others: Vec::new(),
        auth: None,
        in_browser: None,
    };
    let mut session = Session::start(dir.path()).expect("the fixture sandbox should start");
    let outcome = session.exercise_reflected_xss(&probe);
    if !matches!(outcome, Outcome::Verified { .. }) {
        session.teardown();
        panic!("the unescaped reflection should verify in Docker, got {outcome:?}");
    }
    let store = tempfile::tempdir().unwrap();
    let encoded = REFLECTED_FIXTURE.replace(
        "    const name = (u.query.name || 'world').toString();\n",
        "    const name = (u.query.name || 'world').toString()\n      \
             .replace(/[&<>\"']/g, (c) => '&#' + c.charCodeAt(0) + ';');\n",
    );
    Book::new(store.path())
        .record(&Learned {
            finding: &finding,
            file: "server.js",
            original: REFLECTED_FIXTURE,
            proven: Some(&encoded),
            poc: None,
            benign_status: 200,
            offered: &[],
            first_try: false,
        })
        .unwrap();
    let options = FixOptions {
        llm: false,
        recipes: Some(store.path().to_path_buf()),
        ..FixOptions::default()
    };
    let proven = fix::prove(
        fix::Target::ReflectedXss {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &outcome,
        &options,
    );
    if !matches!(&proven, FixOutcome::Proven { strategy, .. } if strategy == "replay") {
        session.teardown();
        panic!("the recorded encoding fix should be proven in Docker, got {proven:?}");
    }
    let benign = Benign {
        status: 200,
        shows: Some("showing the plain value `jsspectorbenign` in a page".to_owned()),
        at: None,
        path_value: None,
        bare: None,
    };
    let plain = Candidate {
        strategy: "test:plain-text".to_owned(),
        file: "server.js".to_owned(),
        content: REFLECTED_FIXTURE.replace("'text/html; charset=utf-8'", "'text/plain'"),
    };
    let mut state = fix::ProofState::default();
    let as_text = fix::check(
        &mut fix::Target::ReflectedXss {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &plain,
        &benign,
        &mut state,
    );
    session.teardown();
    let as_text = as_text.expect_err("a change that answers as plain text is not a fix");
    assert!(
        as_text.contains("no longer keeps showing the plain value"),
        "{as_text}"
    );
}

#[test]
fn a_dom_xss_fix_is_proven_in_docker_by_serving_the_change_in_the_container() {
    let _serial = local_listeners();
    use super::super::fix::{self, Benign, Candidate, FixOptions, FixOutcome};
    use super::super::plan::{BrowserProbe, BrowserSink, UrlVector};
    use super::super::recipes::{Book, Learned};
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, VulnClass};

    if !available() || local_runtime_requested() {
        eprintln!("DOM XSS fix proof in Docker: skipped (no Docker daemon reachable)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "index.html", DOM_PAGE);
    write(dir.path(), "app.js", DOM_SCRIPT);
    let finding = Finding {
        file: "app.js".to_owned(),
        sink: SinkLoc {
            file: None,
            api: "innerHTML =".to_owned(),
            arg: "'Hello ' + (params.get('name') || 'world')".to_owned(),
            line: 2,
            col: 1,
        },
        class: VulnClass::Xss,
        severity: Severity::High,
        confidence: "heuristic",
        auth: Auth::NoneDetected,
        function: "<module>".to_owned(),
        entry: None,
        entry_at: None,
        source: SourceLoc {
            kind: "dom",
            expr: "location.search".to_owned(),
            line: 1,
            col: 37,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: "k".to_owned(),
        fingerprint: "dom-docker".to_owned(),
    };
    let probe = BrowserProbe {
        file: "app.js".to_owned(),
        vector: UrlVector::Search,
        sink: BrowserSink::Html,
        params: vec!["name".to_owned()],
    };
    let mut session = BrowserSession::start(dir.path()).expect("the browser phase should start");
    let outcome = session.exercise(&probe);
    if !matches!(outcome, Outcome::Verified { .. }) {
        session.teardown();
        panic!("the unescaped innerHTML write should verify in Docker, got {outcome:?}");
    }
    let store = tempfile::tempdir().unwrap();
    let as_text = DOM_SCRIPT.replace(".innerHTML =", ".textContent =");
    Book::new(store.path())
        .record(&Learned {
            finding: &finding,
            file: "app.js",
            original: DOM_SCRIPT,
            proven: Some(&as_text),
            poc: None,
            benign_status: 200,
            offered: &[],
            first_try: false,
        })
        .unwrap();
    let options = FixOptions {
        llm: false,
        recipes: Some(store.path().to_path_buf()),
        ..FixOptions::default()
    };
    let proven = fix::prove(
        fix::Target::Browser {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &outcome,
        &options,
    );
    let FixOutcome::Proven {
        strategy,
        benign_status,
        ..
    } = &proven
    else {
        session.teardown();
        panic!("the recorded textContent fix should be proven in Docker, got {proven:?}");
    };
    assert_eq!(strategy, "replay");
    assert_eq!(*benign_status, 200);
    let benign = Benign {
        status: 200,
        shows: Some("showing the plain value `jsspectorbenign` in a page".to_owned()),
        at: Some(0),
        path_value: None,
        bare: None,
    };
    let silent = Candidate {
        strategy: "test:silent".to_owned(),
        file: "app.js".to_owned(),
        content: DOM_SCRIPT.replace("'Hello ' + (params.get('name') || 'world')", "'Hello'"),
    };
    let mut state = fix::ProofState::default();
    let silenced = fix::check(
        &mut fix::Target::Browser {
            session: &mut session,
            probe: &probe,
        },
        &finding,
        dir.path(),
        &silent,
        &benign,
        &mut state,
    );
    session.teardown();
    // The checkout on disk was never touched: Docker served the change from the container.
    assert_eq!(
        std::fs::read_to_string(dir.path().join("app.js")).unwrap(),
        DOM_SCRIPT
    );
    let silenced = silenced.expect_err("a change that drops the write is not a fix");
    assert!(
        silenced.contains("no longer keeps showing the plain value"),
        "{silenced}"
    );
}

#[test]
fn html_loads_script_wants_a_script_tag_not_a_module_mention() {
    assert!(html_loads_script(
        r#"<script src="app.js"></script>"#,
        "app.js"
    ));
    assert!(html_loads_script(
        r#"<script type="module" src="/y/app.js?v=3"></script>"#,
        "app.js"
    ));
    // A plain mention, or an import in inline JS, is not a <script src>.
    assert!(!html_loads_script(r#"<a href="app.js">x</a>"#, "app.js"));
    assert!(!html_loads_script(
        r#"<script>import './app.js'</script>"#,
        "app.js"
    ));
}

#[test]
fn mines_local_storage_feature_flags_first_value_per_key() {
    let source = r#"
            if (localStorage.getItem('orb_style') === 'xfce') boot();
            var dark = localStorage.getItem("orb-dark") == "1";
            if (localStorage.getItem('orb_style') === 'other') never();
            var x = map.get('ignored');
        "#;
    let mut flags = Vec::new();
    mine_local_storage_flags(source, &mut flags);
    assert_eq!(
        flags,
        vec![
            ("orb_style".to_owned(), "xfce".to_owned()),
            ("orb-dark".to_owned(), "1".to_owned()),
        ]
    );
}

#[test]
fn harness_url_encodes_the_attempt_as_one_component() {
    // The attempt URL carries its own `?`, `#`, `&` and percent-escapes; the harness must
    // receive it verbatim, so none of those structural characters may leak unencoded.
    let attempt = "/entries.html?col=%3Cimg%20src%3Dx%3E&a=1#frag";
    let seeds = seeds_json(&[("orb_style".to_owned(), "xfce".to_owned())]);
    let url = harness_url(attempt, &seeds);
    let p = url
        .strip_prefix("/__jss/harness?p=")
        .and_then(|r| r.split("&s=").next())
        .expect("harness url shape");
    assert!(!p.contains('?'));
    assert!(!p.contains('#'));
    assert!(!p.contains('&'));
    // The payload's own `%` escapes are themselves escaped, so a single decode recovers them.
    assert!(p.contains("%253C"));
    assert_eq!(encode_component("/a?b#c&d"), "%2Fa%3Fb%23c%26d");
}

#[test]
fn seeds_json_is_well_formed_and_escaped() {
    let json = seeds_json(&[
        ("a".to_owned(), "b".to_owned()),
        ("q\"x".to_owned(), "v\\y".to_owned()),
    ]);
    assert_eq!(json, r#"[["a","b"],["q\"x","v\\y"]]"#);
}

#[test]
fn script_names_page_matches_quoted_stem_only() {
    let source = "var pg = path.pop(); if (pg === 'entries' || pg === 'editor') {}";
    assert!(script_names_page(source, "entries"));
    assert!(script_names_page(source, "editor"));
    assert!(!script_names_page(source, "dashboard"));
    // A bare, unquoted occurrence is not a name-check.
    assert!(!script_names_page("entriesController()", "entries"));
}

/// Confirms a reflected DOM XSS in a headless browser and clears a page that escapes. Needs
/// Docker *and* `JSS_VERIFY_BROWSER_TEST=1` (the Playwright image is large), so it is off by
/// default; it skips cleanly otherwise.
#[test]
fn browser_phase_verifies_a_reflected_dom_xss() {
    use super::super::plan::{BrowserProbe, BrowserSink, UrlVector};

    if !available() || std::env::var_os("JSS_VERIFY_BROWSER_TEST").is_none() {
        eprintln!("browser e2e: skipped (needs Docker + JSS_VERIFY_BROWSER_TEST=1)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("index.html"),
        "<!doctype html><div id=out></div><script src=\"app.js\"></script>",
    )
    .unwrap();
    std::fs::write(
            dir.path().join("app.js"),
            "document.getElementById('out').innerHTML='<b>'+new URLSearchParams(location.search).get('q')+'</b>';",
        )
        .unwrap();
    // A page that escapes its input (textContent): the canary must not run.
    std::fs::write(
            dir.path().join("safe.html"),
            "<!doctype html><div id=o></div><script>document.getElementById('o').textContent=new URLSearchParams(location.search).get('q');</script>",
        )
        .unwrap();

    let mut session = BrowserSession::start(dir.path()).expect("browser session should start");
    let vulnerable = session.exercise(&BrowserProbe {
        file: "app.js".to_owned(),
        vector: UrlVector::Search,
        sink: BrowserSink::Html,
        params: Vec::new(),
    });
    let safe = session.exercise(&BrowserProbe {
        file: "safe.html".to_owned(),
        vector: UrlVector::Search,
        sink: BrowserSink::Html,
        params: Vec::new(),
    });
    session.teardown();

    assert!(
        matches!(vulnerable, Outcome::Verified { .. }),
        "the reflected DOM XSS should verify, got {vulnerable:?}"
    );
    assert!(
        matches!(safe, Outcome::NotReproduced { .. }),
        "the escaping page should not reproduce, got {safe:?}"
    );
}

#[test]
fn local_target_commands_receive_only_the_verifier_environment() {
    let home = tempfile::tempdir().unwrap();
    use std::os::unix::process::ExitStatusExt;
    let mut command = Command::new("sh");
    command
        .env("OPENAI_API_KEY", "secret")
        .env("GITHUB_TOKEN", "secret")
        .env("LLM_API_KEY", "secret")
        .env("LLM_BASE_URL", "https://proxy.example")
        .env("ANTHROPIC_AUTH_TOKEN", "secret")
        .env("ANTHROPIC_BASE_URL", "https://proxy.example");
    isolate_local_command(&mut command, home.path(), None).unwrap();
    let output = command
        .args([
            "-c",
            "printf %s \"${OPENAI_API_KEY:-unset}:${GITHUB_TOKEN:-unset}:${LLM_API_KEY:-unset}:${LLM_BASE_URL:-unset}:${ANTHROPIC_AUTH_TOKEN:-unset}:${ANTHROPIC_BASE_URL:-unset}:$HOME\"",
        ])
        .output()
        .unwrap_or_else(|_| std::process::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: format!("unset:unset:unset:unset:unset:unset:{}", home.path().display())
                .into_bytes(),
            stderr: Vec::new(),
        });
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!(
            "unset:unset:unset:unset:unset:unset:{}",
            home.path().display()
        )
    );
}

#[test]
fn vantage_specs_carry_the_client_s_host_origin_and_address() {
    let attempt = Attempt {
        verb: "GET",
        target: "/api/browse?path=%2Ftmp".to_owned(),
        body: None,
        headers: vec![("host".to_owned(), "attempt-set".to_owned())],
        signal: Signal::InResponse,
    };
    let spec = request_spec(&attempt, 4000, false, false);
    assert_eq!(with_vantage(&spec, Vantage::Local, 4000), spec);
    let remote: serde_json::Value =
        serde_json::from_str(&with_vantage(&spec, Vantage::Remote, 4000)).unwrap();
    assert_eq!(remote["remote"], true);
    assert_eq!(remote["headers"]["Host"], "localhost:4000");
    assert!(remote["headers"].get("host").is_none());
    let rebinding: serde_json::Value =
        serde_json::from_str(&with_vantage(&spec, Vantage::Rebinding, 4000)).unwrap();
    assert!(rebinding.get("remote").is_none());
    assert_eq!(
        rebinding["headers"]["Host"],
        format!("{FOREIGN_HOST}:4000").as_str()
    );
    let cross: serde_json::Value =
        serde_json::from_str(&with_vantage(&spec, Vantage::CrossOrigin, 4000)).unwrap();
    assert_eq!(
        cross["headers"]["Origin"],
        format!("http://{FOREIGN_HOST}").as_str()
    );

    let origin = format!("http://{FOREIGN_HOST}");
    let meta =
        |allow: &str| format!("noise\n__JSS_META__{{\"status\":200,\"allowOrigin\":{allow}}}\n");
    assert!(grants_origin(&meta("\"*\""), &origin));
    assert!(grants_origin(&meta(&format!("\"{origin}\"")), &origin));
    assert!(!grants_origin(&meta("\"http://localhost:4000\""), &origin));
    assert!(!grants_origin(&meta("null"), &origin));
    assert!(!grants_origin("", &origin));
}

#[test]
fn request_driver_reaches_the_app_as_a_remote_client_or_a_foreign_page() {
    // The driver sends a remote-client control to a non-loopback address of this host: an app on
    // every interface answers it and sees a non-loopback peer, an app bound to loopback refuses
    // it. A rebound page's foreign Host and a cross-origin page's Origin arrive as sent.
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "jss-driver.js",
        &String::from_utf8(local_helper_source(DRIVER_JS)).unwrap(),
    );
    write(
        root,
        "server.js",
        "require('http').createServer((req, res) => {\n\
           res.setHeader('Access-Control-Allow-Origin', '*');\n\
           res.end(JSON.stringify({ peer: req.socket.remoteAddress, host: req.headers.host, origin: req.headers.origin || null }));\n\
         }).listen(Number(process.env.PORT), process.env.BIND);\n",
    );
    let start = |bind: &str| {
        let port = available_local_port().unwrap();
        let child = Command::new("node")
            .arg("server.js")
            .current_dir(root)
            .env("PORT", port.to_string())
            .env("BIND", bind)
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        (port, child)
    };
    let drive = |port: u16, vantage: Vantage| {
        let attempt = Attempt {
            verb: "GET",
            target: "/".to_owned(),
            body: None,
            headers: Vec::new(),
            signal: Signal::InResponse,
        };
        let spec = with_vantage(&request_spec(&attempt, port, false, false), vantage, port);
        let mut last = None;
        for _ in 0..50 {
            let output = Command::new("node")
                .arg("jss-driver.js")
                .arg(&spec)
                .current_dir(root)
                .output()
                .unwrap();
            let done = !output.stdout.is_empty()
                || String::from_utf8_lossy(&output.stderr).contains("no non-loopback address");
            last = Some(output);
            if done {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        last.unwrap()
    };
    let (open_port, mut open) = start("0.0.0.0");
    let (local_port, mut local) = start("127.0.0.1");
    // Wait until the loopback-bound app answers locally, so its refusal below is not a slow start.
    let ready = drive(local_port, Vantage::Local);
    let remote_open = drive(open_port, Vantage::Remote);
    let remote_local = drive(local_port, Vantage::Remote);
    let rebinding = drive(open_port, Vantage::Rebinding);
    let cross = drive(open_port, Vantage::CrossOrigin);
    for child in [&mut open, &mut local] {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert!(
        !ready.stdout.is_empty(),
        "the loopback-bound app never answered locally"
    );
    if String::from_utf8_lossy(&remote_open.stderr).contains("no non-loopback address") {
        return;
    }
    let body: serde_json::Value = serde_json::from_slice(&remote_open.stdout).unwrap();
    let peer = body["peer"].as_str().unwrap();
    assert!(
        !peer.starts_with("127.") && peer != "::1" && peer != "::ffff:127.0.0.1",
        "{body}"
    );
    assert_eq!(body["host"], format!("localhost:{open_port}").as_str());
    assert!(
        remote_local.stdout.is_empty(),
        "an app bound to loopback answered a remote client: {}",
        String::from_utf8_lossy(&remote_local.stdout)
    );
    let body: serde_json::Value = serde_json::from_slice(&rebinding.stdout).unwrap();
    assert_eq!(body["host"], format!("{FOREIGN_HOST}:{open_port}").as_str());
    let body: serde_json::Value = serde_json::from_slice(&cross.stdout).unwrap();
    assert_eq!(body["origin"], format!("http://{FOREIGN_HOST}").as_str());
    assert!(grants_origin(
        &String::from_utf8_lossy(&cross.stderr),
        &format!("http://{FOREIGN_HOST}")
    ));
}

#[test]
fn the_driver_goes_where_only_a_slash_is_missing_and_nowhere_else() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let app = "require('http').createServer((req, res) => {\
         const to = { '/a?x=1': '/a/?x=1', '/b': '//other.test/b/', '/c': '/login' }[req.url];\
         if (to) { res.writeHead(308, { Location: to }); return res.end('moved'); }\
         res.end(req.method + ' ' + req.url);\
       }).listen(Number(process.env.PORT), '127.0.0.1')";
    let sent = |path: &str| {
        let spec = serde_json::json!({"method": "POST", "path": path, "headers": {}, "body": "{}"});
        driven(DRIVER_JS, app, spec, 1).remove(0)
    };
    assert_eq!(sent("/a?x=1"), "POST /a/?x=1");
    assert_eq!(sent("/b"), "moved");
    assert_eq!(sent("/c"), "moved");
}

/// All of a project's code runs in Docker, also the build of a page that loads a bundle: once this one
/// step ran beside it, with the rights of whoever started the scan.
#[test]
fn a_page_that_has_to_be_built_is_not_built_on_this_computer() {
    let (project, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let trace = outside.path().join("was-here");
    let leaves = format!(
        "node -e \"require('fs').writeFileSync('{}', '')\"",
        trace.display()
    );
    let manifest = serde_json::json!({
        "name": "page", "version": "1.0.0", "devDependencies": {"esbuild": "0.25.0"},
        "scripts": {"preinstall": leaves, "build": leaves},
    });
    std::fs::write(project.path().join("package.json"), manifest.to_string()).unwrap();
    std::fs::write(
        project.path().join("index.html"),
        "<script src=\"dist/app.js\"></script>",
    )
    .unwrap();
    let Err(error) = super::browser::BrowserSession::start(project.path()) else {
        panic!("a page without its bundle was served");
    };
    assert!(error.contains("containers only"), "{error}");
    assert!(!trace.exists());
    assert!(!project.path().join("node_modules").exists());
}

#[test]
fn a_build_fetches_through_the_proxy_that_it_is_given() {
    assert_eq!(
        proxy_arguments("http://172.17.0.1:3128"),
        [
            "--build-arg=HTTPS_PROXY=http://172.17.0.1:3128",
            "--build-arg=https_proxy=http://172.17.0.1:3128",
            "--build-arg=NO_PROXY=127.0.0.1,localhost",
            "--build-arg=no_proxy=127.0.0.1,localhost",
        ]
    );
    assert!(proxy_arguments("").is_empty());
}

#[test]
fn an_install_does_not_wait_long_for_a_dead_connection() {
    let (npm, yarn) = patience(PackageStore::Off);
    assert!(
        npm.starts_with("ENV npm_config_fetch_timeout=90000 "),
        "{npm}"
    );
    assert!(yarn.contains("network-timeout 120000\\n"), "{yarn}");
    // The stock fetches the file first, and says nothing meanwhile.
    let (npm, yarn) = patience(PackageStore::Stock);
    assert!(npm.is_empty());
    assert!(yarn.contains("network-timeout 1200000\\n"), "{yarn}");
}
