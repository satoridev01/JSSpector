use super::*;
use crate::parse::{parse_options, source_type};
use jss_core::{PackageType, SourceKind};
use oxc_allocator::Allocator;
use oxc_parser::Parser;

fn raw_findings(src: &str) -> Vec<RawFinding> {
    let allocator = Allocator::default();
    let ret = Parser::new(
        &allocator,
        src,
        source_type(SourceKind::Js, PackageType::CommonJs),
    )
    .with_options(parse_options())
    .parse();
    assert!(!ret.fatal_error, "{:?}", ret.diagnostics);
    scan_program(&ret.program, src).findings
}

/// (class, sink api, source kind) for every finding in `src`.
fn scan(src: &str) -> Vec<(VulnClass, Severity, String, &'static str)> {
    raw_findings(src)
        .into_iter()
        .map(|f| (f.class, f.severity, f.api, f.origin.kind))
        .collect()
}

/// [`scan`] of TypeScript.
fn scan_ts(src: &str) -> Vec<(VulnClass, Severity, String, &'static str)> {
    let allocator = Allocator::default();
    let ret = Parser::new(
        &allocator,
        src,
        source_type(SourceKind::Ts, PackageType::CommonJs),
    )
    .with_options(parse_options())
    .parse();
    assert!(!ret.fatal_error, "{:?}", ret.diagnostics);
    scan_program(&ret.program, src)
        .findings
        .into_iter()
        .map(|f| (f.class, f.severity, f.api, f.origin.kind))
        .collect()
}

const HEAD: &str = "const { exec, spawn } = require('child_process');\n\
        const fs = require('fs');\nconst path = require('path');\n\
        const axios = require('axios');\n";

fn one(body: &str) -> Vec<(VulnClass, Severity, String, &'static str)> {
    scan(&format!("{HEAD}{body}"))
}

#[test]
fn command_injection_through_concatenation() {
    let found =
        one("app.get('/p', (req, res) => { const h = req.query.host; exec('ping ' + h); });");
    assert_eq!(
        found,
        vec![(
            VulnClass::CommandInjection,
            Severity::Critical,
            "child_process.exec".to_owned(),
            "http"
        )]
    );
}

#[test]
fn helpers_declared_callers_first_get_summaries() {
    // Four levels, each helper declared before the one it calls.
    let found = one("app.get('/x', (req, res) => { a1(req.query.x); });\n\
             function a1(v) { b1(v); }\nfunction b1(v) { c1(v); }\nfunction c1(v) { d1(v); }\n\
             function d1(v) { exec('ls ' + v); }\n");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, VulnClass::CommandInjection);
    // The same chain with a number at the end: nothing.
    assert!(
            one(
                "app.get('/x', (req, res) => { a1(req.query.x); });\n\
                 function a1(v) { b1(v); }\nfunction b1(v) { c1(v); }\nfunction c1(v) { d1(parseInt(v, 10)); }\n\
                 function d1(v) { exec('ls ' + v); }\n",
            )
            .is_empty()
        );
    // A self-recursive walker with no sink converges with no finding.
    assert!(
            one(
                "app.get('/x', (req, res) => { walk(req.body, 0); });\n\
                 function walk(o, d) { if (d > 3) return o; for (const k in o) walk(o[k], d + 1); return o; }\n",
            )
            .is_empty()
        );
}

#[test]
fn transitive_xss_summaries_preserve_each_material_call_path() {
    let src = "function renderPkceCard(authCode) {\n\
                       card.innerHTML = `<pre>${authCode}</pre>`;\n\
                   }\n\
                   function updatePkceDisplay(authCode) {\n\
                       renderPkceCard(authCode);\n\
                   }\n\
                   async function handleRedirectCallback() {\n\
                       const params = new URLSearchParams(window.location.search);\n\
                       const code = params.get('code');\n\
                       updatePkceDisplay(code || 'N/A');\n\
                       if (!code) return;\n\
                       const tokenData = await exchangeCodeForTokens(code);\n\
                       showTokens(tokenData);\n\
                   }\n\
                   function showTokens(tokenData) {\n\
                       const authCode = new URLSearchParams(window.location.search).get('code');\n\
                       renderPkceCard(authCode || 'N/A');\n\
                   }";
    let found = raw_findings(src);
    let functions: Vec<&str> = found
        .iter()
        .map(|finding| finding.function.as_str())
        .collect();
    assert_eq!(
        functions,
        ["handleRedirectCallback", "showTokens"],
        "both the direct pre-validation path and the later gated path must survive: {found:?}",
    );
    assert!(
        found
            .iter()
            .all(|finding| { finding.class == VulnClass::Xss && finding.api == ".innerHTML =" })
    );
    let direct = &found[0];
    assert!(
        direct
            .origin
            .steps
            .iter()
            .any(|(_, note)| note == "passed to `updatePkceDisplay()`")
    );
    assert!(
        direct
            .origin
            .steps
            .iter()
            .any(|(_, note)| note == "passed to `renderPkceCard()`")
    );
}

#[test]
fn a_class_field_calling_a_later_method_gets_its_summary() {
    let found = one(
        "class Node {\n  loadMethods = { list: async (data) => { await this.getTools(data); } };\n\
             async getTools(data) { return run(data.inputs.config); }\n}\n\
             function run(text) { return convert(text); }\nfunction convert(s) { return Function('return ' + s)(); }\n\
             const n = new Node();\napp.post('/x', async (req, res) => { await n.getTools(req.body); });\n",
    );
    assert!(
        found.iter().any(|f| f.0 == VulnClass::CodeInjection),
        "{found:?}"
    );
}

/// The classes and severities of `body`'s findings, in a route.
fn route(body: &str) -> Vec<(VulnClass, Severity)> {
    one(&format!(
        "const _ = require('lodash');\nconst deepcopy = require('deepcopy');\n\
             app.post('/x', async (req, res) => {{ {body} }});"
    ))
    .into_iter()
    .map(|f| (f.0, f.1))
    .collect()
}

#[test]
fn stores_taint_their_target() {
    use Severity::*;
    use VulnClass::*;
    assert_eq!(
        route("const a = ['--json']; a.push(req.query.p); spawn('rg', a);"),
        vec![(CommandInjection, Medium)]
    );
    assert_eq!(
        route(
            "const w = []; w.push('id = ' + req.query.id); db.query('SELECT * FROM t WHERE ' + w.join(' AND '));"
        ),
        vec![(SqlInjection, High)]
    );
    assert_eq!(
        route("const o = {}; Object.assign(o, req.body); exec(o.cmd);"),
        vec![(CommandInjection, Critical)]
    );
    assert_eq!(
        route(
            "const list = []; list.push(...req.body.files); for (const f of list) fs.readFileSync(f.path);"
        ),
        vec![(PathTraversal, High)]
    );
    // Nothing attacker-controlled stored.
    assert!(route("const a = ['ls']; a.push('-l'); spawn(a[0], a);").is_empty());
    assert!(
        route("const a = ['--v']; a.push(String(Number(req.query.n))); spawn('node', a);")
            .is_empty()
    );
    assert!(route("const s = new Set(); s.add(req.query.id); exec('ls');").is_empty());
}

#[test]
fn a_field_write_keeps_the_object_its_own_origin() {
    // `props` stays the route's body after a field is set from configuration: the helper's
    // summary must name `props` (argument 2), not `pub` (argument 1).
    let found = one(
        "function create(cfg, pub, props) {\n  const { targets } = pub;\n  \
             const t = targets.find((x) => x.ok);\n  props['mp'] = t;\n  \
             return db.collection('posts').findOne({ type: props.type });\n}\n\
             app.post('/x', (req, res) => create(CFG, PUB, req.body));\n",
    );
    assert!(
        found.iter().any(|f| f.0 == VulnClass::NosqlInjection),
        "{found:?}"
    );
}

#[test]
fn predicates_by_what_they_do_guard_their_callers() {
    let helpers = "const identity = (value) => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(value);\n\
                       function okName(n) { return /^[a-z]+$/.test(n); }\n";
    for quiet in [
        "app.get('/s', (req, res) => { const id = req.query.id; if (!identity(id)) throw new Error('bad'); fs.readFileSync(path.join(DIR, id)); });",
        "app.get('/s', (req, res) => { if (!okName(req.query.n)) return res.end(); exec('run ' + req.query.n); });",
    ] {
        assert!(one(&format!("{helpers}{quiet}")).is_empty(), "{quiet}");
    }
    // A check that does not exit, or a predicate whose pattern admits a separator, cleans
    // nothing.
    let found = one(&format!(
        "{helpers}app.get('/s', (req, res) => {{ const id = req.query.id; if (!identity(id)) log('bad'); fs.readFileSync(path.join(DIR, id)); }});"
    ));
    assert_eq!(found.len(), 1, "{found:?}");
    let found = one(
        "const loose = (v) => /^[\\w/.-]+$/.test(v);\napp.get('/s', (req, res) => { const id = req.query.id; if (!loose(id)) throw new Error('bad'); fs.readFileSync(path.join(DIR, id)); });",
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn a_parameter_escaped_on_its_own_path_stays_escaped_once_merged() {
    // An app: `cwd` is replaced by a path checked to be inside the home directory, which
    // comes from `url`; merged with the unchecked `cwd` parameter, only `cwd` reaches the
    // read.
    let helpers = "function inside(x) { const r = path.resolve(x); return isInsideDir(HOME, r) ? r : null; }\n\
                       function dispatch(url, cwd) { const p = url.searchParams.get('project'); if (p) { const w = inside(p); if (w) { cwd = w; } } fs.readFileSync(path.join(cwd, 'x.json')); }\n";
    assert!(
            one(&format!(
                "{helpers}app.get('/b', (req, res) => {{ dispatch(new URL(req.url, BASE), process.cwd()); }});"
            ))
            .is_empty()
        );
    let found = one(&format!(
        "{helpers}app.get('/b', (req, res) => {{ dispatch(new URL(req.url, BASE), req.query.dir); }});"
    ));
    assert_eq!(
        found.iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![VulnClass::PathTraversal],
        "{found:?}"
    );
}

#[test]
fn every_contributing_parameter_gets_a_summary() {
    use Severity::*;
    use VulnClass::*;
    // The second parameter, after the first, in a concatenation.
    assert_eq!(
        one(
            "function g1(a, b) { exec(b + a); }\napp.get('/x', (req, res) => g1(req.query.x, 'y'));"
        ),
        vec![(
            CommandInjection,
            Critical,
            "child_process.exec".to_owned(),
            "http"
        )]
    );
    assert!(
        one("function g1(a, b) { exec(b + a); }\napp.get('/x', (req, res) => g1('x', 'y'));")
            .is_empty()
    );
    // A helper returning an object it set from a second parameter returns both.
    let found = one(
        "function add(object, additions) { object.extra = additions; return object; }\n\
             app.post('/x', (req, res) => { const o = add(CONFIG, req.body); exec(o.cmd); });",
    );
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
}

#[test]
fn a_parameter_after_a_fixed_base_is_not_at_the_start() {
    // `route` comes after the configured base URL: no SSRF; the base itself would be.
    let found = one(
        "function target(session, route) { return session.baseUrl + route; }\n\
             app.post('/x', async (req, res) => { await axios.get(target(SESSION, req.path)); });",
    );
    assert!(!found.iter().any(|f| f.0 == VulnClass::Ssrf), "{found:?}");
    let found = one(
        "function target(session, route) { return session.baseUrl + route; }\n\
             app.post('/x', async (req, res) => { await axios.get(target(req.body, '/v1')); });",
    );
    assert!(found.iter().any(|f| f.0 == VulnClass::Ssrf), "{found:?}");
}

#[test]
fn spread_objects_keep_their_known_fields() {
    // `endpoint` only ever comes from the environment; `url` is the client's.
    let found = route(
        "const o = { url: req.body.url, ...(process.env.E ? { endpoint: process.env.E } : {}) };\n\
             await axios.get(o.endpoint);\nawait send({ ...o, weeks: req.body.weeks });",
    );
    assert!(found.is_empty(), "{found:?}");
    // A spread of the body brings any field.
    assert_eq!(
        route("const o = { a: 1, ...req.body }; exec(o.cmd);"),
        vec![(VulnClass::CommandInjection, Severity::Critical)]
    );
    // Through a helper that reads one field of its argument.
    let found = one(
        "async function send({ endpoint, url }) { await axios.get(endpoint, { params: { url } }); }\n\
             app.post('/x', async (req, res) => { const o = { url: req.body.url, ...(E ? { endpoint: E } : {}) }; await send({ ...o, w: 1 }); });",
    );
    assert!(found.is_empty(), "{found:?}");
    let found = one(
        "async function send({ endpoint, url }) { await axios.get(endpoint, { params: { url } }); }\n\
             app.post('/x', async (req, res) => { const o = { endpoint: req.body.u }; await send({ ...o, w: 1 }); });",
    );
    assert!(found.iter().any(|f| f.0 == VulnClass::Ssrf), "{found:?}");
}

#[test]
fn equal_to_the_base_or_under_it_is_confined() {
    // `if (p !== dir && !p.startsWith(dir + sep)) continue;`: p is dir or inside it.
    let found = route(
        "const dir = '/srv/logs';\nfor (const name of req.body.names) {\n  \
             const p = path.resolve(path.join(dir, name));\n  \
             if (p !== dir && !p.startsWith(dir + path.sep)) continue;\n  fs.readFileSync(p);\n}",
    );
    assert!(found.is_empty(), "{found:?}");
    // An equality alone proves nothing.
    assert_eq!(
        route("const p = req.body.p; if (p !== other) return; fs.readFileSync(p);"),
        vec![(VulnClass::PathTraversal, Severity::High)]
    );
}

#[test]
fn injected_modules_are_modules() {
    // `options.path || path` is the path module (or a test's stand-in), not data.
    let found = one(
        "function open(options) {\n  const pathApi = options.path || path;\n  const fsApi = options.fs || fs;\n  \
             const p = pathApi.join('/srv/logs', 'app.log');\n  return fsApi.readFileSync(p);\n}\n\
             app.post('/x', (req, res) => open({ requested: req.body.name }));",
    );
    assert!(found.is_empty(), "{found:?}");
    // ...and its sinks are the module's sinks.
    let found = one(
        "function read(options, name) { const fsApi = options.fs || fs; return fsApi.readFileSync(name); }\n\
             app.post('/x', (req, res) => read({}, req.body.name));",
    );
    assert!(
        found.iter().any(|f| f.0 == VulnClass::PathTraversal),
        "{found:?}"
    );
}

#[test]
fn a_path_confined_to_a_directory_is_safe_to_open() {
    let head = "const { shell } = require('electron');\nconst path = require('path');\n";
    // `shell.openPath` opens the file a path names: a path confined to a directory is safe.
    let found = scan(&format!(
        "{head}ipcMain.handle('open', (_e, name) => {{ const p = path.resolve(path.join(LOGS, name));\n  \
             if (!p.startsWith(LOGS + path.sep)) return;\n  shell.openPath(p);\n}});"
    ));
    assert!(found.is_empty(), "{found:?}");
    let found = scan(&format!(
        "{head}ipcMain.handle('open', (_e, name) => {{ shell.openPath(name); }});"
    ));
    assert!(
        found.iter().any(|f| f.0 == VulnClass::CommandInjection),
        "{found:?}"
    );
}

#[test]
fn a_base_the_attacker_chose_confines_nothing() {
    // The base itself comes from a header: the containment check proves nothing.
    assert_eq!(
        route(
            "const base = path.resolve(path.join(ROOT, req.headers.blog));\n\
                 const p = path.resolve(path.join(base, req.body.p));\n\
                 if (p !== base && !p.startsWith(`${base}${path.sep}`)) return;\nfs.readFileSync(p);"
        ),
        vec![(VulnClass::PathTraversal, Severity::High)]
    );
    // A fixed base confines.
    assert!(
            route(
                "const base = path.resolve(ROOT);\nconst p = path.resolve(path.join(base, req.body.p));\n\
                 if (p !== base && !p.startsWith(`${base}${path.sep}`)) return;\nfs.readFileSync(p);"
            )
            .is_empty()
        );
    // A helper's base parameter is the caller's: the helper still confines its path.
    let found = one(
        "function safeJoin(base, p) { const r = path.resolve(base, p);\n  \
             if (!r.startsWith(base + path.sep)) throw new Error('x');\n  return r; }\n\
             app.get('/x', (req, res) => fs.readFileSync(safeJoin(UPLOADS, req.query.p)));",
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_field_read_through_a_spread_parameter_stays_that_field() {
    // `cfg.url` is the `url` of the caller's `overrides`, which it set from the body.
    let found = one(
        "async function test(overrides) { const cfg = { ...defaults(), ...overrides }; await fetch(cfg.url); }\n\
             app.post('/t', async (req, res) => { const o = {}; if (req.body.url) o.url = req.body.url; await test(o); });",
    );
    assert!(found.iter().any(|f| f.0 == VulnClass::Ssrf), "{found:?}");
}

#[test]
fn the_page_url_starts_with_the_pages_own_origin() {
    // `location.href` cannot be a `javascript:` URL; its hash, sliced, can.
    assert!(scan("const to = new URL('/next', window.location.href).toString(); window.location.assign(window.location.href);").is_empty());
    let found = scan("window.location.assign(decodeURIComponent(window.location.hash.slice(1)));");
    assert!(found.iter().any(|f| f.0 == VulnClass::Xss), "{found:?}");
}

#[test]
fn a_joined_path_starts_with_its_root() {
    use Severity::*;
    use VulnClass::*;
    // Under a root, an argument cannot start with `-`: no argument injection.
    assert!(!route("const args = ['-i']; args.push(path.join(LIBRARY, req.params.file)); spawn('ffmpeg', args);")
            .contains(&(CommandInjection, Medium)));
    assert_eq!(
        route("const args = ['-i']; args.push(req.params.file); spawn('ffmpeg', args);"),
        vec![(CommandInjection, Medium)]
    );
    // Still a path traversal.
    assert_eq!(
        route("fs.readFileSync(path.join(LIBRARY, req.params.file));"),
        vec![(PathTraversal, High)]
    );
}

#[test]
fn sinks_in_callbacks_and_nested_functions_belong_to_the_parameters_function() {
    use VulnClass::*;
    let found = one(
        "function run(cmd) { return new Promise((resolve) => exec(cmd, resolve)); }\n\
             app.get('/x', (req, res) => run(req.query.c));",
    );
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    let found = one(
        "async function q(v) { await db.transaction(async (trx) => trx.raw('SELECT * FROM t WHERE a = ' + v)); }\n\
             app.get('/x', (req, res) => q(req.query.a));",
    );
    assert!(found.iter().any(|f| f.0 == SqlInjection), "{found:?}");
    let found = one(
        "function outer(a) { function inner(b) { exec('ls ' + a); } inner('x'); }\n\
             app.get('/x', (req, res) => outer(req.query.a));",
    );
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    assert!(
            one("function run(cmd) { return new Promise((r) => exec('ls', r)); }\napp.get('/x', (req, res) => run(req.query.c));")
                .is_empty()
        );
}

#[test]
fn rest_parameters_take_every_later_argument() {
    use VulnClass::*;
    let found = one(
        "function run(a, ...rest) { exec('ls ' + rest[0]); }\napp.get('/x', (req, res) => run('x', req.query.a));",
    );
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    let found = one(
        "function save(buf, ...p) { fs.writeFileSync(path.join(...p), buf); }\n\
             app.post('/x', (req, res) => save(B, ROOT, req.params.a));",
    );
    assert!(found.iter().any(|f| f.0 == PathTraversal), "{found:?}");
    let found = scan(
        "const { exec } = require('child_process');\n\
             io.on('connection', (socket) => { socket.onAny((event, ...args) => exec(args[0])); });",
    );
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    // The value lands in `a`; the rest is empty or clean.
    assert!(one("function f(a, ...rest) { exec('ls ' + rest[0]); }\napp.get('/x', (req, res) => f(req.query.a));").is_empty());
    assert!(one("function f(a, ...rest) { exec(a); }\napp.get('/x', (req, res) => f('ls', req.query.x));").is_empty());
}

#[test]
fn callbacks_get_elements_and_give_results() {
    use Severity::*;
    use VulnClass::*;
    let critical = vec![(CommandInjection, Critical)];
    assert_eq!(
        route("exec(req.body.list.map((p) => 'x' + p).join(' '));"),
        critical
    );
    assert_eq!(
        route("Promise.resolve(req.query.c).then((c) => exec(c));"),
        critical
    );
    assert_eq!(
        route(
            "const s = req.body.f.reduce((acc, f) => acc + ',' + f, ''); db.query('SELECT ' + s + ' FROM t');"
        ),
        vec![(SqlInjection, High)]
    );
    // A helper iterating its parameter: summarized, reported at the route.
    let found = one(
        "function runAll(list) { list.forEach((x) => exec(x)); }\napp.get('/a', (req, res) => runAll(req.body.list));",
    );
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    // A callback by reference: its summary, with the element as argument.
    let found = one(
        "function run(x) { exec(x); }\napp.get('/a', (req, res) => req.body.list.forEach(run));",
    );
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    // Nothing of the element returned; numbers; plain arrays.
    assert!(route("exec(req.body.list.map(() => 'x').join(' '));").is_empty());
    assert!(route("exec(req.body.ids.map(Number).join(' '));").is_empty());
    assert!(route("exec([1, 2].map((x) => x * 2).join(' '));").is_empty());
}

#[test]
fn replace_callbacks_and_regex_captures() {
    use Severity::*;
    use VulnClass::*;
    let critical = vec![(CommandInjection, Critical)];
    assert_eq!(
        route("req.query.s.replace(/x(.*)/g, (m, g) => exec(g));"),
        critical
    );
    assert_eq!(
        route("const m = /a(.*)/.exec(req.query.s); exec(m[1]);"),
        critical
    );
    assert_eq!(
        route("const re = /a(.*)/; const m = re.exec(req.query.s); exec(m[1]);"),
        critical
    );
    assert_eq!(route("exec(req.query.s.match(/a(.*)/)[1]);"), critical);
    assert!(route("'abc'.replace(/b/, (m) => exec(m));").is_empty());
    assert!(route("const m = /x/.exec(CONFIG.s); exec(m[0]);").is_empty());
}

#[test]
fn allowlist_captures_are_safe() {
    assert!(route(
            "const m = /^(\\d{15,25})\\.(png|gif)$/.exec(String(req.params.file || '')); res.sendFile(path.join(DIR, m[1] + '.' + m[2]));"
        )
        .is_empty());
    assert!(
        !route(
            "const m = /^(.+)\\.png$/.exec(req.params.file); res.sendFile(path.join(DIR, m[1]));"
        )
        .is_empty()
    );
    // What a match holds is made of what the pattern matches, anchored or not.
    assert!(route(
            "const m = req.params.file.match(/\\.([a-zA-Z0-9]{2,5})$/); const ext = m ? m[1] : 'bin'; res.sendFile(path.join(DIR, 'f.' + ext));"
        )
        .is_empty());
    assert!(
        !route("const m = req.params.file.match(/\\/(.*)$/); res.sendFile(path.join(DIR, m[1]));")
            .is_empty()
    );
}

#[test]
fn keys_and_values_are_told_apart() {
    use VulnClass::*;
    // A helper that builds SQL from its argument's keys: values from the body, keys fixed.
    let helper = "function update(table, fields) { const keys = Object.keys(fields);\n  \
                      db.prepare(`UPDATE t SET ${keys.map((k) => `${k} = ?`).join(', ')}`).run(...keys.map((k) => fields[k])); }\n";
    assert!(one(&format!(
            "{helper}app.post('/x', (req, res) => {{ const fields = {{}};\n  \
             for (const key of ['a', 'b']) fields[key] = req.body[key];\n  update('t', fields); }});"
        ))
        .is_empty());
    // ...the body itself: its keys are the attacker's.
    let found = one(&format!(
        "{helper}app.post('/x', (req, res) => update('t', req.body));"
    ));
    assert!(found.iter().any(|f| f.0 == SqlInjection), "{found:?}");
    // An attacker-chosen computed key.
    let found =
        route("const o = {}; o[req.query.k] = 1; for (const k of Object.keys(o)) exec('ls ' + k);");
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
}

#[test]
fn tuples_keep_their_positions() {
    use VulnClass::*;
    // Literal keys, attacker values: `SET topic = ?` is not an injection.
    assert!(route(
            "const extras = []; extras.push(['topic', req.body.topic]); extras.push(['mode', 1]);\n\
             db.prepare(`UPDATE c SET ${extras.map(([k]) => `${k} = ?`).join(', ')}`).run(...extras.map(([, v]) => v));"
        )
        .is_empty());
    let found = route(
        "const extras = []; extras.push([req.body.col, 1]); db.prepare(`UPDATE c SET ${extras.map(([k]) => `${k} = ?`).join(', ')}`);",
    );
    assert!(found.iter().any(|f| f.0 == SqlInjection), "{found:?}");
    // `Object.entries` of a literal: keys are the code's.
    assert!(route("const o = { name: req.body.name }; for (const [k, v] of Object.entries(o)) db.query(`UPDATE t SET ${k} = ?`, [v]);").is_empty());
    let found = route(
        "for (const [k, v] of Object.entries(req.body)) db.query(`UPDATE t SET ${k} = ?`, [v]);",
    );
    assert!(found.iter().any(|f| f.0 == SqlInjection), "{found:?}");
}

#[test]
fn appending_a_created_node_is_no_html_injection() {
    assert!(scan("const iframe = document.createElement('iframe'); iframe.title = location.hash; shadowRoot.append(iframe);").is_empty());
    let found = scan("const html = '<b>' + location.hash + '</b>'; $(el).append(html);");
    assert!(found.iter().any(|f| f.0 == VulnClass::Xss), "{found:?}");
    // An app: created by another document, assigned after its declaration.
    assert!(scan("const doc = host.ownerDocument; let video = null; video = doc.createElement('video'); video.src = `/v/${location.hash}.webm`; media.append(video);").is_empty());
    assert!(scan("const row = template.content.cloneNode(true); row.title = location.hash; list.append(row);").is_empty());
    // A string is still markup for jQuery.
    let found = scan(
        "let video = null; video = '<video src=' + location.hash + '>'; $(media).append(video);",
    );
    assert!(found.iter().any(|f| f.0 == VulnClass::Xss), "{found:?}");
}

#[test]
fn a_relative_path_that_does_not_climb_confines_its_file() {
    let head = "const { join, relative } = require('path');\nconst fs = require('fs');\nconst app = express();\nconst publicRoot = '/srv/public';\n";
    // An app's dev tools, in place and through a variable.
    assert!(one(&format!("{head}app.get('/a', (req, res) => {{ const file = join(publicRoot, req.query.p); if (!relative(publicRoot, file).startsWith('..')) {{ res.end(fs.readFileSync(file)); }} }});")).is_empty());
    assert!(one(&format!("{head}app.get('/b', (req, res) => {{ const file = join(publicRoot, req.query.p); const rel = relative(publicRoot, file); if (rel.startsWith('..')) {{ return res.end(); }} res.end(fs.readFileSync(file)); }});")).is_empty());
    // A base the attacker chose confines nothing.
    assert_eq!(one(&format!("{head}app.get('/c', (req, res) => {{ const file = join(publicRoot, req.query.p); const rel = relative(req.query.base, file); if (rel.startsWith('..')) {{ return res.end(); }} res.end(fs.readFileSync(file)); }});")).len(), 1);
}

#[test]
fn string_methods_url_host_allowlists_and_branch_objects() {
    // A signup handler: `email.toLowerCase()` threw unless `email` was a string.
    assert!(route("const { email } = req.body; const lower = email.toLowerCase(); await User.findOne({ email });").is_empty());
    let found = route("const { email } = req.body; await User.findOne({ email });");
    assert!(
        found.iter().any(|f| f.0 == VulnClass::NosqlInjection),
        "{found:?}"
    );
    // An app: the host of a parsed URL checked against an allowlist.
    let hosts = "const HOSTS = new Set(['api.example.com']);\n";
    assert!(one(&format!("{hosts}app.post('/p', async (req, res) => {{ const url = new URL(req.body.url); if (!HOSTS.has(url.hostname)) {{ return res.end(); }} res.send(await fetch(url.toString())); }});")).is_empty());
    assert_eq!(one(&format!("{hosts}app.post('/q', async (req, res) => {{ const url = new URL(req.body.url); if (!url.pathname.startsWith('/api')) {{ return res.end(); }} res.send(await fetch(url.toString())); }});")).len(), 1);
    // bentopdf's dev proxy: the host copied first, the string the URL was parsed from sent.
    assert!(one(&format!("{hosts}app.post('/r', async (req, res) => {{ const target = req.query.url; let host; try {{ const parsed = new URL(target); host = parsed.hostname; }} catch {{ return res.end(); }} if (!HOSTS.has(host)) {{ return res.end(); }} res.send(await fetch(target)); }});")).is_empty());
    // The string replaced after the check is not what was checked.
    assert_eq!(one(&format!("{hosts}app.post('/s', async (req, res) => {{ let target = req.query.url; const parsed = new URL(target); if (!HOSTS.has(parsed.hostname)) {{ return res.end(); }} target = req.query.other; res.send(await fetch(target)); }});")).len(), 1);
    // An app: `{ where, params }` from either branch; only `params` holds the request.
    assert!(route("const ids = req.body.ids; const scope = ids ? { where: `id IN (${ids.map(() => '?').join(',')})`, params: [...ids] } : { where: 'id > 0', params: [] }; db.prepare(`DELETE FROM t WHERE ${scope.where}`).run(...scope.params);").is_empty());
    let found = route(
        "const scope = req.body.x ? { where: `id = ${req.body.id}`, params: [] } : { where: 'id = 1', params: [] }; db.prepare(`DELETE FROM t WHERE ${scope.where}`).run();",
    );
    assert!(
        found.iter().any(|f| f.0 == VulnClass::SqlInjection),
        "{found:?}"
    );
}

#[test]
fn calls_reach_the_closest_function_of_that_name() {
    let top = "const app = express();\nfunction send(p) { return fs.readFileSync(p); }\n";
    // A nested `send` (hoisted or not) shadows the top-level one.
    assert!(one(&format!("{top}function shadowed(x) {{ const send = (m) => m.length; return send(x); }}\napp.get('/1', (req, res) => res.send(shadowed(req.query.f)));")).is_empty());
    assert!(one(&format!("{top}function hoisted(x) {{ return send(x); function send(m) {{ return String(m).length; }} }}\napp.get('/2', (req, res) => res.send(hoisted(req.query.f)));")).is_empty());
    assert_eq!(one(&format!("{top}function plain(x) {{ return send(x); }}\napp.get('/3', (req, res) => res.send(plain(req.query.f)));")).len(), 1);
    // Regression: two `follow` closures of different functions; each call reaches its own.
    let follow = "const http = require('http');\nconst app = express();\n\
            function a(url) { const follow = (u) => u.length; return follow(url); }\n\
            function b(url) { const follow = (u) => http.get(u); return follow(url); }\n";
    assert!(
        one(&format!(
            "{follow}app.post('/a', (req, res) => {{ a(req.body.url); res.end(); }});"
        ))
        .is_empty()
    );
    assert_eq!(
        one(&format!(
            "{follow}app.post('/b', (req, res) => {{ b(req.body.url); res.end(); }});"
        ))
        .len(),
        1
    );
    // An app's album art: the module a URL's scheme picks is that module either way.
    let found = one(
        "const http = require('http');\nconst https = require('https');\nconst app = express();\n\
            function get(u) { const mod = u.startsWith('https') ? https : http; return mod.get(u, (res) => res.resume()); }\n\
            app.post('/art', (req, res) => { get(req.body.url); res.end(); });\n",
    );
    assert!(found.iter().any(|f| f.0 == VulnClass::Ssrf), "{found:?}");
}

#[test]
fn middleware_that_lets_requests_through_guards_nothing() {
    let route =
        "app.get('/files', (req, res) => { res.send(fs.readFileSync(req.query.name)); });\n";
    let high = |guard: &str| {
        let found = one(&format!("const app = express();\n{guard}\n{route}"));
        assert!(
            !found.is_empty() && found.iter().all(|f| f.1 == Severity::High),
            "{guard}: {found:?}"
        );
    };
    // No credential: an origin, a protocol.
    high(
        "const ALLOWED = 'https://app.example.com';\napp.use((req, res, next) => { if (req.get('origin') !== ALLOWED) { return res.status(403).end(); } next(); });",
    );
    high(
        "app.use((req, res, next) => { if (req.protocol !== HTTPS) { return res.sendStatus(403); } next(); });",
    );
    // A way past the check: `next()` before it or in its answer, a conjunction.
    high(
        "app.use((req, res, next) => { if (req.method === 'GET') { return next(); } if (req.get('x-api-key') !== API_KEY) { return res.sendStatus(401); } next(); });",
    );
    high(
        "app.use((req, res, next) => { if (req.user && !req.user.isAdmin) { return res.sendStatus(403); } next(); });",
    );
    high(
        "app.use((req, res, next) => { if (!req.session.user) { res.status(401); return next(); } next(); });",
    );
    // Only on some runs, or under a path it cannot read.
    high(
        "if (TOKEN) { app.use((req, res, next) => { if (req.get('authorization') !== TOKEN) { return res.sendStatus(401); } next(); }); }",
    );
    high(
        "app.use(config.panelPath, (req, res, next) => { if (!req.session.admin) { return res.sendStatus(403); } next(); });",
    );
    // A verb's guard: its method and path only.
    high(
        "app.post('/files', (req, res, next) => { if (!req.session.admin) { return res.sendStatus(403); } next(); });",
    );
    high(
        "app.all('/fil', (req, res, next) => { if (!req.session.admin) { return res.sendStatus(403); } next(); });",
    );
    // A shared secret in a credential header still guards (admin).
    let secret = one(&format!(
        "const app = express();\napp.use((req, res, next) => {{ const authorization = req.header('Authorization'); if (authorization !== SECRET) {{ return res.status(403).end(); }} next(); }});\n{route}"
    ));
    assert!(
        !secret.is_empty() && secret.iter().all(|f| f.1 == Severity::Medium),
        "{secret:?}"
    );
}

#[test]
fn checks_that_other_values_pass_clean_nothing() {
    let fetches = |check: &str| {
        one(&format!("app.post('/p', async (req, res) => {{ const url = new URL(req.body.url); {check} res.send(await fetch(url.toString())); }});")).len()
    };
    // A prefix without the origin's `/`, a pattern, a denylist: other hosts pass.
    assert_eq!(
        fetches("if (!url.origin.startsWith(API_ORIGIN)) { return res.end(); }"),
        1
    );
    assert_eq!(
        fetches("if (!url.href.startsWith('https://api.example.com')) { return res.end(); }"),
        1
    );
    assert_eq!(
        fetches("if (!/^[a-z0-9.-]+$/i.test(url.hostname)) { return res.end(); }"),
        1
    );
    assert_eq!(
        fetches("if (isBlockedHost(url.hostname)) { return res.end(); }"),
        1
    );
    // With it, the string checked goes to that host.
    assert!(one("app.post('/q', async (req, res) => { const u = req.body.url; if (!u.startsWith('https://api.example.com/')) { return res.end(); } res.send(await fetch(u)); });").is_empty());
    assert_eq!(one("app.post('/q', async (req, res) => { const u = req.body.url; if (!u.startsWith('https://api.example.com')) { return res.end(); } res.send(await fetch(u)); });").len(), 1);
    // Facts that hold on one path only: a caught throw, `||=`, a short circuit.
    let users = |body: &str| route(body).len();
    assert_eq!(
        users(
            "const { email } = req.body; try { email.toLowerCase(); } catch (e) {} await User.findOne({ email });"
        ),
        1
    );
    assert_eq!(
        users(
            "const { email } = req.body; let name; name ||= email.trim(); await User.findOne({ email });"
        ),
        1
    );
    // `..` alone passes `startsWith('../')`; a relative check must use `'..'`.
    let rel = "const ROOT = '/srv/up';\napp.delete('/d', (req, res) => { const dir = path.join(ROOT, req.query.dir); const rel = path.relative(ROOT, dir); if (rel.startsWith('../')) { return res.end(); } fs.rmSync(dir, { recursive: true }); });";
    assert_eq!(one(rel).len(), 1);
    // A destructuring write replaces what was checked.
    assert_eq!(one("const ROOT = '/srv/up';\napp.post('/w', (req, res) => { let file = path.join(ROOT, req.query.f); const rel = path.relative(ROOT, file); ({ file } = req.body); if (rel.startsWith('..')) { return res.end(); } res.send(fs.readFileSync(file)); });").len(), 1);
}

#[test]
fn a_base_the_caller_passes_confines_as_much_as_it_is_the_callers() {
    let helpers = "const ROOT = '/srv/data';\n\
            function readInside(base, file) { const rel = path.relative(base, file); if (rel.startsWith('..')) { throw new Error('out'); } return fs.readFileSync(file); }\n\
            function isWithin(base, p) { const r = path.resolve(p); return r.startsWith(path.resolve(base) + path.sep); }\n";
    assert!(one(&format!("{helpers}app.get('/a', (req, res) => res.send(readInside(ROOT, path.join(ROOT, req.query.n))));")).is_empty());
    assert_eq!(one(&format!("{helpers}app.get('/b', (req, res) => {{ const base = path.join(ROOT, req.query.ws); res.send(readInside(base, path.join(base, req.query.n))); }});")).len(), 1);
    // Judged by its body, not by its name: inside the base the attacker chose.
    assert!(one(&format!("{helpers}app.get('/c', (req, res) => {{ const f = path.join(ROOT, req.query.n); if (!isWithin(ROOT, f)) {{ return res.end(); }} res.send(fs.readFileSync(f)); }});")).is_empty());
    assert_eq!(one(&format!("{helpers}app.get('/d', (req, res) => {{ const f = path.join(ROOT, req.query.n); if (!isWithin(req.query.base, f)) {{ return res.end(); }} res.send(fs.readFileSync(f)); }});")).len(), 1);
}

#[test]
fn filtering_untainted_values_by_a_parameter_does_not_taint_them() {
    // `file.startsWith(key)` picks among directory entries the server listed; the caller's
    // `key` decides which one, but never flows into the path.
    let helpers = "const DIR = './fixes';\n\
            function pick(key) { for (const file of fs.readdirSync(DIR)) { if (file.startsWith(key)) { return fs.readFileSync(DIR + '/' + file); } } }\n\
            function first(key) { const file = fs.readdirSync(DIR)[0]; if (file.startsWith(key)) { return fs.readFileSync(DIR + '/' + file); } }\n\
            function fixed(key) { const file = 'x.json'; if (file.startsWith(key)) { return fs.readFileSync(DIR + '/' + file); } }\n\
            function both(key, name) { const f = path.join(DIR, name); if (f.startsWith(key)) { return fs.readFileSync(f); } }\n";
    assert!(
        one(&format!(
            "{helpers}app.get('/a/:key', (req, res) => res.send(pick(req.params.key)));"
        ))
        .is_empty()
    );
    assert!(
        one(&format!(
            "{helpers}app.get('/b/:key', (req, res) => res.send(first(req.params.key)));"
        ))
        .is_empty()
    );
    assert!(
        one(&format!(
            "{helpers}app.get('/c/:key', (req, res) => res.send(fixed(req.params.key)));"
        ))
        .is_empty()
    );
    // A value that carries attacker data is still only as confined as the base it is checked
    // against: under an attacker-chosen base, nothing.
    assert_eq!(
        one(&format!(
            "{helpers}app.get('/d', (req, res) => res.send(both(req.query.base, req.query.n)));"
        ))
        .len(),
        1
    );
}

#[test]
fn a_segment_confined_under_one_base_is_confined_under_another() {
    // An app's getVPathInfo: the check is on `resolve(join(base, rel))`, but the function
    // returns `rel`, which the caller re-joins with a (DB-derived) base. `rel` cannot climb.
    let vpath = "const ROOT = '/srv/lib';\n\
            function vinfo(url) { const rel = path.relative('x', path.normalize(url)); const full = path.join(ROOT, rel); const r = path.resolve(full); if (r !== ROOT && !r.startsWith(ROOT + path.sep)) throw new Error('escape'); return { rel }; }\n";
    assert!(
            one(&format!("{vpath}app.get('/a', (req, res) => {{ const info = vinfo(req.query.f); res.send(fs.readFileSync(path.join('/other/base', info.rel))); }});")).is_empty(),
            "a segment proven not to climb should confine a re-join"
        );
    // In place: `full = join(base, seg)` confined, then `seg` re-joined elsewhere.
    assert!(one("const B = '/srv/b';\napp.get('/x', (req, res) => { const seg = req.query.s; const full = path.join(B, seg); const r = path.resolve(full); if (!r.startsWith(B + path.sep)) return res.end(); res.send(fs.readFileSync(path.join('/zzz', seg))); });").is_empty());
    // But a base the attacker chose confines nothing: the segment stays tainted.
    assert_eq!(
            one("app.get('/y', (req, res) => { const base = req.query.b; const seg = req.query.s; const full = path.join(base, seg); const r = path.resolve(full); if (!r.startsWith(base + path.sep)) return res.end(); res.send(fs.readFileSync(path.join('/zzz', seg))); });").len(),
            1
        );
}

#[test]
fn archives_whose_library_checks_entry_names() {
    // blot: yauzl rejects absolute and `..` entry names unless `decodeStrings: false`.
    let unzip = |options: &str| {
        one(&format!(
            "const yauzl = require('yauzl');\nfunction extract(zipPath, dir) {{ yauzl.open(zipPath, {options}, (err, zipfile) => {{ zipfile.on('entry', (entry) => {{ fs.createWriteStream(path.join(dir, entry.fileName)); }}); }}); }}"
        ))
    };
    assert!(unzip("{ lazyEntries: true }").is_empty());
    assert_eq!(
        unzip("{ lazyEntries: true, decodeStrings: false }").len(),
        1
    );
    assert_eq!(unzip("opts").len(), 1);
    // Another library's entries are the archive author's.
    assert_eq!(one("const unzipper = require('unzipper');\nfunction extract(stream, dir) { stream.pipe(unzipper.Parse()).on('entry', (entry) => { fs.createWriteStream(path.join(dir, entry.path)); }); }").len(), 1);
}

#[test]
fn dev_server_middleware_is_rated_like_any_server() {
    // module-federation's Modern.js plugin: Rsbuild's `dev.setupMiddlewares`.
    let rsbuild = one(
        "export const plugin = () => ({ dev: { setupMiddlewares: [(middlewares) => middlewares.unshift((req, res, next) => { fs.createReadStream(path.join(process.cwd(), 'dist' + req.url)).pipe(res); })] } });",
    );
    assert_eq!(rsbuild.len(), 1, "{rsbuild:?}");
    assert_eq!((rsbuild[0].1, rsbuild[0].3), (Severity::High, "dev-server"));
    let vite = one(
        "export default { plugins: [{ configureServer(server) { server.middlewares.use((req, res) => { res.end(fs.readFileSync(path.join('public', req.url))); }); } }] };",
    );
    assert_eq!(vite.len(), 1, "{vite:?}");
    assert_eq!((vite[0].1, vite[0].3), (Severity::High, "dev-server"));
    // A Redux store's middleware list is no server.
    assert!(one("const middlewares = [];\nmiddlewares.push((store) => (next) => (action) => next(action));").is_empty());
    // webpack-dev-server: `{ path, middleware }` objects.
    let webpack = one(
        "module.exports = { devServer: { setupMiddlewares: (middlewares, devServer) => { middlewares.unshift({ name: 'files', path: '/files', middleware: (req, res) => { res.end(fs.readFileSync(path.join('public', req.query.f))); } }); return middlewares; } } };",
    );
    assert_eq!(webpack.len(), 1, "{webpack:?}");
    assert_eq!(webpack[0].3, "dev-server");
    // Modern.js: `tools.devServer.before: [(req, res, next) => ...]`.
    let before = one(
        "export const plugin = () => ({ tools: { devServer: { before: [(req, res, next) => { fs.createReadStream(path.join('dist', req.url)).pipe(res); }], port: 8080 } } });",
    );
    assert_eq!(before.len(), 1, "{before:?}");
    assert_eq!((before[0].1, before[0].3), (Severity::High, "dev-server"));
    // Other options are only values.
    assert!(one("export default { devServer: { before: [], headers: { a: 'b' } } };").is_empty());
}

#[test]
fn the_left_side_of_and_is_the_value_only_when_falsy() {
    // webbrain's dev server: `m && ROOTS[m[1]]` is a base the server holds (or `null`).
    let server = "const http = require('http');\nconst ROOTS = { a: '/srv/a' };\n";
    assert!(one(&format!("{server}http.createServer((req, res) => {{ const m = req.url.match(/^\\/(\\w+)\\/(.+)$/); const base = m && ROOTS[m[1]]; if (!base) {{ return res.end(); }} const file = path.resolve(base, m[2]); if (!file.startsWith(path.resolve(base) + path.sep)) {{ return res.end(); }} fs.createReadStream(file).pipe(res); }});")).is_empty());
    // The right side is still the value.
    assert_eq!(one(&format!("{server}http.createServer((req, res) => {{ const m = req.url.match(/^\\/(.+)$/); const file = m && m[1]; fs.createReadStream(file).pipe(res); }});")).len(), 1);
}

#[test]
fn inline_middleware_that_answers_403_is_authentication() {
    let admin_area = "const fs = require('fs');\nconst app = express();\n\
            app.get('/admin/before', (req, res) => { res.send(fs.readFileSync(req.query.f)); });\n\
            app.all('/admin/{*path}', (req, res, next) => { if (req.user.admin !== true) { return res.status(403).end(); } next(); });\n\
            app.post('/admin/files', (req, res) => { res.send(fs.readFileSync(req.body.p)); });\n";
    let found = one(admin_area);
    assert!(found.iter().any(|f| f.1 == Severity::Medium), "{found:?}");
    assert!(
        found.iter().any(|f| f.1 == Severity::High),
        "registered before the guard: {found:?}"
    );
    // blot's internal service: a request header against a secret of the server.
    let secret = one("const fs = require('fs');\nconst app = express();\n\
            app.use((req, res, next) => { const authorization = req.header('Authorization'); if (authorization !== Authorization) { return res.status(403).send('no'); } next(); });\n\
            app.post('/delete', (req, res) => { fs.unlinkSync(req.body.path); res.end(); });\n");
    assert!(
        secret.iter().all(|f| f.1 == Severity::Medium) && !secret.is_empty(),
        "{secret:?}"
    );
    // A logged-in user is not an admin: still high.
    let user = one("const fs = require('fs');\nconst app = express();\n\
            app.use((req, res, next) => { if (!req.session.user) { return res.sendStatus(401); } next(); });\n\
            app.get('/f', (req, res) => { res.send(fs.readFileSync(req.query.f)); });\n");
    assert!(
        user.iter().all(|f| f.1 == Severity::High) && !user.is_empty(),
        "{user:?}"
    );
}

#[test]
fn confining_a_resolved_path_confines_the_path_it_resolves() {
    // compressing: `resolvedDestPath = path.resolve(destFilePath)` checked by a helper that
    // compares resolved paths, then `destFilePath` written.
    let head = "const path = require('path');\nconst fs = require('fs');\n\
            function within(child, parent) { const c = path.resolve(child); const p = path.resolve(parent); return c === p || c.startsWith(p + path.sep); }\n\
            const root = path.resolve('/srv/out');\n";
    assert!(one(&format!("{head}app.post('/x', (req, res) => {{ const dest = path.join(root, req.body.name); const resolved = path.resolve(dest); if (!within(resolved, root)) {{ return res.end(); }} fs.writeFileSync(dest, 'x'); }});")).is_empty());
    // Another path, unchecked, is still the attacker's.
    assert_eq!(one(&format!("{head}app.post('/y', (req, res) => {{ const other = path.join(root, req.body.other); const dest = path.join(root, req.body.name); const resolved = path.resolve(dest); if (!within(resolved, root)) {{ return res.end(); }} fs.writeFileSync(other, 'x'); }});")).len(), 1);
    // A base the attacker chose confines nothing.
    assert_eq!(one(&format!("{head}app.post('/z', (req, res) => {{ const dest = path.join(root, req.body.name); const resolved = path.resolve(dest); if (!within(resolved, req.body.base)) {{ return res.end(); }} fs.writeFileSync(dest, 'x'); }});")).len(), 1);
}

#[test]
fn a_check_after_building_a_path_cleans_what_was_built() {
    let head = "import { join } from 'path';\nimport { readFileSync } from 'fs';\n";
    // An app: the file is joined first, the name checked after, the file read last.
    assert!(route(&format!("{head}app.get('/m', (req, res) => {{ const name = req.query.n; const file = join(root, 'still', name); if (!/^\\d{{4,5}}\\.(webp|mp4)$/.test(name)) {{ return res.end(); }} res.end(readFileSync(file)); }});")).is_empty());
    // A value changed on the way (decoded) is not what the check saw.
    assert_eq!(route(&format!("{head}app.get('/d', (req, res) => {{ const raw = req.query.n; const file = join(root, decodeURIComponent(raw)); if (!/^[a-z%0-9]+$/.test(raw)) {{ return res.end(); }} res.end(readFileSync(file)); }});")).len(), 1);
    // Built from the old value of a name written since.
    assert_eq!(route(&format!("{head}app.get('/r', (req, res) => {{ let name = req.query.a; const file = join(root, name); name = req.query.b; if (!/^\\d+$/.test(name)) {{ return res.end(); }} res.end(readFileSync(file)); }});")).len(), 1);
    // Two attacker parts: a check on one leaves the other.
    assert_eq!(route(&format!("{head}app.get('/t', (req, res) => {{ const a = req.query.a; const b = req.query.b; const file = join(root, a, b); if (!/^\\d+$/.test(a)) {{ return res.end(); }} res.end(readFileSync(file)); }});")).len(), 1);
}

#[test]
fn jumps_and_conditional_expressions_join_their_paths() {
    // `break` after a tainted assignment: the value leaves the loop with it.
    assert_eq!(route("app.get('/a', (req, res) => { let x = 'ls'; for (const k of [1, 2]) { if (k) { x = req.query.c; break; } } exec(x); });").len(), 1);
    // A guard that `continue`s still holds for the rest of the body.
    assert!(route("app.post('/b', (req, res) => { for (const f of req.body.files) { if (!/^[a-z]+$/.test(f)) continue; exec('x ' + f); } });").is_empty());
    // An assignment in one branch of `?:` or `&&` leaves the other path's value.
    assert_eq!(route("app.get('/c', (req, res) => { let x = req.query.c; req.query.f ? (x = 'ls') : 0; exec(x); });").len(), 1);
    assert_eq!(route("app.get('/d', (req, res) => { let x = req.query.c; req.query.f && (x = 'ls'); exec(x); });").len(), 1);
    // A node on one path only is still markup on the other.
    let found = scan(
        "let x = '<b>' + location.hash + '</b>'; if (window.cond) { x = document.createElement('b'); } $(el).append(x);",
    );
    assert!(found.iter().any(|f| f.0 == VulnClass::Xss), "{found:?}");
}

#[test]
fn a_parameter_never_borrows_a_named_regex() {
    // `re` is the caller's regex, not the file's `const re`; a `let` reassigned is neither. (The
    // request-built `RegExp` is a ReDoS finding of its own.)
    let commands = |findings: Vec<(VulnClass, Severity)>| {
        findings
            .into_iter()
            .filter(|(class, _)| *class == VulnClass::CommandInjection)
            .count()
    };
    assert_eq!(
        commands(route(
            "function safe(s) { const re = /^[a-z]+$/; return re.test(s); }\nfunction pick(s, re) { const m = s.match(re); return m && m[0]; }\napp.get('/a', (req, res) => { exec('x ' + pick(req.query.s, new RegExp(req.query.r))); });"
        )),
        1
    );
    assert_eq!(
        commands(route(
            "app.get('/b', (req, res) => { let re = /^[a-z]+$/; re = new RegExp(req.query.r); const m = req.query.s.match(re); exec('x ' + m[0]); });"
        )),
        1
    );
}

#[test]
fn long_or_chains_of_guards_stay_small() {
    // Each `typeof x === 'string' && x === 'vN'` side gives two facts about `x`; combining a
    // 40-way `||` pair by pair once multiplied them at every level (gigabytes, then a kill).
    let chain: Vec<String> = (0..40)
        .map(|i| format!("(typeof x === 'string' && x === 'v{i}')"))
        .collect();
    let code = format!(
        "app.get('/a', (req, res) => {{ const x = req.query.x; if (!({})) {{ return res.end(); }} exec('run ' + x); }});",
        chain.join(" || ")
    );
    assert!(route(&code).is_empty());
}

#[test]
fn a_check_that_returns_on_bad_input_validates_nothing() {
    // The caller goes on after `return`: only a check that throws protects it.
    assert_eq!(
            route("function checkSafe(v) { if (!/^[a-z]+$/.test(v)) { return; } }\napp.post('/a', (req, res) => { const { n } = req.body; checkSafe(n); exec('run ' + n); });").len(),
            1
        );
    assert!(route("function checkSafe(v) { if (!/^[a-z]+$/.test(v)) { throw new Error('bad'); } }\napp.post('/a', (req, res) => { const { n } = req.body; checkSafe(n); exec('run ' + n); });").is_empty());
    assert_eq!(
            route("function checkStr(v) { if (typeof v !== 'string') { return; } }\napp.post('/b', async (req, res) => { const { uid } = req.body; checkStr(uid); await db.collection('c').deleteOne({ uid }); });").len(),
            1
        );
}

#[test]
fn string_checks_keep_query_operators_out() {
    // An app: `if (channel && typeof channel !== 'string') throw`, inline and in a void
    // validator; a falsy value is no operator either.
    assert!(route("app.post('/c', async (req, res) => { const { uid } = req.body; if (uid && typeof uid !== 'string') { throw new Error('x'); } await db.collection('c').deleteOne({ uid }); });").is_empty());
    assert!(route("function check(v) { if (typeof v !== 'string') { throw new Error('x'); } }\napp.post('/b', async (req, res) => { const { uid } = req.body; check(uid); await db.collection('c').deleteOne({ uid }); });").is_empty());
    let found = route(
        "app.post('/d', async (req, res) => { const { uid } = req.body; await db.collection('c').deleteOne({ uid }); });",
    );
    assert!(
        found.iter().any(|f| f.0 == VulnClass::NosqlInjection),
        "{found:?}"
    );
}

#[test]
fn a_constant_assigned_in_a_branch_holds_there_not_after() {
    // An app: `executablePath = "/usr/bin/chromium"` right before the install.
    let install = "async function install(p) { childProcess.execSync(p + ' --version'); }\n\
            async function prepare(p) { if (p === '#x') { p = undefined; } else if (!p) { if (process.env.X) { p = '/usr/bin/chromium'; await install(p); } } return p; }\n";
    assert!(one(&format!("{install}io.on('connection', (socket) => {{ socket.on('t', (exe) => {{ prepare(exe); }}); }});")).is_empty());
    // Past the branch the other path's value is back.
    assert_eq!(
            one("io.on('connection', (socket) => { socket.on('u', (cmd) => { if (process.env.Y) { cmd = 'ls'; } exec(cmd); }); });").len(),
            1
        );
}

#[test]
fn captures_of_named_regexes_keep_their_charset() {
    // A local `const`, and a property of an object of regexes (RES's `regexes.profile`).
    assert!(scan("const re = /^\\/u\\/([\\w-]+)$/; const [, name] = location.hash.match(re) || []; el.innerHTML = name;").is_empty());
    assert!(scan("const regexes = { profile: /^\\/u\\/([\\w-]+)$/ }; const [, name] = location.hash.match(regexes.profile) || []; el.innerHTML = name;").is_empty());
    assert!(scan("const regexes = { profile: /^\\/u\\/([\\w-]+)$/ }; const m = regexes.profile.exec(location.hash); el.innerHTML = m[1];").is_empty());
    // A capture that admits markup does not clean it.
    let found = scan(
        "const regexes = { any: /^\\/u\\/(.+)$/ }; const [, name] = location.hash.match(regexes.any) || []; el.innerHTML = name;",
    );
    assert!(found.iter().any(|f| f.0 == VulnClass::Xss), "{found:?}");
}

#[test]
fn a_check_held_in_a_constant_holds_where_the_constant_is_tested() {
    let serve = |body: &str| {
        one(&format!(
            "app.get('/f', (req, res) => {{ let file = path.resolve(ROOT, req.query.name); {body} }});"
        ))
    };
    let inside = "const inside = file.startsWith(ROOT + path.sep);";
    let safe = [
        format!("{inside} if (!inside) return res.sendStatus(403); fs.unlinkSync(file);"),
        format!("{inside} if (inside && ready) {{ fs.unlinkSync(file); }}"),
        format!("{inside} fs.unlinkSync(inside && ready ? file : FALLBACK);"),
        "const outside = !file.startsWith(ROOT + path.sep); if (outside || !ready) return; fs.unlinkSync(file);".to_owned(),
        format!("{inside} const ok = inside && ready; if (ok) fs.unlinkSync(file);"),
    ];
    for body in &safe {
        assert!(serve(body).is_empty(), "{body}: {:?}", serve(body));
    }
    // A function that returns such a constant checks what its caller passes.
    let helper = one(
        "function under(p) { const inside = p.startsWith(ROOT + path.sep); return inside; }
         app.get('/f', (req, res) => { const file = path.resolve(ROOT, req.query.name);
             if (!under(file)) return; fs.unlinkSync(file); });",
    );
    assert!(helper.is_empty(), "{helper:?}");
    let open = [
        // The check was of the value before the write.
        format!("{inside} file = req.query.other; if (inside) fs.unlinkSync(file);"),
        format!("{inside} file += req.query.other; if (inside) fs.unlinkSync(file);"),
        format!(
            "{inside} if (ready) {{ file = req.query.other; }} if (inside) fs.unlinkSync(file);"
        ),
        // The other branch, a check that need not hold, and one that may be another's.
        format!("{inside} if (!inside) fs.unlinkSync(file);"),
        format!("{inside} if (inside || ready) fs.unlinkSync(file);"),
        "let ok = file.startsWith(ROOT + path.sep); ok = ready; if (ok) fs.unlinkSync(file);"
            .to_owned(),
        format!("if (ready) {{ {inside} }} if (inside) fs.unlinkSync(file);"),
        format!("{inside} list.forEach((inside) => {{ if (inside) fs.unlinkSync(file); }});"),
        format!("{inside} for (const inside of list) {{ if (inside) fs.unlinkSync(file); }}"),
        format!("{inside} file ||= req.query.other; if (inside) fs.unlinkSync(file);"),
        format!(
            "{inside} list.forEach(() => {{ file = req.query.other; }}); if (inside) fs.unlinkSync(file);"
        ),
    ];
    // What can be written into after the check: an object or an array is not a string.
    let written = [
        "o.cmd = req.query.other;",
        "o[key] = req.query.other;",
        "o.push(req.query.other);",
        "Object.assign(o, req.query);",
        "fill(o, req.query);",
    ]
    .map(|write| {
        format!(
            "const o = [req.query.name]; const ok = isSafe(o); {write} if (ok) fs.unlinkSync(o.cmd || o[0]);"
        )
    });
    for body in open.iter().chain(&written) {
        let found = serve(body);
        assert!(
            found.iter().any(|f| f.0 == VulnClass::PathTraversal),
            "{body}: {found:?}"
        );
    }
}

#[test]
fn a_field_written_on_a_clean_object_taints_that_field() {
    // An app: `settings.map` from the URL is not `settings.wpnMode`.
    assert!(scan("const settings = load(); if (!x) { settings.map = location.hash; } el.innerHTML = settings.wpnMode;").is_empty());
    let field =
        scan("const settings = load(); settings.map = location.hash; el.innerHTML = settings.map;");
    assert!(field.iter().any(|f| f.0 == VulnClass::Xss), "{field:?}");
    // The object as a whole still carries it.
    let whole = scan(
        "const settings = load(); settings.map = location.hash; el.innerHTML = JSON.stringify(settings);",
    );
    assert!(whole.iter().any(|f| f.0 == VulnClass::Xss), "{whole:?}");
}

#[test]
fn a_service_workers_requests_are_the_pages() {
    let sw = "async function precache(request) { const base = new URL(request.url).origin; await fetch(base + '/avatars'); }\n\
                  self.addEventListener('fetch', (event) => event.respondWith(precache(event.request)));\n";
    assert!(scan(sw).is_empty(), "{:?}", scan(sw));
}

#[test]
fn callbacks_write_back_to_captured_variables() {
    use Severity::*;
    use VulnClass::*;
    let critical = vec![(CommandInjection, Critical)];
    assert_eq!(
        route("let s = ''; req.body.list.forEach((x) => { s += x; }); exec('ls ' + s);"),
        critical
    );
    assert_eq!(
        route(
            "const ref = { current: '' }; [1].forEach(() => { ref.current = req.query.a; }); exec(ref.current);"
        ),
        critical
    );
    // A shadowing local, a constant write: nothing comes back.
    assert!(
        route("let s = ''; req.body.list.forEach((x) => { let s = x; }); exec('ls ' + s);")
            .is_empty()
    );
    assert!(route("const ref = { current: '' }; [1].forEach(() => { ref.current = 'x'; }); exec(ref.current);").is_empty());
}

#[test]
fn uploads_keep_their_server_chosen_fields_through_collections() {
    assert!(one(
            "function collect(files) { return Object.values(files).flat(); }\n\
             app.post('/u', (req, res) => { const uploads = collect(req.files); uploads.map((f) => fs.remove(f.path)); });"
        )
        .is_empty());
    // The client's name is still the attacker's.
    let found = one(
        "app.post('/u', (req, res) => { req.files.forEach((f) => fs.writeFileSync(path.join(DIR, f.originalname), f.buffer)); });",
    );
    assert!(
        found.iter().any(|f| f.0 == VulnClass::PathTraversal),
        "{found:?}"
    );
    // Each upload of a loop handed to a helper keeps its server-chosen fields.
    let helpers = "function stage(file, name = file.filename) { fs.renameSync(path.join(path.dirname(file.path), name), '/srv/x'); }\n\
             function keep(file) { fs.writeFileSync('/up/' + file.originalname, ''); }\n";
    assert!(
            one(&format!(
                "{helpers}app.post('/u', (req, res) => {{ for (const file of req.files) {{ stage(file); }} }});"
            ))
            .is_empty()
        );
    let found = one(&format!(
        "{helpers}app.post('/u', (req, res) => {{ for (const file of req.files) {{ keep(file); }} }});"
    ));
    assert!(
        found.iter().any(|f| f.0 == VulnClass::PathTraversal),
        "{found:?}"
    );
}

#[test]
fn uploads_returned_by_a_request_helper_stay_uploads() {
    assert!(one(
            "function collectFiles(req) { const out = []; for (const key of Object.keys(req.files)) out.push(...req.files[key]); return out; }\n\
             app.post('/u', (req, res) => { const uploads = collectFiles(req); uploads.map((f) => fs.remove(f.path)); });"
        )
        .is_empty());
}

#[test]
fn typescript_parameter_properties_are_fields() {
    let head = "const { exec } = require('child_process');\n";
    let class =
        "class I { constructor(private readonly cfg: any) {} run() { exec(this.cfg.cmd); } }\n";
    let found = scan_ts(&format!(
        "{head}{class}app.post('/x', (req, res) => new I(req.body).run());"
    ));
    assert!(
        found.iter().any(|f| f.0 == VulnClass::CommandInjection),
        "{found:?}"
    );
    assert!(
        scan_ts(&format!(
            "{head}{class}app.post('/x', (req, res) => new I({{ cmd: 'ls' }}).run());"
        ))
        .is_empty()
    );
    // Without a modifier, the parameter is no field.
    assert!(scan_ts(&format!(
            "{head}class J {{ constructor(cfg: any) {{}} run() {{ exec((this as any).cfg.cmd); }} }}\n\
             app.post('/x', (req, res) => new J(req.body).run());"
        ))
        .is_empty());
}

#[test]
fn es5_constructors_and_prototype_methods_are_classes() {
    let found = one(
        "function C(x) { this.x = x; }\nC.prototype.run = function () { exec('ls ' + this.x); };\n\
             app.get('/x', (req, res) => new C(req.query.a).run());",
    );
    assert!(
        found.iter().any(|f| f.0 == VulnClass::CommandInjection),
        "{found:?}"
    );
    let found = one(
        "function D(x) { this.x = x; }\nD.prototype = { run() { exec('ls ' + this.x); } };\n\
             app.get('/x', (req, res) => new D(req.query.a).run());",
    );
    assert!(
        found.iter().any(|f| f.0 == VulnClass::CommandInjection),
        "{found:?}"
    );
    // Converted on the way in; a lowercase helper is no class.
    assert!(one(
            "function Point(x) { this.x = Number(x); }\nPoint.prototype.s = function () { exec('ls ' + this.x); };\n\
             app.get('/x', (req, res) => new Point(req.query.a).s());"
        )
        .is_empty());
}

#[test]
fn call_apply_and_forwarders_reach_the_function() {
    use VulnClass::*;
    let run = "function run(v) { exec('ls ' + v); }\n";
    for call in [
        "run.call(null, req.query.x)",
        "run.apply(null, [req.query.x])",
        "setImmediate(run, req.query.x)",
        "setTimeout(run, 10, req.query.x)",
    ] {
        let found = one(&format!("{run}app.get('/x', (req, res) => {call});"));
        assert!(
            found.iter().any(|f| f.0 == CommandInjection),
            "{call}: {found:?}"
        );
    }
    // Only the receiver (`this`) is tainted; a constant; the delay.
    for call in [
        "run.call(req.query.x)",
        "run.call(null, 'ls')",
        "setTimeout(run, req.query.ms)",
    ] {
        assert!(
            one(&format!("{run}app.get('/x', (req, res) => {call});")).is_empty(),
            "{call}"
        );
    }
}

#[test]
fn schema_results_argument_guards_and_quote_doubling() {
    use Severity::*;
    use VulnClass::*;
    let critical = vec![(CommandInjection, Critical)];
    // Validation results carry their input, typed.
    assert_eq!(
        route("const r = schema.safeParse(req.body); exec(r.data.cmd);"),
        critical
    );
    assert_eq!(route("exec(schema.parse(req.body).cmd);"), critical);
    assert!(route("exec('echo ' + schema.safeParse(req.body).success);").is_empty());
    assert!(!route("User.find(schema.parse(req.body));").contains(&(NosqlInjection, High)));
    // Argument injection: `--` ends the options; a leading-dash check rejects them.
    assert!(route("spawn('rg', ['--json', '--', req.query.p]);").is_empty());
    assert!(route("const p = req.query.p; if (p.startsWith('-')) throw new Error('x'); spawn('rg', ['--json', p]);").is_empty());
    assert_eq!(
        route("spawn('rg', [req.query.p, '--']);"),
        vec![(CommandInjection, Medium)]
    );
    // ... also through an arguments array built with `push`, or held in a variable.
    assert!(
        route("const args = ['--json']; args.push('--', req.query.p, '.'); spawn('rg', args);")
            .is_empty()
    );
    assert!(
        route("const args = ['--json', '--']; args.push(req.query.p); spawn('rg', args);")
            .is_empty()
    );
    assert!(route("const args = ['--json', '--', req.query.p]; spawn('rg', args);").is_empty());
    assert_eq!(
        route("const args = ['--json']; args.push(req.query.p, '--', '.'); spawn('rg', args);"),
        vec![(CommandInjection, Medium)]
    );
    assert_eq!(
        route(
            "const p = req.query.p; if (p.startsWith('-')) throw new Error('x'); exec('rg ' + p);"
        ),
        critical
    );
    // pg-promise methods; doubled quotes.
    assert_eq!(
        route("db.any('SELECT * FROM t WHERE a = ' + req.query.a);"),
        vec![(SqlInjection, High)]
    );
    assert!(route("db.any('SELECT * FROM t WHERE a = $1', [req.query.a]);").is_empty());
    assert!(route("const v = req.query.a.replace(/'/g, \"''\"); db.query(\"SELECT * FROM t WHERE a = '\" + v + \"'\");").is_empty());
    assert!(!route("const v = req.query.a.replace(/([^'])'/, \"$1''\"); db.query(\"SELECT * FROM t WHERE a = '\" + v + \"'\");").is_empty());
}

#[test]
fn computed_module_paths_are_code_injection_and_dirname_passes() {
    use Severity::*;
    use VulnClass::*;
    assert_eq!(route("require(req.query.m);"), vec![(CodeInjection, High)]);
    assert_eq!(
        route("await import(req.query.m);"),
        vec![(CodeInjection, High)]
    );
    assert!(route("require('./' + 'x'); require.resolve(req.query.m);").is_empty());
    assert!(
        route("for (const n of PLUGINS) require(path.join(__dirname, 'plugins', n));").is_empty()
    );
    assert_eq!(
        route("fs.mkdirSync(path.dirname(req.query.p));"),
        vec![(PathTraversal, High)]
    );
}

#[test]
fn instances_typed_by_fields_aliases_annotations_and_new() {
    use VulnClass::*;
    let svc = "class Svc { run(x) { exec('ls ' + x); } }\nclass Safe { run(x) { exec('ls ' + parseInt(x, 10)); } }\n";
    // A field set in the constructor.
    let found = one(&format!(
        "{svc}class Ctl {{ constructor() {{ this.svc = new Svc(); }} h(req) {{ this.svc.run(req.query.x); }} }}\n\
             const c = new Ctl();\napp.get('/x', (req, res) => c.h(req));"
    ));
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    // `new Svc().run(x)`; an alias.
    let found = one(&format!(
        "{svc}app.get('/x', (req, res) => new Svc().run(req.query.x));"
    ));
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    let found = one(&format!(
        "{svc}const a = new Svc();\nconst b = a;\napp.get('/x', (req, res) => b.run(req.query.x));"
    ));
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    // Only the constructed class's method.
    assert!(
        one(&format!(
            "{svc}app.get('/x', (req, res) => new Safe().run(req.query.x));"
        ))
        .is_empty()
    );
    // A TypeScript annotation, on a variable and on a parameter.
    let head = "const { exec } = require('child_process');\nclass Svc { run(x: string) { exec('ls ' + x); } }\n";
    let found = scan_ts(&format!(
        "{head}const s: Svc = make();\napp.get('/x', (req, res) => s.run(req.query.x));"
    ));
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    let found = scan_ts(&format!(
        "{head}function go(s: Svc, v: string) {{ s.run(v); }}\napp.get('/x', (req, res) => go(make(), req.query.x));"
    ));
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
}

#[test]
fn n8n_node_parameters_and_webhooks() {
    use Severity::*;
    use VulnClass::*;
    let found = scan(
        "class N { async execute() { const p = this.getNodeParameter('pagination', 0); const r = {};\n  \
             p.parameters.forEach((x) => { r[x.type][x.name] = x.value; }); } }",
    );
    assert!(found.iter().any(|f| f.0 == PrototypePollution), "{found:?}");
    let found = scan(
        "class W { async webhook() { const files = this.getBodyData().files;\n  \
             for (const k of Object.keys(files)) await this.nodeHelpers.copyBinaryFile(files[k].filepath, 'x'); } }",
    );
    assert!(
        found.contains(&(PathTraversal, High, ".copyBinaryFile".to_owned(), "http"))
            || found.iter().any(|f| f.0 == PathTraversal && f.1 == High),
        "{found:?}"
    );
    // A local `location`; a whole statement; a number.
    assert!(scan("class L { execute() { let location = this.getNodeParameter('loc', 0); location = location.trim(); } }").is_empty());
    assert!(scan("class Q { async execute() { const q = this.getNodeParameter('query', 0); await conn.query(q); } }").is_empty());
    assert!(scan("const { exec } = require('child_process');\nclass E { execute() { exec('ls ' + parseInt(this.getNodeParameter('n', 0), 10)); } }").is_empty());
}

#[test]
fn instances_returned_by_functions_type_their_receivers() {
    use VulnClass::*;
    let classes = "class A { run(x) { exec('ls ' + x); } }\n\
            class B { run(x) { fs.readFileSync('/d/' + x); } }\n\
            class Safe { run(x) { exec('ls ' + parseInt(x, 10)); } }\n";
    // A factory of two classes: the method of each.
    let found = one(&format!(
        "{classes}function make(k) {{ switch (k) {{ case 'a': return new A(); default: return new B(); }} }}\n\
             app.get('/x', (req, res) => make(req.query.k).run(req.query.x));"
    ));
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    assert!(found.iter().any(|f| f.0 == PathTraversal), "{found:?}");
    // Bound to a variable, through `await`; reassigned.
    let found = one(&format!(
        "{classes}async function make() {{ return new A(); }}\n\
             app.get('/x', async (req, res) => {{ const c = await make(); c.run(req.query.x); }});"
    ));
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    let found = one(&format!(
        "{classes}function make() {{ return new A(); }}\n\
             app.get('/x', (req, res) => {{ let c = null; c = make(); c.run(req.query.x); }});"
    ));
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    // Only the class it returns.
    assert!(
        one(&format!(
            "{classes}function make() {{ return new Safe(); }}\n\
                 app.get('/x', (req, res) => make().run(req.query.x));"
        ))
        .is_empty()
    );
    // A singleton accessor, `new this()` in a static factory.
    let found = one(&format!(
        "{classes}class R {{ static get() {{ if (!R.inst) {{ R.inst = new R(); }} return R.inst; }} add(c) {{ exec(c); }} }}\n\
             app.get('/x', (req, res) => R.get().add(req.query.c));"
    ));
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    let found = one(&format!(
        "{classes}class F {{ static create() {{ return new this(); }} go(p) {{ fs.readFileSync(p); }} }}\n\
             app.get('/x', (req, res) => F.create().go(req.query.p));"
    ));
    assert!(found.iter().any(|f| f.0 == PathTraversal), "{found:?}");
    // A field holding what a factory returned.
    let found = one(&format!(
        "{classes}function make() {{ return new A(); }}\n\
             class Ctl {{ constructor() {{ this.c = make(); }} h(req) {{ this.c.run(req.query.x); }} }}\n\
             const ctl = new Ctl();\napp.get('/x', (req, res) => ctl.h(req));"
    ));
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    // A field of a returned object, destructured.
    let services = "function services() { return { a: new A(), safe: new Safe() }; }\n";
    let found = one(&format!(
        "{classes}{services}app.get('/x', (req, res) => {{ const {{ a }} = services(); a.run(req.query.x); }});"
    ));
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    assert!(
            one(&format!(
                "{classes}{services}app.get('/x', (req, res) => {{ const {{ safe }} = services(); safe.run(req.query.x); }});"
            ))
            .is_empty()
        );
    // `new this(o)` in a static factory runs the class's own constructor.
    let found = one(
        "class Conn { constructor(o) { this.cmd = o.cmd; } go() { exec(this.cmd); } static create(o) { const c = new this(o); return c; } }\n\
             app.get('/x', (req, res) => { Conn.create(req.query); });",
    );
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
    // A TypeScript return type names the class.
    let head = "const { exec } = require('child_process');\nclass Svc { run(x: string) { exec('ls ' + x); } }\n";
    let found = scan_ts(&format!(
        "{head}function pick(): Svc {{ return lookup(); }}\n\
             app.get('/x', (req, res) => pick().run(req.query.x));"
    ));
    assert!(found.iter().any(|f| f.0 == CommandInjection), "{found:?}");
}

#[test]
fn llm_tool_handlers_take_model_input() {
    use Severity::*;
    use VulnClass::*;
    let found = one(
        "x.function({ name: 's', parameters: { type: 'object' }, handler: async ({ pattern = '' }) => exec('rg ' + pattern) });",
    );
    assert_eq!(
        found.iter().map(|f| (f.0, f.1, f.3)).collect::<Vec<_>>(),
        vec![(CommandInjection, Medium, "llm-tool")]
    );
    let found = one(
        "tool({ inputSchema: z.object({ q: z.string() }), execute: async ({ q }) => db.query('SELECT * FROM t WHERE a = ' + q) });",
    );
    assert!(found.iter().any(|f| f.0 == SqlInjection), "{found:?}");
    // A route configuration with array parameters; no schema.
    assert!(one("router.add({ path: '/x', parameters: [{ in: 'query' }], handler: (r) => exec('ls ' + r.q) });").is_empty());
    assert!(one("cfg({ schema: s, run: () => 1 });").is_empty());
}

#[test]
fn library_instances_are_their_clients() {
    use Severity::*;
    use VulnClass::*;
    let found = scan(
        "const axios = require('axios');\nconst c = axios.create({ timeout: 5 });\n\
             app.get('/x', async (req, res) => { await c.get(req.query.url); });",
    );
    assert!(found.iter().any(|f| f.0 == Ssrf), "{found:?}");
    assert!(scan(
            "const axios = require('axios');\nconst c = axios.create({ baseURL: 'https://api.x.com' });\n\
             app.get('/x', async (req, res) => { await c.get('/u/' + req.query.id); });"
        )
        .is_empty());
    let found = scan(
        "const simpleGit = require('simple-git');\nconst git = simpleGit().env('A', '1');\n\
             app.post('/x', async (req, res) => { await git.add(req.body.paths); });",
    );
    assert!(
        found.contains(&(CommandInjection, Medium, "git-cli.add".to_owned(), "http")),
        "{found:?}"
    );
    let found = scan(
        "const { NodeSSH } = require('node-ssh');\nconst ssh = new NodeSSH();\n\
             app.post('/x', async (req, res) => { await ssh.putFile(LOCAL, req.body.dest); });",
    );
    assert!(found.iter().any(|f| f.0 == PathTraversal), "{found:?}");
}

#[test]
fn element_methods_carry_their_receiver() {
    use Severity::*;
    use VulnClass::*;
    assert_eq!(
        route("const f = req.body.items.find((x) => x.ok); exec(f.cmd);"),
        vec![(CommandInjection, Critical)]
    );
    assert_eq!(
        route("const f = req.body.list.filter(Boolean).pop(); exec(f);"),
        vec![(CommandInjection, Critical)]
    );
    // A query's arguments are not its result; a constant table's element is clean.
    assert!(
        !route("const u = await User.find({ name: req.body.name }); exec(u.cmd);")
            .contains(&(CommandInjection, Critical))
    );
    assert!(
        route("const t = TYPES.find((v) => v === req.query.t); knex.raw('SELECT ' + t);")
            .is_empty()
    );
}

#[test]
fn collections_clones_and_keys() {
    use Severity::*;
    use VulnClass::*;
    let critical = vec![(CommandInjection, Critical)];
    assert_eq!(
        route("for (const [k, v] of Object.entries(req.body)) exec(v);"),
        critical
    );
    assert_eq!(
        route("const v = await Promise.all([req.query.a]); exec(v[0]);"),
        critical
    );
    assert_eq!(route("exec(structuredClone(req.body).c);"), critical);
    assert_eq!(route("exec(_.cloneDeep(req.body).c);"), critical);
    assert_eq!(route("exec(deepcopy(req.body).c);"), critical);
    assert_eq!(
        route("for (const k of Object.keys(req.body)) exec('ls ' + k);"),
        critical
    );
    assert_eq!(
        route("for (const k of Object.keys(req.body)) _.set(obj, k, 1);"),
        vec![(PrototypePollution, Medium)]
    );
    // Keys written in the code; a clean object picked by a tainted path.
    assert!(route("const o = { a: req.query.x }; for (const k in o) exec('ls ' + k);").is_empty());
    assert!(route("Object.keys(CONFIG).forEach((k) => exec('ls ' + k));").is_empty());
    assert!(route("exec(_.get(SETTINGS, req.query.p));").is_empty());
    assert!(route("for (const k of Object.keys({ a: req.query.x })) exec(k);").is_empty());
}

#[test]
fn literal_commands_and_numeric_conversions_are_not_findings() {
    assert!(one("app.get('/p', (req, res) => { exec('uptime'); const n = parseInt(req.query.n, 10); exec(`echo ${n}`); });").is_empty());
}

#[test]
fn regex_exec_is_not_child_process_exec() {
    assert!(scan("app.get('/p', (req, res) => { /x/.exec(req.query.a); });").is_empty());
}

#[test]
fn spawn_with_shell_true_is_critical() {
    let found =
        one("app.post('/r', (req, res) => { spawn('sh', ['-c', req.body.c], { shell: true }); });");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].1, Severity::Critical);
}

#[test]
fn path_traversal_and_basename() {
    let tp = one(
        "router.post('/f', function (r, s) { const { name } = r.body; fs.readFile(path.join(__dirname, name), cb); });",
    );
    assert_eq!(tp.len(), 1);
    assert_eq!(tp[0].0, VulnClass::PathTraversal);
    let fp = one(
        "router.post('/f', function (r, s) { const { name } = r.body; fs.readFile(path.join(__dirname, path.basename(name)), cb); s.sendFile(name, { root: __dirname }); });",
    );
    assert!(fp.is_empty(), "{fp:?}");
}

#[test]
fn sql_built_by_template_but_not_parameterized() {
    let tp = one(
        "app.get('/u', async (req, res) => { const id = req.params.id; await db.query(`SELECT * FROM t WHERE id = ${id}`); });",
    );
    assert_eq!(tp.len(), 1);
    assert_eq!(tp[0].0, VulnClass::SqlInjection);
    assert!(one("app.get('/u', async (req, res) => { await db.query('SELECT * FROM t WHERE id = ?', [req.params.id]); });").is_empty());
}

#[test]
fn ssrf_needs_control_of_the_url_start() {
    let tp = one(
        "app.post('/x', async (req, res) => { const u = req.body.url; await axios.get(u); await fetch(`${u}/x`); });",
    );
    assert_eq!(tp.len(), 2, "{tp:?}");
    assert!(one("app.post('/x', async (req, res) => { await axios.get('https://api.example.com/' + req.body.id); });").is_empty());
}

#[test]
fn eval_socket_and_web_request_sources() {
    assert_eq!(
        one("app.post('/e', (req, res) => { eval(req.body.code); });")[0].0,
        VulnClass::CodeInjection
    );
    assert_eq!(
        one(
            "io.on('connection', (socket) => { socket.on('run', (data, cb) => exec(data.cmd)); });"
        )[0]
        .3,
        "socket"
    );
    let next = scan(
        "import { exec } from 'node:child_process';\nexport async function POST(request) { const b = await request.json(); exec(b.cmd); }",
    );
    assert_eq!(next.len(), 1, "{next:?}");
}

#[test]
fn untainted_reassignment_clears_but_branches_only_add() {
    assert!(
        one("app.get('/p', (req, res) => { let h = req.query.h; h = 'x'; exec(h); });").is_empty()
    );
    assert_eq!(
        one("app.get('/p', (req, res) => { let h = 'x'; if (a) { h = req.query.h; } exec(h); });")
            .len(),
        1
    );
}

#[test]
fn runtime_code_shaped_like_handlers_without_requests_is_quiet() {
    // `(a, b)` callbacks that are not route registrations carry no request.
    assert!(one("list.forEach((item, i) => exec(item.cmd));").is_empty());
    assert!(one("function helper(cmd) { exec(cmd); }").is_empty());
}

#[test]
fn options_objects_count_only_through_their_url_fields() {
    assert!(scan("const http = require('http');\napp.get('/p', (req, res) => { http.request({ host: 'w', path: '/', headers: { ...req.headers } }); });").is_empty());
    assert_eq!(scan("const http = require('http');\napp.get('/p', (req, res) => { http.request({ host: req.query.h }); });").len(), 1);
}

#[test]
fn multer_storage_fields_are_not_client_data() {
    assert!(
        one("app.post('/u', up.single('f'), (req, res) => { fs.unlinkSync(req.file.path); });")
            .is_empty()
    );
    assert_eq!(one("app.post('/u', up.single('f'), (req, res) => { fs.unlinkSync(req.file.originalname); });").len(), 1);
}

#[test]
fn sql_needs_sql_looking_text() {
    assert_eq!(one("app.get('/u', (req, res) => { db.exec('SELECT * FROM t WHERE id = ' + req.query.id); });").len(), 1);
    assert!(one("app.get('/u', (req, res) => { cache.get('user:' + req.query.id); });").is_empty());
    // Query-builder fragments are SQL by contract, keyword or not, directly or through a
    // helper; their bindings are not.
    for found in [
        "app.get('/u', (req, res) => { knex('t').orderByRaw('\"t\".\"' + req.query.f + '\"'); });",
        "app.get('/u', (req, res) => { knex('t').orderByRaw(req.query.sort); });",
        "app.post('/u', (req, res) => { knex.schema.table('t', (table) => { table.specificType('c', `geometry(${req.body.t}, 4326)`); }); });",
        "function order(q, f) { q.orderByRaw(f); }\napp.get('/u', (req, res) => { order(qb, req.query.f); });",
    ] {
        let tp = one(found);
        assert_eq!(
            tp.iter().map(|f| f.0).collect::<Vec<_>>(),
            vec![VulnClass::SqlInjection],
            "{found}"
        );
    }
    for quiet in [
        "app.get('/u', (req, res) => { knex('t').whereRaw('id = ?', [req.query.id]); });",
        "app.get('/u', (req, res) => { _.orderBy(list, req.query.f); });",
        "function order(q, f) { q.orderByRaw(f); }\napp.get('/u', (req, res) => { order(qb, 'created_at desc'); });",
    ] {
        assert!(one(quiet).is_empty(), "{quiet}: {:?}", one(quiet));
    }
}

#[test]
fn meteor_methods_and_hono_context_are_sources() {
    let meteor = one("Meteor.methods({ run(cmd) { exec('ls ' + cmd); } });");
    assert_eq!(meteor.len(), 1);
    assert_eq!(meteor[0].3, "meteor");
    assert_eq!(
        one("app.get('/x', async (c) => { const q = c.req.query('d'); exec(`ls ${q}`); });").len(),
        1
    );
}

#[test]
fn same_file_helpers_are_followed_two_levels() {
    let src = "function run(cmd) { exec('sh -c ' + cmd); }\n\
                   const wrap = (x) => run(x);\n\
                   app.post('/r', (req, res) => { wrap(req.body.c); });";
    let found = one(src);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].3, "http");
    // A helper alone is not a finding, and a literal argument is not tainted.
    assert!(
        one("function run(cmd) { exec(cmd); }\napp.post('/r', (req, res) => { run('ls'); });")
            .is_empty()
    );
}

#[test]
fn client_side_sources_reach_html_and_open_external() {
    let pm = scan(
        "window.addEventListener('message', (e) => { el.innerHTML = '<b>' + e.data.name + '</b>'; });",
    );
    assert_eq!(pm.len(), 1, "{pm:?}");
    assert_eq!(pm[0].0, VulnClass::Xss);
    let ext = scan(
        "chrome.runtime.onMessage.addListener((msg, sender, reply) => { $('#x').html(`<i>${msg.t}</i>`); });",
    );
    assert_eq!(ext.len(), 1, "{ext:?}");
    // What the extension and the app send themselves is hardening (low); what other
    // extensions and web pages send is not.
    assert_eq!((ext[0].1, ext[0].3), (Severity::Low, "ext-internal"));
    let external = scan(
        "chrome.runtime.onMessageExternal.addListener((msg, sender, reply) => { $('#x').html(`<i>${msg.t}</i>`); });",
    );
    assert_eq!(external.len(), 1, "{external:?}");
    assert_eq!(
        (external[0].1, external[0].3),
        (Severity::High, "ext-message")
    );
    let ipc = scan("ipcMain.handle('open', (event, url) => { shell.openExternal(url); });");
    assert_eq!(ipc.len(), 1, "{ipc:?}");
    assert_eq!((ipc[0].1, ipc[0].3), (Severity::Low, "ipc"));
    // The IPC event object is not client data; a jQuery node append is not HTML.
    assert!(
        scan("ipcMain.on('x', (event) => { shell.openExternal(event.senderFrame.url); });")
            .is_empty()
    );
    assert!(
        scan("window.addEventListener('message', (e) => { $('#x').append(e.data); });").is_empty()
    );
}

#[test]
fn nest_decorators_connection_sockets_and_prototype_pollution() {
    let src = "import { exec } from 'child_process';\nclass C { @Get() find(@Query('p') p) { exec('ls ' + p); } }";
    let allocator = Allocator::default();
    let ret = Parser::new(
        &allocator,
        src,
        source_type(SourceKind::Ts, PackageType::CommonJs),
    )
    .with_options(parse_options())
    .parse();
    assert_eq!(scan_program(&ret.program, src).findings.len(), 1);
    assert_eq!(
        one("io.on('connection', (s) => { s.on('cmd', (d) => exec(d)); });").len(),
        1
    );
    let pp = one("app.post('/s', (req, res) => { const { a, b, v } = req.body; cfg[a][b] = v; });");
    assert_eq!(pp.len(), 1, "{pp:?}");
    assert_eq!(pp[0].0, VulnClass::PrototypePollution);
    assert!(one("app.post('/s', (req, res) => { cfg['x'][req.body.k] = 1; });").is_empty());
}

#[test]
fn a_ternary_that_repeats_an_allowlisted_expression_yields_a_listed_value() {
    let write = |pick: &str| {
        one(&format!(
                "app.post('/a', (req, res) => {{ const u = req.body.url; const ext = {pick}; fs.createWriteStream(`up/1.${{ext}}`); res.end(); }});"
            ))
            .len()
    };
    let ext = "u.split('.').slice(-1)[0].toLowerCase()";
    // The repeated expression is one of the listed values.
    assert_eq!(
        write(&format!("['jpg', 'png'].includes({ext}) ? {ext} : 'jpg'")),
        0
    );
    assert_eq!(
        write(&format!("!['jpg', 'png'].includes({ext}) ? 'jpg' : {ext}")),
        0
    );
    assert_eq!(write("['jpg', 'png'].includes(u) ? u : 'jpg'"), 0);
    // The value that failed the check, another expression, a substring test, a call that may
    // answer differently the second time: not confined.
    assert_eq!(
        write(&format!("!['jpg', 'png'].includes({ext}) ? {ext} : 'jpg'")),
        1
    );
    assert_eq!(
        write(&format!("['jpg', 'png'].includes({ext}) ? u : 'jpg'")),
        1
    );
    assert_eq!(write(&format!("u.includes({ext}) ? {ext} : 'jpg'")), 1);
    assert_eq!(
        write("['jpg', 'png'].includes(u.split('.').pop()) ? u.split('.').pop() : 'jpg'"),
        1
    );
    assert_eq!(write("['jpg', u].includes(u.trim()) ? u.trim() : 'jpg'"), 1);
}

#[test]
fn an_inherited_plain_map_key_pollutes_even_with_a_fixed_second_key() {
    let helper = "const solves = {};\n\
            function store(key, phase, value) { if (!solves[key]) { solves[key] = {}; } solves[key][phase] = value; }\n\
            function storeFound(key, value) { store(key, 'find it', value); }\n";
    // A constant second key is enough when `__proto__` skips the plain map initializer.
    for caller in [
        "store(req.body.key, 'find it', true)",
        "storeFound(req.body.key, true)",
    ] {
        let found = one(&format!(
            "{helper}app.post('/a', (req, res) => {{ {caller}; res.end(); }});"
        ));
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].0, VulnClass::PrototypePollution);
        assert_eq!(found[0].1, Severity::Low);
        assert_eq!(found[0].3, "dynamic-key");
    }
    // Both keys from the request: `__proto__` then any property.
    let both = one(&format!(
        "{helper}app.post('/c', (req, res) => {{ store(req.body.key, req.body.phase, req.body.v); res.end(); }});"
    ));
    assert_eq!(both.len(), 1, "{both:?}");
    assert_eq!(both[0].0, VulnClass::PrototypePollution);
    // A second key the helper takes from the request itself needs nothing from the caller.
    let own = "const cfg = {};\nfunction setOwn(req, key) { cfg[key][req.body.p] = 1; }\n";
    assert_eq!(
        one(&format!(
            "{own}app.post('/d', (req, res) => {{ setOwn(req, req.body.k); res.end(); }});"
        ))
        .len(),
        1
    );
}

#[test]
fn helper_sinks_recheck_the_callers_value() {
    let fixed = "async function get(url) { return fetch(url); }\n\
                     app.get('/i/:c', async (req, res) => { await get(`https://x.org/${req.params.c}.png`); });";
    assert!(one(fixed).is_empty());
    let open = "async function get(url) { return fetch(url); }\n\
                    app.get('/i', async (req, res) => { await get(req.query.u); });";
    assert_eq!(one(open).len(), 1);
}

/// `({ body }, res)` is `(req, res)` with the request taken apart, also in a handler that a function
/// makes.
#[test]
fn a_handler_may_take_the_request_apart_in_its_parameters() {
    for handler in [
        "export function run() { return ({ body }, res, next) => { exec(body.cmd); }; }",
        "export const run = () => ({ query, user }, response) => { exec(query.cmd); };",
        "export function run() { return async ({ body: { cmd } }, res) => { exec(cmd); }; }",
    ] {
        let found = one(handler);
        assert_eq!(found.len(), 1, "{handler}: {found:?}");
        assert_eq!(found[0].3, "http", "{handler}");
    }
    for other in [
        "export function run() { return ({ body }, next) => { exec(body.cmd); }; }",
        "export function run() { return ({ command }, res) => { exec(command); }; }",
        "export function run() { return ({ user }, res) => { exec(user.shell); }; }",
    ] {
        assert_eq!(one(other), [], "{other}");
    }
}

#[test]
fn evaluator_wrappers_are_code_sinks() {
    let finding = one(
        "const { eval: safeEval } = require('notevil'); app.post('/run', (req, res) => { res.send(safeEval(req.body.expression)); });",
    );
    assert_eq!(finding.len(), 1, "{finding:?}");
    assert_eq!(finding[0].0, VulnClass::CodeInjection);
    assert_eq!(finding[0].2, "notevil.eval");
}

#[test]
fn archive_entry_names_are_sources() {
    let yauzl = one(
        "zip.on('entry', (entry) => { fs.createWriteStream(path.join(dest, entry.fileName)); });",
    );
    assert_eq!(yauzl.len(), 1, "{yauzl:?}");
    assert_eq!(yauzl[0].3, "archive");
    let adm = one(
        "for (const e of zip.getEntries()) { fs.writeFileSync(path.join(out, e.entryName), e.getData()); }",
    );
    assert_eq!(adm.len(), 1, "{adm:?}");
    assert!(one("for (const e of zip.getEntries()) { fs.writeFileSync(path.join(out, path.basename(e.entryName)), x); }").is_empty());
    let open_buffer = one(
        "const uz = require('unzipper'); async function extract(data) { const directory = await uz.Open.buffer(data); for (const entry of directory.files) { fs.createWriteStream(path.join('uploads', entry.path)); } }",
    );
    assert_eq!(open_buffer.len(), 1, "{open_buffer:?}");
    assert_eq!(open_buffer[0].3, "archive");
    assert!(one("const other = { Open: { buffer() { return { files: [] }; } } }; async function extract(data) { const directory = await other.Open.buffer(data); for (const entry of directory.files) { fs.createWriteStream(path.join('uploads', entry.path)); } }").is_empty());
}

#[test]
fn next_const_handlers_and_hono_context_values() {
    assert_eq!(one("export const POST = async (request) => { const b = await request.json(); exec(b.cmd); };").len(), 1);
    assert!(one("app.get('/x', async (c) => { exec('ls ' + c.get('session').id); });").is_empty());
}

#[test]
fn handlers_passed_by_reference_get_client_data() {
    let src = "function onRun(data, cb) { exec('ls ' + data.dir); }\n\
                   io.on('connection', (socket) => { socket.on('run', onRun); });";
    assert_eq!(one(src).len(), 1);
    let ipc = "function openIt(event, url) { exec(url); }\nipcMain.handle('open', openIt);";
    assert_eq!(one(ipc).len(), 1);
}

#[test]
fn nosql_operator_injection_needs_an_object_capable_value() {
    let tp = one(
        "app.post('/login', async (req, res) => { await User.findOne({ email: req.body.email, password: req.body.password }); });",
    );
    assert_eq!(tp.len(), 1, "{tp:?}");
    assert_eq!(tp[0].0, VulnClass::NosqlInjection);
    assert!(one("app.post('/l', async (req, res) => { await User.findOne({ email: String(req.body.email) + '' }); });").is_empty());
    // Route params are always strings.
    assert!(
        one("app.get('/u/:id', async (req, res) => { await User.findById(req.params.id); });")
            .iter()
            .all(|found| found.0 != VulnClass::NosqlInjection)
    );
    // Wrappers that take the collection's name first; aggregation pipelines.
    for found in [
        "app.get('/t', async (req, res) => { await db.find('_User', { token: req.query.t }); });",
        "app.post('/q', async (req, res) => { await database.find('_User', { $or: req.body.q }, { limit: 2 }); });",
        "app.post('/a', async (req, res) => { await posts.aggregate([{ $match: { type: req.body.type } }]); });",
    ] {
        let tp = one(found);
        assert_eq!(
            tp.iter().map(|f| f.0).collect::<Vec<_>>(),
            vec![VulnClass::NosqlInjection],
            "{found}"
        );
    }
    for quiet in [
        "app.get('/t', async (req, res) => { await db.find('_User', { token: String(req.query.t) }); });",
        "app.get('/t', async (req, res) => { await cache.find('k', { limit: 10 }); });",
        "app.get('/t', async (req, res) => { await db.find(name, { token: req.query.t }); });",
        "app.post('/a', async (req, res) => { await posts.aggregate([{ $match: { url: { $ne: req.body.url } } }]); });",
    ] {
        assert!(one(quiet).is_empty(), "{quiet}: {:?}", one(quiet));
    }
}

/// `$where` is JavaScript: text in it runs in the store, whatever holds the query.
#[test]
fn text_in_the_code_of_a_query_is_code_injection() {
    for (found, api) in [
        (
            "Order.find({ $where: `this.orderId === '${req.params.id}'` })",
            "Order.find",
        ),
        (
            "Order.find({ $where: 'this.product == ' + req.params.id })",
            "Order.find",
        ),
        (
            "db.orders.findOne({ open: true, $where: req.query.filter })",
            ".findOne",
        ),
        (
            "db.collection('orders').find({ '$where': 'this.a == ' + req.query.a }).toArray()",
            ".find",
        ),
        (
            "Order.count({ $and: [{ open: true }, { $where: 'this.a == ' + req.query.a }] })",
            "Order.count",
        ),
        (
            "const id = req.params.id; const js = 'this.a == ' + id; Order.find({ $where: js })",
            "Order.find",
        ),
        (
            "const filter = { $where: 'this.a == ' + req.query.a }; Order.find(filter)",
            "Order.find",
        ),
        (
            "const filter = {}; filter.$where = 'this.a == ' + req.query.a; Order.find(filter)",
            "Order.find",
        ),
        (
            "const id = strict ? Number(req.params.id) : req.params.id; Order.find({ $where: 'this.a == ' + id })",
            "Order.find",
        ),
        ("Order.find().$where('this.a == ' + req.query.a)", ".$where"),
    ] {
        let tp = one(&format!(
            "app.get('/o/:id', async (req, res) => {{ {found}; res.end(); }});"
        ));
        let tp: Vec<_> = tp.iter().map(|f| (f.0, f.1, f.2.as_str())).collect();
        assert_eq!(
            tp,
            [(VulnClass::CodeInjection, Severity::High, api)],
            "{found}"
        );
    }
    let helper = one(
        "function byId(id) { return Order.find({ $where: `this.id === '${id}'` }); }\n\
         app.get('/o/:id', async (req, res) => { res.json(await byId(req.params.id)); });",
    );
    assert_eq!(helper.len(), 1, "{helper:?}");
    for quiet in [
        "Order.find({ $where: 'this.a == ' + Number(req.query.a) })",
        "Order.find({ $where: 'this.total > this.paid' })",
        "Order.find({ $where: function () { return this.total > this.paid; } })",
        "Order.find({ a: String(req.query.a) })",
        "Order.find({ $where: 'this.a == ' + parseInt(req.query.a, 10), b: String(req.query.b) })",
        // Not given to a store.
        "console.log({ $where: 'this.a == ' + req.query.a })",
        "const filter = { $where: 'this.a == ' + req.query.a }; log.info(filter)",
        "const id = req.query.id.replace(/[^\\w-]+/g, ''); Order.find({ $where: `this.id === '${id}'` })",
    ] {
        let code = format!("app.get('/o/:id', async (req, res) => {{ {quiet}; res.end(); }});");
        assert_eq!(one(&code), [], "{quiet}");
    }
}

/// The library checks the arguments of a tool: where its schema asks for text, no operator comes in.
#[test]
fn a_tool_whose_schema_asks_for_text_gives_no_operator() {
    let found = |schema: &str| {
        let found = one(&format!(
            "const lookup = tool({{ inputSchema: {schema}, execute: async ({{ id }}) => orders.findOne({{ _id: id }}) }});"
        ));
        found
            .iter()
            .filter(|f| f.0 == VulnClass::NosqlInjection)
            .count()
    };
    assert_eq!(
        found("z.object({ id: z.string().describe('The order') })"),
        0
    );
    assert_eq!(
        found("z.object({ id: z.number(), tags: z.array(z.string()) })"),
        0
    );
    assert_eq!(found("z.object({ id: z.any() })"), 1);
    assert_eq!(found("z.object({ id: z.object({ a: z.string() }) })"), 1);
    assert_eq!(found("z.object({ id: z.string() }).passthrough()"), 1);
    assert_eq!(
        found("{ type: 'object', properties: { id: { type: 'string' } } }"),
        1
    );
}

/// `update`, `remove` and `count` are words of a hash, a cache and an ORM too: only a collection takes a filter.
#[test]
fn the_older_methods_of_a_collection_take_a_filter() {
    let on = |head: &str, call: &str| {
        let found = one(&format!(
            "{head}\napp.post('/r', async (req, res) => {{ {call}; res.end(); }});"
        ));
        found
            .iter()
            .filter(|f| f.0 == VulnClass::NosqlInjection)
            .count()
    };
    let model = "const User = mongoose.model('User', schema);";
    for (head, call) in [
        (
            "",
            "db.collection('r').update({ _id: req.body.id }, { $set: { a: 1 } }, { multi: true })",
        ),
        ("", "db.collection('r').remove({ _id: req.body.id })"),
        (
            "const r = db.collection('r');",
            "const n = await r.count({ owner: req.body.owner })",
        ),
        (
            model,
            "User.update({ mail: req.body.mail }, { $set: { a: 1 } })",
        ),
        (model, "User.remove({ mail: req.body.mail })"),
        (
            model,
            "const q = {}; q.mail = req.body.mail; User.remove(q)",
        ),
        (model, "User.where({ mail: req.body.mail }).findOne()"),
        (
            "const r = new MarsDB.Collection('r');",
            "r.update({ _id: req.body.id }, { $set: { a: 1 } })",
        ),
        (
            "const r = new Datastore({ filename: 'r' });",
            "r.remove({ _id: req.body.id }, { multi: true })",
        ),
        (
            "let r; r = new Datastore({ filename: 'r' });",
            "r.remove({ _id: req.body.id }, { multi: true })",
        ),
        // Known by the methods that the file calls on it.
        (
            "const load = () => User.findByIdAndUpdate(1, {});",
            "User.remove({ mail: req.body.mail })",
        ),
        (
            "function drop(r, id) { return r.remove({ _id: id }); }",
            "drop(db.collection('r'), req.body.id)",
        ),
        ("", "User.findOneAndRemove({ mail: req.body.mail })"),
        ("", "User.findByIdAndUpdate(req.body.id, { a: 1 })"),
        ("", "User.findByIdAndDelete(req.body.id)"),
        ("", "User.findByIdAndRemove(req.body.id)"),
        (
            "",
            "r.findAndModify({ _id: req.body.id }, [], { $set: { a: 1 } })",
        ),
        (
            "",
            "r.findAndModify({ query: { _id: req.body.id }, update: { $set: { a: 1 } } })",
        ),
    ] {
        assert_eq!(on(head, call), 1, "{head} {call}");
    }
    for (head, call) in [
        (
            model,
            "User.update({ mail: String(req.body.mail) }, { $set: { a: 1 } })",
        ),
        (
            model,
            "User.update({ _id: { $eq: req.body.id } }, { $set: { a: 1 } })",
        ),
        (
            model,
            "User.update({ _id: req.params.id }, { $set: { a: req.body.a } })",
        ),
        (model, "User.where('mail').equals(req.body.mail)"),
        (
            "",
            "User.findByIdAndUpdate(req.params.id, { name: req.body.name })",
        ),
        (
            "",
            "r.findAndModify({ query: { _id: 1 }, update: { $set: { a: req.body.a } } })",
        ),
        ("", "crypto.createHash('sha256').update(req.body.text)"),
        ("", "cache.remove({ key: req.body.key })"),
        ("", "list.count({ key: req.body.key })"),
        ("", "knex('users').where({ mail: req.body.mail })"),
        (
            "",
            "User.update({ name: req.body.name }, { where: { id: 1 } })",
        ),
        (
            "const r = new Collection();\nclass Collection { remove(o) { return o.a; } }",
            "r.remove({ a: req.body.a })",
        ),
        (
            "function drop(r, id) { return r.remove({ _id: id }); }",
            "drop(cache, req.body.id)",
        ),
    ] {
        assert_eq!(on(head, call), 0, "{head} {call}");
    }
}

#[test]
fn a_filter_that_is_put_together_step_by_step_takes_an_operator_as_well() {
    for found in [
        "app.post('/s', async (req, res) => { const q = {}; q.name = req.body.name; res.json(await User.findOne(q)); });",
        "app.post('/s', async (req, res) => { const { mail } = req.body; if (!mail) return res.end(); const q = { active: true }; q.mail = mail; res.json(await User.find(q)); });",
        "app.post('/s', async (req, res) => { const q = {}; if (req.body.state) { q.state = req.body.state; } else { q.state = req.body.old; } res.json(await User.find(q)); });",
        "app.post('/s', async (req, res) => { if (req.body.mail) { const q = {}; q.mail = req.body.mail; res.json(await User.findOne(q)); } });",
        "app.post('/s', async (req, res) => { const q = {}; if (req.body.a) { q.a = req.body.a; } q.owner = req.body.owner; res.json(await User.find(q)); });",
        "app.post('/s', async (req, res) => { const q = {}; q['name'] = req.body.name; await User.deleteOne(q); res.end(); });",
        "app.post('/s', async (req, res) => { const q = { name: req.body.name }; res.json(await User.findOne(q)); });",
    ] {
        let tp = one(found);
        assert_eq!(
            tp.iter().map(|f| f.0).collect::<Vec<_>>(),
            vec![VulnClass::NosqlInjection],
            "{found}"
        );
    }
    for quiet in [
        // Text, or a value of the route's path, is never an operator.
        "app.post('/s', async (req, res) => { const q = {}; q.name = String(req.body.name); res.json(await User.findOne(q)); });",
        "app.get('/s/:id', async (req, res) => { const q = {}; q.owner = req.params.id; res.json(await User.findOne(q)); });",
        "app.post('/s', async (req, res) => { const q = {}; q.name = 'x-' + req.body.name; res.json(await User.findOne(q)); });",
        // Another variable's field, one that is written after the query, one that is overwritten before it.
        "app.post('/s', async (req, res) => { const q = {}; const log = {}; log.name = req.body.name; res.json(await User.findOne(q)); });",
        "app.post('/s', async (req, res) => { const q = {}; const user = await User.findOne(q); q.name = req.body.name; res.json(user); });",
        "app.post('/s', async (req, res) => { const q = {}; q.name = req.body.name; q.name = 'fixed'; res.json(await User.findOne(q)); });",
        // Without the parameter the query gives everything already.
        "app.get('/s', async (req, res) => { const q = {}; if (req.query.state) { q.state = req.query.state; } res.json(await User.find(q)); });",
        "app.get('/s', async (req, res) => { const { state, search } = req.query; const q = { active: true }; if (state && state !== 'all') q.state = state; if (search) { q.$or = [{ name: { $regex: search } }]; } res.json(await User.find(q)); });",
        // An ORM's own options: their operators do not come from JSON.
        "app.post('/s', async (req, res) => { const options = {}; options.where = { name: req.body.name }; res.json(await User.findOne(options)); });",
    ] {
        assert!(one(quiet).is_empty(), "{quiet}: {:?}", one(quiet));
    }
}

#[test]
fn raw_http_servers_and_fastify_route_objects_are_routes() {
    let raw = scan(
        "const http = require('http');\nconst { exec } = require('child_process');\nhttp.createServer((req, res) => { exec('ls ' + req.url); });",
    );
    assert_eq!(raw.len(), 1, "{raw:?}");
    let fastify = one(
        "fastify.route({ method: 'GET', url: '/x', handler: async (request, reply) => { exec('ls ' + request.query.d); } });",
    );
    assert_eq!(fastify.len(), 1, "{fastify:?}");
    // Azure Functions v4: `app.http('name', { route, methods, handler })` registers an HTTP route
    // whose handler reads the request, so a `request.params` value reaching a file sink is a finding.
    let azure = one(
        "app.http('getChunks', { route: 'chunks/{*filePath}', methods: ['GET'], handler: (request, context) => { const { filePath } = request.params; return { body: fs.readFileSync(path.join(__dirname, '../client', filePath)) }; } });",
    );
    assert_eq!(
        azure.iter().map(|f| (f.0, f.3)).collect::<Vec<_>>(),
        vec![(VulnClass::PathTraversal, "http")],
        "{azure:?}",
    );
    // The function name alone (no `handler`) is not a route object, so an ordinary `obj.http(name)`
    // call is not mistaken for one.
    assert!(one("widget.http('open', 'ignored');").is_empty());
}

#[test]
fn graphql_js_field_configs_and_relay_mutations_take_client_input() {
    use VulnClass::*;
    let found = one(
        "const Query = new GraphQLObjectType({ name: 'Query', fields: { run: { type: GraphQLString, args: { cmd: { type: GraphQLString } }, resolve: (source, args) => exec('ls ' + args.cmd) } } });",
    );
    assert_eq!(
        found.iter().map(|f| (f.0, f.3)).collect::<Vec<_>>(),
        vec![(CommandInjection, "graphql")]
    );
    let found = one(
        "const create = mutationWithClientMutationId({ name: 'Create', inputFields: { dir: { type: GraphQLString } }, outputFields: {}, mutateAndGetPayload: async (input) => fs.readFileSync('/srv/' + input.dir) });",
    );
    assert_eq!(
        found.iter().map(|f| (f.0, f.3)).collect::<Vec<_>>(),
        vec![(PathTraversal, "graphql")]
    );
    // The source of a field config is its second parameter, never the parent object.
    assert!(one("const T = new GraphQLObjectType({ name: 'T', fields: { f: { type: GraphQLString, args: {}, resolve: (source) => exec('ls ' + source.name) } } });").is_empty());
}

#[test]
fn graphql_trpc_queues_and_socket_on_any() {
    let gql = one(
        "const resolvers = { Query: { file(parent, args) { return fs.readFileSync(args.path); } } };",
    );
    assert_eq!(gql.len(), 1, "{gql:?}");
    assert_eq!(gql[0].3, "graphql");
    let trpc = one(
        "const r = t.procedure.input(z.string()).mutation(({ input, ctx }) => exec('ls ' + input));",
    );
    assert_eq!(trpc.len(), 1, "{trpc:?}");
    let trpc_opts = one("const r = t.procedure.query((opts) => exec('ls ' + opts.input.dir));");
    assert_eq!(trpc_opts.len(), 1, "{trpc_opts:?}");
    // A query on anything but a procedure is none: `connection.query(...)`.
    assert!(one("const r = connection.query((opts) => exec('ls ' + opts.input.dir));").is_empty());
    let queue =
        one("queue.process('convert', async (job) => { exec('convert ' + job.data.file); });");
    assert_eq!(queue.len(), 1, "{queue:?}");
    let any =
        one("io.on('connection', (socket) => { socket.onAny((event, data) => exec(data)); });");
    assert_eq!(any.len(), 1, "{any:?}");
}

#[test]
fn guards_from_real_false_positives_clean_the_value() {
    // An app: regex allowlist before path.join
    assert!(one("io.on('connection', (socket) => { socket.on('ex', async (language, cb) => { if (!/^[a-z-]+$/.test(language)) { throw new Error('bad'); } fs.readdir(path.join('./x', language), cb); }); });").is_empty());
    // An app: hex id regex, then a temp path
    assert!(one("app.post('/i', (req, res) => { const { importId } = req.body; if (!/^[a-f0-9]{32}$/.test(importId)) { return res.status(400).end(); } fs.readFile(path.join(tmp, importId), cb); });").is_empty());
    // Two apps: resolved path must stay under the base
    assert!(one("app.post('/r', (req, res) => { const p = path.resolve(base, req.query.f); if (!p.startsWith(base)) { return res.status(400).end(); } fs.createWriteStream(p); });").is_empty());
    // positive form: use inside the validated block only
    assert!(one("app.get('/a', (req, res) => { const n = req.query.n; if (ALLOWED.includes(n)) { exec('run ' + n); } });").is_empty());
    assert_eq!(one("app.get('/a', (req, res) => { const n = req.query.n; if (ALLOWED.includes(n)) { log(n); } exec('run ' + n); });").len(), 1);
    // a guard that does not exit cleans nothing after it
    assert_eq!(one("app.get('/a', (req, res) => { const n = req.query.n; if (!/^\\w+$/.test(n)) { log('bad'); } exec('run ' + n); });").len(), 1);
    // a guard on a request field
    assert!(one("app.get('/a', (req, res) => { if (!isValidId(req.query.id)) return res.end(); exec('run ' + req.query.id); });").is_empty());
    // comparison with a constant
    assert!(one("app.get('/a', (req, res) => { const m = req.query.m; if (m !== 'fast' && m !== 'slow') return; exec('run ' + m); });").is_empty());
    // An app: a containment predicate named with its word inside the name, and a
    // lookup by equality in the server's own list.
    assert!(one("app.get('/a', (req, res) => { const abs = path.resolve(DIR, req.query.f); if (!isRegularContainedFile(abs, DIR)) { return res.end(); } fs.openSync(abs, 'r'); });").is_empty());
    assert!(one("app.get('/a', (req, res) => { const f = req.query.f; const doc = docs.find((d) => d.filename === f); if (!doc) { return res.end(); } fs.openSync(path.resolve(DIR, f), 'r'); });").is_empty());
    assert!(one("app.get('/a', (req, res) => { const f = req.query.f; if (!docs.some((d) => f === d.filename)) return res.end(); fs.openSync(path.resolve(DIR, f), 'r'); });").is_empty());
    // ... but a list the attacker sent proves nothing.
    assert_eq!(one("app.get('/a', (req, res) => { const f = req.query.f; const doc = req.body.docs.find((d) => d.filename === f); if (!doc) { return res.end(); } fs.openSync(path.resolve(DIR, f), 'r'); });").len(), 1);
    // An app: js-xss's filterXSS escapes HTML.
    assert!(scan("const qs = new URLSearchParams(window.location.search); el.innerHTML = filterXSS(qs.get('message'));").is_empty());
    // An app: a strip that keeps word characters and CJK ideographs (`\u4e00-\u9fff`).
    assert!(one("app.get('/r', (req, res) => { const name = String(req.query.role).replace(/[^\\w\\u4e00-\\u9fff-]/g, ''); fs.readFileSync(path.join(DIR, name + '.md')); });").is_empty());
    // ... but full-width forms (`／`, `．`) are kept unread.
    assert_eq!(one("app.get('/r', (req, res) => { const name = String(req.query.role).replace(/[^\\w\\uff0e\\uff0f-]/g, ''); fs.readFileSync(path.join(DIR, name)); });").len(), 1);
    // An app: a URLSearchParams in text is percent-encoded; a value read out of it is not.
    assert!(scan("const sp = new URLSearchParams(location.search); const u = new URLSearchParams({ q: sp.get('q') }); el.innerHTML = '<a href=\"?' + u + '\">x</a>';").is_empty());
    assert_eq!(scan("const sp = new URLSearchParams(location.search); el.innerHTML = '<b>' + sp.get('q') + '</b>';").len(), 1);
    // An app: an escaper by what it does, whatever its name.
    assert!(scan("const ESC = { '<': '&lt;', '>': '&gt;' }; const esc = (v) => String(v).replace(/[&<>\"']/g, (c) => ESC[c]); el.innerHTML = '<b>' + esc(location.hash) + '</b>';").is_empty());
    assert_eq!(
        scan("el.innerHTML = '<b>' + String(location.hash).replace(/[<>]/g, '<i>') + '</b>';")
            .len(),
        1
    );
}

#[test]
fn type_assertions_rule_out_nosql_objects_only() {
    assert!(one("Meteor.methods({ load(boardId) { check(boardId, String); return Boards.find({ _id: boardId }); } });").is_empty());
    assert!(one("app.post('/l', async (req, res) => { const e = req.body.email; if (typeof e !== 'string') return; await User.findOne({ email: e }); });").is_empty());
    // a string check does not make SQL text safe
    assert_eq!(one("app.post('/l', async (req, res) => { const e = req.body.email; if (typeof e !== 'string') return; await db.query('SELECT * FROM u WHERE e = ' + e); });").len(), 1);
}

#[test]
fn object_fields_and_destructured_parameters_are_tracked_one_by_one() {
    // An app: constant table name, tainted ids in another field
    let helper = "function replaceLinks(db, { table, ids }) { db.prepare(`DELETE FROM ${table} WHERE x = 1`).run(); }\n";
    assert!(one(&format!("{helper}app.post('/i', (req, res) => {{ replaceLinks(db, {{ table: 'docs', ids: req.body.ids }}); }});")).is_empty());
    assert_eq!(one(&format!("{helper}app.post('/i', (req, res) => {{ replaceLinks(db, {{ table: req.body.t, ids: 1 }}); }});")).len(), 1);
    // a variable holding an object literal
    assert!(one("app.get('/x', (req, res) => { const meta = { name: req.query.name, dir: '/srv' }; fs.readFileSync(path.join(meta.dir, 'a')); });").is_empty());
    assert_eq!(one("app.get('/x', (req, res) => { const meta = { name: req.query.name, dir: '/srv' }; fs.readFileSync(path.join(meta.dir, meta.name)); });").len(), 1);
    // a field written later
    assert_eq!(one("app.get('/x', (req, res) => { const o = { dir: '/srv' }; o.dir = req.query.d; fs.readFileSync(o.dir); });").len(), 1);
}

fn auth_of(src: &str) -> Vec<(Auth, Severity)> {
    let src = format!("{HEAD}{src}");
    let allocator = Allocator::default();
    let ret = Parser::new(
        &allocator,
        &src,
        source_type(SourceKind::Js, PackageType::CommonJs),
    )
    .with_options(parse_options())
    .parse();
    scan_program(&ret.program, &src)
        .findings
        .into_iter()
        .map(|f| (f.auth, f.severity))
        .collect()
}

#[test]
fn authentication_is_recognized_and_admin_only_lowers_severity() {
    assert_eq!(
        auth_of("app.get('/p', (req, res) => { exec('ping ' + req.query.h); });"),
        vec![(Auth::NoneDetected, Severity::Critical)]
    );
    assert_eq!(
        auth_of("app.get('/p', requireLogin, (req, res) => { exec('ping ' + req.query.h); });"),
        vec![(Auth::User, Severity::Critical)]
    );
    assert_eq!(
        auth_of(
            "app.post('/p', ensureFileIsPassed, (req, res) => { exec('ping ' + req.body.h); });"
        ),
        vec![(Auth::NoneDetected, Severity::Critical)]
    );
    assert_eq!(
        auth_of(
            "app.post('/p', userValidations.completeEmailLogin, (req, res) => { exec('ping ' + req.body.h); });"
        ),
        vec![(Auth::NoneDetected, Severity::Critical)],
        "a validator for a login operation is not authentication middleware"
    );
    assert_eq!(
        auth_of(
            "app.post('/p', authValidators.requireLogin, (req, res) => { exec('ping ' + req.body.h); });"
        ),
        vec![(Auth::User, Severity::Critical)],
        "an explicitly guard-shaped member stays authentication even under a validator namespace"
    );
    assert_eq!(
        auth_of(
            "router.use(passport.authenticate('jwt'));\nrouter.get('/p', (req, res) => { exec('ping ' + req.query.h); });"
        ),
        vec![(Auth::User, Severity::Critical)]
    );
    assert_eq!(
        auth_of("app.post('/p', isAdmin, (req, res) => { exec('ping ' + req.body.h); });"),
        vec![(Auth::Admin, Severity::High)]
    );
    assert_eq!(
        auth_of(
            "app.get('/p', (req, res) => { if (!req.user) { return res.sendStatus(401); } exec('ping ' + req.query.h); });"
        ),
        vec![(Auth::User, Severity::Critical)]
    );
    assert_eq!(
        auth_of(
            "fastify.post('/p', { onRequest: [fastify.authenticate] }, async req => { exec('ping ' + req.body.h); });"
        ),
        vec![(Auth::User, Severity::Critical)]
    );
    assert_eq!(
        auth_of(
            "defineRoute()({ useMiddlewares: ['withAuthentication'], fn: async (req, res) => { exec('ping ' + req.query.h); } });"
        ),
        vec![(Auth::User, Severity::Critical)]
    );
    assert_eq!(
        auth_of(
            "app.use(verify.databaseRelatedChallenges());\napp.use(security.updateAuthenticatedUsers());\n\
                 app.get('/p', (req, res) => { exec('ping ' + req.query.h); });"
        ),
        vec![(Auth::NoneDetected, Severity::Critical)]
    );
}

fn scan_jsx(src: &str) -> Vec<(VulnClass, Severity, String, &'static str)> {
    let allocator = Allocator::default();
    let ret = Parser::new(
        &allocator,
        src,
        source_type(SourceKind::Jsx, PackageType::Module),
    )
    .with_options(parse_options())
    .parse();
    assert!(!ret.fatal_error, "{:?}", ret.diagnostics);
    scan_program(&ret.program, src)
        .findings
        .into_iter()
        .map(|f| (f.class, f.severity, f.api, f.origin.kind))
        .collect()
}

#[test]
fn a_helper_that_returns_a_lookup_checks_its_argument() {
    let route = |helper: &str| {
        one(&format!(
            "{helper} app.get('/a', (req, res) => {{ const k = String(req.query.k); if (!kindOf(k)) return res.end(); fs.openSync(path.resolve(DIR, k), 'r'); }});"
        ))
        .len()
    };
    for returned in [
        "KINDS.find((e) => e.id === id)",
        "KINDS.find((e) => e.id === id) || null",
        "KINDS.find((e) => id === e.id) ?? undefined",
        "!!KINDS.find((e) => e.id === id)",
        "KINDS.some((e) => e.id === id)",
    ] {
        assert_eq!(
            route(&format!("function kindOf(id) {{ return {returned}; }}")),
            0,
            "{returned}"
        );
        assert_eq!(
            route(&format!("const kindOf = (id) => {returned};")),
            0,
            "{returned}"
        );
    }
    // Truthy whatever the list holds, another test than equality, or a list the caller gives.
    for returned in [
        "KINDS.find((e) => e.id === id) || DEFAULT",
        "KINDS.find((e) => e.id === id) || true",
        "!KINDS.find((e) => e.id === id)",
        "KINDS.find((e) => e.id !== id)",
        "KINDS.find((e) => id.startsWith(e.id))",
    ] {
        assert_eq!(
            route(&format!("function kindOf(id) {{ return {returned}; }}")),
            1,
            "{returned}"
        );
    }
    // A promise, or a generator, is truthy whatever the list holds.
    for helper in [
        "async function kindOf(id) { return KINDS.find((e) => e.id === id); }",
        "const kindOf = async (id) => KINDS.find((e) => e.id === id);",
        "const kindOf = async (id) => { return KINDS.some((e) => e.id === id); };",
        "function* kindOf(id) { return KINDS.find((e) => e.id === id); }",
    ] {
        assert_eq!(route(helper), 1, "{helper}");
    }
    assert_eq!(
        one("function kindOf(id, list) { return list.find((e) => e.id === id); } app.post('/a', (req, res) => { const k = String(req.body.k); if (!kindOf(k, req.body.list)) return res.end(); fs.openSync(path.resolve(DIR, k), 'r'); });").len(),
        1
    );
}

#[test]
fn responses_of_attacker_chosen_urls_are_attacker_data() {
    use VulnClass::*;
    let helper = "async function doFetch(url) { const r = await fetch(url); return r.json(); }\n";
    for found in [
        "app.get('/a', async (req, res) => { const r = await fetch(req.query.url); const d = await r.json(); fs.writeFileSync('/x/' + d.name, ''); });",
        "app.get('/b', async (req, res) => { const d = await doFetch(req.query.url); fs.writeFileSync('/x/' + d.name, ''); });",
        "app.get('/c', async (req, res) => { const { data } = await axios.get(req.query.url); fs.writeFileSync('/x/' + data.name, ''); });",
    ] {
        let got = one(&format!("{helper}{found}"));
        assert!(got.iter().any(|f| f.0 == PathTraversal), "{found}: {got:?}");
    }
    // A response from a URL whose start the code fixed is the API's, not the attacker's.
    for quiet in [
        "app.get('/d', async (req, res) => { const r = await fetch('https://api.github.com/x?q=' + req.query.q); exec((await r.json()).cmd); });",
        "app.get('/e', async (req, res) => { const d = await doFetch('https://api.example.com/x?q=' + req.query.q); exec(d.cmd); });",
    ] {
        let got = one(&format!("{helper}{quiet}"));
        assert!(
            !got.iter().any(|f| f.0 == CommandInjection),
            "{quiet}: {got:?}"
        );
    }
}

#[test]
fn url_attributes_of_elements_are_url_sinks() {
    use VulnClass::Xss;
    // A component prop into an anchor's href: medium (props), the start is the attacker's.
    let found = scan_jsx("function L({ url }) { return <a href={url}>x</a>; }");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!((found[0].0, found[0].1), (Xss, Severity::Medium));
    assert_eq!(found[0].2, "<a href>");
    let found = scan_jsx(
        "function Pdf(props) { const { href } = props.node.attrs; return <embed src={href} />; }",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    // Components wrapped in `memo`, `forwardRef` or `observer` take props too.
    for wrapped in [
        "const L = memo(({ url }) => <a href={url}>x</a>);",
        "const L = React.forwardRef(({ url }, ref) => <a ref={ref} href={url}>x</a>);",
        "const L = observer(function Link({ url }) { return <a href={url}>x</a>; });",
    ] {
        assert_eq!(scan_jsx(wrapped).len(), 1, "{wrapped}");
    }
    // A fixed start, an image, a component, a checked URL: none.
    for quiet in [
        "function L({ id }) { return <a href={'/u/' + id}>x</a>; }",
        "function I({ url }) { return <img src={url} />; }",
        "function L({ url }) { return <Link href={url}>x</Link>; }",
        "function L({ url }) { return <a href={sanitizeUrl(url)}>x</a>; }",
        "function sanitizeUrl(u) { return u; }\nfunction L({ url }) { return <a href={sanitizeUrl(url)}>x</a>; }",
    ] {
        assert!(scan_jsx(quiet).is_empty(), "{quiet}: {:?}", scan_jsx(quiet));
    }
    // DOM: a created anchor's href, set or assigned.
    let found =
        scan("const a = document.createElement('a'); a.href = location.hash.slice(1); a.click();");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].3, "dom");
    let found = scan(
        "const f = document.createElement('iframe'); f.setAttribute('src', location.hash.slice(1));",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        scan("const i = document.createElement('img'); i.src = location.hash.slice(1);").is_empty()
    );
    assert!(
        scan("const a = document.createElement('a'); a.href = '/p/' + location.hash.slice(1);")
            .is_empty()
    );
}

#[test]
fn dangerously_set_inner_html_with_props_or_request_data() {
    let found = scan_jsx(
        "export function Label({ label }) { return <span dangerouslySetInnerHTML={{ __html: label }} />; }",
    );
    assert_eq!(
        found,
        vec![(
            VulnClass::Xss,
            Severity::Medium,
            "dangerouslySetInnerHTML".to_owned(),
            "props"
        )]
    );
    // array elements of tainted props, through a markdown renderer
    let mapped = scan_jsx(
        "function Chat({ messages }) { return <div>{messages.map((m) => <p dangerouslySetInnerHTML={{ __html: renderMarkdown(m.text) }} />)}</div>; }",
    );
    assert_eq!(mapped.len(), 1, "{mapped:?}");
    assert!(scan_jsx("function A({ x }) { return <p dangerouslySetInnerHTML={{ __html: '<b>static</b>' }} title={x} />; }").is_empty());
}

#[test]
fn a_tainted_argument_list_is_argument_injection() {
    let found = one(
        "io.on('connection', (s) => { s.on('install', (url) => { spawn('git', ['clone', url, dir]); }); });",
    );
    assert_eq!(
        found,
        vec![(
            VulnClass::CommandInjection,
            Severity::Medium,
            "child_process.spawn".to_owned(),
            "socket"
        )]
    );
}

#[test]
fn dom_xss_sources_and_sinks() {
    let found = scan(
        "const q = new URLSearchParams(location.search); el.innerHTML = '<b>' + location.hash.slice(1) + '</b>';",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].3, "dom");
    assert_eq!(
        scan("document.write('<p>' + document.referrer + '</p>');").len(),
        1
    );
    assert_eq!(
        scan("window.location.href = location.hash.slice(1);").len(),
        1
    );
    // a fixed origin before the tainted part cannot become `javascript:`
    assert!(scan("location.href = '/search?q=' + location.hash.slice(1);").is_empty());
    assert_eq!(
        scan("setTimeout('render(' + location.hash + ')', 10);").len(),
        1
    );
    // `stream.write` is not `document.write`
    assert!(scan("stream.write(location.hash);").is_empty());
    // Values read out of the page's query: `URLSearchParams`, `url.searchParams.get()`.
    assert_eq!(
        scan("const p = new URLSearchParams(location.search); location.href = p.get('next');")
            .len(),
        1
    );
    assert_eq!(
            scan("const u = new URL(location.href); el.innerHTML = '<b>' + u.searchParams.get('q') + '</b>';")
                .len(),
            1
        );
    // A read keyed by attacker data out of a fixed table is the table's.
    assert!(scan("const ALLOWED = new Map([['a', '/a']]); location.href = ALLOWED.get(location.hash.slice(1)) || '/';").is_empty());
}

#[test]
fn a_request_value_built_into_an_html_response_is_reflected_xss() {
    let xss = |src: &str| -> Vec<(Severity, String)> {
        scan(src)
            .into_iter()
            .filter(|f| f.0 == VulnClass::Xss)
            .map(|f| (f.1, f.2))
            .collect()
    };
    // Markup in the text: a page for sure.
    assert_eq!(
        xss(
            "app.get('/hi', (req, res) => { res.send('<h1>Hello ' + req.query.name + '</h1>'); });"
        ),
        vec![(Severity::High, "res.send".to_owned())]
    );
    assert_eq!(
        xss("app.get('/hi', (req, res) => { res.send(`<p>${req.params.id} not found</p>`); });")
            .len(),
        1
    );
    // At the end of a chain of calls that return the response.
    assert_eq!(
        xss(
            "app.get('/hi', (req, res) => { res.status(404).send('<p>No ' + req.query.q + '</p>'); });"
        ),
        vec![(Severity::High, "res.send".to_owned())]
    );
    // Through a variable.
    assert_eq!(
            xss("app.get('/hi', (req, res) => { const page = '<div>' + req.query.q + '</div>'; res.send(page); });")
                .len(),
            1
        );
    // Express answers plain built text as HTML too: a weaker sign.
    assert_eq!(
        xss("app.get('/hi', (req, res) => { res.send('User ' + req.params.id + ' not found'); });"),
        vec![(Severity::Medium, "res.send".to_owned())]
    );
    // Node's raw response: only a body with markup is a page.
    assert_eq!(
            xss("http.createServer((req, res) => { const q = new URL(req.url, 'http://x').searchParams.get('q'); res.end('<b>' + q + '</b>'); });")
                .len(),
            1
        );
    assert!(xss("http.createServer((req, res) => { res.end('id=' + req.url); });").is_empty());
    // Escaped, a bare value, or an object answered as JSON: no page markup from the request.
    assert!(
            xss("app.get('/hi', (req, res) => { res.send('<h1>' + escapeHtml(req.query.name) + '</h1>'); });")
                .is_empty()
        );
    assert!(xss("app.get('/hi', (req, res) => { res.send(req.query.name); });").is_empty());
    assert!(
        xss("app.get('/hi', (req, res) => { res.send({ name: req.query.name }); });").is_empty()
    );
    // Another object's `send` is no response.
    assert!(
        xss("app.get('/hi', (req, res) => { socket.send('<b>' + req.query.q + '</b>'); });")
            .is_empty()
    );
}

#[test]
fn an_object_given_to_send_is_json_and_no_xss() {
    let xss = |body: &str| -> usize {
        scan(&format!("app.get('/x', (req, res) => {{ {body} }});"))
            .into_iter()
            .filter(|f| f.0 == VulnClass::Xss)
            .count()
    };
    // Answered as JSON, whatever text is built into it.
    assert_eq!(
        xss("res.status(404).send({ url: req.originalUrl + ' not found' });"),
        0
    );
    assert_eq!(xss("res.send({ html: `<b>${req.query.q}</b>` });"), 0);
    // The same text sent as a string is a page.
    assert_eq!(xss("res.send(req.originalUrl + ' not found');"), 1);
    // A type the response already has stays: under an HTML one the JSON text is a page.
    let object = "send({ q: '<b>' + req.query.q });";
    for typed in [
        "res.type('html').",
        "res.status(400).contentType('text/html').",
        "res.set('Content-Type', 'text/html'); res.",
        "res.setHeader('content-type', 'text/html; charset=utf-8'); res.",
        "res.header({ 'Content-Type': 'text/html' }); res.",
        "res.writeHead(200, { 'Content-Type': 'text/html' }); res.",
        "if (req.query.page) { res.type('html'); } res.",
        "res.type(settings.kind); res.",
        "res.set(settings.headers); res.",
    ] {
        assert_eq!(xss(&format!("{typed}{object}")), 1, "{typed}");
    }
    for typed in [
        "res.type('json').",
        "res.set('Cache-Control', 'no-store'); res.",
        "res.set({ 'X-Id': req.id }); res.",
        "res.writeHead(200, { 'Content-Type': 'application/json' }); res.",
    ] {
        assert_eq!(xss(&format!("{typed}{object}")), 0, "{typed}");
    }
}

#[test]
fn electron_sinks_and_bullmq_workers() {
    // A critical sink, capped: what the app's own renderer sends is hardening.
    assert_eq!(
        scan(
            "ipcMain.handle('run', (event, code) => { win.webContents.executeJavaScript(code); });"
        )[0]
        .1,
        Severity::Low
    );
    assert_eq!(
        scan("ipcMain.on('open', (event, p) => shell.openPath(p));").len(),
        1
    );
    let worker = one(
        "import { Worker } from 'bullmq';\nconst w = new Worker('convert', async (job) => { exec('convert ' + job.data.file); });",
    );
    assert_eq!(worker.len(), 1, "{worker:?}");
    assert_eq!(worker[0].3, "queue");
    // The browser's Web Worker is no queue.
    assert!(
        one(
            "const w = new Worker('convert', async (job) => { exec('convert ' + job.data.file); });"
        )
        .is_empty()
    );
}

#[test]
fn return_values_carry_parameter_taint() {
    let helper =
        "function clean(v) { return v.trim(); }\nfunction getDir(req) { return req.query.dir; }\n";
    assert_eq!(
        one(&format!(
            "{helper}app.get('/a', (req, res) => {{ exec('ls ' + clean(req.query.d)); }});"
        ))
        .len(),
        1
    );
    assert_eq!(
        one(&format!(
            "{helper}app.get('/a', (req, res) => {{ exec('ls ' + getDir(req)); }});"
        ))
        .len(),
        1
    );
    // a helper that returns a constant does not
    assert!(one("function fixed(v) { return 'x'; }\napp.get('/a', (req, res) => { exec('ls ' + fixed(req.query.d)); });").is_empty());
    // arrow helpers with expression bodies
    assert_eq!(one("const wrap = (v) => `\"${v}\"`;\napp.get('/a', (req, res) => { exec('ls ' + wrap(req.query.d)); });").len(), 1);
}

#[test]
fn deep_set_helpers_with_tainted_paths() {
    let found = scan(
        "const _ = require('lodash');\napp.post('/s', (req, res) => { _.set(settings, req.body.path, req.body.value); });",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, VulnClass::PrototypePollution);
    assert!(scan("const _ = require('lodash');\napp.post('/s', (req, res) => { _.set(settings, 'theme', req.body.value); });").is_empty());
    // Map.set is not a deep write
    assert!(scan("app.post('/s', (req, res) => { cache.set(req.body.k, 1); });").is_empty());
}

#[test]
fn inherited_plain_map_key_reaches_nested_write() {
    let code = "function collect(rows) {\n\
        const buckets = {};\n\
        for (const row of rows) {\n\
          if (!buckets[row.group]) buckets[row.group] = {};\n\
          buckets[row.group][row.field] = 1;\n\
        }\n\
      }";
    let found = scan(code);
    assert_eq!(
        found,
        vec![(
            VulnClass::PrototypePollution,
            Severity::Low,
            "buckets[key][property] =".to_owned(),
            "dynamic-key",
        )]
    );
    // The second key can be fixed: `__proto__` at the first lookup is enough.
    assert_eq!(
        scan(&code.replace("[row.field]", ".value"))
            .into_iter()
            .filter(|f| f.0 == VulnClass::PrototypePollution)
            .count(),
        1
    );
    assert_eq!(
        scan(&code.replace("[row.field]", "['value']"))
            .into_iter()
            .filter(|f| f.0 == VulnClass::PrototypePollution)
            .count(),
        1
    );
}

#[test]
fn inherited_map_detector_requires_plain_map_truthy_guard_and_matching_key() {
    let code = "function collect(rows) {\n\
        const buckets = {};\n\
        for (const row of rows) {\n\
          if (!buckets[row.group]) buckets[row.group] = {};\n\
          buckets[row.group][row.field] = 1;\n\
        }\n\
      }";
    for safe in [
        code.replace(
            "const buckets = {};",
            "const buckets = Object.create(null);",
        ),
        code.replace("!buckets[row.group]", "!Object.hasOwn(buckets, row.group)"),
        code.replace(
            "if (!buckets[row.group]) buckets[row.group] = {};",
            "buckets[row.group] = {};",
        ),
        code.replace(
            "buckets[row.group][row.field]",
            "buckets[row.other][row.field]",
        ),
        code.replace("row.group", "'trusted'"),
    ] {
        assert!(scan(&safe).is_empty(), "{safe}");
    }
}

#[test]
fn inherited_map_detector_handles_typed_nested_iteration() {
    let found = scan_ts(
        "function group(entries: { category: string; fields: Record<string, string> }[]) {\n\
           const grouped: Record<string, Record<string, string>> = {};\n\
           for (const entry of entries) {\n\
             for (const field in entry.fields) {\n\
               if (!grouped[entry.category]) { grouped[entry.category] = {}; }\n\
               grouped[entry.category][field] = entry.fields[field];\n\
             }\n\
           }\n\
         }",
    );
    assert_eq!(
        found,
        vec![(
            VulnClass::PrototypePollution,
            Severity::Low,
            "grouped[key][property] =".to_owned(),
            "dynamic-key",
        )]
    );
}

#[test]
fn inherited_map_detector_keeps_plain_object_branch() {
    let found = scan(
        "function collect(rows, useNullMap) {\n\
           let buckets = {};\n\
           if (useNullMap) buckets = Object.create(null);\n\
           for (const row of rows) {\n\
             if (!buckets[row.group]) buckets[row.group] = {};\n\
             buckets[row.group].value = 1;\n\
           }\n\
         }",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, VulnClass::PrototypePollution);
}

#[test]
fn instance_fields_carry_taint_between_methods_and_through_constructors() {
    let class = "class Executor {\n  constructor(config) { this.url = config.url; }\n  execute() { return axios.get(this.url); }\n}\n";
    let found = one(&format!(
        "{class}app.post('/run', async (req, res) => {{ const e = new Executor(req.body); await e.execute(); }});"
    ));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, VulnClass::Ssrf);
    // a constant field stays clean
    assert!(one("class E { constructor() { this.url = 'https://api.example.com'; } run() { return axios.get(this.url); } }").is_empty());
}

#[test]
fn rejecting_and_named_validators_clean_values() {
    // An upstream fix: a predicate that is true for bad input, then an exit
    let fixed = "app.get('/f', (req, res) => { const id = req.query.id; if (isPathTraversal(id)) { throw new Error('bad'); } fs.createReadStream(path.join(base, id)); });";
    assert!(one(fixed).is_empty());
    let vulnerable = "app.get('/f', (req, res) => { const id = req.query.id; fs.createReadStream(path.join(base, id)); });";
    assert_eq!(one(vulnerable).len(), 1);
    assert!(one("app.get('/f', (req, res) => { const p = req.query.p; if (p.includes('..')) return res.end(); fs.readFileSync(p); });").is_empty());
    assert!(one("app.get('/f', (req, res) => { const u = req.query.u; if (!isValidUUID(u)) return; exec('x ' + u); });").is_empty());
    // `isInvalid` is a rejecter, not a validator
    assert_eq!(one("app.get('/f', (req, res) => { const u = req.query.u; if (!isInvalidName(u)) return; exec('x ' + u); });").len(), 1);
}

#[test]
fn returned_objects_keep_their_fields_apart() {
    let helper = "function prepare(bin, args) { return { command: bin, args: args }; }\n";
    // The message goes into the argument list, not the program: argument injection at most.
    let found = one(&format!(
        "{helper}app.post('/a', (req, res) => {{ const launch = prepare('runner', ['exec', req.body.message]); spawn(launch.command, launch.args); }});"
    ));
    assert_eq!(
        found,
        vec![(
            VulnClass::CommandInjection,
            Severity::Medium,
            "child_process.spawn".to_owned(),
            "http"
        )]
    );
    // The program itself from the request is the real thing.
    let found = one(&format!(
        "{helper}app.post('/a', (req, res) => {{ const {{ command, args }} = prepare(req.body.bin, []); spawn(command, args); }});"
    ));
    assert_eq!(
        found,
        vec![(
            VulnClass::CommandInjection,
            Severity::High,
            "child_process.spawn".to_owned(),
            "http"
        )]
    );
    // An object returned behind a condition keeps its fields apart too; so does an object a
    // call returns straight into another call (an app's image cache).
    let helpers = "function locate(src, place) { const name = createHash('sha256').update(String(src)).digest('hex'); return place ? { url: src, path: path.join(place.data, name) } : null; }\n\
                       function keep(image) { fs.readFileSync(image.path); }\n\
                       function respond(src, place) { const image = locate(src, place); if (image) { keep(image); } }\n\
                       const placeOf = (tab) => ({ note: lookup(tab), data: DATA });\n";
    assert!(
            one(&format!(
                "{helpers}app.get('/i', (req, res) => {{ respond(req.query.src, placeOf(req.query.tab)); }});"
            ))
            .is_empty()
        );
    let found = one(&format!(
        "{helpers}app.get('/i', (req, res) => {{ respond('x', {{ data: req.query.dir }}); }});"
    ));
    assert_eq!(
        found.iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![VulnClass::PathTraversal],
        "{found:?}"
    );
}

#[test]
fn allowlist_strips_clean_but_partial_replacements_do_not() {
    assert!(one("app.post('/s', (req, res) => { const id = String(req.body.id).replace(/[^a-z0-9_-]/gi, ''); fs.writeFileSync(path.join(dir, id + '.md'), x); });").is_empty());
    // removing `../` once is bypassable (`....//`): still a finding
    assert_eq!(one("app.post('/s', (req, res) => { const id = req.body.id.replace(/\\.\\.\\//g, ''); fs.writeFileSync(path.join(dir, id), x); });").len(), 1);
    // not global: only the first bad character goes
    assert_eq!(one("app.post('/s', (req, res) => { const id = req.body.id.replace(/[^a-z]/, ''); fs.writeFileSync(path.join(dir, id), x); });").len(), 1);
}

#[test]
fn library_deep_sets_are_medium() {
    let found = scan(
        "const _ = require('lodash');\napp.post('/s', (req, res) => { _.set(settings, req.body.path, 1); });",
    );
    assert_eq!(found[0].1, Severity::Medium);
}

#[test]
fn dev_server_middleware_and_mcp_tool_arguments_are_sources() {
    let dev = one(
        "export default { plugins: [{ configureServer(server) { server.middlewares.use((req, res, next) => { res.end(fs.readFileSync(path.join(root, req.url))); }); } }] };",
    );
    assert_eq!(
        dev,
        vec![(
            VulnClass::PathTraversal,
            Severity::High,
            "fs.readFileSync".to_owned(),
            "dev-server"
        )]
    );
    let mcp = one(
        "server.tool('run', 'Run a command', { cmd: z.string() }, async ({ cmd }) => { exec(cmd); });",
    );
    assert_eq!(
        mcp,
        vec![(
            VulnClass::CommandInjection,
            Severity::Critical,
            "child_process.exec".to_owned(),
            "mcp"
        )]
    );
    let low_level = one(
        "server.setRequestHandler(CallToolRequestSchema, async (request) => { const { path } = request.params.arguments; return fs.readFileSync(path); });",
    );
    assert_eq!(low_level.len(), 1, "{low_level:?}");
    let fastmcp = one(
        "server.addTool({ name: 'read', execute: async (args) => fs.readFileSync(args.file) });",
    );
    assert_eq!(fastmcp.len(), 1, "{fastmcp:?}");
    // A helper with a conventionally named `request` parameter takes the kind its callers
    // here pass it: an MCP request, not an HTTP one.
    let helper = one(
        "async function handleToolCall(request) { return fs.readFileSync(request.params.arguments.path); }\n\
             server.setRequestHandler(CallToolRequestSchema, async (request) => handleToolCall(request));",
    );
    assert!(!helper.is_empty(), "{helper:?}");
    assert!(helper.iter().all(|f| f.3 == "mcp"), "{helper:?}");
    let http = one(
        "function getFile(request) { return fs.readFileSync(request.query.path); }\n\
             app.get('/f', (req, res) => res.send(getFile(req)));",
    );
    assert!(http.iter().any(|f| f.3 == "http"), "{http:?}");
}

#[test]
fn a_local_escaper_makes_values_safe_for_its_class_only() {
    let classes = |body: &str| -> Vec<VulnClass> { one(body).into_iter().map(|f| f.0).collect() };
    let helper = "function escapeHtml(s) { return String(s).replace(/</g, '&lt;'); }\n";
    assert!(
            classes(&format!(
                "{helper}app.get('/p', (req, res) => {{ document.body.innerHTML = '<b>' + escapeHtml(req.query.n); }});"
            ))
            .is_empty()
        );
    // Escaped for HTML is not escaped for a shell.
    assert_eq!(
        classes(&format!(
            "{helper}app.get('/p', (req, res) => {{ exec('echo ' + escapeHtml(req.query.n)); }});"
        )),
        vec![VulnClass::CommandInjection]
    );
    // A helper that is no escaper still passes the value on.
    assert_eq!(
        classes(
            "function bold(s) { return '<b>' + s; }\n\
                 app.get('/p', (req, res) => { document.body.innerHTML = bold(req.query.n); });"
        ),
        vec![VulnClass::Xss]
    );
}

#[test]
fn mcp_stdio_transports_run_programs() {
    let found = scan(
        "import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';\n\
             app.post('/servers', (req, res) => {\n\
               const { command, args } = req.body;\n\
               const transport = new StdioClientTransport({ command, args });\n\
             });",
    );
    assert_eq!(
        found.iter().map(|f| (f.0, f.1)).collect::<Vec<_>>(),
        vec![(VulnClass::CommandInjection, Severity::Critical)],
        "{found:?}"
    );
    assert!(
            scan(
                "import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';\n\
                 const transport = new StdioClientTransport({ command: 'node', args: ['server.js'] });"
            )
            .is_empty()
        );
}

#[test]
fn json_stringify_passes_strings_on_and_strings_are_no_operator_objects() {
    assert_eq!(
        one("app.get('/p', (req, res) => { exec('notify ' + JSON.stringify(req.query.msg)); });")
            .len(),
        1
    );
    // A string cannot carry `{ \"$ne\": null }`.
    assert!(
            one("app.post('/l', async (req, res) => { await User.findOne({ email: String(req.body.email) }); });")
                .is_empty()
        );
    // JSON.parse can.
    assert_eq!(
            one("app.post('/l', async (req, res) => { await User.findOne({ email: JSON.parse(req.body.q) }); });")
                .iter()
                .map(|f| f.0)
                .collect::<Vec<_>>(),
            vec![VulnClass::NosqlInjection]
        );
}

#[test]
fn multipart_parser_events_carry_request_data() {
    let found = one("app.post('/up', (req, res) => {\n\
               const bb = busboy({ headers: req.headers });\n\
               bb.on('file', (name, stream, info) => {\n\
                 stream.pipe(fs.createWriteStream(path.join(dir, info.filename)));\n\
               });\n\
               req.pipe(bb);\n\
             });");
    assert_eq!(
        found.iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![VulnClass::PathTraversal],
        "{found:?}"
    );
    // The temporary path is the parser's.
    assert!(
        one("app.post('/up', (req, res) => {\n\
                   const form = new multiparty.Form();\n\
                   form.on('file', (name, file) => { fs.remove(file.path); });\n\
                 });")
        .is_empty()
    );
}

#[test]
fn parameter_summaries_follow_the_field_that_reaches_the_sink() {
    // A function that hands its whole parameter on keeps the field the helper needs: through
    // a plain call, and through `new this(basic)` in a static factory.
    let chain = "function use(o) { exec('cmd ' + o.cmd); }\nfunction make(o) { use(o); }\n\
                     class F { constructor(basic) { this.cfg = basic.cfg; } run() { exec(this.cfg.cmd); } static create(basic) { return new this(basic); } }\n";
    for quiet in [
        "app.get('/p', (req, res) => { make({ name: req.query.n, cmd: 'ls' }); });",
        "app.get('/p', (req, res) => { F.create({ name: req.query.n, cfg: CONFIG }); });",
    ] {
        assert!(one(&format!("{chain}{quiet}")).is_empty(), "{quiet}");
    }
    for found in [
        "app.get('/p', (req, res) => { make({ name: 'a', cmd: req.query.c }); });",
        "app.get('/p', (req, res) => { F.create({ name: 'a', cfg: req.body }); });",
    ] {
        assert_eq!(one(&format!("{chain}{found}")).len(), 1, "{found}");
    }
    // A field the function overwrote before handing the object on is no longer the
    // caller's: a constant, or what another parameter held.
    let count = "function count(p) { coll.find({ type: p.type }); }\n";
    for quiet in [
        "function create(p) { p.type = 'note'; count(p); }",
        "function create(p, cfg) { p['type'] = cfg.kind; count(p); }",
    ] {
        let found = one(&format!(
            "{count}{quiet}\napp.post('/p', (req, res) => {{ create(req.body, CONFIG); }});"
        ));
        assert!(found.is_empty(), "{quiet}: {found:?}");
    }
    let found = one(&format!(
        "{count}function create(p) {{ p.other = 1; count(p); }}\napp.post('/p', (req, res) => {{ create(req.body); }});"
    ));
    assert_eq!(found.len(), 1, "{found:?}");
    // SQL a helper builds from several fields of its parameter: each field is followed, so
    // the one the caller did not overwrite still reaches the query.
    let build = "function build(o) { return { q: `SELECT IF(${o.a}, ${o.b}, ${o.c}) FROM t` }; }\n\
                     function run(o) { const { q } = build(o); db.query(q); }\n";
    assert!(
            one(&format!(
                "{build}app.get('/r', (req, res) => {{ const p = req.query; p.a = 1; p.b = 2; p.c = 3; run(p); }});"
            ))
            .is_empty()
        );
    let found = one(&format!(
        "{build}app.get('/r', (req, res) => {{ const p = req.query; p.a = 1; p.b = 2; run(p); }});"
    ));
    assert_eq!(
        found.iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![VulnClass::SqlInjection],
        "{found:?}"
    );
    let helper = "function run(opts) { exec('cmd ' + opts.cmd); }\n";
    assert!(
        one(&format!(
            "{helper}app.get('/p', (req, res) => {{ run({{ cmd: 'ls', user: req.query.u }}); }});"
        ))
        .is_empty()
    );
    assert_eq!(
        one(&format!(
            "{helper}app.get('/p', (req, res) => {{ run({{ cmd: req.query.c, user: 'x' }}); }});"
        ))
        .len(),
        1
    );
    // An upload's temporary path is the server's; its original name is the client's.
    let helpers = "function discard(file) { fs.unlink(file.path, () => {}); }\n\
                       function keep(file) { fs.writeFileSync(path.join(dir, file.originalname), x); }\n";
    assert!(
        one(&format!(
            "{helpers}app.post('/u', upload.single('f'), (req, res) => {{ discard(req.file); }});"
        ))
        .is_empty()
    );
    assert_eq!(
        one(&format!(
            "{helpers}app.post('/u', upload.single('f'), (req, res) => {{ keep(req.file); }});"
        ))
        .iter()
        .map(|f| f.0)
        .collect::<Vec<_>>(),
        vec![VulnClass::PathTraversal]
    );
}

#[test]
fn auth_checks_on_what_an_auth_call_returned() {
    assert_eq!(
        auth_of(
            "app.post('/p', (req, res) => { const token = req.headers.authorization;\n\
                 const user = token ? verifyToken(token) : null;\n\
                 if (!user) return res.status(401).end();\n\
                 exec('ping ' + req.body.h); });"
        ),
        vec![(Auth::User, Severity::Critical)]
    );
    assert_eq!(
        auth_of(
            "app.post('/p', async (req, res) => { const session = await getServerSession(opts);\n\
                 if (!session) { return res.status(401).end(); }\n\
                 exec('ping ' + req.body.h); });"
        ),
        vec![(Auth::User, Severity::Critical)]
    );
    assert_eq!(
        auth_of(
            "app.post('/p', (req, res) => { if (!isAdmin(req)) return res.sendStatus(403);\n\
                 exec('ping ' + req.body.h); });"
        ),
        vec![(Auth::Admin, Severity::High)]
    );
    // A value from any other call proves nothing.
    assert_eq!(
        auth_of(
            "app.post('/p', (req, res) => { const item = lookup(req.body.id);\n\
                 if (!item) return res.status(404).end();\n\
                 exec('ping ' + req.body.h); });"
        ),
        vec![(Auth::NoneDetected, Severity::Critical)]
    );
}

#[test]
fn void_helpers_that_throw_validate_their_arguments() {
    let helper = "function assertSafeName(name) {\n\
                        if (!/^[\\w.-]+$/.test(name)) { throw new Error('bad name'); }\n\
                      }\n";
    assert!(
        one(&format!(
            "{helper}app.get('/f', (req, res) => {{ const name = req.query.name;\n\
                 assertSafeName(name);\n\
                 fs.readFile(path.join(dir, name), () => {{}}); }});"
        ))
        .is_empty()
    );
    // A predicate that returns its verdict validates nothing when the result is ignored.
    let predicate = "function looksFine(name) {\n\
                           if (!/^[\\w.-]+$/.test(name)) { return false; }\n\
                           return true;\n\
                         }\n";
    assert_eq!(
        one(&format!(
            "{predicate}app.get('/f', (req, res) => {{ const name = req.query.name;\n\
                 looksFine(name);\n\
                 fs.readFile(path.join(dir, name), () => {{}}); }});"
        ))
        .len(),
        1
    );
}

#[test]
fn guards_hold_only_where_they_were_checked() {
    let count = |body: &str| one(body).len();
    // A check on the whole request says nothing about its query.
    assert_eq!(
        count(
            "app.get('/p', (req, res) => { if (!hasValidSession(req)) return; exec('ls ' + req.query.d); });"
        ),
        1
    );
    // A validated path written again with other input is tainted again.
    assert_eq!(
        count(
            "app.post('/p', (req, res) => { const job = {}; job.name = req.query.a;\n\
                   if (!isValidName(job.name)) return;\n\
                   job.name = req.body.b; exec('x ' + job.name); });"
        ),
        1
    );
    // A callback parameter does not inherit the outer variable's facts.
    assert_eq!(
        count(
            "app.post('/p', (req, res) => { const data = req.body;\n\
                   if (!isValidCmd(data.cmd)) return;\n\
                   req.body.list.forEach((data) => exec(data.cmd)); });"
        ),
        1
    );
    // A check inside a loop does not hold after it (the loop may have broken out).
    assert_eq!(
        count(
            "app.get('/p', (req, res) => { const name = req.query.name;\n\
                   while (more()) { if (!isValidName(name)) break; step(); }\n\
                   exec('x ' + name); });"
        ),
        1
    );
    // Nor in another switch case.
    assert_eq!(
        count(
            "app.get('/p', (req, res) => { const name = req.query.name;\n\
                   switch (req.query.mode) { case 'a': if (!isValidName(name)) return; break;\n\
                   case 'b': exec('x ' + name); break; } });"
        ),
        1
    );
    // A throwing check in a try holds after it only when the catch block leaves.
    assert_eq!(
        count(
            "app.get('/p', (req, res) => { const name = req.query.name;\n\
                   try { assertValidName(name); } catch (e) { log(e); }\n\
                   exec('x ' + name); });"
        ),
        1
    );
    assert_eq!(
        count(
            "app.get('/p', (req, res) => { const name = req.query.name;\n\
                   try { assertValidName(name); } catch (e) { return res.sendStatus(400); }\n\
                   exec('x ' + name); });"
        ),
        0
    );
    // A typeof fact learned in a branch that does not leave holds only inside it.
    assert_eq!(
        count(
            "app.post('/p', async (req, res) => { const user = req.body.user;\n\
                   if (typeof user === 'string') { log(user); }\n\
                   await User.findOne({ name: user }); });"
        ),
        1
    );
    // The else branch starts from before the if, not from the then branch.
    assert_eq!(
        count(
            "app.get('/p', async (req, res) => { let url = req.query.u;\n\
                   if (req.query.a) { url = 'https://api.example.com/' + url; }\n\
                   else { await axios.get(url); } });"
        ),
        1
    );
}

#[test]
fn checks_make_values_safe_for_their_classes_only() {
    let classes = |body: &str| -> Vec<VulnClass> { one(body).into_iter().map(|f| f.0).collect() };
    // A valid URL can point anywhere.
    assert_eq!(
        classes(
            "app.get('/p', async (req, res) => { const url = req.query.u;\n\
                     if (!validator.isURL(url)) return; await axios.get(url); });"
        ),
        vec![VulnClass::Ssrf]
    );
    // No `..` means no traversal, not no shell metacharacters.
    let dots = "app.get('/p', (req, res) => { const p = req.query.p;\n\
                    if (p.includes('..')) return;\n";
    assert!(classes(&format!("{dots}fs.readFileSync(path.join(dir, p)); }});")).is_empty());
    assert_eq!(
        classes(&format!("{dots}exec('cat ' + p); }});")),
        vec![VulnClass::CommandInjection]
    );
    // A base name is a safe file name, not a safe shell word.
    assert!(
            classes("app.get('/p', (req, res) => { fs.readFile(path.join(dir, path.basename(req.query.f)), () => {}); });")
                .is_empty()
        );
    assert_eq!(
        classes("app.get('/p', (req, res) => { exec('cat ' + path.basename(req.query.f)); });"),
        vec![VulnClass::CommandInjection]
    );
    // encodeURIComponent leaves quotes alone.
    assert_eq!(
        classes(
            "app.get('/p', (req, res) => { db.query(\"SELECT * FROM t WHERE n = '\" + encodeURIComponent(req.query.n) + \"'\"); });"
        ),
        vec![VulnClass::SqlInjection]
    );
    // `^[\w./-]+$` admits `../`: safe for a shell, not as a path.
    let file = "app.get('/p', (req, res) => { const f = req.query.f;\n\
                    if (!/^[\\w./-]+$/.test(f)) return;\n";
    assert!(classes(&format!("{file}exec('cat ' + f); }});")).is_empty());
    assert_eq!(
        classes(&format!("{file}fs.readFileSync(f); }});")),
        vec![VulnClass::PathTraversal]
    );
    // An unanchored regex is no allowlist; in its matching branch it is no check at all.
    assert_eq!(
        classes(
            "app.get('/p', (req, res) => { const c = req.query.c;\n\
                     if (!/^ls/.test(c)) return; exec(c); });"
        ),
        vec![VulnClass::CommandInjection]
    );
    assert_eq!(
        classes(
            "app.get('/p', (req, res) => { const p = req.query.p;\n\
                     if (/\\.\\./.test(p)) { fs.readFileSync(p); } });"
        ),
        vec![VulnClass::PathTraversal]
    );
    // A scheme is not a host.
    assert_eq!(
        classes(
            "app.get('/p', async (req, res) => { const url = req.query.u;\n\
                     if (!url.startsWith('http')) return; await axios.get(url); });"
        ),
        vec![VulnClass::Ssrf]
    );
    assert!(
            classes("app.get('/p', async (req, res) => { const url = req.query.u;\n\
                     if (!url.startsWith('https://api.example.com/')) return; await axios.get(url); });")
                .is_empty()
        );
    // A negated name is no validator.
    assert_eq!(
        classes(
            "app.get('/p', (req, res) => { const c = req.query.c;\n\
                     if (isNotAllowed(c)) { exec(c); } });"
        ),
        vec![VulnClass::CommandInjection]
    );
}

#[test]
fn common_safe_shapes_are_not_reported() {
    let count = |body: &str| one(body).len();
    // A cache key or a query string is no SQL; a statement is.
    assert_eq!(
        count(
            "app.get('/p', async (req, res) => { await redis.get(`rate-limit:${req.ip}:${req.query.k}`); });"
        ),
        0
    );
    assert_eq!(
        count(
            "app.get('/p', async (req, res) => { await upstream.get(`/products?limit=${req.query.n}`); });"
        ),
        0
    );
    assert_eq!(
        count(
            "app.get('/p', (req, res) => { db.get(`SELECT * FROM t WHERE id = ${req.query.id}`); });"
        ),
        1
    );
    assert_eq!(
        count(
            "app.get('/p', (req, res) => { db.all('SELECT * FROM t' + ' WHERE n = ' + req.query.n); });"
        ),
        1
    );
    // A method of another object is not a same-named function of this file.
    assert_eq!(
        count(
            "class SnapshotStore { read(id) { return fs.readFileSync('/snap/' + id); } }\n\
                   app.get('/p', (req, res) => { res.json(this.cache.read(req.params.id)); });"
        ),
        0
    );
    assert_eq!(
        count(
            "class SnapshotStore { read(id) { return fs.readFileSync('/snap/' + id); } }\n\
                   const store = new SnapshotStore();\n\
                   app.get('/p', (req, res) => { res.json(store.read(req.params.id)); });"
        ),
        1
    );
    // Literal comparisons and ORM filters cannot carry operator objects from JSON.
    assert_eq!(
        count(
            "app.post('/l', async (req, res) => { await User.findOne({ email: { $eq: req.body.email } }); });"
        ),
        0
    );
    assert_eq!(
        count(
            "app.post('/l', async (req, res) => { await repo.findOne({ where: { email: req.body.email } }); });"
        ),
        0
    );
    // jQuery and Mongoose callbacks are no request handlers.
    assert_eq!(
        count("$.get('/api/x', function (data, status) { exec('x ' + data.cmd); });"),
        0
    );
    assert_eq!(
        count(
            "schema.post('findOneAndDelete', function (doc, next) { fs.unlinkSync(doc.path); });"
        ),
        0
    );
}

#[test]
fn nest_parameters_follow_their_decorators_and_pipes() {
    let src = |param: &str| {
        format!(
            "@Controller('items')\nexport class ItemsController {{\n\
                 @Get(':id') find({param}) {{ return this.db.query('SELECT * FROM items WHERE id = ' + id); }}\n}}\n"
        )
    };
    let found = |param: &str| scan(&src(param)).len();
    assert_eq!(found("@Param('id') id"), 1);
    assert_eq!(found("@Query('id', ParseIntPipe) id"), 0);
    assert_eq!(found("@Query('id', new ParseIntPipe()) id"), 0);
    // A route parameter is a string: no operator object.
    let nosql = scan(
        "@Controller('items')\nexport class ItemsController {\n\
             @Get(':id') find(@Param('id') id) { return this.model.findOne({ _id: id }); }\n}\n",
    );
    let mut classes = nosql.iter().map(|found| found.0);
    assert!(
        classes.all(|class| class != VulnClass::NosqlInjection),
        "{nosql:?}"
    );
}

#[test]
fn a_record_is_looked_up_by_an_id_alone_and_by_nobody_who_asks_whose_it_is() {
    let lookups = |body: &str| {
        let source = format!("app.get('/n/:id', async (req, res) => {{ {body} }});");
        let found = scan(&source);
        found
            .iter()
            .filter(|found| found.0 == VulnClass::BrokenAccessControl)
            .count()
    };
    for one in [
        "res.json(await Note.findById(req.params.id));",
        "res.json(await Note.findOne({ _id: req.params.id }));",
        "res.json(await prisma.note.findUnique({ where: { id: Number(req.params.id) } }));",
        "res.json(await db.select().from(notes).where(eq(notes.id, req.params.id)));",
        "await knex('notes').where('id', req.params.id).del();",
        "await prisma.note.delete({ where: { id: req.params.id } });",
        "const id = Number(req.params.id); res.json(await Note.findById(id));",
        "const id = Number(req.params.id); res.json(await prisma.note.findUnique({ where: { id } }));",
        "const id = parseInt(req.params.id, 10); if (isNaN(id)) return res.sendStatus(400); res.json(await prisma.note.findUnique({ where: { id } }));",
        "const { id } = req.params; if (!isValidObjectId(id)) return res.sendStatus(400); res.json(await Note.findById(id));",
        "if (!isUUID(req.params.id)) return res.sendStatus(400); res.json(await Note.findById(req.params.id));",
        "res.json(await notes.findOne({ _id: new ObjectId(req.params.id) }));",
    ] {
        assert_eq!(lookups(one), 1, "{one}");
    }
    for none in [
        "res.json(await Note.findOne({ _id: req.params.id, user: req.user.id }));",
        "const note = await Note.findById(req.params.id); if (note.userId !== req.user.id) return res.sendStatus(404); res.json(note);",
        "res.json(await Note.findOne({ slug: req.params.id }));",
        "res.json(await Note.findOne({ ...filter, _id: req.params.id }));",
        "const id = Number(process.env.FIRST); res.json(await Note.findById(id));",
    ] {
        assert_eq!(lookups(none), 0, "{none}");
    }
}

#[test]
fn meteor_check_patterns_decide_scalars() {
    let method = |pattern: &str| {
        one(&format!(
            "Meteor.methods({{ find(q) {{ check(q, {pattern}); return Tasks.find(q); }} }});"
        ))
        .len()
    };
    assert_eq!(method("Object"), 1);
    assert_eq!(method("Match.Any"), 1);
    assert_eq!(method("Match.Optional(Object)"), 1);
    assert_eq!(method("{ id: Object }"), 1);
    assert_eq!(method("String"), 0);
    assert_eq!(method("[String]"), 0);
    assert_eq!(
        method("{ boardId: String, drag: Match.Optional(Boolean) }"),
        0
    );
    assert_eq!(method("targetShape"), 0);
}

#[test]
fn method_sinks_skip_objects_that_hold_no_html() {
    assert!(
        one(
            "app.get('/p', (req, res) => { const out = new URLSearchParams(); \
                 out.append('q', '<b>' + req.query.n); res.json(out.toString()); });"
        )
        .is_empty()
    );
    assert_eq!(
        one("app.get('/p', (req, res) => { const out = $('#list'); \
                 out.append('<b>' + req.query.n); });")
        .len(),
        1
    );
}

#[test]
fn return_summaries_keep_what_the_helper_did() {
    // The helper puts a fixed base before the value: no attacker-chosen host.
    assert!(
        one(
            "function apiUrl(p) { return 'https://api.example.com/items/' + p; }\n\
                 app.get('/p', async (req, res) => { await axios.get(apiUrl(req.query.id)); });"
        )
        .is_empty()
    );
    // The helper builds SQL text around the value.
    let sql = one("function byTable(t) { return 'SELECT * FROM ' + t; }\n\
             app.get('/p', (req, res) => { db.query(byTable(req.query.t)); });");
    assert_eq!(
        sql.iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![VulnClass::SqlInjection],
        "{sql:?}"
    );
    // A plain pass-through helper changes nothing.
    assert_eq!(
        one("function id(u) { return u; }\n\
                 app.get('/p', async (req, res) => { await axios.get(id(req.query.u)); });")
        .len(),
        1
    );
}

#[test]
fn deep_nesting_is_capped_not_overflowed() {
    let deep = format!("x = {}1{};", "f(".repeat(2000), ")".repeat(2000));
    let deep_arr = format!("x = {}1{};", "[".repeat(2000), "]".repeat(2000));
    for src in [deep, deep_arr] {
        // The parser needs its bounded stack (never a default thread); the walker's own
        // recursion is capped.
        let stack = crate::process::parser_stack_bound(src.as_bytes());
        // A file is never walked on less than a worker has.
        let stack = stack.max(crate::process::WORKER_STACK_BYTES);
        let truncated = std::thread::Builder::new()
            .stack_size(stack)
            .spawn(move || {
                let allocator = Allocator::default();
                let ret = Parser::new(
                    &allocator,
                    &src,
                    source_type(SourceKind::Js, PackageType::CommonJs),
                )
                .with_options(parse_options())
                .parse();
                let result = scan_program(&ret.program, &src);
                assert!(result.findings.is_empty());
                result.truncated
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(truncated);
    }
}

#[test]
fn long_addition_chain_scans_early_taint_without_truncation() {
    // Generated JavaScript often builds a long string with `+`. The first operand must
    // still reach the sink even when more than MAX_DEPTH additions follow it.
    let src = format!(
        "{HEAD}app.get('/p', (req, res) => {{ exec(req.query.host{}); }});",
        " + 'x'".repeat(450)
    );
    let allocator = Allocator::default();
    let ret = Parser::new(
        &allocator,
        &src,
        source_type(SourceKind::Js, PackageType::CommonJs),
    )
    .with_options(parse_options())
    .parse();
    assert!(!ret.fatal_error, "{:?}", ret.diagnostics);
    let result = scan_program(&ret.program, &src);
    assert!(!result.truncated);
    assert_eq!(result.findings.len(), 1, "{:?}", result.findings);
    assert_eq!(result.findings[0].class, VulnClass::CommandInjection);
}

/// The XXE findings of `src`: (severity, sink api).
fn xxe(src: &str) -> Vec<(Severity, String)> {
    scan(src)
        .into_iter()
        .filter(|(class, ..)| *class == VulnClass::Xxe)
        .map(|(_, severity, api, _)| (severity, api))
        .collect()
}

#[test]
fn xml_parsed_with_entity_substitution_is_xxe() {
    let found = xxe(r"
        const libxmljs = require('libxmljs2');
        app.post('/import', (req, res) => {
            const doc = libxmljs.parseXml(req.body, { noent: true });
            res.send(doc.root().text());
        });
        app.get('/render', (req, res) => {
            res.send(libxmljs.parseXmlString(req.query.doc, { noent: true, nonet: true }).toString());
        });
    ");
    assert_eq!(
        found,
        vec![
            (Severity::High, "libxmljs.parseXml".to_owned()),
            (Severity::High, "libxmljs.parseXmlString".to_owned()),
        ]
    );
    // The original binding, imported as an ES module.
    let found = xxe(r"
        import { parseXml } from 'libxmljs';
        app.post('/x', (req, res) => { parseXml(req.body.xml, { noent: 1 }); res.end(); });
    ");
    assert_eq!(
        found,
        vec![(Severity::High, "libxmljs.parseXml".to_owned())]
    );
}

#[test]
fn xml_that_cannot_resolve_external_entities_is_no_xxe() {
    // libxml2 leaves external entities unresolved unless asked to substitute them.
    assert!(xxe(r"
        const libxmljs = require('libxmljs2');
        app.post('/a', (req, res) => { libxmljs.parseXml(req.body); res.end(); });
        app.post('/b', (req, res) => { libxmljs.parseXml(req.body, { noent: false }); res.end(); });
        app.post('/c', (req, res) => { libxmljs.parseXmlString(req.body, { nonet: true }); res.end(); });
    ")
    .is_empty());
    // Parsers that never resolve external entities.
    assert!(
        xxe(r"
        const xml2js = require('xml2js');
        const { XMLParser } = require('fast-xml-parser');
        const { DOMParser } = require('@xmldom/xmldom');
        app.post('/d', (req, res) => {
            xml2js.parseString(req.body, () => {});
            new XMLParser().parse(req.body);
            new DOMParser().parseFromString(req.body, 'text/xml');
            res.end();
        });
    ")
        .is_empty()
    );
    // A fixed document is not the attacker's.
    assert!(
        xxe(r"
        const libxmljs = require('libxmljs2');
        app.get('/e', (req, res) => { libxmljs.parseXml('<a/>', { noent: true }); res.end(); });
    ")
        .is_empty()
    );
}

#[test]
fn a_rejected_document_type_declaration_clears_xxe() {
    assert!(
        xxe(r"
        const libxmljs = require('libxmljs2');
        app.post('/a', (req, res) => {
            if (/<!DOCTYPE/i.test(req.body)) return res.status(400).end();
            libxmljs.parseXml(req.body, { noent: true });
            res.end();
        });
        app.post('/b', (req, res) => {
            if (req.body.includes('<!ENTITY')) return res.status(400).end();
            libxmljs.parseXml(req.body, { noent: true });
            res.end();
        });
    ")
        .is_empty()
    );
    // A check of the whole body says nothing of a field inside it.
    assert_eq!(
        xxe(r"
        const libxmljs = require('libxmljs2');
        app.post('/m', (req, res) => {
            if (/<!DOCTYPE/.test(req.body)) return res.status(400).end();
            libxmljs.parseXml(req.body.xml, { noent: true });
            res.end();
        });
    ")
        .len(),
        1
    );
    // A check for something else leaves it.
    assert_eq!(
        xxe(r"
        const libxmljs = require('libxmljs2');
        app.post('/c', (req, res) => {
            if (req.body.includes('..')) return res.status(400).end();
            libxmljs.parseXml(req.body, { noent: true });
            res.end();
        });
    ")
        .len(),
        1
    );
}

/// The findings of `class` in `src`: (severity, sink api).
fn of_class(src: &str, class: VulnClass) -> Vec<(Severity, String)> {
    scan(src)
        .into_iter()
        .filter(|(c, ..)| *c == class)
        .map(|(_, severity, api, _)| (severity, api))
        .collect()
}

#[test]
fn a_redirect_to_a_target_the_request_starts_is_an_open_redirect() {
    let found = of_class(
        r"
        app.get('/login/done', (req, res) => { res.redirect(req.query.next); });
        app.get('/go', (req, res) => { res.redirect(302, req.query.url); });
        app.get('/to', (req, res) => { res.setHeader('Location', req.query.to); res.end(); });
        app.get('/raw', (req, res) => { res.writeHead(302, { Location: req.query.to }); res.end(); });
        app.get('/local', (req, res) => {
            const next = req.query.next;
            if (!next.startsWith('/')) return res.sendStatus(400);
            res.redirect(next);
        });
    ",
        VulnClass::OpenRedirect,
    );
    assert_eq!(
        found,
        vec![
            (Severity::Medium, "res.redirect".to_owned()),
            (Severity::Medium, "res.redirect".to_owned()),
            (Severity::Medium, "res.setHeader".to_owned()),
            (Severity::Medium, "res.writeHead".to_owned()),
            (Severity::Medium, "res.redirect".to_owned()),
        ]
    );
}

#[test]
fn a_redirect_that_stays_on_the_app_or_a_fixed_origin_is_not_open() {
    let found = of_class(
        r"
        app.get('/a', (req, res) => { res.redirect('/login?next=' + req.query.next); });
        app.get('/b', (req, res) => {
            const next = req.query.next;
            if (!next.startsWith('https://app.example.com/')) return res.sendStatus(400);
            res.redirect(next);
        });
        app.get('/c', (req, res) => { res.setHeader('Content-Type', req.query.type); res.end(); });
        app.get('/d', (req, res) => { res.redirect(`/users/${req.params.id}`); });
    ",
        VulnClass::OpenRedirect,
    );
    assert_eq!(found, vec![]);
}

#[test]
fn request_text_compiled_as_a_template_is_template_injection() {
    let found = of_class(
        r"
        const ejs = require('ejs');
        const pug = require('pug');
        const nunjucks = require('nunjucks');
        const _ = require('lodash');
        const Handlebars = require('handlebars');
        app.post('/preview', (req, res) => { res.send(ejs.render(req.body.template, { user: 'a' })); });
        app.post('/pug', (req, res) => { res.send(pug.render(req.body.source)); });
        app.get('/greet', (req, res) => { res.send(nunjucks.renderString('Hello ' + req.query.name)); });
        app.post('/mail', (req, res) => { res.send(_.template(req.body.text)({})); });
        app.post('/hbs', (req, res) => { res.send(Handlebars.compile(req.body.t)({})); });
    ",
        VulnClass::TemplateInjection,
    );
    assert_eq!(
        found,
        vec![
            (Severity::Critical, "ejs.render".to_owned()),
            (Severity::Critical, "pug.render".to_owned()),
            (Severity::Critical, "nunjucks.renderString".to_owned()),
            (Severity::Critical, "lodash.template".to_owned()),
            (Severity::High, "handlebars.compile".to_owned()),
        ]
    );
}

#[test]
fn request_data_passed_as_template_values_is_no_template_injection() {
    let found = of_class(
        r"
        const ejs = require('ejs');
        const nunjucks = require('nunjucks');
        app.get('/a', (req, res) => { res.send(ejs.render('<p><%= name %></p>', { name: req.query.name })); });
        app.get('/b', (req, res) => { res.send(nunjucks.renderString('Hello {{ n }}', { n: req.query.n })); });
        app.get('/c', (req, res) => { res.render('profile', { title: req.query.title }); });
    ",
        VulnClass::TemplateInjection,
    );
    assert_eq!(found, vec![]);
}

#[test]
fn the_whole_query_as_render_locals_lets_the_client_set_ejs_options() {
    let found = of_class(
        r"
        const ejs = require('ejs');
        app.get('/a', (req, res) => { res.render('index', req.query); });
        app.get('/b', (req, res) => { const opts = req.query; res.render('index', opts); });
        app.get('/c', (req, res) => { res.render('index', { ...req.query, user: req.user }); });
        app.post('/d', (req, res) => { const { body } = req; res.render('index', body); });
        app.get('/e', (req, res) => { res.render('index', { q: req.query.q }); });
    ",
        VulnClass::TemplateInjection,
    );
    assert_eq!(
        found,
        vec![
            (Severity::Critical, "res.render".to_owned()),
            (Severity::Critical, "res.render".to_owned()),
            (Severity::Critical, "res.render".to_owned()),
            (Severity::Critical, "res.render".to_owned()),
        ]
    );
}

#[test]
fn a_pattern_built_from_request_text_is_redos_unless_escaped() {
    let found = of_class(
        r"
        const escapeStringRegexp = require('escape-string-regexp');
        const _ = require('lodash');
        app.get('/search', (req, res) => {
            const re = new RegExp(req.query.q, 'i');
            res.json(items.filter((i) => re.test(i.name)));
        });
        app.get('/filter', (req, res) => { res.json(names.filter((n) => RegExp(req.query.p).test(n))); });
        app.get('/safe1', (req, res) => { res.json(items.filter((i) => new RegExp(escapeStringRegexp(req.query.q)).test(i))); });
        app.get('/safe2', (req, res) => { res.json(items.filter((i) => new RegExp(_.escapeRegExp(req.query.q)).test(i))); });
        app.get('/safe3', (req, res) => {
            if (!/^[a-z0-9 ]+$/i.test(req.query.q)) return res.sendStatus(400);
            res.json(items.filter((i) => new RegExp(req.query.q).test(i)));
        });
    ",
        VulnClass::Redos,
    );
    assert_eq!(
        found,
        vec![
            (Severity::High, "RegExp".to_owned()),
            (Severity::High, "RegExp".to_owned()),
        ]
    );
}

#[test]
fn a_method_the_request_names_is_unsafe_reflection() {
    let found = of_class(
        r"
        const cp = require('child_process');
        const handlers = { list() { return []; }, create(b) { return b; } };
        app.post('/rpc', (req, res) => { res.json(handlers[req.body.method](req.body.params)); });
        app.get('/admin/:op', (req, res) => { cp[req.params.op](req.query.cmd); res.end(); });
        app.post('/deep', (req, res) => { res.json(api[req.body.a][req.body.b](req.body.c)); });
    ",
        VulnClass::UnsafeReflection,
    );
    assert_eq!(
        found,
        vec![
            (Severity::Medium, "handlers[key]()".to_owned()),
            (Severity::Critical, "cp[key]()".to_owned()),
            (Severity::High, "api[key][key]()".to_owned()),
        ]
    );
}

#[test]
fn a_method_name_checked_against_the_object_s_own_keys_or_a_list_is_safe() {
    let found = of_class(
        r"
        const handlers = { list() { return []; }, create(b) { return b; } };
        const ACTIONS = ['list', 'create'];
        app.post('/a', (req, res) => {
            if (!Object.hasOwn(handlers, req.body.method)) return res.sendStatus(404);
            res.json(handlers[req.body.method](req.body.params));
        });
        app.post('/b', (req, res) => {
            const m = req.body.method;
            if (!handlers.hasOwnProperty(m)) return res.sendStatus(404);
            res.json(handlers[m]());
        });
        app.post('/c', (req, res) => {
            const m = req.body.method;
            if (!ACTIONS.includes(m)) return res.sendStatus(404);
            res.json(handlers[m]());
        });
        app.post('/d', (req, res) => { res.json(handlers['list']()); });
    ",
        VulnClass::UnsafeReflection,
    );
    assert_eq!(found, vec![]);
}

#[test]
fn a_method_name_checked_with_in_still_reaches_the_prototype() {
    let found = of_class(
        r"
        const handlers = { list() { return []; } };
        app.post('/rpc', (req, res) => {
            const m = req.body.method;
            if (!(m in handlers)) return res.sendStatus(404);
            res.json(handlers[m]());
        });
    ",
        VulnClass::UnsafeReflection,
    );
    assert_eq!(
        found,
        vec![(Severity::Medium, "handlers[key]()".to_owned())]
    );
}

#[test]
fn cors_that_grants_every_origin_with_credentials_is_cross_origin_access() {
    let found = of_class(
        r"
        const cors = require('cors');
        const koaCors = require('@koa/cors');
        app.use(cors({ origin: true, credentials: true }));
        app.use(cors({ origin: (origin, cb) => cb(null, true), credentials: true }));
        koa.use(koaCors({ credentials: true }));
        app.use((req, res, next) => {
            res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
            res.setHeader('Access-Control-Allow-Credentials', 'true');
            next();
        });
    ",
        VulnClass::CrossOriginAccess,
    );
    assert_eq!(
        found,
        vec![
            (Severity::High, "cors()".to_owned()),
            (Severity::High, "cors()".to_owned()),
            (Severity::High, "koa-cors()".to_owned()),
            (Severity::High, "res.setHeader".to_owned()),
        ]
    );
}

#[test]
fn cors_with_an_allowlist_or_without_credentials_is_not_flagged() {
    let found = of_class(
        r"
        const cors = require('cors');
        const ALLOWED = ['https://app.example.com'];
        app.use(cors({ origin: true }));
        app.use(cors({ origin: 'https://app.example.com', credentials: true }));
        app.use(cors({ origin: ['https://a.example.com', 'https://b.example.com'], credentials: true }));
        app.use(cors({ origin: (o, cb) => cb(null, ALLOWED.includes(o)), credentials: true }));
        app.use(cors({ origin: '*', credentials: true }));
        app.use((req, res, next) => {
            const origin = req.headers.origin;
            if (ALLOWED.includes(origin)) res.setHeader('Access-Control-Allow-Origin', origin);
            next();
        });
    ",
        VulnClass::CrossOriginAccess,
    );
    assert_eq!(found, vec![]);
}

#[test]
fn a_whole_request_object_written_into_a_model_is_mass_assignment() {
    let found = of_class(
        r"
        app.post('/users', async (req, res) => { res.json(await User.create(req.body)); });
        app.put('/users/:id', async (req, res) => { await User.update(req.body, { where: { id: req.params.id } }); res.end(); });
        app.patch('/me', async (req, res) => { const user = await User.findByPk(req.user.id); await user.update({ ...req.body }); res.json(user); });
        app.put('/docs/:id', async (req, res) => { res.json(await Doc.findByIdAndUpdate(req.params.id, req.body)); });
        app.post('/p', async (req, res) => { res.json(await prisma.user.create({ data: req.body })); });
        app.post('/search', async (req, res) => { res.json(await prisma.user.findMany({ where: req.body })); });
    ",
        VulnClass::MassAssignment,
    );
    assert_eq!(
        found,
        vec![
            (Severity::High, "User.create".to_owned()),
            (Severity::High, "User.update".to_owned()),
            (Severity::High, "user.update".to_owned()),
            (Severity::High, "Doc.findByIdAndUpdate".to_owned()),
            (Severity::High, ".create".to_owned()),
            (Severity::High, ".findMany".to_owned()),
        ]
    );
}

#[test]
fn a_whole_request_object_behind_an_update_operator_is_mass_assignment() {
    let found = of_class(
        r"
        app.put('/a/:id', async (req, res) => { await users.updateOne({ _id: req.params.id }, { $set: req.body }); res.end(); });
        app.put('/b/:id', async (req, res) => { const changes = req.body; res.json(await User.findByIdAndUpdate(req.params.id, { $set: changes }, { new: true })); });
        app.put('/c/:id', async (req, res) => { await users.updateMany({}, { $set: { ...req.body, seen: true } }); res.end(); });
        app.put('/d/:id', async (req, res) => { await users.updateOne({ _id: req.params.id }, { $setOnInsert: req.body }, { upsert: true }); res.end(); });
    ",
        VulnClass::MassAssignment,
    );
    assert_eq!(
        found,
        vec![
            (Severity::High, "users.updateOne".to_owned()),
            (Severity::High, "User.findByIdAndUpdate".to_owned()),
            (Severity::High, "users.updateMany".to_owned()),
            (Severity::High, "users.updateOne".to_owned()),
        ]
    );
    let quiet = of_class(
        r"
        app.put('/a/:id', async (req, res) => { await users.updateOne({ _id: req.params.id }, { $set: { name: req.body.name } }); res.end(); });
        app.put('/b/:id', async (req, res) => { const { name } = req.body; await users.updateOne({ _id: req.params.id }, { $set: { name } }); res.end(); });
        app.put('/c/:id', async (req, res) => { await users.updateOne({ _id: req.params.id }, { $set: schema.parse(req.body) }); res.end(); });
        app.put('/d/:id', async (req, res) => { await users.updateOne({ _id: req.params.id }, { $inc: { visits: 1 } }); res.end(); });
    ",
        VulnClass::MassAssignment,
    );
    assert_eq!(quiet, vec![]);
}

#[test]
fn a_body_that_is_read_with_a_call_or_taken_apart_is_still_a_whole_one() {
    let found = of_class(
        r"
        export async function POST(req) { const body = await req.json(); return Response.json(await prisma.user.create({ data: body })); }
        export async function PUT(request) { return Response.json(await prisma.user.update({ where: { id }, data: await request.json() })); }
        export async function PATCH(req) { const { id, ...rest } = await req.json(); return Response.json(await prisma.user.update({ where: { id }, data: rest })); }
        app.put('/a/:id', async (req, res) => { const { _id, ...changes } = req.body; res.json(await User.findByIdAndUpdate(req.params.id, changes)); });
        app.put('/b/:id', async (req, res) => { const { _id, ...changes } = req.body; res.json(await User.findByIdAndUpdate(req.params.id, { $set: changes })); });
        app.put('/c/:id', async (req, res) => { const changes = { ...req.body, seen: true }; res.json(await User.findByIdAndUpdate(req.params.id, changes)); });
        app.put('/d/:id', async (req, res) => { let changes = {}; if (req.body) { changes = req.body; res.json(await User.findByIdAndUpdate(req.params.id, changes)); } });
    ",
        VulnClass::MassAssignment,
    );
    assert_eq!(
        found.iter().map(|f| f.1.as_str()).collect::<Vec<_>>(),
        [
            ".create",
            ".update",
            ".update",
            "User.findByIdAndUpdate",
            "User.findByIdAndUpdate",
            "User.findByIdAndUpdate",
            "User.findByIdAndUpdate"
        ]
    );
    let quiet = of_class(
        r"
        export async function POST(req) { const { name } = await req.json(); return Response.json(await prisma.user.create({ data: { name } })); }
        export async function PUT(req) { const body = schema.parse(await req.json()); return Response.json(await prisma.user.update({ where: { id }, data: body })); }
        export async function PATCH(req) { const answer = await fetch('https://api.example.com/me'); const body = await answer.json(); return Response.json(await prisma.user.create({ data: body })); }
        app.put('/a/:id', async (req, res) => { const { role, isAdmin, ...changes } = req.body; res.json(await User.findByIdAndUpdate(req.params.id, changes)); });
        app.put('/b/:id', async (req, res) => { const { _id, ...changes } = await load(req.params.id); res.json(await User.findByIdAndUpdate(req.params.id, changes)); });
        app.put('/c/:id', async (req, res) => { let changes = req.body; changes = { name: changes.name }; res.json(await User.findByIdAndUpdate(req.params.id, changes)); });
    ",
        VulnClass::MassAssignment,
    );
    assert_eq!(quiet, vec![]);
}

#[test]
fn named_fields_or_a_validated_copy_written_into_a_model_are_not_mass_assignment() {
    let found = of_class(
        r"
        app.post('/a', async (req, res) => { const { name, email } = req.body; res.json(await User.create({ name, email })); });
        app.post('/b', async (req, res) => { res.json(await User.create({ name: req.body.name })); });
        app.post('/c', async (req, res) => { const data = schema.parse(req.body); res.json(await User.create(data)); });
        app.post('/d', async (req, res) => { res.json(await User.create(_.pick(req.body, ['name']))); });
    ",
        VulnClass::MassAssignment,
    );
    assert_eq!(found, vec![]);
}

#[test]
fn an_upload_stored_under_the_client_s_name_is_unrestricted() {
    let found = of_class(
        r"
        const multer = require('multer');
        const path = require('path');
        const storage = multer.diskStorage({
            destination: (req, file, cb) => cb(null, 'public/uploads'),
            filename: (req, file, cb) => cb(null, Date.now() + '-' + file.originalname),
        });
        const safe = multer.diskStorage({
            destination: 'public/uploads',
            filename: (req, file, cb) => cb(null, crypto.randomUUID() + '.png'),
        });
        app.post('/avatar', (req, res) => {
            const file = req.files.avatar;
            file.mv(path.join(__dirname, 'public/uploads', file.name), () => res.send('ok'));
        });
    ",
        VulnClass::UnrestrictedUpload,
    );
    assert_eq!(
        found,
        vec![
            (Severity::High, "multer.diskStorage".to_owned()),
            (Severity::High, "file.mv".to_owned()),
        ]
    );
}

#[test]
fn an_upload_named_by_a_helper_that_answers_with_listed_values_is_restricted() {
    let stored = |helper: &str, name: &str| {
        of_class(
            &format!(
                r"
                const multer = require('multer');
                const path = require('path');
                const IMAGES = {{ image: ['png', 'jpg'] }};
                {helper}
                const storage = multer.diskStorage({{
                    filename: (req, file, cb) => cb(null, {name}),
                }});
            "
            ),
            VulnClass::UnrestrictedUpload,
        )
        .len()
    };
    let listed = r"function extension(kind, name) {
        const own = path.extname(name).toLowerCase();
        if (IMAGES[kind]?.includes(own)) return `.${own}`;
        return '.bin';
    }";
    let call = "Date.now() + extension(file.fieldname, file.originalname)";
    assert_eq!(stored(listed, call), 0);
    for helper in [
        "const EXT = { 'image/png': '.png' }; const extension = (kind, name) => EXT[kind] || '.bin';",
        "const extension = (kind, name) => ['.png'].includes(path.extname(name)) ? '.png' : '.bin';",
        "function extension(kind, name) { const own = path.extname(name); if (!IMAGES.image.includes(own)) { return '.bin'; } return own; }",
    ] {
        assert_eq!(stored(helper, call), 0, "{helper}");
    }
    // The name is used beside the helper too.
    assert_eq!(
        stored(
            listed,
            "extension(file.fieldname, file.originalname) + file.originalname"
        ),
        1
    );
    // Helpers that give the name back, checked against a list or not, or hand it on.
    for helper in [
        "function extension(kind, name) { return path.extname(name); }",
        "function extension(kind, name) { if (IMAGES[kind]?.includes(kind)) return path.extname(name); return '.bin'; }",
        "function extension(kind, name) { if (!IMAGES.image.includes(kind)) throw new Error(); return name; }",
        "function extension(kind, name) { if (IMAGES.image.includes(path.extname(name))) throw new Error(); return path.extname(name); }",
        "const slug = require('slug'); function extension(kind, name) { if (IMAGES.image.includes(kind)) return slug(name); return '.bin'; }",
        "function extension(kind, name) { const parts = name.split('.'); if (parts.includes('png')) return parts.pop(); return '.bin'; }",
        "function extension(kind, name) { if (IMAGES.image.includes(kind)) return [Date.now(), name].join('-'); return '.bin'; }",
        "function extension(kind, name) { if (IMAGES.image.includes(kind)) cb(null, name); }",
        // A list the caller gives, and a way out that no check holds.
        "function extension(allowed, name) { return allowed.includes(name) ? name : '.bin'; }",
        "function extension(kind, name) { switch (kind) { case 'a': return name; } return '.bin'; }",
        "function extension(kind, name) { if (IMAGES.image.includes(name) || kind) return name; return '.bin'; }",
        // A table or a list that the file writes to, or lets another do.
        "const T = { a: '.png' }; function extension(kind, name) { T[kind] = name; return T[kind]; }",
        "const T = { a: '.png' }; const keep = (k, v) => { T[k] ||= v; }; function extension(kind, name) { return T[kind]; }",
        "const T = { a: '.png' }; function extension(kind, name) { [T[kind]] = [name]; return T[kind]; }",
        "const T = { a: '.png' }; Object.assign(T, settings); function extension(kind, name) { return T[kind]; }",
        "const L = ['.png']; function extension(kind, name) { L.push(name); const own = path.extname(name); return L.includes(own) ? own : '.bin'; }",
        "function extension(kind, name) { IMAGES[kind].push(name); const own = path.extname(name); if (IMAGES[kind].includes(own)) return own; return '.bin'; }",
        // A value that may change after the list was asked.
        "function extension(kind, name) { let own = kind; if (!IMAGES.image.includes(own)) return '.bin'; own = path.extname(name); return own; }",
        "function extension(own, name) { if (!IMAGES.image.includes(own)) return '.bin'; own = path.extname(name); return own; }",
        "function extension(kind, name) { const own = kind; if (IMAGES.image.includes(own)) { const own = path.extname(name); return own; } return '.bin'; }",
        // What it does before it returns may carry the name off.
        "function extension(cb, name) { cb(null, name); return '.png'; }",
        "function extension(cb, name) { const done = cb(null, name); return '.png'; }",
        "function extension(cb, name) { if (cb(null, name)) return '.png'; return '.bin'; }",
        "function extension(cb, name) { return cb(null, name) ? '.png' : '.bin'; }",
        "function extension(cb, name) { name.replace(/x/, cb); return '.png'; }",
        "function extension(cb, name) { const done = name.replace(/x/, cb); return '.png'; }",
        "function extension(file, name) { if (name) file.ext = name; return '.bin'; }",
        "function extension(kind, name, done = kind(name)) { return '.bin'; }",
        // A method that shares the name is not the function called, nor need a `let` be.
        "const other = { extension(kind) { return '.png'; } };",
        "let extension = () => '.png'; extension = (kind, name) => name;",
        // Every place a table's entry is written from.
        "const T = { a: '.png' }; function extension(kind, name) { [T[kind], kind] = [name, 1]; return T[kind]; }",
        "const T = { a: '.png' }; function extension(kind, name) { [kind, T[kind]] = [1, name]; return T[kind]; }",
        "const T = { a: '.png' }; function extension(kind, name) { ({ x: T[kind], y: kind } = { x: name }); return T[kind]; }",
        "const T = { a: '.png' }; function extension(kind, name) { for (T[kind] of [name]) ; return T[kind]; }",
        "const T = { a: '.png' }; function extension(kind, name) { ++T[kind]; (T[kind]) = name; return T[kind]; }",
    ] {
        assert_eq!(stored(helper, call), 1, "{helper}");
    }
    // What is given to the helper may itself hand the name on.
    assert_eq!(
        stored(listed, "extension(cb(null, file.originalname), 'a')"),
        1
    );
    // A parenthesis in what the helper is given swallows nothing that follows.
    assert_eq!(
        stored(
            listed,
            "extension('(', file.originalname) + file.originalname"
        ),
        1
    );
    assert_eq!(
        stored(
            listed,
            "extension(file.originalname.split('(')[0], 'a') + path.extname(file.originalname)"
        ),
        1
    );
}

#[test]
fn a_token_secret_written_in_the_code_or_the_none_algorithm_is_jwt_forgery() {
    let found = of_class(
        r"
        const jwt = require('jsonwebtoken');
        const { expressjwt } = require('express-jwt');
        const SECRET = 'supersecret';
        function auth(req, res, next) {
            try { req.user = jwt.verify(req.headers.authorization.split(' ')[1], SECRET); next(); }
            catch (e) { res.sendStatus(401); }
        }
        function auth2(req, res, next) {
            req.user = jwt.verify(req.cookies.token, process.env.JWT_SECRET || 'dev-secret');
            next();
        }
        function auth3(req, res, next) {
            req.user = jwt.verify(req.cookies.token, key, { algorithms: ['HS256', 'none'] });
            next();
        }
        app.use(expressjwt({ secret: 'shhhh', algorithms: ['HS256'] }));
        function safe(req, res, next) {
            req.user = jwt.verify(req.cookies.token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
            next();
        }
    ",
        VulnClass::JwtForgery,
    );
    assert_eq!(
        found,
        vec![
            (Severity::Critical, "jsonwebtoken.verify".to_owned()),
            (Severity::High, "jsonwebtoken.verify".to_owned()),
            (Severity::Critical, "jsonwebtoken.verify".to_owned()),
            (Severity::Critical, "express-jwt.expressjwt".to_owned()),
        ]
    );
}

#[test]
fn dispatching_on_a_component_s_props_or_a_proxy_s_headers_is_not_flagged() {
    let reflection = of_class(
        r"
        const resolver = { Program(n) { return n; }, Table(n) { return n; } };
        function Program(node) { return resolver[node.type](node); }
    ",
        VulnClass::UnsafeReflection,
    );
    assert_eq!(reflection, vec![]);
    let redirect = of_class(
        r"
        app.get('/proxy', (req, res) => { res.writeHead(200, req.headers); res.end(); });
    ",
        VulnClass::OpenRedirect,
    );
    assert_eq!(redirect, vec![]);
}

#[test]
fn a_redirect_checked_to_be_a_local_path_is_not_open() {
    let found = of_class(
        r"
        function safeNext(next) {
            return typeof next === 'string' && /^\/(?![/\\])/.test(next) ? next : '/';
        }
        app.post('/vote', (req, res) => { res.redirect(303, safeNext(req.body.next)); });
        app.post('/b', (req, res) => {
            const next = req.body.next;
            if (!/^\/[^/\\]/.test(next)) return res.redirect('/');
            res.redirect(next);
        });
        app.post('/c', (req, res) => {
            const next = req.body.next;
            if (!/^\//.test(next)) return res.redirect('/');
            res.redirect(next);
        });
    ",
        VulnClass::OpenRedirect,
    );
    assert_eq!(found, vec![(Severity::Medium, "res.redirect".to_owned())]);
}

#[test]
fn a_helper_that_dispatches_on_a_component_s_props_is_not_flagged() {
    let found = of_class(
        r"
        const resolver = { Program(n) { return n; }, Table(n) { return n; } };
        function resolve(node) { return resolver[node.type](node); }
        function Program(node) { return resolve(node); }
        function NextLayout({ kind }) { return layouts[kind](); }
    ",
        VulnClass::UnsafeReflection,
    );
    assert_eq!(found, vec![]);
}

#[test]
fn a_development_server_open_to_every_origin() {
    let found = |options: &str| {
        scan(&format!(
            "const cors = require('cors');\n\
             module.exports = {{ configureServer(server) {{ server.middlewares.use(cors({options})); }} }};\n"
        ))
    };
    let open = vec![(
        VulnClass::CrossOriginAccess,
        Severity::Medium,
        DEVELOPMENT_SERVER_CORS.to_owned(),
        "http",
    )];
    assert_eq!(found(""), open);
    assert_eq!(found("{ origin: true, maxAge: 1 }"), open);
    assert_eq!(found("{ origin: '*' }"), open);
    assert_eq!(found("{ methods: ['GET'] }"), open);
    // With credentials it is the finding of the rule for credentialed grants, once.
    assert_eq!(found("{ origin: true, credentials: true }").len(), 1);
    assert_ne!(
        found("{ origin: true, credentials: true }")[0].2,
        DEVELOPMENT_SERVER_CORS
    );
    // An allowlist, or options that are not all written here.
    assert_eq!(found("{ origin: ['http://localhost:3000'] }"), vec![]);
    assert_eq!(found("{ origin: 'http://localhost:4000' }"), vec![]);
    assert_eq!(
        found("{ origin: /^http:\\/\\/localhost(:\\d+)?$/ }"),
        vec![]
    );
    assert_eq!(found("{ origin: false }"), vec![]);
    assert_eq!(found("{ ...defaults }"), vec![]);
    assert_eq!(found("options"), vec![]);
    // A server of its own is judged by the rules for servers with credentials.
    assert_eq!(
        scan(
            "const cors = require('cors');\nconst app = require('express')();\napp.use(cors());\n"
        ),
        vec![]
    );
    // Another `cors` than the package's.
    assert_eq!(
        scan(
            "const cors = require('./cors');\nmodule.exports = { configureServer(server) { server.middlewares.use(cors()); } };\n"
        ),
        vec![]
    );
}

/// The api of each prototype-pollution finding.
fn pollutions(src: &str) -> Vec<String> {
    scan(src)
        .into_iter()
        .filter(|(class, ..)| *class == VulnClass::PrototypePollution)
        .map(|(_, _, api, _)| api)
        .collect()
}

#[test]
fn a_write_at_the_end_of_a_walk_along_keys() {
    // Keys of a text, walked in a loop.
    assert_eq!(
        pollutions(
            "function set(target, path, value) { const keys = path.split('.'); let at = target;\n\
             for (let i = 0; i < keys.length - 1; i++) { at[keys[i]] = at[keys[i]] || {}; at = at[keys[i]]; }\n\
             at[keys[keys.length - 1]] = value; }"
        ),
        ["at[key] ="]
    );
    // Keys of a parameter's property, a node made on the way, the last key in a local.
    assert_eq!(
        pollutions(
            "function assign(node, root) { var keys = node.key; var at = root;\n\
             for (var i = 0; i < keys.length - 1; i++) { var k = keys[i]; if (at[k] === undefined) at[k] = table(); at = at[k]; }\n\
             var last = keys[keys.length - 1]; at[last] = node.value; }"
        ),
        ["at[key] ="]
    );
    // A delete there, too.
    assert_eq!(
        pollutions(
            "function remove(input, name) { const parts = name.split(/\\./).filter(Boolean); let at = input;\n\
             for (let i = 0; i < parts.length - 1; i++) { if (at[parts[i]] == null) return; at = at[parts[i]]; }\n\
             delete at[parts[parts.length - 1]]; }"
        ),
        ["delete at[key]"]
    );
    // In a callback, where the last key sets and the others walk; and through reduce.
    assert_eq!(
        pollutions(
            "function deepSet(obj, keys, value) { keys.forEach((key, i) => {\n\
             if (i === keys.length - 1) obj[key] = value; else obj = obj[key] = obj[key] || {}; }); }\n\
             function byReduce(root, path, value) { const parts = path.split('.'); const last = parts.pop();\n\
             const parent = parts.reduce((acc, part) => acc[part] || (acc[part] = {}), root); parent[last] = value; }"
        ),
        ["obj[key] =", "parent[key] ="]
    );
}

#[test]
fn a_walk_that_names_its_keys_or_reads_only_is_no_write() {
    for body in [
        // A check of the keys.
        "function set(t, path, v) { const keys = path.split('.'); let at = t;\n\
         for (let i = 0; i < keys.length - 1; i++) { if (keys[i] === '__proto__') return; at = at[keys[i]] ||= {}; }\n\
         at[keys[keys.length - 1]] = v; }",
        "function set(t, keys, v) { for (let i = 0; i < keys.length - 1; i++) {\n\
         if (!Object.hasOwn(t, keys[i])) t[keys[i]] = {}; t = t[keys[i]]; } t[keys[keys.length - 1]] = v; }",
        // A read, a walk through `children`, a number of a grid, a path written in the program.
        "function get(o, path) { let at = o; for (const k of path.split('.')) at = at[k]; return at; }",
        "function count(tree, words) { let node = tree; for (const w of words.split(' ')) node = node.children[w]; node.n += 1; }",
        "function cell(grid, v) { let row = grid; for (let d = 0; d < 1; d++) row = row[d]; row[0] = v; }",
        "const config = {};\nfunction init(v) { let at = config; for (const p of 'a.b'.split('.')) at = at[p] ||= {}; at.port = v; }",
        // A path of the file's own, and keys held against a list.
        "const PATH = 'a.b';\nfunction set(t, v) { const keys = PATH.split('.').filter(Boolean); let at = t;\n\
         for (let i = 0; i < keys.length - 1; i++) at = at[keys[i]] ||= {}; at[keys[keys.length - 1]] = v; }",
        "function set(t, path, v) { const keys = path.split('.'); if (!keys.every((k) => ALLOWED.has(k))) return;\n\
         const last = keys.pop(); let at = t; for (const k of keys) at = at[k] ||= {}; at[last] = v; }",
        "function set(t, path, v) { const keys = path.split('.'); let at = t; if (keys.some((k) => !names.includes(k))) return;\n\
         for (let i = 0; i < keys.length - 1; i++) at = at[keys[i]] ||= {}; at[keys[keys.length - 1]] = v; }",
        "function set(t, path, v) { const keys = path.split('.'); let at = t;\n\
         for (let i = 0; i < keys.length - 1; i++) { if (!ALLOWED.includes(keys[i])) return; at = at[keys[i]] ||= {}; }\n\
         at[keys[keys.length - 1]] = v; }",
        // A record looked up and written, and a copy.
        "function visit(nodes, ids) { for (const id of ids) { const node = nodes[id]; node.seen = true; } }",
        "function copy(value) { const out = {}; for (const key of Object.keys(value)) out[key] = value[key]; return out; }",
    ] {
        assert_eq!(pollutions(body), Vec::<String>::new(), "{body}");
    }
}

#[test]
fn a_dictionary_filled_with_or_assignment_skips_the_inherited_key() {
    for filled in [
        "columns[key] ||= new Array(n);",
        "columns[key] ??= [];",
        "columns[key] = columns[key] || {};",
        "columns[key] || (columns[key] = {});",
    ] {
        let found = pollutions(&format!(
            "function f(row, n) {{ const columns = {{}}; for (const key of Object.keys(row)) {{ {filled} columns[key][0] = row[key]; }} }}"
        ));
        assert_eq!(found, ["columns[key][property] ="], "{filled}");
    }
    for walked in [
        "for (const key in row) { columns[key] ||= {}; columns[key].first = row[key]; }",
        "Object.entries(row).forEach(([key, value]) => { columns[key] ??= {}; columns[key].first = value; });",
        "for (const key of n.split(',')) { columns[key] ||= {}; columns[key].first = 1; }",
    ] {
        let found = pollutions(&format!(
            "function f(row, n) {{ const columns = {{}}; {walked} }}"
        ));
        assert_eq!(found, ["columns[key][property] ="], "{walked}");
    }
    // The program's own names: of a list it was given, or a property of a record of its own.
    for named in [
        "n.forEach((key) => { columns[key] ||= {}; columns[key].first = 1; });",
        "for (const item of n) { const key = item.kind; columns[key] = columns[key] || {}; columns[key].first = 1; }",
    ] {
        let found = pollutions(&format!(
            "function f(row, n) {{ const columns = {{}}; {named} }}"
        ));
        assert_eq!(found, Vec::<String>::new(), "{named}");
    }
    for safe in [
        // A list that is pushed to, a counter, a dictionary without a prototype, a Map.
        "const columns = {}; for (const key of Object.keys(row)) { columns[key] ||= []; columns[key].push(row[key]); }",
        "const columns = {}; for (let i = 0; i < n; i++) { columns[i] ||= {}; columns[i].row = row[i]; }",
        "const columns = Object.create(null); for (const key of Object.keys(row)) { columns[key] ||= []; columns[key][0] = 1; }",
        "const columns = {}; for (const key of Object.keys(row)) { if (key === '__proto__') continue; columns[key] ||= []; columns[key][0] = 1; }",
    ] {
        let found = pollutions(&format!("function f(row, n) {{ {safe} }}"));
        assert_eq!(found, Vec::<String>::new(), "{safe}");
    }
}

#[test]
fn a_request_object_kept_in_a_field_is_still_the_request() {
    let found = |body: &str| {
        scan(&format!(
            "const http = require('http'), {{ exec }} = require('child_process');\n{body}\n\
             http.createServer((req, res) => {{ new Lister(req).list(); res.end(); }}).listen(4000);"
        ))
        .into_iter()
        .filter(|(class, ..)| *class == VulnClass::CommandInjection)
        .count()
    };
    for unsafe_class in [
        "class Lister { constructor(request) { this.request = request; } list() { exec('ls ' + this.request.headers['x-folder']); } }",
        "class Lister { #request; constructor(request) { this.#request = request; } list() { exec('ls ' + this.#request.url); } }",
        "class Lister { constructor(req) { this.ctx = req; } list() { const request = this.ctx; exec('ls ' + request.url); } }",
        "class Lister { constructor(folder) {} list() {} }\nclass Other { #dir; constructor(req) { this.#dir = req.url; } run() { exec('ls ' + this.#dir); } }\nhttp.createServer((req) => new Other(req).run());",
    ] {
        assert_eq!(found(unsafe_class), 1, "{unsafe_class}");
    }
    for safe in [
        // What a handler before the request put there, a number, options of the program's own.
        "class Lister { constructor(request) { this.request = request; } list() { exec('ls ' + this.request.user.home); exec('du ' + parseInt(this.request.url, 10)); } }",
        "class Lister { #dir = 'files'; constructor(request) { this.request = request; } list() { exec('ls ' + this.#dir); } }",
        "class Lister { constructor(options) { this.request = options; } list() { exec('ls ' + this.request.url); } }",
    ] {
        assert_eq!(found(safe), 0, "{safe}");
    }
}

#[test]
fn a_whole_body_copied_or_handed_to_a_service_is_still_mass_assignment() {
    let found = |routes: &str| {
        scan(&format!(
            "const express = require('express'), {{ Model }} = require('sequelize'), app = express();\n\
             async function create(data) {{ return Model.create(data); }}\n\
             async function store(values) {{ const row = new Model(); Object.assign(row, values); return Model.create(row); }}\n\
             {routes}"
        ))
        .into_iter()
        .filter(|(class, ..)| *class == VulnClass::MassAssignment)
        .count()
    };
    for (routes, reports) in [
        ("app.post('/a', (req, res) => create(req.body));", 1),
        (
            "app.post('/a', (req, res) => { const body = req.body; store(body); });",
            1,
        ),
        (
            "app.post('/a', (req, res) => Model.create(Object.assign({}, req.body)));",
            1,
        ),
        (
            "app.post('/a', (req, res) => { const row = {}; Object.assign(row, req.body); Model.create(row); });",
            1,
        ),
        // A cache, not a model.
        (
            "const cache = new Map(); const keep = (id, value) => cache.set(id, value);\n\
          app.post('/a', (req, res) => keep(req.user.id, req.body));",
            0,
        ),
        // Another program's `set`, and a digest: no model, though the file imports one.
        (
            "const keep = (store, value) => store.set('session', value);\n\
          app.post('/a', (req, res) => keep(app.locals.store, req.body));",
            0,
        ),
        (
            "const crypto = require('crypto'); const sign = (body) => crypto.createHmac('sha256', 'k').update(body).digest('hex');\n\
          app.post('/a', (req, res) => res.send(sign(req.body)));",
            0,
        ),
        (
            "app.post('/a', (req, res) => res.send(require('crypto').createHash('sha1').update(req.body).digest('hex')));",
            0,
        ),
        // The fields are named by the program, checked, or picked before the service sees them.
        (
            "app.post('/a', (req, res) => create({ name: req.body.name }));",
            0,
        ),
        (
            "app.post('/a', (req, res) => store(schema.parse(req.body)));",
            0,
        ),
        (
            "app.post('/a', (req, res) => create(pick(req.body, ['name'])));",
            0,
        ),
        (
            "app.post('/a', (req, res) => { const row = {}; Object.assign(row, { name: req.body.name }); Model.create(row); });",
            0,
        ),
        // A service's own method is followed, not taken for a model's of the same name.
        (
            "class Items { change(data) { return this.update([1], data); }\n\
          update(keys, data) { return Model.create(pickAllowed(data)); } }\n\
          app.patch('/a', (req, res) => new Items().change(req.body));",
            0,
        ),
        (
            "class Items { change(data) { return this.update([1], data); }\n\
          update(keys, data) { return Model.create(data); } }\n\
          app.patch('/a', (req, res) => new Items().change(req.body));",
            1,
        ),
    ] {
        assert_eq!(found(routes), reports, "{routes}");
    }
}

#[test]
fn a_path_checked_with_index_of_the_base_is_contained() {
    let found = |check: &str| {
        scan(&format!(
            "const http = require('http'), fs = require('fs'), path = require('path');\n\
             http.createServer((request, response) => {{\n\
             const filename = path.resolve(path.join(base, request.url));\n\
             {check}\n\
             fs.readFile(filename, (err, file) => response.end(file)); }});"
        ))
        .into_iter()
        .filter(|(class, ..)| *class == VulnClass::PathTraversal)
        .count()
    };
    assert_eq!(found(""), 1);
    // Found anywhere in the path, or a sibling that shares the base's name.
    assert_eq!(
        found("if (filename.indexOf(base) === -1) return response.end();"),
        1
    );
    assert_eq!(
        found("if (filename.indexOf(base) !== 0) return response.end();"),
        1
    );
    for check in [
        "if (filename.indexOf(base + path.sep) !== 0) return response.end();",
        "if (filename !== base && filename.indexOf(base + path.sep) !== 0) return response.end();",
        "if (0 !== filename.indexOf(`${base}/`)) return response.end();",
    ] {
        assert_eq!(found(check), 0, "{check}");
    }
}

#[test]
fn a_fetch_response_is_a_page_only_when_its_headers_say_html() {
    let found = |response: &str| {
        scan(&format!(
            "const http = require('http'), escapeHtml = require('escape-html');\n\
             http.createServer((request) => {{ const title = new URL(request.url).searchParams.get('t');\n\
             return {response}; }});"
        ))
        .into_iter()
        .filter(|(class, ..)| *class == VulnClass::Xss)
        .count()
    };
    for html in [
        "new Response(`<h1>${title}</h1>`, { headers: { 'content-type': 'text/html' } })",
        "new NextResponse('<p>' + title + '</p>', { status: 200, headers: { 'Content-Type': `text/html; charset=utf-8` } })",
    ] {
        assert_eq!(found(html), 1, "{html}");
    }
    for other in [
        "new Response(`<h1>${title}</h1>`, { headers: { 'content-type': 'text/plain' } })",
        "new Response(`<h1>${title}</h1>`)",
        "new Response(JSON.stringify({ title }), { headers: { 'content-type': 'application/json' } })",
        "new Response('<h1>Title</h1>', { headers: { 'content-type': 'text/html' } })",
        "new Response(`<h1>${escapeHtml(title)}</h1>`, { headers: { 'content-type': 'text/html' } })",
    ] {
        assert_eq!(found(other), 0, "{other}");
    }
}

#[test]
fn a_render_helper_takes_the_whole_request_only_when_the_caller_passes_it() {
    let found = |routes: &str| {
        scan(&format!(
            "const express = require('express'), ejs = require('ejs'), app = express();\n\
             function page(res, locals) {{ res.render('hello', locals); }}\n{routes}"
        ))
        .into_iter()
        .filter(|(class, ..)| *class == VulnClass::TemplateInjection)
        .count()
    };
    assert_eq!(
        found("app.get('/a', (req, res) => page(res, req.query));"),
        1
    );
    for named in [
        "app.get('/a', (req, res) => page(res, { name: req.query.name }));",
        "app.get('/a', (req, res) => page(res, { name: String(req.query.name) }));",
        "app.get('/a', (req, res) => page(res, req.query.name));",
    ] {
        assert_eq!(found(named), 0, "{named}");
    }
}

/// Handlebars takes `layout` from the locals of a page, and reads the file that it names.
#[test]
fn the_layout_that_a_client_can_set_is_a_path() {
    let found = |routes: &str| {
        let source = format!(
            "const LAYOUTS = ['main', 'print'];\n\
             function page(res, locals) {{ res.render('hello', locals); }}\n{routes}"
        );
        let all = raw_findings(&source).into_iter();
        all.filter(|f| f.class == VulnClass::PathTraversal && f.api == "res.render")
            .map(|f| {
                let input = f.origin.inputs.located().into_iter().next();
                input.map_or_else(String::new, |i| format!("{}.{}", i.part, i.path.join(".")))
            })
            .collect::<Vec<_>>()
    };
    for (route, input) in [
        (
            "app.get('/', (req, res) => { res.render('a', req.query); });",
            "query.layout",
        ),
        (
            "app.post('/', (req, res) => { res.render('a', { ...req.body }); });",
            "body.layout",
        ),
        (
            "app.post('/', (req, res) => { res.render('a', { layout: 'main', ...req.body }); });",
            "body.layout",
        ),
        (
            "app.post('/', (req, res) => { const l = { ...req.body, title: 'x' }; res.render('a', l); });",
            "body.layout",
        ),
        (
            "app.get('/', (req, res) => { res.render('a', { layout: req.query.theme }); });",
            "query.theme",
        ),
        (
            "app.post('/', (req, res) => { page(res, req.body); });",
            "body.layout",
        ),
        (
            "app.post('/', (req, res) => { page(res, { ...req.body, title: 'x' }); });",
            "body.layout",
        ),
        (
            "app.get('/', (req, res) => { page(res, { layout: req.query.theme }); });",
            "query.theme",
        ),
        // A router of its own, a function called at once, others behind the client's, a callback.
        (
            "router.post('/', (req, res, next) => {\n\
             void (async () => {\n\
             const vars = { title: await title(), color: theme.color };\n\
             if (req.body.layout && isOn(req.body.layout)) {\n\
             res.render('a', { ...req.body, ...vars }, (error, html) => { if (error) next(error); else res.send(html); });\n\
             }\n})();\n});\nexport default router;",
            "body.layout",
        ),
    ] {
        assert_eq!(found(route), [input], "{route}");
    }
    for route in [
        "app.get('/', (req, res) => { res.render('a', { title: req.query.title }); });",
        "app.post('/', (req, res) => { res.render('a', { form: req.body }); });",
        "app.post('/', (req, res) => { res.render('a', { ...req.body, layout: 'main' }); });",
        "app.post('/', (req, res) => { res.render('a', { ...req.body, layout: false }); });",
        "app.post('/', (req, res) => { const l = { ...req.body, layout: 'main' }; res.render('a', l); });",
        "app.post('/', (req, res) => { const l = { ...req.body }; l.layout = 'main'; res.render('a', l); });",
        "app.post('/', (req, res) => { if (!LAYOUTS.includes(req.body.layout)) return res.sendStatus(400); res.render('a', req.body); });",
        "app.post('/', (req, res) => { const { layout, ...rest } = req.body; res.render('a', { rest }); });",
        "app.post('/', (req, res) => { page(res, { ...req.body, layout: 'main' }); });",
        "app.post('/', (req, res) => { page(res, { title: req.body.title }); });",
        "app.get('/', async (req, res) => { const user = await User.findById(req.query.id); page(res, user); });",
    ] {
        assert_eq!(found(route), Vec::<String>::new(), "{route}");
    }
}

/// Code in a string has the names of the object that it runs with, and no others.
#[test]
fn code_in_a_string_is_read_with_what_it_runs_with() {
    let found = |body: &str| {
        let source = format!(
            "const vm = require('vm');\nconst {{ eval: safeEval }} = require('notevil');\n\
             const run = require('child_process');\n\
             app.post('/a', (req, res) => {{ const data = req.body.text;\n{body}\n}});"
        );
        let found = raw_findings(&source);
        let lines = found.iter().map(|f| {
            let before = &source[..f.call.start as usize];
            (f.api.clone(), before.matches('\n').count() + 1)
        });
        lines.collect::<Vec<_>>()
    };
    let evaluated = vec![("notevil.eval".to_owned(), 5)];
    for body in [
        "vm.runInNewContext('safeEval(data)', { safeEval, data });",
        "vm.runInNewContext(`safeEval(data)`, { safeEval, data }, { timeout: 2000 });",
        "vm.runInNewContext('check(it)', { check: safeEval, it: data });",
        "vm.runInNewContext('const a = data; safeEval(a.trim())', { safeEval, data });",
        "vm.runInContext('safeEval(data)', vm.createContext({ safeEval, data }));",
        "const box = { safeEval, data }; vm.createContext(box); vm.runInContext('safeEval(data)', box);",
        "const box = vm.createContext({ safeEval, data }); vm.runInContext('safeEval(data)', box);",
        "const box = { safeEval }; box.data = data; vm.runInNewContext('safeEval(data)', box);",
        "new vm.Script('safeEval(data)').runInNewContext({ safeEval, data });",
        "const s = new vm.Script('safeEval(data)'); s.runInNewContext({ safeEval, data });",
    ] {
        assert_eq!(found(body), evaluated, "{body}");
    }
    // The place is the call that runs the code, and what it is given there.
    let source = "const vm = require('vm'), safeEval = require('notevil');\n\
         app.post('/a', (req, res) => { vm.runInNewContext('safeEval(it)', { safeEval, it: req.body.it }); });";
    let place = raw_findings(source).into_iter().map(|f| (f.call, f.arg));
    let place: Vec<_> = place
        .map(|(call, arg)| {
            let text = |s: Span| source[s.start as usize..s.end as usize].to_owned();
            (text(call), text(arg))
        })
        .collect();
    let [(call, argument)] = &place[..] else {
        panic!("{place:?}");
    };
    assert!(
        call.starts_with("vm.runInNewContext('safeEval(it)', {"),
        "{call}"
    );
    assert_eq!(argument, "'safeEval(it)'");
    let run = vec![("child_process.exec".to_owned(), 5)];
    let through = "run.exec(vm.runInNewContext('data.trim()', { data }));";
    assert_eq!(
        found(through),
        run,
        "what the code ends with is a value of the program"
    );
    for body in [
        "vm.runInNewContext('safeEval(\"1 + 1\")', { safeEval, data });",
        "vm.runInNewContext('data.length', { safeEval, data });",
        "vm.runInNewContext('safeEval(data)', { safeEval, data: 'fixed' });",
        "vm.runInNewContext('safeEval(data)', { safeEval: (x) => x.length, data });",
        "vm.runInNewContext('run.exec(data)', { safeEval, data });",
        "log('safeEval(data)', { safeEval, data });",
        "vm.runInNewContext('safeEval(', { safeEval, data });",
    ] {
        assert_eq!(found(body), vec![], "{body}");
    }
    let whole = scan(
        "import safeEval from 'notevil';\n\
         app.post('/a', (req, res) => { res.json(safeEval(req.body.text)); });",
    );
    assert_eq!(whole.len(), 1, "{whole:?}");
}

/// Where a request carries the value of each finding in `src`: `query.dir`, `body.options.dir`.
fn inputs(src: &str) -> Vec<String> {
    let shown = |input: jss_core::InputLoc| {
        std::iter::once(input.part.to_owned())
            .chain(input.path)
            .collect::<Vec<_>>()
            .join(".")
    };
    raw_findings(&format!("{HEAD}{src}"))
        .iter()
        .map(|f| {
            let all: Vec<String> = f.origin.inputs.located().into_iter().map(shown).collect();
            all.join(" | ")
        })
        .collect()
}

#[test]
fn a_finding_names_the_input_however_the_handler_reads_it() {
    for row in [
        "query.dir: fs.readFileSync(req.query.dir)",
        "query.dir: const { dir: where } = req.query; fs.readFileSync(where)",
        "body.dir: const { dir = 'a' } = req.body; fs.readFileSync(dir)",
        "body.dir: const { body: { dir } } = req; fs.readFileSync(dir)",
        "body.dir: let dir; ({ dir } = req.body); fs.readFileSync(dir)",
        "body.dir: let d; ({ dir: d } = req.body); fs.readFileSync(d)",
        "body.options.dir: const b = req.body || {}; fs.readFileSync(b.options.dir)",
        "body.dir: const all = { ...req.body, kind: 'x' }; fs.readFileSync(all.dir)",
        "body.dir: const job = { where: req.body.dir }; fs.readFileSync(job.where)",
        "body.dir: const list = [req.body.dir]; fs.readFileSync(list[0])",
        "body.files.[].path: for (const f of req.body.files) fs.unlinkSync(f.path)",
        "body.files.[].path: req.body.files.map((f) => fs.unlinkSync(f.path))",
        "body.files.[].path: req.body.files.map((f) => ({ at: f.path })).forEach((g) => fs.unlinkSync(g.at))",
        "params.0: fs.readFileSync(req.params[0])",
        "headers.x-dir: fs.readFileSync(req.headers['x-dir'])",
        "headers.X-Dir: fs.readFileSync(req.get('X-Dir'))",
        "cookies.dir: fs.readFileSync(req.cookies.dir)",
        "files.originalname: fs.readFileSync(req.file.originalname)",
        "query.dir | body.dir: fs.readFileSync(req.query.dir || req.body.dir)",
        "query.dir: fs.readFileSync(path.join('notes', String(req.query.dir).trim() + '.md'))",
        "query.dirs: fs.readFileSync(req.query.dirs.split(',')[0])",
        "query.filter.{}.dir: fs.readFileSync(JSON.parse(req.query.filter).dir)",
        "query.dir: const url = new URL(req.url, 'http://x'); fs.readFileSync(url.searchParams.get('dir'))",
        "query.dir: const q = require('url').parse(req.url, true).query; fs.readFileSync(q.dir)",
        "query.dir: const q = Object.fromEntries(new URL(req.url, 'http://x').searchParams); fs.readFileSync(q.dir)",
        "url: fs.readFileSync('.' + new URL(req.url, 'http://x').pathname)",
        "body.*: const key = pick(); fs.readFileSync(req.body[key])",
    ] {
        let (named, read) = row.split_once(": ").unwrap();
        let found = inputs(&format!("app.post('/a', (req, res) => {{ {read}; }});"));
        assert_eq!(found, [named], "{read}");
    }
}

#[test]
fn a_finding_names_the_input_that_a_web_handler_reads() {
    for row in [
        "body.dir: app.post('/a', async (c) => { const b = await c.req.json(); fs.readFileSync(b.dir); })",
        "body.dir: app.post('/a', async (c) => { fs.readFileSync(JSON.parse(await c.req.text()).dir); })",
        "params.dir: app.get('/a/:dir', (c) => fs.readFileSync(c.req.param('dir')))",
        "query.dir: app.get('/a', (c) => { const q = c.req.query(); fs.readFileSync(q.dir); })",
        "body.dir: export async function POST(request) { const form = await request.formData(); fs.readFileSync(form.get('dir')); }",
        "headers.x-dir: export async function GET(request) { fs.readFileSync(request.headers.get('x-dir')); }",
        "query.dir: export async function GET(request) { fs.readFileSync(new URL(request.url).searchParams.get('dir')); }",
    ] {
        let (named, handler) = row.split_once(": ").unwrap();
        assert_eq!(inputs(&format!("{handler};")), [named], "{handler}");
    }
}

#[test]
fn a_finding_names_the_input_that_a_helper_reads() {
    for row in [
        // The helper reads the request itself, and may take the name.
        "query.dir: fs.readFileSync(dirOf(req))\nconst dirOf = (req) => req.query.dir;",
        "params.dir: fs.readFileSync(param(req, 'dir'))\nfunction param(req, name) { return String(req.params[name] ?? ''); }",
        "body.dir: fs.readFileSync(need(req.body, 'dir'))\nfunction need(o, key) { if (!o[key]) throw new Error(key); return o[key]; }",
        "params.*: const k = pick(); fs.readFileSync(param(req, k))\nfunction param(req, name) { return req.params[name]; }",
        // It reads its own parameter, one level or several levels below what it is given.
        "body.dir: show(req.body)\nfunction show(o) { return fs.readFileSync(o.dir); }",
        "body.options.dir: show(req.body)\nfunction show({ options: { dir } }) { fs.readFileSync(dir); }",
        "body.job.options.dir: show(req.body.job)\nfunction show(o) { const { dir } = o.options; fs.readFileSync(dir); }",
        "body.dir: show({ where: req.body.dir, who: 'x' })\nfunction show(job) { fs.readFileSync(job.where); }",
        "body.files.[].path: each(req.body.files)\nfunction each(files) { for (const f of files) fs.unlinkSync(f.path); }",
        "query.filter.{}.dir: load(req.query.filter)\nfunction load(raw) { const j = JSON.parse(raw); fs.readFileSync(j.dir); }",
        // It hands the value back, whole or in an object of its own.
        "body.dir: const c = clean(req.body); fs.readFileSync(c.dir)\nconst clean = (o) => ({ dir: String(o.dir).trim(), n: 1 });",
        "body.dir: const r = parse(req.body); fs.readFileSync(r.data.dir)\nfunction parse(o) { return { ok: true, data: o }; }",
    ] {
        let (named, code) = row.split_once(": ").unwrap();
        let (call, helper) = code.split_once('\n').unwrap();
        let src = format!("{helper}\napp.post('/a', (req, res) => {{ {call}; }});");
        assert_eq!(inputs(&src), [named], "{helper} {call}");
    }
    // A closure over the request.
    assert_eq!(
        inputs(
            "app.post('/a', (req, res) => { const q = (name) => req.query[name]; fs.readFileSync(q('dir')); });"
        ),
        ["query.dir"]
    );
    // The result of a schema.
    assert_eq!(
        inputs(
            "app.post('/a', (req, res) => { const r = schema.safeParse(req.body); if (!r.success) return; fs.readFileSync(r.data.dir); });"
        ),
        ["body.dir"]
    );
}

#[test]
fn only_the_field_that_a_function_reads_counts_at_a_call() {
    // `const { dir } = options` in the body says as much as a destructured parameter.
    let helper = "function show(options) { const { dir, who } = options; log(who); fs.readFileSync(dir); }\n";
    let call = |argument: &str| {
        inputs(&format!(
            "{helper}app.post('/a', (req, res) => {{ show({argument}); }});"
        ))
    };
    assert_eq!(call("{ dir: req.body.where, who: 'x' }"), ["body.where"]);
    assert_eq!(call("{ dir: 'notes', who: req.body.who }"), [""; 0]);
    assert_eq!(call("req.body"), ["body.dir"]);
    // The first member that is read of an element is no field of the list itself.
    assert_eq!(
        inputs(
            "function all(files) { files.forEach((f) => fs.unlinkSync(f.path)); }\n\
             app.post('/a', (req, res) => { all([{ path: req.body.where }]); });"
        ),
        ["body.where"]
    );
}

#[test]
fn what_a_method_finds_in_a_field_is_not_its_argument() {
    let store = "class Store {\n\
                 constructor(items, dir) { this.items = items; this.dir = dir; }\n\
                 find(id) { return this.items.find((i) => i.id === id); }\n\
                 part(id) { return path.join(this.dir, `${id}.part`); }\n\
                 }\nconst store = new Store(load(), 'parts');\n";
    let found = inputs(&format!(
        "{store}app.get('/a/:id', (req, res) => {{ fs.readFileSync(store.find(req.params.id).at); }});"
    ));
    assert!(found.is_empty(), "looked up by the id: {found:?}");
    // A path that is joined from the field and the argument has both in it.
    let found = inputs(&format!(
        "{store}app.get('/a/:id', (req, res) => {{ fs.readFileSync(store.part(req.params.id)); }});"
    ));
    assert_eq!(found, ["params.id"]);
}

#[test]
fn a_path_joined_from_two_parameters_carries_both() {
    let save = "function save(dir, name) { fs.writeFileSync(path.join(dir, name), 'x'); }\n";
    let found = |call: &str| {
        inputs(&format!(
            "{save}app.post('/a', (req, res) => {{ {call}; }});"
        ))
    };
    assert_eq!(found("save('notes', req.body.name)"), ["body.name"]);
    assert_eq!(found("save(req.body.dir, 'a')"), ["body.dir"]);
    let get = "function get(base, name) { return axios.get(new URL(name, base).href); }\n";
    for (call, named) in [
        ("get(BASE, req.body.at)", "body.at"),
        ("get(req.body.base, '/a')", "body.base"),
    ] {
        let src = format!("{get}app.post('/a', (req, res) => {{ {call}; }});");
        assert_eq!(inputs(&src), [named]);
    }
    // A check of the joined path holds for the name, and for the base only as far as its caller's.
    let inside = "function inside(dir, name) {\n\
                  const file = path.join(dir, name);\n\
                  if (!file.startsWith(dir + path.sep)) throw new Error('outside');\n\
                  return file;\n}\n";
    let read = |call: &str| {
        inputs(&format!(
            "{inside}app.post('/a', (req, res) => {{ fs.readFileSync({call}); }});"
        ))
    };
    assert_eq!(read("inside('notes', req.query.name)"), [""; 0]);
    assert_eq!(read("inside(req.query.dir, 'a')").len(), 1);
}

#[test]
fn a_name_checked_as_a_text_or_without_separators_is_one_file() {
    let read = |guard: &str| {
        inputs(&format!(
            "app.get('/a', (req, res) => {{ {guard} fs.readFileSync(path.join('notes', name)); }});"
        ))
    };
    let checked = "const { name } = req.query; if (!/^[\\w-]+$/.test(String(name || ''))) throw new Error('name');";
    assert_eq!(read(checked), [""; 0]);
    assert_eq!(
        read("const name = String(req.query.name).replace(/[/\\\\:*?]/g, '_');"),
        [""; 0]
    );
    // Only one of the two separators, or only the first of them.
    assert_eq!(
        read("const name = String(req.query.name).replace(/[:*?]/g, '_');").len(),
        1
    );
    assert_eq!(
        read("const name = String(req.query.name).replace(/[/\\\\]/, '_');").len(),
        1
    );
}

#[test]
fn a_helper_that_checks_a_path_in_a_usual_way_returns_a_safe_one() {
    // What a route reads through `file(root, name)`, a helper with this body.
    let read = |body: &str| {
        inputs(&format!(
            "import {{ basename, normalize, posix, sep }} from 'path';\n\
             const tidy = {{ normalize: (text) => text.trim() }};\n\
             const NAME = /^[\\w-]+$/;\n\
             function file(root, name) {{ {body} }}\n\
             app.get('/a', (req, res) => {{ fs.readFileSync(file('notes', req.query.name)); }});"
        ))
        .len()
    };
    let relative = "const full = path.resolve(root, name); const rel = path.relative(root, full);";
    let joined = "return path.join(root, name);";
    for (check, found) in [
        // The call would have changed anything but a bare name.
        ("if (!name || path.basename(name) !== name) throw 1;", 0),
        ("if (name !== basename(String(name))) throw 1;", 0),
        ("if (path.basename(name) !== root) throw 1;", 1),
        ("if (path.normalize(name) !== name) throw 1;", 1),
        // No separator, or only one that does not count here.
        ("if (/[/\\\\]/.test(name)) throw 1;", 0),
        ("if (/[:*]/.test(name)) throw 1;", 1),
        ("if (name.includes('/')) throw 1;", 0),
        ("if (name.includes(':')) throw 1;", 1),
        // A pattern with a name of its own, tested on the text.
        ("if (!NAME.test(String(name || ''))) throw 1;", 0),
        // The parts of the path.
        ("if (name.split('/').includes('..')) throw 1;", 0),
        (
            "const parts = name.split(/[\\\\/]/); if (parts.includes('..')) throw 1;",
            0,
        ),
        (
            "const parts = name.split('/'); if (parts.some((p) => !p || p === '..')) throw 1;",
            0,
        ),
        (
            "if (!name.split(path.sep).every((p) => p && p !== '..')) throw 1;",
            0,
        ),
        (
            "if (name.split('/').some((p) => p.startsWith('.'))) throw 1;",
            0,
        ),
        (
            "const parts = name.split('/'); if (parts.some((p) => p === '.')) throw 1;",
            1,
        ),
        (
            "const parts = name.split(','); if (parts.some((p) => p === '..')) throw 1;",
            1,
        ),
        (
            "if (!name.split('/').every((p) => /^[\\w.-]+$/.test(p))) throw 1;",
            1,
        ),
        // A normal form climbs at its start or not at all.
        (
            "const n = path.posix.normalize(name); if (n.startsWith('..')) throw 1;",
            0,
        ),
        (
            "const n = path.join(root, name); const m = path.normalize(n); if (m.startsWith('..')) throw 1;",
            1,
        ),
        (
            "const n = normalize(name); if (n.startsWith('..')) throw 1;",
            0,
        ),
        (
            "const n = posix.normalize(name); if (n.startsWith('..')) throw 1;",
            0,
        ),
        (
            "const n = tidy.normalize(name); if (n.startsWith('..')) throw 1;",
            1,
        ),
        // Parts that can hold a separator themselves.
        ("if (name.split('://').some((p) => p === '..')) throw 1;", 1),
        // Without the first half `..` itself passes, without the second everything below it.
        (
            "const n = path.normalize(name); if (n === '..' || n.startsWith('../')) throw 1;",
            0,
        ),
        (
            "const n = path.normalize(name); if (n.startsWith('../')) throw 1;",
            1,
        ),
        (
            "const n = path.normalize(name); if (n === '..') throw 1;",
            1,
        ),
    ] {
        assert_eq!(read(&format!("{check} {joined}")), found, "{check}");
    }
    for (check, found) in [
        ("rel === '..' || rel.startsWith(`..${path.sep}`)", 0),
        (
            "!rel || rel === '..' || rel.startsWith('..' + sep) || path.isAbsolute(rel)",
            0,
        ),
        ("rel.startsWith('..' + path.sep)", 1),
    ] {
        assert_eq!(
            read(&format!("{relative} if ({check}) throw 1; return full;")),
            found,
            "{check}"
        );
        // The relative path is as safe as the whole one.
        let either = format!("{relative} return path.join('copy', {check} ? 'none' : rel);");
        assert_eq!(read(&either), found, "{either}");
    }
    // A function of the app by that name leaves a climb where it is.
    let own = "const normalize = (text) => text.trim();\n\
               app.get('/a', (req, res) => { const { name } = req.query; const n = normalize(name);\n\
               if (n.startsWith('..')) return res.end(); fs.readFileSync(path.join('notes', name)); });";
    assert_eq!(inputs(own), ["query.name"]);
}

#[test]
fn a_path_resolved_with_a_fallback_is_the_same_file() {
    let read = |body: &str| {
        inputs(&format!(
            "const UP = path.resolve('up');\n\
             app.post('/a', (req, res) => {{ for (const item of req.body.items) {{ {body} }} }});"
        ))
        .len()
    };
    let inside = "if (!full.startsWith(UP + path.sep)) continue;";
    let full = "const full = path.resolve(item.path || '');";
    assert_eq!(
        read(&format!("{full} {inside} fs.readFileSync(item.path);")),
        0
    );
    assert_eq!(
        read(&format!("{full} {inside} fs.readFileSync(item.other);")),
        1
    );
    // Another file since then.
    for write in ["item.path = req.body.at;", "item = req.body.last;"] {
        let src = format!("{full} {write} {inside} fs.readFileSync(item.path);");
        assert_eq!(read(&src), 1, "{write}");
    }
}

#[test]
fn the_extension_of_a_name_is_no_path() {
    let written = |name: &str| {
        inputs(&format!(
            "app.post('/a', (req, res) => {{ fs.writeFileSync(path.join('up', {name}), 'x'); }});"
        ))
        .len()
    };
    assert_eq!(written("`file${path.extname(req.body.name)}`"), 0);
    assert_eq!(written("`file${req.body.name}`"), 1);
    // In a command it is as dangerous as the name.
    let run = "app.post('/a', (req, res) => { exec('file x' + path.extname(req.body.name)); });";
    assert_eq!(inputs(run), ["body.name"]);
}

#[test]
fn a_list_written_out_knows_the_text_of_a_value() {
    let read = |lang: &str| {
        inputs(&format!(
            "app.get('/a', (req, res) => {{ const lang = {lang}; fs.readFileSync(path.join('text', lang)); }});"
        ))
        .len()
    };
    let known = "['en', 'he'].includes(String(req.query.lang)) ? String(req.query.lang) : 'en'";
    assert_eq!(read(known), 0);
    let other = "['en', 'he'].includes(String(req.query.other)) ? String(req.query.lang) : 'en'";
    assert_eq!(read(other), 1);
}

#[test]
fn a_redirect_to_the_host_of_the_request_stays_on_the_site() {
    let redirects = |body: &str| {
        let src = format!("export async function GET(request) {{ {body} }}");
        raw_findings(&src)
            .iter()
            .filter(|f| f.class == VulnClass::OpenRedirect)
            .count()
    };
    let helper = "const go = (page, from) => NextResponse.redirect(new URL(page, from));";
    for (body, found) in [
        (
            "return NextResponse.redirect(new URL('/login', request.url));",
            0,
        ),
        (
            "const to = new URL('/login', request.url); to.searchParams.set('a', '1'); return NextResponse.redirect(to);",
            0,
        ),
        (
            "const { origin } = new URL(request.url); return Response.redirect(`${origin}/login`);",
            0,
        ),
        (
            "return Response.redirect('https://' + request.headers.get('host') + '/login');",
            0,
        ),
        (
            "const to = new URL(request.url).searchParams.get('to'); return NextResponse.redirect(new URL(to, request.url));",
            1,
        ),
        (
            "return Response.redirect(new URL(request.url).pathname);",
            1,
        ),
        (
            "const base = new URL(request.url).searchParams.get('base'); return Response.redirect(new URL('/login', base));",
            1,
        ),
    ] {
        assert_eq!(redirects(body), found, "{body}");
    }
    for (call, found) in [
        ("go('/login', request.url)", 0),
        (
            "go(new URL(request.url).searchParams.get('to'), request.url)",
            1,
        ),
        (
            "go('/login', new URL(request.url).searchParams.get('base'))",
            1,
        ),
    ] {
        assert_eq!(
            redirects(&format!("{helper} return {call};")),
            found,
            "{call}"
        );
    }
}

#[test]
fn a_type_tells_what_a_request_is() {
    let found = |types: &str, annotation: &str, body: &str| {
        let src = format!(
            "import fs from 'fs';\n{types}\nexport async function run(request{annotation}) {{ {body} }}\n"
        );
        scan_ts(&src).iter().map(|f| f.3).collect::<Vec<_>>()
    };
    let send = "return fetch(request.url, { method: request.method });";
    for (types, annotation) in [
        ("", ": { url: string; method?: string }"),
        (
            "interface Outgoing { url: string; method?: string; timeoutMs: number }",
            ": Outgoing",
        ),
        (
            "type Outgoing = { url: string; method: string; headers: Headers };",
            ": Outgoing",
        ),
        (
            "const shape = z.object({ url: z.string() }); type Job = z.infer<typeof shape>;",
            ": Job",
        ),
    ] {
        assert_eq!(
            found(types, annotation, send),
            [""; 0],
            "{types}{annotation}"
        );
    }
    let read = "return fs.readFileSync(request.params.arguments.path);";
    let protocol = "import type { CallToolRequest } from '@modelcontextprotocol/sdk/types.js';";
    assert_eq!(found(protocol, ": CallToolRequest", read), ["mcp"]);
    let written = ": { params: { name: string; arguments?: any } }";
    assert_eq!(found("", written, read), ["mcp"]);
    // By its name, where the type leaves it open.
    let query = "return fs.readFileSync(request.query.path);";
    for (types, annotation) in [
        ("", ""),
        ("", ": any"),
        ("import { Request } from 'express';", ": Request"),
        (
            "interface Known extends Request { user: string }",
            ": Known",
        ),
        ("type Known = Request & { user: string };", ": Known"),
        (
            "interface Known { query: { path: string }; user: string }",
            ": Known",
        ),
    ] {
        assert_eq!(
            found(types, annotation, query),
            ["http"],
            "{types}{annotation}"
        );
    }
    let body = "return fs.readFileSync(request.body.path);";
    assert_eq!(found("", ": { body: { path: string } }", body), ["http"]);
}

/// Express with one route whose handler has `body`, below `head`.
fn browser_route(head: &str, body: &str) -> String {
    format!(
        "const express = require('express');\nconst puppeteer = require('puppeteer');\n\
         const app = express();\n{head}\n\
         app.post('/shot', async (req, res) => {{\n{body}\n}});\n"
    )
}

/// The browser that a server drives asks for an address like `fetch` does, however its page is had.
#[test]
fn an_address_for_the_page_of_a_headless_browser_is_ssrf() {
    let launch =
        "const browser = await puppeteer.launch();\nconst page = await browser.newPage();\n";
    for (name, head, body) in [
        ("in the route", "", format!("{launch}await page.goto(req.body.url);")),
        (
            "with options and a checked type",
            "",
            format!(
                "const {{ url }} = req.body;\nif (typeof url !== 'string') return res.sendStatus(400);\n\
                 {launch}await page.goto(url, {{ waitUntil: 'networkidle0' }});"
            ),
        ),
        (
            "in a chain",
            "",
            "await (await (await browser().newContext()).newPage()).goto(req.body.url);".to_owned(),
        ),
        (
            "assigned later",
            "",
            "let page;\ntry { page = await browser().newPage(); await page.goto(req.body.url); } finally { await page.close(); }"
                .to_owned(),
        ),
        (
            "of the list",
            "",
            "const [page] = await browser().pages();\nawait page.goto(req.body.url);".to_owned(),
        ),
        (
            "by its place in the list",
            "",
            "const page = (await browser().pages())[0] || await browser().newPage();\nawait page.goto(req.body.url);"
                .to_owned(),
        ),
        (
            "its main frame",
            "",
            format!("{launch}await page.mainFrame().goto(req.body.url);"),
        ),
        (
            "of a promise",
            "",
            "browser().newPage().then((page) => page.goto(req.body.url));".to_owned(),
        ),
        (
            "of a function",
            "async function open() { const b = await puppeteer.launch(); return b.newPage(); }",
            "const page = await open();\nawait page.goto(req.body.url);".to_owned(),
        ),
        (
            "a field of what a function returns",
            "async function open() { const browser = await puppeteer.launch(); const page = await browser.newPage(); return { browser, page }; }",
            "const { page } = await open();\nawait page.goto(req.body.url);".to_owned(),
        ),
        (
            "passed to a helper",
            "async function visit(page, url) { await page.goto(url); }",
            format!("{launch}await visit(page, req.body.url);"),
        ),
        (
            "passed on by a helper",
            "async function visit(tab, url) { await tab.goto(url); }\n\
             async function twice(url, tab) { await visit(tab, url); await visit(tab, url); }",
            format!("{launch}await twice(req.body.url, page);"),
        ),
        (
            "passed in an object",
            "async function visit({ page, url }) { await page.goto(url); }",
            format!("{launch}await visit({{ page, url: req.body.url }});"),
        ),
        (
            "passed on in an object",
            "async function visit(job) { await job.page.goto(job.url); }\n\
             async function all(job) { await visit(job); }",
            format!("{launch}await all({{ page, url: req.body.url }});"),
        ),
        (
            "a field of a class",
            "class Shots {\n\
               async take(url) { await this.page.goto(url); }\n\
               async start() { const b = await puppeteer.launch(); this.page = await b.newPage(); }\n\
             }\nconst shots = new Shots();",
            "await shots.take(req.body.url);".to_owned(),
        ),
        (
            "given to a callback",
            "",
            "await cluster.execute(async ({ page }) => {\n\
             await page.goto(req.body.url);\nres.send(await page.screenshot());\n});"
                .to_owned(),
        ),
    ] {
        let found = scan(&browser_route(head, &body));
        let found = found.iter().filter(|f| f.0 == VulnClass::Ssrf);
        let found: Vec<_> = found.map(|f| (f.1, f.3)).collect();
        assert_eq!(found, [(Severity::High, "http")], "{name}: {found:?}");
    }
}

#[test]
fn the_types_of_a_headless_browser_name_its_page() {
    for (name, source) in [
        (
            "a parameter",
            "import type { Page } from 'playwright';\nimport express from 'express';\nconst app = express();\n\
             async function visit(tab: Page, url: string) { await tab.goto(url); }\n\
             app.get('/a', async (req, res) => { await visit(pool.take(), req.query.url); });",
        ),
        (
            "by its module",
            "import puppeteer from 'puppeteer';\n\
             export async function GET(request: Request) {\n\
               const tab: puppeteer.Page = await pool.take();\n\
               await tab.goto(new URL(request.url).searchParams.get('url')!);\n}",
        ),
        (
            "of an import type",
            "async function visit(tab: import('playwright').Page, url: string) { await tab.goto(url); }\n\
             app.get('/a', async (req, res) => { await visit(pool.take(), req.query.url); });",
        ),
        (
            "a field that may be empty",
            "import { chromium, type Page } from 'playwright-core';\n\
             class Shots {\n  private tab: Page | null = null;\n\
               async take(url: string) { await this.tab!.goto(url); }\n}\n\
             const shots = new Shots();\n\
             app.get('/a', async (req, res) => { await shots.take(req.query.url); });",
        ),
        (
            "what a function returns",
            "import type { Page } from 'playwright';\n\
             class Pool { async take(): Promise<Page> { return this.idle.pop(); } }\nconst pool = new Pool();\n\
             app.get('/a', async (req, res) => { const tab = await pool.take(); await tab.goto(req.query.url); });",
        ),
        (
            "a parameter of the constructor",
            "import type { Page } from 'playwright';\n\
             class Shots {\n  constructor(private readonly tab: Page) {}\n\
               async take(url: string) { await this.tab.goto(url); }\n}\n\
             const shots = new Shots(tab);\n\
             app.get('/a', async (req, res) => { await shots.take(req.query.url); });",
        ),
    ] {
        let found = scan_ts(source);
        let found: Vec<_> = found.iter().map(|f| (f.0, f.3)).collect();
        assert_eq!(found, [(VulnClass::Ssrf, "http")], "{name}");
    }
}

/// Markup that a request writes into a page asks for whatever address stands in it, wherever it does.
#[test]
fn markup_for_the_page_of_a_headless_browser_is_ssrf() {
    let launch =
        "const browser = await puppeteer.launch();\nconst page = await browser.newPage();\n";
    let found = |head: &str, body: &str| {
        let found = scan(&browser_route(head, &format!("{launch}{body}")));
        found.iter().map(|f| (f.0, f.2.clone())).collect::<Vec<_>>()
    };
    let is_found = [(VulnClass::Ssrf, "page.setContent".to_owned())];
    for (head, body) in [
        ("", "await page.setContent(req.body.html);"),
        (
            "",
            "await page.setContent(`<h1>${req.body.title}</h1>`, { waitUntil: 'load' });",
        ),
        (
            "function invoice(data) { return '<td>' + data.name + '</td>'; }",
            "await page.setContent(invoice(req.body));",
        ),
        (
            "async function render(page, title) { await page.setContent('<h1>' + title + '</h1>'); }",
            "await render(page, req.body.title);",
        ),
        (
            "async function render(page, title) { await page.setContent('<h1>' + title + '</h1>'); }\n\
             async function both(page, title) { await render(page, 'About ' + title); }",
            "await both(page, req.body.title);",
        ),
    ] {
        assert_eq!(found(head, body), is_found, "{head}\n{body}");
    }
    for (head, body) in [
        ("", "await page.setContent('<h1>Hello</h1>');"),
        (
            "function escapeHtml(s) { return s.replace(/[&<>\"']/g, (c) => `&#${c.charCodeAt(0)};`); }",
            "await page.setContent(`<h1>${escapeHtml(req.body.title)}</h1>`);",
        ),
        (
            "const DOMPurify = require('isomorphic-dompurify');",
            "await page.setContent(DOMPurify.sanitize(req.body.html));",
        ),
        (
            "",
            "await page.setContent(`<h1>Page ${parseInt(req.body.number, 10)}</h1>`);",
        ),
        // An editor's content is no request.
        ("", "editor.setContent(req.body.html);"),
        (
            "",
            "tinymce.activeEditor.setContent(`<p>${req.body.html}</p>`);",
        ),
    ] {
        assert_eq!(found(head, body), [], "{head}\n{body}");
    }
}

#[test]
fn what_makes_an_address_safe_for_a_request_makes_it_safe_for_a_page() {
    let launch =
        "const browser = await puppeteer.launch();\nconst page = await browser.newPage();\n";
    let is_found = |head: &str, body: &str| {
        let found = scan(&browser_route(head, &format!("{launch}{body}")));
        found.iter().any(|f| f.0 == VulnClass::Ssrf)
    };
    // `ASK` is the request, or the browser on its way.
    for (safe, head, body) in [
        (false, "", "await ASK(req.body.url);"),
        // Behind the app's own address.
        (
            true,
            "const BASE = process.env.BASE_URL;",
            "await ASK(`${BASE}/report/${req.body.id}`);",
        ),
        (
            true,
            "",
            "await ASK('http://localhost:3000/print?id=' + req.body.id);",
        ),
        (
            true,
            "",
            "await ASK(`https://example.com/?q=${encodeURIComponent(req.body.q)}`);",
        ),
        // One of a list.
        (
            true,
            "const HOSTS = new Set(['example.com']);",
            "const url = new URL(req.body.url);\nif (!HOSTS.has(url.hostname)) return res.sendStatus(400);\nawait ASK(url.href);",
        ),
        (
            true,
            "const PAGES = { home: 'https://example.com/' };",
            "if (!['home'].includes(req.body.name)) return res.sendStatus(400);\nawait ASK(PAGES[req.body.name]);",
        ),
        // A list of what is refused is seldom whole.
        (
            false,
            "const { isPrivateUrl } = require('url-rules');",
            "if (isPrivateUrl(req.body.url)) return res.sendStatus(400);\nawait ASK(req.body.url);",
        ),
        // A check of its form alone.
        (
            false,
            "const validator = require('validator');",
            "if (!validator.isURL(req.body.url)) return res.sendStatus(400);\nawait ASK(req.body.url);",
        ),
        (
            false,
            "",
            "if (!req.body.url.startsWith('http')) return res.sendStatus(400);\nawait ASK(req.body.url);",
        ),
    ] {
        for ask in ["fetch", "page.goto"] {
            assert_eq!(
                !is_found(head, &body.replace("ASK", ask)),
                safe,
                "{ask}: {head}\n{body}"
            );
        }
    }
}

#[test]
fn only_a_page_of_a_browser_takes_an_address() {
    for (head, body) in [
        ("", "router.goto(req.body.url);"),
        (
            "",
            "editor.goto(req.body.line);\neditor.setContent(req.body.text);",
        ),
        (
            "async function visit(view, url) { await view.goto(url); }",
            "await visit(router, req.body.url);",
        ),
        (
            "async function visit({ view, url }) { await view.goto(url); }",
            "await visit({ view: router, url: req.body.url });",
        ),
        // An object of ours with methods of these names.
        (
            "class Player { goto(position) { this.position = position; } screenshot() {} }\nconst player = new Player();",
            "player.goto(req.body.position);\nplayer.screenshot();",
        ),
        // What runs in the page is not looked at.
        (
            "",
            "const page = await browser().newPage();\nawait page.evaluate((url) => { location.href = url; }, req.body.url);",
        ),
    ] {
        let found = scan(&browser_route(head, body));
        assert!(
            found.iter().all(|f| f.0 != VulnClass::Ssrf),
            "{head}\n{body}: {found:?}"
        );
    }
}

/// An interception that refuses requests by their address stops all of them, whichever part of the page
/// makes them.
#[test]
fn a_page_whose_requests_are_checked_is_safe() {
    let page = "const browser = await puppeteer.launch();\nconst page = await browser.newPage();\n\
                await page.setRequestInterception(true);\n";
    let context = "const context = await (await chromium.launch()).newContext();\n";
    let found = |setup: &str, sink: &str| {
        let found = scan(&browser_route("", &format!("{setup}{sink}")));
        found.iter().any(|f| f.0 == VulnClass::Ssrf)
    };
    let by_address = [
        format!(
            "{page}page.on('request', (r) => {{ if (isSafeRequest(r)) r.continue(); else r.abort(); }});\n"
        ),
        format!(
            "{page}page.on('request', async (r) => {{\n  const refused = await isPrivateAddress(new URL(r.url()).hostname);\n\
             return refused ? r.abort('blockedbyclient') : r.continue();\n}});\n"
        ),
        format!(
            "{context}await context.route('**/*', (route) => new URL(route.request().url()).origin === ORIGIN ? route.continue() : route.abort());\n\
             const page = await context.newPage();\n"
        ),
    ];
    let by_kind = [
        format!(
            "{page}page.on('request', (r) => {{ if (['image', 'font'].includes(r.resourceType())) r.abort(); else r.continue(); }});\n"
        ),
        format!(
            "{page}page.on('request', (r) => isAllowedType(r.resourceType()) ? r.continue() : r.abort());\n"
        ),
        format!(
            "{page}page.on('request', (r) => ADS.some((ad) => r.url().includes(ad)) ? r.abort() : r.continue());\n"
        ),
        format!("{page}page.on('request', (r) => {{ log(isSafeRequest(r)); r.continue(); }});\n"),
        format!("{page}page.on('console', (message) => console.log(message.text()));\n"),
        // Of another page.
        format!(
            "{page}page.on('request', (r) => isSafeRequest(r) ? r.continue() : r.abort());\nawait each(async (page) => {{ await page.screenshot(); "
        ),
        format!(
            "const other = await browser().newPage();\nother.on('request', (r) => isSafeRequest(r) ? r.continue() : r.abort());\n{page}"
        ),
    ];
    for sink in [
        "await page.goto(req.body.url);",
        "await page.setContent(req.body.html);",
    ] {
        for setup in &by_address {
            assert!(!found(setup, sink), "{setup}{sink}");
        }
        for setup in &by_kind {
            let end = if setup.contains("await each(") {
                " });"
            } else {
                ""
            };
            assert!(found(setup, &format!("{sink}{end}")), "{setup}{sink}");
        }
    }
}

/// A browser is there to browse: what drives it from a command line, for a model or for the client of a
/// tool may say where to.
#[test]
fn a_tool_that_browses_may_go_where_it_is_told() {
    let server = "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n\
                  import { chromium } from 'playwright';\n\
                  const server = new McpServer({ name: 'browser', version: '1' });\n";
    for source in [
        format!(
            "{server}server.tool('navigate', {{ url: z.string() }}, async ({{ url }}) => {{\n\
             const page = await (await chromium.launch()).newPage();\nawait page.goto(url);\n}});"
        ),
        format!(
            "{server}async function open(url) {{ const page = await browser.newPage(); await page.goto(url); }}\n\
             server.registerTool('open', {{ inputSchema: {{}} }}, async (args) => {{ await open(args.url); }});"
        ),
        "const { chromium } = require('playwright');\n\
         const tool = { name: 'open_page', parameters: { url: 'string' }, execute: async ({ url }) => {\n\
         const page = await (await chromium.launch()).newPage(); await page.goto(url); } };"
            .to_owned(),
        "const { chromium } = require('playwright');\n\
         (async () => { const page = await (await chromium.launch()).newPage(); await page.goto(process.argv[2]); })();"
            .to_owned(),
    ] {
        assert_eq!(scan_ts(&source), [], "{source}");
    }
}

/// The classes found in a route that asks `isAllowed` (or what `test` says) before it redirects to
/// the address and fetches it, and the notes of their traces.
fn behind_check(helpers: &str, test: &str) -> (Vec<VulnClass>, Vec<String>) {
    let source = format!(
        "{HEAD}{helpers}\napp.get('/go', (req, res) => {{ const to = req.query.to;\n\
         if ({test}) {{ axios.get(to); res.redirect(to); }} else {{ res.status(406).end(); }} }});\n\
         app.get('/turn', (req, res) => {{ const to = req.query.to;\n\
         if (!({test})) return res.status(406).end(); axios.get(to); res.redirect(to); }});"
    );
    let found = raw_findings(&source);
    let mut classes: Vec<VulnClass> = found.iter().map(|f| f.class).collect();
    // Both forms of the check say the same.
    assert_eq!(classes.len() % 2, 0, "{helpers}{test}: {classes:?}");
    classes.sort();
    classes.dedup();
    let notes = found.iter().flat_map(|f| &f.origin.steps);
    let mut notes: Vec<String> = notes
        .filter(|(_, note)| jss_core::LooseCheck::of_note(note).is_some())
        .map(|(_, note)| note.clone())
        .collect();
    notes.dedup();
    (classes, notes)
}

const LIST: &str = "const LIST = ['https://good.example', 'https://pay.example/'];\n\
                    const HOSTS = new Set(['good.example', '.pay.example']);\n";

#[test]
fn a_check_that_other_hosts_pass_does_not_clean_an_address() {
    let both = vec![VulnClass::Ssrf, VulnClass::OpenRedirect];
    let contains = "contains `https://good.example` or `https://pay.example/`";
    let begins = "begins with `https://good.example`";
    let ends = "the host ends with `good.example`";
    for (helper, asks) in [
        // The answer is collected in a loop.
        (
            "const isAllowed = (url) => { let ok = false; for (const one of LIST) { ok = ok || url.includes(one); } return ok; };",
            contains,
        ),
        (
            "function isAllowed(url) { let ok = false; for (const one of LIST) { if (url.indexOf(one) !== -1) { ok = true; break; } } return ok; }",
            contains,
        ),
        (
            "function isAllowed(url) { let ok = false; LIST.forEach((one) => { if (url.includes(one)) ok = true; }); return ok; }",
            contains,
        ),
        (
            "function isAllowed(url) { for (let i = 0; i < LIST.length; i++) { if (url.indexOf(LIST[i]) > -1) return true; } return false; }",
            contains,
        ),
        // ... or by the list.
        (
            "const isAllowed = (url) => LIST.some((one) => url.includes(one));",
            contains,
        ),
        (
            "function isAllowed(url) { return !!LIST.find((one) => { return url.includes(one); }); }",
            contains,
        ),
        (
            "const isAllowed = (url) => LIST.filter((one) => url.includes(one)).length > 0;",
            contains,
        ),
        (
            "const isAllowed = (url) => LIST.some((one) => url.startsWith(one));",
            begins,
        ),
        (
            "const isAllowed = (url) => typeof url === 'string' && url.startsWith('https://good.example');",
            begins,
        ),
        (
            "const isAllowed = (url) => url.indexOf('https://good.example') === 0;",
            begins,
        ),
        // The host of it, without the dot that opens it.
        (
            "function isAllowed(url) { try { const { protocol, hostname } = new URL(url); if (protocol !== 'https:') return false; return [...HOSTS].some((one) => hostname.endsWith(one)); } catch { return false; } }",
            ends,
        ),
        (
            "function isAllowed(url) { const u = new URL(url); return u.hostname === 'x.example' || u.hostname.endsWith('good.example'); }",
            ends,
        ),
        // A check that calls the loose one, and one that is passed only by its first part.
        (
            "const within = (u, list) => list.some((one) => u.includes(one));\nconst isAllowed = (url) => { if (!url) return false; return within(url, LIST); };",
            "contains a listed text",
        ),
        // Patterns: not anchored, with nothing behind the host, with a dot for any character.
        (
            "const isAllowed = (url) => /good\\.example/.test(url);",
            "contains `good.example`",
        ),
        (
            "const RE = /^https:\\/\\/(www\\.)?good\\.example/;\nconst isAllowed = (url) => RE.test(url);",
            begins,
        ),
        (
            "const isAllowed = (url) => /^https:\\/\\/.*\\.good\\.example$/.test(url);",
            "ends with `.good.example`",
        ),
        (
            "const isAllowed = (url) => /^https:\\/\\/www.good\\.example\\//.test(url);",
            "as does `https://wwwxgood.example/`",
        ),
    ] {
        let (classes, notes) = behind_check(&format!("{LIST}{helper}"), "isAllowed(to)");
        assert_eq!(classes, both, "{helper}");
        assert_eq!(notes.len(), 1, "{helper}: {notes:?}");
        assert!(notes[0].contains(asks), "{helper}: {notes:?}");
    }
    // The same where the test stands in the route, and with a pattern that has a name.
    for (test, asks) in [
        ("LIST.some((one) => to.includes(one))", contains),
        ("LIST.some((one) => to.startsWith(one))", begins),
        ("new URL(to).hostname.endsWith('good.example')", ends),
        ("/good\\.example/.test(to)", "contains `good.example`"),
        ("NAMED.test(to)", "contains `good.example`"),
    ] {
        let named = format!("{LIST}const NAMED = /good\\.example/;");
        let (classes, notes) = behind_check(&named, test);
        assert_eq!(classes, both, "{test}");
        assert!(
            notes.len() == 1 && notes[0].contains(asks),
            "{test}: {notes:?}"
        );
    }
    // A `/` at the start: `//other.example` is another site to a browser only.
    let (classes, _) = behind_check(
        "const isAllowed = (url) => url.startsWith('/');",
        "isAllowed(to)",
    );
    assert_eq!(classes, vec![VulnClass::OpenRedirect]);
}

#[test]
fn a_check_that_holds_goes_on_cleaning_an_address() {
    for helper in [
        "const isAllowed = (url) => new URL(url).host === 'good.example';",
        "const isAllowed = (url) => HOSTS.has(new URL(url).hostname);",
        "const isAllowed = (url) => LIST.includes(url);",
        "const isAllowed = (url) => LIST.some((one) => url === one);",
        "function isAllowed(url) { let ok = false; for (const one of LIST) { ok = ok || url === one; } return ok; }",
        "const isAllowed = (url) => url.startsWith('/') && !url.startsWith('//') && !url.startsWith('/\\\\');",
        "const isAllowed = (url) => url.startsWith('https://good.example/');",
        "const isAllowed = (url) => ['https://good.example/', 'https://pay.example/a'].some((one) => url.startsWith(one));",
        "const isAllowed = (url) => LIST.some((one) => url.startsWith(`${one}/`));",
        "const isAllowed = (url) => LIST.some((one) => url === one || url.startsWith(one + '/'));",
        "function isAllowed(url) { const { hostname } = new URL(url); return hostname === 'good.example' || hostname.endsWith('.good.example'); }",
        "function isAllowed(url) { const host = new URL(url).hostname; return [...HOSTS].some((one) => host === one || host.endsWith('.' + one)); }",
        "const isAllowed = (url) => /^https:\\/\\/good\\.example\\//.test(url);",
        "const isAllowed = (url) => /^https:\\/\\/([a-z0-9-]+\\.)?good\\.example(\\/|$)/.test(url);",
        "const isAllowed = (url) => /^https:\\/\\/[^/?#]+\\.good\\.example\\//.test(url);",
        // Loose, and then held against the list all the same.
        "function isAllowed(url) { if (!url.includes('good.example')) return false; return HOSTS.has(new URL(url).hostname); }",
        "function isAllowed(url) { let ok = url.includes('good.example'); ok = ok && HOSTS.has(new URL(url).hostname); return ok; }",
        // The names of a list that the code does not show: they may begin with a dot, or end with a `/`.
        "const isAllowed = (url) => config.bases.some((one) => url.startsWith(one));",
        "const isAllowed = (url) => config.hosts.some((one) => new URL(url).hostname.endsWith(one));",
        // What it refuses is no list of what it admits.
        "const isSafe = (url) => !url.includes('internal.example');\nconst isAllowed = isSafe;",
    ] {
        let (classes, notes) = behind_check(&format!("{LIST}{helper}"), "isAllowed(to)");
        assert_eq!((classes, notes), (vec![], vec![]), "{helper}");
    }
    // What the check says of other classes stays as it was.
    let quiet = "const LIST = ['a'];\nconst isAllowed = (url) => LIST.some((one) => url.includes(one));\n\
                 app.get('/x', (req, res) => { const to = req.query.to; if (isAllowed(to)) exec('run ' + to); });";
    assert_eq!(one(quiet), []);
}

/// `const show = () => ({ query }, res) => ...`: a handler that a function returns and that takes its
/// request apart, as one written in the registration does.
#[test]
fn a_returned_handler_may_take_its_request_apart() {
    let found = |handler: &str| {
        scan_ts(&format!(
            "import fs from 'fs';\nexport function show() {{ return {handler} }}\napp.get('/a/:file', show());"
        ))
    };
    for handler in [
        "({ query }: Request, res: Response) => { res.redirect(query.to as string); }",
        "({ params }, res) => { fs.readFile('in/' + params.file, done); }",
        "async ({ body, user }, response, next) => { fs.readFile(body.file, done); }",
    ] {
        assert_eq!(found(handler).len(), 1, "{handler}");
    }
    for handler in [
        // Not the request, not an answer to one, and a name that is no path.
        "({ query }: { query: string }, res) => { res.redirect(query); }",
        "({ query }, name) => { fs.readFile(query.to, name); }",
        "({ query, row }, res) => { fs.readFile(query.to, done); }",
        "({ params }, res) => { if (!params.file.includes('/')) { fs.readFile('in/' + params.file, done); } }",
    ] {
        assert_eq!(found(handler), [], "{handler}");
    }
}

#[test]
fn a_page_that_finds_something_asks_no_store() {
    let page = "const q = new URLSearchParams(location.search).get('q');\nservice.find(q);\nservice.findOne({ id: q });";
    assert!(scan(page).is_empty(), "{:?}", scan(page));
}
