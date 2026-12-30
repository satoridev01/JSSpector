//! What a model proposes, checked against the code (`scan --proposals FILE`).
//!
//! A model may name a place and a request that no rule sees. It decides nothing: a proposal is kept
//! only when the analyzer itself finds the file, the call, the route and the input, and then it is
//! an ordinary finding. The plan, the oracle, the controls, the fix proof and the review are the ones
//! of every finding. A proposal that is dropped is recorded as one word. No text of the model gets
//! into the report: what the finding says is read from the code again.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

use jss_core::ir::Module;
use jss_core::{Auth, EntryLoc, Finding, Severity, SinkLoc, SourceLoc, TraceStep, VulnClass};
use jss_frontend::modules::module_bindings;
use jss_frontend::taint::models::model;
use jss_frontend::{Route, ScanReport, ScanStatus};
use serde::{Deserialize, Serialize};

use crate::verify::{call_arguments, call_named, matching_bracket, place_at};

/// A wrong proposal costs a container and ten minutes, so there are never many.
const MAX_PROPOSALS: usize = 5;
/// The most a file of proposals can hold.
const MAX_BYTES: u64 = 64 * 1024;
/// How many lines beside the one it names a proposal's call may stand.
const NEAR: u32 = 5;

/// What became of one proposal, in the order of the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Outcome {
    /// `taken`, or the word it was dropped for: `no-form`, `too-many`, `no-class`, `no-place`,
    /// `no-route`, `no-input` or `known`.
    pub outcome: &'static str,
    /// The finding that was made of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Why the rules do not have it: `no-rule` (they do not list the call for the class), `no-flow`
    /// (they list it and see no input there) or `no-way` (they see one that no request can carry).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missed: Option<&'static str>,
}

impl Outcome {
    fn dropped(word: &'static str) -> Self {
        Self {
            outcome: word,
            fingerprint: None,
            missed: None,
        }
    }
}

#[derive(Deserialize)]
struct Proposal {
    class: String,
    file: String,
    line: u32,
    call: String,
    handler: Handler,
    route: Option<RouteName>,
    #[serde(default, deserialize_with = "not_empty")]
    tool: Option<String>,
    input: Input,
}

/// `"tool": ""` beside a route: a model fills in every field of the form.
fn not_empty<'de, D: serde::Deserializer<'de>>(field: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(field)?.filter(|text| !text.is_empty()))
}

#[derive(Deserialize)]
struct Handler {
    file: String,
    line: u32,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct RouteName {
    method: String,
    path: String,
}

#[derive(Deserialize)]
struct Input {
    #[serde(rename = "where")]
    part: String,
    name: String,
}

/// The proposals in `path`, unchecked.
pub fn read(path: &Path) -> Result<Vec<serde_json::Value>, String> {
    #[derive(Deserialize)]
    struct Document {
        proposals: Vec<serde_json::Value>,
    }
    let shown = path.display();
    let file = std::fs::File::open(path).map_err(|err| format!("cannot read {shown}: {err}"))?;
    let mut text = String::new();
    file.take(MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|err| format!("cannot read {shown}: {err}"))?;
    if text.len() as u64 > MAX_BYTES {
        return Err(format!("{shown} is larger than {MAX_BYTES} bytes"));
    }
    serde_json::from_str::<Document>(&text)
        .map(|document| document.proposals)
        .map_err(|err| format!("{shown} holds no proposals: {err}"))
}

/// The findings of the proposals that hold, and what became of each one. `drivable` tells whether a
/// request can be sent for a finding of the rules: the proposal for a call that they know but cannot
/// reach is worth a try.
pub fn check(
    root: &Path,
    reports: &[ScanReport],
    proposals: &[serde_json::Value],
    drivable: impl Fn(&Finding) -> bool,
) -> (Vec<Finding>, Vec<Outcome>) {
    let mut taken: Vec<Finding> = Vec::new();
    let mut outcomes = Vec::new();
    if proposals.is_empty() {
        return (taken, outcomes);
    }
    let routes = jss_frontend::inventory(root, reports);
    let gate = Gate {
        root,
        modules: reports
            .iter()
            .filter(|report| report.status == ScanStatus::Scanned)
            .map(|report| (report.rel_path.as_str(), &report.module))
            .collect(),
        routes: &routes,
    };
    for (index, value) in proposals.iter().enumerate() {
        if index >= MAX_PROPOSALS {
            outcomes.push(Outcome::dropped("too-many"));
            continue;
        }
        let checked = gate.finding(value).and_then(|mut finding| {
            // A key of its own: the ordinals of the rules' findings, and with them their
            // fingerprints, stay what they are without the proposals. It has no line, like theirs,
            // so that a place which was decided is known after the next commit.
            finding.key = format!(
                "{}|{}|{}|{}|{}|model|{}|{}",
                finding.class.name(),
                finding.file,
                finding.function,
                finding.sink.api,
                finding.source.expr,
                finding.sink.file.as_deref().unwrap_or_default(),
                finding.sink.arg
            );
            finding.fingerprint = jss_core::finding::fingerprint(&finding.key);
            let of_rules: Vec<&Finding> = reports
                .iter()
                .flat_map(|report| &report.findings)
                .filter(|other| same_call(other, &finding))
                .collect();
            if of_rules.iter().any(|other| drivable(other))
                || taken
                    .iter()
                    .any(|other| same_call(other, &finding) || other.key == finding.key)
            {
                return Err("known");
            }
            let missed = if !of_rules.is_empty() {
                "no-way"
            } else if model()
                .sink_names(finding.class)
                .iter()
                .any(|name| leaf(name) == leaf(&finding.sink.api))
            {
                "no-flow"
            } else {
                "no-rule"
            };
            Ok((finding, missed))
        });
        match checked {
            Ok((finding, missed)) => {
                outcomes.push(Outcome {
                    outcome: "taken",
                    fingerprint: Some(finding.fingerprint.clone()),
                    missed: Some(missed),
                });
                taken.push(finding);
            }
            Err(word) => outcomes.push(Outcome::dropped(word)),
        }
    }
    (taken, outcomes)
}

/// Whether two findings are of one class and of one call.
fn same_call(one: &Finding, other: &Finding) -> bool {
    let file = |finding: &Finding| finding.sink.file.clone().unwrap_or(finding.file.clone());
    let leaf = |finding: &Finding| leaf(&finding.sink.api).to_owned();
    one.class == other.class
        && one.sink.line.abs_diff(other.sink.line) <= 1
        && file(one) == file(other)
        && leaf(one) == leaf(other)
}

/// The last name of an API: `readFile` of `fs.readFile`.
fn leaf(api: &str) -> &str {
    let name = api.trim_end_matches([' ', '=']).trim_end_matches("()");
    name.rsplit('.').next().unwrap_or(name)
}

/// The names of the calls that can have the effect the oracle of `class` looks for. Wider than the
/// packs, which list only what a rule may report on its own: the oracle sees the effect of any of
/// them (for code and templates see [`runs_code`]). `None` for a class whose proof does not start
/// from a value in a request that reaches a call. And for mass assignment: its oracle sees that a
/// `role` was stored, not whether the sender may choose it. The rules report it only where the
/// request goes in as a whole. A model names single fields, and the `role` of a contact in an address
/// book is no flaw.
fn calls_of(class: VulnClass) -> Option<BTreeSet<String>> {
    let more: &[&str] = match class {
        VulnClass::PathTraversal => &[
            "createReadStream",
            "download",
            "file",
            "opendir",
            "opendirSync",
            "outputJson",
            "readFile",
            "readFileSync",
            "readJSON",
            "readTextFile",
            "readTextFileSync",
            "rimraf",
            "send",
            "sendfile",
            "writeTextFile",
        ],
        VulnClass::CommandInjection => &["command", "execAsync", "execPromise", "fork"],
        VulnClass::CodeInjection => &[],
        VulnClass::Ssrf => &[
            "$fetch",
            "axios",
            "fetch",
            "get",
            "getBuffer",
            "goto",
            "got",
            "ky",
            "needle",
            "ofetch",
            "phin",
            "request",
            "superagent",
        ],
        VulnClass::NosqlInjection => &["findByIdAndUpdate", "findOneAndRemove", "where"],
        VulnClass::SqlInjection => &["literal", "queryRaw", "selectRaw", "sql"],
        VulnClass::Xxe => &["parseXmlAsync", "parseXmlStringAsync"],
        VulnClass::OpenRedirect => &["redirect", "sendRedirect"],
        VulnClass::TemplateInjection => &["compile", "render", "renderAsync", "template"],
        VulnClass::Redos => &["RegExp", "match", "search"],
        VulnClass::Xss => &["Response", "html", "send"],
        VulnClass::UnrestrictedUpload => &[],
        _ => return None,
    };
    let known = model().sink_names(class);
    Some(
        known
            .iter()
            .filter(|name| !name.ends_with('='))
            .map(|name| leaf(name).to_owned())
            .chain(more.iter().map(|name| (*name).to_owned()))
            .collect(),
    )
}

/// Whether the call at `start` runs JavaScript, or a template with JavaScript in it. The oracles of
/// these two classes also take a sum that comes back computed for code that ran. That is right for
/// `eval` and for EJS, but the calculator of a project and its letters with sums in them answer the
/// same, and nothing is wrong with them. So the name of a method is not enough here: the call is the
/// language's own, or the file has it from a package of which the rules know such a call.
fn runs_code(class: VulnClass, file: &str, source: &str, start: usize, open: usize) -> bool {
    let written = source.get(start..open).unwrap_or_default().trim();
    let written = written.trim_start_matches("new ").trim_start();
    let written = ["globalThis.", "global.", "window."]
        .iter()
        .find_map(|object| written.strip_prefix(object))
        .unwrap_or(written);
    // Of the language's own calls only these two run a text on a server. The rules also list the ones
    // that load a file (`import(name)`), and no request can prove those.
    if class == VulnClass::CodeInjection && matches!(written, "eval" | "Function") {
        return true;
    }
    let bindings = module_bindings(file, source);
    let first = written.split(['.', '?', '!', '(', '[']).next();
    let family = bindings
        .iter()
        .find(|binding| Some(binding.local.as_str()) == first)
        .and_then(|binding| model().module_family(&binding.module));
    let of_its_package = family.is_some_and(|family| {
        model().sink_names(class).iter().any(|name| {
            name.strip_prefix(family)
                .is_some_and(|rest| rest.starts_with(['.', '(']))
        })
    });
    let name = leaf(written);
    let of_an_object = model().method_sink(name).is_some_and(|sink| {
        let imported = |package: &String| bindings.iter().any(|it| it.module == *package);
        sink.class == class && (sink.requires.is_empty() || sink.requires.iter().any(imported))
    });
    // `script.runInContext(..)`: only a script of Node's `vm` has these.
    let of_a_script = class == VulnClass::CodeInjection && name.starts_with("runIn");
    of_its_package || of_an_object || of_a_script
}

/// How bad a finding of the class is, the way the packs rate most of its calls.
fn severity(class: VulnClass) -> Severity {
    match class {
        VulnClass::CommandInjection | VulnClass::CodeInjection => Severity::Critical,
        VulnClass::Xss | VulnClass::OpenRedirect | VulnClass::Redos => Severity::Medium,
        _ => Severity::High,
    }
}

struct Gate<'a> {
    root: &'a Path,
    /// The files that the analyzer read: sources of the checkout, no test, example, vendored or
    /// generated file.
    modules: BTreeMap<&'a str, &'a Module>,
    routes: &'a [Route],
}

/// The function that answers a request.
struct Entry<'a> {
    route: &'a Route,
    method: String,
    /// The path of the route, or the name of the tool.
    path: String,
    auth: Auth,
    file: String,
    function: String,
    line: u32,
    /// The last line, when the function is written inside another one.
    last: Option<u32>,
}

impl Gate<'_> {
    /// The finding that a proposal is, or the word for what is missing in the code.
    fn finding(&self, value: &serde_json::Value) -> Result<Finding, &'static str> {
        let proposal = Proposal::deserialize(value).map_err(|_| "no-form")?;
        let class = VulnClass::ALL
            .into_iter()
            .find(|class| class.name() == proposal.class)
            .ok_or("no-class")?;
        let names = calls_of(class).ok_or("no-class")?;
        let text = self.source(&proposal.file).ok_or("no-place")?;
        let (from, to) = quoted(&text, &proposal.call, proposal.line).ok_or("no-place")?;
        let of_code = matches!(
            class,
            VulnClass::CodeInjection | VulnClass::TemplateInjection
        );
        let proves = |file: &str, text: &str, (mut from, to): (usize, usize)| {
            loop {
                let (start, open, _) = call_named(text, &names, from, to)?;
                let runs = !of_code || runs_code(class, file, text, start, open);
                if runs && !self.is_declared(file, text, start, open) {
                    return Some((start, open));
                }
                from = open + 1;
            }
        };
        let (sink_file, text, start, open) = match proves(&proposal.file, &text, (from, to)) {
            Some((start, open)) => (proposal.file.clone(), text, start, open),
            None => self
                .inside(&proposal.file, &text, (from, to), proves)
                .ok_or("no-class")?,
        };
        let entry = self.entry(&proposal).ok_or("no-route")?;
        let handler_file = self.source(&entry.file).ok_or("no-route")?;
        let handler = function_text(&handler_file, entry.line, entry.last).ok_or("no-route")?;
        let (expr, at) = self
            .input(&proposal.input, &entry, &handler_file, handler)
            .ok_or("no-input")?;

        let (line, col) = place_at(&text, start).ok_or("no-place")?;
        let (source_line, source_col) = place_at(&handler_file, at).ok_or("no-input")?;
        let locals = given_to(&handler_file, handler, &proposal.input.name);
        let kind = if entry.route.kind == "mcp" {
            "mcp"
        } else {
            "http"
        };
        let mut finding = Finding {
            sink: SinkLoc {
                file: (sink_file != entry.file).then_some(sink_file),
                api: callee(&text, start, open),
                arg: argument(&text, open, &locals),
                line,
                col,
            },
            file: entry.file,
            class,
            severity: model().cap(kind, severity(class)),
            confidence: "heuristic",
            auth: Auth::NoneDetected,
            function: entry.function,
            entry: Some(format!("{} {}", entry.method, entry.path)),
            entry_at: Some(match &entry.route.at {
                Some((file, line)) => EntryLoc {
                    file: file.clone(),
                    line: *line,
                },
                None => EntryLoc {
                    file: entry.route.file.clone(),
                    line: entry.route.line,
                },
            }),
            source: SourceLoc {
                kind,
                expr,
                line: source_line,
                col: source_col,
                inputs: Vec::new(),
            },
            stored_by: None,
            trace: locals
                .into_iter()
                .map(|(name, line, col)| TraceStep {
                    file: None,
                    line,
                    col,
                    note: format!("assigned to `{name}`"),
                })
                .collect(),
            key: String::new(),
            fingerprint: String::new(),
        };
        jss_frontend::routes::raise_auth(&mut finding, entry.auth);
        Ok(finding)
    }

    /// The dangerous call inside a function of the project that a proposal names instead of it
    /// (`readIfThere(path)`), with the text of its file.
    fn inside(
        &self,
        file: &str,
        text: &str,
        (from, to): (usize, usize),
        proves: impl Fn(&str, &str, (usize, usize)) -> Option<(usize, usize)>,
    ) -> Option<(String, String, usize, usize)> {
        let before = text.get(..from + text.get(from..to)?.find('(')?)?;
        let name = before
            .rsplit(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '$' | '.')))
            .next()?;
        let (file, function) = jss_core::ir::resolve_reference(&self.modules, file, name)?;
        let functions = &self.modules.get(file.as_str())?.functions;
        let line = functions.iter().find(|known| known.name == function)?.line;
        let text = self.source(&file)?;
        let (start, open) = proves(&file, &text, function_text(&text, line, None)?)?;
        Some((file, text, start, open))
    }

    /// Whether a function of the project begins here, `eval(text) { .. }` in a class: that is no call.
    fn is_declared(&self, file: &str, text: &str, start: usize, open: usize) -> bool {
        let written = text.get(start..open).unwrap_or_default().trim();
        let line = place_at(text, start).map(|(line, _)| line);
        self.modules.get(file).is_some_and(|module| {
            let mut functions = module.functions.iter();
            functions.any(|it| leaf(&it.name) == written && Some(it.line) == line)
        })
    }

    /// The text of a file that the analyzer read, by the path that it has in the checkout. The
    /// analyzer follows no link and leaves nothing outside in its list.
    fn source(&self, file: &str) -> Option<String> {
        self.modules.contains_key(file).then_some(())?;
        std::fs::read_to_string(self.root.join(file)).ok()
    }

    /// The entry point that the route reader has for the handler of a proposal. Without one there
    /// is nothing to send a request to: a route that only the model names is not enough. Of several,
    /// the one that the model names is taken, else the nearest one, and of those the one with the
    /// weakest authentication.
    fn entry(&self, proposal: &Proposal) -> Option<Entry<'_>> {
        let handler = &proposal.handler;
        let near = |file: &str, line: u32| file == handler.file && line.abs_diff(handler.line) <= 2;
        let named = |route: &Route| match (&proposal.tool, &proposal.route) {
            (Some(tool), _) => route.path == *tool,
            (None, Some(name)) => {
                let path = jss_frontend::routes::openapi_path(&name.path);
                (route.method.eq_ignore_ascii_case(&name.method) || route.method == "ANY")
                    && route.path.trim_end_matches('/') == path.trim_end_matches('/')
            }
            (None, None) => false,
        };
        let mut found = self
            .routes
            .iter()
            .filter(|route| (route.kind == "mcp") == proposal.tool.is_some())
            .flat_map(|route| {
                std::iter::once((&route.handler_ref, route.auth))
                    .chain(route.handler_refs.iter().map(|(name, auth)| (name, *auth)))
                    .filter_map(move |(reference, auth)| self.handled(route, reference, auth))
            })
            .filter(|entry| {
                near(&entry.route.file, entry.route.line)
                    || near(&entry.file, entry.line)
                    || (entry.file == handler.file
                        && ((!handler.name.is_empty()
                            && leaf(&entry.function) == leaf(&handler.name))
                            || self.lines(entry).contains(&handler.line)))
            })
            .min_by_key(|entry| {
                let beside = entry.line.abs_diff(handler.line);
                (!named(entry.route), beside, entry.auth)
            })
            .or_else(|| self.dispatched(proposal))?;
        // A bare server chooses by the address itself. The request goes to the path that the model
        // names when that file compares with it.
        if let Some(wanted) = &proposal.route
            && is_bare(found.route)
            && self.quotes(&found.route.file, &wanted.path)
        {
            found.path = jss_frontend::routes::openapi_path(&wanted.path);
            found.method = ["POST", "PUT", "PATCH", "DELETE"]
                .into_iter()
                .find(|verb| wanted.method.eq_ignore_ascii_case(verb))
                .unwrap_or("GET")
                .to_owned();
        }
        Some(found)
    }

    /// The lines of the function that answers a request.
    fn lines(&self, entry: &Entry<'_>) -> std::ops::RangeInclusive<u32> {
        let last = entry.last.or_else(|| {
            let text = self.source(&entry.file)?;
            let (_, end) = function_text(&text, entry.line, None)?;
            Some(place_at(&text, end)?.0)
        });
        entry.line..=last.unwrap_or(entry.line)
    }

    /// Whether a file has `text` as a string of its own.
    fn quotes(&self, file: &str, text: &str) -> bool {
        self.source(file).is_some_and(|source| {
            ['"', '\'', '`']
                .iter()
                .any(|quote| source.contains(&format!("{quote}{text}{quote}")))
        })
    }

    /// Where the function that `reference` names stands.
    fn handled<'r>(&self, route: &'r Route, reference: &str, auth: Auth) -> Option<Entry<'r>> {
        if let Some((first, last)) = route.lines {
            return Some(Entry {
                route,
                method: route.method.clone(),
                path: route.path.clone(),
                auth,
                file: route.file.clone(),
                function: reference.to_owned(),
                line: first,
                last: Some(last),
            });
        }
        let (file, function) =
            jss_core::ir::resolve_reference(&self.modules, &route.file, reference)?;
        let line = self
            .modules
            .get(file.as_str())?
            .functions
            .iter()
            .find(|known| known.name == function)?
            .line;
        Some(Entry {
            route,
            method: route.method.clone(),
            path: route.path.clone(),
            auth,
            file,
            function,
            line,
            last: None,
        })
    }

    /// The function that answers one tool or one path of a server with one handler for all of them
    /// (`setRequestHandler(CallToolRequestSchema, ..)`, `createServer(..)`). The route reader has only
    /// that handler: the tool or the path has to stand in its file, and the function that is named
    /// in the code.
    fn dispatched(&self, proposal: &Proposal) -> Option<Entry<'_>> {
        let handler = &proposal.handler;
        let route = self
            .routes
            .iter()
            .find(|route| match (&proposal.tool, &proposal.route) {
                (Some(tool), _) => {
                    route.path.ends_with("CallToolRequestSchema")
                        && is_name(tool)
                        && self.quotes(&route.file, tool)
                }
                (None, Some(name)) => is_bare(route) && self.quotes(&route.file, &name.path),
                (None, None) => false,
            })?;
        let functions = &self.modules.get(handler.file.as_str())?.functions;
        let function = functions.iter().find(|known| {
            known.line.abs_diff(handler.line) <= 2
                || (!handler.name.is_empty() && leaf(&known.name) == leaf(&handler.name))
        })?;
        Some(Entry {
            route,
            method: route.method.clone(),
            path: proposal.tool.clone().unwrap_or(route.path.clone()),
            auth: route.auth,
            file: handler.file.clone(),
            function: function.name.clone(),
            line: function.line,
            last: None,
        })
    }

    /// How the engine writes the input of a proposal, and where the handler reads it. The handler
    /// reads the value itself, or it hands on what holds it (`save(req.body)`) and the name stands
    /// somewhere in the code. A value that nobody reads reaches nothing.
    fn input(
        &self,
        input: &Input,
        entry: &Entry<'_>,
        source: &str,
        handler: (usize, usize),
    ) -> Option<(String, usize)> {
        let name = input.name.as_str();
        let first = |names: &[&str]| names.iter().find_map(|it| used(source, handler, it, false));
        let slot = |name: &str| entry.path.contains(&format!("{{{name}}}"));
        let mcp = entry.route.kind == "mcp";
        if input.part == "path" && !mcp && !slot(name) {
            // The rest of the address, or the address itself: it has no name.
            return match first(&["params"]) {
                Some(at) if slot("wildcard") => Some(("req.params.wildcard".to_owned(), at)),
                _ => Some((
                    "req.url".to_owned(),
                    first(&["url", "originalUrl", "nextUrl", "pathname"])?,
                )),
            };
        }
        if !is_name(name) {
            return None;
        }
        let (expr, holders): (_, &[&str]) = match (input.part.as_str(), mcp) {
            ("argument", true) => (
                format!("{{ {name} }}"),
                &["arguments", "args", "params", "input"],
            ),
            ("path", false) => (format!("req.params.{name}"), &["params"]),
            ("query", false) => (
                format!("req.query.{name}"),
                &["query", "searchParams", "url"],
            ),
            ("json" | "form", false) => (
                format!("req.body.{name}"),
                &["body", "json", "formData", "parseBody", "readBody"],
            ),
            ("header", false) => (
                format!("req.headers['{}']", name.to_ascii_lowercase()),
                &["headers"],
            ),
            ("cookie", false) => (format!("req.cookies.{name}"), &["cookies", "headers"]),
            ("file", false) => (format!("req.files.{name}"), &["files", "file", "formData"]),
            _ => return None,
        };
        let at = used(source, handler, name, false).or_else(|| {
            let at = holders
                .iter()
                .find_map(|it| used(source, handler, it, true))?;
            self.modules
                .keys()
                .filter_map(|file| self.source(file))
                .any(|text| words(&text, (0, text.len()), name).next().is_some())
                .then_some(at)
        })?;
        Some((expr, at))
    }
}

/// Whether a route is a server of its own (`http.createServer`, the `fetch` of a worker), which gets
/// every request.
fn is_bare(route: &Route) -> bool {
    route.kind == "http"
        && route.method == "ANY"
        && matches!(route.path.as_str(), "/" | "/{wildcard}")
}

/// Whether a text of the model can be the name of a value or a tool.
fn is_name(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '$' | '-'))
}

/// Where a function has `name`; `whole`: not only one member of it (`req.body.title`).
fn used(source: &str, function: (usize, usize), name: &str, whole: bool) -> Option<usize> {
    words(source, function, name).find(|at| {
        let after = source
            .get(at + name.len()..)
            .unwrap_or_default()
            .trim_start();
        !whole || !after.starts_with(['.', '[', '?', ':'])
    })
}

/// Where the call that a proposal quotes stands in `source`: within a few lines of the one it names,
/// or else at the only place that has it. A model writes a long call anew more often than it copies
/// it, so its name and the first argument are enough when the whole text is not there.
fn quoted(source: &str, call: &str, line: u32) -> Option<(usize, usize)> {
    let call = call.trim().trim_end_matches(';');
    let short = call.find('(').map(|open| {
        let rest = call.get(open + 1..).unwrap_or_default();
        let end = rest.find([',', ')']).unwrap_or(rest.len());
        call.get(..open + 1 + end).unwrap_or(call)
    });
    std::iter::once(call)
        .chain(short)
        .find_map(|text| standing(source, text, line))
}

/// Where `text` stands, whatever the spaces and the line breaks are.
fn standing(source: &str, text: &str, line: u32) -> Option<(usize, usize)> {
    let wanted: Vec<char> = text.chars().filter(|ch| !ch.is_whitespace()).collect();
    // `()`: any place has it.
    if wanted.len() < 4 {
        return None;
    }
    let written: Vec<(usize, char)> = source
        .char_indices()
        .filter(|(_, ch)| !ch.is_whitespace())
        .collect();
    let places: Vec<(usize, usize)> = written
        .windows(wanted.len())
        .filter(|window| window.iter().map(|(_, ch)| ch).eq(&wanted))
        .filter_map(|window| {
            let (last, ch) = window.last()?;
            Some((window.first()?.0, last + ch.len_utf8()))
        })
        .collect();
    let distance = |(start, _): &(usize, usize)| {
        place_at(source, *start).map_or(u32::MAX, |(at, _)| at.abs_diff(line))
    };
    match places.as_slice() {
        [only] => Some(*only),
        _ => places
            .iter()
            .min_by_key(|place| distance(place))
            .filter(|place| distance(place) <= NEAR)
            .copied(),
    }
}

/// The function or the registration that begins on `line`, to `last` or to the end of what it opens;
/// to the end of the file where the brackets do not tell (a regular expression with one of them).
fn function_text(source: &str, line: u32, last: Option<u32>) -> Option<(usize, usize)> {
    let begin = |line: u32| {
        let before = usize::try_from(line.checked_sub(1)?).ok()?;
        let start = source
            .split_inclusive('\n')
            .take(before)
            .map(str::len)
            .sum();
        (start < source.len()).then_some(start)
    };
    let start = begin(line)?;
    if let Some(last) = last {
        return Some((start, begin(last + 1).unwrap_or(source.len())));
    }
    let mut at = start;
    loop {
        let (offset, open) = source
            .get(at..)?
            .char_indices()
            .find(|(_, ch)| matches!(ch, '(' | '[' | '{'))?;
        let Some(end) = matching_bracket(source, at + offset, open) else {
            return Some((start, source.len()));
        };
        at = end + 1;
        // The parameters are closed, or a type: the body still comes.
        let next = source.get(at..)?.trim_start();
        if !next.starts_with(['{', '(', '[', ':', '.', '=', '?', '|', '>']) {
            return Some((start, at));
        }
    }
}

/// The places between two others where `name` stands as a word of its own.
fn words<'a>(
    source: &'a str,
    (from, to): (usize, usize),
    name: &'a str,
) -> impl Iterator<Item = usize> + 'a {
    let word = |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '$');
    source
        .get(from..to)
        .unwrap_or_default()
        .match_indices(name)
        .map(move |(at, _)| from + at)
        .filter(move |at| {
            let before = source.get(..*at).and_then(|text| text.chars().next_back());
            let after = source
                .get(at + name.len()..)
                .and_then(|text| text.chars().next());
            !before.is_some_and(word) && !after.is_some_and(word)
        })
}

/// The variables that the handler gives the input to, and where: the name itself, which a
/// destructuring binds, and the one of `const file = path.join(dir, req.query.name)`.
fn given_to(source: &str, handler: (usize, usize), name: &str) -> Vec<(String, u32, u32)> {
    let mut locals: Vec<(String, u32, u32)> = Vec::new();
    for at in words(source, handler, name) {
        let Some((line, col)) = place_at(source, at) else {
            continue;
        };
        let start = source
            .get(..at)
            .and_then(|text| text.rfind('\n'))
            .map_or(0, |end| end + 1);
        let before = source.get(start..at).unwrap_or_default();
        let declared = ["const ", "let ", "var "]
            .iter()
            .filter_map(|keyword| before.rsplit_once(keyword))
            .map(|(_, rest)| rest)
            .min_by_key(|rest| rest.len())
            .and_then(|rest| rest.split_once('='))
            .map(|(local, _)| local.split(':').next().unwrap_or_default().trim());
        for local in [Some(name), declared].into_iter().flatten() {
            let plain = !local.is_empty()
                && local
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '$'));
            if plain && locals.iter().all(|(known, _, _)| known != local) {
                locals.push((local.to_owned(), line, col));
            }
        }
    }
    locals
}

/// The callee as the rules name it: by the family of the module that it is a function of, and else
/// as it is written.
fn callee(source: &str, start: usize, open: usize) -> String {
    let written: String = source
        .get(start..open)
        .unwrap_or_default()
        .trim_start_matches("new ")
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    // `db.collection('x').findOne(...)`: the names of the chain, without its arguments.
    let mut depth = 0usize;
    let names: String = written
        .chars()
        .filter(|ch| {
            match ch {
                '(' | '[' | '<' => depth += 1,
                ')' | ']' | '>' => {
                    depth = depth.saturating_sub(1);
                    return false;
                }
                _ => {}
            }
            depth == 0
        })
        .collect();
    let names = names.replace("?.", ".");
    match names.split_once('.') {
        Some((module, export)) => match model().module_family(module) {
            Some(family) => format!("{family}.{export}"),
            None => names,
        },
        None => names,
    }
}

/// The argument of the call that carries the input, as far as its names tell, or the first one.
fn argument(source: &str, open: usize, locals: &[(String, u32, u32)]) -> String {
    let arguments = call_arguments(source, open).unwrap_or_default();
    let carries = |range: &&std::ops::Range<usize>| {
        locals.iter().any(|(name, _, _)| {
            words(source, (range.start, range.end), name)
                .next()
                .is_some()
        })
    };
    let chosen = arguments
        .iter()
        .find(carries)
        .or(arguments.first())
        .and_then(|range| source.get(range.clone()))
        .unwrap_or_default();
    let line = chosen.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() > 120 {
        let mut cut: String = line.chars().take(117).collect();
        cut.push_str("...");
        cut
    } else {
        line
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::expect_used,
        clippy::panic
    )]

    use super::*;
    use crate::{Analysis, analyze, classes, config};
    use serde_json::{Value, json};
    use std::path::PathBuf;

    /// An app whose handlers hand their input to a registry of actions, which no rule follows.
    const SERVER: &str = "\
const express = require('express');
const notes = require('./notes');
const { signedIn, requireAdmin } = require('./auth');
const app = express();
app.get('/notes/:name', notes.show);
app.get('/drafts/:name', signedIn, notes.draft);
app.get('/backups/:name', requireAdmin, notes.backup);
app.get('/preview', (req, res) => {
  const address = req.query.address;
  run('preview', address).then((page) => res.json({ size: page.length }));
});
app.get('/direct', (req, res) => fs.readFile(req.query.file, (_, text) => res.send(text)));
";
    const NOTES: &str = "\
const { run } = require('./actions');

exports.show = async (req, res) => {
  const wanted = `notes/${req.params.name}`;
  res.send(await run('load', wanted));
};

exports.draft = async (req, res) => {
  res.send(await run('load', req.params.name));
};

exports.backup = async (req, res) => {
  res.send(await run('load', req.params.name));
};

exports.unused = async (req, res) => {
  res.send(await run('load', req.query.name));
};
";
    const ACTIONS: &str = "\
const fs = require('fs/promises');
const actions = new Map();
actions.set('load', async (target) => {
  console.log('load', target);
  return fs.readFile(
    target,
    'utf8',
  );
});
actions.set('preview', async (address) => {
  const answer = await fetch(address);
  return answer.text();
});
exports.run = (name, value) => actions.get(name)(value);
";

    struct App(tempfile::TempDir);

    impl App {
        fn new() -> Self {
            let app = Self(tempfile::tempdir().unwrap());
            app.write("package.json", "{\"dependencies\": {\"express\": \"4\"}}");
            app.write("src/server.js", SERVER);
            app.write("src/notes.js", NOTES);
            app.write("src/actions.js", ACTIONS);
            app.write("test/actions.test.js", ACTIONS);
            app.write("node_modules/dep/index.js", ACTIONS);
            app
        }

        /// The checkout, in a folder that has something beside it.
        fn root(&self) -> PathBuf {
            self.0.path().join("app")
        }

        fn write(&self, file: &str, text: &str) {
            let path = self.root().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }

        fn analysis(&self, proposals: &[Value]) -> Analysis {
            let excludes = config::Excludes::new(&[]).unwrap();
            let loaded = config::Loaded::default();
            analyze(
                &self.root(),
                None,
                classes(&[], &loaded).unwrap(),
                &excludes,
                proposals,
                |root, finding| {
                    crate::verify::undrivable(
                        root,
                        std::slice::from_ref(finding),
                        &crate::verify::ExploitOptions::default(),
                    )
                    .iter()
                    .all(Option::is_none)
                },
            )
            .unwrap()
        }

        /// The word for one proposal.
        fn word(&self, proposal: &Value) -> &'static str {
            self.analysis(std::slice::from_ref(proposal)).proposals[0].outcome
        }

        /// The finding of one proposal.
        fn taken(&self, proposal: &Value) -> Finding {
            let analysis = self.analysis(std::slice::from_ref(proposal));
            let outcome = &analysis.proposals[0];
            assert_eq!(outcome.outcome, "taken", "{proposal}");
            let fingerprint = outcome.fingerprint.clone().unwrap();
            let mut found = analysis.findings.into_iter();
            found
                .find(|finding| finding.fingerprint == fingerprint)
                .unwrap()
        }
    }

    /// `GET /notes/{name}` reads a file: true, and seen by no rule.
    fn proposal() -> Value {
        json!({
            "class": "path-traversal",
            "file": "src/actions.js",
            "line": 5,
            "call": "fs.readFile(target, 'utf8',)",
            "handler": {"file": "src/notes.js", "line": 3, "name": "show"},
            "route": {"method": "GET", "path": "/notes/:name"},
            "input": {"where": "path", "name": "name"},
            "who": "anybody",
            "guard": "none",
            "example": "today.md",
        })
    }

    fn with(changes: &[(&str, Value)]) -> Value {
        let mut proposal = proposal();
        for (pointer, value) in changes {
            *proposal.pointer_mut(pointer).unwrap() = value.clone();
        }
        proposal
    }

    #[test]
    fn a_proposal_that_the_code_confirms_is_an_ordinary_finding() {
        let app = App::new();
        assert!(
            app.analysis(&[])
                .findings
                .iter()
                .all(|finding| finding.sink.file.as_deref() != Some("src/actions.js")),
            "the example must be one that the rules do not see"
        );

        let finding = app.taken(&proposal());

        assert_eq!(finding.class, VulnClass::PathTraversal);
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.auth, Auth::NoneDetected);
        assert_eq!(finding.entry.as_deref(), Some("GET /notes/{name}"));
        let at = finding.entry_at.clone().unwrap();
        assert_eq!((at.file.as_str(), at.line), ("src/server.js", 5));
        assert_eq!(
            (finding.file.as_str(), finding.function.as_str()),
            ("src/notes.js", "show")
        );
        assert_eq!(
            (finding.source.kind, finding.source.expr.as_str()),
            ("http", "req.params.name")
        );
        assert_eq!((finding.source.line, finding.source.col), (4, 38));
        assert_eq!(finding.sink.file.as_deref(), Some("src/actions.js"));
        assert_eq!(
            (finding.sink.api.as_str(), finding.sink.arg.as_str()),
            ("fs.readFile", "target")
        );
        assert_eq!((finding.sink.line, finding.sink.col), (5, 10));
        assert!(
            finding
                .trace
                .iter()
                .any(|step| step.note == "assigned to `wanted`")
        );
        assert_eq!(
            crate::verify::undrivable(
                &app.root().canonicalize().unwrap(),
                &[finding],
                &crate::verify::ExploitOptions::default()
            ),
            [None]
        );
    }

    #[test]
    fn only_a_source_file_of_the_checkout_that_has_the_call_is_a_place() {
        let app = App::new();
        app.write("../outside.js", ACTIONS);
        let outside = app.0.path().join("outside.js");
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            app.root().join("src/actions.js"),
            app.root().join("src/link.js"),
        )
        .unwrap();
        for file in [
            "../outside.js",
            outside.to_str().unwrap(),
            "src/link.js",
            "src/../src/actions.js",
            "test/actions.test.js",
            "node_modules/dep/index.js",
            "src/nothing.js",
            "package.json",
        ] {
            assert_eq!(
                app.word(&with(&[("/file", json!(file))])),
                "no-place",
                "{file}"
            );
        }
        for call in ["fs.readFile(other, 'utf8')", "readFile(targets", "", "()"] {
            assert_eq!(
                app.word(&with(&[("/call", json!(call))])),
                "no-place",
                "{call}"
            );
        }
    }

    #[test]
    fn a_wrong_line_is_corrected_when_one_place_only_has_the_call() {
        let app = App::new();
        let mut finding = app.taken(&with(&[("/line", json!(900))]));
        assert_eq!(finding.sink.line, 5);

        app.write(
            "src/actions.js",
            &format!("{ACTIONS}\n\n\n\n\n\n\n\nexports.again = (target) => fs.readFile(target, 'utf8',);\n"),
        );
        assert_eq!(app.word(&with(&[("/line", json!(900))])), "no-place");
        finding = app.taken(&with(&[("/line", json!(26))]));
        assert_eq!(finding.sink.line, 23);
    }

    #[test]
    fn a_function_of_the_project_stands_for_the_call_inside_it() {
        let app = App::new();
        app.write(
            "src/server.js",
            &format!("{SERVER}app.get('/list', (req, res) => helpers.ifThere(req.query.name));\n")
                .replace(
                    "const app =",
                    "const helpers = require('./helpers'); const app =",
                ),
        );
        app.write(
            "src/helpers.js",
            // The rules do not see which module that is: they have no finding of their own here.
            "\
const files = require(process.env.STORE || 'fs/promises');
exports.ifThere = async (target) => {
  console.log(target);
  return files.readFile(target).catch(() => null);
};
exports.shout = (text) => text.toUpperCase();
",
        );
        let mut proposal = with(&[
            ("/file", json!("src/server.js")),
            ("/line", json!(13)),
            ("/call", json!("helpers.ifThere(req.query.name)")),
            (
                "/handler",
                json!({"file": "src/server.js", "line": 13, "name": ""}),
            ),
            ("/route", json!({"method": "GET", "path": "/list"})),
            ("/input", json!({"where": "query", "name": "name"})),
        ]);
        proposal["tool"] = json!("");
        let finding = app.taken(&proposal);
        assert_eq!(finding.sink.file.as_deref(), Some("src/helpers.js"));
        assert_eq!(
            (finding.sink.api.as_str(), finding.sink.line),
            ("files.readFile", 4)
        );
        app.write(
            "src/server.js",
            &std::fs::read_to_string(app.root().join("src/server.js"))
                .unwrap()
                .replace("ifThere", "shout"),
        );
        proposal["call"] = json!("helpers.shout(req.query.name)");
        assert_eq!(app.word(&proposal), "no-class");
    }

    #[test]
    fn a_long_call_that_the_model_writes_anew_is_the_one_with_its_name_and_first_argument() {
        let app = App::new();
        for call in [
            "return fs.readFile(target, { encoding: 'utf8' });",
            "fs.readFile(\n  target, 'utf8')",
            "fs.readFile(target",
        ] {
            let finding = app.taken(&with(&[("/call", json!(call))]));
            assert_eq!((finding.sink.line, finding.sink.col), (5, 10), "{call}");
            assert_eq!(finding.sink.arg, "target", "{call}");
        }
        // Far from the line that is named, and at two places: which one is not known.
        app.write(
            "src/actions.js",
            &format!("{ACTIONS}\nexports.again = (target) => fs.readFile(target, 'latin1');\n"),
        );
        let far = with(&[
            ("/line", json!(900)),
            ("/call", json!("fs.readFile(target, null)")),
        ]);
        assert_eq!(app.word(&far), "no-place");
    }

    #[test]
    fn a_class_without_a_proof_and_a_call_of_another_class_are_no_class() {
        let app = App::new();
        for class in [
            "jwt-forgery",
            "cross-origin-access",
            "business-logic",
            "sql-injection",
        ] {
            assert_eq!(
                app.word(&with(&[("/class", json!(class))])),
                "no-class",
                "{class}"
            );
        }
        // The rules know this call for the class; still no request can prove it.
        app.write(
            "src/token.js",
            "const jwt = require('jsonwebtoken');\nexports.read = (text) => jwt.verify(text, 'secret');\n",
        );
        let token = with(&[
            ("/class", json!("jwt-forgery")),
            ("/file", json!("src/token.js")),
            ("/line", json!(2)),
            ("/call", json!("jwt.verify(text, 'secret')")),
        ]);
        assert_eq!(app.word(&token), "no-class");
        let harmless = with(&[
            ("/line", json!(4)),
            ("/call", json!("console.log('load', target)")),
        ]);
        assert_eq!(app.word(&harmless), "no-class");
        // A name is no call.
        assert_eq!(
            app.word(&with(&[("/call", json!("fs.readFile"))])),
            "no-class"
        );
        // The oracle sees the effect of more calls than the ones a rule may report on its own.
        app.write(
            "src/actions.js",
            &ACTIONS.replace("fs.readFile(", "Bun.file("),
        );
        let finding = app.taken(&with(&[("/call", json!("Bun.file(target, 'utf8',)"))]));
        assert_eq!(finding.sink.api, "Bun.file");
    }

    /// A proposal for the only call on line 2 of `src/kit.js`, and what the gate says to it.
    fn word_for(app: &App, class: &str, source: &str, call: &str) -> &'static str {
        app.write("src/kit.js", source);
        app.word(&with(&[
            ("/class", json!(class)),
            ("/file", json!("src/kit.js")),
            ("/line", json!(2)),
            ("/call", json!(call)),
        ]))
    }

    #[test]
    fn a_calculator_of_the_project_runs_no_code_of_the_sender() {
        let app = App::new();
        // Each of them answers `2 * 3` with `6`, like code that ran.
        for (source, call) in [
            (
                "const calculator = require('./calculator');\nexports.sum = (text) => calculator.evaluate(text);\n",
                "calculator.evaluate(text)",
            ),
            (
                "const calculator = require('./calculator');\nexports.sum = (text) => calculator.eval(text);\n",
                "calculator.eval(text)",
            ),
            (
                "const vm = require('./machine');\nexports.sum = (text) => vm.compileFunction(text);\n",
                "vm.compileFunction(text)",
            ),
            (
                "\nexports.sum = async (text) => (await import('./calculator.mjs')).sum(text);\n",
                "import('./calculator.mjs')",
            ),
            (
                "\nexports.sum = (text) => require('./calculator').sum(text);\n",
                "require('./calculator')",
            ),
        ] {
            assert_eq!(
                word_for(&app, "code-injection", source, call),
                "no-class",
                "{call}"
            );
        }
        for (source, call) in [
            ("\nexports.sum = (text) => eval(text);\n", "eval(text)"),
            (
                "\nexports.sum = (text) => new Function('return ' + text)();\n",
                "new Function('return ' + text)",
            ),
            (
                "\nexports.sum = (text) => globalThis.eval(text);\n",
                "globalThis.eval(text)",
            ),
            (
                "const vm = require('node:vm');\nexports.sum = (text) => vm.runInNewContext(text);\n",
                "vm.runInNewContext(text)",
            ),
            (
                "import { Script } from 'vm';\nexport const sum = (text) => new Script(text).runInNewContext();\n",
                "new Script(text)",
            ),
            (
                "const box = require('vm');\nexports.sum = (text) => box.compileFunction(text)();\n",
                "box.compileFunction(text)",
            ),
            (
                "\nexports.sum = (script, box) => script.runInContext(box);\n",
                "script.runInContext(box)",
            ),
        ] {
            assert_eq!(
                word_for(&app, "code-injection", source, call),
                "taken",
                "{call}"
            );
        }
        // A method of the project: its own head is no call, and the real one inside is.
        let source = "const calculator = require('./calculator');\nexports.sum = (text) => calculator.eval(text);\n";
        for (inside, word) in [
            ("this.read(text)", "no-class"),
            ("new Function('return ' + text)()", "taken"),
        ] {
            app.write(
                "src/calculator.js",
                &format!(
                    "class Calculator {{\n  eval(text) {{\n    return {inside};\n  }}\n}}\nmodule.exports = new Calculator();\n"
                ),
            );
            let call = "calculator.eval(text)";
            assert_eq!(word_for(&app, "code-injection", source, call), word);
        }
    }

    #[test]
    fn only_a_template_engine_that_the_rules_know_runs_a_template_of_the_sender() {
        let app = App::new();
        for (source, call) in [
            (
                "const letters = require('./letters');\nexports.fill = (text) => letters.render(text, {});\n",
                "letters.render(text, {})",
            ),
            (
                "const letters = require('./letters');\nexports.fill = (text) => letters.renderString(text, {});\n",
                "letters.renderString(text, {})",
            ),
            (
                "const dot = require('./dot');\nexports.fill = (text) => dot.template(text);\n",
                "dot.template(text)",
            ),
            (
                "const mustache = require('mustache');\nexports.fill = (text) => mustache.render(text, {});\n",
                "mustache.render(text, {})",
            ),
        ] {
            assert_eq!(
                word_for(&app, "template-injection", source, call),
                "no-class",
                "{call}"
            );
        }
        for (source, call) in [
            (
                "const ejs = require('ejs');\nexports.fill = (text) => ejs.render(text, {});\n",
                "ejs.render(text, {})",
            ),
            (
                "import { compile } from 'pug';\nexport const fill = (text) => compile(text)({});\n",
                "compile(text)",
            ),
            (
                "import _ from 'lodash';\nexport const fill = (text) => _.template(text)({});\n",
                "_.template(text)",
            ),
            (
                "const { Eta } = require('eta');\nexports.fill = (eta, text) => eta.renderString(text, {});\n",
                "eta.renderString(text, {})",
            ),
        ] {
            assert_eq!(
                word_for(&app, "template-injection", source, call),
                "taken",
                "{call}"
            );
        }
    }

    #[test]
    fn a_field_that_the_project_stores_by_its_name_is_no_mass_assignment() {
        let app = App::new();
        let source = "const { Contact } = require('./models');\nexports.add = (contact) => Contact.create({ name: contact.name, role: contact.role });\n";
        let call = "Contact.create({ name: contact.name, role: contact.role })";
        assert_eq!(word_for(&app, "mass-assignment", source, call), "no-class");
    }

    #[test]
    fn a_handler_without_a_route_of_the_reader_is_no_route() {
        let app = App::new();
        for (line, name) in [(16, "unused"), (900, "nobody")] {
            let handler = json!({"file": "src/notes.js", "line": line, "name": name});
            let proposal = with(&[
                ("/handler", handler),
                ("/route", json!({"method": "GET", "path": "/notes/:name"})),
                ("/input", json!({"where": "query", "name": "name"})),
            ]);
            assert_eq!(app.word(&proposal), "no-route", "{name}");
        }
        let elsewhere = json!({"file": "src/actions.js", "line": 3, "name": "show"});
        assert_eq!(app.word(&with(&[("/handler", elsewhere)])), "no-route");
        // The place of the registration names the handler as well.
        let registered = json!({"file": "src/server.js", "line": 5, "name": ""});
        assert_eq!(
            app.taken(&with(&[("/handler", registered)])).function,
            "show"
        );
    }

    #[test]
    fn the_handler_has_to_read_the_input() {
        let app = App::new();
        for (part, name) in [
            ("path", "title"),
            ("path", "nam"),
            ("path", "wanted"),
            ("path", ""),
            ("query", "name || run('x')"),
            ("query", "title"),
            ("json", "title"),
            ("form", "title"),
            ("header", "x-title"),
            ("cookie", "title"),
            ("file", "title"),
            ("argument", "name"),
            ("cloud", "name"),
        ] {
            let input = json!({"where": part, "name": name});
            assert_eq!(
                app.word(&with(&[("/input", input)])),
                "no-input",
                "{part} {name}"
            );
        }
    }

    #[test]
    fn a_call_of_the_rules_is_known_unless_no_request_reaches_it() {
        let app = App::new();
        let direct = with(&[
            ("/file", json!("src/server.js")),
            ("/line", json!(12)),
            (
                "/call",
                json!("fs.readFile(req.query.file, (_, text) => res.send(text))"),
            ),
            (
                "/handler",
                json!({"file": "src/server.js", "line": 12, "name": ""}),
            ),
            ("/route", json!({"method": "GET", "path": "/direct"})),
            ("/input", json!({"where": "query", "name": "file"})),
        ]);
        assert_eq!(app.word(&direct), "known");
        let root = app.root().canonicalize().unwrap();
        let excludes = config::Excludes::new(&[]).unwrap();
        let selection = classes(&[], &config::Loaded::default()).unwrap();
        let unreached =
            analyze(&root, None, selection, &excludes, &[direct], |_, _| false).unwrap();
        assert_eq!(unreached.proposals[0].outcome, "taken");
        assert_eq!(unreached.proposals[0].missed, Some("no-way"));

        let twice = app.analysis(&[proposal(), proposal()]);
        let words: Vec<&str> = twice.proposals.iter().map(|it| it.outcome).collect();
        assert_eq!(words, ["taken", "known"]);
    }

    #[test]
    fn the_reason_why_the_rules_missed_it_is_recorded() {
        let app = App::new();
        let analysis = app.analysis(&[proposal()]);
        assert_eq!(analysis.proposals[0].missed, Some("no-flow"));
        app.write(
            "src/actions.js",
            &ACTIONS.replace("fs.readFile(", "loader.outputJson("),
        );
        let analysis = app.analysis(&[with(&[("/call", json!("loader.outputJson(target"))])]);
        assert_eq!(analysis.proposals[0].missed, Some("no-rule"));
        let analysis = app.analysis(&[with(&[("/call", json!("loader.nothing(target"))])]);
        assert_eq!(analysis.proposals[0].missed, None);
    }

    #[test]
    fn five_proposals_are_looked_at_and_the_form_is_kept() {
        let app = App::new();
        let mut proposals = vec![
            json!("text"),
            json!({"class": "ssrf"}),
            Value::Null,
            json!([]),
            json!(1),
        ];
        proposals.push(proposal());
        let analysis = app.analysis(&proposals);
        let words: Vec<&str> = analysis.proposals.iter().map(|it| it.outcome).collect();
        assert_eq!(
            words,
            [
                "no-form", "no-form", "no-form", "no-form", "no-form", "too-many"
            ]
        );

        let file = app.root().join("proposals.json");
        std::fs::write(&file, json!({"proposals": [proposal()]}).to_string()).unwrap();
        assert_eq!(read(&file).unwrap(), [proposal()]);
        for wrong in ["", "[]", "{\"proposals\": 1}"] {
            std::fs::write(&file, wrong).unwrap();
            assert!(read(&file).is_err(), "{wrong}");
        }
        std::fs::write(
            &file,
            format!("{{\"proposals\": []}}{}", " ".repeat(70_000)),
        )
        .unwrap();
        assert!(read(&file).unwrap_err().contains("larger"));
    }

    #[test]
    fn who_may_send_the_request_is_read_from_the_routes() {
        let app = App::new();
        let at = |line: u32, name: &str| {
            with(&[
                (
                    "/handler",
                    json!({"file": "src/notes.js", "line": line, "name": name}),
                ),
                ("/route", json!({"method": "GET", "path": "/notes/:name"})),
            ])
        };
        let draft = app.taken(&at(8, "draft"));
        assert_eq!(
            (draft.entry.as_deref(), draft.auth),
            (Some("GET /drafts/{name}"), Auth::User)
        );
        let backup = app.taken(&at(12, "backup"));
        assert_eq!(
            (backup.auth, backup.severity),
            (Auth::Admin, Severity::Medium)
        );
    }

    #[test]
    fn the_findings_of_the_rules_stay_as_they_are() {
        let app = App::new();
        let without = app.analysis(&[]);
        let proposed = app.analysis(&[proposal()]);
        assert!(!without.findings.is_empty());
        assert_eq!(proposed.findings.len(), without.findings.len() + 1);
        assert!(proposed.findings.starts_with(&without.findings));
        assert!(without.proposals.is_empty());

        // A second call of the same API with the same input in the same function: a rule has the
        // first one, and each keeps a fingerprint of its own.
        app.write(
            "src/bare.js",
            "\
const http = require('http');
const fs = require('fs');
http.createServer((req, res) => {
  fs.readFile(req.url, (_, text) => res.end(text));
  const kept = new WeakRef({ file: req.url });
  fs.readFile(kept.deref().file, (_, text) => res.end(text));
}).listen(8080);
",
        );
        let analysis = app.analysis(&[with(&[
            ("/file", json!("src/bare.js")),
            ("/line", json!(6)),
            ("/call", json!("fs.readFile(kept.deref().file,")),
            (
                "/handler",
                json!({"file": "src/bare.js", "line": 3, "name": ""}),
            ),
            ("/route", json!({"method": "GET", "path": "/*"})),
        ])]);
        let of = |line: u32| {
            let mut found = analysis.findings.iter();
            let place = |it: &&Finding| it.file == "src/bare.js" && it.sink.line == line;
            found.find(place).unwrap()
        };
        assert_eq!(of(4).source.expr, of(6).source.expr);
        assert_ne!(of(4).fingerprint, of(6).fingerprint);
    }

    #[test]
    fn a_finding_is_the_same_after_its_lines_have_moved() {
        let app = App::new();
        let before = app.taken(&proposal());
        app.write("src/actions.js", &format!("// moved\n\n{ACTIONS}"));
        app.write("src/notes.js", &format!("// moved\n{NOTES}"));
        let after = app.taken(&with(&[("/line", json!(7)), ("/handler/line", json!(4))]));
        assert_eq!((before.sink.line, after.sink.line), (5, 7));
        assert_eq!(before.fingerprint, after.fingerprint);

        // The same words at two lines are one finding, too.
        let twice = "actions.set('again', async (target) => {\n  log(\n);\n  await fs.readFile(target);\n\n\n  return fs.readFile(target);\n});\n";
        app.write("src/actions.js", &format!("{twice}{ACTIONS}"));
        let at = |line: u32| {
            with(&[
                ("/line", json!(line)),
                ("/call", json!("fs.readFile(target)")),
            ])
        };
        let analysis = app.analysis(&[at(4), at(7)]);
        let words: Vec<&str> = analysis.proposals.iter().map(|it| it.outcome).collect();
        assert_eq!(words, ["taken", "known"]);
    }

    #[test]
    fn the_address_itself_is_a_path_input() {
        let app = App::new();
        app.write(
            "src/bare.js",
            "\
const http = require('http');
const { run } = require('./actions');
http.createServer((req, res) => {
  const wanted = req.url.replace(/^\\//, '').split('?')[0];
  run('load', wanted).then((text) => res.end(text));
}).listen(8080);
",
        );
        let mut proposal = with(&[
            (
                "/handler",
                json!({"file": "src/bare.js", "line": 3, "name": ""}),
            ),
            ("/route", json!({"method": "GET", "path": "/*"})),
            ("/input", json!({"where": "path", "name": "req.url"})),
        ]);
        let finding = app.taken(&proposal);
        assert_eq!(finding.entry.as_deref(), Some("ANY /{wildcard}"));
        assert_eq!(finding.source.expr, "req.url");
        assert_eq!((finding.source.line, finding.source.col), (4, 22));

        app.write(
            "src/server.js",
            &format!("{SERVER}app.get('/files/*', (req, res) => run('load', req.params[0]));\n"),
        );
        proposal["handler"] = json!({"file": "src/server.js", "line": 13, "name": ""});
        let finding = app.taken(&proposal);
        assert_eq!(finding.entry.as_deref(), Some("GET /files/{wildcard}"));
        assert_eq!(finding.source.expr, "req.params.wildcard");
    }

    #[test]
    fn a_bare_server_gets_the_request_for_the_path_that_it_compares_with() {
        let app = App::new();
        app.write(
            "src/bare.js",
            "\
const http = require('http');
const { run } = require('./actions');
async function api(req, res, url) {
  const body = await readJson(req);
  if (url.pathname === '/api/open') return res.end(await run('load', body.file));
}
http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname.startsWith('/api')) return api(req, res, url);
  if (url.pathname === '/api/show') {
    run('load', url.searchParams.get('note')).then((text) => res.end(text));
  }
}).listen(8080);
",
        );
        let at = |line: u32, name: &str, method: &str, path: &str, input: Value| {
            with(&[
                (
                    "/handler",
                    json!({"file": "src/bare.js", "line": line, "name": name}),
                ),
                ("/route", json!({"method": method, "path": path})),
                ("/input", input),
            ])
        };
        let file = json!({"where": "json", "name": "file"});
        let note = json!({"where": "query", "name": "note"});
        let finding = app.taken(&at(3, "api", "POST", "/api/open", file.clone()));
        assert_eq!(finding.entry.as_deref(), Some("POST /api/open"));
        assert_eq!(finding.function, "api");
        // The branch inside the one handler, by its own line.
        let finding = app.taken(&at(10, "", "GET", "/api/show", note.clone()));
        assert_eq!(finding.entry.as_deref(), Some("GET /api/show"));
        // A path that the file does not have: only the server itself is known.
        let finding = app.taken(&at(10, "", "GET", "/api/hide", note));
        assert_eq!(finding.entry.as_deref(), Some("ANY /{wildcard}"));
        assert_eq!(
            app.word(&at(3, "api", "POST", "/api/close", file)),
            "no-route"
        );
    }

    #[test]
    fn a_handler_can_hand_on_what_holds_the_input() {
        let app = App::new();
        app.write(
            "src/server.js",
            &format!(
                "{SERVER}app.post('/a', (req, res) => store.save(req.body));
app.post('/b', (req, res) => store.save(req.body.title));
"
            ),
        );
        app.write("src/store.js", "exports.save = ({ folder }) => folder;\n");
        let at = |line: u32, path: &str, name: &str| {
            with(&[
                (
                    "/handler",
                    json!({"file": "src/server.js", "line": line, "name": ""}),
                ),
                ("/route", json!({"method": "POST", "path": path})),
                ("/input", json!({"where": "json", "name": name})),
            ])
        };
        let finding = app.taken(&at(13, "/a", "folder"));
        assert_eq!(finding.source.expr, "req.body.folder");
        assert_eq!((finding.source.line, finding.source.col), (13, 45));
        // Nobody reads this one, and here only the title goes on.
        assert_eq!(app.word(&at(13, "/a", "directory")), "no-input");
        assert_eq!(app.word(&at(14, "/b", "folder")), "no-input");
    }

    #[test]
    fn a_tool_of_an_mcp_server_is_an_entry() {
        let app = App::new();
        app.write(
            "src/mcp.js",
            "\
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { run } from './actions.js';
const server = new McpServer({ name: 'notes', version: '1.0.0' });
server.tool('read_note', { title: z.string() }, async ({ title }) => {
  return { content: [{ type: 'text', text: await run('load', title) }] };
});
",
        );
        let mut proposal = with(&[
            (
                "/handler",
                json!({"file": "src/mcp.js", "line": 5, "name": ""}),
            ),
            ("/input", json!({"where": "argument", "name": "title"})),
            ("/route", Value::Null),
        ]);
        assert_eq!(app.word(&proposal), "no-route");
        proposal["tool"] = json!("read_note");
        let finding = app.taken(&proposal);
        assert_eq!(finding.entry.as_deref(), Some("MCP read_note"));
        assert_eq!(
            (finding.source.kind, finding.source.expr.as_str()),
            ("mcp", "{ title }")
        );
    }

    #[test]
    fn a_tool_behind_the_one_handler_of_a_server_is_an_entry() {
        let app = App::new();
        app.write(
            "src/mcp.js",
            "\
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { run } from './actions.js';
const server = new Server({ name: 'notes', version: '1.0.0' }, { capabilities: { tools: {} } });
async function readNote(args) {
  return run('load', args.title);
}
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  switch (request.params.name) {
    case 'read_note':
      return readNote(request.params.arguments);
  }
});
",
        );
        let mut proposal = with(&[
            (
                "/handler",
                json!({"file": "src/mcp.js", "line": 5, "name": "readNote"}),
            ),
            ("/input", json!({"where": "argument", "name": "title"})),
            ("/route", Value::Null),
        ]);
        proposal["tool"] = json!("read_note");
        let finding = app.taken(&proposal);
        assert_eq!(finding.entry.as_deref(), Some("MCP read_note"));
        assert_eq!(finding.function, "readNote");
        assert_eq!(finding.source.expr, "{ title }");
        proposal["tool"] = json!("write_note");
        assert_eq!(app.word(&proposal), "no-route");
        proposal["tool"] = json!("read_note");
        proposal["handler"] = json!({"file": "src/mcp.js", "line": 50, "name": "writeNote"});
        assert_eq!(app.word(&proposal), "no-route");
    }
}
