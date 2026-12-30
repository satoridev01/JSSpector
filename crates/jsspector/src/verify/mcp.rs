//! MCP (Model Context Protocol) tool calls as a verification transport. Pure: the sandbox
//! ([`super::sandbox`]) runs the server and its driver, and this module only works out what to call
//! and how to tell the reader to reproduce it, so it can be unit-tested on its own.
//!
//! A finding in an MCP server names a tool (`MCP run`), but rarely which of the tool's arguments
//! carries the tainted value: the arguments object is passed whole to helpers, often across files,
//! so the sink names a local, not a field. The server itself says what it accepts, through
//! `tools/list`: each tool's JSON Schema. The verifier reads it back and works from it, rather than
//! guessing statically — every free-text argument of the tool is a candidate for the payload, and the
//! other required arguments are filled with values that satisfy the schema, because a server
//! validates arguments before its handler runs and rejects what does not fit.

use jss_core::VulnClass;
use serde_json::Value;

use super::plan::{Entry, Probe};

/// What the planner learned about an MCP finding that the probe's own fields cannot carry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct McpHints {
    /// URL paths the server's source mounts an MCP endpoint at, likeliest first.
    pub endpoints: Vec<String>,
    /// Names the source reads off the tool's arguments or builds the sink's value from, used to
    /// rank which argument of a tool is the tainted one.
    pub fields: Vec<String>,
    /// Quoted words of the code on the way to the dangerous call, the telling ones first. Of a
    /// closed list of values, the one that the code compares there is the one that leads there.
    pub words: Vec<String>,
    /// Where the payload stands when the argument is not the text itself.
    pub within: Option<Within>,
}

/// An argument that holds the payload inside: `["<payload>"]`, `[{"path": "<payload>", "text": "a"}]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Within {
    /// A value that the argument's schema accepts.
    value: Value,
    /// The place of the payload in it, as a JSON pointer.
    pointer: String,
}

impl Within {
    /// The argument with `payload` in its place, as JSON.
    pub fn holding(&self, payload: &str) -> String {
        let mut value = self.value.clone();
        if let Some(place) = value.pointer_mut(&self.pointer) {
            *place = Value::String(payload.to_owned());
        }
        value.to_string()
    }
}

/// One tool a server lists: its name and the JSON Schema of its `arguments`.
#[derive(Debug, Clone)]
pub struct McpTool {
    pub name: String,
    pub schema: Value,
}

/// Where a server was found and what it offers.
#[derive(Debug, Clone)]
pub struct McpDiscovery {
    /// `streamable` (one POST endpoint) or `sse` (the legacy GET event stream plus POST endpoint).
    pub transport: String,
    pub path: String,
    pub tools: Vec<McpTool>,
}

/// The driver found nobody: a program that only hands its pipes on to a server in the background listens
/// for a moment, and ends when nothing comes through them.
pub(super) const NOTHING_SAID: &str = "the MCP driver returned nothing readable";

/// What a discovery that found no HTTP endpoint says first: the verifier then tries the server as a
/// stdio one (see [`super::stdio`]).
pub const NO_ENDPOINT: &str = "no MCP endpoint answered";

/// The most candidate (tool, argument) pairs tried for one finding.
pub const MAX_CANDIDATES: usize = 24;
/// The most requests spent on one candidate before moving to the next one.
pub const ATTEMPTS_PER_CANDIDATE: usize = 160;

/// Paths a server is commonly mounted at, tried after those the source names.
const DEFAULT_PATHS: [&str; 8] = [
    "/mcp",
    "/",
    "/sse",
    "/api/mcp",
    "/mcp/",
    "/message",
    "/messages",
    "/stream",
];

/// The endpoint paths to try, the ones mined from the source first, then the conventional ones,
/// each once.
pub fn endpoint_paths(mined: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for path in mined
        .iter()
        .map(String::as_str)
        .chain(DEFAULT_PATHS.iter().copied())
    {
        if !out.iter().any(|seen| seen == path) {
            out.push(path.to_owned());
        }
    }
    out
}

/// Reads what the driver's `discover` mode printed, with the status it reported.
pub fn parse_discovery(stdout: &str, status: Option<u16>) -> Result<McpDiscovery, String> {
    let value: Value = serde_json::from_str(stdout.trim()).map_err(|_| NOTHING_SAID.to_owned())?;
    let Some(endpoint) = value.get("endpoint").filter(|endpoint| !endpoint.is_null()) else {
        return Err(match status {
            Some(code @ (401 | 403)) => format!(
                "the MCP endpoint requires authentication (HTTP {code}), which verification does not perform"
            ),
            _ => format!("{NO_ENDPOINT} at the paths the source or convention suggest"),
        });
    };
    let text = |key: &str| endpoint.get(key).and_then(Value::as_str).map(str::to_owned);
    let (Some(transport), Some(path)) = (text("transport"), text("path")) else {
        return Err("the MCP driver reported an endpoint without a transport".to_owned());
    };
    let tools = value
        .get("tools")
        .and_then(Value::as_array)
        .map(|tools| {
            tools
                .iter()
                .filter_map(|tool| {
                    Some(McpTool {
                        name: tool.get("name")?.as_str()?.to_owned(),
                        schema: tool.get("inputSchema").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(McpDiscovery {
        transport,
        path,
        tools,
    })
}

/// The words of a name, in lower case: `outputDir`, `output_dir` and `output-dir` are the same two.
fn name_words(name: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut before = ' ';
    for c in name.chars() {
        let starts = !c.is_alphanumeric() || (c.is_uppercase() && !before.is_uppercase());
        if starts && words.last().is_some_and(|word| !word.is_empty()) {
            words.push(String::new());
        }
        if c.is_alphanumeric()
            && let Some(word) = words.last_mut()
        {
            word.extend(c.to_lowercase());
        }
        before = c;
    }
    words.retain(|word| !word.is_empty());
    words
}

/// Text for the argument `name`. A folder or a file that a tool asks for has to exist, or the tool
/// ends before the line in question.
fn text_for(name: &str) -> &'static str {
    let words = name_words(name);
    let has = |list: &[&str]| words.iter().any(|word| list.contains(&word.as_str()));
    let alone = |list: &[&str]| words.len() == 1 && has(list);
    let folder = has(&["dir", "directory", "folder", "cwd"]) || alone(&["root", "workspace"]);
    let file = has(&["file", "path", "filepath"]);
    if has(&["url", "uri", "href", "endpoint", "link"]) {
        "http://example.com"
    } else if has(&["email"]) {
        "jss@example.com"
    } else if (folder || file) && has(&["output", "out", "dest", "destination", "target", "save"]) {
        "/tmp/jsspector"
    } else if folder
        || (file && has(&["project", "root", "workspace", "repo", "repository", "base"]))
    {
        "/app"
    } else if has(&["filename"]) || (has(&["file"]) && has(&["name"])) {
        "jsspector.txt"
    } else if file {
        "/app/package.json"
    } else {
        "jsspector"
    }
}

/// `dryRun`, `preview`: the call that only says what it would do.
fn only_pretends(name: &str) -> bool {
    const PRETENDS: [&str; 7] = [
        "dry",
        "dryrun",
        "preview",
        "simulate",
        "simulation",
        "whatif",
        "noop",
    ];
    name_words(name)
        .iter()
        .any(|word| PRETENDS.contains(&word.as_str()))
}

/// The value of a closed list that the code before the dangerous call names nearest to it.
fn nearest<'a>(values: &'a [Value], words: &[String]) -> Option<&'a Value> {
    values
        .iter()
        .filter_map(|value| {
            let text = value.as_str()?;
            Some((words.iter().position(|word| word == text)?, value))
        })
        .min_by_key(|(at, _)| *at)
        .map(|(_, value)| value)
}

fn closed_list(schema: &Value) -> Option<&[Value]> {
    let values = schema.get("enum")?.as_array()?;
    (!values.is_empty()).then_some(values.as_slice())
}

/// A value valid for `schema`, as JSON, for the argument or member `name`.
fn fill_json(schema: &Value, name: &str, words: &[String], depth: usize) -> Value {
    let filler = || Value::String(text_for(name).to_owned());
    let Some(object) = schema.as_object() else {
        return filler();
    };
    if depth > 4 {
        return filler();
    }
    if let Some(constant) = object.get("const") {
        return constant.clone();
    }
    if let Some(values) = closed_list(schema) {
        return nearest(values, words)
            .or_else(|| values.first())
            .cloned()
            .unwrap_or_else(filler);
    }
    for key in ["anyOf", "oneOf", "allOf"] {
        if let Some(first) = object
            .get(key)
            .and_then(Value::as_array)
            .and_then(|branches| branches.first())
        {
            return fill_json(first, name, words, depth + 1);
        }
    }
    let declared = match object.get("type") {
        Some(Value::String(kind)) => Some(kind.as_str()),
        Some(Value::Array(kinds)) => kinds
            .iter()
            .filter_map(Value::as_str)
            .find(|kind| *kind != "null"),
        _ => None,
    };
    let kind = declared.unwrap_or(if object.contains_key("properties") {
        "object"
    } else if object.contains_key("items") {
        "array"
    } else {
        "string"
    });
    match kind {
        "integer" | "number" => {
            let bound = |key: &str| object.get(key).and_then(Value::as_f64);
            let mut n = 1.0_f64;
            if let Some(minimum) = bound("minimum") {
                n = n.max(minimum);
            }
            if let Some(exclusive) = bound("exclusiveMinimum") {
                n = n.max(exclusive + 1.0);
            }
            if let Some(maximum) = bound("maximum") {
                n = n.min(maximum);
            }
            if kind == "integer" || n.fract() == 0.0 {
                Value::from(n as i64)
            } else {
                Value::from(n)
            }
        }
        "boolean" => Value::Bool(!only_pretends(name)),
        "null" => Value::Null,
        "array" => {
            // One item where the schema says what it is: what loops over an empty list does nothing.
            let bound = |key: &str| object.get(key).and_then(Value::as_u64);
            let least = u64::from(object.contains_key("items"));
            let wanted = bound("minItems")
                .unwrap_or(0)
                .max(least)
                .min(bound("maxItems").unwrap_or(8))
                .min(8) as usize;
            let item = object
                .get("items")
                .map_or_else(filler, |items| fill_json(items, name, words, depth + 1));
            Value::Array(vec![item; wanted])
        }
        "object" => Value::Object(
            members(schema, None, words, depth + 1)
                .into_iter()
                .collect(),
        ),
        _ => {
            let mut text = match object.get("format").and_then(Value::as_str) {
                Some("uri" | "url" | "uri-reference") => "http://example.com".to_owned(),
                Some("email") => "jss@example.com".to_owned(),
                Some("uuid") => "00000000-0000-4000-8000-000000000000".to_owned(),
                Some("date-time") => "2026-01-01T00:00:00Z".to_owned(),
                Some("date") => "2026-01-01".to_owned(),
                _ => text_for(name).to_owned(),
            };
            if let Some(minimum) = object.get("minLength").and_then(Value::as_u64) {
                while (text.len() as u64) < minimum.min(256) {
                    text.push('a');
                }
            }
            Value::String(text)
        }
    }
}

/// The members of an object schema that a call needs, each filled, except `skip`: the required ones
/// in declaration order, and of the optional ones those that decide which way the code goes. That is
/// a closed list of which the code before the dangerous call names a value, and a flag for a call that
/// only pretends, which is often on by itself.
fn members(
    schema: &Value,
    skip: Option<&str>,
    words: &[String],
    depth: usize,
) -> Vec<(String, Value)> {
    let properties = schema.get("properties").and_then(Value::as_object);
    let required: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let decides = |name: &str, member: &Value| {
        closed_list(member).is_some_and(|values| nearest(values, words).is_some())
            || (only_pretends(name)
                && member.get("type").and_then(Value::as_str) == Some("boolean"))
    };
    let optional = properties
        .into_iter()
        .flatten()
        .filter(|(name, member)| !required.contains(&name.as_str()) && decides(name, member))
        .map(|(name, _)| name.as_str());
    required
        .iter()
        .copied()
        .chain(optional)
        .filter(|name| Some(*name) != skip)
        .map(|name| {
            let member = properties.and_then(|properties| properties.get(name));
            (
                name.to_owned(),
                member.map_or_else(
                    || Value::String(text_for(name).to_owned()),
                    |member| fill_json(member, name, words, depth),
                ),
            )
        })
        .collect()
}

/// The arguments that a call needs beside `tainted`, each with a value its schema accepts and of
/// exactly its type, in the form that [`Probe::siblings`] carries.
pub fn fill_siblings(schema: &Value, tainted: &str, words: &[String]) -> Vec<(String, String)> {
    members(schema, Some(tainted), words, 0)
        .into_iter()
        .map(|(name, value)| (name, super::payload::json_member(&value)))
        .collect()
}

/// The arguments that a tool's own `error` asks for and that `given` lacks, each with a value of its
/// schema. Many schemas call optional what the code then wants: "Say which goal the report is in
/// (goal)". Of several that are alternatives, the first.
pub fn asked_for(
    error: &str,
    schema: &Value,
    given: &[&str],
    words: &[String],
) -> Vec<(String, String)> {
    let plain = |text: &str| -> String {
        let letters = text.chars().filter(char::is_ascii_alphanumeric);
        letters.map(|ch| ch.to_ascii_lowercase()).collect()
    };
    let lower = error.to_ascii_lowercase();
    let has = |signs: &[&str]| signs.iter().any(|sign| lower.contains(sign));
    if !has(&[
        "requir",
        "missing",
        "provide",
        "need",
        "specif",
        "must ",
        "say which",
        "expected",
        "empty",
        "undefined",
    ]) {
        return Vec::new();
    }
    let named: Vec<String> = error
        .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'))
        .map(plain)
        .collect();
    let properties = schema.get("properties").and_then(Value::as_object);
    let mut found: Vec<(usize, &String, &Value)> = properties
        .into_iter()
        .flatten()
        .filter(|(name, _)| name.len() > 2 && !given.contains(&name.as_str()))
        .filter_map(|(name, member)| {
            let at = named.iter().position(|word| *word == plain(name))?;
            Some((at, name, member))
        })
        .collect();
    found.sort_by_key(|(at, _, _)| *at);
    let most = if has(&["either", "one of", " or "]) {
        1
    } else {
        4
    };
    found
        .into_iter()
        .take(most)
        .map(|(_, name, member)| {
            let value = fill_json(member, name, words, 0);
            (name.clone(), super::payload::json_member(&value))
        })
        .collect()
}

/// Whether the schema allows free text (a string, or no type to say otherwise): the only kind of
/// argument a payload can ride in.
fn takes_text(schema: &Value) -> bool {
    let Some(object) = schema.as_object() else {
        return true;
    };
    if object.contains_key("enum") || object.contains_key("const") {
        return false;
    }
    match object.get("type") {
        Some(Value::String(kind)) => kind == "string",
        Some(Value::Array(kinds)) => kinds.iter().any(|kind| kind == "string"),
        _ => {
            ["anyOf", "oneOf"].iter().any(|key| {
                object
                    .get(*key)
                    .and_then(Value::as_array)
                    .is_some_and(|branches| branches.iter().any(takes_text))
            }) || !(object.contains_key("properties")
                || object.contains_key("items")
                || object.contains_key("anyOf")
                || object.contains_key("oneOf"))
        }
    }
}

/// Argument names that usually carry a payload of the class, likeliest first.
fn class_names(class: VulnClass) -> &'static [&'static str] {
    match class {
        VulnClass::PathTraversal => &[
            "path",
            "file",
            "filepath",
            "filename",
            "file_path",
            "dir",
            "directory",
            "folder",
            "name",
            "id",
            "key",
            "uri",
            "cwd",
            "root",
            "base",
        ],
        VulnClass::CommandInjection => &[
            "command", "cmd", "script", "args", "host", "input", "query", "pattern", "name",
        ],
        VulnClass::CodeInjection => &[
            "code",
            "expression",
            "expr",
            "script",
            "eval",
            "formula",
            "input",
            "query",
        ],
        VulnClass::Ssrf => &[
            "url", "uri", "endpoint", "host", "target", "link", "href", "address", "callback",
        ],
        _ => &[],
    }
}

/// A place for free text in the arguments of a tool.
struct Carrier {
    /// The argument it is in.
    argument: String,
    /// The name of the text itself: `path` in `edits[].path`.
    name: String,
    within: Option<Within>,
}

/// The places for free text in a value of `schema`: the value itself, an item of a list, a member of
/// an object. Each with its name, a whole value that the schema accepts, and where in it the text is.
fn places(
    name: &str,
    schema: &Value,
    words: &[String],
    depth: usize,
) -> Vec<(String, Value, String)> {
    const DEPTH: usize = 3;
    const MOST: usize = 12;
    if takes_text(schema) {
        let text = Value::String(text_for(name).to_owned());
        return vec![(name.to_owned(), text, String::new())];
    }
    let Some(object) = schema.as_object().filter(|_| depth < DEPTH) else {
        return Vec::new();
    };
    for key in ["anyOf", "oneOf"] {
        if let Some(branches) = object.get(key).and_then(Value::as_array) {
            return branches
                .iter()
                .map(|branch| places(name, branch, words, depth + 1))
                .find(|found| !found.is_empty())
                .unwrap_or_default();
        }
    }
    if let Some(items) = object.get("items") {
        return places(name, items, words, depth + 1)
            .into_iter()
            .map(|(leaf, value, at)| (leaf, Value::Array(vec![value]), format!("/0{at}")))
            .collect();
    }
    let mut out = Vec::new();
    for (key, member) in object
        .get("properties")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        for (leaf, value, at) in places(key, member, words, depth + 1) {
            let mut whole: serde_json::Map<String, Value> =
                members(schema, Some(key), words, depth + 1)
                    .into_iter()
                    .collect();
            whole.insert(key.clone(), value);
            let step = key.replace('~', "~0").replace('/', "~1");
            out.push((leaf, Value::Object(whole), format!("/{step}{at}")));
        }
    }
    out.truncate(MOST);
    out
}

/// Every place for free text in a tool's arguments, in declaration order.
fn carriers(properties: &serde_json::Map<String, Value>, words: &[String]) -> Vec<Carrier> {
    properties
        .iter()
        .flat_map(|(argument, schema)| {
            places(argument, schema, words, 0)
                .into_iter()
                .map(|(name, value, pointer)| Carrier {
                    argument: argument.clone(),
                    name,
                    within: (!pointer.is_empty()).then_some(Within { value, pointer }),
                })
        })
        .collect()
}

/// How likely the payload rides in `carrier`, best first: a name that the source itself reads, then a
/// conventional name of the class, then the rest. An argument that is the text itself goes before one
/// that holds it.
fn rank(carrier: &Carrier, class: VulnClass, hints: &[String]) -> (usize, bool) {
    let same = |one: &str, other: &str| {
        let (one, other) = (one.to_ascii_lowercase(), other.to_ascii_lowercase());
        // `paths` holds what the code calls `path`.
        one == other
            || one.strip_suffix('s') == Some(other.as_str())
            || other.strip_suffix('s') == Some(one.as_str())
    };
    let is = |known: &str| same(known, &carrier.name) || same(known, &carrier.argument);
    let hinted = hints.iter().position(|hint| is(hint));
    let conventional = class_names(class)
        .iter()
        .position(|known| same(known, &carrier.name));
    let rank = match (hinted, conventional) {
        (Some(position), _) => position,
        (None, Some(position)) => 100 + position,
        (None, None) => 1000,
    };
    (rank, carrier.within.is_some())
}

/// The concrete probes to try for `probe` against the tools a server lists: one per (tool, argument)
/// pair that can carry the payload, the likeliest first, each with the other required arguments
/// filled from the schema. A probe that already names its tool and argument keeps them.
pub fn candidates(probe: &Probe, tools: &[McpTool]) -> Result<Vec<Probe>, String> {
    let hints = probe.mcp.clone().unwrap_or_default();
    let named = !probe.path.is_empty();
    let mut selected: Vec<&McpTool> = tools
        .iter()
        .filter(|tool| !named || tool.name == probe.path)
        .collect();
    if selected.is_empty() {
        // `vault.status` for the source's `status`, `run_command` for its class `RunCommandTool`.
        let plain = |name: &str| -> String {
            name.chars()
                .filter(char::is_ascii_alphanumeric)
                .map(|c| c.to_ascii_lowercase())
                .collect()
        };
        let wanted = plain(&probe.path);
        let wanted = wanted.strip_suffix("tool").unwrap_or(&wanted);
        if wanted.len() > 3 {
            selected = tools
                .iter()
                .filter(|tool| plain(&tool.name).contains(wanted))
                .collect();
        }
    }
    if tools.is_empty() {
        return Err("the server lists no tools".to_owned());
    }
    if selected.is_empty() {
        let offered: Vec<&str> = tools
            .iter()
            .map(|tool| tool.name.as_str())
            .take(8)
            .collect();
        return Err(format!(
            "the server has no tool named `{}` (it lists {})",
            probe.path,
            offered.join(", ")
        ));
    }
    let known = match &probe.entry {
        Entry::Body(Some(field)) => Some(field.as_str()),
        _ => None,
    };
    // Ranked across every tool, so the likeliest pair is tried first whichever tool it belongs to.
    let tried_with = |known: Option<&str>| -> Vec<Probe> {
        let mut out: Vec<((usize, bool), usize, usize, Probe)> = Vec::new();
        for (tool_order, tool) in selected.iter().enumerate() {
            let Some(properties) = tool.schema.get("properties").and_then(Value::as_object) else {
                continue;
            };
            let found = carriers(properties, &hints.words);
            for (order, carrier) in found.into_iter().enumerate() {
                if known.is_some_and(|field| carrier.argument != field && carrier.name != field) {
                    continue;
                }
                let mut candidate = probe.clone();
                let rank = rank(&carrier, probe.class, &hints.fields);
                candidate.path = tool.name.clone();
                candidate.siblings = fill_siblings(&tool.schema, &carrier.argument, &hints.words);
                candidate.entry = Entry::Body(Some(carrier.argument));
                candidate.mcp = Some(McpHints {
                    within: carrier.within,
                    ..hints.clone()
                });
                out.push((rank, tool_order, order, candidate));
            }
        }
        out.sort_by_key(|(rank, tool, field, _)| (*rank, *tool, *field));
        out.into_iter().map(|(_, _, _, probe)| probe).collect()
    };
    let mut out = tried_with(known);
    if out.is_empty() && known.is_some() {
        // The name is the handler's own for a value that the caller sends under another.
        out = tried_with(None);
    }
    if out.is_empty() {
        return Err(match known {
            Some(field) => format!(
                "the tool has no free-text argument named `{field}` for the payload to ride in"
            ),
            None => "no tool the finding could be about takes a free-text argument".to_owned(),
        });
    }
    out.truncate(MAX_CANDIDATES);
    Ok(out)
}

/// A shell command that reproduces one tool call against `endpoint`, to carry in a report. For the
/// Streamable HTTP transport it is plain `curl`: initialize (keeping the session id a stateful server
/// issues), announce initialized, call. The legacy event-stream transport cannot be driven by `curl`
/// alone, so it is the official client instead.
pub fn poc_command(transport: &str, path: &str, tool: &str, arguments: &str, port: u16) -> String {
    let arguments: Value = serde_json::from_str(arguments).unwrap_or(Value::Null);
    let url = format!("http://TARGET_HOST:{port}{path}");
    if transport == "sse" {
        let script = format!(
            "const {{ Client }} = require('@modelcontextprotocol/sdk/client/index.js');\n\
             const {{ SSEClientTransport }} = require('@modelcontextprotocol/sdk/client/sse.js');\n\
             (async () => {{\n\
               const client = new Client({{ name: 'poc', version: '1' }});\n\
               await client.connect(new SSEClientTransport(new URL({})));\n\
               console.log(JSON.stringify(await client.callTool({{ name: {}, arguments: {} }})));\n\
               process.exit(0);\n\
             }})();",
            Value::String(url),
            Value::String(tool.to_owned()),
            arguments,
        );
        return format!(
            "# npm i @modelcontextprotocol/sdk\nnode -e {}",
            super::sandbox::shell_quote(&script)
        );
    }
    let rpc = |id: Option<u32>, method: &str, params: Value| {
        let mut message = serde_json::Map::new();
        message.insert("jsonrpc".to_owned(), Value::from("2.0"));
        message.insert("method".to_owned(), Value::from(method));
        if let Some(id) = id {
            message.insert("id".to_owned(), Value::from(id));
        }
        if !params.is_null() {
            message.insert("params".to_owned(), params);
        }
        super::sandbox::shell_quote(&Value::Object(message).to_string())
    };
    let initialize = rpc(
        Some(0),
        "initialize",
        serde_json::json!({
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": { "name": "poc", "version": "1" },
        }),
    );
    let initialized = rpc(None, "notifications/initialized", Value::Null);
    let call = rpc(
        Some(1),
        "tools/call",
        serde_json::json!({ "name": tool, "arguments": arguments }),
    );
    let headers =
        "-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream'";
    let session = "${sid:+-H \"Mcp-Session-Id: $sid\"}";
    format!(
        "url={url}\n\
         sid=$(curl -sS -D - -o /dev/null \"$url\" {headers} -d {initialize} | \
         awk -F': ' 'tolower($1)==\"mcp-session-id\"{{print $2}}' | tr -d '\\r')\n\
         curl -sS \"$url\" {headers} {session} -d {initialized}\n\
         curl -sS \"$url\" {headers} {session} -d {call}",
        url = super::sandbox::shell_quote(&url),
    )
}

/// How the reason begins when no command started a server that speaks over its pipes.
pub const NOT_STARTED: &str = "no command started an MCP server over stdio";

/// What the stdio bridge reported about starting the server: the command that did, or why none did.
pub fn parse_bridge(stdout: &str) -> Result<Vec<String>, String> {
    let value: Value = serde_json::from_str(stdout.trim())
        .map_err(|_| "the stdio bridge returned nothing readable".to_owned())?;
    let state = value.get("state").and_then(Value::as_str).unwrap_or("");
    if state == "ready" {
        let command: Vec<String> = value
            .get("command")
            .and_then(Value::as_array)
            .map(|words| {
                words
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if !command.is_empty() {
            return Ok(command);
        }
    }
    if state != "failed" {
        return Err(format!(
            "the stdio bridge was still `{state}` when the wait for it ended"
        ));
    }
    // Every trial and how it ended, with the sentence of the first that said why: a missing module on
    // stderr is what tells a build that did not run from a command that was wrong. The last lines do
    // not tell: after an uncaught error they are a stack and `Node.js v22.24.0`.
    let trials = value.get("trials").and_then(Value::as_array);
    let tried: Vec<String> = trials
        .into_iter()
        .flatten()
        .take(6)
        .map(|trial| {
            let command = trial
                .get("command")
                .and_then(Value::as_array)
                .map(|words| {
                    words
                        .iter()
                        .filter_map(Value::as_str)
                        .skip(1)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            let outcome = trial.get("outcome").and_then(Value::as_str).unwrap_or("");
            format!("`{command}` {outcome}")
        })
        .collect();
    let said = trials
        .into_iter()
        .flatten()
        .filter_map(|trial| trial.get("stderr").and_then(Value::as_str))
        .map(str::trim)
        .find(|text| !text.is_empty())
        .map(|text| format!(" — it said: {}", super::sandbox::telling(text, 400)))
        .unwrap_or_default();
    Err(format!(
        "{NOT_STARTED} ({}){said}",
        if tried.is_empty() {
            "none was tried".to_owned()
        } else {
            tried.join("; ")
        }
    ))
}

/// A script that reproduces one tool call against a stdio server: the official client starts the
/// server the way a real client would and calls the tool.
pub fn stdio_poc_command(command: &[String], tool: &str, arguments: &str) -> String {
    let arguments: Value = serde_json::from_str(arguments).unwrap_or(Value::Null);
    let (program, rest) = command
        .split_first()
        .map_or(("node", &[][..]), |(program, rest)| {
            (program.as_str(), rest)
        });
    let script = format!(
        "const {{ Client }} = require('@modelcontextprotocol/sdk/client/index.js');\n\
         const {{ StdioClientTransport }} = require('@modelcontextprotocol/sdk/client/stdio.js');\n\
         (async () => {{\n\
           const client = new Client({{ name: 'poc', version: '1' }});\n\
           await client.connect(new StdioClientTransport({{ command: {}, args: {} }}));\n\
           console.log(JSON.stringify(await client.callTool({{ name: {}, arguments: {} }})));\n\
           process.exit(0);\n\
         }})();",
        Value::String(program.to_owned()),
        Value::from(rest.to_vec()),
        Value::String(tool.to_owned()),
        arguments,
    );
    format!(
        "# from the package directory, after installing it and running its build\n\
         # npm i @modelcontextprotocol/sdk\n\
         node -e {}",
        super::sandbox::shell_quote(&script)
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn what_a_tool_asks_for_in_an_error_is_given() {
        let schema = serde_json::json!({"type": "object", "required": ["path"], "properties": {
            "path": {"type": "string"}, "goal": {"type": "string"}, "dry-run": {"type": "boolean"},
            "model_name": {"type": "string"}, "limit": {"type": "integer", "minimum": 5},
            "query": {"type": "string"}, "searchTerm": {"type": "string"},
        }});
        let asked = |error: &str| -> Vec<String> {
            super::asked_for(error, &schema, &["path"], &[])
                .into_iter()
                .map(|(name, _)| name)
                .collect()
        };
        for (error, names) in [
            ("Say which goal the note is in (goal).", vec!["goal"]),
            (
                "Missing required parameters: modelName, limit",
                vec!["model_name", "limit"],
            ),
            (
                "Either `search_term` or `query` must be given",
                vec!["searchTerm"],
            ),
            // It has that one, it names none, or it asks for nothing.
            ("path is required", vec![]),
            ("cwd is not an existing directory", vec![]),
            ("no goal was reached", vec![]),
        ] {
            assert_eq!(asked(error), names, "{error}");
        }
        let given = super::asked_for("limit is required", &schema, &[], &[]);
        assert_eq!(given.len(), 1);
        let value: serde_json::Value = serde_json::from_str(
            given[0]
                .1
                .trim_start_matches(|ch: char| !ch.is_ascii_digit()),
        )
        .unwrap();
        assert!(value.as_i64().is_some_and(|value| value >= 5), "{given:?}");
    }

    use super::*;
    use crate::verify::plan::{Method, Probe};

    fn tool(name: &str, schema: Value) -> McpTool {
        McpTool {
            name: name.to_owned(),
            schema,
        }
    }

    fn probe(path: &str, entry: Entry, class: VulnClass) -> Probe {
        Probe::call(Method::Mcp, path.to_owned(), entry, class)
    }

    #[test]
    fn endpoint_paths_puts_the_mined_ones_first_without_repeats() {
        let paths = endpoint_paths(&["/api/v2/mcp".to_owned(), "/mcp".to_owned()]);
        assert_eq!(&paths[..2], ["/api/v2/mcp", "/mcp"]);
        assert_eq!(paths.iter().filter(|path| *path == "/mcp").count(), 1);
        assert!(paths.contains(&"/sse".to_owned()));
    }

    #[test]
    fn parse_discovery_reads_the_endpoint_and_the_tools() {
        let found = parse_discovery(
            r#"{"endpoint":{"transport":"streamable","path":"/mcp"},"tools":[
                {"name":"run","inputSchema":{"type":"object","properties":{"cmd":{"type":"string"}}}},
                {"name":"bare"}]}"#,
            Some(200),
        )
        .unwrap();
        assert_eq!(
            (found.transport.as_str(), found.path.as_str()),
            ("streamable", "/mcp")
        );
        assert_eq!(found.tools.len(), 2);
        assert_eq!(found.tools[1].schema, Value::Null);
    }

    #[test]
    fn parse_discovery_explains_a_missing_endpoint() {
        let auth = parse_discovery(r#"{"endpoint":null}"#, Some(401)).unwrap_err();
        assert!(
            auth.contains("authentication") && auth.contains("401"),
            "{auth}"
        );
        let none = parse_discovery(r#"{"endpoint":null}"#, Some(404)).unwrap_err();
        assert!(none.contains("no MCP endpoint"), "{none}");
        assert!(parse_discovery("not json", None).is_err());
    }

    #[test]
    fn fillers_satisfy_the_schema_they_come_from() {
        let schema: Value = serde_json::from_str(
            r#"{"type":"object","required":["mode","limit","url","tags","opts","flag","when","name"],
                "properties":{
                  "mode":{"enum":["fast","slow"]},
                  "limit":{"type":"integer","minimum":5,"maximum":9},
                  "url":{"type":"string","format":"uri"},
                  "tags":{"type":"array","minItems":2,"items":{"type":"string"}},
                  "opts":{"type":"object","required":["depth"],"properties":{"depth":{"type":"number","exclusiveMinimum":2}}},
                  "flag":{"type":"boolean"},
                  "when":{"anyOf":[{"type":"string","format":"date"},{"type":"null"}]},
                  "name":{"type":"string","minLength":12},
                  "unused":{"type":"string"}}}"#,
        )
        .unwrap();
        let got = filled(&schema, "name", &[]);
        let get = |key: &str| got.get(key).map(Value::to_string);
        let is = |json: &str| Some(json.to_owned());
        assert_eq!(get("mode"), is(r#""fast""#));
        assert_eq!(get("limit"), is("5"));
        assert_eq!(get("url"), is(r#""http://example.com""#));
        assert_eq!(get("tags"), is(r#"["jsspector","jsspector"]"#));
        assert_eq!(get("opts"), is(r#"{"depth":3}"#));
        assert_eq!(get("flag"), is("true"));
        assert_eq!(get("when"), is(r#""2026-01-01""#));
        // The tainted argument is left to the payload, and an optional one is not invented.
        assert_eq!(get("name"), None);
        assert_eq!(get("unused"), None);
    }

    /// The arguments beside `tainted`, as the server gets them.
    fn filled(schema: &Value, tainted: &str, words: &[&str]) -> serde_json::Map<String, Value> {
        let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        fill_siblings(schema, tainted, &words)
            .into_iter()
            .map(|(name, value)| {
                let json = value.trim_start_matches('\u{2}');
                (name, serde_json::from_str(json).unwrap())
            })
            .collect()
    }

    /// Of a closed list, the value that the code compares before the dangerous call leads there; an
    /// optional list without such a value is left out.
    #[test]
    fn a_closed_list_takes_the_value_that_the_code_names() {
        let schema = serde_json::json!({"type":"object","required":["action"],"properties":{
            "action":{"enum":["list","read","write"]},
            "format":{"enum":["json","text"]},
            "level":{"enum":["1","2"]},
            "path":{"type":"string"}}});
        let got = filled(&schema, "path", &["utf8", "write", "read", "text"]);
        assert_eq!(
            Value::Object(got),
            serde_json::json!({"action":"write","format":"text"})
        );
        assert_eq!(
            Value::Object(filled(&schema, "path", &[])),
            serde_json::json!({"action":"list"})
        );
        // A text that looks like a number stays a text.
        assert_eq!(
            Value::Object(filled(&schema, "path", &["2"])),
            serde_json::json!({"action":"list","level":"2"})
        );
    }

    /// `dryRun` is often on by itself, and then nothing happens.
    #[test]
    fn a_call_does_not_only_pretend() {
        let schema = serde_json::json!({"type":"object","required":["force","preview"],"properties":{
            "force":{"type":"boolean"},"preview":{"type":"boolean"},
            "dryRun":{"type":"boolean","default":true},"dry_run_report":{"type":"string"},
            "recursive":{"type":"boolean"},"name":{"type":"string"}}});
        assert_eq!(
            Value::Object(filled(&schema, "name", &[])),
            serde_json::json!({"force":true,"preview":false,"dryRun":false})
        );
    }

    #[test]
    fn a_folder_or_file_that_a_tool_asks_for_exists() {
        for (name, text) in [
            ("projectPath", "/app"),
            ("workspace_dir", "/app"),
            ("cwd", "/app"),
            ("root", "/app"),
            ("folder", "/app"),
            ("filePath", "/app/package.json"),
            ("path", "/app/package.json"),
            ("output_dir", "/tmp/jsspector"),
            ("outputPath", "/tmp/jsspector"),
            ("fileName", "jsspector.txt"),
            ("baseUrl", "http://example.com"),
            ("userEmail", "jss@example.com"),
            // Not every project, root or profile is a folder.
            ("projectId", "jsspector"),
            ("repository", "jsspector"),
            ("profile", "jsspector"),
            ("rootCause", "jsspector"),
        ] {
            assert_eq!(text_for(name), text, "{name}");
        }
    }

    /// The text can stand in a list or an object: the call then has the rest of what it needs.
    #[test]
    fn a_payload_rides_in_a_list_or_an_object() {
        let tools = [tool(
            "edit",
            serde_json::json!({"type":"object","required":["edits"],"properties":{
                "limit":{"type":"integer"},
                "edits":{"type":"array","items":{"type":"object","required":["text","path"],
                    "properties":{"path":{"type":"string"},"text":{"type":"string"},"line":{"type":"integer"}}}},
                "paths":{"type":"array","items":{"type":"string"}},
                "scope":{"type":"object","properties":{"dir":{"type":["string","null"]}}}}}),
        )];
        let mut base = probe("edit", Entry::Body(None), VulnClass::PathTraversal);
        base.mcp = Some(McpHints {
            fields: vec!["paths".to_owned()],
            ..McpHints::default()
        });
        let bodies: Vec<(String, String)> = candidates(&base, &tools)
            .unwrap()
            .into_iter()
            .map(|c| {
                let Entry::Body(Some(argument)) = c.entry else {
                    panic!("{:?}", c.entry);
                };
                (argument, c.mcp.unwrap().within.unwrap().holding("../x"))
            })
            .collect();
        let expected = [
            // The source's own name, in one and in several; then the conventional ones of the class.
            ("edits", r#"[{"path":"../x","text":"jsspector"}]"#),
            ("paths", r#"["../x"]"#),
            ("scope", r#"{"dir":"../x"}"#),
            ("edits", r#"[{"path":"/app/package.json","text":"../x"}]"#),
        ]
        .map(|(argument, body)| (argument.to_owned(), body.to_owned()));
        assert_eq!(bodies, expected);
    }

    /// The source names the handler's own local where the caller sends another argument.
    #[test]
    fn an_argument_that_no_tool_has_is_looked_for_under_other_names() {
        let tools = [tool(
            "run",
            serde_json::json!({"properties":{"command":{"type":"string"},"targets":{"type":"array","items":{"type":"string"}}}}),
        )];
        let tried = |field: &str| -> Vec<String> {
            let probe = probe(
                "run",
                Entry::Body(Some(field.to_owned())),
                VulnClass::CommandInjection,
            );
            let found = candidates(&probe, &tools).unwrap();
            found
                .into_iter()
                .map(|c| format!("{:?}", c.entry))
                .collect()
        };
        assert_eq!(tried("command").len(), 1);
        assert_eq!(tried("targets").len(), 1);
        assert_eq!(tried("line").len(), 2);
        assert!(tried("line")[0].contains("command"));
    }

    #[test]
    fn a_named_tool_and_argument_are_kept_and_the_others_filled() {
        let tools = [tool(
            "run",
            serde_json::json!({"properties":{"cmd":{"type":"string"},"n":{"type":"integer"}},"required":["cmd","n"]}),
        )];
        let found = candidates(
            &probe(
                "run",
                Entry::Body(Some("cmd".to_owned())),
                VulnClass::CommandInjection,
            ),
            &tools,
        )
        .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].entry, Entry::Body(Some("cmd".to_owned())));
        assert_eq!(found[0].siblings, [("n".to_owned(), "\u{2}1".to_owned())]);
    }

    #[test]
    fn an_undiscovered_argument_tries_each_text_property_likeliest_first() {
        let tools = [tool(
            "read_note",
            serde_json::json!({"properties":{
                "limit":{"type":"integer"},
                "title":{"type":"string"},
                "path":{"type":"string"},
                "mode":{"enum":["a","b"]},
                "dir":{"type":"string"}},"required":["limit"]}),
        )];
        let mut base = probe("read_note", Entry::Body(None), VulnClass::PathTraversal);
        base.mcp = Some(McpHints {
            fields: vec!["dir".to_owned()],
            ..McpHints::default()
        });
        let order: Vec<String> = candidates(&base, &tools)
            .unwrap()
            .into_iter()
            .map(|c| match c.entry {
                Entry::Body(Some(field)) => field,
                other => panic!("{other:?}"),
            })
            .collect();
        // The source's own name first, then the class's conventional one, then the rest; the
        // integer and the enum can carry no payload.
        assert_eq!(order, ["dir", "path", "title"]);
    }

    #[test]
    fn an_unnamed_tool_is_tried_across_every_tool_the_server_lists() {
        let tools = [
            tool(
                "a",
                serde_json::json!({"properties":{"q":{"type":"string"}}}),
            ),
            tool(
                "b",
                serde_json::json!({"properties":{"n":{"type":"integer"}}}),
            ),
            tool(
                "c",
                serde_json::json!({"properties":{"url":{"type":"string"}}}),
            ),
        ];
        let found = candidates(&probe("", Entry::Body(None), VulnClass::Ssrf), &tools).unwrap();
        let names: Vec<&str> = found.iter().map(|c| c.path.as_str()).collect();
        // The `url` of `c` is the conventional carrier of an SSRF payload, so it comes before the
        // unremarkable `q` of `a`; `b` takes no text and is left out.
        assert_eq!(names, ["c", "a"]);
    }

    #[test]
    fn a_tool_is_found_under_the_servers_own_spelling() {
        let schema = || serde_json::json!({"properties":{"path":{"type":"string"}}});
        let tools = [
            tool("vault.status", schema()),
            tool("run_command", schema()),
            tool("status_all", schema()),
        ];
        let tried = |name: &str| -> Vec<String> {
            candidates(&probe(name, Entry::Body(None), VulnClass::Ssrf), &tools).map_or_else(
                |_| Vec::new(),
                |found| found.into_iter().map(|p| p.path).collect(),
            )
        };
        assert_eq!(tried("status"), ["vault.status", "status_all"]);
        assert_eq!(tried("RunCommandTool"), ["run_command"]);
        // The exact name goes first and alone; a name too short to mean one tool finds none.
        assert_eq!(tried("status_all"), ["status_all"]);
        assert_eq!(tried("run"), Vec::<String>::new());
    }

    #[test]
    fn candidates_explain_why_there_is_nothing_to_try() {
        let tools = [tool(
            "a",
            serde_json::json!({"properties":{"n":{"type":"integer"}}}),
        )];
        let missing =
            candidates(&probe("zzz", Entry::Body(None), VulnClass::Ssrf), &tools).unwrap_err();
        assert!(
            missing.contains("no tool named `zzz`") && missing.contains('a'),
            "{missing}"
        );
        let wrong = candidates(
            &probe("a", Entry::Body(Some("cmd".to_owned())), VulnClass::Ssrf),
            &tools,
        )
        .unwrap_err();
        assert!(wrong.contains("`cmd`"), "{wrong}");
        let none = candidates(&probe("a", Entry::Body(None), VulnClass::Ssrf), &tools).unwrap_err();
        assert!(none.contains("free-text"), "{none}");
        assert!(
            candidates(&probe("a", Entry::Body(None), VulnClass::Ssrf), &[])
                .unwrap_err()
                .contains("no tools")
        );
    }

    #[test]
    fn the_streamable_poc_is_a_replayable_curl_sequence() {
        let command = poc_command("streamable", "/mcp", "run", r#"{"cmd":"id"}"#, 3000);
        assert!(command.contains("http://TARGET_HOST:3000/mcp"), "{command}");
        assert!(command.contains("initialize") && command.contains("notifications/initialized"));
        assert!(command.contains(r#""name":"run""#) && command.contains(r#""cmd":"id""#));
        assert!(command.contains("Mcp-Session-Id"), "{command}");
    }

    #[test]
    fn the_sse_poc_uses_the_official_client() {
        let command = poc_command("sse", "/sse", "run", r#"{"cmd":"id"}"#, 3000);
        assert!(command.contains("SSEClientTransport") && command.contains("callTool"));
        assert!(command.contains("http://TARGET_HOST:3000/sse"), "{command}");
    }

    #[test]
    fn the_bridge_that_started_a_server_reports_its_command() {
        let command = parse_bridge(
            r#"{"state":"ready","command":["node","dist/cli/index.js","server","start"],"trials":[]}"#,
        )
        .unwrap();
        assert_eq!(command, ["node", "dist/cli/index.js", "server", "start"]);
    }

    #[test]
    fn a_bridge_that_started_nothing_says_what_each_command_did_and_what_the_last_one_said() {
        let reason = parse_bridge(
            r#"{"state":"failed","command":null,"trials":[
                {"command":["node","dist/index.js"],"outcome":"exited (1) before answering initialize",
                 "stderr":"Error: Cannot find module '/app/dist/index.js'\n    at Module._resolveFilename"},
                {"command":["node","dist/cli.js","serve"],"outcome":"did not answer initialize within 20000 ms","stderr":""}]}"#,
        )
        .unwrap_err();
        assert!(reason.contains("`dist/index.js` exited (1)"), "{reason}");
        assert!(
            reason.contains("`dist/cli.js serve` did not answer"),
            "{reason}"
        );
        assert!(reason.contains("Cannot find module"), "{reason}");
        // A bridge still trying when the wait ended is not a verdict about the server.
        assert!(
            parse_bridge(r#"{"state":"starting","trials":[]}"#)
                .unwrap_err()
                .contains("still `starting`")
        );
    }

    #[test]
    fn a_stdio_reproduction_starts_the_server_with_the_official_client() {
        let command = stdio_poc_command(
            &[
                "node".to_owned(),
                "dist/index.js".to_owned(),
                "serve".to_owned(),
            ],
            "read_note",
            r#"{"name":"../../etc/passwd"}"#,
        );
        assert!(command.contains("StdioClientTransport"), "{command}");
        assert!(command.contains(r#"command: "node""#), "{command}");
        assert!(
            command.contains(r#"args: ["dist/index.js","serve"]"#),
            "{command}"
        );
        assert!(command.contains(r#"name: "read_note""#), "{command}");
        assert!(command.contains("../../etc/passwd"), "{command}");
    }
}
