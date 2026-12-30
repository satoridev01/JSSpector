//! What a message to a socket needs besides the value: the fields that its handler compares on the way
//! to the call, and where a plain WebSocket server takes the connection.

use jss_core::Finding;

use super::{
    guard_anchor_lines, guard_required_fields, is_ident, last_line_here, string_literal_value,
};

/// The name under which the mining of requests knows a body.
const BODY: &str = "req.body";

/// The other fields of the message that the handler compares or asks for before it comes to the call:
/// `if (msg.type === 'read')`, `switch (msg.type) { case 'read': ... }`. The message is read as the
/// body of a request for that, under each name that holds it.
pub(super) fn siblings(finding: &Finding, source: &str, target: &str) -> Vec<(String, String)> {
    let parameter = finding.source.expr.split([':', ',', ' ']).next();
    let assigned = finding.trace.iter().filter_map(|step| {
        let name = step.note.strip_prefix("assigned to `")?.strip_suffix('`')?;
        step.file.is_none().then_some(name)
    });
    let names = parameter.into_iter().chain(assigned);
    let names = names.take_while(|name| *name != target).take(4);
    let text = names
        .filter(|name| !name.is_empty() && name.bytes().all(is_ident))
        .fold(source.to_owned(), |text, name| renamed(&text, name));
    let mut fields = guard_required_fields(&text, "body", target, &guard_anchor_lines(finding));
    if let Some((field, value)) = case_around(&text, last_line_here(finding))
        && field != target
    {
        fields.retain(|(name, _)| *name != field);
        fields.push((field, value));
    }
    fields
}

/// `source` with [`BODY`] in the place of the variable `name`.
fn renamed(source: &str, name: &str) -> String {
    let mut text = String::with_capacity(source.len());
    let mut rest = source;
    while let Some(at) = rest.find(name) {
        let (before, after) = (&rest[..at], &rest[at + name.len()..]);
        let whole = !before
            .bytes()
            .next_back()
            .is_some_and(|b| is_ident(b) || b == b'.')
            && !after.bytes().next().is_some_and(is_ident);
        text.push_str(before);
        text.push_str(if whole { BODY } else { name });
        rest = after;
    }
    text + rest
}

/// The field and the value of the `case` that `line` stands in.
fn case_around(text: &str, line: u32) -> Option<(String, String)> {
    let mut lines = text.lines().take(line as usize).collect::<Vec<_>>();
    lines.reverse();
    let value = lines
        .iter()
        .position(|text| text.trim_start().starts_with("case "))?;
    let literal = lines.get(value)?.trim_start().strip_prefix("case ")?;
    let literal = string_literal_value(literal.split(':').next()?.trim())?;
    let switch = lines
        .get(value..)?
        .iter()
        .find(|text| text.contains("switch"))?;
    let (_, field) = switch.split_once('(')?;
    let field = field
        .trim()
        .strip_prefix(BODY)?
        .trim_start_matches(['?', '.']);
    let field: String = field.chars().take_while(|c| is_ident(*c as u8)).collect();
    (!field.is_empty()).then_some((field, literal))
}

/// Why no client of the app can send this message; `None` for one that a socket server takes.
pub(super) fn out_of_reach(finding: &Finding, event: &str, source: &str) -> Option<&'static str> {
    let has = |words: &[&str]| words.iter().any(|word| source.contains(word));
    if event == "data" && has(&["'net'", "\"net\"", "node:net", "node:tls"]) {
        return Some("the data comes in on a raw TCP or Unix socket, which verify does not speak");
    }
    // discord.js hands a bot what Discord sends it.
    let bot = ["messageCreate", "interactionCreate"].contains(&event) && has(&["iscord"]);
    (bot || opened_by_the_app(finding, source).unwrap_or(false)).then_some(
        "the message comes from a server that the app itself connects to; nobody can send it to the app",
    )
}

/// Whether the handler listens on a connection that the app opened: `const ws = new WebSocket(url)`,
/// `this.client = new Client({ ... })`, `socket = io(url)`.
fn opened_by_the_app(finding: &Finding, source: &str) -> Option<bool> {
    let text = source.lines().take(finding.source.line as usize);
    let before = text.collect::<Vec<_>>().join("\n");
    let handler = [".on(", ".once(", ".addEventListener("];
    let handler = handler.iter().filter_map(|call| before.rfind(call)).max()?;
    let before = before.get(..handler)?;
    let mut names = before.rsplit(|c: char| !c.is_ascii() || !is_ident(c as u8));
    let name = names.next().filter(|name| !name.is_empty())?;
    let opened = before.match_indices(name).filter(|(at, _)| {
        let whole = !before[..*at].bytes().next_back().is_some_and(is_ident);
        let value = before[at + name.len()..].trim_start().strip_prefix('=');
        whole && value.is_some_and(|value| opens_a_connection(value.trim_start()))
    });
    let since = &before[opened.map(|(at, _)| at).last()?..];
    // A proxy has a server, too, whose sockets go by the same name.
    Some(!since.contains("'connection'") && !since.contains("\"connection\""))
}

fn opens_a_connection(value: &str) -> bool {
    let value = value.strip_prefix("await ").unwrap_or(value);
    let Some((callee, _)) = value.split_once('(') else {
        return false;
    };
    let last = callee.rsplit(['.', ' ']).next().unwrap_or_default();
    match callee.strip_prefix("new ") {
        Some(_) => last.ends_with("WebSocket") || ["Client", "WS", "Socket"].contains(&last),
        None => ["io", "connect", "createConnection", "createClient"].contains(&last),
    }
}

/// The paths at which the server of this file may take a connection: those that it names, then the
/// usual ones. Empty for a file with socket.io, whose client chooses no path.
pub(super) fn paths(source: &str) -> Vec<String> {
    if source.contains("socket.io") {
        return Vec::new();
    }
    let mut paths: Vec<String> = Vec::new();
    for word in [
        "path:",
        "pathname ===",
        "pathname !==",
        "url ===",
        "url !==",
    ] {
        for (at, _) in source.match_indices(word) {
            let value = source[at + word.len()..].trim_start();
            let end = value
                .find([',', ')', '}', '\n', ';', ' '])
                .unwrap_or(value.len());
            if let Some(path) = string_literal_value(&value[..end])
                && path.starts_with('/')
                && path.len() < 80
                && !paths.contains(&path)
            {
                paths.push(path);
            }
        }
    }
    paths.truncate(4);
    for usual in ["/", "/ws"] {
        if !paths.iter().any(|path| path == usual) {
            paths.push(usual.to_owned());
        }
    }
    paths
}
