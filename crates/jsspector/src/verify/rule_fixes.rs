//! Changes by rule for the classes that no recorded recipe covers, so that a fix needs no model:
//! a list of origins for a CORS grant, an address of this site for a redirect, a proxy for the
//! browser that a request sends somewhere (see [`super::page_fix`]), and markup that Angular cleans
//! again.
//!
//! Like every candidate, each is only a proposal until the proof accepts it: the exploit stops,
//! the harmless request and the project's tests keep passing. A rule changes only the plain shapes
//! that it is sure of, and gives nothing for any other.

use std::ops::Range;

use jss_core::{Finding, VulnClass};

use super::code_style::CodeStyle;
use super::page_fix;
use super::recipe_runtime::{with_helper, with_plain_names};
use super::sink_binding::{expression_end, expression_range, line_col_offset};

/// The strategy's name, `rule:<class>` as the other engines write it, and the whole file with the
/// change.
pub(super) fn candidate(
    finding: &Finding,
    file: &str,
    original: &str,
) -> Option<(&'static str, String)> {
    // The dangerous call stands in the file that is changed, and that file is a script: the code of
    // a page template has no place for a statement of ours.
    let script = [".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"];
    let script = script.iter().any(|end| file.ends_with(end));
    if !script
        || finding
            .sink
            .file
            .as_deref()
            .is_some_and(|sink| sink != file)
    {
        return None;
    }
    match finding.class {
        VulnClass::CrossOriginAccess => origin_option(finding, file, original)
            .or_else(|| origin_header(finding, file, original))
            .map(|changed| ("rule:cross-origin-access", changed)),
        VulnClass::OpenRedirect => {
            local_redirect(finding, file, original).map(|changed| ("rule:open-redirect", changed))
        }
        VulnClass::Ssrf => {
            page_fix::candidate(finding, file, original).map(|changed| ("rule:ssrf", changed))
        }
        VulnClass::Xss => untrusted_markup(finding, original).map(|changed| ("rule:xss", changed)),
        _ => None,
    }
}

/// Whether the sink is Angular's word that a value is safe markup.
pub(super) fn trusts_markup(finding: &Finding) -> bool {
    finding.sink.api.rsplit('.').next() == Some("bypassSecurityTrustHtml")
}

/// `sanitizer.bypassSecurityTrustHtml(value)` becomes `value`: Angular cleans what a template binds as
/// HTML unless somebody trusts it, and its type for trusted markup takes a plain text as well.
fn untrusted_markup(finding: &Finding, original: &str) -> Option<String> {
    if !trusts_markup(finding) {
        return None;
    }
    let at = line_col_offset(original, finding.sink.line, finding.sink.col)?;
    let (start, end) = expression_range(original, at, &finding.sink.api)?;
    // The whole of a value, not a part of an expression that could bind closer to the argument.
    let after = original.get(end..)?.trim_start_matches([' ', '\t', '\r']);
    if !after.starts_with([';', ',', ')', ']', '}', '\n']) {
        return None;
    }
    let call = original.get(start..end)?;
    let (value, _) = jss_frontend::call_arguments(call)?.into_iter().next()?;
    let mut changed = original.to_owned();
    changed.replace_range(start..end, call.get(value)?);
    Some(changed)
}

/// Where the argument that the finding names stands in `call`. A finding keeps it with its blanks
/// collapsed, and cut short with `...` when it is long.
fn named_argument(call: &str, said: &str) -> Option<Range<usize>> {
    let said = said.trim();
    let begins = said.strip_suffix("...");
    let arguments = jss_frontend::call_arguments(call)?;
    let mut places = arguments.into_iter().map(|(place, _)| place);
    places.find(|place| {
        let written = call.get(place.clone()).unwrap_or_default();
        let written = written.split_whitespace().collect::<Vec<_>>().join(" ");
        written == said || begins.is_some_and(|begins| written.starts_with(begins))
    })
}

/// The list of origins that the project keeps: a list of its own that stands above `before`, else
/// the one that the settings give, from the variable that the file already reads for an origin or
/// from `ALLOWED_ORIGINS`. Nothing set means no other site may read the answers with a cookie.
fn origin_list(file: &str, original: &str, before: usize) -> String {
    if let Some(own) = own_origin_list(original.get(..before).unwrap_or_default()) {
        return own.to_owned();
    }
    let named = original
        .match_indices("process.env.")
        .find_map(|(at, found)| {
            let name = original[at + found.len()..]
                .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
                .next()?;
            // `ORIGIN_SECRET` is no list of origins.
            let names_one = name.ends_with("ORIGIN") || name.ends_with("ORIGINS");
            names_one.then_some(name)
        });
    let name = named.unwrap_or("ALLOWED_ORIGINS");
    CodeStyle::of(file, original).quoted(&format!(
        "(process.env.{name} || '').split(/[\\s,]+/).filter(Boolean)"
    ))
}

/// The name of a list of web addresses that `source` declares as its origins:
/// `const allowedOrigins = ['https://app.example']`.
fn own_origin_list(source: &str) -> Option<&str> {
    source.match_indices("const ").find_map(|(at, word)| {
        // At the start of a line: what a block declares is not seen outside of it.
        let line = source[..at].rfind('\n').map_or(0, |at| at + 1);
        if !matches!(&source[line..at], "" | "export ") {
            return None;
        }
        let (name, value) = source[at + word.len()..].split_once('=')?;
        let name = name.split(':').next().unwrap_or_default().trim();
        if !name.to_ascii_lowercase().contains("origin")
            || !name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        {
            return None;
        }
        let items = value.trim_start().strip_prefix('[')?.split_once(']')?.0;
        let mut items = items
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty());
        let address = |item: &str| {
            item.starts_with(['\'', '"', '`'])
                && item[1..].starts_with("http")
                && !item.contains("${")
        };
        let first = items.next()?;
        (address(first) && items.all(address)).then_some(name)
    })
}

/// `cors({ origin: true, … })`, and a function that grants whatever origin it is asked for.
fn origin_option(finding: &Finding, file: &str, original: &str) -> Option<String> {
    // The middleware of Koa takes no list.
    let apis = [
        "cors()",
        "fastify-cors()",
        "hono-cors()",
        "register()",
        "enableCors()",
    ];
    if !apis.contains(&finding.sink.api.as_str()) {
        return None;
    }
    let at = line_col_offset(original, finding.source.line, finding.source.col)?;
    let rest = original.get(at..)?;
    let key = original.get(..at)?.trim_end().strip_suffix(':')?.trim_end();
    let key = key.strip_suffix(['\'', '"']).unwrap_or(key);
    let key = key.strip_suffix("origin")?;
    if key.ends_with(|ch: char| ch.is_ascii_alphanumeric() || ch == '_') {
        return None;
    }
    let is_true = rest.strip_prefix("true").is_some_and(|after| {
        !after.starts_with(|ch: char| ch.is_ascii_alphanumeric() || ch == '_')
    });
    let end = if is_true {
        at + "true".len()
    } else {
        let end = expression_end(original, at)?;
        grants_any(original.get(at..end)?).then_some(end)?
    };
    // The value is the whole of the option.
    if !original.get(end..)?.trim_start().starts_with([',', '}']) {
        return None;
    }
    let list = origin_list(file, original, at);
    Some(format!("{}{list}{}", &original[..at], &original[end..]))
}

/// Whether `text` is a function that grants whatever it is asked: `(o, cb) => cb(null, true)`,
/// `function (o, cb) { return cb(null, o); }` or `(o) => o`.
fn grants_any(text: &str) -> bool {
    let text = text.trim();
    let (head, body) = if let Some(inner) = text.strip_suffix('}') {
        // One block, with nothing but the answer in it.
        if text.matches('{').count() != 1 {
            return false;
        }
        match inner.split_once('{') {
            Some(parts) => parts,
            None => return false,
        }
    } else {
        match text.rsplit_once("=>") {
            Some(parts) => parts,
            None => return false,
        }
    };
    let head = head.trim().trim_end_matches("=>").trim_end();
    let parameters = match (head.find('('), head.rfind(')')) {
        (Some(open), Some(close)) if open < close => &head[open + 1..close],
        // `origin => origin`
        _ => head.trim_start_matches("async ").trim(),
    };
    let mut names = parameters.split(',').map(|part| {
        part.split([':', '=', '?'])
            .next()
            .unwrap_or_default()
            .trim()
    });
    let first = names.next().unwrap_or_default();
    let second = names.next().unwrap_or_default();
    let body = body.trim().trim_end_matches(';').trim();
    let body = body.strip_prefix("return ").unwrap_or(body);
    let body: String = body.split_whitespace().collect();
    body == "true"
        || !first.is_empty() && body == first
        || !second.is_empty()
            && (body == format!("{second}(null,true)") || body == format!("{second}(null,{first})"))
}

/// `res.setHeader('Access-Control-Allow-Origin', req.headers.origin)`: the header is sent only for
/// an origin of the list.
fn origin_header(finding: &Finding, file: &str, original: &str) -> Option<String> {
    let setters = [
        "res.setHeader",
        "res.set",
        "res.header",
        "response.setHeader",
        "response.set",
        "response.header",
        "reply.header",
        "ctx.set",
        "c.header",
    ];
    if !setters.contains(&finding.sink.api.as_str()) {
        return None;
    }
    let at = line_col_offset(original, finding.sink.line, finding.sink.col)?;
    let (start, end) = expression_range(original, at, &finding.sink.api)?;
    let call = original.get(start..end)?;
    let place = named_argument(call, &finding.sink.arg)?;
    let (before, value) = (&call[..place.start], call.get(place)?);
    // The value of that header, not the name of one.
    if !call
        .to_ascii_lowercase()
        .contains("access-control-allow-origin")
        || !before.trim_end().ends_with(',')
        || !stands_alone(original, start, end)
    {
        return None;
    }
    let style = CodeStyle::of(file, original);
    // A header of the request may be missing, which the types of a project do not let pass.
    let asked = if style.typescript && !value.starts_with(['\'', '"']) {
        format!("String({value})")
    } else {
        value.to_owned()
    };
    let list = origin_list(file, original, start);
    // The statement with its end and its comment, inside the braces of the condition.
    let stop = original[end..]
        .find(['\r', '\n'])
        .map_or(original.len(), |at| end + at);
    let line = original[..start].rfind('\n').map_or(0, |at| at + 1);
    let margin = &original[line..start];
    let unit = style.dressed("  x");
    let unit = unit.trim_end().trim_end_matches('x');
    let newline = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let statement = original[start..stop].replace('\n', &format!("\n{unit}"));
    Some(format!(
        "{}if ({list}.includes({asked})) {{{newline}{margin}{unit}{statement}{newline}{margin}}}{}",
        &original[..start],
        &original[stop..]
    ))
}

/// Whether the call from `start` to `end` is a statement of its own, so that a condition may stand
/// before it: nothing before it on its line, nothing that goes on with it behind.
fn stands_alone(source: &str, start: usize, end: usize) -> bool {
    let line = source[..start].rfind('\n').map_or(0, |at| at + 1);
    let behind = source[end..].split('\n').next().unwrap_or_default().trim();
    let behind = behind.strip_prefix(';').unwrap_or(behind).trim_start();
    if !source[line..start].trim().is_empty() || !(behind.is_empty() || behind.starts_with("//")) {
        return false;
    }
    let code = |text: &&str| {
        let text = text.trim();
        !(text.is_empty() || text.starts_with("//") || text.ends_with("*/"))
    };
    let open = source[..line]
        .lines()
        .rev()
        .find(code)
        .is_some_and(|before| {
            let before = before.split(" //").next().unwrap_or_default().trim_end();
            before.ends_with([
                '=', '&', '|', '?', ':', ',', '(', '[', '.', '+', '-', '*', '/', '<', '>',
            ])
        });
    let next = source[end..].lines().skip(1).find(code).unwrap_or_default();
    let goes_on = ['.', '(', '[', '+', '-', '?', ':', '&', '|', ','];
    !open && !next.trim_start().starts_with(goes_on) && !next.trim_start().starts_with("else")
}

/// A redirect to an address that the request chooses stays on this site, or goes to `/`.
fn local_redirect(finding: &Finding, file: &str, original: &str) -> Option<String> {
    let api = finding.sink.api.as_str();
    let method = api.rsplit('.').next().unwrap_or_default();
    // `Response.redirect()` wants a whole address, which a path alone is not.
    let ways = [
        "redirect",
        "permanentRedirect",
        "redirectDocument",
        "replace",
        "location",
    ];
    let header = ["setHeader", "set", "header", "writeHead"].contains(&method);
    if !(ways.contains(&method) || header) || api.ends_with("Response.redirect") {
        return None;
    }
    let at = line_col_offset(original, finding.sink.line, finding.sink.col)?;
    let (start, end) = expression_range(original, at, api)?;
    let call = original.get(start..end)?;
    let place = named_argument(call, &finding.sink.arg)?;
    let argument = call.get(place.clone())?;
    // `res.writeHead(302, { Location: value })`: the value of that key.
    let (from, value) = if argument.starts_with('{') {
        let (from, value) = location_of(argument)?;
        (place.start + from, value)
    } else {
        (place.start, argument)
    };
    let (before, after) = (&call[..from], &call[from + value.len()..]);
    if value.is_empty()
        || value.starts_with(['\'', '"'])
        || value.starts_with("...")
        || may_be_whole(original, value)
        || !request_value(original, value, true)
        || !before.trim_end().ends_with(['(', ',', ':'])
        || !after.trim_start().starts_with([')', ',', '}'])
    {
        return None;
    }
    let changed = format!(
        "{}__jss_localPath({value}){}",
        &original[..start + from],
        &original[start + from + value.len()..]
    );
    // A relative address stays: it cannot leave the site.
    let helper = r"// An address of this site only. A browser reads `//host` and `/\host` as another site, and drops
// tabs, line ends and the blanks in front before it looks for that or for a `scheme:`. Express 4
// sends `back` to the address of the page that asked.
function __jss_localPath(target«: unknown»)«: string» {
  const path = String(target);
  return /^(?![a-z][a-z0-9+.-]*:|\/\/| |back$)[^\\\x00-\x1f\x7f]*$/i.test(path) ? path : '/';
}";
    let changed = with_helper(file, original, &changed, &[], helper);
    Some(with_plain_names(original, &changed))
}

/// The value of the `Location` header in the text of an object, and where it begins.
fn location_of(object: &str) -> Option<(usize, &str)> {
    let from = object.match_indices("ocation").find_map(|(at, key)| {
        let before = object[..at].strip_suffix(['L', 'l'])?;
        let before = before.strip_suffix(['\'', '"']).unwrap_or(before);
        let after = object[at + key.len()..].trim_start_matches(['\'', '"']);
        let value = after.trim_start().strip_prefix(':')?.trim_start();
        let begins_here = before.trim_end().ends_with(['{', ',']);
        begins_here.then(|| object.len() - value.len())
    })?;
    let value = object.get(from..expression_end(object, from)?)?;
    Some((from, value.trim_end()))
}

/// Whether `value` is what the request gives, as it is. With something of the program's own around
/// it (`process.env.APP_URL + req.query.path`) it can be a whole address for every visitor, which a
/// path alone would ruin, though the harmless request would still be answered with a redirect.
/// `follow`: a name is looked up where the file gives it its value.
fn request_value(original: &str, value: &str, follow: bool) -> bool {
    let mut value = value.trim();
    // `String(…)`, the types of TypeScript and a path of the site that stands in for a value that is
    // missing, in any order, change nothing.
    loop {
        let before = value;
        for or in ["||", "??"] {
            if let Some((head, fallback)) = value.rsplit_once(or)
                && (fallback.trim().starts_with("'/") || fallback.trim().starts_with("\"/"))
                && !fallback.contains(')')
            {
                value = head.trim();
            }
        }
        value = value.strip_suffix(" as string").unwrap_or(value).trim();
        if let Some(inner) = value
            .strip_prefix("String(")
            .and_then(|rest| rest.strip_suffix(')'))
        {
            value = inner.trim();
        }
        if value == before {
            break;
        }
    }
    if let Some(template) = value
        .strip_prefix('`')
        .and_then(|rest| rest.strip_suffix('`'))
    {
        // A path of this site around the values of the request, or one value and nothing else.
        let path = template.starts_with('/') && !template.starts_with("//");
        let alone = template
            .strip_prefix("${")
            .and_then(|rest| rest.strip_suffix('}'))
            .is_some_and(|inner| !inner.contains("${") && request_value(original, inner, follow));
        return path || alone;
    }
    const READS: [&str; 17] = [
        "req.query",
        "req.body",
        "req.params",
        "request.query",
        "request.body",
        "request.params",
        "request.nextUrl.searchParams",
        "ctx.query",
        "ctx.params",
        "ctx.request.query",
        "ctx.request.body",
        "c.req.query",
        "c.req.param",
        "router.query",
        "searchParams",
        "url.searchParams",
        "params",
    ];
    let read = READS.iter().any(|root| {
        value.strip_prefix(root).is_some_and(|rest| {
            rest.starts_with(['.', '?', '[', '('])
                && rest
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || "_$.?[]()'\"-".contains(ch))
        })
    });
    let name = !value.is_empty()
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '$');
    read || (follow && name && named_from_request(original, value))
}

/// Whether the one value that the file gives `name` is what the request gives:
/// `const next = req.query.next` or `const { next } = req.query`.
fn named_from_request(original: &str, name: &str) -> bool {
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_' || ch == '$';
    let mut given = 0;
    for (at, _) in original.match_indices(name) {
        let (before, after) = (&original[..at], &original[at + name.len()..]);
        if before.ends_with(word) || before.ends_with('.') || after.starts_with(word) {
            continue;
        }
        let after = after.trim_start();
        // `name = …`, not `name ==` or `name =>`.
        if after.starts_with('=') && !after.starts_with("==") && !after.starts_with("=>") {
            given += 1;
            let value = after[1..].split([';', '\n']).next().unwrap_or_default();
            if !request_value(original, value, false) {
                return false;
            }
            continue;
        }
        // A part of `{ …, name, … } = req.query`.
        let line = before.rfind('\n').map_or(0, |at| at + 1);
        if !original[line..at].contains('{') {
            continue;
        }
        if let Some((_, value)) = after.split_once('}')
            && let Some(value) = value.trim_start().strip_prefix('=')
        {
            given += 1;
            let value = value.split([';', '\n']).next().unwrap_or_default().trim();
            let value = value.strip_prefix("await ").unwrap_or(value);
            const PARTS: [&str; 7] = [
                "req.query",
                "req.body",
                "req.params",
                "request.body",
                "ctx.query",
                "router.query",
                "request.json()",
            ];
            if !PARTS.contains(&value) && value != "req.json()" {
                return false;
            }
        }
    }
    given > 0
}

/// Whether `value` may be a whole address, which this rule would ruin, though the route
/// would still answer with a redirect: it is made with `URL` or a part of one, or of text with a
/// scheme. A name is looked up where the file gives it its value.
fn may_be_whole(original: &str, value: &str) -> bool {
    let whole = |text: &str| {
        ["URL(", ".href", ".origin", "://", "BASE_URL", "baseURL"]
            .iter()
            .any(|part| text.contains(part))
    };
    let given = ["const ", "let ", "var "].iter().find_map(|word| {
        let (_, after) = original.split_once(&format!("{word}{value} ="))?;
        after.split([';', '\n']).next()
    });
    whole(value) || given.is_some_and(whole)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    use std::process::Command;

    /// The findings of the scanner for `source`, a file with `name`.
    pub(in crate::verify) fn findings(name: &str, source: &str) -> Vec<Finding> {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(name), source).unwrap();
        let found = jss_core::discover(dir.path(), &jss_core::DiscoverOptions::default()).unwrap();
        let pool = jss_frontend::ParsePool::new(None).unwrap();
        let reports = pool.scan(&found.files, jss_core::ClassSet::ALL);
        reports
            .into_iter()
            .flat_map(|report| report.findings)
            .collect()
    }

    pub(in crate::verify) fn changed(name: &str, source: &str, class: VulnClass) -> Vec<String> {
        findings(name, source)
            .iter()
            .filter(|finding| finding.class == class)
            .filter_map(|finding| candidate(finding, name, source))
            .map(|(_, changed)| changed)
            .collect()
    }

    /// Whether `source` is a program that Node can read.
    fn parses(name: &str, source: &str) -> bool {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(name);
        std::fs::write(&file, source).unwrap();
        match Command::new("node").arg("--check").arg(&file).output() {
            Ok(output) => output.status.success(),
            // Without Node there is nothing to read it with.
            Err(_) => true,
        }
    }

    const LIST: &str = "(process.env.ALLOWED_ORIGINS || '').split(/[\\s,]+/).filter(Boolean)";

    #[test]
    fn markup_that_nobody_trusts_is_cleaned_by_angular_again() {
        let component = |shown: &str| {
            format!(
                "import {{ Component }} from '@angular/core';\n\
                 import {{ ActivatedRoute }} from '@angular/router';\n\
                 @Component({{ selector: 'a-b', template: '<p [innerHTML]=\"html\"></p>' }})\n\
                 export class B {{\n  html: SafeHtml;\n  ngOnInit() {{\n    \
                   const q = this.route.snapshot.queryParams.q;\n    this.html = {shown}\n  }}\n}}\n"
            )
        };
        let after = |shown: &str| changed("b.component.ts", &component(shown), VulnClass::Xss);
        assert_eq!(
            after("this.sanitizer.bypassSecurityTrustHtml(`<b>${q}</b>`);"),
            [component("`<b>${q}</b>`;")]
        );
        assert_eq!(
            after("this.sanitizer.bypassSecurityTrustHtml(q || '')"),
            [component("q || ''")]
        );
        let part = "this.sanitizer.bypassSecurityTrustHtml(q || '') ?? this.html;";
        assert_eq!(findings("b.component.ts", &component(part)).len(), 1);
        assert_eq!(after(part), Vec::<String>::new());
    }

    #[test]
    fn a_grant_to_every_origin_takes_a_list_from_the_settings() {
        let head = "const express = require('express');\nconst cors = require('cors');\n\
                    const app = express();\n";
        for option in [
            "origin: true",
            "origin: (origin, callback) => callback(null, true)",
            "origin: (o, done) => done(null, o)",
            "origin: function (origin, cb) {\n    return cb(null, true);\n  }",
        ] {
            let source = format!("{head}app.use(cors({{ {option}, credentials: true }}));\n");
            let changed = changed("a.js", &source, VulnClass::CrossOriginAccess);
            let expected =
                format!("{head}app.use(cors({{ origin: {LIST}, credentials: true }}));\n");
            assert_eq!(changed, vec![expected], "{option}");
            assert!(parses("a.js", &changed[0]));
        }
        // The variable that the file reads for an origin already, and its quotes.
        let source = "const cors = require(\"cors\")\nconst secret = process.env.ORIGIN_SECRET\n\
                      const front = process.env.CLIENT_ORIGIN\n\
                      app.use(cors({ origin: true, credentials: true }))\n";
        let changed = changed("a.js", source, VulnClass::CrossOriginAccess);
        assert_eq!(
            changed,
            vec![source.replace(
                "origin: true",
                "origin: (process.env.CLIENT_ORIGIN || \"\").split(/[\\s,]+/).filter(Boolean)",
            )]
        );
    }

    #[test]
    fn a_grant_that_does_more_than_grant_is_left_to_a_model() {
        let head = "const cors = require('cors');\n";
        for source in [
            "app.use(cors({ origin: (o, cb) => { log(o); cb(null, true) }, credentials: true }));\n",
            "const koaCors = require('@koa/cors');\nkoa.use(koaCors({ credentials: true }));\n",
        ] {
            let source = format!("{head}{source}");
            assert!(!findings("a.js", &source).is_empty(), "{source}");
            assert_eq!(
                changed("a.js", &source, VulnClass::CrossOriginAccess),
                Vec::<String>::new(),
                "{source}"
            );
        }
    }

    #[test]
    fn the_origin_header_is_sent_only_for_an_origin_of_the_list() {
        let source = "app.use((req, res, next) => {\n  \
                      res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');\n  \
                      res.setHeader('Access-Control-Allow-Credentials', 'true');\n  next();\n});\n";
        let changed_js = changed("a.js", source, VulnClass::CrossOriginAccess);
        let expected = source.replace(
            "  res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');\n",
            &format!(
                "  if ({LIST}.includes(req.headers.origin || '*')) {{\n    \
                 res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');\n  }}\n"
            ),
        );
        assert_eq!(changed_js, vec![expected]);
        assert!(parses("a.js", &changed_js[0]));
        // TypeScript gets a string to compare, not one that may be missing.
        let typed = changed("a.ts", source, VulnClass::CrossOriginAccess);
        assert!(typed[0].contains(".includes(String(req.headers.origin || '*'))) {\n"));
        // A statement over several lines, without a semicolon, in a file with Windows ends.
        let source = "app.use((req, res, next) => {\r\n\tres.set(\r\n\t\t'Access-Control-Allow-Origin',\r\n\
                      \t\treq.headers.origin) // for the app\r\n\tnext()\r\n})\r\n";
        let wrapped = changed("a.js", source, VulnClass::CrossOriginAccess);
        assert!(
            wrapped[0].contains(
                ") {\r\n\t\tres.set(\r\n\t\t\t'Access-Control-Allow-Origin',\r\n\t\t\t\
                 req.headers.origin) // for the app\r\n\t}\r\n\tnext()\r\n"
            ),
            "{:?}",
            wrapped[0]
        );
        assert!(parses("a.js", &wrapped[0]));
        // A call that is a part of a longer statement stays as it is.
        for source in [
            "app.use((req, res) => res.setHeader('Access-Control-Allow-Origin', req.headers.origin));\n",
            "app.use((req, res) => {\n  res.header('Access-Control-Allow-Origin', req.headers.origin)\n    .header('a', 'b');\n});\n",
            "app.use((req, res) => {\n  const sent = ok &&\n  res.set('Access-Control-Allow-Origin', req.headers.origin);\n});\n",
        ] {
            assert_eq!(
                changed("a.js", source, VulnClass::CrossOriginAccess),
                Vec::<String>::new(),
                "{source}"
            );
        }
    }

    #[test]
    fn a_list_that_the_project_keeps_is_the_list() {
        let head = "const cors = require('cors');\n\
                    const allowedOrigins = [\n  'https://app.example',\n  'http://localhost:3000',\n];\n";
        let source = format!("{head}app.use(cors({{ origin: true, credentials: true }}));\n");
        assert_eq!(
            changed("a.js", &source, VulnClass::CrossOriginAccess),
            vec![source.replace("origin: true", "origin: allowedOrigins")]
        );
        // One that a block declares, one that stands below the call, and one that holds something
        // else than addresses are none.
        for source in [
            "function f() {\n  const allowedOrigins = ['https://a.example'];\n}\n\
             app.use(cors({ origin: true, credentials: true }));\n",
            "app.use(cors({ origin: true, credentials: true }));\n\
             const allowedOrigins = ['https://a.example'];\n",
            "const originHeaders = ['Origin', 'Vary'];\n\
             app.use(cors({ origin: true, credentials: true }));\n",
        ] {
            let source = format!("const cors = require('cors');\n{source}");
            assert_eq!(
                changed("a.js", &source, VulnClass::CrossOriginAccess),
                vec![source.replace("origin: true", &format!("origin: {LIST}"))],
                "{source}"
            );
        }
    }

    #[test]
    fn a_redirect_with_something_of_the_programs_own_around_the_value_is_left_to_a_model() {
        // Each may be a whole address for every visitor, which a path alone would ruin.
        for call in [
            "res.redirect(process.env.APP_URL + req.query.path);",
            "res.redirect(`${process.env.APP_URL}/done?code=${req.query.code}`);",
            "const url = config.front + req.query.path;\n  res.redirect(url);",
            "res.redirect(req.headers.referer);",
            "let next = req.query.next;\n  next = config.front + next;\n  res.redirect(next);",
            "res.redirect(req.query.next || process.env.HOME_PAGE);",
        ] {
            let source = format!("app.get('/go', (req, res) => {{\n  {call}\n}});\n");
            assert_eq!(
                changed("a.js", &source, VulnClass::OpenRedirect),
                Vec::<String>::new(),
                "{call}"
            );
        }
        // The value as the request gives it, also under a name, with a path to fall back on.
        for call in [
            "const next = req.query.next;\n  res.redirect(next);",
            "const { next } = req.query;\n  res.redirect(next);",
            "res.redirect(req.query.next || '/');",
            "res.redirect(`/go/${req.query.id}`);",
            "res.redirect(String(req.body.url));",
            "const next = String(req.query.next || '/');\n  res.redirect(next);",
            "res.redirect(String(req.query.next) || '/');",
        ] {
            let source = format!("app.post('/go', (req, res) => {{\n  {call}\n}});\n");
            let found = findings("a.js", &source)
                .iter()
                .any(|finding| finding.class == VulnClass::OpenRedirect);
            let changed = changed("a.js", &source, VulnClass::OpenRedirect);
            assert_eq!(changed.len(), usize::from(found), "{call}");
            assert!(
                changed.iter().all(|changed| parses("a.js", changed)),
                "{call}"
            );
        }
    }

    #[test]
    fn a_redirect_that_the_request_chooses_stays_on_the_site() {
        let head = "const express = require('express');\nconst app = express();\n";
        for (call, expected) in [
            (
                "res.redirect(req.query.next);",
                "res.redirect(localPath(req.query.next));",
            ),
            (
                "res.redirect(302, `${req.query.next}`);",
                "res.redirect(302, localPath(`${req.query.next}`));",
            ),
            (
                "res.writeHead(302, { Location: req.query.next });",
                "res.writeHead(302, { Location: localPath(req.query.next) });",
            ),
            (
                "res.setHeader('Location', req.query.next);",
                "res.setHeader('Location', localPath(req.query.next));",
            ),
            // The finding keeps a long value cut short, and its lines as one.
            (
                "res.writeHead(302, {\n    'Cache-Control': 'no-store',\n    'Location': req.query.next,\n    'X-Long': 'a text that goes on until the object is longer than what a finding keeps of it at all',\n  });",
                "'Location': localPath(req.query.next),",
            ),
        ] {
            let source = format!("{head}app.get('/go', (req, res) => {{\n  {call}\n}});\n");
            let changed = changed("a.js", &source, VulnClass::OpenRedirect);
            assert_eq!(changed.len(), 1, "{call}");
            assert!(changed[0].contains(expected), "{}", changed[0]);
            assert!(
                changed[0].contains("function localPath(target) {\n"),
                "{}",
                changed[0]
            );
            assert!(parses("a.js", &changed[0]), "{}", changed[0]);
        }
    }

    #[test]
    fn a_redirect_to_a_whole_address_is_left_to_a_model() {
        // A path of this site would send every visitor to `/`, and the proof would not see it.
        for call in [
            "res.redirect(new URL(req.query.next, `https://${req.hostname}`).href);",
            "const next = new URL(req.query.next, base).toString();\n  res.redirect(next);",
            "res.writeHead(302, { location: new URL(req.url, base).href });",
        ] {
            let source = format!("app.get('/go', (req, res) => {{\n  {call}\n}});\n");
            assert!(!findings("a.js", &source).is_empty(), "{call}");
            assert_eq!(
                changed("a.js", &source, VulnClass::OpenRedirect),
                Vec::<String>::new(),
                "{call}"
            );
        }
    }

    #[test]
    fn a_redirect_helper_keeps_the_site_and_refuses_every_other_spelling() {
        let source = "app.get('/go', (req, res) => {\n  res.redirect(req.query.next);\n});\n";
        let changed = changed("a.js", source, VulnClass::OpenRedirect);
        let (_, helper) = changed[0].split_once("function localPath").unwrap();
        let program = format!(
            "function localPath{}\nfor (const value of JSON.parse(process.argv[1])) \
             console.log(localPath(value));",
            helper.split("app.get").next().unwrap()
        );
        let values = [
            "/a/b?c=//d",
            "//evil.example/",
            "/\\evil.example/",
            "https://evil.example/",
            "/\t/evil.example",
            "/a\\b",
            "javascript:alert(1)",
            " //evil.example",
            "\r\n//evil.example",
            "HTTPS:evil.example",
            "back",
            "/\u{b}/evil.example",
            "/a\u{0}b",
            "dashboard",
            "?page=2",
        ];
        let Ok(output) = Command::new("node")
            .args(["-e", &program])
            .arg(serde_json::to_string(&values).unwrap())
            .output()
        else {
            return;
        };
        let lines = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            lines.lines().collect::<Vec<_>>(),
            [
                "/a/b?c=//d",
                "/",
                "/",
                "/",
                "/",
                "/",
                "/",
                "/",
                "/",
                "/",
                "/",
                "/",
                "/",
                "dashboard",
                "?page=2"
            ],
            "{program}"
        );
    }
}
