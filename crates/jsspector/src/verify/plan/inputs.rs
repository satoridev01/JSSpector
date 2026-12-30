//! The place of a payload as the static analysis names it (`SourceLoc::inputs`): the part of the
//! request that the value was read from, and the names under which the code read it, through every
//! helper on the way.

use jss_core::{Finding, InputLoc, VulnClass};

use super::{Document, Entry, Method, Probe, UPLOAD_FIELDS, path_param_slot};
use crate::verify::nested;

/// The first of the finding's inputs that a request to `path` can carry, and, where the attack is a
/// link or a form that a victim's browser follows, one that the browser takes from it.
pub(super) fn named_entry(finding: &Finding, path: &str) -> Option<Entry> {
    let page = by_a_page(finding.class);
    let inputs = finding.source.inputs.iter();
    let entries = inputs.filter_map(|input| entry(input, path, page));
    let mut entries: Vec<Entry> = entries.collect();
    if page {
        entries.sort_by_key(|entry| matches!(entry, Entry::Header(_)));
    }
    entries.into_iter().next()
}

fn by_a_page(class: VulnClass) -> bool {
    matches!(class, VulnClass::Xss | VulnClass::OpenRedirect)
}

/// The other inputs among those that a finding names which the request of `probe` can carry.
pub fn other_entries(inputs: &[InputLoc], probe: &Probe) -> Vec<Entry> {
    let page = by_a_page(probe.class);
    let mut others: Vec<Entry> = Vec::new();
    let entries = inputs.iter();
    for entry in entries.filter_map(|input| entry(input, &probe.path, page)) {
        let sent = match entry {
            Entry::Header(_) => !page,
            Entry::Body(_) => probe.method != Method::Get,
            _ => true,
        };
        if sent && entry != probe.entry && !others.contains(&entry) {
            others.push(entry);
        }
    }
    others
}

/// The field of an event's payload that the value was read from.
pub(super) fn message_field(finding: &Finding) -> Option<Entry> {
    let mut messages = finding.source.inputs.iter();
    let message = messages.find(|input| input.part == "message")?;
    field(&steps(message)).map(|name| Entry::Body(Some(name)))
}

/// The argument of a tool that the value was read from: `path` for `{ path }` as well as for
/// `request.params.arguments.path`.
pub(super) fn tool_argument(finding: &Finding) -> Option<String> {
    let mut messages = finding.source.inputs.iter();
    let message = messages.find(|input| input.part == "message")?;
    let names: Vec<&str> = message.path.iter().map(String::as_str).collect();
    let argument = match names.as_slice() {
        ["params", "arguments", argument, ..] | ["arguments", argument, ..] => argument,
        ["params" | "arguments", ..] => return None,
        [argument, ..] => argument,
        [] => return None,
    };
    let known = !matches!(*argument, "[]" | "{}" | "*");
    known.then(|| (*argument).to_owned())
}

fn steps(input: &InputLoc) -> Vec<&str> {
    let steps = input.path.iter().map(String::as_str);
    let known = steps.take_while(|step| *step != "*");
    known
        .map(|step| if step == "[]" { "0" } else { step })
        .collect()
}

fn field(steps: &[&str]) -> Option<String> {
    let named = steps.iter().any(|step| !matches!(*step, "0" | "{}"));
    named.then(|| nested::name(steps))
}

/// Where a request to `path` carries `input`, one that a victim's browser sends for a `page` or any
/// other; `None` where only the running code knows the name.
fn entry(input: &InputLoc, path: &str, page: bool) -> Option<Entry> {
    let steps = steps(input);
    match input.part {
        "url" if input.path.is_empty() => Some(Entry::Url),
        // `GET http://host/ HTTP/1.1`: a browser names the host that it asks, others what they like.
        "url" if !page && steps == ["host"] => Some(Entry::Url),
        "query" => field(&steps).map(Entry::Query),
        // The body itself, whole: a list, a document, or every field of a model.
        "body" if input.path.is_empty() => Some(Entry::Body(None)),
        "body" => field(&steps).map(|name| Entry::Body(Some(name))),
        "params" => path_param_slot(path, steps.first()?).map(Entry::PathParam),
        "headers" => Some(Entry::Header(steps.first()?.to_ascii_lowercase())),
        _ => None,
    }
}

/// Names under which an upload parser gives the name that the client chose for a file, and those of
/// the place where it has put the file itself.
const GIVEN_NAMES: [&str; 4] = ["originalname", "originalFilename", "filename", "name"];
const OWN_PLACES: [&str; 5] = [
    "path",
    "filepath",
    "tempFilePath",
    "destination",
    "newFilename",
];

/// Why no request can carry the value, in words; `None` where one can, or where nobody knows.
pub(super) fn out_of_reach(finding: &Finding, source: Option<&str>) -> Option<String> {
    let mut reasons = finding.source.inputs.iter().map(|input| {
        let mut names = input.path.iter().map(String::as_str);
        let last = names.rfind(|step| !matches!(*step, "[]" | "{}" | "*"))?;
        let reason = match input.part {
            "cookies" if by_a_page(finding.class) => format!(
                "the value comes from the `{last}` cookie, which another site cannot set in a victim's browser"
            ),
            "url" if last == "host" && by_a_page(finding.class) => {
                "the value is the host that the request was sent to, not one that it carries"
                    .to_owned()
            }
            // `multer` and `busboy` cut the name behind its last slash, except with `preservePath`.
            "files"
                if finding.class == VulnClass::PathTraversal
                    && GIVEN_NAMES.contains(&last)
                    && !source.is_some_and(|text| text.contains("preservePath")) =>
            {
                "the value is the name of an uploaded file, of which the upload parser keeps only what follows the last slash"
                    .to_owned()
            }
            "files" if OWN_PLACES.contains(&last) => {
                "the value is the place where the upload parser has put the file".to_owned()
            }
            _ => return None,
        };
        Some(reason)
    });
    let first = reasons.next()??;
    reasons.all(|reason| reason.is_some()).then_some(first)
}

/// The file whose content the value is (`req.file.buffer`, `req.files.feed.data`), for a document that
/// a parser reads. Only its content: its name and its place are other inputs.
pub(super) fn uploaded_document(finding: &Finding) -> Option<Document> {
    if finding.class != VulnClass::Xxe {
        return None;
    }
    let mut files = finding.source.inputs.iter();
    let path = &files.find(|input| input.part == "files")?.path;
    let content = |step: &String| !GIVEN_NAMES.contains(&step.as_str());
    if !path.iter().all(content) {
        return None;
    }
    let named = path
        .first()
        .filter(|name| path.len() > 1 && !matches!(name.as_str(), "[]" | "{}" | "*" | "0"));
    Some(Document {
        name: "jsspector.xml".to_owned(),
        fields: match named {
            Some(name) => vec![name.clone()],
            None => UPLOAD_FIELDS.map(str::to_owned).to_vec(),
        },
    })
}

/// Where the locals of a page hold an option that EJS writes into the code it makes of a template,
/// and what else it needs for that. Express puts its own settings there: `view options` are EJS's.
pub(super) fn ejs_option(finding: &Finding) -> Option<(Entry, Vec<(String, String)>)> {
    let mut inputs = finding.source.inputs.iter();
    let input = inputs.find(|input| matches!(input.part, "query" | "body"))?;
    let option = |name| {
        let mut steps = steps(input);
        steps.extend(["settings", "view options", name]);
        nested::name(&steps)
    };
    let text = option("escapeFunction");
    let entry = if input.part == "query" {
        Entry::Query(text)
    } else {
        Entry::Body(Some(text))
    };
    Some((entry, vec![(option("client"), "true".to_owned())]))
}

/// The member of the elements of the body's list `field` that the value was read from.
pub(super) fn element_key(finding: &Finding, field: &str) -> Option<String> {
    finding.source.inputs.iter().find_map(|input| {
        let path: Vec<&str> = input.path.iter().map(String::as_str).collect();
        match path.as_slice() {
            [list, "[]", key, ..] if input.part == "body" && *list == field => {
                (!matches!(*key, "[]" | "{}" | "*")).then(|| (*key).to_owned())
            }
            _ => None,
        }
    })
}

/// The entry names a field in a list's element, and the mining of the handler has found what else the
/// element must hold: both go into one object.
pub fn settle_element(probe: &mut Probe) {
    let Entry::Body(Some(name)) = &probe.entry else {
        return;
    };
    let steps = nested::steps(name);
    let ([list, at, ..], true) = (steps.as_slice(), name.starts_with('/')) else {
        return;
    };
    let Some(element) = probe.element_body.take_if(|_| at == "0") else {
        return;
    };
    for (key, value) in element.required {
        let field = nested::name(&[list, at, &key]);
        if field != *name {
            probe.siblings.push((field, value));
        }
    }
}

impl Entry {
    /// The field of the query or the body that a request needs for it: `options` for `/options/dir`.
    pub fn top(&self) -> Option<String> {
        match self {
            Self::Query(name) | Self::Body(Some(name)) => Some(nested::top(name)),
            _ => None,
        }
    }
}
