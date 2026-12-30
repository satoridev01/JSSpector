//! A field further down in a body or a query (`body.options.dir`), written as one name.
//!
//! The name of a plain field is its name. The way to one further down is a JSON pointer,
//! `/options/dir`, in which `0` is the first element of a list and `{}` the JSON text in a field:
//! `JSON.parse(body.filter).dir` is `/filter/{}/dir`.

use serde_json::{Map, Value};

const ELEMENT: &str = "0";
const TEXT: &str = "{}";

/// The name of the field at the end of `steps`.
pub(super) fn name(steps: &[&str]) -> String {
    match steps {
        [only] if ![ELEMENT, TEXT].contains(only) => (*only).to_owned(),
        steps => steps
            .iter()
            .map(|step| format!("/{}", step.replace('~', "~0").replace('/', "~1")))
            .collect(),
    }
}

/// The steps that lead to the field.
pub(super) fn steps(name: &str) -> Vec<String> {
    match name.strip_prefix('/') {
        Some(way) => way
            .split('/')
            .map(|step| step.replace("~1", "/").replace("~0", "~"))
            .collect(),
        None => vec![name.to_owned()],
    }
}

fn is_name(step: &str) -> bool {
    ![ELEMENT, TEXT].contains(&step)
}

/// The field of the body or the query that holds it: `options`.
pub(super) fn top(name: &str) -> String {
    if !name.starts_with('/') {
        return name.to_owned();
    }
    let steps = steps(name);
    let first = steps.iter().find(|step| is_name(step));
    first.cloned().unwrap_or_default()
}

/// The name by which code reads the value: `dir`.
pub(super) fn leaf(name: &str) -> String {
    if !name.starts_with('/') {
        return name.to_owned();
    }
    let steps = steps(name);
    let last = steps.iter().rfind(|step| is_name(step));
    last.cloned().unwrap_or_default()
}

/// What stands around the field, `/files/0` for `/files/0/path`; `None` for a plain field.
pub(super) fn around(name: &str) -> Option<String> {
    let steps = steps(name);
    let steps: Vec<&str> = steps.iter().map(String::as_str).collect();
    let (_, above) = steps.split_last()?;
    (!above.is_empty()).then(|| self::name(above))
}

/// The name of the field `other` in the same object: `/options/mode` beside `/options/dir`.
pub(super) fn beside(name: &str, other: &str) -> String {
    let mut steps = steps(name);
    steps.pop();
    steps.push(other.to_owned());
    self::name(&steps.iter().map(String::as_str).collect::<Vec<_>>())
}

/// Whether the field at `path` holds the one called `name`, is held by it, or is it.
pub(super) fn meets(name: &str, path: &[String]) -> bool {
    let known = steps(name).into_iter().filter(|step| step != TEXT);
    known.zip(path).all(|(step, other)| step == *other)
}

/// The JSON object `body` with each member that has such a name in its place.
pub(super) fn in_place(body: String) -> String {
    if !body.contains("\"/") {
        return body;
    }
    let Ok(Value::Object(members)) = serde_json::from_str(&body) else {
        return body;
    };
    let (deep, plain): (Map<_, _>, Map<_, _>) = members
        .into_iter()
        .partition(|(name, _)| name.starts_with('/'));
    if deep.is_empty() {
        return body;
    }
    let mut whole = Value::Object(plain);
    for (name, value) in deep {
        let steps = steps(&name);
        // The body itself is a list: the plain fields belong to its element.
        if steps.first().is_some_and(|step| step == ELEMENT) && !whole.is_array() {
            whole = Value::Array(vec![whole]);
        }
        put(&mut whole, &steps, value);
    }
    whole.to_string()
}

/// Puts `value` at the end of `steps`, with the objects and lists on the way.
fn put(slot: &mut Value, steps: &[String], value: Value) {
    let Some((step, below)) = steps.split_first() else {
        *slot = value;
        return;
    };
    match step.as_str() {
        TEXT => {
            let text = slot
                .as_str()
                .and_then(|text| serde_json::from_str(text).ok());
            let mut inner = text.unwrap_or(Value::Null);
            put(&mut inner, below, value);
            *slot = Value::String(inner.to_string());
        }
        ELEMENT => {
            if !slot.is_array() {
                *slot = Value::Array(Vec::new());
            }
            if let Value::Array(items) = slot {
                if items.is_empty() {
                    items.push(Value::Null);
                }
                if let Some(first) = items.first_mut() {
                    put(first, below, value);
                }
            }
        }
        name => {
            if !slot.is_object() {
                *slot = Value::Object(Map::new());
            }
            if let Value::Object(members) = slot {
                put(members.entry(name).or_insert(Value::Null), below, value);
            }
        }
    }
}

/// The parameters of a query or a form that carry `value`, a JSON value, in the field `name`.
pub(super) fn parameters(name: &str, value: Value) -> Vec<(String, String)> {
    let mut whole = Value::Null;
    put(&mut whole, &steps(name), value);
    let mut out = Vec::new();
    flatten(&whole, String::new(), &mut out);
    out
}

/// The parameters for a whole JSON object, as `qs` writes them: `options[dir]=x`. A list of texts is
/// the same name again, which every parser takes for a list.
pub(super) fn flatten(value: &Value, name: String, out: &mut Vec<(String, String)>) {
    let below = |step: &str| match name.is_empty() {
        true => step.to_owned(),
        false => format!("{name}[{step}]"),
    };
    match value {
        Value::Object(members) => {
            for (step, value) in members {
                flatten(value, below(step), out);
            }
        }
        Value::Array(items) => {
            let texts = items
                .iter()
                .all(|item| !item.is_object() && !item.is_array());
            for (at, item) in items.iter().enumerate() {
                let own = if texts {
                    name.clone()
                } else {
                    below(&at.to_string())
                };
                flatten(item, own, out);
            }
            // One value alone would arrive as a text.
            if let ([only], true) = (items.as_slice(), texts) {
                flatten(only, name, out);
            }
        }
        Value::String(text) => out.push((name, text.clone())),
        Value::Null => out.push((name, String::new())),
        other => out.push((name, other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_name_says_where_the_field_is() {
        for (steps_, written, top_, leaf_, around_) in [
            (&["dir"][..], "dir", "dir", "dir", None),
            (
                &["options", "dir"],
                "/options/dir",
                "options",
                "dir",
                Some("options"),
            ),
            (
                &["files", "0", "path"],
                "/files/0/path",
                "files",
                "path",
                Some("/files/0"),
            ),
            (&["ids", "0"], "/ids/0", "ids", "ids", Some("ids")),
            (&["0", "path"], "/0/path", "path", "path", Some("/0")),
            (
                &["filter", "{}", "dir"],
                "/filter/{}/dir",
                "filter",
                "dir",
                Some("/filter/{}"),
            ),
            (&["a/b", "c~d"], "/a~1b/c~0d", "a/b", "c~d", Some("a/b")),
        ] {
            assert_eq!(name(steps_), written);
            assert_eq!(steps(written), steps_);
            assert_eq!(top(written), top_, "{written}");
            assert_eq!(leaf(written), leaf_, "{written}");
            assert_eq!(around(written).as_deref(), around_, "{written}");
        }
        // `req.params[0]`: the name of a field, not a step into a list.
        assert_eq!((top("0"), leaf("0")), ("0".to_owned(), "0".to_owned()));
        assert_eq!(beside("dir", "mode"), "mode");
        assert_eq!(beside("/options/dir", "mode"), "/options/mode");
        let meets = |name: &str, path: &[&str]| {
            super::meets(
                name,
                &path.iter().map(|&step| step.to_owned()).collect::<Vec<_>>(),
            )
        };
        assert!(meets("dir", &["dir"]) && meets("dir", &["dir", "0"]) && !meets("dir", &["mode"]));
        assert!(meets("/options/dir", &["options"]) && meets("/options/dir", &["options", "dir"]));
        assert!(!meets("/options/dir", &["options", "mode"]) && !meets("/options/dir", &["dir"]));
    }

    #[test]
    fn a_body_holds_the_field_in_its_place() {
        let placed =
            |body: Value| serde_json::from_str::<Value>(&in_place(body.to_string())).unwrap();
        // Nothing to do: the very same text.
        assert_eq!(
            in_place(r#"{"b": 1,"a":"/x"}"#.to_owned()),
            r#"{"b": 1,"a":"/x"}"#
        );
        assert_eq!(in_place("no json \"/".to_owned()), "no json \"/");
        assert_eq!(
            placed(json!({"/options/dir": "v", "options": {"mode": "a"}, "id": 7})),
            json!({"options": {"dir": "v", "mode": "a"}, "id": 7})
        );
        // What stood there as a text gives way.
        assert_eq!(
            placed(json!({"/files/0/path": "v", "files": "jsspector"})),
            json!({"files": [{"path": "v"}]})
        );
        assert_eq!(
            placed(json!({"/ids/0": {"$ne": "v"}})),
            json!({"ids": [{"$ne": "v"}]})
        );
        assert_eq!(
            placed(json!({"/0/path": "v", "kind": "a"})),
            json!([{"path": "v", "kind": "a"}])
        );
        assert_eq!(
            placed(json!({"/filter/{}/dir": "a\"b", "/filter/{}/mode": "x"})),
            json!({"filter": "{\"dir\":\"a\\\"b\",\"mode\":\"x\"}"})
        );
    }

    #[test]
    fn a_query_has_only_texts() {
        let written = |name: &str, value: Value| {
            let pairs = parameters(name, value).into_iter();
            pairs
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("&")
        };
        assert_eq!(written("dir", json!("v")), "dir=v");
        assert_eq!(written("/filter/dir", json!("v")), "filter[dir]=v");
        assert_eq!(
            written("/filter/{}/dir", json!("v")),
            r#"filter={"dir":"v"}"#
        );
        assert_eq!(written("/tags/0", json!("v")), "tags=v&tags=v");
        assert_eq!(written("/files/0/path", json!("v")), "files[0][path]=v");
        assert_eq!(
            written("/filter/id", json!({"$ne": 1})),
            "filter[id][$ne]=1"
        );
    }
}
