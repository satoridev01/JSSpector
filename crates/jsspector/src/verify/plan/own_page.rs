//! How an app tells its own pages from those of another site, as its source has it: the header that
//! its pages send with every request, the origins that it lets in, and the routes that hand out its
//! CSRF token.
//!
//! Only read here, like [`super::ways_in`].

use super::auth::{body_field_names, route_path_literals};
use super::ways_in::{literal, names_after};
use serde_json::Value;

/// The places in the source where the app refuses with the words of `refusal`.
pub(super) fn places(text: &str, refusal: &str) -> Vec<usize> {
    const PLACES: usize = 3;
    sentences(refusal)
        .iter()
        .flat_map(|words| text.match_indices(words.as_str()).take(PLACES))
        .map(|(at, _)| at)
        .collect()
}

/// What stands in front of these places: the checks that end there.
fn checks<'a>(text: &'a str, refusal: &str) -> Vec<&'a str> {
    const BEFORE: usize = 900;
    let before = |at: usize| {
        let mut from = at.saturating_sub(BEFORE);
        while !text.is_char_boundary(from) {
            from += 1;
        }
        text.get(from..at)
    };
    places(text, refusal)
        .into_iter()
        .filter_map(before)
        .collect()
}

/// The source around a place where the app refuses: the function that it stands in, up to the place
/// and a little after it.
pub(super) struct Around<'a> {
    pub at: usize,
    pub before: &'a str,
    pub after: &'a str,
}

/// [`Around`] of each place where the app refuses with these words.
pub(super) fn around<'a>(text: &'a str, refusal: &str) -> Vec<Around<'a>> {
    places(text, refusal)
        .into_iter()
        .filter_map(|at| {
            let (before, after) = (text.get(..at)?, text.get(at..)?);
            Some(Around {
                at,
                before: before.get(head_of(before)..)?,
                after: after.get(..end_of(after))?,
            })
        })
        .collect()
}

/// Where the function begins that this text breaks off in.
fn head_of(before: &str) -> usize {
    const LINES: usize = 45;
    let mut from = before.len();
    let mut indented = false;
    for (turn, line) in before.rsplit('\n').take(LINES).enumerate() {
        // The line break in front of the line before is counted with it.
        from = from.saturating_sub(line.len() + usize::from(turn > 0));
        if turn == 0 {
            indented = line.starts_with([' ', '\t']);
        }
        let trimmed = line.trim_start();
        let named = ["export ", "default ", "async "]
            .iter()
            .fold(trimmed, |line, word| {
                line.strip_prefix(word).unwrap_or(line)
            });
        let route = [".post(", ".put(", ".patch(", ".delete(", ".get(", ".all("]
            .iter()
            .filter_map(|call| line.split_once(call))
            .any(|(_, path)| {
                let path = path.trim_start_matches(['\'', '"', '`']);
                path.starts_with('/') && line.contains("=>") || line.contains("function")
            });
        // A statement that stands at the left edge, in a file that indents what stands inside.
        let edge = indented && !line.starts_with([' ', '\t', '}', ')', ']']) && !trimmed.is_empty();
        if named.starts_with("function ") || line.contains(".use(") || route || edge {
            break;
        }
    }
    from
}

/// Where the rest of that function ends, or a few lines on.
fn end_of(after: &str) -> usize {
    const LINES: usize = 14;
    let mut to = 0;
    for (turn, line) in after.split_inclusive('\n').take(LINES).enumerate() {
        let inside = turn == 0 || line.starts_with([' ', '\t', '\n', '\r']);
        let closes = line.starts_with(['}', ')', ']']);
        if !inside && !closes {
            break;
        }
        to += line.len();
        if !inside {
            break;
        }
    }
    to
}

/// The fields of the body that the handler reads before it refuses with these words, for a refusal
/// that does not name them (`Please fill in all fields`). Not what a visitor has no say in.
pub fn fields_of_the_check(text: &str, refusal: &str) -> Vec<String> {
    const MAX_FIELDS: usize = 16;
    const NOT_A_VISITORS: [&str; 11] = [
        "role",
        "roles",
        "admin",
        "isadmin",
        "permissions",
        "permission",
        "verified",
        "isverified",
        "approved",
        "status",
        "plan",
    ];
    let mut names = around(text, refusal)
        .iter()
        .map(|around| body_field_names(around.before))
        .find(|names| !names.is_empty())
        .unwrap_or_default();
    names.retain(|name| {
        let letters = name.to_ascii_lowercase().replace('_', "");
        !NOT_A_VISITORS.contains(&letters.as_str())
    });
    names.truncate(MAX_FIELDS);
    names
}

/// The sentences of a refusal: the strings of its JSON, or the short text that it is.
fn sentences(refusal: &str) -> Vec<String> {
    fn strings(value: &Value, depth: usize, found: &mut Vec<String>) {
        match value {
            Value::String(words) => found.push(words.clone()),
            Value::Array(items) if depth < 4 => {
                items
                    .iter()
                    .for_each(|item| strings(item, depth + 1, found));
            }
            Value::Object(map) if depth < 4 => {
                map.values()
                    .for_each(|item| strings(item, depth + 1, found));
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    match serde_json::from_str::<Value>(refusal) {
        Ok(value) => strings(&value, 0, &mut found),
        Err(_) => found.push(refusal.trim().to_owned()),
    }
    // `Unauthorized` stands at many places that check something else.
    found.retain(|words| (10..=300).contains(&words.len()) && words.contains(' '));
    found
}

/// The headers of the app's own that it asks for before it refuses with these words, each with the
/// value that it wants. No page of another site can send one, and every other client can. Not one
/// that carries what a client has to know.
pub fn page_headers(text: &str, refusal: &str) -> Vec<(String, String)> {
    const MAX_HEADERS: usize = 3;
    const SECRETS: [&str; 10] = [
        "key", "token", "auth", "secret", "sign", "pass", "session", "user", "cookie", "csrf",
    ];
    // What every client sends, or a proxy adds.
    const USUAL: [&str; 14] = [
        "content-",
        "accept",
        "user-agent",
        "origin",
        "referer",
        "sec-",
        "x-forwarded",
        "x-real",
        "cf-",
        "if-",
        "cache-",
        "x-request-id",
        "last-event",
        "x-hub",
    ];
    const OPENINGS: [&str; 6] = [
        "headers[",
        ".header(",
        "headers.get(",
        "req.get(",
        "getHeader(",
        "getRequestHeader(",
    ];
    let mut found: Vec<(String, String)> = Vec::new();
    for check in checks(text, refusal) {
        let mut names = names_after(check, &OPENINGS, &[]);
        names.extend(constants_after(check, &OPENINGS, text));
        for name in names {
            let name = name.to_ascii_lowercase();
            let own = name.contains('-')
                && !SECRETS.iter().any(|word| name.contains(word))
                && !USUAL.iter().any(|start| name.starts_with(start));
            if own && found.len() < MAX_HEADERS && found.iter().all(|(known, _)| *known != name) {
                let value = header_value(text, &name).unwrap_or_else(|| usual_value(&name));
                found.push((name, value));
            }
        }
    }
    found
}

/// The value of a header that the app only asks to be there.
pub fn usual_value(name: &str) -> String {
    if name.eq_ignore_ascii_case("x-requested-with") {
        "XMLHttpRequest".to_owned()
    } else {
        "1".to_owned()
    }
}

/// The string constants whose names follow one of the `openings`: `headers[CLIENT_HEADER]` with
/// `const CLIENT_HEADER = 'x-client'` anywhere in `text`.
fn constants_after(check: &str, openings: &[&str], text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for opening in openings {
        for (at, _) in check.match_indices(opening) {
            let rest = check.get(at + opening.len()..).unwrap_or_default();
            let name: String = rest.chars().take_while(|c| in_a_name(*c)).collect();
            if name.len() < 3 {
                continue;
            }
            for sign in [" = ", ": string = ", "="] {
                let made = format!("{name}{sign}");
                let value = text
                    .find(&made)
                    .and_then(|at| literal(text.get(at + made.len()..)?.trim_start()));
                if let Some(value) = value {
                    found.push(value);
                    break;
                }
            }
        }
    }
    found
}

pub(super) fn in_a_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '$')
}

/// The value that the source compares the header `name` with, there or after it was read into a
/// variable: `req.headers['x-client'] !== 'web'`, `const from = req.get('X-Client')`.
pub fn header_value(text: &str, name: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    for (at, _) in lower.match_indices(&name) {
        let quoted = |byte: Option<&u8>| byte.is_some_and(|b| matches!(b, b'\'' | b'"' | b'`'));
        let end = at + name.len();
        if !quoted(at.checked_sub(1).and_then(|at| lower.as_bytes().get(at)))
            || !quoted(lower.as_bytes().get(end))
        {
            continue;
        }
        let rest = text.get(end + 1..).unwrap_or_default();
        if let Some(value) = compared_with(rest) {
            return Some(value);
        }
        let line = text.get(..at).unwrap_or_default();
        let line = line.rsplit(['\n', ';', '{']).next().unwrap_or_default();
        let Some(variable) = ["const ", "let ", "var "]
            .iter()
            .find_map(|word| line.trim_start().strip_prefix(word))
            .map(|rest| {
                rest.chars()
                    .take_while(|c| in_a_name(*c))
                    .collect::<String>()
            })
            .filter(|variable| !variable.is_empty())
        else {
            continue;
        };
        let after: String = rest.chars().take(800).collect();
        for (at, _) in after.match_indices(variable.as_str()) {
            let whole = at
                .checked_sub(1)
                .and_then(|at| after.as_bytes().get(at))
                .is_none_or(|b| !in_a_name(char::from(*b)));
            let rest = after.get(at + variable.len()..).unwrap_or_default();
            if whole && let Some(value) = compared_with(rest) {
                return Some(value);
            }
        }
    }
    None
}

/// The literal that a value is compared with, when `rest` goes on with that: `] !== 'web'`,
/// `)?.toLowerCase() === "web"`.
fn compared_with(rest: &str) -> Option<String> {
    let mut rest = rest.trim_start_matches([']', ')', '!']);
    while let Some(call) = rest
        .strip_prefix("?.")
        .or_else(|| rest.strip_prefix('.'))
        .filter(|call| {
            ["toLowerCase()", "toString()", "trim()"]
                .iter()
                .any(|known| call.starts_with(known))
        })
    {
        rest = call.split_once(')')?.1;
    }
    let rest = rest.trim_start();
    let value = ["!==", "===", "!=", "=="]
        .iter()
        .find_map(|sign| rest.strip_prefix(sign))?;
    literal(value.trim_start()).filter(|value| (1..=60).contains(&value.len()))
}

/// Whether the app looks at where a request comes from before it refuses with these words.
pub fn checks_the_origin(text: &str, refusal: &str) -> bool {
    const READS: [&str; 10] = [
        "headers.origin",
        "headers['origin']",
        "headers[\"origin\"]",
        "get('origin')",
        "get(\"origin\")",
        "header('origin')",
        "header(\"origin\")",
        "sec-fetch-site",
        "headers.referer",
        "'referer'",
    ];
    checks(text, refusal).iter().any(|check| {
        let check = check.to_ascii_lowercase();
        READS.iter().any(|read| check.contains(read))
    })
}

/// The origins that the app lets in besides its own address: those of the settings that it runs
/// with, then those of its source, the ones next to a check first.
pub fn own_origins(given: &[(String, String)], text: &str) -> Vec<String> {
    const MAX_ORIGINS: usize = 4;
    const PLACES: [&str; 13] = [
        "ORIGIN",
        "APP",
        "BASE",
        "SITE",
        "PUBLIC",
        "FRONTEND",
        "FRONT",
        "CLIENT",
        "WEB",
        "AUTH",
        "NEXTAUTH",
        "UI",
        "DASHBOARD",
    ];
    let mut found: Vec<String> = Vec::new();
    let mut keep = |origin: Option<String>| {
        if let Some(origin) = origin
            && found.len() < MAX_ORIGINS
            && !found.contains(&origin)
        {
            found.push(origin);
        }
    };
    let mut named: Vec<&(String, String)> = given
        .iter()
        .filter(|(name, value)| value.contains("://") && text.contains(name.as_str()))
        .filter(|(name, _)| {
            name.to_ascii_uppercase()
                .split('_')
                .any(|word| PLACES.contains(&word) || word == "ORIGINS" || word == "CORS")
        })
        .collect();
    named.sort_by_key(|(name, _)| !name.to_ascii_uppercase().contains("ORIGIN"));
    for (_, value) in named {
        value
            .split([',', ';', ' '])
            .for_each(|address| keep(origin_of(address)));
    }
    let mut places: Vec<(bool, usize, &str)> = Vec::new();
    for start in ["http://localhost:", "http://127.0.0.1:"] {
        for (at, _) in text.match_indices(start) {
            let mut from = at.saturating_sub(200);
            while !text.is_char_boundary(from) {
                from += 1;
            }
            let before = text.get(from..at).unwrap_or_default().to_ascii_lowercase();
            let checked = before.contains("origin") || before.contains("cors");
            places.push((!checked, at, text.get(at..).unwrap_or_default()));
        }
    }
    places.sort_by_key(|(unchecked, at, _)| (*unchecked, *at));
    for (_, _, address) in places {
        keep(origin_of(address));
    }
    found
}

/// The origin of an address: its scheme, host and port.
fn origin_of(address: &str) -> Option<String> {
    let address =
        address.trim_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`'));
    let (scheme, rest) = address.split_once("://")?;
    let host: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
        .collect();
    let host = host.trim_end_matches(':');
    (matches!(scheme, "http" | "https") && !host.is_empty()).then(|| format!("{scheme}://{host}"))
}

/// The routes that hand out the app's CSRF token.
pub fn form_token_routes(text: &str) -> Vec<String> {
    const MAX_ROUTES: usize = 3;
    let mut found: Vec<String> = Vec::new();
    for path in route_path_literals(text) {
        let lower = path.to_ascii_lowercase();
        let hands_out = lower.contains("csrf") || lower.contains("xsrf");
        if hands_out && !path.contains([':', '{', '*', '$']) && found.len() < MAX_ROUTES {
            found.push(path);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_that_the_apps_page_sends_is_read_at_the_check_that_refuses() {
        let text = "app.use((req, res, next) => {\n\
              const token = req.headers['x-api-token'];\n\
              if (req.headers['x-shop-client'] !== 'web-ui') {\n\
                return res.status(403).json({ error: 'Request rejected: missing security header.' });\n\
              }\n\
            });";
        let refusal = r#"{"error":"Request rejected: missing security header."}"#;
        assert_eq!(
            page_headers(text, refusal),
            [("x-shop-client".to_owned(), "web-ui".to_owned())]
        );
        // The words of another refusal lead elsewhere, and one word leads nowhere.
        assert!(page_headers(text, r#"{"error":"Something else is wrong"}"#).is_empty());
        assert!(page_headers(text, r#"{"error":"Forbidden"}"#).is_empty());
    }

    #[test]
    fn a_header_named_by_a_constant_is_found_and_its_value_after_a_variable() {
        let text = "export const CLIENT_HEADER = 'x-notes-app';\n\
            function guard(c) {\n\
              const from = c.req.header(CLIENT_HEADER);\n\
              if (!from) return c.json({ error: 'only the notes app may ask' }, 403);\n\
            }";
        assert_eq!(
            page_headers(text, r#"{"error":"only the notes app may ask"}"#),
            [("x-notes-app".to_owned(), "1".to_owned())]
        );
        let text = "const from = req.get('X-Notes-App');\nif (from?.toLowerCase() !== \"desktop\") refuse();";
        assert_eq!(
            header_value(text, "x-notes-app").as_deref(),
            Some("desktop")
        );
        assert_eq!(header_value(text, "x-other"), None);
    }

    #[test]
    fn the_origins_of_the_settings_come_before_those_of_the_source() {
        let text = "const api = 'http://localhost:9000/v1';\n\
            const origin = process.env.CORS_ORIGIN || 'http://localhost:5173';\n\
            const app = process.env.APP_URL; const db = process.env.DATABASE_URL;";
        let given = [
            ("APP_URL", "https://app.example/start"),
            (
                "CORS_ORIGIN",
                "http://localhost:4000, http://localhost:4001",
            ),
            ("DATABASE_URL", "postgres://db/x"),
            ("OTHER_ORIGIN", "http://unread.example"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
        assert_eq!(
            own_origins(&given, text),
            [
                "http://localhost:4000",
                "http://localhost:4001",
                "https://app.example",
                "http://localhost:5173",
            ]
        );
        assert_eq!(
            own_origins(&[], text),
            ["http://localhost:5173", "http://localhost:9000"]
        );
    }

    #[test]
    fn the_handler_says_which_fields_a_refusal_means() {
        let text = r#"
const other = require('x');
router.post('/login', async (req, res) => {
  const { name } = req.body;
  if (!name) return res.status(400).json({ message: 'Who are you?' });
});
router.post('/register', async (req, res) => {
  const { shopName, ownerName, phone, password, role } = req.body;
  const email = req.body.contact_email;
  if (!shopName || !ownerName || !phone || !password) {
    return res.status(400).json({ error: 'Please fill in all the fields' });
  }
  const { later } = req.body;
});
"#;
        let mut fields = fields_of_the_check(text, r#"{"error":"Please fill in all the fields"}"#);
        fields.sort();
        assert_eq!(
            fields,
            [
                "contact_email",
                "ownerName",
                "password",
                "phone",
                "shopName"
            ]
        );
        assert_eq!(fields_of_the_check(text, "Who are you?"), ["name"]);
        assert!(fields_of_the_check(text, "Nobody says this").is_empty());
    }

    #[test]
    fn a_check_of_the_origin_and_the_route_of_the_token_are_found() {
        let text = "if (req.headers['sec-fetch-site'] === 'cross-site') return deny('this answers the app only');\n\
            router.get('/security/csrf-token', give); router.get('/csrf/:id', x);";
        assert!(checks_the_origin(text, "this answers the app only"));
        assert!(!checks_the_origin(text, "no such record was found"));
        assert_eq!(form_token_routes(text), ["/security/csrf-token"]);
    }
}
