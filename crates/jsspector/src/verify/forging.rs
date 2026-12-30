//! Tokens for the proof of a forgeable token: with what a finding says one can be signed, and what
//! stands in it. The app's own token from its sign-in is the pattern when there is one.

use super::payload::{extract_bearer_token, forge_token_with};
use super::plan::{TokenForge, token_kinds};
use jss_core::Finding;
use jss_frontend::tokens::{
    KEY_IN_CODE, KEY_IN_FILE, PUBLIC_KEY, PUBLIC_KEY_TEXT, SIGNS, UNSIGNED,
};
use serde_json::{Value, json};
use std::path::Path;

/// A token that is ready to be sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub token: String,
    /// The same token, signed wrongly.
    pub wrong: String,
    /// The user that the run made up for it, whose name an answer can show. Empty for the user of the
    /// app's own token.
    pub user: String,
    /// How it is signed, for the evidence.
    pub how: &'static str,
}

/// What stands in a token.
#[derive(Debug, Clone, PartialEq)]
pub struct Content {
    pub claims: Value,
    pub user: String,
}

pub const BY_SECRET: &str = "signed with the secret written in the code";
pub const BY_KEY: &str = "signed with the private key that is in the repository";
pub const BY_NOBODY: &str = "unsigned (`alg: none`), which the check accepts";
pub const BY_PUBLIC_KEY: &str =
    "signed `HS256` with the text of the app's public key, which the check accepts";

/// Signs in the app's container: Node knows every kind of key. It gets the key, its algorithm when the
/// code names one, the header and the claims of each token, and prints each signed and signed wrongly.
pub const SIGNER_JS: &str = r"
var c = require('crypto'), s = JSON.parse(process.argv[1]);
function b64(x) { return Buffer.from(x).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_'); }
var key; try { key = c.createPrivateKey(s.key); } catch (e) {}
var kind = key && key.asymmetricKeyType, more = key && key.asymmetricKeyDetails;
var ec = { secp384r1: 'ES384', secp521r1: 'ES512' }[more && more.namedCurve] || 'ES256';
var alg = s.alg || (/^ed/.test(kind || '') ? 'EdDSA' : kind === 'ec' || /EC PRIVATE/.test(s.key) ? ec : 'RS256');
var bits = alg.slice(2);
function sign(text) {
  var data = Buffer.from(text);
  if (alg === 'EdDSA') return c.sign(null, data, s.key);
  var by = c.createSign('RSA-SHA' + bits); by.update(data);
  if (/^RS/.test(alg)) return by.sign(s.key);
  if (/^PS/.test(alg)) return by.sign({ key: s.key, padding: c.constants.RSA_PKCS1_PSS_PADDING, saltLength: bits / 8 });
  var size = { 256: 32, 384: 48, 512: 66 }[bits], made = by.sign({ key: s.key, dsaEncoding: 'ieee-p1363' });
  if (made.length === 2 * size) return made;
  // Before Node 13 it comes as two numbers in ASN.1.
  var at = made[1] & 0x80 ? 3 : 2, out = Buffer.alloc(2 * size);
  [size, 2 * size].forEach(function (end) {
    var part = made.slice(at + 2, at + 2 + made[at + 1]); at += 2 + part.length;
    if (part.length > size) part = part.slice(part.length - size);
    part.copy(out, end - part.length);
  });
  return out;
}
console.log(JSON.stringify(s.tokens.map(function (t) {
  var text = b64(JSON.stringify(Object.assign({}, t.header, { alg: alg }))) + '.' + b64(JSON.stringify(t.claims));
  return [text + '.' + b64(sign(text)), text + '.' + b64(sign(text + 'x'))];
})));
";

/// How a token for `finding` is made, when its trace says it (see [`jss_frontend::tokens`]): `None`
/// for a finding of another kind, `Some(None)` when what it takes is not in the repository.
pub fn forge(root: &Path, finding: &Finding) -> Option<Option<TokenForge>> {
    let has = |note: &str| finding.trace.iter().find(|step| step.note == note);
    let source = |step: &jss_core::TraceStep| {
        let file = step.file.as_deref().unwrap_or(&finding.file);
        let text = std::fs::read_to_string(root.join(file)).ok()?;
        let line = usize::try_from(step.line.checked_sub(1)?).ok()?;
        let start = text.split_inclusive('\n').take(line).map(str::len).sum();
        Some(text.get(start..)?.to_owned())
    };
    if let Some(key) = has(KEY_IN_CODE).or_else(|| has(KEY_IN_FILE)) {
        let alg = has(SIGNS).and_then(source).as_deref().and_then(algorithm);
        let pem = source(key).as_deref().and_then(key_text);
        return Some(pem.map(|pem| TokenForge::Key {
            pem: pem.trim().to_owned() + "\n",
            alg,
        }));
    }
    let mut ways = Vec::new();
    if has(UNSIGNED).is_some() {
        ways.push(TokenForge::Unsigned);
    }
    if has(PUBLIC_KEY).is_some()
        && let Some(step) = has(PUBLIC_KEY_TEXT)
        && let Some(text) = source(step)
    {
        let is_code = text.split_once("-----BEGIN ").is_some_and(|(before, _)| {
            before.trim_end().ends_with(['\'', '"', '`']) || before.contains('=')
        });
        // Signed with every byte of it, as the app reads it: with its last line end, or trimmed.
        let text = if is_code { key_text(&text) } else { Some(text) };
        if let Some(text) = text {
            let trimmed = text.trim().to_owned();
            if trimmed != text {
                ways.push(TokenForge::PublicKey(text));
            }
            ways.push(TokenForge::PublicKey(trimmed));
        }
    }
    if ways.is_empty() && has(PUBLIC_KEY).is_none() {
        return None;
    }
    Some((!ways.is_empty()).then_some(TokenForge::Any(ways)))
}

/// The first key in `source`, from a file of its own or from a literal of the code.
fn key_text(source: &str) -> Option<String> {
    let start = source.find("-----BEGIN ")?;
    let quote = source
        .get(..start)?
        .chars()
        .next_back()
        .filter(|c| matches!(c, '\'' | '"' | '`'));
    let rest = source.get(start..)?;
    let end = rest.find("-----END ")?;
    let label_end = rest.get(end + 9..)?.find("-----")? + end + 9 + 5;
    let Some(quote) = quote else {
        return rest.get(..label_end).map(str::to_owned);
    };
    let end = rest.get(label_end..)?.find(quote)? + label_end;
    let mut text = String::new();
    let mut inside = true;
    // `'-----BEGIN...\n' + 'MII...'`: what stands between the pieces is left out.
    let mut chars = rest.get(..end)?.chars();
    while let Some(c) = chars.next() {
        match c {
            c if c == quote => inside = !inside,
            '\\' if inside => match chars.next()? {
                'n' => text.push('\n'),
                'r' => text.push('\r'),
                '\n' => {}
                other => text.push(other),
            },
            c if inside => text.push(c),
            _ => {}
        }
    }
    Some(text)
}

/// The algorithm that a signing call names, in the first lines of `source`.
fn algorithm(source: &str) -> Option<String> {
    const NAMES: [&str; 10] = [
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA",
    ];
    let call: String = source.chars().take(600).collect();
    let mut found: Vec<(usize, &str)> = NAMES
        .iter()
        .filter_map(|name| Some((call.find(name)?, *name)))
        .collect();
    found.sort_unstable();
    found.first().map(|(_, name)| (*name).to_owned())
}

/// The app's own token in what its sign-in gave: header and claims.
pub fn own_token(session: &str) -> Option<(Value, Value)> {
    let token = extract_bearer_token(session)?;
    let mut parts = token.split('.').map(|part| {
        let bytes = super::payload::from_base64url(part)?;
        serde_json::from_slice::<Value>(&bytes).ok()
    });
    let (header, claims) = (parts.next()??, parts.next()??);
    (header.get("alg").is_some() && claims.is_object()).then_some((header, claims))
}

/// What to write into the tokens: what the app's `own` token says (once more for a user of the run's
/// own), then the claims that apps read, beside those that `source` signs and compares.
pub fn contents(own: Option<&Value>, source: &str, run: &str) -> Vec<Content> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let user = format!("jss{run}");
    let mut contents = Vec::new();
    if let Some(own) = own {
        let mut claims = own.clone();
        if let Some(object) = claims.as_object_mut() {
            object.insert("iat".to_owned(), json!(now));
            object.insert("exp".to_owned(), json!(now + 3600));
        }
        let mut renamed = claims.clone();
        let is_renamed = rename(&mut renamed, &user, 0);
        contents.push(Content {
            claims,
            user: String::new(),
        });
        if is_renamed {
            contents.push(Content {
                claims: renamed,
                user: user.clone(),
            });
        }
    }
    let mut roles = vec!["admin".to_owned()];
    roles.extend(compared_roles(source));
    roles.dedup();
    for role in roles {
        let who = json!({
            "sub": "1", "id": 1, "userId": 1, "_id": "1", "uid": 1,
            "username": user, "email": format!("{user}@example.com"), "name": user,
            "role": role, "isAdmin": true, "admin": true,
        });
        let mut claims = who.clone();
        if let Some(object) = claims.as_object_mut() {
            // `jwt.sign({ data: user })`, `jwt.sign({ user })`
            object.insert("data".to_owned(), who.clone());
            object.insert("user".to_owned(), who);
            for (name, value) in token_kinds(source).into_iter().next().unwrap_or_default() {
                let value = value.unwrap_or_else(|| json!(user));
                object.entry(name).or_insert(value);
            }
            object.insert("iat".to_owned(), json!(now));
            object.insert("exp".to_owned(), json!(now + 3600));
        }
        contents.push(Content {
            claims,
            user: user.clone(),
        });
    }
    contents
}

/// Puts the run's own user in the place of the one in `claims`. Its number stays: the records behind
/// it are there.
fn rename(claims: &mut Value, user: &str, depth: usize) -> bool {
    let Some(object) = claims.as_object_mut().filter(|_| depth < 4) else {
        return false;
    };
    let mut renamed = false;
    for (name, value) in object {
        let new = match name.as_str() {
            "email" | "mail" => format!("{user}@example.com"),
            "username" | "userName" | "name" | "login" => user.to_owned(),
            _ => {
                renamed |= rename(value, user, depth + 1);
                continue;
            }
        };
        if value.is_string() {
            *value = json!(new);
            renamed = true;
        }
    }
    renamed
}

/// The roles that `source` compares one with: `role === 'editor'`, `role === roles.editor`.
fn compared_roles(source: &str) -> Vec<String> {
    const MOST: usize = 3;
    let mut roles: Vec<String> = Vec::new();
    for (at, _) in source.match_indices("role ==") {
        let rest = source.get(at + 5..).unwrap_or_default();
        let value: String = rest
            .trim_start_matches(['=', ' ', '\'', '"'])
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            .collect();
        let role = value.rsplit('.').next().unwrap_or_default().to_owned();
        if !role.is_empty() && role != "admin" && !roles.contains(&role) && roles.len() < MOST {
            roles.push(role);
        }
    }
    roles
}

/// The tokens that need no key of a pair, for each of `contents`. A signature that `forge` takes from
/// a private key is made by [`SIGNER_JS`].
pub fn signed_here(
    forge: &TokenForge,
    header: &Value,
    contents: &[Content],
    run: &str,
) -> Vec<Token> {
    let (secret, how) = match forge {
        TokenForge::Secret(secret) => (Some(secret.as_str()), BY_SECRET),
        TokenForge::PublicKey(text) => (Some(text.as_str()), BY_PUBLIC_KEY),
        TokenForge::Unsigned => (None, BY_NOBODY),
        TokenForge::Key { .. } => return Vec::new(),
        TokenForge::Any(ways) => {
            let ways = ways.iter();
            return ways
                .flat_map(|way| signed_here(way, header, contents, run))
                .collect();
        }
        TokenForge::Ready(tokens) => return tokens.clone(),
    };
    contents
        .iter()
        .map(|content| Token {
            token: forge_token_with(header, &content.claims, secret),
            wrong: forge_token_with(header, &content.claims, Some(&format!("not-{run}"))),
            user: content.user.clone(),
            how,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_read_from_code_as_the_program_has_it() {
        let label = |end: &str| format!("-----{end} PRIVATE KEY-----");
        let (begin, end) = (label("BEGIN"), label("END"));
        let expected = format!("{begin}\nAB+/\nCD==\n{end}\n");
        for source in [
            format!("const KEY = '{begin}\\nAB+/\\nCD==\\n{end}\\n';"),
            format!("const KEY = `{begin}\nAB+/\nCD==\n{end}\n`;"),
            format!("const KEY = '{begin}\\n' +\n  'AB+/\\n' + 'CD==\\n{end}\\n';"),
        ] {
            assert_eq!(
                key_text(&source).as_deref(),
                Some(expected.as_str()),
                "{source}"
            );
        }
        assert_eq!(key_text(&expected).as_deref(), Some(expected.trim_end()));
    }

    #[test]
    fn a_token_says_what_the_app_s_own_says() {
        let own = json!({ "status": "ok", "exp": 1, "data": { "id": 7, "email": "a@b.c" } });
        let token = forge_token_with(&json!({ "typ": "JWT", "kid": "k1" }), &own, Some("s"));
        let (header, claims) = own_token(&format!("token={token}; a=b")).unwrap();
        assert_eq!((header["kid"].as_str(), &claims), (Some("k1"), &own));
        let source = "const token = jwt.sign({ id: user.id, type: 'access' }, KEY);\n\
                      if (claims.data.role === roles.editor) {}";
        let contents = contents(Some(&claims), source, "17");
        let told = |at: usize, path: &str| contents[at].claims.pointer(path).cloned();
        // The user of the sign-in, then one with a name of the run.
        assert_eq!(told(0, "/data/email"), Some(json!("a@b.c")));
        assert_ne!(told(0, "/exp"), Some(json!(1)));
        assert_eq!(told(1, "/data/email"), Some(json!("jss17@example.com")));
        assert_eq!(told(1, "/data/id"), Some(json!(7)));
        // Without one: the usual claims, what the app writes, and the roles that it asks for.
        assert_eq!(told(2, "/data/role"), Some(json!("admin")));
        assert_eq!(told(2, "/type"), Some(json!("access")));
        assert_eq!(told(3, "/data/role"), Some(json!("editor")));
        assert_eq!(contents.len(), 4);
    }

    #[test]
    fn the_algorithm_of_the_signing_call_is_the_one_to_sign_with() {
        let named = |source: &str| algorithm(source);
        assert_eq!(
            named("jwt.sign(user, KEY, { algorithm: 'ES384' })").as_deref(),
            Some("ES384")
        );
        assert_eq!(named("jwt.sign(user, KEY)"), None);
    }
}
