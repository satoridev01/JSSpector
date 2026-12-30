//! What the source says about the ways into an app besides its sign-up: where a new installation
//! makes its first account, which settings open a route and where the app reads them, what stands in
//! the tokens that it signs, and the accounts that come with it.
//!
//! Only read here. The sandbox tries them on the copy of the app that it started itself, never on
//! one that belongs to somebody.

use super::auth::{app_router_urls, for_each_project_file, route_path_literals};
use super::own_page::{around, in_a_name};
use serde_json::{Value, json};
use std::path::Path;

/// The text of the project's sources, for the questions below.
pub fn project_text(root: &Path) -> String {
    let mut text = String::new();
    for_each_project_file(root, |_, src| {
        text.push_str(src);
        text.push_str(FILE_END);
    });
    text
}

/// What stands between two sources in [`project_text`].
const FILE_END: &str = "\n;\n";

/// Whether the app asks in which mode it runs: then it may have a gate that is open in one of them.
pub fn tells_its_mode(root: &Path) -> bool {
    asks_for(root, &["NODE_ENV", ".get('env')", ".get(\"env\")"])
}

/// Whether the app asks where a request comes from: then it may have a route for its own computer only.
pub fn tells_its_callers(root: &Path) -> bool {
    const ADDRESSES: [&str; 6] = [
        "remoteAddress",
        "req.ip",
        "request.ip",
        "ctx.ip",
        "ipfilter",
        "getConnInfo",
    ];
    asks_for(root, &ADDRESSES)
}

fn asks_for(root: &Path, words: &[&str]) -> bool {
    let mut asks = false;
    for_each_project_file(root, |_, src| {
        asks |= words.iter().any(|word| src.contains(word));
    });
    asks
}

/// The routes on which a new installation makes its first account, or sets its password.
pub fn setup_endpoints(root: &Path, text: &str) -> Vec<String> {
    const MAX_ROUTES: usize = 5;
    let mut found: Vec<String> = Vec::new();
    let named = quoted_after(text, &["url:", "path:"]);
    for path in route_path_literals(text)
        .into_iter()
        .chain(named)
        .chain(app_router_urls(root))
    {
        if is_setup(&path) && !found.contains(&path) && found.len() < MAX_ROUTES {
            found.push(path);
        }
    }
    found
}

/// A route of a first start: its last word names one (`/api/auth/setup`, `/auth/owner`), or it is a
/// step of one (`/wizard/password`). Not the setup of a second factor, and not the installation of
/// something inside the app: only general words stand before it.
fn is_setup(path: &str) -> bool {
    const FIRST_START: [&str; 17] = [
        "setup",
        "install",
        "initialize",
        "init",
        "onboard",
        "onboarding",
        "bootstrap",
        "first-run",
        "owner",
        "setup-admin",
        "admin-setup",
        "create-admin",
        "init-admin",
        "initialize-admin",
        "register-admin",
        "first-admin",
        "first-user",
    ];
    const STEPS: [&str; 6] = ["admin", "password", "account", "user", "owner", "complete"];
    const GENERAL: [&str; 10] = [
        "api", "auth", "account", "accounts", "system", "server", "app", "admin", "user", "users",
    ];
    if !path.starts_with('/') || path.contains([':', '{', '*', '$', '[']) {
        return false;
    }
    let path = path.to_ascii_lowercase().replace('_', "-");
    if ["totp", "2fa", "mfa", "otp", "passkey", "webauthn"]
        .iter()
        .any(|word| path.contains(word))
    {
        return false;
    }
    let general = |segment: &&str| {
        GENERAL.contains(segment)
            || segment.strip_prefix('v').is_some_and(|version| {
                !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit())
            })
    };
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let Some((last, before)) = segments.split_last() else {
        return false;
    };
    let step_of_one = || {
        before.split_last().is_some_and(|(wizard, before)| {
            ["setup", "wizard", "onboarding", "install", "first-run"].contains(wizard)
                && before.iter().all(general)
        })
    };
    (FIRST_START.contains(last) && before.iter().all(general))
        || (STEPS.contains(last) && step_of_one())
}

/// The string literals that follow one of the `openings`, with nothing but spaces between.
fn quoted_after(text: &str, openings: &[&str]) -> Vec<String> {
    openings
        .iter()
        .flat_map(|opening| {
            text.match_indices(opening)
                .filter_map(|(at, _)| literal(text.get(at + opening.len()..)?.trim_start()))
        })
        .collect()
}

/// The string literal that `text` begins with.
pub(super) fn literal(text: &str) -> Option<String> {
    let quote = text.chars().next().filter(|c| "'\"`".contains(*c))?;
    let value = text.get(1..)?.split(quote).next()?;
    (value.len() <= 256 && !value.contains(['\n', '$', '\\'])).then(|| value.to_owned())
}

/// The words of other services: a setting with one of them opens nothing in this app.
const SERVICES: [&str; 94] = [
    "OPENAI",
    "ANTHROPIC",
    "CLAUDE",
    "GEMINI",
    "GROK",
    "MISTRAL",
    "COHERE",
    "HF",
    "HUGGINGFACE",
    "OPENROUTER",
    "TELEGRAM",
    "DISCORD",
    "SLACK",
    "TWILIO",
    "SENDGRID",
    "RESEND",
    "POSTMARK",
    "MAILGUN",
    "BREVO",
    "CLOUDFLARE",
    "CLOUDINARY",
    "VERCEL",
    "NETLIFY",
    "SENTRY",
    "DATADOG",
    "PAYPAL",
    "RAZORPAY",
    "SHOPIFY",
    "NOTION",
    "JIRA",
    "GITLAB",
    "GITHUB",
    "GH",
    "BITBUCKET",
    "SPOTIFY",
    "YOUTUBE",
    "TWITTER",
    "FACEBOOK",
    "META",
    "WHATSAPP",
    "MAPBOX",
    "MAPS",
    "ALGOLIA",
    "PINECONE",
    "QDRANT",
    "WEAVIATE",
    "SERPAPI",
    "TAVILY",
    "EXA",
    "JINA",
    "REPLICATE",
    "GROQ",
    "DEEPSEEK",
    "LLM",
    "ELEVENLABS",
    "DB",
    "DATABASE",
    "POSTGRES",
    "POSTGRESQL",
    "PG",
    "PGADMIN",
    "MYSQL",
    "MARIADB",
    "MONGO",
    "MONGODB",
    "REDIS",
    "RABBITMQ",
    "AMQP",
    "SMTP",
    "IMAP",
    "LDAP",
    "S3",
    "MINIO",
    "AWS",
    "GCP",
    "AZURE",
    "KEYCLOAK",
    "ELASTIC",
    "KAFKA",
    "NEO4J",
    "INFLUX",
    "GRAFANA",
    "FTP",
    "SSH",
    "SFTP",
    "VAULT",
    "SUPABASE",
    "FIREBASE",
    "OAUTH",
    "OIDC",
    "GOOGLE",
    "STRIPE",
    "CLERK",
    "VAPID",
];

/// The words of settings that only the tests and the developers of an app have. The gate that such a
/// value opens is shut on every installation that is in use.
const FOR_TESTS: [&str; 12] = [
    "TEST",
    "TESTS",
    "TESTING",
    "E2E",
    "CYPRESS",
    "PLAYWRIGHT",
    "MOCK",
    "FAKE",
    "BYPASS",
    "DEV",
    "DEVELOPMENT",
    "DEBUG",
];

fn words(name: &str) -> Vec<String> {
    name.split('_').map(str::to_ascii_uppercase).collect()
}

fn has_word(words: &[String], any: &[&str]) -> bool {
    words.iter().any(|word| any.contains(&word.as_str()))
}

/// The settings among `given` that the source reads and that are the app's own, with the values that
/// the source falls back to for those that are not given.
fn own_settings(given: &[(String, String)], text: &str) -> Vec<(String, String)> {
    let read = |name: &str| text.contains(name);
    let mut own: Vec<(String, String)> = given
        .iter()
        .filter(|(name, value)| !value.is_empty() && read(name))
        .cloned()
        .collect();
    for (name, value) in fallbacks(text) {
        if !own.iter().any(|(known, _)| *known == name) {
            own.push((name, value));
        }
    }
    own.retain(|(name, _)| {
        let words = words(name);
        // `EMAIL_PASSWORD` is that of a mailbox, `ADMIN_EMAIL` the address of an account.
        let mailbox = words
            .first()
            .is_some_and(|first| matches!(first.as_str(), "MAIL" | "EMAIL"))
            && words.len() > 1;
        !mailbox && !has_word(&words, &SERVICES) && !has_word(&words, &FOR_TESTS)
    });
    own
}

/// `process.env.NAME || 'value'`, `env.NAME ?? "value"`, `NAME = 'value'`: the value that a setting
/// has when nobody gives one.
fn fallbacks(text: &str) -> Vec<(String, String)> {
    const KINDS: [&str; 8] = [
        "SECRET", "TOKEN", "KEY", "PASSWORD", "PASS", "USER", "USERNAME", "EMAIL",
    ];
    let mut found: Vec<(String, String)> = Vec::new();
    let name_byte = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_';
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(byte) = bytes.get(at) {
        if !name_byte(*byte) {
            at += 1;
            continue;
        }
        let start = at;
        while bytes.get(at).is_some_and(|b| name_byte(*b)) {
            at += 1;
        }
        let name = text.get(start..at).unwrap_or_default();
        let inside = start > 0
            && bytes
                .get(start - 1)
                .is_some_and(|b| b.is_ascii_alphanumeric());
        if inside || name.len() < 3 || !has_word(&words(name), &KINDS) || found.len() >= 64 {
            continue;
        }
        let rest = text.get(at..).unwrap_or_default();
        let rest = rest
            .trim_start_matches(['\'', '"', ']', ')', '!'])
            .trim_start();
        let value = ["||", "??", "="]
            .iter()
            .find_map(|sign| rest.strip_prefix(sign))
            .filter(|value| !value.starts_with(['=', '>']))
            .and_then(|value| literal(value.trim_start()));
        if let Some(value) = value.filter(|value| !value.is_empty())
            && !found.iter().any(|(known, _)| known == name)
        {
            found.push((name.to_owned(), value));
        }
    }
    found
}

/// The settings that the app's gate needs and that nobody has given: those that the source reads in
/// front of a place where it refuses with one of `refusals`, there or under a name of its own, and
/// the name or the password that goes with one. An installation that is in use has them.
pub fn settings_of_the_gate(
    text: &str,
    refusals: &[String],
    given: &[(String, String)],
) -> Vec<String> {
    const MAX_SETTINGS: usize = 4;
    const OPENS: [&str; 14] = [
        "TOKEN", "TOKENS", "KEY", "KEYS", "PASSWORD", "PASSWD", "PASS", "PASSCODE", "SECRET",
        "AUTH", "USER", "USERNAME", "LOGIN", "EMAIL",
    ];
    // What such a setting says about the gate, and not what opens it.
    const ABOUT: [&str; 20] = [
        "ENABLED", "ENABLE", "DISABLED", "DISABLE", "REQUIRED", "REQUIRE", "SKIP", "ALLOW",
        "ALLOWED", "MODE", "PROVIDER", "URL", "HOST", "ISSUER", "DOMAIN", "TTL", "EXPIRES",
        "HEADER", "NAME", "HASH",
    ];
    let names = names_of_settings(text);
    let mut found: Vec<String> = Vec::new();
    let mut keep = |setting: &str| {
        if !found.iter().any(|known| known == setting) {
            found.push(setting.to_owned());
        }
    };
    // `Set APP_API_TOKEN before you expose this`.
    for word in refusals
        .iter()
        .flat_map(|said| said.split(|c| !in_a_name(c)))
    {
        if word.contains('_') && names.iter().any(|known| known.setting == word) {
            keep(word);
        }
    }
    for place in refusals.iter().flat_map(|refusal| around(text, refusal)) {
        let file = text
            .get(..place.at)
            .and_then(|before| before.rfind(FILE_END));
        let file = file.unwrap_or_default()..place.at + place.after.len();
        let nearest_first = place.before.rsplit(|c| !in_a_name(c));
        for word in nearest_first.chain(place.after.split(|c| !in_a_name(c))) {
            // A word like `token` is a name of its own in every file.
            let own_word = word.contains(|c: char| c == '_' || c.is_ascii_uppercase());
            names
                .iter()
                .filter(|known| known.name == word && (own_word || file.contains(&known.at)))
                .for_each(|known| keep(&known.setting));
        }
    }
    for name in found.clone() {
        let partners = partners_of(&name);
        let read = partners
            .into_iter()
            .filter(|partner| names.iter().any(|known| known.setting == *partner));
        for partner in read {
            if !found.contains(&partner) {
                found.push(partner);
            }
        }
    }
    // One with a value of its own in the source is not missed.
    let known = fallbacks(text);
    found.retain(|name| {
        let words = words(name);
        has_word(&words, &OPENS)
            && !has_word(&words, &ABOUT)
            && !has_word(&words, &SERVICES)
            && !has_word(&words, &FOR_TESTS)
            && known.iter().all(|(setting, _)| setting != name)
            && !given
                .iter()
                .any(|(known, value)| known == name && !value.is_empty())
    });
    found.truncate(MAX_SETTINGS);
    found
}

/// What an app printed at its start for whoever runs it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Printed {
    /// The path and the query of links with a token in them.
    pub links: Vec<String>,
    /// The tokens, codes and passwords, those of the links too.
    pub values: Vec<String>,
}

/// The links with a token, and the tokens, codes and passwords, that a log shows to whoever runs the
/// app; the last ones first, for an app that was started more than once.
pub fn printed_ways(log: &str) -> Printed {
    const MOST: usize = 4;
    const NAMES: [&str; 9] = [
        "token", "key", "secret", "password", "passcode", "code", "pin", "auth", "access",
    ];
    let value_of = |text: &str| -> Option<String> {
        let text = text.trim_start_matches([' ', '\t', '"', '\'', '`', '*']);
        let value: String = text
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || "-_.~+/=%".contains(*c))
            .collect();
        let value = value.trim_end_matches('.').to_owned();
        // `API key: missing` says a word, and no key.
        let made_up = value.bytes().any(|b| b.is_ascii_digit())
            || value.bytes().any(|b| b.is_ascii_uppercase())
                && value.bytes().any(|b| b.is_ascii_lowercase())
                && value.len() > 11;
        ((6..=256).contains(&value.len()) && made_up).then_some(value)
    };
    let names_one = |name: &str| {
        let name = name.to_ascii_lowercase();
        NAMES.iter().any(|known| name.contains(known))
            || matches!(name.as_str(), "t" | "k" | "session")
    };
    let mut printed = Printed::default();
    let keep = |list: &mut Vec<String>, value: String| {
        if list.len() < MOST && !list.contains(&value) {
            list.push(value);
        }
    };
    let clean = without_colours(log);
    let lines: Vec<&str> = clean.lines().collect();
    for (at, line) in lines.iter().enumerate().rev() {
        for start in ["http://", "https://"] {
            for (at, _) in line.match_indices(start) {
                let address = line.get(at + start.len()..).unwrap_or_default();
                let address = address
                    .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>'))
                    .next()
                    .unwrap_or_default();
                let Some((_, path)) = address.split_once('/') else {
                    continue;
                };
                let given = path.split(['?', '#', '&']).skip(1);
                let value = given
                    .filter_map(|pair| pair.split_once('='))
                    .find(|(name, _)| names_one(name))
                    .and_then(|(_, value)| value_of(value));
                if let Some(value) = value {
                    let link = path.split('#').next().unwrap_or_default();
                    if link.contains('?') {
                        keep(&mut printed.links, format!("/{link}"));
                    }
                    keep(&mut printed.values, value);
                }
            }
        }
        // `Setup token: abc123`, `Password = abc123`, or the value on a line of its own below.
        let lower = line.to_ascii_lowercase();
        for name in NAMES
            .iter()
            .filter(|name| **name != "access" && **name != "auth")
        {
            let Some(found) = lower.rfind(name) else {
                continue;
            };
            let rest = line.get(found + name.len()..).unwrap_or_default();
            let rest = rest.trim_start_matches(['"', '\'', '`', ' ', ')']);
            let said = [":", "=", "is ", "->", "→"]
                .iter()
                .find_map(|sign| rest.strip_prefix(sign));
            let Some(said) = said else {
                continue;
            };
            let value = if said.trim().is_empty() {
                lines.get(at + 1).and_then(|next| value_of(next.trim()))
            } else {
                value_of(said)
            };
            if let Some(value) = value {
                keep(&mut printed.values, value);
            }
        }
    }
    printed
}

/// The text without the signs that colour it in a terminal.
fn without_colours(text: &str) -> String {
    let mut clean = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('\u{1b}') {
        clean.push_str(before);
        let sign = after.strip_prefix('[').unwrap_or(after);
        let end = sign.find(|c: char| c.is_ascii_alphabetic());
        rest = end.and_then(|end| sign.get(end + 1..)).unwrap_or_default();
    }
    clean.push_str(rest);
    clean
}

/// The settings that make up an account with this one: `ADMIN_USER` and `ADMIN_EMAIL` for
/// `ADMIN_PASSWORD`, and the other way round.
pub fn partners_of(name: &str) -> Vec<String> {
    const PASSWORDS: [&str; 4] = ["PASSWORD", "PASSWD", "PASS", "PWD"];
    const NAMES: [&str; 4] = ["USERNAME", "USER", "LOGIN", "EMAIL"];
    let stem = |endings: &[&str]| {
        let stem = endings.iter().find_map(|end| name.strip_suffix(end));
        stem.filter(|stem| stem.is_empty() || stem.ends_with('_'))
            .map(str::to_owned)
    };
    let (stem, others) = match (stem(&PASSWORDS), stem(&NAMES)) {
        (Some(stem), _) => (stem, NAMES),
        (None, Some(stem)) => (stem, PASSWORDS),
        (None, None) => return Vec::new(),
    };
    others
        .iter()
        .map(|other| format!("{stem}{other}"))
        .collect()
}

/// A name that the source has for a setting, and where it is made.
struct Named {
    name: String,
    setting: String,
    at: usize,
}

/// Every name that the source has for a setting: its own, and that of the constant or the member
/// that it is read into (`const adminKey = process.env.ADMIN_KEY`, `key: env.API_KEY`).
fn names_of_settings(text: &str) -> Vec<Named> {
    let mut names: Vec<Named> = Vec::new();
    let mut start = 0;
    for line in text.split_inclusive('\n') {
        let begin = start;
        start += line.len();
        if line.len() > 1_000 || names.len() > 4_000 {
            continue;
        }
        let mut keep = |name: &str, setting: &str| {
            names.push(Named {
                name: name.to_owned(),
                setting: setting.to_owned(),
                at: begin,
            });
        };
        for (at, _) in line.match_indices("env") {
            let rest = line.get(at + 3..).unwrap_or_default();
            let rest = rest.strip_prefix('?').unwrap_or(rest);
            let rest = rest
                .strip_prefix(".get(")
                .or_else(|| rest.strip_prefix('.'))
                .or_else(|| rest.strip_prefix('['))
                .map(|rest| rest.trim_start_matches(['\'', '"', '`']));
            let setting: String = rest
                .unwrap_or_default()
                .chars()
                .take_while(|c| in_a_name(*c))
                .collect();
            let shaped = setting.len() > 2
                && setting
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
            if !shaped {
                continue;
            }
            keep(&setting, &setting);
            let before = line.get(..at).unwrap_or_default();
            let Some(sign) = before.rfind(['=', ':']) else {
                continue;
            };
            let (own, tail) = before.split_at(sign);
            // `a === process.env.X` and `x ? a : process.env.X` give it no name.
            let compares = own.ends_with(['=', '!', '<', '>']) || own.contains('?');
            let direct = tail.chars().skip(1).all(|c| !matches!(c, ',' | ';' | '{'));
            // `const key: string = …`
            let own = own.split_once(':').map_or(own, |(own, _)| own).trim_end();
            let name = own.rsplit(|c| !in_a_name(c)).next().unwrap_or_default();
            if !compares && direct && name.len() > 2 {
                keep(name, &setting);
            }
        }
    }
    names
}

/// The settings whose value a request can carry to open a route (`API_KEY`, `ADMIN_TOKEN`,
/// `DASHBOARD_PASSWORD`), the likeliest first and each value once.
pub fn access_values(given: &[(String, String)], text: &str) -> Vec<String> {
    const MAX_VALUES: usize = 4;
    let rank = |name: &str| -> Option<usize> {
        let words = words(name);
        // What signs or encrypts is not sent by anybody.
        if has_word(
            &words,
            &[
                "JWT",
                "SESSION",
                "COOKIE",
                "ENCRYPTION",
                "SIGNING",
                "REFRESH",
                "CSRF",
                "PUBLIC",
                "HASH",
                "SALT",
                "PRIVATE",
                "SITE",
            ],
        ) {
            return None;
        }
        let upper = name.to_ascii_uppercase();
        let ends = |endings: &[&str]| endings.iter().any(|ending| upper.ends_with(ending));
        if ends(&[
            "AUTH_TOKEN",
            "API_TOKEN",
            "ACCESS_TOKEN",
            "API_KEY",
            "APIKEY",
        ]) || ends(&["ADMIN_TOKEN", "ADMIN_KEY", "ACCESS_KEY", "BEARER_TOKEN"])
        {
            Some(0)
        } else if has_word(&words, &["TOKEN", "TOKENS", "KEY", "KEYS"]) {
            Some(1)
        } else if has_word(&words, &["PASSWORD", "PASSWD", "PASS", "PASSCODE", "PIN"]) {
            Some(2)
        } else if has_word(&words, &["SECRET", "AUTH"]) {
            Some(3)
        } else {
            None
        }
    };
    let mut ranked: Vec<(usize, String)> = own_settings(given, text)
        .into_iter()
        .filter_map(|(name, value)| Some((rank(&name)?, value)))
        .filter(|(_, value)| value.len() >= 3 && value.bytes().all(|b| (b' '..127).contains(&b)))
        .collect();
    ranked.sort_by_key(|(rank, _)| *rank);
    let mut values: Vec<String> = Vec::new();
    for (_, value) in ranked {
        if !values.contains(&value) && values.len() < MAX_VALUES {
            values.push(value);
        }
    }
    values
}

/// The secrets that this app signs its tokens with, the likeliest first and each once.
pub fn signing_secrets(given: &[(String, String)], text: &str) -> Vec<String> {
    const MAX_SECRETS: usize = 3;
    let rank = |name: &str| -> Option<usize> {
        let words = words(name);
        let other = has_word(
            &words,
            &[
                "REFRESH",
                "RESET",
                "VERIFY",
                "VERIFICATION",
                "INVITE",
                "PUBLIC",
                "ENCRYPTION",
                "COOKIE",
                "CSRF",
                "WEBHOOK",
                "PASSWORD",
                "PASS",
                "USER",
                "USERNAME",
                "EMAIL",
            ],
        );
        if other {
            None
        } else if has_word(&words, &["JWT"]) {
            Some(0)
        } else if has_word(&words, &["SECRET", "SIGNING"]) {
            Some(1 + usize::from(!has_word(&words, &["AUTH", "TOKEN", "ACCESS", "APP"])))
        } else {
            None
        }
    };
    let mut ranked: Vec<(usize, String)> = own_settings(given, text)
        .into_iter()
        .filter_map(|(name, value)| Some((rank(&name)?, value)))
        .collect();
    ranked.sort_by_key(|(rank, _)| *rank);
    let mut secrets: Vec<String> = Vec::new();
    for (_, value) in ranked {
        if value.len() >= 4 && !secrets.contains(&value) && secrets.len() < MAX_SECRETS {
            secrets.push(value);
        }
    }
    secrets
}

/// Where the app reads what opens a route: names of request headers other than `Authorization`,
/// of cookies and of query parameters.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Carriers {
    pub headers: Vec<String>,
    pub cookies: Vec<String>,
    pub query: Vec<String>,
}

pub fn carriers(text: &str) -> Carriers {
    let mut carriers = Carriers::default();
    let holds = |name: &str| {
        let lower = name.to_ascii_lowercase();
        ["token", "key", "secret", "auth", "pass", "access"]
            .iter()
            .any(|word| lower.contains(word))
            && ![
                "csrf",
                "xsrf",
                "idempotency",
                "sec-",
                "captcha",
                "refresh",
                "access-control",
            ]
            .iter()
            .any(|word| lower.contains(word))
    };
    let keep = |list: &mut Vec<String>, name: String, most: usize| {
        let known = list.iter().any(|known| known.eq_ignore_ascii_case(&name));
        if !known && list.len() < most {
            list.push(name);
        }
    };
    for name in names_after(
        text,
        &["headers[", ".header(", "headers.get(", "req.get("],
        &["headers."],
    ) {
        let plain = matches!(
            name.to_ascii_lowercase().as_str(),
            "authorization" | "authority" | "proxy-authorization" | "www-authenticate"
        );
        if holds(&name) && !plain {
            keep(&mut carriers.headers, name.to_ascii_lowercase(), 6);
        }
    }
    for name in names_after(
        text,
        &["cookies[", "cookies.get(", "cookies().get(", "getCookie(c,"],
        &["cookies."],
    ) {
        let lower = name.to_ascii_lowercase();
        let session = holds(&name) || lower.contains("session") || lower.contains("sid");
        if session && !matches!(lower.as_str(), "get" | "set" | "getall") {
            keep(&mut carriers.cookies, name, 4);
        }
    }
    for name in names_after(
        text,
        &["query[", "searchParams.get(", "query("],
        &["query."],
    ) {
        if matches!(
            name.to_ascii_lowercase().replace(['-', '_'], "").as_str(),
            "token" | "key" | "apikey" | "accesstoken" | "authtoken" | "auth" | "secret"
        ) {
            keep(&mut carriers.query, name, 2);
        }
    }
    carriers
}

/// The names that follow one of the openings: in quotes after `quoted`, as they stand after `plain`.
pub(super) fn names_after(text: &str, quoted: &[&str], plain: &[&str]) -> Vec<String> {
    let shaped = |name: &str| {
        !name.is_empty()
            && name.len() <= 48
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    let mut names: Vec<String> = quoted_after(text, quoted);
    for opening in plain {
        for (at, _) in text.match_indices(opening) {
            let rest = text.get(at + opening.len()..).unwrap_or_default();
            names.push(
                rest.chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect(),
            );
        }
    }
    names.retain(|name| shaped(name));
    names
}

/// What stands in one kind of token that the app signs: each claim, with its value where the source
/// writes a fixed one.
pub type Claims = Vec<(String, Option<Value>)>;

/// The kinds of token that the app signs for a user, those of a refresh or of a mailed link last,
/// with the claims that its checks read besides. One general kind when the source shows none.
pub fn token_kinds(text: &str) -> Vec<Claims> {
    const MAX_KINDS: usize = 2;
    // For each of them the source before it is searched: a file that is full of them has no end.
    const MAX_CALLS: usize = 200;
    let mut kinds: Vec<(bool, Claims)> = Vec::new();
    for opening in [".sign(", "SignJWT(", " sign("] {
        for (at, _) in text.match_indices(opening).take(MAX_CALLS) {
            let call = text.get(at + opening.len()..).unwrap_or_default();
            let Some(claims) = claims_of(text, at, call) else {
                continue;
            };
            // The secret and the options, as far as one statement goes.
            let end = call.find(';').unwrap_or(call.len()).min(600);
            let rest = call.get(..end).unwrap_or(call).to_ascii_lowercase();
            let later = ["refresh", "reset", "verif", "invite", "confirm"]
                .iter()
                .any(|word| rest.contains(word));
            if !claims.is_empty() && !kinds.iter().any(|(_, known)| *known == claims) {
                kinds.push((later, claims));
            }
        }
    }
    kinds.sort_by_key(|(later, _)| *later);
    let mut kinds: Vec<Claims> = kinds
        .into_iter()
        .map(|(_, claims)| claims)
        .take(MAX_KINDS)
        .collect();
    if kinds.is_empty() {
        let general = ["id", "userId", "sub", "email", "username", "role"];
        kinds.push(general.map(|name| (name.to_owned(), None)).to_vec());
    }
    let read = names_after(text, &[], &["decoded.", "payload.", "claims."]);
    for claims in &mut kinds {
        for name in &read {
            let known = claims.iter().any(|(known, _)| known == name);
            if !known && claims.len() < 16 && is_identity(name) {
                claims.push((name.clone(), None));
            }
        }
    }
    kinds
}

/// A claim that says who somebody is, or which kind of token it is.
fn is_identity(name: &str) -> bool {
    matches!(
        name,
        "id" | "_id"
            | "userId"
            | "user_id"
            | "uid"
            | "sub"
            | "email"
            | "username"
            | "name"
            | "role"
            | "type"
            | "tokenType"
            | "tokenVersion"
    )
}

/// The claims that a signing call is given: the object in its first argument, or the one that its
/// first argument was set to before; with a fixed issuer and audience.
fn claims_of(text: &str, at: usize, call: &str) -> Option<Claims> {
    let first = call.trim_start();
    let object = if first.starts_with('{') {
        first
    } else {
        let name: String = first
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            return None;
        }
        let before = text.get(..at)?;
        let set = before.rfind(&format!("{name} = {{"))?;
        text.get(set + name.len() + 3..)?
    };
    let (members, after) = braced(object)?;
    let mut claims: Claims = Vec::new();
    for member in members {
        let member = member.trim();
        let (name, value) = member
            .split_once(':')
            .map_or((member, None), |(name, value)| (name, Some(value.trim())));
        let name = name.trim().trim_matches(['\'', '"']);
        let plain = !name.is_empty()
            && name.len() <= 40
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if plain && claims.len() < 16 && !matches!(name, "iat" | "exp" | "nbf") {
            claims.push((name.to_owned(), value.and_then(fixed)));
        }
    }
    let statement = after.split(';').next().unwrap_or(after);
    let statement = statement.get(..400).unwrap_or(statement);
    for (claim, openings) in [
        ("iss", ["issuer:", "setIssuer("]),
        ("aud", ["audience:", "setAudience("]),
    ] {
        if let Some(value) = quoted_after(statement, &openings).into_iter().next() {
            claims.push((claim.to_owned(), Some(json!(value))));
        }
    }
    Some(claims)
}

/// A value that the source writes out.
fn fixed(value: &str) -> Option<Value> {
    match value {
        "true" => Some(json!(true)),
        "false" => Some(json!(false)),
        _ => match value.parse::<i64>() {
            Ok(number) => Some(json!(number)),
            Err(_) => literal(value)
                .filter(|text| value.len() == text.len() + 2)
                .map(Value::String),
        },
    }
}

/// The members of the object literal that `text` begins with, and what follows it. Spread members
/// are left out.
fn braced(text: &str) -> Option<(Vec<String>, &str)> {
    const MAX_LENGTH: usize = 2_000;
    let mut members = Vec::new();
    let mut member = String::new();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    for (at, c) in text.char_indices() {
        if at > MAX_LENGTH {
            return None;
        }
        if let Some(open) = quote {
            member.push(c);
            if c == open {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => quote = Some(c),
            '{' | '(' | '[' => {
                depth += 1;
                if depth == 1 {
                    continue;
                }
            }
            '}' | ')' | ']' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    members.push(member);
                    members.retain(|member| {
                        let member = member.trim();
                        !member.is_empty() && !member.starts_with("...")
                    });
                    return Some((members, text.get(at + 1..)?));
                }
            }
            ',' if depth == 1 => {
                members.push(std::mem::take(&mut member));
                continue;
            }
            _ => {}
        }
        member.push(c);
    }
    None
}

/// The claims with values: the fixed ones as they are, the others by their names, for an ordinary
/// user with the record id `id` and the role `role`.
pub fn claim_values(claims: &Claims, id: &Value, role: &str, now: u64) -> Value {
    let mut object = serde_json::Map::new();
    for (name, value) in claims {
        let lower = name.to_ascii_lowercase().replace('_', "");
        let value = value.clone().unwrap_or_else(|| {
            if lower.contains("email") {
                json!("jssvisitor@example.com")
            } else if lower.contains("role") {
                if lower.ends_with('s') {
                    json!([role])
                } else {
                    json!(role)
                }
            } else if lower == "isadmin" || lower == "admin" {
                json!(false)
            } else if lower.starts_with("is") || lower.contains("verified") || lower == "active" {
                json!(true)
            } else if lower.contains("version") {
                json!(0)
            } else if lower == "id" || lower == "sub" || lower.ends_with("id") {
                id.clone()
            } else if lower.contains("type") {
                json!("access")
            } else if lower.contains("permission") || lower.contains("scope") {
                json!([])
            } else {
                json!("jssvisitor")
            }
        });
        object.insert(name.clone(), value);
    }
    object.insert("iat".to_owned(), json!(now));
    object.insert("exp".to_owned(), json!(now + 3_600));
    Value::Object(object)
}

/// The record ids that an app of this kind has, the likeliest first.
pub fn record_ids(text: &str) -> Vec<Value> {
    let object = json!("507f1f77bcf86cd799439011");
    let uuid = json!("3f2b8c1e-5d4a-4e6f-9a7b-1c2d3e4f5a6b");
    let has = |words: &[&str]| words.iter().any(|word| text.contains(word));
    if has(&["mongoose", "ObjectId"]) {
        vec![object]
    } else if has(&["uuid", "randomUUID", "cuid"]) {
        vec![uuid, json!(1)]
    } else {
        vec![json!(1), json!("1")]
    }
}

/// The roles that ordinary users of this app have, from the lines of its source about roles: never
/// one that runs the app. The usual names first, then the others that it writes out most.
pub fn ordinary_roles(text: &str) -> Vec<String> {
    const MAX_ROLES: usize = 3;
    const USUAL: [&str; 8] = [
        "user", "member", "customer", "viewer", "student", "employee", "staff", "guest",
    ];
    let mut counted: Vec<(String, usize)> = Vec::new();
    for line in text.lines().filter(|line| line.len() <= 400) {
        for word in roles_on(line) {
            let lower = word.to_ascii_lowercase();
            let runs_it = [
                "admin", "owner", "root", "super", "system", "role", "manage",
            ]
            .iter()
            .any(|name| lower.contains(name));
            let named = (3..=20).contains(&word.len())
                && word.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_');
            if !named || runs_it {
                continue;
            }
            match counted.iter_mut().find(|(known, _)| *known == word) {
                Some((_, count)) => *count += 1,
                None => counted.push((word, 1)),
            }
        }
    }
    counted.sort_by_key(|(role, count)| {
        let lower = role.to_ascii_lowercase();
        let usual = USUAL.iter().position(|usual| *usual == lower);
        (usual.unwrap_or(USUAL.len()), usize::MAX - count)
    });
    let mut roles: Vec<String> = counted.into_iter().map(|(role, _)| role).collect();
    roles.truncate(MAX_ROLES);
    if roles.is_empty() {
        roles.push("user".to_owned());
    }
    roles
}

/// The literals that a line writes right after the word `role`: `role === 'editor'`,
/// `requireRole('a', 'b')`, `role: { type: String, enum: ['a', 'b'] }`.
fn roles_on(line: &str) -> Vec<String> {
    let lower = line.to_ascii_lowercase();
    let mut roles = Vec::new();
    for (at, word) in lower.match_indices("role") {
        let mut rest = line.get(at + word.len()..).unwrap_or_default();
        let Some(start) = rest.find(['\'', '"']) else {
            continue;
        };
        let between = rest.get(..start).unwrap_or_default();
        let direct = !between.contains([',', ';']) || between.contains("enum");
        if start > 40 || !direct || between.contains("role") {
            continue;
        }
        rest = rest.get(start..).unwrap_or_default();
        while let Some(role) = literal(rest) {
            rest = rest.get(role.len() + 2..).unwrap_or_default();
            roles.push(role);
            rest = rest
                .trim_start_matches([',', '|', ' '])
                .trim_start_matches("role ===");
        }
    }
    roles
}

/// The names of the MongoDB databases that the app opens: `client.db('shop')`, `dbName: 'shop'`, and
/// the settings for them.
pub fn database_names(given: &[(String, String)], text: &str) -> Vec<String> {
    let mut names = quoted_after(text, &["dbName:"]);
    // `.db('shop')` as well as `.db(process.env.DB_NAME || 'shop')`.
    for (at, _) in text.match_indices(".db(") {
        let rest = text.get(at..).unwrap_or_default();
        let argument = rest.split([')', '\n']).next().unwrap_or_default();
        let quote = argument.find(['\'', '"']);
        names.extend(quote.and_then(|quote| literal(argument.get(quote..)?)));
    }
    names.extend(
        given
            .iter()
            .filter(|(name, _)| {
                text.contains(name.as_str())
                    && [
                        "DB_NAME",
                        "DATABASE_NAME",
                        "MONGO_DB",
                        "MONGODB_DB",
                        "DBNAME",
                    ]
                    .iter()
                    .any(|ending| name.ends_with(ending))
            })
            .map(|(_, value)| value.clone()),
    );
    names.retain(|name| {
        (1..=60).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            && !matches!(name.as_str(), "admin" | "local" | "config")
    });
    names.truncate(4);
    names
}

/// The names of the boxes that a sign-up has for the app's terms, from the sources that read a
/// password.
pub fn consent_fields(root: &Path) -> Vec<String> {
    const MAX_FIELDS: usize = 4;
    let mut fields: Vec<String> = Vec::new();
    for_each_project_file(root, |_, src| {
        if !src.contains("password") {
            return;
        }
        for word in src.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            let lower = word.to_ascii_lowercase();
            let about_terms = ["terms", "privacy", "policy", "tos", "gdpr"]
                .iter()
                .any(|about| lower.contains(about));
            let given = ["accept", "agree", "consent"]
                .iter()
                .any(|given| lower.starts_with(given) || lower.ends_with(&format!("{given}ed")));
            let field = word.starts_with(|c: char| c.is_ascii_lowercase())
                && word.len() <= 32
                && about_terms
                && given;
            if field && fields.len() < MAX_FIELDS && !fields.iter().any(|known| known == word) {
                fields.push(word.to_owned());
            }
        }
    });
    if fields.is_empty() {
        fields = ["acceptTerms", "agreeToTerms", "termsAccepted", "terms"]
            .map(str::to_owned)
            .to_vec();
    }
    fields
}

/// An account that comes with the app: from its settings, its seed data or its README.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownAccount {
    pub name: String,
    pub email: String,
    pub password: String,
}

/// The accounts that come with the app, those of its settings first.
pub fn known_accounts(given: &[(String, String)], root: &Path, text: &str) -> Vec<KnownAccount> {
    const MAX_ACCOUNTS: usize = 5;
    let mut found = accounts_of_settings(&own_settings(given, text));
    for_each_project_file(root, |path, src| {
        let path = path.to_ascii_lowercase();
        let test = ["test", "spec", "e2e", "cypress", "mock"]
            .iter()
            .any(|word| path.contains(word));
        let brings = [
            "seed",
            "admin",
            "default",
            "bootstrap",
            "init",
            "populat",
            "setup",
            "demo",
            "server",
            "index",
            "app",
            "database",
            "db",
            "migrat",
            "user",
        ]
        .iter()
        .any(|word| path.contains(word));
        if !test && brings {
            found.extend(accounts_in(src));
        }
    });
    for readme in ["README.md", "readme.md", "Readme.md", "README"] {
        if let Ok(readme) = std::fs::read_to_string(root.join(readme)) {
            for line in readme.lines().take(4_000).filter(|line| line.len() < 600) {
                found.extend(credentials_on(line).map(account));
            }
        }
    }
    let mut accounts: Vec<KnownAccount> = Vec::new();
    for account in found {
        if !accounts.contains(&account) && accounts.len() < MAX_ACCOUNTS {
            accounts.push(account);
        }
    }
    accounts
}

/// The account of a name, which may be an address, and a password.
fn account((name, password): (String, String)) -> KnownAccount {
    let email = if name.contains('@') {
        name.clone()
    } else {
        format!("{name}@example.com")
    };
    KnownAccount {
        name,
        email,
        password,
    }
}

/// `ADMIN_EMAIL` and `ADMIN_PASSWORD`: the first account of an app, or its only password.
fn accounts_of_settings(settings: &[(String, String)]) -> Vec<KnownAccount> {
    const OWNERS: [&str; 20] = [
        "ADMIN",
        "SUPERUSER",
        "SUPERADMIN",
        "ROOT",
        "OWNER",
        "DEFAULT",
        "INITIAL",
        "SEED",
        "DEMO",
        "FIRST",
        "LOGIN",
        "AUTH",
        "DASHBOARD",
        "UI",
        "WEB",
        "PANEL",
        "ACCESS",
        "MASTER",
        "APP",
        "BASIC",
    ];
    let value = |name: &str| {
        settings
            .iter()
            .find(|(known, _)| known == name)
            .map(|(_, value)| value.clone())
    };
    let mut accounts = Vec::new();
    for (name, password) in settings {
        let Some((stem, _)) = ["PASSWORD", "PASSWD", "PASS", "PWD"]
            .iter()
            .find_map(|ending| name.strip_suffix(ending).map(|stem| (stem, ending)))
        else {
            continue;
        };
        if !stem.is_empty() && !has_word(&words(stem), &OWNERS) {
            continue;
        }
        let user = |endings: &[&str]| {
            endings
                .iter()
                .find_map(|ending| value(&format!("{stem}{ending}")))
        };
        let email = user(&["EMAIL", "MAIL"]).or_else(|| value("EMAIL"));
        let name = user(&["USERNAME", "USER", "LOGIN", "NAME"]).or_else(|| value("USERNAME"));
        let fallback = || "admin".to_owned();
        accounts.push(KnownAccount {
            email: email
                .clone()
                .or_else(|| name.clone())
                .unwrap_or_else(fallback),
            name: name.or(email).unwrap_or_else(fallback),
            password: password.clone(),
        });
    }
    accounts
}

/// The accounts that a source writes out: a password and, within a few lines, the name or address
/// that goes with it.
fn accounts_in(src: &str) -> Vec<KnownAccount> {
    const NEAR: usize = 8;
    let lines: Vec<&str> = src.lines().collect();
    let password_on = |line: &str| {
        let lower = line.to_ascii_lowercase();
        let named = [
            "password:",
            "password =",
            "password\":",
            "pass:",
            "hash(",
            "hashsync(",
        ]
        .iter()
        .find_map(|opening| Some((lower.find(opening)?, opening.len())));
        let (at, length) = named?;
        let rest = line.get(at + length..)?;
        // `await bcrypt.hash('x', 10)`, `process.env.ADMIN_PASSWORD || 'x'` as well as `'x'`.
        let start = rest.find(['\'', '"'])?;
        let between = rest.get(..start)?;
        let direct = between.trim().is_empty()
            || between.contains("hash")
            || between.trim_end().ends_with("||")
            || between.trim_end().ends_with("??");
        literal(rest.get(start..)?).filter(|value| direct && is_password(value))
    };
    let name_on = |line: &str, names: &[&str]| {
        let lower = line.to_ascii_lowercase();
        let at = names.iter().find_map(|name| {
            let at = lower.find(name)?;
            Some(at + name.len())
        })?;
        let rest = line.get(at..)?;
        let value = literal(rest.get(rest.find(['\'', '"'])?..)?)?;
        let plain = (2..=80).contains(&value.len()) && !value.contains([' ', '<', '/', '{']);
        plain.then_some(value)
    };
    let mut accounts: Vec<KnownAccount> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let Some(password) = password_on(line) else {
            continue;
        };
        // The nearest line first, the one itself included.
        let near = |names: &[&str], fits: &dyn Fn(&str) -> bool| {
            (0..=NEAR)
                .flat_map(|distance| {
                    [index.checked_sub(distance), index.checked_add(distance)]
                        .into_iter()
                        .flatten()
                })
                .filter_map(|at| lines.get(at))
                .filter_map(|line| name_on(line, names))
                .find(|value| fits(value) && *value != password)
        };
        let email = near(&["email"], &|value| value.contains('@'));
        let name = near(&["username", "login:", "user:"], &|value| {
            value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
        });
        if email.is_none() && name.is_none() {
            continue;
        }
        let known = KnownAccount {
            email: email.clone().or_else(|| name.clone()).unwrap_or_default(),
            name: name.or(email).unwrap_or_default(),
            password,
        };
        if !accounts.contains(&known) && accounts.len() < 4 {
            accounts.push(known);
        }
    }
    accounts
}

fn is_password(value: &str) -> bool {
    (4..=64).contains(&value.len())
        && !value.contains([' ', '<', '{'])
        && value.bytes().all(|b| b.is_ascii_graphic())
        && !matches!(
            value,
            "string" | "String" | "text" | "password_hash" | "utf8"
        )
}

/// The name and the password that a line of a README gives, in the two forms these are written in:
/// `admin / secret` (or `admin:secret`), and "username `admin` … password `secret`".
fn credentials_on(line: &str) -> impl Iterator<Item = (String, String)> {
    let lower = line.to_ascii_lowercase();
    let clean = |token: &str| -> Option<String> {
        let token = token.trim_matches(|c: char| "`'\"*,;.()[]|".contains(c));
        (token.len() <= 64 && is_password(token) && !token.contains("://"))
            .then(|| token.to_owned())
    };
    let value_after = |word: &str| -> Option<String> {
        let rest = line.get(lower.find(word)? + word.len()..)?;
        let rest = rest.trim_start_matches(|c: char| c.is_whitespace() || ":=*`|".contains(c));
        let rest = rest.strip_prefix("is ").unwrap_or(rest);
        rest.split_whitespace().next().and_then(clean)
    };
    let mut pairs: Vec<(String, String)> = Vec::new();
    let about_login = [
        "login",
        "log in",
        "sign in",
        "username",
        "credential",
        "password",
        "default",
    ]
    .iter()
    .any(|word| lower.contains(word));
    if about_login {
        let named = value_after("username").or_else(|| value_after("email"));
        if let (Some(name), Some(password)) = (named, value_after("password")) {
            pairs.push((name, password));
        }
        for name in ["admin", "administrator", "root", "demo"] {
            let Some(at) = lower.find(name) else {
                continue;
            };
            let rest = line.get(at..).unwrap_or_default();
            // `admin@example.com / secret` has the whole address for a name.
            let user: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || "@._-".contains(*c))
                .collect();
            let after = rest.get(user.len()..).unwrap_or_default();
            let after = after.trim_start_matches(['`', '\'', '"', '*']).trim_start();
            let password = after
                .strip_prefix(['/', ':'])
                .and_then(|after| after.split_whitespace().next())
                .and_then(clean);
            if let Some(password) = password {
                pairs.push((user, password));
            }
        }
    }
    pairs.into_iter()
}

/// The project's own script that fills its database with first accounts, never one that empties it.
pub fn seed_script(manifest: &str) -> Option<String> {
    let manifest: Value = serde_json::from_str(manifest).ok()?;
    let scripts = manifest.get("scripts")?.as_object()?;
    let fits = |name: &str, command: &str| {
        let name = name.to_ascii_lowercase();
        let command = command.to_ascii_lowercase();
        let seeds = [
            "seed",
            "create-admin",
            "create:admin",
            "admin:create",
            "init:admin",
        ]
        .iter()
        .any(|word| name.contains(word));
        let harms = [
            "reset", "drop", "clean", "undo", "prod", "delete", "wipe", "test",
        ]
        .iter()
        .any(|word| name.contains(word) || command.contains(word));
        seeds && !harms
    };
    let mut found: Vec<&String> = scripts
        .iter()
        .filter(|(name, command)| fits(name, command.as_str().unwrap_or_default()))
        .map(|(name, _)| name)
        .filter(|name| {
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'_' | b'.'))
        })
        .collect();
    // The one that makes an administrator, else the most general.
    found.sort_by_key(|name| (!name.contains("admin"), name.len()));
    found.first().map(|name| (*name).clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn given(settings: &[(&str, &str)]) -> Vec<(String, String)> {
        settings
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn a_link_and_a_code_that_the_app_prints_are_read_and_words_are_not() {
        let log = "Listening on http://localhost:3000/\n\
            \u{1b}[32mOpen http://127.0.0.1:3000/start?token=ab12cd34ef&x=1#top\u{1b}[0m to begin\n\
            or http://127.0.0.1:3000/#key=Zz9988776655\n\
            Setup token: \u{1b}[1m8ktfNX2N7f\u{1b}[0m\n\
            Admin password:\n  hunter-2288\n\
            API key: missing\nauthentication is enabled\nkeycode is unknown\n";
        let printed = printed_ways(log);
        assert_eq!(printed.links, ["/start?token=ab12cd34ef&x=1"]);
        let mut values = printed.values;
        values.sort();
        assert_eq!(
            values,
            ["8ktfNX2N7f", "Zz9988776655", "ab12cd34ef", "hunter-2288"]
        );
        assert_eq!(printed_ways("GET /files?name=x 200"), Printed::default());
    }

    #[test]
    fn the_settings_that_a_gate_waits_for_are_read_at_its_refusal() {
        let text = "const adminKey: string = (process.env.ADMIN_KEY ?? '').trim();\n\
            const config = { pass: env.PANEL_PASSWORD, name: env.PANEL_USER, skip: env.PANEL_AUTH_DISABLED };\n\
            const other = process.env.MAIL_TOKEN; if (mode === process.env.APP_KEY) go();\n\
            const signing = process.env.SIGNING_SECRET || 'made-up';\n\
            function check(req) { if (!signed(req, signing)) deny('The signature is wrong'); }\n\
            const token = process.env.SHOP_TOKEN;\n\
            function guard(req) { if (sent(req) !== adminKey) deny('Admin key is required'); }\n\
            function enter(req) { if (config.skip || !config.pass) deny('Sign-in is not configured'); }\n;\n\
            function other(token) { if (!token) deny('A token is required'); }";
        let ask = |refusal: &str, given: &[(String, String)]| {
            settings_of_the_gate(text, &[refusal.to_owned()], given)
        };
        assert_eq!(
            ask(r#"{"error":"Admin key is required"}"#, &[]),
            ["ADMIN_KEY"]
        );
        let given = [("ADMIN_KEY".to_owned(), "x".to_owned())];
        assert!(ask(r#"{"error":"Admin key is required"}"#, &given).is_empty());
        let mut both = ask("Sign-in is not configured", &given);
        both.sort();
        assert_eq!(both, ["PANEL_PASSWORD", "PANEL_USER"]);
        assert!(ask(r#"{"error":"Unauthorized"}"#, &[]).is_empty());
        // The refusal names it, or the comparison comes after it.
        let text = format!(
            "{text}\n;\nconst x = process.env.APP_API_TOKEN;\nfunction late(req) {{\n  if (!sent(req)) deny('The secret is missing');\n  if (sent(req) !== process.env.LATE_SECRET) deny();\n}}\n"
        );
        let ask_all = |refusal: &str| settings_of_the_gate(&text, &[refusal.to_owned()], &[]);
        assert_eq!(
            ask_all("Set APP_API_TOKEN before you expose this."),
            ["APP_API_TOKEN"]
        );
        assert_eq!(ask_all("The secret is missing"), ["LATE_SECRET"]);
        // It has a value without anybody's doing.
        assert!(ask("The signature is wrong", &[]).is_empty());
        // `token` is a setting in another file, and the parameter here.
        assert!(ask("A token is required", &[]).is_empty());
        assert_eq!(
            partners_of("ADMIN_EMAIL").first().map(String::as_str),
            Some("ADMIN_PASSWORD")
        );
        assert!(partners_of("COMPASS").is_empty());
    }

    #[test]
    fn a_first_start_is_told_from_a_setup_inside_the_app() {
        for path in [
            "/setup",
            "/api/auth/setup",
            "/auth/owner",
            "/api/v1/admin/init",
            "/wizard/password",
            "/api/setup/admin",
            "/api/users/first_user",
        ] {
            assert!(is_setup(path), "{path}");
        }
        for path in [
            "/api/2fa/setup",
            "/api/plugins/install",
            "/api/sites/:id/setup",
            "/api/repos/owner",
            "/account/password",
            "/users",
        ] {
            assert!(!is_setup(path), "{path}");
        }
    }

    #[test]
    fn setup_routes_are_found_in_routers_route_objects_and_app_folders() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join("app/api/setup")).unwrap();
        std::fs::write(
            project.path().join("app/api/setup/route.ts"),
            "export async function POST() {}",
        )
        .unwrap();
        let text = "router.post('/auth/setup', make);\nfastify.route({ method: 'POST', url: '/auth/owner' });";
        assert_eq!(
            setup_endpoints(project.path(), text),
            ["/auth/setup", "/auth/owner", "/api/setup"]
        );
    }

    #[test]
    fn only_the_apps_own_settings_open_a_route() {
        let text = "process.env.API_KEY process.env.OPENAI_API_KEY process.env.DB_PASSWORD \
                    process.env.JWT_SECRET process.env.DASHBOARD_PASSWORD process.env.PORT \
                    const t = process.env.ADMIN_TOKEN || 'dev-token';";
        let settings = given(&[
            ("DASHBOARD_PASSWORD", "hunter22"),
            ("API_KEY", "key-1"),
            ("OPENAI_API_KEY", "sk-1"),
            ("DB_PASSWORD", "pg"),
            ("JWT_SECRET", "signs"),
            ("PORT", "3000"),
            ("UNREAD_API_KEY", "nobody reads it"),
        ]);
        assert_eq!(
            access_values(&settings, text),
            ["key-1", "dev-token", "hunter22"]
        );
        assert_eq!(signing_secrets(&settings, text), ["signs"]);
    }

    #[test]
    fn a_setting_of_the_tests_opens_nothing_on_an_installation() {
        let text = "process.env.E2E_AUTH_TOKEN process.env.TEST_API_KEY process.env.JWT_SECRET \
                    process.env.AUTH_BYPASS_SECRET process.env.TEST_JWT_SECRET \
                    const p = process.env.DEV_PASSWORD || 'dev-1234'; process.env.LATEST_TOKEN;";
        let settings = given(&[
            ("E2E_AUTH_TOKEN", "made-up-1"),
            ("TEST_API_KEY", "made-up-2"),
            ("AUTH_BYPASS_SECRET", "made-up-3"),
            ("TEST_JWT_SECRET", "made-up-4"),
            ("JWT_SECRET", "signs"),
            ("LATEST_TOKEN", "the apps own"),
        ]);
        assert_eq!(access_values(&settings, text), ["the apps own"]);
        assert_eq!(signing_secrets(&settings, text), ["signs"]);
        assert!(accounts_of_settings(&own_settings(&settings, text)).is_empty());
    }

    #[test]
    fn a_source_that_is_full_of_signing_calls_is_read_in_a_moment() {
        let text = "x.sign(claims);\n".repeat(200_000);
        let began = std::time::Instant::now();
        assert_eq!(token_kinds(&text).len(), 1);
        assert!(began.elapsed().as_secs() < 10, "{:?}", began.elapsed());
    }

    #[test]
    fn a_secret_that_nobody_gave_is_the_one_the_source_falls_back_to() {
        let text = "const JWT_SECRET = process.env.JWT_SECRET || 'change-me';\n\
                    if (process.env.APP_SECRET === 'compared') {}";
        assert_eq!(signing_secrets(&[], text), ["change-me"]);
        assert_eq!(
            signing_secrets(&given(&[("JWT_SECRET", "given")]), text),
            ["given"]
        );
    }

    #[test]
    fn the_app_says_where_it_reads_a_key() {
        let text = "const a = req.headers['x-admin-key']; const b = req.get('X-Api-Token');\n\
                    const c = req.headers.authorization; const d = req.headers['x-csrf-token'];\n\
                    const e = req.cookies.panel_session; const f = req.cookies['auth'];\n\
                    const g = req.query.api_key; const h = req.query.page; req.headers['user-agent'];";
        assert_eq!(
            carriers(text),
            Carriers {
                headers: vec!["x-admin-key".to_owned(), "x-api-token".to_owned()],
                cookies: vec!["auth".to_owned(), "panel_session".to_owned()],
                query: vec!["api_key".to_owned()],
            }
        );
    }

    #[test]
    fn a_token_holds_what_the_app_itself_puts_into_one() {
        let text = "function refresh(user) { return jwt.sign({ sub: user.id }, REFRESH_SECRET); }\n\
                    const access = jwt.sign({ userId: user.id, email: user.email, role: user.role, \
                    type: 'access', name: full(user, 1) }, process.env.JWT_SECRET, \
                    { expiresIn: '1h', issuer: 'shop' });\n\
                    const decoded = jwt.verify(t, s); if (decoded.tokenVersion !== 1) {}\n\
                    enum: { role: ['Admin', 'Viewer'] }";
        let kinds = token_kinds(text);
        assert_eq!(kinds.len(), 2);
        let roles = ordinary_roles(text);
        assert_eq!(roles, ["Viewer"]);
        let role = roles.first().unwrap();
        assert_eq!(
            claim_values(kinds.first().unwrap(), &json!(1), role, 100),
            json!({"userId": 1, "email": "jssvisitor@example.com", "role": "Viewer",
                   "type": "access", "name": "jssvisitor", "iss": "shop", "tokenVersion": 0,
                   "iat": 100, "exp": 3_700})
        );
        // The claims may be set ahead of the call.
        let ahead =
            "const payload = { id: user._id, isAdmin: user.isAdmin };\njwt.sign(payload, KEY);";
        assert_eq!(
            claim_values(token_kinds(ahead).first().unwrap(), &json!("x"), "user", 1),
            json!({"id": "x", "isAdmin": false, "iat": 1, "exp": 3_601})
        );
    }

    #[test]
    fn a_role_is_that_of_an_ordinary_user_and_never_of_an_administrator() {
        assert_eq!(
            ordinary_roles(
                "requireRole('Doctor', 'Admin');\nrequireRole('Doctor');\nrequireRole('Nurse');\n\
                 const label = 'Visitor';"
            ),
            ["Doctor", "Nurse"]
        );
        assert_eq!(
            ordinary_roles("if (user.role !== 'admin') return;"),
            ["user"]
        );
    }

    #[test]
    fn the_accounts_that_come_with_an_app_are_read_from_settings_seeds_and_readme() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join("scripts")).unwrap();
        std::fs::write(
            project.path().join("scripts/seed.js"),
            "await User.create({\n  email: 'boss@shop.test',\n  name: 'The Boss',\n  \
             password: await bcrypt.hash('Boss1234', 10),\n});\nconst x = { type: 'password' };",
        )
        .unwrap();
        std::fs::write(
            project.path().join("login.test.js"),
            "login({ email: 'nobody@test', password: 'only-in-a-test' });",
        )
        .unwrap();
        std::fs::write(
            project.path().join("README.md"),
            "# Shop\nDefault login: `admin` / `admin123`\nThe admin: see below.\n",
        )
        .unwrap();
        let settings = given(&[
            ("ADMIN_EMAIL", "root@shop.test"),
            ("ADMIN_PASSWORD", "s3cret"),
        ]);
        let text = "process.env.ADMIN_EMAIL process.env.ADMIN_PASSWORD";
        let found: Vec<(String, String, String)> = known_accounts(&settings, project.path(), text)
            .into_iter()
            .map(|account| (account.name, account.email, account.password))
            .collect();
        let expect = [
            ("root@shop.test", "root@shop.test", "s3cret"),
            ("boss@shop.test", "boss@shop.test", "Boss1234"),
            ("admin", "admin@example.com", "admin123"),
        ]
        .map(|(name, email, password)| (name.to_owned(), email.to_owned(), password.to_owned()));
        assert_eq!(found, expect);
    }

    #[test]
    fn a_database_is_named_by_the_source_or_by_a_setting() {
        assert_eq!(
            database_names(
                &given(&[("MONGO_DB", "stock"), ("USERS_DB_NAME", "unread")]),
                "client.db('shop'); client.db('admin'); client.db(process.env.MONGO_DB || \"own\");"
            ),
            ["shop", "own", "stock"]
        );
    }

    #[test]
    fn a_consent_has_the_name_that_the_sign_up_reads() {
        let project = tempfile::tempdir().unwrap();
        let named = |source: &str| {
            std::fs::write(project.path().join("auth.js"), source).unwrap();
            consent_fields(project.path())
        };
        assert_eq!(
            named("validate({ email, password, acceptTerms }) { return TERMS_MESSAGE; }"),
            ["acceptTerms"]
        );
        assert_eq!(named("const { password } = req.body;").len(), 4);
    }

    #[test]
    fn a_seed_script_is_never_one_that_empties_the_database() {
        let script = |text: &str| seed_script(text);
        assert_eq!(
            script(
                r#"{"scripts":{"db:reset":"seed --reset","seed":"node seed.js","seed:admin":"node a.js"}}"#
            ),
            Some("seed:admin".to_owned())
        );
        assert_eq!(
            script(
                r#"{"scripts":{"seed":"node scripts/drop.js && node seed.js","start":"node ."}}"#
            ),
            None
        );
    }
}
