//! Settings an app's startup validation rejected, and the values that satisfy it.
//!
//! An app that validates its configuration at startup (zod, envalid, joi, class-validator, or a
//! cipher that needs a key of a given length) exits before it listens when a variable is missing,
//! but also when a value it was given is of the wrong kind: a `.env.example` placeholder that is not
//! a URL, a word where a number is expected, a secret shorter than its minimum, a key that is not
//! 32 bytes. [`super::required_env`] fills a variable that is missing; this reads what the validator
//! said about each one it rejected (often a multi-line report) and gives that variable the neutral
//! value of the kind it asked for. Every value is inert: it can only let the app start the way a
//! configured deployment does, never satisfy an authentication check or reach a real service.

use super::*;

/// What a validator asked of one variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Wanted {
    Present,
    MinLength(usize),
    MaxLength(usize),
    ExactLength(usize),
    Url,
    Email,
    Number,
    Boolean,
    OneOf(Vec<String>),
    /// A cipher key (`Invalid key length`): tried at the lengths the common ciphers take.
    CipherKey,
    /// A cipher IV (`Invalid initialization vector`).
    CipherIv,
}

/// One variable a startup log says was rejected, and what its validator wanted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Rejected {
    pub(super) name: String,
    pub(super) wanted: Wanted,
}

/// A name a validator reports that the sandbox may set: `UPPER_SNAKE`, not one of [`reserved`].
fn settable(name: &str) -> bool {
    (2..=64).contains(&name.len())
        && name.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !reserved(name)
}

/// A variable the sandbox never gives a value, whatever a log or a source file asks for. The name
/// is a stranger's text, and these decide which code a process loads, where its traffic goes and
/// which Docker it talks to, or are Node's, npm's or the sandbox's own.
pub(super) fn reserved(name: &str) -> bool {
    const PREFIXES: [&str; 8] = [
        "NODE_", "NODEJS_", "NPM_", "ERR_", "LD_", "DYLD_", "DOCKER_", "JSS_",
    ];
    const SUFFIXES: [&str; 6] = [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "FTP_PROXY",
        "SOCKS_PROXY",
    ];
    let name = name.to_ascii_uppercase();
    PREFIXES.iter().any(|prefix| name.starts_with(prefix))
        || SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
        || name
            .strip_prefix("PYTHON")
            .is_some_and(|rest| !rest.starts_with('_'))
        || matches!(
            name.as_str(),
            "PORT" | "HOST" | "CI" | "PATH" | "HOME" | "SHELL" | "IFS" | "ENV" | "BASH_ENV"
        )
}

/// What the sandbox does with a variable that is a switch of the app's own guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Guard {
    /// No such switch: the value of its kind.
    NoSwitch,
    /// The side that keeps the guard up.
    Side(&'static str),
    /// Nothing: any text at all could count as switched on.
    Leave,
}

/// The side of a switch that leaves the app's own guard up: `false` for one that opens the app
/// (`DISABLE_AUTH`, `ALLOW_ANONYMOUS`, `DEBUG_MODE`), `true` for one that closes it
/// (`REQUIRE_LOGIN`, `VERIFY_SIGNATURE`). What is proven in an app that only starts with its login
/// off is not a flaw of the app its maker ships. `parsed` when the app is known to read the
/// variable as a yes or no; without that, `false` is a text like any other, and `if
/// (process.env.DISABLE_AUTH)` holds for it.
pub(super) fn guard(name: &str, parsed: bool) -> Guard {
    /// The last word of a name that holds a value and not a yes or no (`GUEST_PASSWORD`).
    const VALUES: [&str; 56] = [
        "URL", "URI", "SECRET", "SECRETS", "KEY", "KEYS", "TOKEN", "TOKENS", "PASSWORD", "PASS",
        "ID", "IDS", "NAME", "USER", "USERS", "USERNAME", "EMAIL", "PORT", "HOST", "HOSTS", "PATH",
        "PATHS", "DIR", "ROOT", "FILE", "LIST", "ORIGIN", "ORIGINS", "DOMAIN", "DOMAINS", "TTL",
        "MS", "SECONDS", "MINUTES", "HOURS", "DAYS", "LIMIT", "COUNT", "SIZE", "LEVEL", "VERSION",
        "PROVIDER", "TYPE", "METHOD", "METHODS", "ROLE", "ROLES", "PATTERN", "PATTERNS", "HEADER",
        "ISSUER", "AUDIENCE", "SID", "CODE", "SERVICE", "TEMPLATE",
    ];
    const OPENS: [&str; 18] = [
        "DISABLE",
        "DISABLED",
        "SKIP",
        "BYPASS",
        "INSECURE",
        "UNSAFE",
        "UNSECURED",
        "ANONYMOUS",
        "UNAUTHENTICATED",
        "GUEST",
        "GUESTS",
        "NOAUTH",
        "DEBUG",
        "ALLOW",
        "TRUST",
        "IGNORE",
        "MOCK",
        "FAKE",
    ];
    const CLOSES: [&str; 8] = [
        "REQUIRE",
        "REQUIRED",
        "ENFORCE",
        "ENFORCED",
        "VERIFY",
        "PROTECT",
        "PROTECTION",
        "VALIDATE",
    ];
    const GUARDS: [&str; 10] = [
        "AUTH",
        "AUTHENTICATION",
        "AUTHORIZATION",
        "LOGIN",
        "CSRF",
        "RBAC",
        "ACL",
        "SIGNATURE",
        "SIGNATURES",
        "PERMISSIONS",
    ];
    /// A confirmed address or an encrypted connection, which nobody has in a sandbox: neither is a
    /// guard that an attacker could not pass.
    const OUTSIDE: [&str; 8] = [
        "EMAIL", "MAIL", "PHONE", "SMS", "INVITE", "HTTPS", "TLS", "SSL",
    ];
    let upper = name.to_ascii_uppercase();
    let words: Vec<&str> = upper.split('_').filter(|word| !word.is_empty()).collect();
    let has = |set: &[&str]| words.iter().any(|word| set.contains(word));
    if words.last().is_none_or(|last| VALUES.contains(last)) {
        return Guard::NoSwitch;
    }
    let dangerous = has(&["DANGEROUS", "DANGEROUSLY"]);
    let opens = dangerous
        || has(&OPENS)
        || words
            .windows(2)
            .any(|pair| matches!(pair, ["NO" | "WITHOUT", guarded] if GUARDS.contains(guarded)));
    if opens {
        // `DISABLE_ANONYMOUS`, `DEBUG_DISABLED`: what is switched off is itself an opening.
        let closes_an_opening = !dangerous
            && has(&["DISABLE", "DISABLED"])
            && has(&[
                "ANONYMOUS",
                "UNAUTHENTICATED",
                "GUEST",
                "GUESTS",
                "DEBUG",
                "INSECURE",
                "UNSAFE",
                "BYPASS",
                "MOCK",
            ]);
        return if closes_an_opening {
            Guard::Side("true")
        } else if parsed {
            Guard::Side("false")
        } else {
            Guard::Leave
        };
    }
    let switched_on = has(&["ENABLE", "ENABLED", "ON", "ACTIVE", "USE"]);
    if (has(&CLOSES) || has(&GUARDS) && (parsed || switched_on)) && !has(&OUTSIDE) {
        return Guard::Side("true");
    }
    Guard::NoSwitch
}

/// The value of a list of allowed ones that `name` is given: for a switch the side of [`guard`],
/// for the mode of a guard (`AUTH_MODE` of `none`, `basic`, `oidc`) one that keeps it and needs
/// nobody outside, else what a development deployment runs with, else the first.
fn choice<'a>(name: &str, options: &'a [String]) -> Option<&'a String> {
    const OFF: [&str; 14] = [
        "none",
        "off",
        "no",
        "false",
        "0",
        "disabled",
        "disable",
        "anonymous",
        "public",
        "open",
        "insecure",
        "noauth",
        "skip",
        "bypass",
    ];
    const OWN: [&str; 9] = [
        "local",
        "password",
        "credentials",
        "basic",
        "token",
        "jwt",
        "session",
        "apikey",
        "api_key",
    ];
    let named = |wanted: &str| {
        options
            .iter()
            .find(|option| option.eq_ignore_ascii_case(wanted))
    };
    let yes_or_no = named("true").is_some() || named("false").is_some();
    match guard(name, yes_or_no) {
        Guard::Side(side) if yes_or_no => return named(side),
        Guard::Leave => return None,
        _ => {}
    }
    let upper = name.to_ascii_uppercase();
    let of_a_guard = upper.split('_').any(|word| {
        matches!(
            word,
            "AUTH" | "AUTHENTICATION" | "AUTHORIZATION" | "LOGIN" | "ACCESS" | "SECURITY" | "CSRF"
        )
    });
    if of_a_guard {
        return OWN.iter().find_map(|wanted| named(wanted)).or_else(|| {
            options
                .iter()
                .find(|option| !OFF.iter().any(|off| option.eq_ignore_ascii_case(off)))
        });
    }
    ["development", "dev", "local", "test"]
        .iter()
        .find_map(|wanted| options.iter().find(|option| option.as_str() == *wanted))
        .or(options.first())
}

/// `text` without ANSI color sequences (`\x1b[31m`), which some reporters wrap names in.
fn without_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// The variables a startup log says its validation rejected, in the order it reports them.
pub(super) fn rejected_settings(log: &str, root: &std::path::Path) -> Vec<Rejected> {
    let log = without_ansi(log);
    let log = log.as_str();
    let mut out: Vec<Rejected> = Vec::new();
    let mut push = |name: &str, wanted: Wanted| {
        if settable(name) && out.iter().all(|seen| seen.name != name) {
            out.push(Rejected {
                name: name.to_owned(),
                wanted,
            });
        }
    };
    for (name, wanted) in zod_issues(log) {
        push(&name, wanted);
    }
    for (name, wanted) in field_error_lists(log) {
        push(&name, wanted);
    }
    for (name, wanted) in envalid_report(log) {
        push(&name, wanted);
    }
    for (name, wanted) in joi_messages(log) {
        push(&name, wanted);
    }
    for (name, wanted) in class_validator_report(log) {
        push(&name, wanted);
    }
    for (name, wanted) in cipher_settings(log, root) {
        push(&name, wanted);
    }
    out
}

/// What a validator's message for one variable asks for, in the wording zod (v3 and v4), envalid
/// and joi use.
fn wanted_from_message(message: &str) -> Option<Wanted> {
    let lower = message.to_ascii_lowercase();
    // A bound on a number (`Number must be greater than or equal to 1`, `expected number to be
    // >=1`) asks for a number, not for a string of that length.
    if lower.contains("number") && !lower.contains("character") {
        return Some(Wanted::Number);
    }
    let number = |text: &str| -> Option<usize> {
        let digits: String = text
            .trim_start_matches(|c: char| !c.is_ascii_digit())
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        digits.parse().ok()
    };
    if lower.contains("at least") || lower.contains(">=") {
        let at = lower
            .find("at least")
            .or_else(|| lower.find(">="))
            .unwrap_or_default();
        return number(&lower[at..]).map(Wanted::MinLength);
    }
    if lower.contains("at most") || lower.contains("less than or equal to") || lower.contains("<=")
    {
        let at = lower
            .find("at most")
            .or_else(|| lower.find("less than or equal to"))
            .or_else(|| lower.find("<="))
            .unwrap_or_default();
        return number(&lower[at..]).map(Wanted::MaxLength);
    }
    if lower.contains("exactly") || (lower.contains("length must be") && lower.contains("long")) {
        return number(&lower).map(Wanted::ExactLength);
    }
    if lower.contains("one of") || lower.contains("enum") || lower.contains("not in choices") {
        let options = quoted_options(message);
        return (!options.is_empty()).then_some(Wanted::OneOf(options));
    }
    if lower.contains("url") || lower.contains("uri") {
        return Some(Wanted::Url);
    }
    if lower.contains("email") {
        return Some(Wanted::Email);
    }
    if lower.contains("expected number")
        || lower.contains("number input")
        || lower.contains("must be a number")
        || lower.contains("port input")
        || lower.contains("must be an integer")
    {
        return Some(Wanted::Number);
    }
    if lower.contains("expected boolean")
        || lower.contains("bool input")
        || lower.contains("must be a boolean")
    {
        return Some(Wanted::Boolean);
    }
    if lower == "required"
        || lower.contains("received undefined")
        || lower.contains("is required")
        || lower.contains("not allowed to be empty")
        || lower.contains("undefined")
    {
        return Some(Wanted::Present);
    }
    None
}

/// The allowed values a message lists: `Expected 'a' | 'b', received 'x'`, `expected one of
/// "a"|"b"`, `must be one of [a, b]`, `not in choices [a,b]`. The value it received is not one.
fn quoted_options(message: &str) -> Vec<String> {
    let listed = message
        .split_once("received")
        .map_or(message, |(before, _)| before);
    let mut out: Vec<String> = Vec::new();
    if let Some(open) = listed.rfind('[')
        && let Some(close) = listed[open..].find(']')
    {
        for item in listed[open + 1..open + close].split(',') {
            let item = item.trim().trim_matches(['"', '\'', '`']);
            if !item.is_empty() && item.len() <= 64 && out.iter().all(|seen| seen != item) {
                out.push(item.to_owned());
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    for quote in ['\'', '"'] {
        let parts: Vec<&str> = listed.split(quote).collect();
        for item in parts.iter().skip(1).step_by(2) {
            if !item.is_empty() && item.len() <= 64 && out.iter().all(|seen| seen != item) {
                out.push((*item).to_owned());
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    out
}

/// zod issues, as `ZodError` prints them (a JSON array of issue objects, maybe cut at the top of the
/// log tail): each object whose `path` starts with a variable name.
fn zod_issues(log: &str) -> Vec<(String, Wanted)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(rel) = log[from..].find("\"path\"") {
        let at = from + rel;
        from = at + "\"path\"".len();
        let rest = log[from..].trim_start();
        let Some(rest) = rest.strip_prefix(':') else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix('[') else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix('"') else {
            continue;
        };
        let Some(end) = rest.find('"') else {
            continue;
        };
        let name = &rest[..end];
        let start = log[..at].rfind('{').unwrap_or(at);
        let stop = log[at..].find('}').map_or(log.len(), |end| at + end);
        let issue = &log[start..stop];
        if let Some(wanted) = zod_issue_wanted(issue) {
            out.push((name.to_owned(), wanted));
        }
    }
    out
}

/// The string value of `"key": "value"` in one printed issue object.
fn issue_string<'a>(issue: &'a str, key: &str) -> Option<&'a str> {
    let at = issue.find(&format!("\"{key}\""))? + key.len() + 2;
    let rest = issue[at..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    rest.find('"').map(|end| &rest[..end])
}

/// The number of `"key": 32` in one printed issue object.
fn issue_number(issue: &str, key: &str) -> Option<usize> {
    let at = issue.find(&format!("\"{key}\""))? + key.len() + 2;
    let rest = issue[at..].trim_start().strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// The strings of `"key": ["a", "b"]` in one printed issue object.
fn issue_strings(issue: &str, key: &str) -> Vec<String> {
    let Some(at) = issue.find(&format!("\"{key}\"")) else {
        return Vec::new();
    };
    let rest = &issue[at..];
    let (Some(open), Some(close)) = (rest.find('['), rest.find(']')) else {
        return Vec::new();
    };
    if close < open {
        return Vec::new();
    }
    rest[open + 1..close]
        .split(',')
        .map(|item| item.trim().trim_matches('"').to_owned())
        .filter(|item| !item.is_empty() && item.len() <= 64)
        .collect()
}

fn zod_issue_wanted(issue: &str) -> Option<Wanted> {
    let code = issue_string(issue, "code").unwrap_or_default();
    let exact = issue.contains("\"exact\": true") || issue.contains("\"exact\":true");
    match code {
        "too_small" => issue_number(issue, "minimum").map(|n| {
            if exact {
                Wanted::ExactLength(n)
            } else {
                Wanted::MinLength(n)
            }
        }),
        "too_big" => issue_number(issue, "maximum").map(|n| {
            if exact {
                Wanted::ExactLength(n)
            } else {
                Wanted::MaxLength(n)
            }
        }),
        "invalid_enum_value" | "invalid_value" => {
            let mut options = issue_strings(issue, "options");
            if options.is_empty() {
                options = issue_strings(issue, "values");
            }
            (!options.is_empty()).then_some(Wanted::OneOf(options))
        }
        "invalid_string" | "invalid_format" => {
            match issue_string(issue, "validation").or_else(|| issue_string(issue, "format")) {
                Some("url") => Some(Wanted::Url),
                Some("email") => Some(Wanted::Email),
                _ => None,
            }
        }
        "invalid_type" => match issue_string(issue, "expected") {
            Some("number" | "bigint" | "int") => Some(Wanted::Number),
            Some("boolean") => Some(Wanted::Boolean),
            _ => Some(Wanted::Present),
        },
        _ => issue_string(issue, "message").and_then(wanted_from_message),
    }
}

/// zod's flattened or formatted errors as Node prints the object (`util.inspect`), the form
/// `@t3-oss/env` and most hand-written env modules log: `DATABASE_URL: [ 'Required' ]`,
/// `JWT_SECRET: { _errors: [ 'String must contain at least 32 character(s)' ] }`.
fn field_error_lists(log: &str) -> Vec<(String, Wanted)> {
    let environment_report = log.contains("nvironment") || log.contains("_errors");
    let mut out = Vec::new();
    let bytes = log.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let starts_word = bytes.get(i).is_some_and(u8::is_ascii_uppercase)
            && (i == 0
                || !bytes
                    .get(i - 1)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_'));
        if !starts_word {
            i += 1;
            continue;
        }
        let start = i;
        while bytes
            .get(i)
            .is_some_and(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        {
            i += 1;
        }
        let name = &log[start..i];
        // A bare word before a printed array is a variable only in a report about the environment.
        if !name.contains('_') && !environment_report {
            continue;
        }
        let rest = log[i..].trim_start_matches(['\'', '"']);
        let Some(rest) = rest.strip_prefix(':') else {
            continue;
        };
        let rest = rest.trim_start();
        let rest = rest
            .strip_prefix("{ _errors:")
            .map_or(rest, str::trim_start);
        let Some(rest) = rest.strip_prefix('[') else {
            continue;
        };
        let Some(close) = rest.find(']') else {
            continue;
        };
        for message in quoted_strings(&rest[..close]) {
            if let Some(wanted) = wanted_from_message(&message) {
                out.push((name.to_owned(), wanted));
                break;
            }
        }
    }
    out
}

/// The single- or double-quoted strings in a printed array.
fn quoted_strings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find(['\'', '"']) {
        let quote = rest[open..].chars().next().unwrap_or('\'');
        let body = &rest[open + 1..];
        let Some(close) = body.find(quote) else {
            break;
        };
        out.push(body[..close].to_owned());
        rest = &body[close + 1..];
    }
    out
}

/// envalid's report: indented `NAME: message` lines under `Missing environment variables:` and
/// `Invalid environment variables:`.
fn envalid_report(log: &str) -> Vec<(String, Wanted)> {
    let mut out = Vec::new();
    let mut section: Option<bool> = None;
    for line in log.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("missing environment variables") {
            section = Some(true);
            continue;
        }
        if lower.contains("invalid environment variables") {
            section = Some(false);
            continue;
        }
        let Some(missing) = section else {
            continue;
        };
        let trimmed = line.trim();
        let Some((name, message)) = trimmed.split_once(':') else {
            section = None;
            continue;
        };
        let variable =
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !line.starts_with([' ', '\t']) || !variable {
            section = None;
            continue;
        }
        if !settable(name) {
            continue;
        }
        let wanted = if missing {
            Some(Wanted::Present)
        } else {
            wanted_from_message(message)
        };
        if let Some(wanted) = wanted {
            out.push((name.to_owned(), wanted));
        }
    }
    out
}

/// joi's messages: `"JWT_SECRET" length must be at least 32 characters long`, `"PORT" must be a
/// number`, `"APP_ENV" must be one of [development, production]`.
fn joi_messages(log: &str) -> Vec<(String, Wanted)> {
    let mut out = Vec::new();
    for part in log.split('"').collect::<Vec<_>>().windows(2) {
        let [name, after] = part else {
            continue;
        };
        if !settable(name) {
            continue;
        }
        let after = after.trim_start();
        if !(after.starts_with("must ")
            || after.starts_with("length must")
            || after.starts_with("is required")
            || after.starts_with("is not allowed to be empty"))
        {
            continue;
        }
        let message = after.split(['\n', '.']).next().unwrap_or(after);
        if let Some(wanted) = wanted_from_message(message) {
            out.push(((*name).to_owned(), wanted));
        }
    }
    out
}

/// class-validator's report, as a NestJS config `validate` function throws it:
/// `- property PORT has failed the following constraints: isNumber`.
fn class_validator_report(log: &str) -> Vec<(String, Wanted)> {
    let mut out = Vec::new();
    for line in log.lines() {
        let Some((_, rest)) = line.split_once("property ") else {
            continue;
        };
        let Some((name, constraints)) = rest.split_once(" has failed the following constraints:")
        else {
            continue;
        };
        let constraints = constraints.to_ascii_lowercase();
        let has = |words: &[&str]| words.iter().any(|word| constraints.contains(word));
        let wanted = if has(&["isurl"]) {
            Wanted::Url
        } else if has(&["isemail"]) {
            Wanted::Email
        } else if has(&[
            "isnumber",
            "isint",
            "isport",
            "isnumberstring",
            "ispositive",
        ]) {
            Wanted::Number
        } else if has(&["isboolean"]) {
            Wanted::Boolean
        } else if has(&["minlength"]) {
            Wanted::MinLength(STRONG_FILLER_SECRET.len())
        } else if has(&["isstring", "isnotempty", "isdefined"]) {
            Wanted::Present
        } else {
            continue;
        };
        out.push((name.trim().to_owned(), wanted));
    }
    out
}

/// A cipher that refused its key or IV (`RangeError: Invalid key length`, `Invalid initialization
/// vector`): the key- or IV-named variables the app files at the top of the crash stack read.
fn cipher_settings(log: &str, root: &std::path::Path) -> Vec<(String, Wanted)> {
    let key = log.contains("Invalid key length");
    let iv = log.contains("Invalid initialization vector") || log.contains("Invalid IV length");
    if !key && !iv {
        return Vec::new();
    }
    let mut out = Vec::new();
    for rel in stack_app_files(log, root) {
        let path = root.join(&rel);
        if !std::fs::metadata(&path).is_ok_and(|meta| meta.is_file() && meta.len() <= 512 * 1024) {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(path) else {
            continue;
        };
        for name in env_var_names(&src) {
            let words: Vec<&str> = name.split('_').collect();
            if iv && words.contains(&"IV") {
                out.push((name, Wanted::CipherIv));
            } else if key && (name.contains("KEY") || name.contains("SECRET")) {
                out.push((name, Wanted::CipherKey));
            }
        }
    }
    out
}

/// A hex string of `len` characters, from the strong filler.
fn hex_of(len: usize) -> String {
    STRONG_FILLER_SECRET
        .chars()
        .cycle()
        .take(len.max(1))
        .collect()
}

/// The values to try for `rejected`, best first. A key is tried as 64 hex digits (32 bytes when
/// decoded as hex, the AES-256 case), then 32 (32 bytes as text, or 16 decoded), then the AES-192
/// and AES-128 text lengths; an IV as 32 hex digits (16 bytes decoded), then 16 characters.
pub(super) fn candidate_values(rejected: &Rejected) -> Vec<String> {
    match &rejected.wanted {
        Wanted::Present => match guard(&rejected.name, false) {
            Guard::Leave => Vec::new(),
            Guard::Side(side) => vec![side.to_owned()],
            Guard::NoSwitch => vec![
                typed_env_value(&rejected.name)
                    .map_or_else(|| "jsspector".to_owned(), |(value, _)| value),
            ],
        },
        Wanted::MinLength(n) => vec![hex_of((*n).max(STRONG_FILLER_SECRET.len()))],
        Wanted::MaxLength(n) => vec![hex_of(*n)],
        Wanted::ExactLength(n) => vec![hex_of(*n)],
        Wanted::Url => vec!["http://jss-filler.test/".to_owned()],
        Wanted::Email => vec!["verify@jss-filler.test".to_owned()],
        Wanted::Number => vec!["1000".to_owned()],
        Wanted::Boolean => match guard(&rejected.name, true) {
            Guard::Side(side) => vec![side.to_owned()],
            _ => vec![
                typed_env_value(&rejected.name)
                    .map(|(value, _)| value)
                    .filter(|value| value == "true" || value == "false")
                    .unwrap_or_else(|| "false".to_owned()),
            ],
        },
        // A sandbox is a development deployment; otherwise the validator's first choice.
        Wanted::OneOf(options) => choice(&rejected.name, options)
            .cloned()
            .into_iter()
            .collect(),
        Wanted::CipherKey => [64, 32, 48, 24, 16].into_iter().map(hex_of).collect(),
        Wanted::CipherIv => [32, 16, 24].into_iter().map(hex_of).collect(),
    }
}

/// Gives each variable the startup log says was rejected the next value its validator asks for,
/// in `env`. `tried` keeps every value already given, so no value is tried twice; `protected` are
/// the variables the sandbox's own services set, which win over anything here. Returns whether a
/// value changed, so the launch has something new to try.
pub(super) fn apply_rejected_settings(
    env: &mut Vec<RequiredEnv>,
    log: &str,
    root: &std::path::Path,
    protected: &[String],
    tried: &mut Vec<(String, String)>,
) -> bool {
    let mut changed = false;
    for rejected in rejected_settings(log, root) {
        if protected.contains(&rejected.name) {
            continue;
        }
        let current = env
            .iter()
            .find(|have| have.name == rejected.name)
            .map(|have| have.value.clone());
        let Some(value) = candidate_values(&rejected).into_iter().find(|value| {
            current.as_deref() != Some(value.as_str())
                && tried
                    .iter()
                    .all(|(name, seen)| *name != rejected.name || seen != value)
        }) else {
            continue;
        };
        if let Some(current) = current {
            tried.push((rejected.name.clone(), current));
        }
        tried.push((rejected.name.clone(), value.clone()));
        match env.iter_mut().find(|have| have.name == rejected.name) {
            Some(have) => {
                have.value = value;
                have.directory = false;
            }
            None => env.push(RequiredEnv {
                name: rejected.name,
                value,
                directory: false,
            }),
        }
        changed = true;
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_switch_of_the_apps_own_guard_gets_the_side_that_keeps_it() {
        for (name, parsed, unparsed) in [
            ("PERGOLA_DISABLE_AUTH", Guard::Side("false"), Guard::Leave),
            ("AUTH_DISABLED", Guard::Side("false"), Guard::Leave),
            ("SKIP_LOGIN", Guard::Side("false"), Guard::Leave),
            ("NO_AUTH", Guard::Side("false"), Guard::Leave),
            ("ALLOW_ANONYMOUS", Guard::Side("false"), Guard::Leave),
            ("ANONYMOUS_ENABLED", Guard::Side("false"), Guard::Leave),
            ("DEBUG_MODE", Guard::Side("false"), Guard::Leave),
            (
                "DANGEROUSLY_DISABLE_SANDBOX",
                Guard::Side("false"),
                Guard::Leave,
            ),
            (
                "DISABLE_ANONYMOUS",
                Guard::Side("true"),
                Guard::Side("true"),
            ),
            ("REQUIRE_LOGIN", Guard::Side("true"), Guard::Side("true")),
            ("AUTH_REQUIRED", Guard::Side("true"), Guard::Side("true")),
            ("AUTH_ENABLED", Guard::Side("true"), Guard::Side("true")),
            ("VERIFY_SIGNATURE", Guard::Side("true"), Guard::Side("true")),
            ("CSRF_PROTECTION", Guard::Side("true"), Guard::Side("true")),
            ("BASIC_AUTH", Guard::Side("true"), Guard::NoSwitch),
            ("REQUIRE_EMAIL_CHECK", Guard::NoSwitch, Guard::NoSwitch),
            ("REQUIRE_HTTPS", Guard::NoSwitch, Guard::NoSwitch),
            ("GUEST_PASSWORD", Guard::NoSwitch, Guard::NoSwitch),
            ("ALLOW_ORIGIN", Guard::NoSwitch, Guard::NoSwitch),
            ("DEBUG_PORT", Guard::NoSwitch, Guard::NoSwitch),
            (
                "TWILIO_VERIFY_SERVICE_SID",
                Guard::NoSwitch,
                Guard::NoSwitch,
            ),
            ("AUTH_SECRET", Guard::NoSwitch, Guard::NoSwitch),
            ("CACHE_ENABLED", Guard::NoSwitch, Guard::NoSwitch),
        ] {
            assert_eq!(guard(name, true), parsed, "{name}, read as a yes or no");
            assert_eq!(guard(name, false), unparsed, "{name}");
        }
    }

    #[test]
    fn a_mode_of_the_login_is_never_the_one_without_a_login() {
        let options = |list: &[&str]| list.iter().map(|one| (*one).to_owned()).collect();
        for (name, list, wanted) in [
            ("AUTH_MODE", vec!["none", "basic", "oidc"], Some("basic")),
            ("AUTH_MODE", vec!["disabled", "oidc"], Some("oidc")),
            ("AUTH_MODE", vec!["none", "off"], None),
            ("DISABLE_AUTH", vec!["true", "false"], Some("false")),
            ("REQUIRE_AUTH", vec!["false", "true"], Some("true")),
            (
                "APP_ENV",
                vec!["production", "development"],
                Some("development"),
            ),
            ("CACHE_KIND", vec!["none", "redis"], Some("none")),
        ] {
            let rejected = Rejected {
                name: name.to_owned(),
                wanted: Wanted::OneOf(options(&list)),
            };
            assert_eq!(
                candidate_values(&rejected).first().map(String::as_str),
                wanted,
                "{name} of {list:?}"
            );
        }
    }

    #[test]
    fn a_name_that_decides_what_a_process_loads_or_where_it_talks_is_never_set() {
        for name in [
            "LD_PRELOAD",
            "NODE_OPTIONS",
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "HTTPS_PROXY",
            "GLOBAL_AGENT_HTTP_PROXY",
            "DOCKER_HOST",
            "PYTHONPATH",
            "PATH",
            "HOME",
        ] {
            assert!(reserved(name), "{name}");
            assert!(!settable(name), "{name}");
            let log = format!("Error: environment variable {name} must be set to /app/tools/x");
            assert!(required_env(&log).is_empty(), "{name}");
        }
        for name in ["TRUST_PROXY", "PYTHON_SERVICE_URL", "SESSION_SECRET"] {
            assert!(!reserved(name), "{name}");
        }
    }

    fn wanted(log: &str) -> Vec<(String, Wanted)> {
        rejected_settings(log, std::path::Path::new("/nonexistent"))
            .into_iter()
            .map(|rejected| (rejected.name, rejected.wanted))
            .collect()
    }

    #[test]
    fn a_zod_error_names_each_variable_and_what_it_wanted() {
        let log = r#"/app/src/env.ts:21
    throw new ZodError(issues)
ZodError: [
  {
    "code": "invalid_type",
    "expected": "string",
    "received": "undefined",
    "path": [
      "DATABASE_URL"
    ],
    "message": "Required"
  },
  {
    "code": "too_small",
    "minimum": 32,
    "type": "string",
    "inclusive": true,
    "exact": false,
    "message": "String must contain at least 32 character(s)",
    "path": [
      "JWT_SECRET"
    ]
  },
  {
    "validation": "url",
    "code": "invalid_string",
    "message": "Invalid url",
    "path": [
      "FRONTEND_URL"
    ]
  },
  {
    "received": "jsspector",
    "code": "invalid_enum_value",
    "options": [
      "staging",
      "development"
    ],
    "path": [
      "APP_STAGE"
    ],
    "message": "Invalid enum value. Expected 'staging' | 'development', received 'jsspector'"
  },
  {
    "code": "invalid_type",
    "expected": "number",
    "received": "nan",
    "path": [
      "SMTP_PORT"
    ],
    "message": "Expected number, received nan"
  }
]"#;
        assert_eq!(
            wanted(log),
            vec![
                ("DATABASE_URL".to_owned(), Wanted::Present),
                ("JWT_SECRET".to_owned(), Wanted::MinLength(32)),
                ("FRONTEND_URL".to_owned(), Wanted::Url),
                (
                    "APP_STAGE".to_owned(),
                    Wanted::OneOf(vec!["staging".to_owned(), "development".to_owned()])
                ),
                ("SMTP_PORT".to_owned(), Wanted::Number),
            ]
        );
    }

    #[test]
    fn a_zod_issue_cut_at_the_top_of_the_log_tail_still_reads_from_its_message() {
        let log = r#"    "path": [
      "SESSION_SECRET"
    ],
    "message": "String must contain at least 16 character(s)"
  }
]"#;
        assert_eq!(
            wanted(log),
            vec![("SESSION_SECRET".to_owned(), Wanted::MinLength(16))]
        );
    }

    #[test]
    fn zod_four_issues_are_read_too() {
        let log = r#"ZodError: [
  {
    "origin": "string",
    "code": "too_small",
    "minimum": 64,
    "inclusive": true,
    "path": [
      "ENCRYPTION_SECRET"
    ],
    "message": "Too small: expected string to have >=64 characters"
  },
  {
    "code": "invalid_format",
    "format": "url",
    "path": [
      "PUBLIC_API_URL"
    ],
    "message": "Invalid URL"
  },
  {
    "code": "invalid_value",
    "values": [
      "local",
      "cloud"
    ],
    "path": [
      "STORAGE_MODE"
    ],
    "message": "Invalid option: expected one of \"local\"|\"cloud\""
  }
]"#;
        assert_eq!(
            wanted(log),
            vec![
                ("ENCRYPTION_SECRET".to_owned(), Wanted::MinLength(64)),
                ("PUBLIC_API_URL".to_owned(), Wanted::Url),
                (
                    "STORAGE_MODE".to_owned(),
                    Wanted::OneOf(vec!["local".to_owned(), "cloud".to_owned()])
                ),
            ]
        );
    }

    #[test]
    fn flattened_field_errors_as_node_prints_them() {
        let log = "❌ Invalid environment variables: {\n  DATABASE_URL: [ 'Required' ],\n  \
                   JWT_SECRET: [ 'String must contain at least 32 character(s)' ],\n  \
                   RESEND_FROM: [ 'Invalid email' ],\n  \
                   NEXTAUTH_URL: { _errors: [ 'Invalid url' ] }\n}";
        assert_eq!(
            wanted(log),
            vec![
                ("DATABASE_URL".to_owned(), Wanted::Present),
                ("JWT_SECRET".to_owned(), Wanted::MinLength(32)),
                ("RESEND_FROM".to_owned(), Wanted::Email),
                ("NEXTAUTH_URL".to_owned(), Wanted::Url),
            ]
        );
    }

    #[test]
    fn an_envalid_report_even_in_color() {
        let log = "================================\n \x1b[31mInvalid\x1b[0m environment variables:\n    \
                   \x1b[33mPORT\x1b[0m: Invalid port input: \"x\"\n    \
                   \x1b[33mMAX_UPLOAD\x1b[0m: Invalid number input: \"jsspector\"\n    \
                   \x1b[33mLOG_FORMAT\x1b[0m: Value \"jsspector\" not in choices [json,pretty]\n \
                   \x1b[31mMissing\x1b[0m environment variables:\n    \
                   \x1b[33mSTRIPE_WEBHOOK_SECRET\x1b[0m: undefined\n\n \
                   Exiting with error code 1\n================================";
        assert_eq!(
            wanted(log),
            vec![
                ("MAX_UPLOAD".to_owned(), Wanted::Number),
                (
                    "LOG_FORMAT".to_owned(),
                    Wanted::OneOf(vec!["json".to_owned(), "pretty".to_owned()])
                ),
                ("STRIPE_WEBHOOK_SECRET".to_owned(), Wanted::Present),
            ]
        );
    }

    #[test]
    fn joi_and_class_validator_messages() {
        let joi = "Error: Config validation error: \"JWT_SECRET\" length must be at least 32 \
                   characters long. \"MAIL_FROM\" must be a valid email. \"APP_MODE\" must be one \
                   of [api, worker]. \"CACHE_TTL\" must be a number";
        assert_eq!(
            wanted(joi),
            vec![
                ("JWT_SECRET".to_owned(), Wanted::MinLength(32)),
                ("MAIL_FROM".to_owned(), Wanted::Email),
                (
                    "APP_MODE".to_owned(),
                    Wanted::OneOf(vec!["api".to_owned(), "worker".to_owned()])
                ),
                ("CACHE_TTL".to_owned(), Wanted::Number),
            ]
        );
        let nest = "Error: An instance of EnvironmentVariables has failed the validation:\n \
                    - property DATABASE_PORT has failed the following constraints: isNumber \n \
                    - property API_BASE_URL has failed the following constraints: isUrl \n \
                    - property JWT_SECRET has failed the following constraints: isString, isNotEmpty \n";
        assert_eq!(
            wanted(nest),
            vec![
                ("DATABASE_PORT".to_owned(), Wanted::Number),
                ("API_BASE_URL".to_owned(), Wanted::Url),
                ("JWT_SECRET".to_owned(), Wanted::Present),
            ]
        );
    }

    #[test]
    fn a_cipher_that_refused_its_key_names_the_key_its_module_reads() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/crypto.js"),
            "const key = Buffer.from(process.env.ENCRYPTION_KEY, 'hex');\n\
             const iv = process.env.ENCRYPTION_IV;\n\
             const label = process.env.APP_NAME;\n",
        )
        .unwrap();
        let log = "node:internal/crypto/cipher:116\nRangeError: Invalid key length\n    \
                   at Cipheriv.createCipherBase (node:internal/crypto/cipher:116:19)\n    \
                   at Object.<anonymous> (/app/src/crypto.js:4:20)\n";
        let found: Vec<(String, Wanted)> = rejected_settings(log, dir.path())
            .into_iter()
            .map(|rejected| (rejected.name, rejected.wanted))
            .collect();
        assert_eq!(
            found,
            vec![("ENCRYPTION_KEY".to_owned(), Wanted::CipherKey)]
        );
    }

    #[test]
    fn each_rejected_value_is_replaced_once_and_never_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/crypto.js"),
            "const key = process.env.DATA_KEY;\n",
        )
        .unwrap();
        let log = "RangeError: Invalid key length\n    at x (/app/src/crypto.js:1:1)\n";
        let mut env = vec![RequiredEnv {
            name: "DATA_KEY".to_owned(),
            value: STRONG_FILLER_SECRET.to_owned(),
            directory: false,
        }];
        let mut tried = Vec::new();
        let mut lengths = Vec::new();
        while apply_rejected_settings(&mut env, log, dir.path(), &[], &mut tried) {
            lengths.push(env.first().map(|have| have.value.len()).unwrap_or_default());
        }
        assert_eq!(lengths, vec![64, 32, 48, 24, 16]);

        // A variable the sandbox's own services set is left to them.
        let mut env = Vec::new();
        let url = "ZodError: [ { \"validation\": \"url\", \"code\": \"invalid_string\", \
                   \"path\": [ \"MONGO_URL\" ] }, { \"validation\": \"url\", \
                   \"code\": \"invalid_string\", \"path\": [ \"WEB_URL\" ] } ]";
        assert!(apply_rejected_settings(
            &mut env,
            url,
            dir.path(),
            &["MONGO_URL".to_owned()],
            &mut Vec::new()
        ));
        assert_eq!(env.len(), 1);
        assert_eq!(
            env.first()
                .map(|have| (have.name.as_str(), have.value.as_str())),
            Some(("WEB_URL", "http://jss-filler.test/"))
        );
    }

    #[test]
    fn values_match_what_was_asked() {
        let value = |name: &str, wanted: Wanted| {
            candidate_values(&Rejected {
                name: name.to_owned(),
                wanted,
            })
        };
        assert_eq!(value("A_SECRET", Wanted::MinLength(200))[0].len(), 200);
        assert_eq!(value("A_SECRET", Wanted::MinLength(8))[0].len(), 128);
        assert_eq!(value("A_CODE", Wanted::ExactLength(6))[0].len(), 6);
        assert_eq!(
            value(
                "RUN_MODE",
                Wanted::OneOf(vec!["production".to_owned(), "development".to_owned()])
            ),
            vec!["development".to_owned()]
        );
        assert_eq!(
            value("FEATURE_X_ENABLED", Wanted::Boolean),
            vec!["true".to_owned()]
        );
        assert_eq!(value("VERBOSE", Wanted::Boolean), vec!["false".to_owned()]);
        assert_eq!(
            value("CALLBACK_URL", Wanted::Present),
            vec!["http://jss-filler.test/".to_owned()]
        );
    }

    #[test]
    fn ordinary_log_lines_are_not_settings() {
        assert!(wanted("INFO: [ 'started' ]\nWARN: [ 'Required' ]\nlistening on 3000").is_empty());
        assert!(wanted("TypeError: Cannot read properties of undefined (reading 'x')").is_empty());
    }
}
