//! Values for what an app lacks: a setting of a form, a file from the project's example of it, the
//! package that a missing program is in.
//!
//! A secret is random for each run and different from every other, and no value says who made it:
//! many apps refuse one that holds a word such as `placeholder`, `change` or `test`.

use super::super::test_content::percent_decoded;
use super::start_said::{self as said, has};
use super::{MARKER_CERT, MARKER_KEY, base64, start_settings};

/// Where an app gets folders of its own.
pub(super) const FOLDER: &str = "/data";

/// What a setting holds of the address of a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Part {
    Whole,
    Host,
    Port,
    User,
    Password,
    Database,
}

impl Part {
    /// This part of `address`: `scheme://user:password@host:port/database`.
    pub(super) fn of(self, address: &str) -> Option<String> {
        if self == Self::Whole {
            return Some(address.to_owned());
        }
        let rest = address.split_once("://")?.1.split('?').next()?;
        let (place, database) = rest.split_once('/').unwrap_or((rest, ""));
        let (account, place) = place.rsplit_once('@').unwrap_or(("", place));
        let (host, port) = place.split_once(':').unwrap_or((place, ""));
        let (user, password) = account.split_once(':').unwrap_or((account, ""));
        let part = match self {
            Self::Whole => address,
            Self::Host => host,
            Self::Port => port,
            Self::User => user,
            Self::Password => password,
            Self::Database => database,
        };
        (!part.is_empty()).then(|| percent_decoded(part))
    }
}

/// Which service a setting is about, and which part of its address it holds, by its name: many apps want
/// `DB_HOST`, `DB_PORT`, `DB_USER` and the rest one by one, and a filler for each of them leads nowhere.
/// `database` is what the project's own manifest says that it uses.
pub(super) fn part_of_service(name: &str, database: &'static str) -> Option<(&'static str, Part)> {
    const PARTS: [(&str, Part); 14] = [
        ("HOSTNAME", Part::Host),
        ("HOST", Part::Host),
        ("SERVER", Part::Host),
        ("PORT", Part::Port),
        ("USERNAME", Part::User),
        ("USER", Part::User),
        ("PASSWORD", Part::Password),
        ("PASSWD", Part::Password),
        ("PASS", Part::Password),
        ("PWD", Part::Password),
        ("DATABASE_NAME", Part::Database),
        ("DATABASE", Part::Database),
        ("NAME", Part::Database),
        ("DB", Part::Database),
    ];
    const KINDS: [(&str, &str); 7] = [
        ("POSTGRES", "postgres"),
        ("PG", "postgres"),
        ("MYSQL", "mysql"),
        ("MARIA", "mysql"),
        ("MONGO", "mongo"),
        ("REDIS", "redis"),
        ("VALKEY", "redis"),
    ];
    // `dbHost` is written like `DB_HOST`.
    let mut plain = String::new();
    for ch in name.chars() {
        if ch.is_ascii_uppercase() && plain.ends_with(|last: char| last.is_ascii_lowercase()) {
            plain.push('_');
        }
        plain.push(ch);
    }
    let upper = plain.to_ascii_uppercase();
    let (about, part) = PARTS.iter().find_map(|(end, part)| {
        let about = upper.strip_suffix(end)?.trim_end_matches('_');
        (!about.is_empty()).then_some((about, *part))
    })?;
    let words: Vec<&str> = about.split('_').collect();
    let named = KINDS
        .iter()
        .find(|(start, _)| {
            // `PGP_PASSWORD` is about another thing.
            let short = *start == "PG";
            let is = |word: &&str| word.starts_with(start) && (!short || *word != "PGP");
            words.iter().any(is)
        })
        .map(|(_, kind)| *kind);
    let generic = words
        .last()
        .is_some_and(|word| ["DB", "DATABASE", "SQL"].contains(word));
    let kind = named.or_else(|| Some(database).filter(|kind| generic && *kind != "sqlite"))?;
    // The Redis and the MongoDB beside the app know no accounts, and a database of Redis is a number.
    let there = match kind {
        "redis" => matches!(part, Part::Host | Part::Port),
        "mongo" => matches!(part, Part::Host | Part::Port | Part::Database),
        _ => true,
    };
    there.then_some((kind, part))
}

/// `count` random bytes.
fn random_bytes(count: usize) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    use std::hash::{BuildHasher, Hasher};
    let mut bytes = Vec::new();
    while bytes.len() < count {
        // The keys of a new hasher come from the system's own source of randomness.
        let mut digest = Sha256::new();
        for _ in 0..4 {
            let hasher = std::hash::RandomState::new().build_hasher();
            digest.update(hasher.finish().to_le_bytes());
        }
        digest.update(super::run_id().as_bytes());
        bytes.extend(digest.finalize());
    }
    bytes.truncate(count);
    bytes
}

fn hex(count: usize) -> String {
    let text: String = random_bytes(count.div_ceil(2))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    text.chars().take(count).collect()
}

fn letters(count: usize) -> String {
    random_bytes(count)
        .iter()
        .map(|byte| char::from(b'a' + byte % 26))
        .collect()
}

/// A value of `form` for the setting `name`; `None` when every value of the form would open the app,
/// or the form is not known.
pub(super) fn value_of(name: &str, form: &str) -> Option<String> {
    if let Some(side) = start_settings::safe_side(name) {
        return Some(side.to_owned());
    }
    let upper = name.to_ascii_uppercase();
    let ends = |words: &str| words.split('|').any(|word| upper.ends_with(word));
    let (kind, detail) = form.split_once(':').unwrap_or((form, ""));
    let count = detail
        .parse::<usize>()
        .ok()
        .map(|count| count.clamp(1, 512));
    // Not a filler either: many an app leaves its checks out wherever it is not `production`.
    if kind != "one-of" && start_settings::is_run_mode(name) && ends("ENV|ENVIRONMENT|STAGE") {
        return Some("production".to_owned());
    }
    Some(match kind {
        "hex" => hex(count.unwrap_or(64)),
        "base64" => base64(&random_bytes(count.unwrap_or(32))),
        // Letters of both kinds, digits and a sign, as strength checks want.
        "min" => format!("K{}-7m", hex(count.unwrap_or(32).max(32))),
        "chars" => hex(count.unwrap_or(32)),
        "prefix" => format!("{detail}{}", hex(32)),
        "token" => format!("123456789:{}", letters(35)),
        "uuid" => {
            let part = |count| hex(count);
            format!(
                "{}-{}-4{}-a{}-{}",
                part(8),
                part(4),
                part(3),
                part(3),
                part(12)
            )
        }
        "pem" => if has(&upper, "CERT") {
            MARKER_CERT
        } else {
            MARKER_KEY
        }
        .to_owned(),
        "bool" => "false".to_owned(),
        "one-of" => one_of(name, detail)?,
        "json-list" => "[]".to_owned(),
        "json" | "json-object" => "{}".to_owned(),
        "list" => "localhost,127.0.0.1".to_owned(),
        "dir" => FOLDER.to_owned(),
        "path" => format!("/tmp/{}", letters(8)),
        "email" => "owner@example.com".to_owned(),
        "origin" => "http://localhost:3000".to_owned(),
        // Another one than the app's own: a second server beside it.
        "port" => (8100 + name.bytes().map(u32::from).sum::<u32>() % 800).to_string(),
        "host" => "127.0.0.1".to_owned(),
        "number" => number(&upper, detail),
        "url" => address(&upper, detail)?,
        "text" => word(&upper),
        _ => return None,
    })
}

/// The choice that does not open the app: for whom the app runs, the one that its maker ships; else
/// one that needs nobody outside; else the first.
fn one_of(name: &str, choices: &str) -> Option<String> {
    let mut choices: Vec<&str> = choices
        .split('|')
        .filter(|choice| !choice.is_empty() && !start_settings::never_chosen(name, choice))
        .collect();
    let mode = start_settings::is_run_mode(name);
    choices.sort_by_key(|choice| {
        let lower = choice.to_ascii_lowercase();
        let shipped = mode && has(&lower, "prod|release|live");
        let near = has(
            &lower,
            "local|test|dev|memory|file|disk|sqlite|filesystem|log|console|password|basic|credentials",
        );
        (!shipped, !near)
    });
    choices.first().map(|choice| (*choice).to_owned())
}

fn number(upper: &str, range: &str) -> String {
    let near = if has(upper, "TIMEOUT|TTL|EXP|AGE|SECONDS|INTERVAL|_MS") {
        3600
    } else if has(upper, "SIZE|BYTES") {
        1_048_576
    } else if upper.ends_with("ID") {
        1
    } else {
        10
    };
    let bounds = range
        .split_once('-')
        .and_then(|(low, high)| Some((low.parse::<i64>().ok()?, high.parse::<i64>().ok()?)));
    match bounds {
        Some((low, high)) if low <= high => near.clamp(low, high),
        _ => near,
    }
    .to_string()
}

fn address(upper: &str, kind: &str) -> Option<String> {
    let own = has(
        upper,
        "BASE|PUBLIC|SITE|APP|SERVER|EXTERNAL|FRONTEND|WEB|CLIENT|HOST|SELF|ROOT|RETURN|CALLBACK|REDIRECT",
    );
    Some(match kind {
        "https" => "https://127.0.0.1:8443".to_owned(),
        "sqlite" => format!("file:{FOLDER}/app.db"),
        "" if own => "http://localhost:3000".to_owned(),
        // Nobody answers there, and at once.
        "" => "http://127.0.0.1:9".to_owned(),
        "amqp" => "amqp://127.0.0.1:5672/".to_owned(),
        other if other.bytes().all(|byte| byte.is_ascii_alphanumeric()) => {
            format!("{other}://127.0.0.1:9")
        }
        _ => return None,
    })
}

/// A word for a name, and what no one guesses for everything that may be a secret.
fn word(upper: &str) -> String {
    let ends = |words: &str| words.split('|').any(|word| upper.ends_with(word));
    if ends("USER|USERNAME|LOGIN") {
        "operator".to_owned()
    } else if ends("LOG_LEVEL") {
        "info".to_owned()
    } else if ends("REGION") {
        "us-east-1".to_owned()
    } else if ends("NAME|BUCKET|PREFIX|TITLE|PROJECT|MODEL|NAMESPACE|TENANT") {
        letters(12)
    } else {
        hex(64)
    }
}

/// The content of a file of `form` that the project has no example of.
pub(super) fn content_of(form: &str, path: &str) -> Option<String> {
    let certificate = [".crt", ".cert", ".cer"]
        .iter()
        .any(|ending| path.ends_with(ending))
        || path.contains("cert") && !path.contains("key");
    Some(match form {
        "pem" => if certificate { MARKER_CERT } else { MARKER_KEY }.to_owned(),
        "json-list" => "[]\n".to_owned(),
        "json" => "{}\n".to_owned(),
        "json:service-account" => super::SERVICE_ACCOUNT_JSON.to_owned(),
        _ if path.ends_with(".json") => "{}\n".to_owned(),
        _ if [".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".env"]
            .iter()
            .any(|ending| path.ends_with(ending)) =>
        {
            String::new()
        }
        _ => return None,
    })
}

/// The text of the project's example of a file with its placeholders filled, and the names of what
/// was filled. A switch that opens the app gets its safe side, whatever the example says.
pub(super) fn filled(path: &str, text: &str) -> (String, Vec<String>) {
    let code = said::is_code(
        path.trim_end_matches(".example")
            .trim_end_matches(".sample"),
    );
    let mut names: Vec<String> = Vec::new();
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            let trimmed = line.trim_start();
            let comment = ["#", ";", "//", "*", "/*"]
                .iter()
                .any(|mark| trimmed.starts_with(mark));
            let Some((at, width)) = separator(line).filter(|_| !comment) else {
                return line.to_owned();
            };
            let (head, rest) = line.split_at(at + width);
            let key = head
                .trim()
                .trim_end_matches([':', '='])
                .trim()
                .rsplit([' ', '.'])
                .next()
                .unwrap_or_default()
                .trim_matches(['"', '\'']);
            let value = rest.trim_start();
            let quote = value
                .chars()
                .next()
                .filter(|c| matches!(c, '"' | '\'' | '`'));
            let end = match quote {
                Some(quote) => value[1..].find(quote).map(|end| end + 2),
                None => [",", ";", " #", " //"]
                    .iter()
                    .filter_map(|end| value.find(end))
                    .min(),
            };
            let value = value[..end.unwrap_or(value.len())].trim_end();
            let bare = value.trim_matches(['"', '\'', '`']);
            let plain = !key.is_empty() && key.bytes().all(said::word_byte);
            // An expression of a source file is no value.
            let literal = !code || quote.is_some() || ["true", "false"].contains(&bare);
            if !plain || !literal || bare.is_empty() {
                return line.to_owned();
            }
            let opens = start_settings::opens(key, bare);
            if !opens && !said::is_filler(bare) {
                return line.to_owned();
            }
            let made = match start_settings::safe_side(key) {
                Some(side) => side.to_owned(),
                None if opens => return line.to_owned(),
                None => value_of(key, example_form(key)).unwrap_or_else(|| letters(12)),
            };
            names.push(key.to_owned());
            let tail = &rest[rest.find(value).unwrap_or(0) + value.len()..];
            let quote = quote.map(String::from).unwrap_or_default();
            format!("{head}{quote}{made}{quote}{tail}")
        })
        .collect();
    names.dedup();
    (lines.join("\n") + "\n", names)
}

/// The form of a value in a file, by its key.
fn example_form(key: &str) -> &'static str {
    let lower = key.to_ascii_lowercase();
    if has(&lower, "port") {
        "port"
    } else if has(&lower, "mail") {
        "email"
    } else if has(&lower, "url|uri|endpoint|webhook") {
        "url"
    } else if lower.ends_with("host") {
        "host"
    } else {
        "text"
    }
}

/// Where the key of a line ends: the first `=` or `:` that a value follows.
fn separator(line: &str) -> Option<(usize, usize)> {
    [" = ", "= ", " =", "=", ": "]
        .iter()
        .filter_map(|mark| line.find(mark).map(|at| (at, mark.len())))
        .min_by_key(|(at, _)| *at)
}

/// Where a missing program comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tool {
    /// A package of the image's system.
    System(&'static str),
    /// A package of npm's that is installed beside the project's own.
    Node(&'static str),
}

/// The package that has the program `name`, for the few that apps were seen to lack.
pub(super) fn tool(name: &str) -> Option<Tool> {
    const SYSTEM: [(&str, &str); 18] = [
        ("ps", "procps"),
        ("pgrep", "procps"),
        ("free", "procps"),
        ("ffmpeg", "ffmpeg"),
        ("ffprobe", "ffmpeg"),
        ("python", "python3"),
        ("python3", "python3"),
        ("convert", "imagemagick"),
        ("magick", "imagemagick"),
        ("gs", "ghostscript"),
        ("pdftotext", "poppler-utils"),
        ("unzip", "unzip"),
        ("zip", "zip"),
        ("jq", "jq"),
        ("lsof", "lsof"),
        ("make", "make"),
        ("sqlite3", "sqlite3"),
        ("netstat", "net-tools"),
    ];
    const NODE: [(&str, &str); 14] = [
        ("tsx", "tsx"),
        ("ts-node", "ts-node"),
        ("tsc", "typescript"),
        ("nodemon", "nodemon"),
        ("concurrently", "concurrently"),
        ("cross-env", "cross-env"),
        ("dotenv", "dotenv-cli"),
        ("dotenvx", "@dotenvx/dotenvx"),
        ("run-p", "npm-run-all"),
        ("run-s", "npm-run-all"),
        ("serve", "serve"),
        ("bun", "bun"),
        ("pnpm", "pnpm"),
        ("nest", "@nestjs/cli"),
    ];
    let of = |table: &[(&'static str, &'static str)]| {
        let known = table.iter().find(|(tool, _)| *tool == name);
        known.map(|(_, package)| *package)
    };
    of(&SYSTEM)
        .map(Tool::System)
        .or_else(|| of(&NODE).map(Tool::Node))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_holds_the_part_of_a_services_address_that_its_name_says() {
        let address = "postgresql://kite:p%40ss@db:5432/kites?sslmode=disable";
        for (name, value) in [
            ("DB_HOST", "db"),
            ("DATABASE_PORT", "5432"),
            ("PGUSER", "kite"),
            ("dbPassword", "p@ss"),
            ("STORE_POSTGRES_DB", "kites"),
            ("POSTGRES_DATABASE_NAME", "kites"),
            ("SQL_SERVER", "db"),
        ] {
            let (kind, part) = part_of_service(name, "postgres").expect(name);
            assert_eq!(kind, "postgres", "{name}");
            assert_eq!(part.of(address).as_deref(), Some(value), "{name}");
        }
        let of = |name| part_of_service(name, "sqlite");
        assert_eq!(of("QUEUE_REDIS_PORT"), Some(("redis", Part::Port)));
        assert_eq!(Part::Port.of("redis://redis:6379"), Some("6379".to_owned()));
        assert_eq!(of("MONGO_DB_NAME"), Some(("mongo", Part::Database)));
        assert_eq!(of("MYSQL_ROOT_PASSWORD"), Some(("mysql", Part::Password)));
        for other in [
            "DB_HOST",
            "HOST",
            "PORT",
            "SMTP_HOST",
            "APP_NAME",
            "PGP_PASSWORD",
            "REDIS_PASSWORD",
            "MONGO_USER",
            "DATABASE_URL",
        ] {
            assert_eq!(of(other), None, "{other}");
        }
    }

    #[test]
    fn values_have_the_form_that_was_asked_for_and_belong_to_one_run() {
        let of = |name: &str, form: &str| value_of(name, form).unwrap();
        assert_eq!(of("X_KEY", "hex:48").len(), 48);
        assert_eq!(of("X_KEY", "chars:33").len(), 33);
        assert!(of("X_KEY", "min:80").len() >= 80);
        assert_eq!(of("X_KEY", "base64:32").len(), 44);
        let parts: Vec<usize> = of("X_ID", "uuid").split('-').map(str::len).collect();
        assert_eq!(parts, [8, 4, 4, 4, 12]);
        assert!(of("X_SID", "prefix:AC").starts_with("AC"));
        assert!(of("BOT_TOKEN", "token:telegram").starts_with("123456789:"));
        assert_eq!(of("WORKERS", "number:1-4"), "4");
        assert_eq!(of("STORE", "one-of:s3|memory|gcs"), "memory");
        assert_eq!(
            value_of("AUTH_MODE", "one-of:none|disabled"),
            None,
            "each opens it"
        );
        assert_eq!(
            of("KITE_ENV", "one-of:development|staging|production"),
            "production"
        );
        assert_eq!(value_of("KITE_ENV", "one-of:dev|test"), None);
        assert_eq!(of("SKIP_AUTH", "one-of:true|false"), "false");
        let secret = of("SESSION_SECRET", "text");
        assert_ne!(
            secret,
            of("SESSION_SECRET", "text"),
            "another one in every run"
        );
        for word in ["spector", "placeholder", "change", "test", "secret"] {
            assert!(!secret.contains(word), "{secret}");
        }
    }

    #[test]
    fn an_example_is_filled_and_loses_what_opens_the_app() {
        let text = "module.exports = {\n  port: 3000,\n  sessionSecret: 'change-me', // yours\n  apiKey: 'YOUR_API_KEY',\n  disableAuth: true,\n  store: require('./store'),\n  title: 'Kite',\n};\n";
        let (made, names) = filled("config.template.js", text);
        assert_eq!(names, ["sessionSecret", "apiKey", "disableAuth"]);
        assert!(
            !made.contains("change-me") && !made.contains("YOUR_API_KEY"),
            "{made}"
        );
        for kept in [
            "port: 3000,",
            "disableAuth: false,",
            "require('./store'),",
            "title: 'Kite',",
            "', // yours",
        ] {
            assert!(made.contains(kept), "{kept}: {made}");
        }
        let json = "{\n  \"key\": \"<your key>\",\n  \"origins\": [\"*\"],\n  \"port\": 1\n}\n";
        let (made, names) = filled("app.sample.json", json);
        assert_eq!(names, ["key"]);
        assert!(
            serde_json::from_str::<serde_json::Value>(&made).is_ok(),
            "{made}"
        );
    }
}
