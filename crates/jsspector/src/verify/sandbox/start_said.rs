//! What the lines of an app's output say, word by word: names of settings, forms of values, paths,
//! commands. Nothing here looks at a file or knows what will be done about it (see `start_needs`).
//!
//! Lists of phrases are written as one text with `|` between them, as an app would say them in
//! small letters.

/// Whether `text` holds one of the phrases of `list`.
pub(super) fn has(text: &str, list: &str) -> bool {
    list.split('|').any(|phrase| text.contains(phrase))
}

/// The output without the colours of a terminal.
pub(super) fn plain_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("\u{1b}[") {
        out.push_str(&rest[..at]);
        let after = &rest[at + 2..];
        let end = after.find(|c: char| c.is_ascii_alphabetic());
        rest = end.map_or("", |end| &after[end + 1..]);
    }
    out.push_str(rest);
    out
}

pub(super) fn word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

pub(super) fn path_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b'@' | b'+')
}

/// The name at the start of `text`.
pub(super) fn word_at(text: &str) -> &str {
    let end = text.bytes().position(|byte| !word_byte(byte));
    &text[..end.unwrap_or(text.len())]
}

pub(super) fn digits(text: &str) -> &str {
    let end = text.bytes().position(|byte| !byte.is_ascii_digit());
    &text[..end.unwrap_or(text.len())]
}

/// Whether a name is written as settings are: `SHOP_KEY`.
pub(super) fn capitals(name: &str) -> bool {
    name.len() >= 3
        && name.starts_with(|first: char| first.is_ascii_uppercase() || first == '_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        && name.bytes().any(|byte| byte.is_ascii_uppercase())
}

/// What stands between `before` and the next `after`.
pub(super) fn between<'a>(text: &'a str, before: &str, after: &str) -> Option<&'a str> {
    let rest = &text[text.find(before)? + before.len()..];
    Some(&rest[..rest.find(after)?])
}

/// The quoted text of a line (`'x'`, `"x"`, `` `x` ``), in order.
pub(super) fn quoted(line: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = line;
    while let Some(at) = rest.find(['\'', '"', '`']) {
        let mark = rest[at..].chars().next().unwrap_or('"');
        let after = &rest[at + 1..];
        let Some(end) = after.find(mark) else { break };
        found.push(&after[..end]);
        rest = &after[end + 1..];
    }
    found
}

/// The words of a text without the marks around them.
pub(super) fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '`' | ',' | '(' | ')' | '[' | ']' | '=' | ';' | '，' | '：' | '。'
            )
    })
    .map(|word| word.trim_end_matches([':', '.', '!', '?']))
    .filter(|word| !word.is_empty())
}

/// What an output says of why the app ended, in at most `most` characters: the lines that tell, not
/// the frames of a stack, the source that Node shows, or what every ending says.
pub(in crate::verify) fn telling(text: &str, most: usize) -> String {
    const EVERY: &str = "Node.js v|throw err|throw new |npm error|npm ERR!|node:internal|Lifecycle script|\
        requireStack|triggerUncaughtException";
    let text = plain_text(text);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| line.chars().any(char::is_alphabetic) && !frame(line) && !has(line, EVERY))
        .collect();
    let error = |line: &&&str| line.contains("Error: ") || line.contains("Error [");
    let tells = |line: &&&str| wants(line) || has(&line.to_lowercase(), "error|fatal|usage");
    let at = lines
        .iter()
        .rposition(|line| error(&line))
        .or_else(|| lines.iter().rposition(|line| tells(&line)));
    let shown: Vec<&str> = match at {
        // What stands below an error of Node's are its fields; above another line, its reason.
        Some(at) if lines.get(at).is_some_and(|line| error(&line)) => {
            lines.iter().skip(at).take(2).copied().collect()
        }
        Some(at) => lines
            .iter()
            .skip(at.saturating_sub(1))
            .take(3)
            .copied()
            .collect(),
        None => lines.iter().rev().take(2).rev().copied().collect(),
    };
    shown.join(" / ").chars().take(most).collect()
}

/// A line of a stack trace, which names places and not needs.
pub(super) fn frame(line: &str) -> bool {
    let line = line.trim_start();
    ["at ", "... ", "^", "~", "|"]
        .iter()
        .any(|start| line.starts_with(start))
}

/// A line that only warns: the app went on after it.
pub(super) fn warns(line: &str) -> bool {
    let start: String = line.chars().take(70).collect::<String>().to_lowercase();
    start.starts_with("warn")
        || has(
            &start,
            "[warn| warn |warning|level=warn|\"warn|[debug|-debug]| debug | trace |\"debug\"| info |[info|\
             level=info|\"info\"|deprecated",
        )
}

/// The help for an option, which names the variable that sets it too: `--region value  AWS region
/// [$APP_REGION]`. It asks for nothing.
pub(super) fn option_help(line: &str) -> bool {
    let start = line.trim_start();
    start.starts_with("[env:")
        || start.starts_with('-')
            && !start.starts_with("- ")
            && (line.contains("[$") || line.contains("[env") || start.contains("  "))
}

/// Words on a line that says that something is wanted, in the languages that apps were seen to
/// speak.
const WANTS: &str = "\
    missing|required|require |requires|must |not set|n't set|unset|empty|invalid|expected|expects|\
    need|not found|undefined|no value|provide|set |give |pass |define|specify|specified|\
    not configured|not usable|should |is not|are not|parse|could not resolve|at least|the same|\
    accept|still has|failed|wanted|notpresent|holds |too short|not valid|unknown|has no |replace every|\
    fehlt|fehlen|erforderlich|muss |nicht gesetzt|nicht definiert|setzen|manque|manquant|requis|\
    incompl|falta|obligatori|requerid|brak|wymagan|kosong|wajib|mancant|manca|necessari|sakna|\
    ontbreekt|vereist|eksik|gerekli|belum|isi env|harus |defina|ausente|necesita|obrigat|chybí|\
    hiányzik";

/// Whether a line asks for something. One in another script is taken for one that does.
pub(super) fn wants(line: &str) -> bool {
    has(&line.to_lowercase(), WANTS)
        || line
            .chars()
            .any(|c| c.is_alphabetic() && u32::from(c) > 0x370)
}

/// Whether the sentence of a line that asks for something ends on the next one.
pub(super) fn goes_on(line: &str) -> bool {
    wants(line)
        && !line
            .trim_end()
            .ends_with(['.', ':', ')', '}', ']', ';', '!'])
}

/// A setting's name on a line: where it stands, and the value that the line offers for it
/// (`NAME=true`).
pub(super) struct Named {
    pub(super) name: String,
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) offered: Option<String>,
}

/// Capitals that are an error's code or a word, not a setting.
fn code(name: &str) -> bool {
    const STARTS: &str = "ERR_|HTTP_|SIG_|E_|SQLSTATE|SQLITE_|CONFIG_ERROR|MODULE_|FST_";
    const ENDS: &str = "_ERROR|_ERR|_FAILED|_FAILURE|_EXCEPTION|_NOT_FOUND|_REFUSED|_AGAIN|\
        _INVALID_KEYLEN|_MISSING|_REQUIRED|_INVALID";
    const WORDS: &str = "UTF_8|ISO_8859_1|NOT_FOUND|READ_ONLY|MODULE_NOT_FOUND";
    STARTS.split('|').any(|start| name.starts_with(start))
        || ENDS.split('|').any(|end| name.ends_with(end))
        || WORDS.split('|').any(|word| word == name)
}

/// The settings that a line names: capitals with an underscore, or any capitals that it calls one
/// (`the variable TOKEN`, `TOKEN is not set in the environment`). A name that goes on with something
/// else (`TOKEN$(…)`, `SHOP_<NAME>_KEY`) is none.
pub(super) fn named(line: &str) -> Vec<Named> {
    let mut found: Vec<Named> = Vec::new();
    let mut at = 0;
    while let Some(rest) = line.get(at..).filter(|rest| !rest.is_empty()) {
        let Some(step) = rest.bytes().position(word_byte) else {
            break;
        };
        let start = at + step;
        let name = word_at(&line[start..]);
        at = start + name.len();
        if !capitals(name) || code(name) || name.ends_with('_') {
            continue;
        }
        let before = line[..start]
            .trim_end_matches(['"', '\'', '`', '$', '{', ' ', ':'])
            .to_ascii_lowercase();
        let after = line[at..].trim_start_matches(['"', '\'', '`']);
        let missing = [
            " is not ",
            " is missing",
            " is required",
            " must be ",
            " is undefined",
        ];
        let called = ["variable", "env var", "envvar", "variables", "setting"]
            .iter()
            .any(|word| before.ends_with(word))
            || missing.iter().any(|word| after.starts_with(word))
                && has(&line.to_ascii_lowercase(), "environment|.env")
            || found.last().is_some_and(|last| {
                let between = line[last.end..start].trim_matches(['"', '\'', '`', ' ']);
                matches!(between, "," | "and" | ", and")
            });
        let previous = line[..start].chars().next_back();
        let next = line[at..].chars().next();
        let joined = matches!(
            previous,
            Some('/' | '\\' | '@' | '#' | '%' | '&' | '.' | '-' | '<' | '>')
        ) || matches!(next, Some('$' | '(' | '/' | '\\' | '-' | '&' | '@' | '<'));
        let member =
            next == Some('.') && line[at + 1..].starts_with(|c: char| c.is_ascii_alphanumeric());
        if !(name.contains('_') || called) || joined || member {
            continue;
        }
        let offered = (next == Some('=')).then(|| {
            let value = line[at + 1..]
                .split([' ', ',', ')', ';', '`', '"', '\''])
                .next();
            value.unwrap_or_default().trim_end_matches('.').to_owned()
        });
        if !found.iter().any(|known| known.name == name) {
            found.push(Named {
                name: name.to_owned(),
                start,
                end: at,
                offered,
            });
        }
    }
    found
}

fn count(text: &str) -> Option<usize> {
    text.parse::<usize>()
        .ok()
        .filter(|count| (1..=4096).contains(count))
}

/// The number that stands before one of `units` (`32 characters`, `16 个字符`), and what is written
/// before it.
fn number_before<'a>(text: &'a str, units: &str) -> Option<(usize, &'a str)> {
    units.split('|').find_map(|unit| {
        text.match_indices(unit).find_map(|(at, _)| {
            let before = text[..at].trim_end_matches([' ', '-', '个', '\u{a0}']);
            let length = before.bytes().rev().take_while(u8::is_ascii_digit).count();
            let (rest, number) = before.split_at(before.len() - length);
            Some((count(number)?, rest))
        })
    })
}

/// The first number after one of `words`, at most a few characters on.
pub(super) fn number_after(text: &str, words: &str) -> Option<usize> {
    words.split('|').find_map(|word| {
        text.match_indices(word).find_map(|(at, _)| {
            let rest = text[at + word.len()..].trim_start_matches([' ', ':', '=', '(', '"', '\'']);
            count(digits(rest))
        })
    })
}

const LEAST: &str = "\
    at least|minimum|min |min. |no less than|longer than|>=|mindestens|не менее|минимум|mínimo|\
    minimo|au moins|almeno|minstens|至少|不少于|최소|co najmniej|en az|minimal|less than|shorter than";
const CHARACTERS: &str = "\
    characters|character|chars|char |symbols|zeichen|znak|caracteres|caractères|caratteri|символ|\
    字符|个字符|文字|글자|자 |karakter|tekens|tecken|letters";
const HEX: &str = "hex|lowercase hex|karakter hex|characters hex";

/// The form that a text asks a value to have, in the words of the table; `None` when it says nothing
/// of it.
pub(super) fn form_in(text: &str) -> Option<String> {
    let lower = text.to_lowercase();
    let says = |list: &str| has(&lower, list);
    let form = |form: &str| Some(form.to_owned());
    if says("absolute path|must be absolute") {
        return form("path");
    }
    if let Some((count, _)) = number_before(&lower, HEX) {
        return Some(format!("hex:{count}"));
    }
    if let Some(bytes) = number_after(&lower, "rand -hex") {
        return Some(format!("hex:{}", bytes * 2));
    }
    if says("hex") {
        // `a 32-byte hex key`, `64 characters (hex)`.
        let bytes = number_before(&lower, "byte").map(|(count, _)| count * 2);
        let count = bytes.or_else(|| number_before(&lower, CHARACTERS).map(|(count, _)| count));
        return Some(format!("hex:{}", count.unwrap_or(64)));
    }
    if says("base64") {
        let bytes = number_before(&lower, "byte")
            .map(|(count, _)| count)
            .or_else(|| number_after(&lower, "rand -base64"));
        return Some(format!("base64:{}", bytes.unwrap_or(32)));
    }
    if says("guid|uuid") {
        return form("uuid");
    }
    if says("true or false|true/false|a boolean|boolean value|expected boolean") {
        return form("bool");
    }
    if let Some(choices) = choices(text) {
        return Some(format!("one-of:{}", choices.join("|")));
    }
    if let Some((bits, before)) = number_before(&lower, "bits|bit") {
        // The size that is asked for, not the one that was found (`is 0 bits … >= 256 bits`).
        let wanted = number_after(&lower, ">=").unwrap_or(bits);
        if wanted >= 64 && !before.is_empty() {
            return Some(format!("min:{}", wanted.div_ceil(8)));
        }
    }
    if let Some((count, before)) = number_before(&lower, CHARACTERS) {
        let before = before.trim_end();
        let least = LEAST
            .split('|')
            .any(|word| before.ends_with(word.trim_end()));
        let least = least || says("or more|or longer");
        return Some(format!("{}:{count}", if least { "min" } else { "chars" }));
    }
    if let Some(count) = number_after(&lower, LEAST).filter(|_| says("length|long|bytes|size")) {
        return Some(format!("min:{count}"));
    }
    if says("only https|https://|https url|adresse https|https address|https only")
        && !says("http or https|http://|http(s)")
    {
        return form("url:https");
    }
    if says(
        "valid url|invalid url|http or https|http(s)|absolute url|a url|http://|valid uri|invalid uri",
    ) {
        return form("url");
    }
    if says("email|e-mail|adresse électronique|correo electr") {
        return form("email");
    }
    if says(
        "whole number|a number|an integer|expected number|integer value|numeric|number from|must be a port",
    ) {
        let range = lower.split_once("from ").and_then(|(_, rest)| {
            let mut numbers = rest
                .split(|c: char| !c.is_ascii_digit())
                .filter(|part| !part.is_empty());
            Some((numbers.next()?, numbers.next()?))
        });
        return Some(range.map_or("number".to_owned(), |(low, high)| {
            format!("number:{low}-{high}")
        }));
    }
    if says("json") {
        let list = text.contains("[{") || text.contains("[\"") || says("list|array");
        return form(if list { "json-list" } else { "json" });
    }
    if says("be a directory|existing directory|a folder|a directory|existing folder") {
        return form("dir");
    }
    if says("asymmetric key|pem |pem-encoded|pem format|private key in") {
        return form("pem");
    }
    None
}

/// The values that a line allows: `must be one of: a, b, c`, `should be 'local', 's3' or 'azure'`,
/// `expected one of [a b]`, `"a"|"b"`.
fn choices(text: &str) -> Option<Vec<String>> {
    const ASKED: &str = "\
        one of the following|must be one of|expected one of|one of:|one of [|one of (|one of '|\
        one of \"|allowed values|valid values|possible values|not in choices|must be either|\
        should be either";
    let lower = text.to_lowercase();
    let at = ASKED.split('|').find_map(|words| {
        let end = words.trim_end_matches(['\'', '"', '[', '(']).len();
        lower.find(words).map(|at| at + end)
    })?;
    let rest = text.get(at..)?.trim_start_matches([':', ' ']);
    let rest = rest
        .strip_prefix("are")
        .or_else(|| rest.strip_prefix("is"))
        .unwrap_or(rest)
        .trim_start_matches([':', ' ']);
    // To the end of the sentence, or to what was found instead.
    let end = [
        ". ",
        " (got",
        " got ",
        ", got",
        "; ",
        " but ",
        ", received",
        "\n",
    ]
    .iter()
    .filter_map(|end| rest.find(end))
    .min();
    let named: Vec<String> = rest[..end.unwrap_or(rest.len())]
        .trim_matches(['[', ']', '(', ')', '{', '}', '.', ' '])
        .split([',', '|', ' ', '/'])
        .map(|word| word.trim_matches(['\'', '"', '`', ' ', '[', ']', '.']))
        .filter(|word| !word.is_empty() && !["or", "and", "either"].contains(word))
        .map(str::to_owned)
        .collect();
    let plain = |word: &String| {
        word.len() <= 40
            && word
                .bytes()
                .all(|byte| word_byte(byte) || matches!(byte, b'-' | b'.' | b':'))
            && !(word.contains('_') && capitals(word))
    };
    ((2..=30).contains(&named.len()) && named.iter().all(plain)).then_some(named)
}

/// Whether `form` is one that a value is made of.
pub(super) fn form_is_known(form: &str) -> bool {
    const FORMS: &str = "text number port bool url origin email host dir path uuid hex base64 min \
        chars pem json-list json json-object list one-of token prefix";
    let kind = form.split(':').next().unwrap_or_default();
    form.len() <= 120 && FORMS.split_ascii_whitespace().any(|known| known == kind)
}

/// Whether a value that is there already has the form that is asked for.
pub(super) fn fits(value: &str, form: &str) -> bool {
    let (kind, rest) = form.split_once(':').unwrap_or((form, ""));
    let length = || rest.parse::<usize>().ok();
    match kind {
        "number" | "port" => value.parse::<i64>().is_ok(),
        "min" => length().is_some_and(|least| value.len() >= least),
        "chars" | "hex" => length().is_some_and(|count| value.len() == count),
        "one-of" => rest.split('|').any(|choice| choice == value),
        "text" | "host" | "email" => true,
        "url" | "origin" => value.contains("://"),
        _ => false,
    }
}

/// Whether a value of an example only says that it is to be replaced.
pub(super) fn is_filler(value: &str) -> bool {
    has(
        &value.to_ascii_lowercase(),
        "change|replace|your-|your_|<|xxx|todo|placeholder|...|${|random-here|here>|__required__",
    ) || value.to_ascii_lowercase().starts_with("your")
}

/// The names that projects give their example of an environment.
pub(super) const ENV_EXAMPLES: [&str; 6] = [
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    "env.example",
    ".env.defaults",
];

/// The endings of a project's own code.
pub(super) const CODE: [&str; 8] = [".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx"];

pub(super) fn is_code(name: &str) -> bool {
    CODE.iter().any(|ending| name.ends_with(ending))
}

/// The TypeScript sources that a compiler makes the module `path` from.
pub(super) fn typescript_of(path: &str) -> Vec<String> {
    [
        (".js", ".ts"),
        (".js", ".tsx"),
        (".mjs", ".mts"),
        (".cjs", ".cts"),
    ]
    .iter()
    .filter_map(|(made, source)| Some(format!("{}{source}", path.strip_suffix(made)?)))
    .collect()
}

/// The package that a module's name belongs to: `@kite/shared` of `@kite/shared/dist/index.js`.
pub(super) fn package_of(module: &str) -> &str {
    let parts = if module.starts_with('@') { 2 } else { 1 };
    let end = module.match_indices('/').nth(parts - 1).map(|(at, _)| at);
    &module[..end.unwrap_or(module.len())]
}

/// A path without a step that leaves it: `None` when it leaves, or is not plain.
pub(super) fn own_parts(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/').filter(|part| !matches!(*part, "" | ".")) {
        if part == ".." {
            parts.pop()?;
        } else {
            parts.push(part);
        }
    }
    let path = parts.join("/");
    let plain = !path.is_empty()
        && path.len() <= 240
        && path
            .bytes()
            .all(|byte| path_byte(byte) || matches!(byte, b'[' | b']' | b'(' | b')'));
    plain.then_some(path)
}

/// A path that the app named, relative to the repository when it lies in the app's copy of it, else
/// absolute; one that climbs out of its folder keeps its steps. `None` for one that is not plain.
pub(super) fn own_path(path: &str) -> Option<String> {
    let path = path.trim_start_matches("file://").trim_start_matches("./");
    let path = path.strip_prefix("/app/").unwrap_or(path);
    let plain = !path.is_empty() && path.len() <= 200 && path.bytes().all(path_byte);
    // `../../config/default.yml` is looked for above the app's folder; `/app/../../root` leaves.
    let climbs = path.matches("../").count();
    let inside = !path
        .trim_start_matches("../")
        .split('/')
        .any(|part| part == "..");
    let kept = climbs == 0 || !path.starts_with('/') && climbs <= 3 && path.starts_with("../");
    (plain && inside && kept).then(|| path.trim_end_matches('/').to_owned())
}

/// The folder that a build writes, for a path in one. `None` for a path in none.
pub(super) fn built(path: &str) -> Option<String> {
    const BUILT: [&str; 9] = [
        "dist",
        "build",
        ".next",
        "out",
        "dist-server",
        ".output",
        ".svelte-kit",
        ".nuxt",
        "lib-dist",
    ];
    let mut whole = String::new();
    for part in path.split('/') {
        if !whole.is_empty() {
            whole.push('/');
        }
        whole.push_str(part);
        if BUILT.contains(&part) {
            return Some(whole);
        }
    }
    None
}

/// Phrases of a line that says that a file or a folder is not there.
pub(super) const MISSING: &str = "\
    no such file or directory|file does not exist|filenotfound|file not found|not found at|\
    does not exist|cannot be opened|缺少|不存在|找不到|見つかりません|не найден|nicht gefunden|\
    introuvable|no existe|não encontrado|enoent|missing config file|missing configuration file|\
    config file is missing|no config file";

const CONFIG: [&str; 9] = [
    "toml",
    "yaml",
    "yml",
    "json",
    "ini",
    "conf",
    "properties",
    "cfg",
    "env",
];

/// The path that a line says is missing, or may not be written; else one of the few lines before it
/// (`reading conf/x.json`, and the reason further down).
pub(super) fn path_in<'a>(line: &'a str, before: &[&'a str]) -> Option<&'a str> {
    for (start, end) in [
        ("access '", "'"),
        ("path '", "'"),
        ("directory: '", "'"),
        ("open '", "'"),
        ("mkdir '", "'"),
        ("scandir '", "'"),
        ("stat '", "'"),
        ("denied: '", "'"),
        ("denied: \"", "\""),
        ("missing: ", " "),
        ("missing: ", "."),
    ] {
        let path = between(line, start, end)
            .filter(|path| path.contains(['/', '.']) && !path.contains(' '));
        if let Some(path) = path {
            return Some(path.trim_end_matches([',', ':', '.']));
        }
    }
    let ending = |word: &str| {
        let last = word.rsplit('/').next().unwrap_or(word);
        last.rsplit_once('.')
            .filter(|(stem, _)| !stem.is_empty())
            .map(|(_, ending)| ending.to_owned())
    };
    let file = |word: &str| {
        ending(word).is_some_and(|ending| {
            CONFIG.contains(&ending.as_str())
                || word.contains('/')
                    && (2..=8).contains(&ending.len())
                    && ending.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
    };
    let named = |line: &'a str| {
        words(line).find(|word| {
            let path = file(word)
                || ["/", "./", "../"]
                    .iter()
                    .any(|start| word.starts_with(start));
            path && word.len() > 2 && !word.contains("://") && word.bytes().all(path_byte)
        })
    };
    named(line).or_else(|| before.iter().rev().find_map(|line| named(line)))
}

/// The folder that an app may be given to write in, for a path that it was refused: in its own tree,
/// or an empty one of its own outside. Never one of the system, and none that is hidden.
pub(super) fn folder_to_write(path: &str) -> Option<String> {
    let own = own_path(path)?;
    let last = own.rsplit('/').next().unwrap_or(&own);
    let folder = if last.contains('.') && !last.starts_with('.') {
        own.rsplit_once('/').map_or("", |(folder, _)| folder)
    } else {
        &own
    };
    let allowed = if folder.starts_with('/') {
        may_be_mounted(folder)
    } else {
        !folder.is_empty()
            && !folder.starts_with("..")
            && !folder
                .split('/')
                .any(|part| part == ".git" || part == ".ssh")
    };
    allowed.then(|| folder.to_owned())
}

/// Whether the sandbox may give the app an empty folder of its own at this absolute path: one that
/// is neither the system's nor the verifier's.
pub(super) fn may_be_mounted(folder: &str) -> bool {
    const SYSTEM: [&str; 16] = [
        "bin", "boot", "dev", "etc", "home", "lib", "lib64", "media", "proc", "root", "run",
        "sbin", "sys", "tmp", "usr", "app",
    ];
    let mut parts = folder.trim_start_matches('/').split('/');
    let first = parts.next().unwrap_or_default();
    // `/var/lib/kite` is the app's, `/var` and `/var/lib` are not.
    let deep = folder.matches('/').count();
    let own = match first {
        "var" => deep >= 3 && !folder.starts_with("/var/run"),
        first => !SYSTEM.contains(&first) && !first.starts_with("jss-"),
    };
    let plain = folder.starts_with('/')
        && folder.len() <= 200
        && !folder.contains("//")
        && !folder.contains("/.")
        && folder.bytes().all(path_byte);
    plain && own && !first.is_empty()
}

/// Whether what stands around a setting that is read uses it for a question alone.
pub(super) fn only_asks(before: &str, after: &str) -> bool {
    let after = after.trim_start_matches(['"', '\'', ')', ']', ' ']);
    let calls = [".toLowerCase()", ".trim()", ".toString()"];
    let after = calls
        .iter()
        .find_map(|call| after.strip_prefix(call))
        .unwrap_or(after)
        .trim_start_matches([')', ' ']);
    if ["Boolean(", "parseBoolean(", "parseBool("]
        .iter()
        .any(|call| before.ends_with(call))
        || before.ends_with("!!")
    {
        return true;
    }
    if let Some(other) = after
        .strip_prefix("==")
        .or_else(|| after.strip_prefix("!="))
    {
        let other = other.trim_start_matches('=').trim();
        let words = "\"\"|''|\"0\"|\"1\"|'0'|'1'|\"true\"|'true'|\"false\"|'false'|undefined|null";
        return words.split('|').any(|word| other.starts_with(word));
    }
    let asks = before
        .split([' ', '(', '!'])
        .any(|word| ["if", "while", "assert"].contains(&word));
    let passed_on = before
        .strip_suffix('(')
        .is_some_and(|rest| rest.ends_with(|last: char| last.is_ascii_alphanumeric()));
    let used = before.trim_end().ends_with(['=', ',', ':']);
    let ends = after.is_empty()
        || ["{", "&&", "||", "?", "throw", "return", "process.exit", ";"]
            .iter()
            .any(|next| after.starts_with(next));
    asks && !passed_on && !used && ends
}

/// Whether a line of source gives `name` a value: `name = …`, `name: …`.
pub(super) fn assigns(line: &str, name: &str) -> bool {
    line.match_indices(name).any(|(at, _)| {
        let before = line[..at].bytes().next_back();
        let after = line[at + name.len()..].trim_start();
        !before.is_some_and(word_byte)
            && (after.starts_with(':') || after.starts_with('=') && !after.starts_with("=="))
    })
}

/// The lines of the condition that the line `at` stands under, from its `if` on.
pub(super) fn condition_above<'a>(lines: &[&'a str], at: usize) -> Vec<&'a str> {
    let above: Vec<&str> = lines.iter().take(at).rev().take(15).copied().collect();
    let asks = |line: &&str| {
        let line = line.trim_start().trim_start_matches("} else ");
        line.starts_with("if (") || line.starts_with("if(")
    };
    let from = above.iter().position(asks);
    let count = from.map_or(0, |from| from + 1);
    above.into_iter().take(count).rev().collect()
}

/// The lines of the objects that `line`, the one at `at`, uses by a name that was given to them above:
/// those of `options` for `new Strategy(options, done)`.
pub(super) fn defined_above<'a>(lines: &[&'a str], at: usize, line: &str) -> Vec<&'a str> {
    let mut found = Vec::new();
    for name in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if name.len() < 4 {
            continue;
        }
        let from = lines
            .iter()
            .take(at.saturating_sub(1))
            .position(|line| assigns(line, name) && line.trim_end().ends_with(['{', '(', '[']));
        let Some(from) = from else { continue };
        let block = lines.iter().skip(from + 1).take(30);
        let block = block.take_while(|line| !line.starts_with(['}', ')', ']']));
        found.extend(block.copied());
    }
    found
}

/// Whether a line of source has a value of its own for what it reads: `process.env.X || 'local'`, and
/// not `|| ''` or the next question of a condition.
pub(super) fn has_default(line: &str) -> bool {
    ["||", "??"].iter().any(|or| {
        line.split(or).skip(1).any(|rest| {
            let rest = rest.trim_start();
            let quote = rest
                .chars()
                .next()
                .filter(|c| matches!(c, '\'' | '"' | '`'));
            match quote {
                Some(quote) => !rest[1..].starts_with(quote),
                None => {
                    rest.starts_with(|c: char| c.is_ascii_alphanumeric())
                        && !["process.env", "undefined", "null"]
                            .iter()
                            .any(|none| rest.starts_with(none))
                }
            }
        })
    })
}

/// The settings that a source requires in the same way as `name`: as the only argument of the same
/// function (`need('SHOP_TOKEN')`), or beside it in a list of names.
pub(super) fn required_like(text: &str, name: &str, quote: char) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let shown = format!("{quote}{name}{quote}");
    for (at, _) in text.match_indices(&shown) {
        let before = text[..at].trim_end();
        if let Some(call) = before.strip_suffix('(') {
            let callee: String = call
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
                .collect();
            let callee: String = callee.chars().rev().collect();
            // A plain read asks for nothing by itself.
            let last = callee.rsplit('.').next().unwrap_or(&callee);
            if callee.is_empty()
                || ["get", "env", "log", "error", "warn", "includes"].contains(&last)
            {
                continue;
            }
            for (at, _) in text.match_indices(&format!("{callee}({quote}")) {
                let rest = &text[at + callee.len() + 2..];
                let other = word_at(rest);
                let alone = rest[other.len()..].starts_with(quote);
                if alone && capitals(other) {
                    found.push(other.to_owned());
                }
            }
            continue;
        }
        // The list that the name stands in: nothing but names, quotes and commas around it.
        let inside = |c: char| {
            c.is_whitespace() || c.is_ascii_alphanumeric() || matches!(c, '_' | ',' | '"' | '\'')
        };
        let open = text[..at].rfind(|c: char| !inside(c));
        let close = text[at..].find(|c: char| !inside(c)).map(|end| at + end);
        if let (Some(open), Some(close)) = (open, close)
            && text[open..].starts_with('[')
            && text[close..].starts_with(']')
        {
            let names = quoted(&text[open + 1..close]);
            found.extend(
                names
                    .into_iter()
                    .filter(|name| capitals(name))
                    .map(str::to_owned),
            );
        }
    }
    found
}

/// The settings without which a source ends the app: `if (!process.env.SHOP_KEY) throw …`.
pub(super) fn demanded(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let asks = line.contains("if (") || line.contains("if(");
        if !asks || !line.contains("!process.env.") {
            continue;
        }
        let ends = lines
            .iter()
            .skip(at)
            .take(4)
            .any(|line| has(line, "throw |process.exit("));
        if ends {
            let names = line.split("!process.env.").skip(1).map(word_at);
            found.extend(names.map(str::to_owned));
        }
    }
    found
}

/// What follows `usage:` on a line that says it at its start, or after the app's own words.
pub(super) fn usage_line(line: &str) -> Option<&str> {
    let lower = line.to_ascii_lowercase();
    let at = lower
        .find("usage:")
        .filter(|at| *at == 0 || lower[..*at].ends_with(": "))?;
    line.get(at + "usage:".len()..).map(str::trim)
}

/// Subcommands that start a server, most specific first.
const SERVES: [&str; 12] = [
    "serve",
    "server",
    "serve-http",
    "webserver",
    "start",
    "web",
    "http",
    "api",
    "run",
    "daemon",
    "up",
    "listen",
];

/// The subcommand that serves, when the output is the usage page of a command line that wants one.
/// `None` when the output is anything else, or lists no such command.
pub(super) fn serving_subcommand(output: &str) -> Option<String> {
    let mut listed: Vec<String> = Vec::new();
    let (mut in_commands, mut in_usage) = (false, false);
    for line in output.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        // `Usage:` on a line of its own, and below it `app serve [flags]`: the word after the name.
        if in_usage {
            in_usage = line.starts_with([' ', '\t']) && !trimmed.is_empty();
            let word = trimmed.split_whitespace().nth(1).filter(|_| in_usage);
            listed.extend(
                word.filter(|word| !word.starts_with('-'))
                    .map(str::to_owned),
            );
        }
        if lower == "usage:" {
            in_usage = true;
            continue;
        }
        if lower.ends_with("commands:") {
            in_commands = true;
            continue;
        }
        if in_commands {
            in_commands = line.starts_with([' ', '\t']) && !trimmed.is_empty();
            let word = trimmed.split_whitespace().next().filter(|_| in_commands);
            listed.extend(word.map(|word| word.trim_end_matches(',').to_owned()));
        }
        // `Usage: app <serve|migrate>`: the words after the app's name, alternatives split.
        let words = usage_line(trimmed).map(|rest| rest.split_whitespace().skip(1));
        for word in words.into_iter().flatten() {
            if word.starts_with(['-', '[']) {
                continue;
            }
            let inner = word.trim_matches(['<', '>', '(', ')', '{', '}']);
            listed.extend(inner.split(['|', ',']).map(str::to_owned));
        }
    }
    SERVES
        .iter()
        .find(|wanted| listed.iter().any(|name| name == *wanted))
        .map(|name| (*name).to_owned())
}

/// The form of the value of an option that is required: by its placeholder (`<DIR>`), its name, and
/// what the page says of it.
pub(super) fn option_form(option: &str, page: &[&str]) -> &'static str {
    let (name, placeholder) = option.split_once(' ').unwrap_or((option, ""));
    let help = page
        .iter()
        .find(|line| line.split_whitespace().next() == Some(name))
        .map(|line| line.to_ascii_lowercase())
        .unwrap_or_default();
    let placeholder = placeholder
        .trim_matches(['<', '>', ' '])
        .to_ascii_lowercase();
    let name = name.trim_start_matches('-').to_ascii_lowercase();
    let last = name.rsplit(['-', '_']).next().unwrap_or(&name);
    match (placeholder.as_str(), last) {
        ("dir" | "directory" | "folder", _) | (_, "dir" | "directory" | "folder" | "workspace") => {
            "dir"
        }
        ("path" | "file", _) | (_, "path" | "file" | "socket") => "path",
        ("port", _) | (_, "port") => "port",
        ("url" | "uri", _) | (_, "url" | "uri") => "url",
        _ if has(&help, "directory|folder") => "dir",
        _ => "text",
    }
}

/// Whether it stopped because a name of the Internet has no address in the sandbox.
pub(super) fn online(lines: &[&str]) -> bool {
    lines.iter().any(|line| {
        // In capitals: `ModuleNotFoundError` has `ENOTFOUND` in it too.
        line.contains("ENOTFOUND")
            || has(
                &line.to_lowercase(),
                "eai_again|temporary failure in name resolution|could not resolve host|fetch failed|etimedout|enetunreach",
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_is_named_and_an_error_code_or_half_a_name_is_not() {
        let names = |line: &str| -> Vec<String> {
            named(line).into_iter().map(|named| named.name).collect()
        };
        assert_eq!(
            names("Error: SHOP_KEY and `SHOP_ID` must be set"),
            ["SHOP_KEY", "SHOP_ID"]
        );
        assert_eq!(names("the environment variable TOKEN is empty"), ["TOKEN"]);
        assert_eq!(
            names("PEPPER is not defined, give it in your environment"),
            ["PEPPER"]
        );
        assert_eq!(
            names("Missing environment variables: SALT, `PEPPER` and SUGAR"),
            ["SALT", "PEPPER", "SUGAR"]
        );
        for line in [
            "code: 'MODULE_NOT_FOUND'",
            "TypeError [ERR_INVALID_ARG_TYPE]: no",
            "variable `TOKEN$(touch /tmp/x)` is required",
            "set KITE_<LANE>_KEY",
            "NOTES_REQUIRED: give --notes",
            "TOKEN is empty",
            "ReferenceError: TOKEN is not defined",
            "/srv/SHOP_DATA/x",
        ] {
            assert!(names(line).is_empty(), "{line}: {:?}", names(line));
        }
    }

    #[test]
    fn a_text_tells_the_form_of_a_value() {
        for (text, form) in [
            ("needs 64 hex characters, 32 bytes", "hex:64"),
            ("a 32-byte hex key", "hex:64"),
            ("the output of `openssl rand -hex 16`", "hex:32"),
            ("a key of 32 bytes in base64", "base64:32"),
            ("at least 24 characters", "min:24"),
            ("exactly 32 characters", "chars:32"),
            ("expected one of \"local\"|\"cloud\"", "one-of:local|cloud"),
            ("must be one of [api, worker]", "one-of:api|worker"),
            ("expected a whole number from 1 to 16", "number:1-16"),
            ("Invalid URL", "url"),
            ("Invalid email address", "email"),
        ] {
            assert_eq!(form_in(text).as_deref(), Some(form), "{text}");
        }
        assert_eq!(form_in("is not set"), None);
    }

    #[test]
    fn a_folder_is_given_only_where_it_is_the_apps_own() {
        for (path, folder) in [
            ("/files", Some("/files")),
            ("/data/kite.db", Some("/data")),
            ("/var/lib/kite", Some("/var/lib/kite")),
            ("/app/service/attachments", Some("service/attachments")),
            ("/etc/cron.d/kite", None),
            ("/var/lib", None),
            ("/usr/local/lib", None),
            ("/root/.ssh", None),
            ("/jss-lock", None),
            ("/app/../../root/.ssh", None),
            ("../../x/y", None),
        ] {
            assert_eq!(folder_to_write(path).as_deref(), folder, "{path}");
        }
    }

    #[test]
    fn a_usage_page_names_the_command_that_serves() {
        for (page, command) in [
            (
                "Usage: heron start|build|doctor [--port 4000]",
                Some("start"),
            ),
            (
                "Usage:\n  kite serve [--exec CMD]\n  kite talk",
                Some("serve"),
            ),
            (
                "Commands:\n  init   Write a file\n  serve  Start it",
                Some("serve"),
            ),
            ("Commands:\n  demo   Show\n  walk   Walk", None),
            ("ready to serve", None),
        ] {
            assert_eq!(serving_subcommand(page).as_deref(), command, "{page}");
        }
    }

    #[test]
    fn an_empty_text_or_another_question_is_no_default() {
        for (line, default) in [
            ("const KEY = process.env.KEY || '';", false),
            ("if (!process.env.A || !process.env.B) {", false),
            ("const key = process.env.A ?? process.env.B;", false),
            ("const host = process.env.HOST || 'localhost';", true),
            ("const port = process.env.PORT ?? 3000;", true),
        ] {
            assert_eq!(has_default(line), default, "{line}");
        }
    }

    #[test]
    fn a_question_about_a_setting_is_no_use_of_it() {
        for (before, after, asks) in [
            ("if (!", ") process.exit(1);", true),
            ("if (", " === 'true') {", true),
            ("const on = !!", ";", true),
            ("const key = ", ";", false),
            ("connect(", ");", false),
            ("if (check(", ")) {", false),
        ] {
            assert_eq!(only_asks(before, after), asks, "{before}X{after}");
        }
    }
}
