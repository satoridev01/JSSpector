//! What a new test expects of the ordinary answer that only one machine or one minute gives. The
//! three scanners share this rule and its examples (`test_answers.json`).

/// What a part of a test is that may stand in an answer.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Kind {
    Text,
    /// `/^up [0-9]+ days/`
    Pattern,
    /// A number of the code.
    Number,
}

/// The words and the numbers that `content` expects of `answer` and that stand neither in the
/// `request` nor in one of the project's `files` (name and text), in the order of the test.
pub(super) fn unknown(
    request: &str,
    answer: &str,
    content: &str,
    files: impl Iterator<Item = (String, String)>,
) -> Vec<String> {
    let (sent, body) = (flat(request), flat(answer));
    let mut unknown: Vec<String> = Vec::new();
    for (text, kind) in texts(content) {
        for piece in cut(&text, kind)
            .split('\n')
            .map(flat)
            .filter(|piece| !piece.is_empty())
        {
            // The end of a text may stand inside a number (`2.47` of 2.47.3), a number of the code may not.
            if if kind == Kind::Number {
                stands(&piece, &body)
            } else {
                is_in(&piece, &body)
            } {
                let new = words(&piece)
                    .into_iter()
                    .filter(|word| !known(word, &sent, ""))
                    .collect::<Vec<_>>();
                new.into_iter().for_each(|word| {
                    if !unknown.contains(&word) {
                        unknown.push(word)
                    }
                });
            }
        }
    }
    for (name, text) in files {
        if unknown.is_empty() {
            break;
        }
        if !is_lock_file(&name) {
            let text = flat(&format!("{name} {text}"));
            unknown.retain(|word| !known(word, &sent, &text));
        }
    }
    unknown
}

/// The versions of others stand in it, and any number among them.
fn is_lock_file(name: &str) -> bool {
    let name = name.rsplit('/').next().unwrap_or(name).to_lowercase();
    [
        ".lock",
        ".lockfile",
        "-lock.json",
        "-lock.yaml",
        "-lock.yml",
    ]
    .iter()
    .any(|end| name.ends_with(end))
        || ["go.sum", "npm-shrinkwrap.json"].contains(&name.as_str())
}

/// The texts and the numbers of the code, without its comments.
pub(super) fn texts(content: &str) -> Vec<(String, Kind)> {
    let mut found = Vec::new();
    // What ends a text that has several lines.
    let mut open = None;
    for line in content.lines() {
        let (mut rest, mut before, mut sign) = (line, ' ', '(');
        if open.is_none()
            && ["#", "*", "/*"]
                .iter()
                .any(|start| line.trim_start().starts_with(start))
        {
            continue;
        }
        while let Some(first) = rest.chars().next() {
            let after = rest.get(first.len_utf8()..).unwrap_or_default();
            if let Some(end) = open {
                let (text, left) = rest
                    .split_once(end)
                    .map_or((rest, None), |(text, left)| (text, Some(left)));
                found.push((text.to_string(), Kind::Text));
                open = open.filter(|_| left.is_none());
                rest = left.unwrap_or_default();
                before = '"';
                continue;
            }
            if let Some(quotes) = ["\"\"\"", "'''", "`"]
                .into_iter()
                .find(|quotes| rest.starts_with(quotes))
            {
                open = Some(quotes);
                rest = rest.get(quotes.len()..).unwrap_or_default();
                continue;
            }
            let kind = if first == '/' {
                Kind::Pattern
            } else {
                Kind::Text
            };
            if rest.starts_with("//") || rest.starts_with("# ") && before == ' ' {
                break;
            }
            let quoted =
                ['"', '\''].contains(&first) || first == '/' && "(,=:[!&|?{;".contains(sign);
            if let Some((text, left)) = up_to(after, first).filter(|_| quoted) {
                found.push((text.to_string(), kind));
                (rest, before, sign) = (left, first, first);
                continue;
            }
            if first.is_ascii_digit() && !before.is_alphanumeric() && before != '_' {
                let end = rest.char_indices().find(|(at, character)| {
                    !character.is_alphanumeric()
                        && *character != '_'
                        && !(*character == '.'
                            && rest.get(at + 1..).is_some_and(|rest| {
                                rest.starts_with(|next: char| next.is_ascii_digit())
                            }))
                });
                let (number, left) = rest
                    .split_at_checked(end.map_or(rest.len(), |(at, _)| at))
                    .unwrap_or((rest, ""));
                found.push((number.replace('_', ""), Kind::Number));
                (rest, before, sign) = (left, '0', '0');
                continue;
            }
            before = first;
            if first != ' ' {
                sign = first;
            }
            rest = after;
        }
    }
    found
}

/// What stands before the `end` of a text, and what comes after it.
fn up_to(text: &str, end: char) -> Option<(&str, &str)> {
    let (mut escaped, mut in_class) = (false, false);
    let at = text.char_indices().find(|(_, character)| {
        let ends = *character == end && !escaped && !in_class;
        in_class = end == '/' && !escaped && (*character == '[' || in_class && *character != ']')
            || in_class && escaped;
        escaped = *character == '\\' && !escaped;
        ends
    })?;
    Some((text.get(..at.0)?, text.get(at.0 + end.len_utf8()..)?))
}

/// The text with a line feed wherever something else may stand in an answer: a value that is put
/// in (`{name}`, `${name}`, `%s`), and what a pattern leaves open.
fn cut(text: &str, kind: Kind) -> String {
    let mut plain = String::new();
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        match (
            character,
            if character == '\\' && kind == Kind::Text {
                characters.next()
            } else {
                None
            },
        ) {
            ('\\', Some('n' | 'r' | 't')) => plain.push('\n'),
            ('\\', Some(escaped)) if "\\\"'`".contains(escaped) => plain.push(escaped),
            (character, escaped) => plain.extend([Some(character), escaped].into_iter().flatten()),
        }
    }
    let mut parts = String::new();
    let mut rest = plain.as_str();
    while let Some(first) = rest.chars().next() {
        let after = rest.get(first.len_utf8()..).unwrap_or_default();
        let named = rest
            .strip_prefix("${")
            .or(rest.strip_prefix('{'))
            .and_then(|inside| inside.split_once('}'))
            .filter(|(name, _)| !name.contains(['{', '"', '\'']));
        let format = after.trim_start_matches(|character: char| {
            character.is_ascii_digit() || "-+ #.".contains(character)
        });
        let value = named.map(|(_, left)| left).or_else(|| {
            format
                .strip_prefix(|letter: char| letter.is_ascii_alphabetic())
                .filter(|_| first == '%')
        });
        parts.push(if value.is_some() { '\n' } else { first });
        rest = value.unwrap_or(after);
    }
    let classes = parts
        .split('\\')
        .skip(1)
        .any(|escaped| escaped.starts_with(|letter: char| "dDwWsSbB.".contains(letter)));
    if kind != Kind::Pattern
        && !classes
        && !parts.contains(".*")
        && !parts.contains(".+")
        && !parts.starts_with('^')
        && !parts.ends_with('$')
    {
        return parts;
    }
    let mut fixed = String::new();
    let mut characters = parts.chars().peekable();
    while let Some(character) = characters.next() {
        let next = characters.peek().copied().unwrap_or_default();
        fixed.push(match character {
            '\\' => characters
                .next()
                .filter(|escaped| !escaped.is_alphanumeric())
                .unwrap_or('\n'),
            '[' => {
                while characters.next().is_some_and(|inside| inside != ']') {}
                '\n'
            }
            '.' if "*+?".contains(next) => '\n',
            '*' | '+' | '?' | '^' | '$' | '|' | '(' | ')' => '\n',
            _ => character,
        });
    }
    fixed
}

fn flat(text: &str) -> String {
    text.to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

const JOINTS: [char; 4] = ['.', '-', ':', '/'];

/// The words of a text that say something, and its numbers with what belongs to them: a dot and a
/// dash join them (`2.47.3`, `db-1`), a colon and a slash only two digits (`12:30`).
fn words(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut word = String::new();
    let mut characters = text.chars().chain([' ']).peekable();
    while let Some(character) = characters.next() {
        let next = characters.peek().copied().unwrap_or(' ');
        let last = word.chars().last().unwrap_or(' ');
        let joins = match character {
            '.' | '-' => last.is_alphanumeric() && next.is_alphanumeric(),
            ':' | '/' => last.is_ascii_digit() && next.is_ascii_digit(),
            _ => character.is_alphanumeric(),
        };
        if joins {
            word.push(character);
            continue;
        }
        let whole = std::mem::take(&mut word);
        match whole.chars().filter(char::is_ascii_digit).count() {
            0 => found.extend(
                whole
                    .split(JOINTS)
                    .filter(|word| word.chars().count() > 3)
                    .map(str::to_string),
            ),
            digits if digits > 1 || whole.chars().count() > 3 => found.push(whole),
            _ => {}
        }
    }
    found
}

/// Whether a word is known from the request or from `text`, or is put together from both
/// (`db-1:5432`).
fn known(word: &str, sent: &str, text: &str) -> bool {
    let put_together = |(at, joint): (usize, &str)| {
        let (Some(one), Some(other)) = (word.get(..at), word.get(at + joint.len()..)) else {
            return false;
        };
        stands(one, sent) && stands(other, text) || stands(other, sent) && stands(one, text)
    };
    stands(word, sent)
        || stands(word, text)
        || word.split(JOINTS).all(|part| stands(part, sent))
        || word.match_indices(JOINTS).any(put_together)
}

/// Whether `text` has `word` by itself: not as a part of another word, and a number not as a part
/// of a longer one.
fn stands(word: &str, text: &str) -> bool {
    let is_digit = |character: char| character.is_ascii_digit();
    let ends = |side: &mut dyn Iterator<Item = char>, number: bool| {
        let next = side.next().unwrap_or(' ');
        !next.is_alphanumeric()
            && !(number && JOINTS.contains(&next) && side.next().is_some_and(is_digit))
    };
    !word.is_empty()
        && around(word, text).any(|(before, after)| {
            ends(&mut before.chars().rev(), word.starts_with(is_digit))
                && ends(&mut after.chars(), word.ends_with(is_digit))
        })
}

/// Whether `text` has a piece of a text, from the start of a word to the end of one.
fn is_in(piece: &str, text: &str) -> bool {
    let (starts, ends) = (
        piece.starts_with(char::is_alphanumeric),
        piece.ends_with(char::is_alphanumeric),
    );
    around(piece, text).any(|(before, after)| {
        !(starts && before.ends_with(char::is_alphanumeric))
            && !(ends && after.starts_with(char::is_alphanumeric))
    })
}

/// What stands before and after `part`, for each place where `text` has it.
fn around<'a>(part: &'a str, text: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> {
    text.match_indices(part)
        .filter_map(move |(at, _)| Some((text.get(..at)?, text.get(at + part.len()..)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Example {
        why: String,
        request: String,
        status: u16,
        answer: String,
        files: std::collections::BTreeMap<String, String>,
        test: String,
        unknown: Vec<String>,
    }

    fn asked(request: &str, answer: &str, test: &str) -> Vec<String> {
        unknown(request, answer, test, std::iter::empty())
    }

    #[test]
    fn the_examples_that_every_scanner_uses_have_these_unknown_words() {
        let examples: Vec<Example> =
            serde_json::from_str(include_str!("test_answers.json")).unwrap();
        assert_eq!(examples.len(), 37);
        for example in examples {
            let request = format!(
                "{} {} {}",
                example.request,
                super::super::test_content::percent_decoded(&example.request),
                example.status
            );
            assert_eq!(
                unknown(
                    &request,
                    &example.answer,
                    &example.test,
                    example.files.into_iter()
                ),
                example.unknown,
                "{}",
                example.why
            );
        }
    }

    #[test]
    fn the_texts_of_a_test_have_many_forms() {
        let answer = "orders db on build-7f3a, 18:04:31 up 12 days, v22.24.0, exit 137: health";
        for line in [
            "// build-7f3a at 18:04",
            "#up 12 days",
            "/* up 12 days */",
            " * up 12 days",
            "x = 1  # up 12 days",
            "run(); // 18:04:31",
            "has(\"orders db\")",
            "let build = 1;",
            "has(\"it's\", x1804, a_137)",
            "has(`${name} on `)",
            "has(/^(orders|items) db .* [0-9]+:/)",
            "let a = b / 137_0 / 12.5;",
            "has('the build did not answer')",
            "fn x(a: &'static str) {}",
            "has(f'{host} on {137:x}')",
        ] {
            assert_eq!(
                asked("/x?name=orders%20db orders db 200", answer, line),
                Vec::<String>::new(),
                "{line}"
            );
        }
        for (line, words) in [
            ("has(\"build-7f3a\")", &["build-7f3a"][..]),
            ("has(\"it's\", 'on build-7f3a')", &["build-7f3a"]),
            ("has(/up 12 days/)", &["12", "days"]),
            (
                "text.match(/exit 137: [a-z/]+$/) || /health/.test(text)",
                &["exit", "137", "health"],
            ),
            ("code == 137", &["137"]),
            ("code === 1_37;", &["137"]),
            ("has(`v22.24.0`)", &["v22.24.0"]),
            ("has(`\nup 12 days`, 1)", &["12", "days"]),
            ("has(`\nup\n12 days`)", &["12", "days"]),
            ("has(/up (12|13) days/)", &["12", "days"]),
            ("has(/[ /]12 days/)", &["12", "days"]),
            ("text = \"\"\"\nup 12 days,\"\"\"  # 137", &["12", "days"]),
            ("has('%s db on build-7f3a' % name)", &["build-7f3a"]),
            (
                "has(format!(\"{name} db on build-7f3a, {time}\"))",
                &["build-7f3a"],
            ),
            ("fn x<'a>(a: &'a str) { has(\"health\") }", &["health"]),
            ("has(\"exit 137: health\\n\")", &["exit", "137", "health"]),
            ("has(\"v22\\\\.24\")", &["v22.24"]),
        ] {
            assert_eq!(
                asked("/x?name=orders%20db orders db 200", answer, line),
                words,
                "{line}"
            );
        }
    }
}
