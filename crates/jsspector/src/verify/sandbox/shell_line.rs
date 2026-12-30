//! Which commands of a line for the shell may fail without a word: the line ends well all the same.
//! The three scanners share this reader and its examples (`test_scripts.json`).
//!
//! A command is followed on the way that its failure takes through lists (`;`), chains (`&&`,
//! `||`), pipes, groups, conditions, loops and the line of another shell (`sh -c '...'`), while all
//! others do what they should. Behind an `exit` that may end the line well (`[ -n "$DB" ] || exit 0`)
//! none counts: it may not run.

use std::collections::BTreeSet;

/// A command of a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Answer<'a> {
    pub command: &'a str,
    /// The line fails when it does.
    pub counts: bool,
    /// It goes on beside the others: `server &`.
    pub beside: bool,
}

/// How a part ends, the better way first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum End {
    Well,
    Error,
    /// With an error that `set -e` does not look at.
    Quiet,
    /// With an error that ends the line.
    Stop,
    /// Nobody waits for it.
    Beside,
}

/// How it goes on behind a part that ends well, with an error, or with a quiet one.
#[derive(Clone, Copy)]
struct After(End, End, End);

impl After {
    fn of(self, end: End) -> End {
        match end {
            End::Well => self.0,
            End::Error => self.1,
            End::Quiet => self.2,
            End::Stop | End::Beside => end,
        }
    }

    fn each(self, ends: Ends<'_>) -> Ends<'_> {
        ends.into_iter()
            .map(|(command, end)| (command, self.of(end)))
            .collect()
    }
}

/// Commands, each with how the part around it ends when that one fails.
type Ends<'a> = Vec<(&'a str, End)>;

/// Variables: those with one of which the line ends later, or those that have an error in them.
/// `?` has the answer of the command before.
type Names<'a> = BTreeSet<&'a str>;

enum Part<'a> {
    Command(&'a str),
    List(Vec<Part<'a>>),
    /// Each link with the sign in front of it.
    Chain(Vec<(&'a str, Part<'a>)>),
    Pipe(Vec<Part<'a>>),
    Inside(Box<Part<'a>>),
    /// The line that another shell gets, and what its options turn on.
    Shell(Box<Part<'a>>, State),
    Beside(Box<Part<'a>>),
    Not(Box<Part<'a>>),
    /// The condition, what it leads to, and what else happens.
    If(Box<(Part<'a>, Part<'a>, Part<'a>)>),
    Loop(Box<(Part<'a>, Part<'a>)>),
}

/// How deep parts stand in each other at most.
const MAX_DEPTH: usize = 40;
/// How many variables a line has at most whose error it asks for.
const MAX_KEPT: usize = 20;

/// What holds at a command.
#[derive(Clone, Copy, Default)]
struct State {
    /// `set -e`.
    stops: bool,
    /// `pipefail`.
    pipes: bool,
    /// The shell does not look at `set -e` here, also not at one inside of the part.
    ignored: bool,
}

impl State {
    /// Behind these options of `set` or of a shell.
    fn given<'a>(mut self, options: impl Iterator<Item = &'a str>) -> State {
        let mut options = options.take_while(|option| *option != "--").peekable();
        while let Some(option) = options.next() {
            let on = option.starts_with('-');
            let Some(letters) = option
                .strip_prefix(['-', '+'])
                .filter(|letters| !letters.starts_with('-'))
            else {
                continue;
            };
            let name = options
                .peek()
                .copied()
                .filter(|_| letters.contains('o'))
                .unwrap_or_default();
            if letters.contains('e') || name == "errexit" {
                self.stops = on;
            }
            if name == "pipefail" {
                self.pipes = on;
            }
        }
        self
    }

    /// Behind `part`. What only a condition or a loop turns on may not hold.
    fn behind(self, part: &Part<'_>) -> State {
        let all = |parts: &[&Part<'_>]| {
            parts
                .iter()
                .map(|part| self.behind(part))
                .fold(self, |all, state| State {
                    stops: all.stops && state.stops,
                    pipes: all.pipes && state.pipes,
                    ..all
                })
        };
        match part {
            Part::Command(command) => {
                let mut words = command.split_whitespace();
                if words.next() == Some("set") {
                    self.given(words)
                } else {
                    self
                }
            }
            Part::Chain(links) => links
                .iter()
                .fold(self, |state, (sign, link)| state.behind_link(sign, link)),
            Part::List(parts) => parts.iter().fold(self, State::behind),
            Part::Not(part) => self.behind(part),
            Part::If(parts) => all(&[&parts.0, &parts.1, &parts.2]),
            Part::Loop(parts) => all(&[&parts.0, &parts.1]),
            // Each of them is a shell of its own.
            Part::Pipe(_) | Part::Inside(_) | Part::Shell(..) | Part::Beside(_) => self,
        }
    }

    /// Behind a link of a chain with this sign in front of it.
    fn behind_link(self, sign: &str, link: &Part<'_>) -> State {
        if sign == "||" {
            self
        } else {
            self.behind(link)
        }
    }

    /// At each of the parts, which are done one after the other.
    fn at_each<'p, 'a: 'p>(
        mut self,
        parts: impl Iterator<Item = (&'p str, &'p Part<'a>)>,
    ) -> Vec<State> {
        let next = |(sign, part)| {
            let here = self;
            self = here.behind_link(sign, part);
            here
        };
        parts.map(next).collect()
    }
}

/// The commands of `line`. `None`: this reader does not understand it, so nobody knows what counts.
pub(super) fn answers(line: &str) -> Option<Vec<Answer<'_>>> {
    let whole = read(line)?;
    let (ends, ..) = follow(&whole, State::default(), &mut Names::new());
    let mut runs = Vec::new();
    reached(&whole, true, &Names::new(), &mut runs);
    let answer = |((command, end), runs)| Answer {
        command,
        counts: runs && !matches!(end, End::Well | End::Beside),
        beside: end == End::Beside,
    };
    Some(ends.into_iter().zip(runs).map(answer).collect())
}

/// Whether the commands of `line` can run one by one: there is no group, condition or loop, no
/// pipe but to a file, nothing goes on beside the others or is done only behind an error.
pub(super) fn is_flat(line: &str) -> bool {
    let is_tee =
        |part: &Part<'_>| matches!(part, Part::Command(command) if command.starts_with("tee "));
    let is_command = |part: &Part<'_>| match part {
        Part::Command(_) => true,
        Part::Pipe(parts) => {
            matches!(parts.first(), Some(Part::Command(_))) && parts.iter().skip(1).all(is_tee)
        }
        _ => false,
    };
    let is_link = |link: &(&str, Part<'_>)| match link {
        ("||", Part::Command(command)) => only_says(command),
        ("||", _) => false,
        (_, part) => is_command(part),
    };
    let is_chain = |part: &Part<'_>| {
        if let Part::Chain(links) = part {
            links.iter().all(is_link)
        } else {
            is_command(part)
        }
    };
    matches!(read(line), Some(Part::List(parts)) if parts.iter().all(is_chain))
}

/// Whether `command` does nothing that another one may need.
pub(super) fn only_says(command: &str) -> bool {
    let program = command.split_whitespace().next().unwrap_or_default();
    ["echo", "printf", "true", "false", ":", "exit"].contains(&program) && !command.contains('>')
}

/// Whether `command` is one of the shell that surely runs no test, though a script may need it.
pub(super) fn runs_no_test(command: &str) -> bool {
    const NEVER: &[&str] = &[
        "[", "[[", ":", ".", "source", "true", "false", "test", "echo", "printf", "cd", "pushd",
        "popd", "pwd", "set", "export", "unset", "trap", "wait", "sleep", "kill", "exit", "which",
        "type", "mkdir", "rmdir", "rm", "touch", "cp", "mv", "ln", "ls", "cat", "head", "tail",
        "tee", "sed", "awk", "grep", "chmod", "date", "git",
    ];
    const OF_DOCKER: &[&str] = &[
        "down", "ps", "start", "stop", "rm", "kill", "build", "pull", "logs", "network", "volume",
    ];
    let mut words = without_variables(command).split_whitespace().peekable();
    let Some(program) = words.next() else {
        return true;
    };
    match program {
        "command" => words.next() == Some("-v"),
        "find" => !words.any(|word| word.starts_with("-exec") || word.starts_with("-ok")),
        "docker" | "docker-compose" => {
            words.next_if_eq(&"compose");
            match words.find(|word| {
                !(word.starts_with('-') || word.ends_with(".yml") || word.ends_with(".yaml"))
            }) {
                Some("up") => words.any(|word| ["-d", "--detach", "--wait"].contains(&word)),
                Some(word) => OF_DOCKER.contains(&word),
                None => false,
            }
        }
        _ => NEVER.contains(&program),
    }
}

/// `command` without the variables that it sets for itself.
fn without_variables(command: &str) -> &str {
    let mut rest = command;
    while let Some((_, value)) = keeps(rest) {
        let mut quote = None;
        let end = value.char_indices().find(|(_, character)| {
            match quote {
                Some(open) if open == *character => quote = None,
                None if "'\"".contains(*character) => quote = Some(*character),
                _ => {}
            }
            quote.is_none() && character.is_whitespace()
        });
        if quote.is_some() {
            break;
        }
        rest = value
            .get(end.map_or(value.len(), |(at, _)| at)..)
            .unwrap_or_default()
            .trim_start();
    }
    rest
}

fn read(line: &str) -> Option<Part<'_>> {
    let mut words = words(line)?;
    words.reverse();
    Some(Reader { words, depth: 0 }.list(&["end"])?.0)
}

/// `text`, or the line in it that another shell gets.
fn command(text: &str) -> Option<Part<'_>> {
    let mut before = Vec::new();
    let mut words = words_of(text).into_iter();
    let is_shell = |word: &str| {
        word.rsplit('/')
            .next()
            .is_some_and(|name| ["sh", "bash", "dash", "ksh", "zsh"].contains(&name))
    };
    for word in words.by_ref().take_while(|word| !is_shell(word)) {
        before.push(word);
    }
    let is_option = |word: &&str| {
        let letters = word.strip_prefix(['-', '+']).unwrap_or_default();
        ["errexit", "pipefail"].contains(word)
            || !letters.is_empty()
                && letters
                    .chars()
                    .all(|letter| is_word(letter) || letter == '-')
    };
    let mut words = words.peekable();
    let options = std::iter::from_fn(|| words.next_if(is_option)).collect::<Vec<_>>();
    let gets_line = |option: &&str| {
        option
            .strip_prefix('-')
            .is_some_and(|letters| letters.contains('c') && letters.chars().all(is_word))
    };
    let Some(word) = words.next().filter(|_| options.iter().any(gets_line)) else {
        return Some(Part::Command(text));
    };
    // `find` does not tell how the shell ended.
    let line = line_of(word).filter(|_| !before.contains(&"find"))?;
    Some(Part::Shell(
        Box::new(read(line)?),
        State::default().given(options.into_iter()),
    ))
}

/// The line that a shell gets with `word`. `None`: a part of it comes from the line around it, or
/// its signs stand for others.
fn line_of(word: &str) -> Option<&str> {
    let between = |quote| word.strip_prefix(quote)?.strip_suffix(quote);
    if let Some(line) = between('\'') {
        return (!line.contains('\'')).then_some(line);
    }
    let Some(line) = between('"') else {
        return (!word.contains(['\'', '"', '`', '\\', '$'])).then_some(word);
    };
    // A variable of the line around it, which only matters where the shell ends with it.
    let mut before = ' ';
    let ends = line.char_indices().any(|(at, character)| {
        let starts = !is_word(std::mem::replace(&mut before, character));
        let given = line
            .get(at..)
            .and_then(|rest| rest.strip_prefix("exit"))
            .filter(|given| starts && given.starts_with(char::is_whitespace));
        given
            .and_then(|given| given.split_whitespace().next())
            .is_some_and(|status| status.contains('$'))
    });
    (!ends && !line.contains(['"', '`', '\\']) && !line.contains("$?")).then_some(line)
}

/// The words of a command, with their quotes.
fn words_of(command: &str) -> Vec<&str> {
    let mut words = Vec::new();
    let (mut start, mut quote, mut escaped) = (None, None, false);
    for (at, character) in command.char_indices() {
        if std::mem::take(&mut escaped) {
            continue;
        }
        match quote {
            None if character.is_whitespace() => {
                words.extend(start.take().and_then(|from| command.get(from..at)));
                continue;
            }
            None if "'\"`".contains(character) => quote = Some(character),
            Some(open) if open == character => quote = None,
            Some('\'' | '`') => {}
            _ => escaped = character == '\\',
        }
        start.get_or_insert(at);
    }
    words.extend(start.and_then(|from| command.get(from..)));
    words
}

fn is_word(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

/// The line without the signs in texts, comments and `$(...)`, each byte in its place.
fn plain(line: &str) -> Option<String> {
    let mut plain = String::with_capacity(line.len());
    let mut characters = line.chars();
    let (mut deep, mut before) = (0_usize, ' ');
    while let Some(character) = characters.next() {
        let rest = characters.as_str();
        let started = before.is_whitespace();
        // How much of the rest belongs to the character.
        let more = match character {
            '\'' | '`' => rest.find(character)? + 1,
            '"' => {
                let mut escaped = false;
                let end = rest.char_indices().find(|(_, inside)| {
                    let ends = *inside == '"' && !escaped;
                    escaped = *inside == '\\' && !escaped;
                    ends
                });
                end?.0 + 1
            }
            '\\' => rest.chars().next().map_or(0, char::len_utf8),
            '#' if started => rest.find('\n').unwrap_or(rest.len()),
            '$' if rest.starts_with('(') => 1,
            _ => 0,
        };
        let (taken, left) = rest.split_at_checked(more)?;
        let shown = match character {
            '\'' | '`' | '"' | '\\' => '_',
            '#' if started => ' ',
            '$' if more > 0 => {
                deep += 1;
                '_'
            }
            '(' if deep > 0 => {
                deep += 1;
                '_'
            }
            ')' if deep > 0 => {
                deep -= 1;
                '_'
            }
            _ if deep > 0 => '_',
            _ => {
                plain.push(character);
                before = character;
                continue;
            }
        };
        plain.extend(std::iter::repeat_n(shown, character.len_utf8() + more));
        before = taken.chars().next_back().unwrap_or(character);
        characters = left.chars();
    }
    (deep == 0).then_some(plain)
}

/// The signs of a line, and between them the commands: `("", text)`.
fn words(line: &str) -> Option<Vec<(&str, &str)>> {
    let plain = plain(line)?;
    let mut words = Vec::new();
    let mut at = 0;
    while let Some(rest) = plain.get(at..).filter(|rest| !rest.is_empty()) {
        let start = rest.trim_start_matches([' ', '\t']);
        if let Some(sign) = sign(start) {
            words.push((sign, ""));
            at += rest.len() - start.len() + sign.len();
            if sign == "for" {
                at += plain.get(at..).map_or(0, up_to_do);
            }
            continue;
        }
        let mut before = ' ';
        let end = rest.char_indices().find(|(at, character)| {
            let joined = *character == '&'
                && ("<>".contains(before)
                    || rest.get(at + 1..).is_some_and(|rest| rest.starts_with('>')));
            before = *character;
            "|;\n()&".contains(*character) && !joined
        });
        let end = at + end.map_or(rest.len(), |(at, _)| at).max(1);
        let command = plain.get(at..end)?.trim_end(); // a comment behind it is none of it
        if !command.is_empty() {
            words.push(("", line.get(at..at + command.len())?.trim()));
        }
        at = end;
    }
    words.push(("end", ""));
    Some(words)
}

/// The sign of the shell at the start of `text`.
fn sign(text: &str) -> Option<&'static str> {
    const WORDS: [&str; 14] = [
        "{", "}", "!", "if", "then", "elif", "else", "fi", "while", "until", "do", "done", "for",
        "case",
    ];
    let whole = |word: &&str| {
        text.strip_prefix(*word).is_some_and(|rest| {
            rest.starts_with(|next: char| next.is_whitespace() || ";|&()".contains(next))
                || rest.is_empty()
        })
    };
    let mut signs = ["&&", "||", "|", ";", "\n", "(", ")"].into_iter();
    signs
        .find(|sign| text.starts_with(sign))
        .or_else(|| (text.starts_with('&') && !text.starts_with("&>")).then_some("&"))
        .or_else(|| WORDS.into_iter().find(whole))
}

/// The length of what stands between `for` and `do`, or the end of that line.
fn up_to_do(text: &str) -> usize {
    let is_do = |rest: &str| {
        rest.strip_prefix("do")
            .is_some_and(|rest| rest.starts_with(char::is_whitespace))
    };
    let end = text.char_indices().find(|(at, character)| {
        ";\n".contains(*character)
            || character.is_whitespace() && text.get(at + character.len_utf8()..).is_some_and(is_do)
    });
    end.map_or(text.len(), |(at, _)| at)
}

/// Reads the words of a line into parts, the last word first. `None`: it has something else in it.
struct Reader<'a> {
    words: Vec<(&'a str, &'a str)>,
    depth: usize,
}

impl<'a> Reader<'a> {
    /// The next sign when it is one of `signs`.
    fn take(&mut self, signs: &[&str]) -> Option<&'a str> {
        let sign = self.words.last()?.0;
        signs
            .contains(&sign)
            .then(|| self.words.pop())?
            .map(|(sign, _)| sign)
    }

    /// The part up to one of the signs `ends`, and which one it was.
    fn list(&mut self, ends: &[&str]) -> Option<(Part<'a>, &'a str)> {
        self.depth += 1;
        let mut parts = Vec::new();
        let mut apart = true;
        loop {
            while self.take(&[";", "\n"]).is_some() {
                apart = true;
            }
            if let Some(end) = self.take(ends) {
                self.depth -= 1;
                return Some((Part::List(parts), end));
            }
            if !apart || self.depth > MAX_DEPTH {
                return None;
            }
            let part = self.chain()?;
            apart = self.take(&["&"]).is_some();
            parts.push(if apart {
                Part::Beside(Box::new(part))
            } else {
                part
            });
        }
    }

    fn chain(&mut self) -> Option<Part<'a>> {
        let first = self.pipe()?;
        let mut links = Vec::new();
        while let Some(sign) = self.take(&["&&", "||"]) {
            while self.take(&["\n"]).is_some() {}
            links.push((sign, self.pipe()?));
        }
        if links.is_empty() {
            return Some(first);
        }
        links.insert(0, ("", first));
        Some(Part::Chain(links))
    }

    fn pipe(&mut self) -> Option<Part<'a>> {
        let turned = self.take(&["!"]).is_some();
        let first = self.one()?;
        let mut others = Vec::new();
        while self.take(&["|"]).is_some() {
            others.push(self.one()?);
        }
        let part = if others.is_empty() {
            first
        } else {
            others.insert(0, first);
            Part::Pipe(others)
        };
        Some(if turned {
            Part::Not(Box::new(part))
        } else {
            part
        })
    }

    fn one(&mut self) -> Option<Part<'a>> {
        let part = match self.words.pop()? {
            ("", text) => return command(text),
            ("(", _) => Part::Inside(Box::new(self.list(&[")"])?.0)),
            ("{", _) => self.list(&["}"])?.0,
            ("if", _) => self.condition()?,
            ("for" | "while" | "until", _) => {
                Part::Loop(Box::new((self.list(&["do"])?.0, self.list(&["done"])?.0)))
            }
            _ => return None,
        };
        // Where its output goes.
        let (sign, text) = self.words.last()?;
        if sign.is_empty()
            && text
                .strip_prefix(|digit: char| digit.is_ascii_digit())
                .unwrap_or(text)
                .starts_with(['<', '>', '&'])
        {
            self.words.pop();
        }
        Some(part)
    }

    fn condition(&mut self) -> Option<Part<'a>> {
        // `elif` stands in the `if` before it.
        self.depth += 1;
        let first = self.list(&["then"])?.0;
        let (then, end) = self.list(&["elif", "else", "fi"])?;
        let other = match end {
            "elif" => self.condition()?,
            "else" => self.list(&["fi"])?.0,
            _ => Part::List(Vec::new()),
        };
        self.depth -= 1;
        Some(Part::If(Box::new((first, then, other))))
    }
}

/// How a command ends when it does what it should, and how it ends behind an error. `error` is the
/// end of one that fails, `kept` are the variables with one of which the line ends later.
fn ends<'a>(command: &'a str, error: End, kept: &mut Names<'a>) -> (End, End) {
    if command
        .strip_prefix("false")
        .is_some_and(|rest| !rest.starts_with(is_word))
    {
        return (error, error);
    }
    if let Some((name, value)) = keeps(command) {
        let value = Value::of(value);
        let fails = value != Value::Other && kept.contains(name);
        if value != Value::Error {
            // An earlier error is forgotten here.
            kept.remove(name);
        }
        return (End::Well, if fails { End::Stop } else { End::Well });
    }
    if let Some(asked) = asks(command).filter(|asked| asked.variable == "?") {
        return if asked.on_error {
            (error, End::Well)
        } else {
            (End::Well, error)
        };
    }
    match exit(command) {
        None => (End::Well, End::Well),
        Some(Exit::Error) => (End::Stop, End::Stop),
        Some(exit) => {
            // Nobody asks for another one any more.
            kept.clear();
            match exit {
                Exit::With("?") => (End::Well, End::Stop),
                Exit::With(name) => {
                    kept.insert(name);
                    (End::Well, End::Well)
                }
                _ => (End::Well, End::Well),
            }
        }
    }
}

/// What an `exit` ends the line with.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Exit<'a> {
    /// The answer in this variable.
    With(&'a str),
    Error,
    /// No error, or nobody knows.
    Other,
}

fn exit(command: &str) -> Option<Exit<'_>> {
    let given = command
        .strip_prefix("exit")
        .filter(|given| given.is_empty() || given.starts_with(char::is_whitespace))?
        .trim_start();
    let bare = given.strip_prefix('"').unwrap_or(given);
    let Some(name) = bare.strip_prefix('$') else {
        let is_zero = bare
            .strip_prefix('0')
            .is_some_and(|rest| !rest.starts_with(is_word));
        return Some(if given.is_empty() {
            Exit::With("?")
        } else if is_zero {
            Exit::Other
        } else {
            Exit::Error
        });
    };
    let name = name.strip_prefix('{').unwrap_or(name);
    if let Some(end) = name.strip_prefix('?') {
        return name.strip_suffix(end).map(Exit::With);
    }
    let name = name
        .split(|character| !is_word(character))
        .next()
        .unwrap_or_default();
    Some(if name.is_empty() {
        Exit::Other
    } else {
        Exit::With(name)
    })
}

/// What a variable gets.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    /// The answer of the command before.
    Answer,
    Error,
    Other,
}

impl Value {
    fn of(value: &str) -> Value {
        let value = value.strip_prefix('"').unwrap_or(value);
        let is_error = value
            .trim_start_matches('0')
            .starts_with(|digit: char| ('1'..='9').contains(&digit));
        if value.starts_with("$?") {
            Value::Answer
        } else if is_error {
            Value::Error
        } else {
            Value::Other
        }
    }
}

/// What the shell is asked for.
#[derive(Clone, Copy)]
struct Question<'a> {
    /// The variable whose error it is. Empty: it asks for something else, and nobody knows the answer.
    variable: &'a str,
    /// The answer is yes when there is an error.
    on_error: bool,
}

/// What `part` asks the shell for, if it only does that: `[ $? -ne 0 ]`, `! test "$code" = 0`, `[ -n "$CI" ]`.
fn question<'a>(part: &Part<'a>) -> Option<Question<'a>> {
    match part {
        Part::Command(command) => asks(command),
        Part::Not(part) => question(part).map(|asked| Question {
            on_error: !asked.on_error,
            ..asked
        }),
        Part::List(parts) => {
            if let [part] = parts.as_slice() {
                question(part)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn asks(command: &str) -> Option<Question<'_>> {
    let rest = ["[[", "[", "test"]
        .into_iter()
        .find_map(|start| command.strip_prefix(start))
        .filter(|rest| rest.starts_with(char::is_whitespace))?;
    Some(for_error(rest).unwrap_or(Question {
        variable: "",
        on_error: false,
    }))
}

/// The question for the error in a variable, without the word that it begins with.
fn for_error(question: &str) -> Option<Question<'_>> {
    let mut words = question.split_whitespace();
    let name = words.next()?;
    let name = name.strip_prefix('"').unwrap_or(name).strip_prefix('$')?;
    let name = name.strip_prefix('{').unwrap_or(name);
    let name = name.strip_suffix('"').unwrap_or(name);
    let variable = name.strip_suffix('}').unwrap_or(name);
    let on_error = match words.next()? {
        "-ne" | "!=" | "-gt" => true,
        "-eq" | "=" | "==" => false,
        _ => return None,
    };
    let number = words.next()?;
    let number = number.strip_prefix('"').unwrap_or(number);
    let is_name = variable == "?" || !variable.is_empty() && variable.chars().all(is_word);
    let ends = matches!(
        (words.next(), words.next()),
        (None | Some("]" | "]]"), None)
    );
    (is_name && number.strip_suffix('"').unwrap_or(number) == "0" && ends)
        .then_some(Question { variable, on_error })
}

/// What is kept in front of two ways, each with what it keeps and how it ends: what both keep, for
/// nobody knows which one it is. But behind an error in the variable that is `asked` for it is a
/// certain one, which keeps it or ends with an error itself.
fn kept_before<'a>(
    asked: Option<Question<'a>>,
    yes: (&Names<'a>, End),
    no: (&Names<'a>, End),
) -> Names<'a> {
    let mut both = yes.0.intersection(no.0).copied().collect::<Names<'a>>();
    if let Some(Question { variable, on_error }) = asked.filter(|asked| !asked.variable.is_empty())
    {
        let (way, ends) = if on_error { yes } else { no };
        if both.len() < MAX_KEPT && (way.contains(variable) || ends == End::Stop) {
            both.insert(variable);
        }
    }
    both
}

/// The variables with an error behind a condition, `asked` or another one, that was answered so.
fn errors_behind<'a>(asked: Option<Question<'a>>, yes: bool) -> Names<'a> {
    let asked = asked.filter(|asked| asked.on_error == yes && !["", "?"].contains(&asked.variable));
    asked
        .map(|asked| asked.variable)
        .into_iter()
        .chain((!yes).then_some("?"))
        .collect()
}

/// Whether each command of `part` runs in any case, as far as no `exit` in front of it may end the
/// line well; and whether that holds behind the part. `sure`: it holds for the part. `errors`: the
/// variables with an error, which an `exit` tells.
fn reached<'a>(part: &Part<'a>, sure: bool, errors: &Names<'a>, runs: &mut Vec<bool>) -> bool {
    match part {
        Part::Command(command) => {
            runs.push(sure);
            sure && match exit(command) {
                None | Some(Exit::Error) => true,
                Some(Exit::With(name)) => errors.contains(name),
                Some(Exit::Other) => false,
            }
        }
        Part::Not(part) => reached(part, sure, errors, runs),
        Part::List(parts) => {
            let mut errors = errors.clone();
            let mut sure = sure;
            for part in parts {
                sure = reached(part, sure, &errors, runs);
                let Part::Command(command) = part else {
                    errors.clear();
                    continue;
                };
                // An answer is kept, or an error noted.
                match keeps(command).map(|(name, value)| (name, Value::of(value))) {
                    Some((name, value))
                        if value == Value::Error
                            || value == Value::Answer && errors.contains("?") =>
                    {
                        _ = errors.insert(name)
                    }
                    Some((name, _)) => _ = errors.remove(name),
                    None => {}
                }
                errors.remove("?");
            }
            sure
        }
        Part::Chain(links) => {
            let mut before = None;
            links.iter().fold(sure, |sure, (sign, link)| {
                let asked = std::mem::replace(&mut before, question(link));
                if sign.is_empty() {
                    reached(link, sure, errors, runs)
                } else {
                    reached(link, sure, &errors_behind(asked, *sign == "&&"), runs)
                }
            })
        }
        Part::Loop(parts) => {
            let sure = reached(&parts.0, sure, errors, runs);
            reached(&parts.1, sure, &Names::new(), runs)
        }
        Part::If(parts) => {
            let asked = question(&parts.0);
            let sure = reached(&parts.0, sure, errors, runs);
            let behind_then = reached(&parts.1, sure, &errors_behind(asked, true), runs);
            reached(&parts.2, sure, &errors_behind(asked, false), runs) && behind_then
        }
        // Each is a shell of its own.
        Part::Inside(part) | Part::Shell(part, _) | Part::Beside(part) => {
            reached(part, sure, &Names::new(), runs);
            sure
        }
        Part::Pipe(parts) => {
            for part in parts {
                reached(part, sure, &Names::new(), runs);
            }
            sure
        }
    }
}

/// The variable that a command sets, and its value.
fn keeps(command: &str) -> Option<(&str, &str)> {
    command
        .split_once('=')
        .filter(|(name, _)| !name.is_empty() && name.chars().all(is_word))
}

/// Whether a command reads the results of tests from a pipe, and ends with an error when one failed.
fn reads_results(part: &Part<'_>) -> bool {
    let Part::Command(command) = part else {
        return false;
    };
    let mut words = command
        .strip_prefix("npx ")
        .unwrap_or(command)
        .split_whitespace();
    let program = words
        .find(|word| !word.starts_with('-'))
        .unwrap_or_default();
    let name = program.rsplit('/').next().unwrap_or_default();
    name.starts_with("tap-") || name == "faucet"
}

/// Each command of `part` with how the part ends when that one fails; how it ends when none does,
/// and how it ends behind an error of an earlier part. `kept`: the variables with one of which the
/// line ends later: it is read from the last command to the first.
fn follow<'a>(part: &Part<'a>, state: State, kept: &mut Names<'a>) -> (Ends<'a>, End, End) {
    use End::{Error, Quiet, Stop, Well};
    let error = if state.stops && !state.ignored {
        Stop
    } else {
        Error
    };
    let ignored = State {
        ignored: true,
        ..state
    };
    match part {
        Part::Command(command) => {
            let (well, bad) = ends(command, error, kept);
            (vec![(*command, error)], well, bad)
        }
        Part::Beside(part) => {
            let found = follow(part, state, &mut Names::new()).0;
            (
                found
                    .into_iter()
                    .map(|(command, _)| (command, End::Beside))
                    .collect(),
                Well,
                Well,
            )
        }
        Part::Not(part) => {
            let (found, well, bad) = follow(part, ignored, kept);
            let turned = After(Quiet, Well, Well);
            (turned.each(found), turned.of(well), turned.of(bad))
        }
        Part::Inside(part) => outside(follow(part, state, &mut Names::new()), error),
        Part::Shell(part, own) => outside(follow(part, *own, &mut Names::new()), error),
        // Each part of it is a shell of its own.
        Part::Pipe(parts) => {
            let mut found = Vec::new();
            let mut last = (Well, Well);
            for (part, next) in parts
                .iter()
                .zip(parts.iter().skip(1).map(Some).chain([None]))
            {
                let heard = state.pipes || next.is_none_or(reads_results);
                let (ends, well, bad) = outside(
                    follow(part, state, &mut Names::new()),
                    if heard { error } else { Well },
                );
                found.extend(ends);
                last = (well, bad);
            }
            (found, last.0, last.1)
        }
        Part::Chain(links) => {
            let mut behind = Vec::new();
            let mut after = After(Well, Error, Quiet);
            let mut whole = (Well, Well);
            // What is kept behind a link that ends well, and behind one with an error.
            let (mut on_well, mut on_error) = (kept.clone(), kept.clone());
            let states = state.at_each(links.iter().map(|(sign, link)| (*sign, link)));
            for (at, ((sign, link), state)) in links.iter().zip(states).enumerate().rev() {
                let last = at + 1 == links.len();
                let asked = question(link);
                let mut here = if asked.is_some() {
                    kept_before(asked, (&on_well, after.0), (&on_error, after.1))
                } else {
                    on_well.clone()
                };
                // Another error takes the place of it.
                let answer = if let Part::Command(command) = link {
                    keeps(command)
                        .filter(|(_, value)| *sign == "||" && Value::of(value) == Value::Answer)
                } else {
                    None
                };
                let still = answer
                    .map(|(name, _)| name)
                    .filter(|name| here.contains(name));
                let (ends, well, bad) = follow(
                    link,
                    State {
                        ignored: state.ignored || !last,
                        ..state
                    },
                    &mut here,
                );
                here.extend(still);
                behind.push(after.each(ends));
                whole = (after.of(well), after.of(bad));
                if asked.is_some_and(|asked| asked.variable != "?") {
                    // Nobody knows the answer.
                    whole = (after.0.min(after.1), after.0.min(after.1));
                }
                // It is not the last one that fails.
                let error = if after.1 == Error { Quiet } else { after.1 };
                if *sign == "&&" {
                    after = After(whole.0, error, error);
                    on_well = here;
                } else {
                    after = After(after.0, whole.1, whole.1);
                    on_error = here;
                }
            }
            *kept = on_error;
            (
                behind.into_iter().rev().flatten().collect(),
                whole.0,
                whole.1,
            )
        }
        Part::List(parts) => {
            let mut behind = Vec::new();
            let mut after = After(Well, Error, Quiet);
            let states = state.at_each(parts.iter().map(|part| ("", part)));
            for (part, state) in parts.iter().zip(states).rev() {
                after.1 = if behind.is_empty() { Error } else { after.2 };
                let (ends, well, bad) = follow(part, state, kept);
                behind.push(after.each(ends));
                after = After(after.of(well), Error, after.of(bad));
            }
            let bad = if parts.is_empty() { Well } else { after.2 };
            (behind.into_iter().rev().flatten().collect(), after.0, bad)
        }
        // The last round answers for all, and the second one begins behind the first.
        Part::Loop(parts) => {
            let state = state.behind(part);
            let mut kept_inside = kept.clone();
            let mut inner = follow(&parts.1, state, &mut kept_inside).0;
            *kept = kept_before(None, (&kept_inside, Well), (kept, Well));
            let mut found = follow(
                &parts.0,
                State {
                    ignored: true,
                    ..state
                },
                kept,
            )
            .0;
            found.append(&mut inner);
            (After(Well, Well, Well).each(found), Well, Well)
        }
        Part::If(parts) => {
            // The condition may turn it off.
            let state = state.behind(part);
            let asked = question(&parts.0);
            let (mut kept_then, mut kept_else) = (kept.clone(), kept.clone());
            let (mut other, else_well, else_bad) = follow(&parts.2, state, &mut kept_else);
            let (mut then, then_well, then_bad) = follow(&parts.1, state, &mut kept_then);
            *kept = kept_before(asked, (&kept_then, then_well), (&kept_else, else_bad));
            let (first, well, bad) = follow(&parts.0, ignored, kept);
            let mut found = After(then_bad, else_bad, else_bad).each(first);
            found.append(&mut then);
            found.append(&mut other);
            let is_known = asked.is_some_and(|asked| asked.variable == "?");
            let unsure = then_well.min(else_well);
            // Nobody knows which way it goes.
            let ways = if is_known {
                After(then_well, else_well, else_well)
            } else {
                After(unsure, unsure, unsure)
            };
            (found, ways.of(well), ways.of(bad))
        }
    }
}

/// How a shell of its own ends for the one around it, with `error` behind each error.
fn outside((found, well, bad): (Ends<'_>, End, End), error: End) -> (Ends<'_>, End, End) {
    let end = |end| {
        if matches!(end, End::Error | End::Quiet | End::Stop) {
            error
        } else {
            end
        }
    };
    (
        found
            .into_iter()
            .map(|(command, status)| (command, end(status)))
            .collect(),
        end(well),
        end(bad),
    )
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// The scripts that every scanner reads, each with whether it may end well also when a test of
    /// it fails. `RUNNER` stands for one that the scanner knows.
    pub(in super::super) fn scripts(runner: &str) -> Vec<(String, bool)> {
        let scripts = examples().scripts;
        assert_eq!(scripts.len(), 39);
        scripts
            .into_iter()
            .map(|script| (script.line.replace("RUNNER", runner), script.hides))
            .collect()
    }

    fn examples() -> Examples {
        serde_json::from_str(include_str!("test_scripts.json")).unwrap()
    }

    #[derive(serde::Deserialize)]
    struct Examples {
        lines: Vec<Example>,
        scripts: Vec<Script>,
        commands: Vec<Command>,
    }

    #[derive(serde::Deserialize)]
    struct Script {
        line: String,
        hides: bool,
    }

    #[derive(serde::Deserialize)]
    struct Example {
        why: String,
        line: String,
        hidden: Option<Vec<String>>,
    }

    #[derive(serde::Deserialize)]
    struct Command {
        command: String,
        may_run_tests: bool,
    }

    #[test]
    fn the_lines_that_every_scanner_reads_hide_these_commands() {
        let examples = examples();
        assert_eq!((examples.lines.len(), examples.commands.len()), (143, 50));
        for Command {
            command,
            may_run_tests,
        } in examples.commands
        {
            assert_eq!(runs_no_test(&command), !may_run_tests, "{command}");
        }
        for example in examples.lines {
            let hidden = answers(&example.line).map(|answers| {
                let mut hidden = Vec::new();
                for answer in answers {
                    let name = answer.command.split(' ').next().unwrap().to_string();
                    if ["one", "two", "three"].contains(&name.as_str())
                        && !answer.counts
                        && !hidden.contains(&name)
                    {
                        hidden.push(name);
                    }
                }
                hidden
            });
            assert_eq!(hidden, example.hidden, "{}", example.why);
        }
    }

    #[test]
    fn a_comment_is_no_command() {
        let commands = |line| {
            answers(line)
                .unwrap()
                .into_iter()
                .map(|answer| answer.command)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            commands("# (all) of them || none\none && two # three"),
            ["one", "two"]
        );
        assert_eq!(commands("one#1 '# two'"), ["one#1 '# two'"]);
    }

    #[test]
    fn the_commands_in_the_line_of_another_shell_are_those_of_the_line() {
        let commands = |line| {
            answers(line)
                .unwrap()
                .into_iter()
                .map(|answer| (answer.command, answer.counts))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            commands("A=1 bash -lc 'cd api && one \"a b\" | two' > out.txt; three"),
            [
                ("cd api", false),
                ("one \"a b\"", false),
                ("two", false),
                ("three", true)
            ]
        );
        for line in [
            "sh one -c 'two; three'",
            "sh -x one",
            "one -c 'two; three'",
            "one 'sh -c two'",
            "sh",
            "sh -c",
            "ssh -c 'one; two'",
        ] {
            assert_eq!(commands(line), [(line, true)]);
        }
    }

    #[test]
    fn a_command_beside_the_others_is_known() {
        let of = |line| {
            answers(line)
                .unwrap()
                .into_iter()
                .map(|answer| (answer.command, answer.counts, answer.beside))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            of("(cd api && ./server) & ./smoke 2>&1"),
            [
                ("cd api", false, true),
                ("./server", false, true),
                ("./smoke 2>&1", true, false)
            ]
        );
    }

    #[test]
    fn the_commands_of_a_flat_line_can_run_one_by_one() {
        for line in [
            "one",
            "one; two;",
            "one && two || true",
            "one || echo 'a b'; two",
            "one | tee out.txt && two > two.txt",
            "one 'a | b' &> out.txt",
            "",
            "one || exit 1\ntwo",
        ] {
            assert!(is_flat(line), "{line}");
        }
        for line in [
            "one | two",
            "one & two",
            "(one)",
            "{ one; }",
            "one && (two)",
            "! one",
            "if one; then two; fi",
            "for d in a b; do one; done",
            "one | teetotal",
            "(one) | tee out.txt",
            "one || two",
            "one || echo a > out.txt",
            "one || true | tee out.txt",
            "one 'a",
            "case a in b) one;; esac",
            "sh -c 'one; two'",
            "one; sh -c two",
        ] {
            assert!(!is_flat(line), "{line}");
        }
    }

    #[test]
    fn a_line_that_is_made_to_keep_the_reader_busy_is_read_soon() {
        for (start, more, end) in [
            ("", "(", ""),
            ("", "{ ", ""),
            ("", "if a; then ", ""),
            ("if a; then b; ", "elif a; then b; ", "fi"),
            ("one ", "$(", ""),
        ] {
            assert_eq!(
                answers(&format!("{start}{}{end}", more.repeat(20_000))),
                None
            );
        }
        for more in [
            "one || ",
            "one | ",
            "one; exit $a; ",
            "! ",
            "' ' ",
            "\\\" ",
            "for a in b; do one; done; ",
            "one & ",
            "é ",
            "sh -c 'one; two'; ",
            "sh -c one ",
            "set -e; ",
        ] {
            let line = more.repeat(20_000);
            assert!(
                answers(line.trim_end_matches(['|', ' '])).is_none_or(|answers| answers
                    .iter()
                    .all(|answer| answer.command.len() <= line.len())),
                "{more}"
            );
        }
    }
}
