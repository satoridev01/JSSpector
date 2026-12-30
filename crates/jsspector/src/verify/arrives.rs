//! How the value of a request arrives at the dangerous call.
//!
//! One ordinary request carries a value that no other text of the run holds: a word of this run,
//! the signs that matter for the class, and a second word. The marker in front of the call writes
//! down the arguments that hold them, and what stands around the value says which attack can work
//! there at all: inside quotes, as a number, as the name of a table, or bound as a parameter. The
//! look chooses the attack. It proves nothing, and no report uses it as evidence.

use jss_core::VulnClass;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;

/// Begins the line that the marker writes for a call whose arguments it was shown.
pub const LINE: &str = "LOOK ";

/// The words of one look, made from the token of the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    /// Six letters: a check that takes only letters lets them pass.
    pub letters: String,
    /// Nine digits below 2^31, for an input that must be a number.
    pub number: String,
}

impl Mark {
    pub fn of(token: &str) -> Self {
        // FNV-1a: the same token gives the same words, so a replay finds them again.
        let hash = token.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        });
        let letters = (0..6)
            .map(|at| char::from(b'a' + ((hash >> (at * 8)) % 16) as u8))
            .collect();
        Self {
            letters,
            number: (1_100_000_000 + hash % 900_000_000).to_string(),
        }
    }

    pub fn first(&self) -> String {
        format!("jq{}", self.letters)
    }

    pub fn second(&self) -> String {
        format!("jz{}", self.letters)
    }

    /// The value of the look: the signs of the class between the two words.
    pub fn value(&self, signs: &str) -> String {
        format!("{}{signs}{}", self.first(), self.second())
    }
}

/// The signs that decide whether an attack of the class can work, `None` for a class that has no
/// look.
pub fn signs(class: VulnClass) -> Option<&'static str> {
    match class {
        VulnClass::SqlInjection => Some("'\"`)\\;-- "),
        VulnClass::CommandInjection => Some("'\"`$();|&"),
        // A climb in front of the words shows itself; behind them a normalized path hides whether
        // the slash arrived or everything before it was cut off.
        VulnClass::PathTraversal => Some("/"),
        _ => None,
    }
}

/// One argument, or a member of one, that holds the value.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Seen {
    /// `0` for the first argument, `1.values.0` for a member of the second.
    #[serde(rename = "p")]
    pub path: String,
    #[serde(rename = "b")]
    pub before: String,
    #[serde(rename = "v")]
    pub value: String,
    #[serde(rename = "a")]
    pub after: String,
    /// The text before it in a list: the option that the value belongs to.
    #[serde(rename = "o", default)]
    pub option: Option<String>,
}

/// What the marker wrote for one call.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Call {
    /// Arguments that it could not be shown.
    pub unread: usize,
    pub found: Vec<Seen>,
    /// The first argument, when it is a text: the program of a call that starts one.
    pub program: Option<String>,
    /// The options of the call ask for a shell.
    pub shell: bool,
}

/// One line of the marker: the arguments shown in front of a call, or one that went through its hands
/// on the way into it.
#[derive(Debug, Deserialize)]
struct Line {
    /// The marker that wrote it: an app can have those of other findings as well.
    #[serde(rename = "t", default)]
    token: Option<String>,
    /// Arguments of the call that it was not shown in front; -1 for one that follows.
    #[serde(rename = "u")]
    unread: isize,
    #[serde(rename = "f")]
    found: Vec<Seen>,
    #[serde(rename = "w", default)]
    program: Option<String>,
    #[serde(rename = "s", default)]
    shell: bool,
}

/// The calls that the marker `token` wrote down during one request.
pub fn calls(written: &str, tag: &str, token: &str) -> Vec<Call> {
    let lines = written
        .lines()
        .filter_map(|line| line.trim().strip_prefix(tag)?.strip_prefix(LINE))
        .filter_map(|line| serde_json::from_str::<Line>(line).ok())
        .filter(|line| line.token.as_deref().is_none_or(|own| own == token));
    let mut calls: Vec<Call> = Vec::new();
    for line in lines {
        let own = Call {
            // Without the line in front of the call the other arguments are not known.
            unread: usize::try_from(line.unread).unwrap_or(1),
            found: line.found,
            program: line.program,
            shell: line.shell,
        };
        match calls.last_mut() {
            Some(call) if line.unread < 0 && call.unread > 0 => {
                call.unread -= 1;
                call.found.extend(own.found);
                call.program = own.program.or(call.program.take());
                call.shell |= own.shell;
            }
            _ => calls.push(own),
        }
    }
    calls
}

/// The words for the report and the event stream; they hold nothing of the app's text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Arrives {
    /// `raw`, `changed`, `cut`, `absent` or `unseen`.
    #[serde(rename = "as")]
    pub form: &'static str,
    /// The signs that did not come through as they were sent.
    pub lost: String,
    pub place: &'static str,
    /// Calls that held the value.
    pub calls: usize,
}

impl Arrives {
    pub fn nowhere(form: &'static str) -> Self {
        Self {
            form,
            lost: String::new(),
            place: "other",
            calls: 0,
        }
    }

    /// How well the value came through, the best last.
    fn rank(&self) -> usize {
        ["unseen", "absent", "cut", "changed", "raw"]
            .iter()
            .position(|form| *form == self.form)
            .unwrap_or_default()
    }
}

thread_local! {
    // As in `reach`: candidates are verified one at a time on one thread.
    static RECORD: RefCell<Option<Arrives>> = const { RefCell::new(None) };
}

/// The words of the candidate that starts now are not known yet.
pub(super) fn start() {
    RECORD.with(|record| *record.borrow_mut() = None);
}

/// Keeps the best of what the looks at one candidate saw.
pub(super) fn note(arrives: &Arrives) {
    RECORD.with(|record| {
        let mut record = record.borrow_mut();
        if record
            .as_ref()
            .is_none_or(|known| arrives.rank() >= known.rank())
        {
            *record = Some(arrives.clone());
        }
    });
}

pub(super) fn finished() -> Option<Arrives> {
    RECORD.with(|record| record.borrow_mut().take())
}

/// How the value that was sent with `signs` came through as `value`.
pub fn compare(mark: &Mark, signs: &str, value: &str) -> (&'static str, String) {
    let lower = value.to_ascii_lowercase();
    if lower == mark.number {
        return ("raw", String::new());
    }
    let Some(from) = lower.find(&mark.first()).map(|at| at + mark.first().len()) else {
        return ("cut", signs.to_owned());
    };
    let Some(to) = lower.get(from..).and_then(|rest| rest.find(&mark.second())) else {
        return ("cut", signs.to_owned());
    };
    let lost = lost(signs, value.get(from..from + to).unwrap_or_default());
    (if lost.is_empty() { "raw" } else { "changed" }, lost)
}

/// The signs of `sent` that are missing in `got`, or doubled, escaped or encoded there.
fn lost(sent: &str, got: &str) -> String {
    let got: Vec<char> = got.chars().collect();
    let sent: Vec<char> = sent.chars().collect();
    let mut lost = String::new();
    let mut at = 0;
    let mut lose = |sign: char| {
        if !lost.contains(sign) {
            lost.push(sign);
        }
    };
    for (index, &sign) in sent.iter().enumerate() {
        let here = got.get(at).copied();
        let next = got.get(at + 1).copied();
        // `'\''`: how a quote is written inside the quotes of a shell.
        let quoted = [sign, '\\', sign, sign];
        if got.get(at..at + 4) == Some(quoted.as_slice()) {
            lose(sign);
            at += 4;
        } else if here == Some(sign) {
            // Doubled, unless the next sign is the same one.
            if next == Some(sign) && sent.get(index + 1) != Some(&sign) {
                lose(sign);
                at += 1;
            }
            at += 1;
        } else if here == Some('\\') && next == Some(sign) {
            lose(sign);
            at += 2;
        } else if here == Some('%') && next.is_some_and(|next| next.is_ascii_hexdigit()) {
            lose(sign);
            at += 3;
        } else if here == Some('&')
            && let Some(end) = got.iter().skip(at).take(8).position(|c| *c == ';')
        {
            lose(sign);
            at += end + 1;
        } else {
            lose(sign);
        }
    }
    // More than was sent: something between the words was put in or escaped another way.
    if at != got.len() && lost.is_empty() {
        return sent.into_iter().collect();
    }
    lost
}

/// The sign in front of a quote that does not arrive as it was sent: a backslash, or the quote
/// itself. `None` where it was taken out or written another way.
pub fn guard(seen: &Seen, quote: char) -> Option<char> {
    ['\\', quote]
        .into_iter()
        .find(|guard| seen.value.contains(&format!("{guard}{quote}")))
}

/// The kind of statement around a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Kind {
    #[default]
    None,
    Select,
    Insert,
    Update,
    Delete,
}

/// The part of the statement that a value stands in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Clause {
    #[default]
    None,
    /// The list of a SELECT.
    Columns,
    /// Where a table is named.
    Table,
    /// WHERE, HAVING and the ON of a JOIN.
    Where,
    Set,
    Values,
    Order,
    Group,
    Limit,
}

/// Where a value stands in the text of a statement.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SqlPlace {
    pub word: &'static str,
    pub kind: Kind,
    pub clause: Clause,
    /// The quote around the value.
    pub quote: Option<char>,
    /// Parentheses open between the statement and the value.
    pub closers: usize,
    /// Parentheses around the statement itself.
    pub outer: usize,
    /// How many columns the SELECT gives; `None` with a `*`.
    pub columns: Option<usize>,
    /// Their names, as far as they are plain ones.
    pub names: Vec<String>,
    /// The table, when the statement names one only.
    pub table: Option<String>,
    /// After a column to order by: where `ASC` or `DESC` stands.
    pub direction: bool,
    /// The value is followed by `DESC`.
    pub descending: bool,
    /// The number of a `LIMIT` behind the value.
    pub limit: Option<u64>,
}

#[derive(Debug, Clone, Default)]
struct Frame {
    kind: Kind,
    clause: Clause,
    /// Finished columns of the SELECT list, and the words of the one being read.
    columns: usize,
    item: Vec<String>,
    names: Vec<String>,
    star: bool,
    tables: Vec<String>,
    /// The last token was a value or a name, not a keyword, a comma or an operator.
    operand: bool,
    word: String,
}

impl Frame {
    fn end_item(&mut self) {
        let item = std::mem::take(&mut self.item);
        if item.is_empty() {
            return;
        }
        self.columns += 1;
        self.star |= item.last().is_some_and(|word| word.ends_with('*'));
        let plain = match item.as_slice() {
            [name] => name.rsplit('.').next(),
            [.., name] => Some(name.as_str()),
            [] => None,
        };
        if let Some(name) = plain.filter(|name| is_name(name)) {
            self.names.push(name.to_owned());
        }
    }
}

fn is_name(word: &str) -> bool {
    word.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'))
}

/// Reads a statement as far as the value.
#[derive(Default)]
struct Reader {
    /// The statements and parentheses around the one being read.
    outer: Vec<Frame>,
    frame: Frame,
}

impl Reader {
    fn word(&mut self, word: &str) {
        let lower = word.to_ascii_lowercase();
        let frame = &mut self.frame;
        let clause = match lower.as_str() {
            "select" => {
                *frame = Frame {
                    kind: match frame.kind {
                        Kind::Insert => Kind::Insert,
                        _ => Kind::Select,
                    },
                    clause: Clause::Columns,
                    word: lower,
                    ..Frame::default()
                };
                return;
            }
            "distinct" | "all" if frame.clause == Clause::Columns => return,
            "insert" | "replace" if frame.kind == Kind::None => {
                frame.kind = Kind::Insert;
                Clause::None
            }
            "delete" if frame.kind == Kind::None => {
                frame.kind = Kind::Delete;
                Clause::None
            }
            "update" if frame.kind == Kind::None => {
                frame.kind = Kind::Update;
                Clause::Table
            }
            "from" | "join" | "into" | "table" => {
                if frame.clause == Clause::Columns {
                    frame.end_item();
                }
                Clause::Table
            }
            "where" | "having" | "on" => Clause::Where,
            "set" => Clause::Set,
            "values" if frame.kind == Kind::Insert => Clause::Values,
            "order" => Clause::Order,
            "group" => Clause::Group,
            "limit" | "offset" => Clause::Limit,
            "union" | "intersect" | "except" => Clause::None,
            "by" | "and" | "or" | "not" | "like" | "ilike" | "in" | "is" | "between" | "left"
            | "right" | "inner" | "outer" | "full" | "cross" | "natural" | "only" | "when"
            | "then" | "else" | "case" => frame.clause,
            _ => {
                self.operand(word);
                return;
            }
        };
        frame.clause = clause;
        frame.operand = false;
        frame.word = lower;
    }

    /// A name, a number or a quoted text.
    fn operand(&mut self, word: &str) {
        let frame = &mut self.frame;
        match frame.clause {
            Clause::Columns => frame.item.push(word.to_owned()),
            Clause::Table if !frame.operand => frame.tables.push(word.to_owned()),
            _ => {}
        }
        frame.operand = true;
        frame.word = word.to_ascii_lowercase();
    }

    fn sign(&mut self, sign: char) {
        let columns = self.frame.clause == Clause::Columns;
        match sign {
            '(' => {
                if columns {
                    self.frame.item.push("(".to_owned());
                }
                self.frame.operand = false;
                self.outer.push(std::mem::take(&mut self.frame));
            }
            ')' => {
                if let Some(outer) = self.outer.pop() {
                    self.frame = outer;
                }
                self.frame.operand = true;
                self.frame.word = ")".to_owned();
            }
            ';' => *self = Self::default(),
            '?' => self.operand("?"),
            '*' if columns && (!self.frame.operand || self.frame.word.ends_with('.')) => {
                self.operand("*");
            }
            _ => {
                if columns && sign == ',' {
                    self.frame.end_item();
                } else if columns {
                    self.frame.item.push(sign.to_string());
                }
                self.frame.operand = false;
                self.frame.word = sign.to_string();
            }
        }
    }
}

/// Where the value between `before` and `after` stands. A statement of SQL is a text that begins
/// with one of its words; `None` for any other.
pub fn sql_place(before: &str, after: &str) -> Option<SqlPlace> {
    let mut reader = Reader::default();
    let mut rest = before;
    let mut quote = None;
    // What stands between the opening quote and the value.
    let mut opened = "";
    while let Some(sign) = rest.chars().next() {
        let after_sign = rest.get(sign.len_utf8()..).unwrap_or_default();
        match sign {
            '\'' | '"' | '`' => {
                let Some(end) = closing(after_sign, sign) else {
                    quote = Some(sign);
                    opened = after_sign;
                    break;
                };
                let text = after_sign.get(..end).unwrap_or_default();
                if sign == '\'' {
                    reader.operand("''");
                } else {
                    let whole = rest.get(..end + 2).unwrap_or(text);
                    let named = reader.frame.clause == Clause::Table;
                    reader.operand(if named { whole } else { text });
                }
                rest = after_sign.get(end + 1..).unwrap_or_default();
            }
            '-' if after_sign.starts_with('-') => {
                rest = after_line(rest)?;
            }
            // In PostgreSQL `#>` and `#-` are operators.
            '#' if !after_sign.starts_with(['>', '-']) => rest = after_line(rest)?,
            '/' if after_sign.starts_with('*') => {
                rest = rest.get(rest.find("*/")? + 2..).unwrap_or_default();
            }
            '$' if after_sign.starts_with(['$', '_']) || word_end(after_sign) > 0 => {
                // `$1` is a parameter, `$tag$` opens a text that ends with the same tag.
                let end = word_end(after_sign);
                let tag = rest.get(..end + 2).filter(|tag| tag.ends_with('$'));
                match tag {
                    Some(tag) => {
                        let text = rest.get(tag.len()..).unwrap_or_default();
                        let close = text.find(tag)?;
                        reader.operand("''");
                        rest = text.get(close + tag.len()..).unwrap_or_default();
                    }
                    None => {
                        reader.operand("$");
                        rest = after_sign.get(end..).unwrap_or_default();
                    }
                }
            }
            _ if sign.is_alphanumeric() || sign == '_' => {
                let end = word_end(rest);
                reader.word(rest.get(..end).unwrap_or_default());
                rest = rest.get(end..).unwrap_or_default();
            }
            _ if sign.is_whitespace() => rest = after_sign,
            '.' => rest = after_sign,
            _ => {
                reader.sign(sign);
                rest = after_sign;
            }
        }
    }
    let mut frames = reader.outer;
    frames.push(reader.frame);
    let at = frames
        .iter()
        .rposition(|frame| frame.kind != Kind::None)
        // `DROP TABLE x`, `CREATE TABLE x`.
        .or_else(|| {
            frames
                .iter()
                .rposition(|frame| frame.clause == Clause::Table)
        })?;
    let closers = frames.len() - 1 - at;
    let inner = frames.last()?;
    let frame = frames.get(at)?;
    // `IN (…)`, `VALUES (…)` and a grouped condition take the clause of their statement.
    let clause = if closers > 0 && frame.clause == Clause::Table {
        // `INSERT INTO t (…)`: the names of columns.
        Clause::None
    } else {
        frame.clause
    };
    let direction =
        matches!(clause, Clause::Order | Clause::Group) && closers == 0 && frame.operand;
    let plain = match clause {
        Clause::Columns => "sql-column",
        Clause::Table if !frame.operand => "sql-name",
        Clause::Where | Clause::Set | Clause::Values if !inner.operand => "sql-number",
        Clause::Order | Clause::Group => "sql-order",
        Clause::Limit => "sql-limit",
        _ => "other",
    };
    let like = opened.ends_with('%')
        || after.starts_with('%')
        || matches!(inner.word.as_str(), "like" | "ilike");
    let word = match quote {
        Some('\'') if like => "sql-like",
        Some('\'') => "sql-single",
        Some('"') => "sql-double",
        Some(_) => "sql-backtick",
        None => plain,
    };
    // The list of a SELECT is known in full once its FROM was read.
    let listed = frame.kind == Kind::Select && clause != Clause::Columns;
    let behind: Vec<&str> = after
        .trim_start_matches(['\'', '"', '`', '%', ')'])
        .split_whitespace()
        .collect();
    let next_to = |word: &str| {
        let at = behind.iter().position(|it| it.eq_ignore_ascii_case(word))?;
        behind.get(at + 1).copied()
    };
    let table = match (clause, frame.tables.as_slice()) {
        (Clause::Columns, _) => next_to("from").filter(|name| is_name(name)),
        (_, [table]) => Some(table.as_str()),
        _ => None,
    };
    Some(SqlPlace {
        word,
        kind: frame.kind,
        clause,
        quote,
        closers,
        outer: at,
        columns: (listed && !frame.star && frame.columns > 0).then_some(frame.columns),
        names: if listed {
            frame.names.clone()
        } else {
            Vec::new()
        },
        table: table.map(str::to_owned),
        direction,
        descending: behind
            .first()
            .is_some_and(|word| word.eq_ignore_ascii_case("desc")),
        limit: next_to("limit").and_then(|number| number.trim_end_matches(';').parse().ok()),
    })
}

/// The place of the quote that ends a text, whose own quotes are doubled or escaped.
fn closing(text: &str, quote: char) -> Option<usize> {
    let mut signs = text.char_indices().peekable();
    while let Some((at, sign)) = signs.next() {
        if sign == '\\' {
            signs.next();
        } else if sign == quote {
            if signs.peek().is_none_or(|(_, next)| *next != quote) {
                return Some(at);
            }
            signs.next();
        }
    }
    None
}

/// What follows the end of the line; `None` when the value stands in the comment itself.
fn after_line(text: &str) -> Option<&str> {
    text.split_once('\n').map(|(_, rest)| rest)
}

fn word_end(text: &str) -> usize {
    text.find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '.')))
        .unwrap_or(text.len())
}

/// What one request showed of the arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// The marker could not read them, or not all of them and the value was in no other.
    Unseen,
    /// The call ran, and no argument held the value.
    Absent,
    Here(Box<Arrival>),
}

/// The argument that tells most about the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arrival {
    pub arrives: Arrives,
    pub seen: Seen,
    /// For SQL, where in the statement.
    pub sql: Option<SqlPlace>,
    /// For a command that a shell reads, the quote around the value.
    pub shell: Option<Option<char>>,
}

/// Reads what the marker wrote during a request that carried the value with `signs`, or its first
/// word (or the number) alone when `signs` is `None`. `api` is the name of the call.
pub fn shown(
    calls: &[Call],
    mark: &Mark,
    signs: Option<&str>,
    class: VulnClass,
    api: &str,
) -> Shown {
    if calls.is_empty() {
        return Shown::Unseen;
    }
    let with_value = calls.iter().filter(|call| !call.found.is_empty()).count();
    let mut best: Option<Arrival> = None;
    let mut bound = false;
    for call in calls {
        for seen in &call.found {
            let sql = (class == VulnClass::SqlInjection)
                .then(|| in_statement(seen, api))
                .flatten();
            // A parameter, or a text whose statement stands in an argument nobody could read.
            if class == VulnClass::SqlInjection && sql.is_none() && seen.path != "0" {
                if call.unread > 0 {
                    continue;
                }
                bound = true;
            }
            let (form, lost) = match signs {
                Some(signs) => compare(mark, signs, &seen.value),
                None => ("raw", String::new()),
            };
            let (command, shell) = match class {
                VulnClass::CommandInjection => command_place(call, seen, api),
                _ => ("other", None),
            };
            // Alone the argument of a program says nothing while another one is not known.
            if command == "sh-arg" && call.unread > 0 {
                continue;
            }
            let place = match (&sql, class) {
                (Some(place), _) => place.word,
                (None, VulnClass::SqlInjection) if seen.path != "0" => "sql-bound",
                (_, VulnClass::PathTraversal) => path_place(seen),
                _ => command,
            };
            let arrival = Arrival {
                arrives: Arrives {
                    form,
                    lost,
                    place,
                    calls: with_value,
                },
                seen: seen.clone(),
                sql,
                shell,
            };
            let better = best.as_ref().is_none_or(|known| {
                let rank = |it: &Arrival| {
                    let inert = matches!(it.arrives.place, "sql-bound" | "sh-arg");
                    (!inert, it.shell.is_some(), it.arrives.rank())
                };
                rank(&arrival) > rank(known)
            });
            if better {
                best = Some(arrival);
            }
        }
    }
    match best {
        Some(best) => Shown::Here(Box::new(best)),
        None if !bound && calls.iter().any(|call| call.unread > 0) => Shown::Unseen,
        None => Shown::Absent,
    }
}

/// The place of a value in a path: all of it, its end, or with something behind it.
fn path_place(seen: &Seen) -> &'static str {
    match (seen.before.is_empty(), seen.after.is_empty()) {
        (true, true) => "path-whole",
        (false, true) => "path-tail",
        (_, false) => "path-middle",
    }
}

/// The folders in front of a value in a path; one more than there are does no harm.
pub fn folders(seen: &Seen) -> usize {
    let parts = seen.before.split('/');
    parts
        .filter(|part| !part.is_empty() && *part != ".")
        .count()
}

/// The place of a value in the arguments of a call that starts a program, with the quote around it
/// when a shell reads the text.
fn command_place(call: &Call, seen: &Seen, api: &str) -> (&'static str, Option<Option<char>>) {
    let leaf = api.rsplit('.').next().unwrap_or(api);
    let command = matches!(leaf, "exec" | "execSync" | "execAsync" | "execPromise");
    let program = matches!(
        leaf,
        "spawn" | "spawnSync" | "execFile" | "execFileSync" | "execa" | "execaSync"
    );
    let argument = program
        && seen
            .path
            .strip_prefix("1.")
            .is_some_and(|at| at.bytes().all(|b| b.is_ascii_digit()));
    // `spawn('sh', ['-c', text])`
    let by_name = || {
        let name = call.program.as_deref().unwrap_or_default();
        let name = name.rsplit('/').next().unwrap_or(name);
        matches!(name, "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh")
            && seen
                .option
                .as_deref()
                .is_some_and(|it| it.starts_with('-') && !it.starts_with("--") && it.ends_with('c'))
    };
    let read_by_a_shell = match seen.path.as_str() {
        "0" => command || (program && call.shell),
        _ => argument && (call.shell || by_name()),
    };
    if read_by_a_shell {
        return match shell_quote(&seen.before) {
            Some(quote) => (
                match quote {
                    Some('\'') => "sh-single",
                    Some(_) => "sh-double",
                    None => "sh-bare",
                },
                Some(quote),
            ),
            None => ("other", None),
        };
    }
    match seen.path.as_str() {
        "0" if program && seen.before.is_empty() && seen.after.is_empty() => ("sh-program", None),
        _ if argument && !by_shell_script(call) => ("sh-arg", None),
        _ => ("other", None),
    }
}

/// `bash run.sh <value>`: what the script does with its argument is not known.
fn by_shell_script(call: &Call) -> bool {
    let name = call.program.as_deref().unwrap_or("sh");
    let name = name.rsplit('/').next().unwrap_or(name);
    name.ends_with("sh")
        || matches!(
            name,
            "cmd" | "cmd.exe" | "powershell" | "env" | "npm" | "npx" | "xargs" | "ssh"
        )
}

/// The quote that is open at the end of the text of a shell command: `None` where it holds more than
/// words and quotes, which no attack of the table is written for.
fn shell_quote(before: &str) -> Option<Option<char>> {
    let mut quote = None;
    let mut last = ' ';
    let mut signs = before.chars().peekable();
    while let Some(sign) = signs.next() {
        match (quote, sign) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), _) => {}
            (_, '\\') => {
                signs.next();
            }
            (_, '`') => return None,
            (_, '$') if signs.peek() == Some(&'(') => return None,
            (None, '\'' | '"') => quote = Some(sign),
            (None, '(' | ')' | '{' | '}') => return None,
            (None, '<') if signs.peek() == Some(&'<') => return None,
            (None, '#') if last.is_whitespace() => return None,
            _ => {}
        }
        last = sign;
    }
    Some(quote)
}

/// The place of a value in the statement that its argument is, or is a piece of.
fn in_statement(seen: &Seen, api: &str) -> Option<SqlPlace> {
    let around = if seen.path == "0" {
        sql_around(api)
    } else {
        ""
    };
    let mut place = sql_place(&format!("{around}{}", seen.before), &seen.after)?;
    if !around.is_empty() {
        // The statement is made up as far as its first word.
        place.table = None;
        place.columns = None;
        place.names.clear();
    }
    Some(place)
}

/// The statement around a piece of it that a query builder takes (`whereRaw(text)`).
pub fn sql_around(api: &str) -> &'static str {
    let leaf = api.rsplit('.').next().unwrap_or(api).to_ascii_lowercase();
    match leaf.as_str() {
        "whereraw" | "orwhereraw" | "andwhereraw" | "havingraw" | "where" | "andwhere"
        | "orwhere" => "SELECT * FROM t WHERE ",
        "orderbyraw" | "orderby" | "addorderby" => "SELECT * FROM t ORDER BY ",
        "groupbyraw" => "SELECT * FROM t GROUP BY ",
        "joinraw" | "fromraw" => "SELECT * FROM ",
        "selectraw" => "SELECT ",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The place of `@` in a statement.
    fn place(statement: &str) -> SqlPlace {
        let (before, after) = statement.split_once('@').unwrap();
        sql_place(before, after).unwrap()
    }

    #[test]
    fn each_place_of_a_statement_has_its_word() {
        for (statement, word) in [
            ("SELECT * FROM t WHERE name = '@'", "sql-single"),
            ("SELECT * FROM t WHERE name = \"@\"", "sql-double"),
            ("SELECT * FROM t ORDER BY `@` DESC", "sql-backtick"),
            ("SELECT * FROM t WHERE name LIKE '%@%'", "sql-like"),
            ("SELECT * FROM t WHERE name ILIKE '@'", "sql-like"),
            ("SELECT * FROM t WHERE id = @", "sql-number"),
            ("SELECT * FROM t WHERE id IN (1, @)", "sql-number"),
            (
                "SELECT * FROM t WHERE a = 1 AND (b = 2 OR c > @)",
                "sql-number",
            ),
            ("INSERT INTO t (a, b) VALUES ('x', @)", "sql-number"),
            ("INSERT INTO t (a, b) VALUES ('x', '@')", "sql-single"),
            ("UPDATE t SET a = '@' WHERE id = 1", "sql-single"),
            ("SELECT * FROM @", "sql-name"),
            ("SELECT * FROM a JOIN @ ON a.id = b.id", "sql-name"),
            ("DROP TABLE @", "sql-name"),
            ("SELECT * FROM t ORDER BY @", "sql-order"),
            ("SELECT * FROM t ORDER BY name @", "sql-order"),
            ("SELECT count(*) FROM t GROUP BY @", "sql-order"),
            ("SELECT * FROM t LIMIT @", "sql-limit"),
            ("SELECT * FROM t LIMIT 10 OFFSET @", "sql-limit"),
            ("SELECT id, @ FROM t", "sql-column"),
            ("SELECT * FROM users u @", "other"),
            (
                "-- the user's items\nSELECT * FROM t WHERE it''s = @",
                "sql-number",
            ),
            (
                "SELECT /* don't */ a FROM t WHERE b = 'it''s' AND c = '@'",
                "sql-single",
            ),
            (
                "SELECT $tag$ it's $tag$, a FROM t WHERE b = $1 AND c = '@'",
                "sql-single",
            ),
        ] {
            assert_eq!(place(statement).word, word, "{statement}");
        }
        for (before, after) in [
            ("", ""),
            ("hello ", " world"),
            ("SELECT 1 -- ", ""),
            ("SELECT 1 /* ", ""),
        ] {
            assert_eq!(sql_place(before, after), None, "{before}");
        }
    }

    #[test]
    fn a_statement_tells_its_columns_and_what_is_open() {
        let known = place(
            "SELECT u.id, lower(name) AS name, count(*) FROM users u WHERE (a = 1 AND (b = '@' OR 1))",
        );
        assert_eq!(known.kind, Kind::Select);
        assert_eq!(known.clause, Clause::Where);
        assert_eq!((known.closers, known.outer), (2, 0));
        assert_eq!(known.columns, Some(3));
        assert_eq!(known.names, ["id", "name"]);
        assert_eq!(known.table.as_deref(), Some("users"));

        let star = place("SELECT t.*, 1 AS one FROM \"my table\" AS t WHERE a = '@'");
        assert_eq!(star.columns, None);
        assert_eq!(star.table.as_deref(), Some("\"my table\""));
        let joined = place("SELECT * FROM a JOIN b ON a.id = b.id WHERE a.x = '@'");
        assert_eq!(joined.table, None);

        let nested = place("SELECT * FROM (SELECT id FROM t WHERE a = '@') x WHERE x.id = 1");
        assert_eq!((nested.closers, nested.outer), (0, 1));
        assert_eq!(nested.columns, Some(1));

        let order = place("SELECT * FROM t ORDER BY @ DESC LIMIT 20");
        assert!(order.descending && !order.direction);
        assert_eq!(order.limit, Some(20));
        assert!(place("SELECT * FROM t ORDER BY name @").direction);
        assert!(!place("SELECT * FROM t ORDER BY name, @").direction);
        assert_eq!(place("SELECT @ FROM items").table.as_deref(), Some("items"));

        assert_eq!(place("DELETE FROM t WHERE a = '@'").kind, Kind::Delete);
        assert_eq!(place("UPDATE t SET a = @").clause, Clause::Set);
        // A column of this name does not begin the values of an INSERT.
        assert_eq!(
            place("SELECT * FROM kv WHERE value = '@'").clause,
            Clause::Where
        );
    }

    #[test]
    fn what_did_not_come_through_is_named() {
        let mark = Mark::of("run");
        let through = |change: &dyn Fn(String) -> String| {
            compare(&mark, "'\"`)\\;-- ", &change(mark.value("'\"`)\\;-- ")))
        };
        assert_eq!(through(&|value| value), ("raw", String::new()));
        assert_eq!(
            through(&|value| value.to_uppercase()),
            ("raw", String::new())
        );
        let changed = |lost: &str| ("changed", lost.to_owned());
        assert_eq!(through(&|value| value.replace('\'', "''")), changed("'"));
        assert_eq!(through(&|value| value.replace('\'', "\\'")), changed("'"));
        assert_eq!(through(&|value| value.replace('\'', "'\\''")), changed("'"));
        assert_eq!(through(&|value| value.replace('\'', "")), changed("'"));
        assert_eq!(
            through(&|value| value.replace('\'', "&#39;").replace('"', "&quot;")),
            changed("'\"")
        );
        assert_eq!(through(&|value| value.replace(';', "%3B")), changed(";"));
        assert_eq!(through(&|value| value.replace('\\', "\\\\")), changed("\\"));
        assert_eq!(through(&|value| value.replace(' ', "")), changed(" "));
        assert_eq!(
            through(&|value| value.split('\'').next().unwrap().to_owned()).0,
            "cut"
        );
        assert_eq!(compare(&mark, "'", &mark.number).0, "raw");
    }

    #[test]
    fn a_lost_quote_tells_what_guards_it() {
        let mark = Mark::of("run");
        let guarded = |change: &dyn Fn(String) -> String| {
            let value = change(mark.value("'\"`)\\;-- "));
            let call = call(0, &[("0", "SELECT '", value.as_str(), "'")]);
            guard(&call.found[0], '\'')
        };
        assert_eq!(guarded(&|value| value.replace('\'', "''")), Some('\''));
        assert_eq!(guarded(&|value| value.replace('\'', "\\'")), Some('\\'));
        assert_eq!(guarded(&|value| value.replace('\'', "")), None);
        assert_eq!(guarded(&|value| value.replace('\'', "&#39;")), None);
        assert_eq!(guarded(&|value| value), None);
    }

    fn call(unread: usize, found: &[(&str, &str, &str, &str)]) -> Call {
        Call {
            unread,
            program: Some("git".to_owned()),
            shell: false,
            found: found
                .iter()
                .map(|(path, before, value, after)| Seen {
                    path: (*path).to_owned(),
                    before: (*before).to_owned(),
                    value: (*value).to_owned(),
                    after: (*after).to_owned(),
                    option: None,
                })
                .collect(),
        }
    }

    #[test]
    fn an_argument_that_is_handed_on_belongs_to_the_call_before_it() {
        let seen = |path: &str| format!(r#"{{"p":"{path}","b":"","v":"x","a":""}}"#);
        let line = |unread: isize, path: &str| {
            format!("TAGLOOK {{\"u\":{unread},\"f\":[{}]}}\n", seen(path))
        };
        let all = |text: &str| {
            calls(text, "TAG", "own")
                .iter()
                .map(|call| (call.unread, call.found.len()))
                .collect::<Vec<_>>()
        };
        assert_eq!(all("TAGtoken\nnoise\n"), []);
        assert_eq!(all(&line(0, "0")), [(0, 1)]);
        let two = format!("{}{}", line(2, "1"), line(-1, "0"));
        assert_eq!(all(&two), [(1, 2)]);
        assert_eq!(all(&format!("{two}{}", line(-1, "2"))), [(0, 3)]);
        assert_eq!(all(&format!("{two}{}", line(0, "0"))), [(1, 2), (0, 1)]);
        // Without the line in front, the other arguments are not known.
        assert_eq!(all(&line(-1, "1")), [(1, 1)]);
    }

    #[test]
    fn a_parameter_is_bound_and_a_text_is_not() {
        let mark = Mark::of("run");
        let value = mark.value("'");
        let shown = |calls: &[Call], api: &str| match super::shown(
            calls,
            &mark,
            Some("'"),
            VulnClass::SqlInjection,
            api,
        ) {
            Shown::Here(arrival) => arrival.arrives.place,
            Shown::Absent => "absent",
            Shown::Unseen => "unseen",
        };
        let text = ("0", "SELECT * FROM t WHERE a = '", value.as_str(), "'");
        let parameter = ("1.0", "", value.as_str(), "");
        assert_eq!(shown(&[call(0, &[text])], "db.query"), "sql-single");
        assert_eq!(shown(&[call(0, &[parameter])], "db.query"), "sql-bound");
        // The statement that holds it as well decides.
        assert_eq!(
            shown(&[call(0, &[parameter, text])], "db.query"),
            "sql-single"
        );
        // Another call of the same line may bind it.
        assert_eq!(
            shown(&[call(0, &[parameter]), call(0, &[text])], "db.query"),
            "sql-single"
        );
        let object = ("0.text", "SELECT * FROM t WHERE a = ", value.as_str(), "");
        assert_eq!(shown(&[call(0, &[object])], "db.query"), "sql-number");
        // The statement stands in an argument that could not be read: nothing is known.
        assert_eq!(shown(&[call(1, &[parameter])], "db.query"), "unseen");
        assert_eq!(shown(&[call(1, &[])], "db.query"), "unseen");
        assert_eq!(shown(&[call(0, &[])], "db.query"), "absent");
        assert_eq!(shown(&[], "db.query"), "unseen");
        // A piece of a statement, from the name of the call that takes it.
        let piece = ("0", "", value.as_str(), " desc");
        assert_eq!(shown(&[call(0, &[piece])], "query.orderByRaw"), "sql-order");
        assert_eq!(shown(&[call(0, &[piece])], "sequelize.literal"), "other");
    }

    #[test]
    fn a_command_is_read_by_a_shell_or_by_nobody() {
        let mark = Mark::of("run");
        let value = mark.value("'");
        let shown = |call: Call, api: &str| match super::shown(
            &[call],
            &mark,
            Some("'"),
            VulnClass::CommandInjection,
            api,
        ) {
            Shown::Here(arrival) => (arrival.arrives.place, arrival.shell),
            Shown::Absent => ("absent", None),
            Shown::Unseen => ("unseen", None),
        };
        let text = |before: &str| call(0, &[("0", before, value.as_str(), " out.png")]);
        for (before, place, quote) in [
            ("convert ", "sh-bare", Some(None)),
            ("convert '", "sh-single", Some(Some('\''))),
            ("convert 'a b' \"it's ", "sh-double", Some(Some('"'))),
            ("convert it\\'s ", "sh-bare", Some(None)),
            // Nothing in the table fits a text with a structure of its own.
            ("echo $(cat ", "other", None),
            ("echo \"`cat ", "other", None),
            ("(cd /tmp; ls ", "other", None),
            ("ls # ", "other", None),
            ("cat <<END\n", "other", None),
        ] {
            assert_eq!(
                shown(text(before), "child_process.exec"),
                (place, quote),
                "{before}"
            );
        }
        let argument = || call(0, &[("1.2", "", value.as_str(), "")]);
        assert_eq!(shown(argument(), "execFile"), ("sh-arg", None));
        let with = |change: &dyn Fn(&mut Call)| {
            let mut call = argument();
            change(&mut call);
            shown(call, "spawn")
        };
        assert_eq!(with(&|call| call.shell = true), ("sh-bare", Some(None)));
        assert_eq!(with(&|call| call.unread = 1), ("unseen", None));
        // A script gets it, and may do anything with it.
        let script = |call: &mut Call| call.program = Some("/bin/bash".to_owned());
        assert_eq!(with(&script), ("other", None));
        assert_eq!(
            with(&|call| {
                script(call);
                call.found[0].option = Some("-lc".to_owned());
                call.found[0].before = "ls \"".to_owned();
            }),
            ("sh-double", Some(Some('"')))
        );
        let program = call(0, &[("0", "", value.as_str(), "")]);
        assert_eq!(shown(program, "spawn"), ("sh-program", None));
        let folder = call(0, &[("2.cwd", "/data/", value.as_str(), "")]);
        assert_eq!(shown(folder, "spawn"), ("other", None));
    }

    #[test]
    fn a_path_tells_its_folders_and_whether_the_slash_arrives() {
        let mark = Mark::of("run");
        let (first, second) = (mark.first(), mark.second());
        let look = |before: &str, value: String, after: &str| {
            let call = call(0, &[("0", before, value.as_str(), after)]);
            let class = VulnClass::PathTraversal;
            match super::shown(&[call], &mark, signs(class), class, "fs.readFile") {
                Shown::Here(it) => (it.arrives.form, it.arrives.place, folders(&it.seen)),
                _ => ("nowhere", "", 0),
            }
        };
        let slash = format!("{first}/{second}");
        assert_eq!(
            look("/app/", slash.clone(), ".json"),
            ("raw", "path-middle", 1)
        );
        assert_eq!(
            look("./public/files/../", slash.clone(), ""),
            ("raw", "path-tail", 3)
        );
        assert_eq!(look("", slash, ""), ("raw", "path-whole", 0));
        // `path.basename`, and a slash that became another sign.
        assert_eq!(look("/app/files/", second.clone(), "").0, "cut");
        assert_eq!(
            look("/app/files/", format!("{first}_{second}"), "").0,
            "changed"
        );
    }

    #[test]
    fn the_record_keeps_the_best_look() {
        start();
        assert_eq!(finished(), None);
        note(&Arrives::nowhere("absent"));
        let raw = Arrives {
            form: "raw",
            lost: String::new(),
            place: "sql-single",
            calls: 1,
        };
        note(&raw);
        note(&Arrives::nowhere("unseen"));
        assert_eq!(finished(), Some(raw.clone()));
        assert_eq!(finished(), None);
        assert_eq!(
            serde_json::to_string(&raw).unwrap(),
            r#"{"as":"raw","lost":"","place":"sql-single","calls":1}"#
        );
    }
}
