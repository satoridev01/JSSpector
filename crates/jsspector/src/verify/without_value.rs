//! A request without the value that an exploit uses, for which the program may have an answer of its
//! own: a default, the list that the value narrows, the start page behind a path. No other request
//! is as common, and a change that is only tried with a value breaks it unseen. PySpector does the
//! same, in the same words.

use super::code_style::line_end;
use super::nested;
use super::plan::{Entry, tainted_identifiers};
use super::recipe_runtime::{named_initializer, words};
use super::sink_binding::{function_with, line_col_offset};
use jss_core::Finding;
use std::collections::BTreeSet;
use std::ops::Range;

/// What such a request got before any change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Bare {
    /// `without `file``, or `for `/`` where the value is the path.
    what: String,
    status: u16,
}

impl Bare {
    /// The one that a request `what` gets each time, when it is no error.
    pub(super) fn usual(what: String, mut status: impl FnMut() -> Option<u16>) -> Option<Self> {
        let first = status().filter(|status| (200..400).contains(status))?;
        let bare = Self {
            what,
            status: first,
        };
        bare.is_still(status()).then_some(bare)
    }

    pub(super) fn is_still(&self, now: Option<u16>) -> bool {
        now == Some(self.status)
    }

    /// What a report says about the status `now` of a changed program, and `Err` why the change is
    /// refused. The text does not count: a page may list what was asked before, or show what a
    /// program says that is not installed here.
    pub(super) fn kept(&self, now: Option<u16>) -> Result<Option<String>, String> {
        let Self { what, status } = self;
        match now {
            // The app counts the requests of the proof too.
            Some(429) => Ok(None),
            now if self.is_still(now) => {
                Ok(Some(format!("a request {what} still gets HTTP {status}")))
            }
            Some(now) => Err(format!(
                "a request {what} now gets HTTP {now} instead of HTTP {status}"
            )),
            None => Err(format!("a request {what} no longer gets a response")),
        }
    }
}

/// How to name the request without the value of `entry`, where the program has an answer of its own
/// for it. None goes to what deletes or moves something, nor where the code does not tell: with an
/// empty default that may be a whole folder, which the other findings of the app need too.
/// `page` is where a path starts.
pub(super) fn request_without(
    finding: &Finding,
    entry: &Entry,
    page: &str,
    read: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    let request = finding.source.expr.as_str();
    let names = tainted_identifiers(finding, entry);
    let mut given = names.clone();
    given.extend(identifiers(request).map(str::to_owned));
    let place = |file: &Option<String>, line: u32, col: u32| {
        let source = read(file.as_deref().unwrap_or(&finding.file))?;
        let at = line_col_offset(&source, line, col)?;
        let mut functions = functions_around(&source, &given, at);
        functions.sort_by_key(|function| function.start);
        let end = line_end(&source, at);
        Some(Place {
            source,
            functions,
            end,
        })
    };
    let (source, sink) = (&finding.source, &finding.sink);
    let steps = finding.trace.iter();
    let steps = steps.map(|step| place(&step.file, step.line, step.col));
    let mut flow = steps
        .chain([place(&None, source.line, source.col)])
        .flatten()
        .collect::<Vec<_>>();
    let end = place(&sink.file, sink.line, sink.col)?;
    end.outermost()?;
    flow.push(end);
    if deletes(&sink.api) || flow.iter().any(Place::deletes) {
        return None;
    }
    let mut inner = flow.iter().filter_map(Place::innermost);
    match entry {
        Entry::Url => Some(format!("for `{page}`")),
        Entry::Query(name) | Entry::Body(Some(name)) | Entry::Header(name) => inner
            .any(|text| has_an_own_answer(text, &names, request))
            .then(|| format!("without `{}`", nested::leaf(name))),
        Entry::Body(None) | Entry::PathParam(_) => None,
    }
}

/// A place of the flow, with the functions around it, the outermost first.
struct Place {
    source: String,
    functions: Vec<Range<usize>>,
    /// Behind its line.
    end: usize,
}

impl Place {
    /// The whole of the outermost function: what stands behind a place runs too.
    fn outermost(&self) -> Option<&str> {
        self.source.get(self.functions.first()?.clone())
    }

    /// What stands in the innermost function down to this place.
    fn innermost(&self) -> Option<&str> {
        let function = self.functions.last()?;
        self.source.get(function.start..self.end.min(function.end))
    }

    /// Whether its function deletes or moves something, or a constant that the function names:
    /// `const CLEAN = 'rm -rf uploads/'` may stand above it.
    fn deletes(&self) -> bool {
        let Some(whole) = self.outermost() else {
            return false;
        };
        let named = identifiers(whole).collect::<BTreeSet<_>>().into_iter();
        let mut named = named.filter_map(|name| named_initializer(&self.source, name));
        deletes(whole) || named.any(deletes)
    }
}

fn is_word(ch: char) -> bool {
    ch.is_alphanumeric() || "_$".contains(ch)
}

fn identifiers(code: &str) -> impl Iterator<Item = &str> {
    code.split(|ch| !is_word(ch)).filter(|it| !it.is_empty())
}

/// Whether a call, a command or a statement in `text` deletes or moves something. A word too many
/// only leaves the request out.
fn deletes(text: &str) -> bool {
    const WORDS: &[&str] = &["rm", "mv", "move", "rename", "drop", "del"];
    // Also as a part of a name: `rmdirSync`, `emptyDir`, `purgeUploads`.
    const PARTS: &[&str] = &[
        "rmdir", "rimraf", "unlink", "shred", "purge", "wipe", "erase", "destroy", "truncate",
        "emptydir",
    ];
    let lower = text.to_lowercase();
    let mut orders = words(&lower, "delete").filter_map(|at| lower.split_at_checked(at));
    identifiers(text).any(|name| {
        let word = name.to_lowercase();
        WORDS.contains(&word.trim_end_matches("sync"))
            || PARTS.iter().any(|part| word.contains(part))
            || takes_away(name)
    }) || orders.any(|(before, rest)| {
        // `find -delete`, `rsync --delete`, `users.delete(…)`, `DELETE FROM`, not `delete it.x`
        let behind = rest.trim_start_matches("delete").trim_start();
        before.ends_with(['-', '.']) || behind.starts_with("from")
    })
}

/// Whether a name says that something is deleted: `removeFile`, `deleteAll`, but not the operator
/// `delete`, `removed` or what is taken from an answer, an event or a page.
fn takes_away(name: &str) -> bool {
    const HARMLESS: &[&str] = &["eventlistener", "listener", "header", "attribute", "class"];
    ["Delete", "delete", "Remove", "remove"].iter().any(|verb| {
        let Some((_, rest)) = name.split_once(verb) else {
            return false;
        };
        // `removed`, `deletedAt`, but `removeDir`
        let mut behind = rest.chars();
        let past = behind.next() == Some('d') && !behind.next().is_some_and(char::is_lowercase);
        let object = rest.to_lowercase();
        name != "delete" && !past && !HARMLESS.iter().any(|it| object.starts_with(it))
    })
}

/// The functions around the code at `at` that take one of `names`, each from its parameters on.
fn functions_around(source: &str, names: &[String], at: usize) -> Vec<Range<usize>> {
    let places = names.iter().flat_map(|name| {
        let places = words(source, name).take_while(|place| *place <= at);
        places.map(move |place| place..place + name.len())
    });
    places
        .filter_map(|name| function_with(source, name))
        .filter(|function| function.contains(&at))
        .collect()
}

/// Whether `function`, a text from its parameters on, gives one of the value's `names` a default,
/// or asks whether it is there.
fn has_an_own_answer(function: &str, names: &[String], request: &str) -> bool {
    names.iter().any(|name| {
        words(function, name).any(|at| {
            let around = function.get(..at).zip(function.get(at + name.len()..));
            around.is_some_and(|(before, after)| may_be_missing(before, after, request))
        })
    })
}

/// Whether the text around a name says that it may have no value: `name || 'a'`, `!name`,
/// `(name = 'a') =>`, `{ name = 'a' }`, `{ name: 'a', ...req.query }`, `if (name)`,
/// `name === undefined`. `request` is what holds all values of its kind: `req.query`.
fn may_be_missing(before: &str, after: &str, request: &str) -> bool {
    let object = |ch: char| is_word(ch) || ".?['\"".contains(ch);
    let before = before.trim_end_matches(object).trim_end();
    let own = after.trim_start_matches(|ch: char| "'\"]".contains(ch) || ch.is_whitespace());
    let after = own.trim_start_matches(|ch: char| ch == ')' || ch.is_whitespace());
    let nothing = |rest: &str| {
        let rest = rest.trim_start_matches(['!', '=']).trim_start();
        ["undefined", "null", "''", "\"\""]
            .iter()
            .any(|it| rest.starts_with(it))
    };
    let kind = before.ends_with("typeof");
    let member = before.ends_with(['{', ',']);
    // `name: string = 'a'`, but not `name = req.query.name`.
    let typed = after.strip_prefix(':').map_or(after, |kind| {
        kind.trim_start_matches(|ch| is_word(ch) || " .<>[]|".contains(ch))
    });
    let value = typed.strip_prefix('=').map(str::trim_start);
    let default = value.is_some_and(|it| !it.starts_with(['=', '>']) && !it.starts_with(request));
    match after.get(..2).unwrap_or(after) {
        "||" | "??" | "&&" => true,
        "==" | "!=" => kind || nothing(after),
        "?." | "?:" | "=>" => false,
        _ if after.starts_with('?') => true,
        _ if default => member || before == "(",
        _ if after.starts_with(':') => {
            let (inside, behind) = after.split_once('}').unwrap_or((after, ""));
            // `Object.assign({ name: 'a' }, req.query)`
            let filled = behind.trim_start().strip_prefix(',').map(str::trim_start);
            member
                && (inside.contains(&format!("...{request}"))
                    || filled.is_some_and(|it| it.starts_with(request)))
        }
        _ => before.ends_with('!') || (before.ends_with("if (") && own.starts_with(')')),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jss_core::{Auth, Severity, SinkLoc, SourceLoc, TraceStep, VulnClass};

    /// How the request is called that the program `code` gets. Its value comes in at the last
    /// `req.query`, and its sink, a call of `api`, is the last `run(`. A step of the flow is what
    /// the engine says of it, and the code where it stands.
    fn asked(code: &str, api: &str, entry: &Entry, steps: &[(&str, &str)]) -> Option<String> {
        let place = |at: usize| {
            let (before, _) = code.split_at(at);
            let line = before.matches('\n').count() as u32 + 1;
            let column = before.rsplit('\n').next().unwrap().len() as u32 + 1;
            (line, column)
        };
        let (source, sink) = (code.rfind("req.query"), code.rfind("run("));
        let ((line, col), (sink_line, sink_col)) = (place(source.unwrap()), place(sink.unwrap()));
        let trace = steps.iter().map(|(note, at)| {
            let (line, col) = place(code.find(at).unwrap());
            let (file, note) = (None, (*note).to_owned());
            TraceStep {
                file,
                line,
                col,
                note,
            }
        });
        let finding = Finding {
            file: "app.js".to_owned(),
            sink: SinkLoc {
                file: None,
                api: api.to_owned(),
                arg: String::new(),
                line: sink_line,
                col: sink_col,
            },
            class: VulnClass::CommandInjection,
            severity: Severity::High,
            confidence: "high",
            auth: Auth::NoneDetected,
            function: "<anonymous>".to_owned(),
            entry: None,
            entry_at: None,
            source: SourceLoc {
                kind: "http",
                expr: "req.query".to_owned(),
                line,
                col,
                inputs: Vec::new(),
            },
            stored_by: None,
            trace: trace.collect(),
            key: String::new(),
            fingerprint: String::new(),
        };
        let read = |file: &str| (file == "app.js").then(|| code.to_owned());
        request_without(&finding, entry, "/docs/", &read)
    }

    fn file() -> Entry {
        Entry::Query("file".to_owned())
    }

    /// Whether a handler has an answer of its own for a request without `file`.
    fn has_one(code: &str, steps: &[(&str, &str)]) -> bool {
        let asked = asked(code, "exec", &file(), steps);
        assert!(asked.as_deref().is_none_or(|it| it == "without `file`"));
        asked.is_some()
    }

    #[test]
    fn a_program_may_have_an_answer_of_its_own_without_a_value() {
        let handler = |code: &str| {
            let code = format!("app.get('/f', (req, res) => {{\n{code}\n}})\n");
            let steps: &[_] = &[("assigned to `name`", "name")];
            let steps = if code.contains("name") { steps } else { &[] };
            has_one(&code, steps)
        };
        for own in [
            "run(req.query.file || 'a.txt')",
            "run(req.query['file'] ?? 'a.txt')",
            "run(String(req.query.file) || 'a.txt')",
            "const { file = 'a.txt' } = req.query\nrun(file)",
            "const { dir, file='a.txt' } = req.query\nrun(file)",
            "const { file: name = 'a.txt' } = req.query\nrun(name)",
            "const { file } = { file: 'a.txt', ...req.query }\nrun(file)",
            "const { file } = { dir, file: 'a.txt', more: 1, ...req.query }\nrun(file)",
            "const { file } = Object.assign({ file: 'a.txt' }, req.query)\nrun(file)",
            "let name = req.query.file\nif (!name) name = 'a.txt'\nrun(name)",
            "if (!req.query.file) return list()\nrun(req.query.file)",
            "if (req.query.file) {\n  run(req.query.file)\n}",
            "run(req.query.file ? req.query.file : 'a.txt')",
            "if (req.query.file === undefined) return list()\nrun(req.query.file)",
            "if (req.query.file == '') return list()\nrun(req.query.file)",
            "if (typeof req.query.file !== 'string') return list()\nrun(req.query.file)",
            "return req.query.file && run(req.query.file)",
        ] {
            assert!(handler(own), "{own}");
        }
        for none in [
            "run(req.query.file)",
            "run(req.query.files || 'a.txt')",
            "const file = req.query.file\nrun(`docs/${file}`)",
            "const { file } = req.query\nrun(file)",
            "const { file: name } = req.query\nrun(name)",
            "const { file } = { dir: 'a', ...req.query }\nrun(file)",
            "const { file } = { ...req.query, file: 'a.txt' }\nrun(file)",
            "const all = { file: 'a.txt' }\nconst { file } = { all, ...req.query }\nrun(file)",
            "let dir = 'a', file = req.query.file\nrun(file)",
            "if (req.query.file === 'all') return list()\nrun(req.query.file)",
            "run(req.query.file?.trim())",
            "if (known(req.query.file)) run(req.query.file)",
        ] {
            assert!(!handler(none), "{none}");
        }
    }

    #[test]
    fn a_sign_counts_from_the_first_line_of_the_function_down_to_the_sink() {
        let passed: &[_] = &[
            ("passed to `count()`", "count(req"),
            ("assigned to `file`", "file"),
        ];
        // The last line of each asks for the file, in a handler or through a function above it.
        let called = "app.get('/f', (req, res) => count(req.query.file, done))\n";
        for (code, steps) in [
            ("app.get('/f', (req, res) => {\n  if (!req.query.file) return list(res)\n  const dir = 'files/'\n  run(dir + req.query.file)\n})\n".to_owned(), &[][..]),
            ("app.get('/f', async function (req, res) {\n  if (!req.query.file) return list(res)\n  fs.stat('files', (error, stat) => {\n    run(req.query.file)\n  })\n})\n".to_owned(), &[]),
            ("class Files {\n  show(req, res) {\n    if (!req.query.file) return list(res)\n    run(req.query.file)\n  }\n}\n".to_owned(), &[]),
            ("const show = req => req.query.file ? run(req.query.file) : list()\n".to_owned(), &[]),
            (format!("const count = (file = 'a.txt', done) => run(`files/${{file}}`, done)\n{called}"), passed),
            (format!("function count(file: string = 'a.txt', done: Done): Promise<void> {{\n  return run(file, done)\n}}\n{called}"), passed),
            (format!("function count(file, done) {{\n  if (!file) return list(done)\n  run(file, done)\n}}\n{called}"), passed),
        ] {
            assert!(has_one(&code, steps), "{code}");
        }
        for (code, steps) in [
            // Another handler, another function, and what belongs to none.
            (format!("const count = (file, done) => run(file, done); const all = (file) => file || 'a.txt'\n{called}"), passed),
            (format!("function count(file, done) {{\n  run(file, done)\n}}\napp.get('/g', (req, res) => {{\n  const file = req.query.file || 'b.txt'\n  res.send(file)\n}})\n{called}"), passed),
            ("const first = (file = 'a.txt') => log(file)\napp.get('/f', (req, res) => {\n  run(req.query.file)\n})\n".to_owned(), &[]),
            ("const file = process.argv[2] || 'a.txt'\napp.get('/f', (req, res) => {\n  run(req.query.file)\n})\n".to_owned(), &[]),
            // Behind the sink, in the callback that its call opens.
            ("app.get('/f', (req, res) => {\n  const { file } = req.query\n  run(file, (error, out) => {\n    if (!file) log(error)\n  })\n})\n".to_owned(), &[]),
            // Nobody knows the function.
            ("const { file = 'a.txt' } = req.query\nrun(file)\n".to_owned(), &[]),
            ("if (known(req.query)) {\n  run(req.query.file || 'a.txt')\n}\n".to_owned(), &[]),
        ] {
            assert!(!has_one(&code, steps), "{code}");
        }
    }

    #[test]
    fn nothing_is_asked_of_what_deletes_or_moves() {
        let handler = |code: &str| {
            format!(
                "const clean = (file) => run('rm x')\napp.get('/f', (req, res) => {{\n  \
                 const file = req.query.file || ''\n  {code}\n}})\n"
            )
        };
        for (command, says) in [
            ("`rm -rf uploads/${file}`", true),
            ("'find up/' + file + ' -name x -delete'", true),
            ("'rsync --delete a ' + file", true),
            ("['mv', file, 'old']", true),
            ("'/usr/bin/shred ' + file", true),
            ("`delete  from notes where name = '${file}'`", true),
            ("'DROP TABLE ' + file", true),
            ("'Truncate ' + file", true),
            ("notes.deleteMany({ name: file })", true),
            ("fse.moveSync(file, 'old')", true),
            ("fse.emptyDir(file)", true),
            ("await del([file])", true),
            ("removeUpload(file)", true),
            ("users.delete(file)", true),
            ("purgeCache(file)", true),
            ("removeDir(file)", true),
            ("cache.wasDeleted(file)", false),
            ("run(file, { deletedAt: 0 })", false),
            ("req.removeHeader(file)", false),
            ("bus.removeListener(file)", false),
            ("'ls -la uploads/' + file", false),
            ("'warm --deleted=no ' + file", false),
            ("'SELECT deleted FROM notes WHERE name = ' + file", false),
        ] {
            for code in [
                format!("run({command})"),
                format!("const line = {command}\n  run(line)"),
                format!("run(\n    {command},\n    done,\n  )"),
            ] {
                let code = handler(&code);
                let expected = (!says).then_some("without `file`");
                assert_eq!(
                    asked(&code, "exec", &file(), &[]).as_deref(),
                    expected,
                    "{code}"
                );
                let expected = (!says).then_some("for `/docs/`");
                assert_eq!(
                    asked(&code, "exec", &Entry::Url, &[]).as_deref(),
                    expected,
                    "{code}"
                );
            }
        }
        // What stands behind the sink runs too.
        for (behind, says) in [
            ("fs.unlink(file, done)", true),
            ("delete seen[file]", false),
            ("done(file)", false),
        ] {
            let code = handler(&format!("run(file)\n  {behind}"));
            let got = asked(&code, "exec", &file(), &[]);
            assert_eq!(got.is_none(), says, "{behind}");
        }
        // The function of the sink has another name here, and the command comes from the handler.
        let plain = handler("run(file)");
        for api in [
            "fs.rm",
            "fs.promises.unlink",
            "rimraf",
            "fs.rmdirSync",
            "fs.rename",
        ] {
            assert_eq!(asked(&plain, api, &file(), &[]), None, "{api}");
        }
        for (above, says) in [
            ("const CLEAN = 'rm -rf uploads/'", true),
            ("const run = (line) => exec('mv ' + line)", true),
            (
                "const CLEAN = 'ls uploads/'\nconst OTHER = 'rm -rf uploads/'",
                false,
            ),
        ] {
            let code = format!("{above}\n{}", handler("run(CLEAN + file)"));
            assert_eq!(
                asked(&code, "exec", &file(), &[]).is_none(),
                says,
                "{above}"
            );
        }
        let through = "const count = (line, done) => run(line, done)\napp.get('/f', (req, res) => count('rm ' + (req.query.file || ''), done))\n";
        let steps: &[_] = &[("assigned to `line`", "line")];
        assert_eq!(asked(through, "exec", &file(), steps), None);
        assert!(asked(&through.replace("'rm '", "'ls '"), "exec", &file(), steps).is_some());
        // The whole handler counts, not only the function around the sink.
        let inside = "app.get('/f', (req, res) => {\n  const { file } = req.query\n  exec('rm old', () => {\n    known(file, (file) => run(file || 'a'))\n  })\n})\n";
        assert_eq!(asked(inside, "exec", &file(), &[]), None);
        assert!(asked(&inside.replace("rm", "ls"), "exec", &file(), &[]).is_some());
        // Every request has such a value, and nobody knows what stands around this sink.
        for always in [Entry::Body(None), Entry::PathParam("file".to_owned())] {
            assert_eq!(asked(&plain, "exec", &always, &[]), None);
        }
        assert_eq!(
            asked("run(req.query.file || 'a')\n", "exec", &Entry::Url, &[]),
            None
        );
    }

    #[test]
    fn only_the_status_counts_of_a_request_without_the_value() {
        let usual = |statuses: [Option<u16>; 2]| {
            let mut statuses = statuses.into_iter();
            Bare::usual("without `file`".to_owned(), || statuses.next().flatten())
        };
        for none in [
            [None, Some(200)],
            [Some(200), None],
            [Some(200), Some(302)],
            [Some(404); 2],
            [Some(500); 2],
        ] {
            assert_eq!(usual(none), None, "{none:?}");
        }
        assert!(usual([Some(200); 2]).is_some());
        let page = usual([Some(302); 2]).unwrap();
        let still = "a request without `file` still gets HTTP 302".to_owned();
        assert_eq!(page.kept(Some(302)), Ok(Some(still)));
        assert_eq!(page.kept(Some(429)), Ok(None));
        for (now, reason) in [
            (None, "no longer gets a response"),
            (Some(200), "now gets HTTP 200 instead of HTTP 302"),
            (Some(404), "now gets HTTP 404 instead of HTTP 302"),
        ] {
            let reason = format!("a request without `file` {reason}");
            assert_eq!(page.kept(now), Err(reason));
        }
    }
}
