//! A regression test for the project's own suite, delivered with a proven fix. Whoever writes it (a
//! template here, or the model), only the project's test runner decides whether it is kept: at its
//! own checks it has to fail on the scanned code and to pass with the fix.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use jss_core::{FileClass, Finding, VulnClass};
use serde::{Deserialize, Serialize};

use super::code_style::{CodeStyle, Import, behind_statement, imports, literal};
use super::library::{FileFixture, LibraryProbe};
use super::modules::Modules;
use super::plan::{Entry, Method, Probe};
use super::program::{self, NOT_STARTED, Port, Program};
use super::sandbox::{
    NO_BUILD, ProjectTests, TestResult, TestRun, TestState, normalize_rel, one_line,
};
use super::{Reproduction, nested, payload, test_answer, test_content};

/// What became of the test for one fix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum RegressionTest {
    /// It fails on the scanned code because of its own check, and passes with the fix.
    Proven {
        /// A new file, from the root of the project.
        path: String,
        content: String,
        framework: String,
        /// Runs only this file, from the root of the project.
        command: String,
        cases: Vec<TestCase>,
    },
    /// A test was written, but the runs did not confirm it.
    Unproven { reason: String },
    /// No test can be written for this finding or this project.
    Unsupported { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestCase {
    pub name: String,
    pub before: TestState,
    pub after: TestState,
}

impl RegressionTest {
    /// `problem` may go on after its first line with what the runner printed, for a model.
    pub fn unproven(problem: &str) -> Self {
        Self::Unproven {
            reason: one_line(problem.lines().next().unwrap_or_default()),
        }
    }

    pub fn unsupported(reason: impl Into<String>) -> Self {
        Self::Unsupported {
            reason: reason.into(),
        }
    }

    /// The same, with why a model gave no other test.
    pub fn without_answer(self, error: &str) -> Self {
        let and = |reason: &str| {
            one_line(&format!(
                "{reason}, and the model gave no other test: {error}"
            ))
        };
        match self {
            Self::Unproven { reason } => Self::Unproven {
                reason: and(&reason),
            },
            Self::Unsupported { reason } => Self::Unsupported {
                reason: and(&reason),
            },
            proven @ Self::Proven { .. } => proven,
        }
    }

    /// The new file, once it is proven.
    pub fn file(&self) -> Option<(String, String)> {
        match self {
            Self::Proven { path, content, .. } => Some((path.clone(), content.clone())),
            _ => None,
        }
    }
}

const MAX_CASES: usize = 50;
/// The length of a text that a test expects in an answer. A shorter one may be there by chance.
const EXPECTED_CHARS: std::ops::RangeInclusive<usize> = 3..=200;
/// Values tried for a normal request.
const MAX_VALUES: usize = 8;
/// The most lines of a file that are looked for in an answer.
const MAX_LINES: usize = 200;
/// The longest answer that a prompt or a report quotes, in bytes.
const MAX_QUOTED: usize = 4000;
/// Of a test that the app keeps from its end.
pub const LATE: &str = "the test does not finish in time on the scanned code";
/// Stands for no file and no host.
const MADE_UP: &str = "no-such-name";
/// How the names of files with code end.
const CODE: [&str; 8] = ["js", "cjs", "mjs", "jsx", "ts", "cts", "mts", "tsx"];

// ---------------------------------------------------------------------------------------------
// The proof.

/// A new test file that no run has confirmed yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    pub path: String,
    pub content: String,
    /// Runs only this file, from the root of the project.
    pub command: String,
    /// The normal use of a template.
    pub normal: Option<Normal>,
    /// Whether it runs without the services that the app was given here: it starts the app itself, or
    /// the project has no tests that need them too.
    pub alone: bool,
    /// What makes the program that it starts, on a computer that has only the code, and the folder
    /// for that.
    pub build: Option<(PathBuf, String)>,
    /// What this program leaves in the project whenever it runs, and Git ignores: its log.
    pub leaves: BTreeSet<String>,
}

/// A normal use and its whole answer. The test itself expects only a part of it, because the rest
/// may belong to one machine. `alone`, `last` and `question` are other contents for its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Normal {
    /// The case of the test for it.
    case: String,
    /// Only this case.
    alone: String,
    /// Only this case, after all attacks in it. It notes down the whole answer too.
    last: Option<String>,
    /// Notes down the whole answer to this use alone.
    question: String,
    answer: Answer,
    /// Whether the answer depends on the value. Of one that does not only the status counts.
    tells: bool,
}

/// Why a change does not pass a new test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// An attack still works.
    Attack(String),
    /// Another case fails with it.
    Case(String),
    /// The test itself is not right.
    Test(String),
}

/// A test that fails on the scanned code because of its own checks.
#[derive(Debug, Clone)]
pub struct Witness {
    draft: Draft,
    /// What stands beside it in its runs, see [`files_of_the_owner`].
    others: Vec<(String, String)>,
    before: TestRun,
}

impl Witness {
    /// The first draft that shows the flaw. After one that an app keeps from its end, the next one may
    /// start the app as a program, which it can end.
    pub fn by(
        tests: &ProjectTests,
        draft: impl Fn() -> Result<Draft, RegressionTest>,
    ) -> Result<Self, RegressionTest> {
        let run = |draft| Self::new(tests, draft).map_err(|why| RegressionTest::unproven(&why));
        let late = RegressionTest::unproven(LATE);
        match draft().and_then(run) {
            Err(test) if test == late => draft().and_then(run).map_err(|_| test),
            other => other,
        }
    }

    /// Runs `draft` alone on the scanned code. `Err` says why it shows nothing, then what the
    /// runner printed.
    pub fn new(tests: &ProjectTests, draft: Draft) -> Result<Self, String> {
        screen(&draft.content, tests)?;
        // A template deletes nothing, and its answers may list a folder.
        let others = match draft.normal {
            None => files_of_the_owner(&draft.content, tests),
            Some(_) => Vec::new(),
        };
        let mut files = others.clone();
        files.push((draft.path.clone(), draft.content.clone()));
        let before = tests.run(&files, None, &draft.command, draft.alone)?;
        if before.status.is_none() && draft.normal.is_some() {
            tests.note_that_hangs(&draft.content);
        }
        does_not_start(&before)?;
        fails_at_its_checks(&before)
            .map_err(|problem| format!("{problem}\n{}", before.details()))?;
        // An app may answer only so many requests, and a change is not to blame for that.
        if let Some(normal) = &draft.normal {
            let mut failed = before.failed();
            if let Some(case) = failed.find(|case| case.name.ends_with(&normal.case)) {
                let (name, why) = (&case.name, case.complaint());
                let problem = format!("the case \"{name}\" fails on the scanned code: {why}");
                return Err(format!("{}\n{}", one_line(&problem), before.details()));
            }
        }
        is_tidy(&before, tests, &draft.leaves)?;
        Ok(Self {
            draft,
            others,
            before,
        })
    }

    /// Holds a change to a test from a template, whose cases are sure: `Err` names the attack that
    /// works, or the case that fails twice, and the change is no fix.
    pub fn hold(
        &self,
        tests: &ProjectTests,
        change: &[(String, String)],
        build: Option<&str>,
    ) -> Result<RegressionTest, String> {
        let mut test = self.confirm(tests, change, build);
        if let Err(Refusal::Case(_)) = test {
            test = self.confirm(tests, change, build);
        }
        match test {
            Ok(test) => Ok(test),
            Err(Refusal::Test(problem)) => Ok(RegressionTest::unproven(&problem)),
            Err(Refusal::Attack(problem) | Refusal::Case(problem)) => Err(problem),
        }
    }

    /// Runs the test with a change.
    pub fn confirm(
        &self,
        tests: &ProjectTests,
        change: &[(String, String)],
        build: Option<&str>,
    ) -> Result<RegressionTest, Refusal> {
        let Draft {
            path,
            content,
            command,
            normal,
            alone,
            build: first,
            leaves,
        } = self.draft.clone();
        let run_with = |command: &str, change: &[(String, String)], build, content: &str| {
            let files = [change, &self.others, &[(path.clone(), content.to_owned())]].concat();
            tests.run(&files, build, command, alone)
        };
        let run = |change: &[(String, String)], build, content: &str| {
            run_with(&command, change, build, content)
        };
        let after = run(change, build, &content).map_err(Refusal::Test)?;
        // The app started with this change before, so it is the place that keeps it from that here.
        does_not_start(&after).map_err(Refusal::Test)?;
        let passes = |run: &TestRun| {
            run.status == Some(0) && !run.tests.is_empty() && run.failed().next().is_none()
        };
        let passes_alone = |normal: &Normal| {
            let alone = run(change, build, &normal.alone);
            alone.is_ok_and(|alone| passes(&alone))
        };
        // An app may answer only so many requests.
        let limited = |case: &TestResult| {
            let (name, why) = (&case.name, case.complaint());
            let problem = format!(
                "with the fix, the case \"{name}\" fails after the other cases and passes without \
                 them: {why}"
            );
            Refusal::Test(one_line(&problem))
        };
        let fails = |case: &str, why: &str| {
            one_line(&format!("the case \"{case}\" fails with the fix: {why}"))
        };
        let normal_case = normal.as_ref().map(|normal| normal.case.as_str());
        if let Some((case, tells)) = failed_case(&self.before, &after, normal_case) {
            let of_the_normal_use = normal_case.is_some_and(|name| case.name.ends_with(name));
            if of_the_normal_use && normal.as_ref().is_some_and(passes_alone) {
                return Err(limited(case));
            }
            let why = fails(&case.name, &case.complaint());
            let problem = format!("{why}\n{}", after.details());
            return Err(if !tells {
                Refusal::Test(problem)
            } else if of_the_normal_use || !failed_its_check(&case.message) {
                Refusal::Case(problem)
            } else {
                Refusal::Attack(problem)
            });
        }
        if after.status.is_none() || after.failed().next().is_some() {
            let (why, details) = (after.complaint(), after.details());
            let problem = format!("the test does not run with the fix: {why}\n{details}");
            return Err(Refusal::Test(problem));
        }
        let cases = self.before.tests.iter().map(|test| {
            let after = after.tests.iter().find(|other| other.name == test.name)?;
            let skipped = [test.state, after.state].contains(&TestState::Skipped);
            (!skipped).then(|| TestCase {
                name: test.name.clone(),
                before: test.state,
                after: after.state,
            })
        });
        let cases = cases
            .collect::<Option<Vec<_>>>()
            .filter(|cases| cases.len() == after.tests.len());
        let Some(cases) = cases else {
            let (then, now) = (&self.before.tests, &after.tests);
            let is_gone = |test: &&TestResult| now.iter().all(|other| other.name != test.name);
            return Err(Refusal::Test(match then.iter().find(is_gone) {
                Some(TestResult { name, .. }) if then.len() == now.len() => {
                    format!("the names of its cases change from run to run: `{name}`")
                }
                _ => "the test skips a case, or has other cases with the fix".to_owned(),
            }));
        };
        // What stands after the check that fails runs only with the fix.
        is_tidy(&after, tests, &leaves).map_err(Refusal::Test)?;
        if self.before.status == Some(0) || after.status != Some(0) {
            let problem = "the exit code of its command does not tell its result";
            return Err(Refusal::Test(problem.to_owned()));
        }
        if let Some(normal) = &normal {
            let said = |run: TestRun| run.answers.iter().find_map(answer);
            let last = normal.last.as_ref();
            let last = last.and_then(|last| run(change, build, last).ok());
            let (ended, stopped): (Vec<_>, Vec<_>) =
                last.into_iter().partition(|last| passes(last));
            let kept = |now: &Answer| now.is_like(&normal.answer);
            let is_kept = ended
                .into_iter()
                .find_map(said)
                .is_some_and(|now| kept(&now));
            // Asked again without the change: an answer may have the time in it.
            if normal.tells
                && !is_kept
                && let Some(now) = run(change, build, &normal.question).ok().and_then(said)
                && !kept(&now)
                && let Some(then) = run(&[], None, &normal.question).ok().and_then(said)
                && kept(&then)
            {
                let Normal { case, answer, .. } = normal;
                let named = cases.iter().find(|other| other.name.ends_with(case));
                let case = named.map_or(case, |case| &case.name);
                let why = format!("the answer is now {now}, it was {answer}");
                return Err(Refusal::Case(fails(case, &why)));
            }
            // An app that has stopped to answer says nothing about the last attacks.
            let mut stopped = stopped.iter().flat_map(TestRun::failed);
            if let Some(case) = stopped.find(|case| !case.name.is_empty())
                && passes_alone(normal)
            {
                return Err(limited(case));
            }
        }
        // The command that people get makes the program first, and so it has to pass too.
        let mut command = command.clone();
        if let Some((folder, first)) = &first {
            command = tests.after(folder, first, &command);
            let whole = run_with(&command, change, None, &content).map_err(Refusal::Test)?;
            if !passes(&whole) {
                let why = whole.complaint();
                let problem = format!("`{first}` {NO_BUILD}: {why}");
                return Err(Refusal::Test(problem));
            }
        }
        Ok(RegressionTest::Proven {
            path,
            content,
            framework: tests.runner().to_owned(),
            command,
            cases,
        })
    }
}

/// A run in which the app itself did not start: no case says anything of the code.
fn does_not_start(run: &TestRun) -> Result<(), String> {
    // Some runners name the hook, and others only say that the cases were cancelled.
    let mut said = run.failed().map(|case| case.message.as_str());
    let failed = said.any(|said| said.contains(NOT_STARTED)) || run.output.contains(NOT_STARTED);
    (!failed)
        .then_some(())
        .ok_or_else(|| NOT_STARTED.to_owned())
}

/// The case that says most of what fails in the run `after`, and whether it tells something about
/// the change. An attack that works says more than the normal use, which is the case `normal`.
fn failed_case<'a>(
    before: &TestRun,
    after: &'a TestRun,
    normal: Option<&str>,
) -> Option<(&'a TestResult, bool)> {
    let passed = |case: &TestResult| {
        let mut cases = before.tests.iter();
        cases.any(|other| other.name == case.name && other.state == TestState::Passed)
    };
    let failed = || after.failed().filter(|case| !case.name.is_empty());
    // An attack that only takes too long now, or has another error, does not work any more.
    let telling = failed().filter(|case| failed_its_check(&case.message) || passed(case));
    let telling = telling.min_by_key(|case| normal.is_some_and(|name| case.name.ends_with(name)));
    let other = || failed().next().map(|case| (case, false));
    telling.map(|case| (case, true)).or_else(other)
}

/// Whether a run of a new test left the code as it was. What the project's own runs leave too, such
/// as caches and the report of the coverage, is not from it, and neither is what its app `leaves`.
fn is_tidy(run: &TestRun, tests: &ProjectTests, leaves: &BTreeSet<String>) -> Result<(), String> {
    let own = |files: &BTreeSet<String>| files.difference(tests.leave()).next().cloned();
    if let Some(removed) = own(&run.removed) {
        let removed = removed.trim_end_matches(OF_THE_OWNER);
        return Err(format!("it deletes files of the project: `{removed}`"));
    }
    own(&run.left.difference(leaves).cloned().collect()).map_or(Ok(()), |left| {
        Err(format!("it leaves files behind in the project: `{left}`"))
    })
}

/// Whether the scanned code fails a test for the right reason, and passes it for a normal use.
fn fails_at_its_checks(before: &TestRun) -> Result<(), String> {
    if before.status.is_none() {
        return Err(LATE.to_owned());
    }
    let of = |state| before.tests.iter().filter(move |test| test.state == state);
    if let Some(other) = of(TestState::Failed).find(|test| !failed_its_check(&test.message)) {
        let (name, why) = (&other.name, other.complaint());
        return Err(if name.is_empty() {
            format!("the test does not load: {why}")
        } else {
            format!("the case \"{name}\" fails for another reason than its check: {why}")
        });
    }
    let count = before.tests.len();
    if count == 0 {
        return Err(format!("the test does not run: {}", before.complaint()));
    }
    if count > MAX_CASES {
        return Err(format!(
            "the new test has {count} cases, and a delivered one has at most {MAX_CASES}"
        ));
    }
    if of(TestState::Failed).next().is_none() {
        return Err("the test does not fail on the scanned code".to_owned());
    }
    if of(TestState::Passed).next().is_none() {
        return Err("no normal use in the test passes on the scanned code".to_owned());
    }
    Ok(())
}

/// Whether a failure is the test's own check speaking, not an error around it.
fn failed_its_check(message: &str) -> bool {
    let first = message.trim_start().lines().next().unwrap_or_default();
    let checks = ["AssertionError", "ERR_ASSERTION", "expect("];
    let misused = ["Matcher error", "invalid for this assertion"];
    let checked = checks.iter().any(|word| first.contains(word))
        || first.trim_start_matches("Error: ").starts_with("expected ");
    checked && !misused.iter().any(|word| message.contains(word))
}

/// Whether `content` may leave the tool. The reason for a report does not repeat what it may not
/// hold.
fn screen(content: &str, tests: &ProjectTests) -> Result<(), String> {
    let is_own = |path: &str| texts_of(tests).any(|(_, text)| text.contains(path));
    if let Some(problem) = test_content::problem(content, is_own) {
        return Err(problem);
    }
    let lower = content.to_ascii_lowercase();
    if super::fix::SANDBOX_NAMES
        .iter()
        .any(|name| lower.contains(name))
    {
        return Err("the test names something of JSSpector's sandbox".to_owned());
    }
    // A name without a number may be an ordinary word.
    let mut machine = tests.machine().iter();
    if machine.any(|name| name.contains(|ch: char| ch.is_ascii_digit()) && content.contains(name)) {
        return Err("the test has the name, a version or the date of this machine".to_owned());
    }
    let in_sandbox = |(at, folder): (usize, &str)| {
        let entry = content[at + folder.len()..]
            .split(['/', '\'', '"', '`'])
            .next();
        let starts = content[..at].ends_with(['\'', '"', '`', ' ', '=']);
        starts && entry.is_some_and(|entry| !entry.is_empty() && tests.code().join(entry).exists())
    };
    if content.match_indices("/app/").any(in_sandbox) {
        return Err("the test names the folder in which it ran".to_owned());
    }
    Ok(())
}

/// Runs a new file whose tests pass, and that the project does not get: the command that runs only
/// this file, and that run, which ends whatever the app holds open.
fn run_alone(
    tests: &ProjectTests,
    path: &str,
    content: String,
    alone: bool,
) -> Result<(String, TestRun), String> {
    let file = [(path.to_owned(), content)];
    let mut problem = String::new();
    for command in tests.commands_for(path) {
        let ends = format!("export JSS_TEST_ENDS=1; {command}");
        let run = tests.run(&file, None, &ends, alone)?;
        does_not_start(&run)?;
        if run.status.is_none() {
            let [(_, content)] = &file;
            tests.note_that_hangs(content);
            return Err("it does not finish in time".to_owned());
        }
        let only_this = run.tests.iter().all(|test| test.file == path);
        if run.status == Some(0) && !run.tests.is_empty() && only_this {
            return Ok((command, run));
        }
        problem = if only_this {
            run.complaint()
        } else {
            "no command runs only the new file".to_owned()
        };
    }
    Err(problem)
}

// ---------------------------------------------------------------------------------------------
// How the project writes its tests.

/// The style of the project's tests, seen in the one that is closest to the new one.
#[derive(Debug, Clone)]
struct Style {
    /// That test: its path from the root of the project, and its text. A project without tests has
    /// none, and there the vulnerable file shows how its code is written.
    example: Option<(String, String)>,
    /// The folder of the new one, from the root.
    folder: String,
    code: CodeStyle,
    /// Whether Node runs it as an ES module. Not known where a tool of the project compiles it.
    native: Option<bool>,
    /// How the names of the test files end, `.test.js`, and what joins the words before it.
    ending: String,
    joint: &'static str,
    framework: String,
    imports: Vec<Import>,
    /// What it tells its tools at its top: `/* eslint-env mocha */`.
    notes: String,
    /// Whether the app that it calls has nothing of the code under test.
    of_another_app: bool,
}

impl Style {
    /// `about` is what a test of the same entry mentions: its route, or the name of a function. The
    /// code under test is in `file`.
    fn find(root: &Path, tests: &ProjectTests, about: &str, file: &str) -> Result<Self, String> {
        let framework = tests.own_runner().filter(|_| !tests.compiled());
        let Some(framework) = framework else {
            return Ok(Self::of_code(root, tests, file));
        };
        let ran = tests.files().collect::<BTreeSet<_>>();
        // What the runner ran is a test under any name: `test.js`.
        let mut files = sources(root, FileClass::Test);
        for path in &ran {
            if !files.iter().any(|file| file == path) {
                files.push((*path).to_owned());
            }
        }
        let read = |file: &str| std::fs::read_to_string(root.join(file)).ok();
        let modules = Modules::new(root, tests.shared().iter().cloned(), &read);
        // Two apps of one project may have the same route.
        let mut apps = BTreeMap::new();
        let mut is_of_another_app = |(path, text): (&str, &str)| {
            let app = app_under_test(&imports(text), text);
            let app = app.and_then(|app| modules.file(path, &app.module));
            app.is_some_and(|app| {
                let of_another = || is_code_of_another(&modules, root, &app, file);
                *apps.entry(app.clone()).or_insert_with(of_another)
            })
        };
        let example = files
            .into_iter()
            .rev()
            .filter(|path| tests.shares(path) && Path::new(path).starts_with(tests.folder()))
            .filter_map(|path| Some((std::fs::read_to_string(root.join(&path)).ok()?, path)))
            .map(|(text, path)| (text.replace("\r\n", "\n"), path))
            .filter(|(text, _)| is_test(text))
            // The first of the best: `max_by_key` keeps the last one.
            .max_by_key(|(text, path)| {
                let calls_app = app_under_test(&imports(text), text).is_some();
                let has_code = calls_app && !is_of_another_app((path, text));
                let ran = ran.contains(path.as_str());
                (ran, has_code, calls_app, text.contains(about))
            });
        let Some((text, path)) = example else {
            // Its runner needs no other file.
            return if framework == "node-test" {
                Ok(Self::of_code(root, tests, file))
            } else {
                Err("no test file was found that everybody has who has the project".to_owned())
            };
        };
        let name = path.rsplit('/').next().unwrap_or(&path);
        let extension = name
            .rsplit_once('.')
            .map_or("js", |(_, extension)| extension);
        let code = CodeStyle::of(&path, &text);
        Ok(Self {
            of_another_app: is_of_another_app((&path, &text)),
            native: match framework {
                _ if !code.modules => Some(false),
                "node-test" | "mocha" if !code.typescript => Some(true),
                _ => None,
            },
            code,
            ending: test_ending(name).unwrap_or_else(|| format!(".test.{extension}")),
            joint: joint(name),
            framework: framework.to_owned(),
            imports: imports(&text),
            notes: notes(&text),
            folder: path.rsplit_once('/').map_or("", |(at, _)| at).to_owned(),
            example: Some((path, text)),
        })
    }

    /// The style of the first test of a project, for the runner of Node: like the vulnerable `file`.
    /// It is TypeScript only when the project has `tsx`, which runs it.
    fn of_code(root: &Path, tests: &ProjectTests, file: &str) -> Self {
        let text = std::fs::read_to_string(root.join(file)).unwrap_or_default();
        let text = text.replace("\r\n", "\n");
        let package = tests.folder();
        let manifest = std::fs::read(root.join(package).join("package.json"));
        let manifest = serde_json::from_slice::<serde_json::Value>(&manifest.unwrap_or_default());
        let kind = manifest
            .ok()
            .and_then(|manifest| manifest.get("type").cloned());
        let of_modules = kind.is_some_and(|kind| kind == "module");
        let ending = file.rsplit_once('.').map_or("", |(_, ending)| ending);
        let typescript = is_typescript(file) && tests.lists("tsx");
        let (native, ending) = match ending {
            _ if typescript => (of_modules, "ts"),
            "mjs" | "mts" if !of_modules => (true, "mjs"),
            _ => (of_modules, "js"),
        };
        let of_the_package = |name: &&str| {
            let folder = package.join(name);
            let mut files = tests.shared().iter();
            files.any(|file| Path::new(file).starts_with(&folder))
        };
        let folder = ["test", "tests", "__tests__", "spec"].into_iter();
        let folder = folder.into_iter().find(of_the_package).unwrap_or("test");
        let mut code = CodeStyle::of(file, &text);
        code.typescript = typescript;
        code.modules = typescript || native;
        Self {
            example: None,
            folder: package.join(folder).display().to_string(),
            code,
            native: Some(native),
            ending: format!(".test.{ending}"),
            joint: joint(file.rsplit('/').next().unwrap_or(file)),
            framework: tests.runner().to_owned(),
            imports: Vec::new(),
            notes: String::new(),
            of_another_app: false,
        }
    }

    /// The folder `to` of the project as an expression of the new test. `None` where the test runs in
    /// it, and nothing in the test tells its own place for sure.
    fn place(&self, tests: &ProjectTests, to: &Path) -> Option<String> {
        let way = program::way(&self.folder, to);
        let vitest = self.framework == "vitest";
        match self.native {
            Some(false) => {
                let parts = way.split('/').map(|part| format!(", {}", literal(part)));
                Some(format!("path.join(__dirname{})", parts.collect::<String>()))
            }
            native if native == Some(true) || vitest => {
                Some(format!("new URL('{way}/', import.meta.url)"))
            }
            _ => {
                let way = program::way(&tests.folder().display().to_string(), to);
                (way != ".").then(|| literal(&way))
            }
        }
    }

    /// What a file of the project's first test is, for whoever writes one without an example.
    fn kind(&self) -> &'static str {
        match self.native {
            _ if self.example.is_some() => "",
            _ if self.code.typescript => "TypeScript with `import`",
            Some(true) => "an ES module",
            _ => "a CommonJS module with `require`",
        }
    }

    /// The text of a whole file with `code`.
    fn file(&self, code: &str) -> String {
        self.notes.clone() + &self.code.dressed(code)
    }

    /// A free name next to the example, after the entry and the class.
    fn new_path(
        &self,
        entry: &str,
        class: VulnClass,
        is_free: impl Fn(&str) -> bool,
    ) -> Result<String, String> {
        let mut words = String::new();
        for ch in format!("{entry}-{}", class.name()).chars() {
            // `loadReports` is two words.
            if ch.is_ascii_uppercase() && words.ends_with(|last: char| last.is_ascii_lowercase()) {
                words.push('-');
            }
            words.push(ch);
        }
        let words = words.to_ascii_lowercase();
        let words = words.split(|ch: char| !ch.is_ascii_alphanumeric());
        let words = words.filter(|word| !word.is_empty()).collect::<Vec<_>>();
        let (folder, joint) = (&self.folder, self.joint);
        let mut name = words.join(joint);
        let stem = name.clone();
        for number in 2.. {
            let path = format!("{folder}/{name}{}", self.ending);
            let path = path.trim_start_matches('/');
            if !accepted_path(path) {
                return Err(format!("no pull request may add a test at {path}"));
            }
            if is_free(path) {
                return Ok(path.to_owned());
            }
            name = format!("{stem}{joint}{number}");
        }
        Ok(name)
    }

    /// The statements that bring in the runner's functions and checks, when they are not global.
    fn runner(&self, names: &str) -> String {
        let globals = !self
            .imports
            .iter()
            .any(|import| import.module == "@jest/globals");
        match self.framework.as_str() {
            "vitest" => self.code.named(&format!("{names}, expect"), "vitest"),
            "jest" if globals => String::new(),
            "jest" => self
                .code
                .named(&format!("{names}, expect"), "@jest/globals"),
            "node-test" => self.code.named(names, "node:test") + &self.code.builtin(&["assert"]),
            _ => self.code.builtin(&["assert"]),
        }
    }

    /// The hook that runs behind all cases of a file.
    fn after(&self) -> &'static str {
        if self.expects() { "afterAll" } else { "after" }
    }

    /// Whether the runner has its own checks, `expect(...)`.
    fn expects(&self) -> bool {
        ["jest", "vitest"].contains(&self.framework.as_str())
    }

    fn equal(&self, actual: &str, expected: &str) -> String {
        if self.expects() {
            format!("expect({actual}).toBe({expected});")
        } else {
            format!("assert.strictEqual({actual}, {expected});")
        }
    }

    /// The answer `actual` is `whole` now. Only `part` of it is sure to stay.
    fn keeps(&self, actual: &str, whole: &str, part: &str) -> String {
        let expected = literal(part);
        if whole == part {
            self.equal(actual, &expected)
        } else if self.expects() {
            format!("expect({actual}).toContain({expected});")
        } else {
            format!("assert.ok({actual}.includes({expected}));")
        }
    }

    fn differs(&self, actual: &str, other: &str) -> String {
        if self.expects() {
            format!("expect({actual}).not.toBe({other});")
        } else {
            format!("assert.notStrictEqual({actual}, {other});")
        }
    }

    fn lacks(&self, text: &str, part: &str) -> String {
        if self.expects() {
            format!("expect({text}).not.toContain({part});")
        } else {
            format!("assert.ok(!{text}.includes({part}));")
        }
    }
}

/// What a model needs to know about the project to write the new test.
#[derive(Default)]
pub struct Place {
    /// The new file, from the root of the project.
    pub path: String,
    /// Runs only this file, from the root of the project.
    pub command: String,
    /// A test of the project: its path from the root, and its text.
    pub example: Option<(String, String)>,
    /// What kind of file the first test of a project without tests is.
    pub kind: &'static str,
    /// A request as the new file can send it, and its answer.
    pub normal: Option<String>,
    /// Whether that is one of a normal use, so that a fix has to keep the answer.
    pub is_normal: bool,
    /// What the app has here and the new test has not: `MongoDB`.
    pub services: Vec<String>,
    /// What the project's tests replace by a stand-in on the way of this entry.
    pub stand_ins: BTreeSet<String>,
    /// The `package.json` of the tests.
    pub manifest: String,
    /// See [`Draft`].
    pub alone: bool,
    pub build: Option<(PathBuf, String)>,
    pub leaves: BTreeSet<String>,
}

impl Place {
    pub fn find(
        finding: &Finding,
        probe: Option<&Probe>,
        tests: &ProjectTests,
    ) -> Result<Self, String> {
        let root = tests.code();
        let entry = finding.entry.as_deref().unwrap_or(&finding.function);
        let entry = entry.rsplit(' ').next().unwrap_or(entry);
        let about = entry.split(['{', ':']).next().unwrap_or(entry);
        // One that is a link may lead out of the project.
        let manifest = tests.folder().join("package.json").display().to_string();
        let manifest = tests.shares(&manifest).then(|| root.join(manifest));
        let manifest = manifest.and_then(|manifest| std::fs::read_to_string(manifest).ok());
        let is_first = tests.own_runner().is_none();
        let services = tests.launch().filter(|_| is_first);
        let place = Self {
            stand_ins: stand_ins(&root, finding.class, about, &way(finding)),
            manifest: manifest.unwrap_or_default(),
            services: services.map_or_else(Vec::new, |launch| launch.services.clone()),
            ..Self::default()
        };
        let route = probe.and_then(|probe| Route::find(finding, probe, tests).ok());
        if let Some(route) = route {
            let head = route.way.imports(&route.style, &[], "describe, it");
            let code = format!("{head}\n{}\n", route.way.send);
            let code = route.style.code.dressed(&code);
            let answer = &route.normal;
            let value = literal(&answer.value);
            return Ok(Self {
                normal: Some(format!("{code}\n`await send({value})` gives {answer}")),
                is_normal: route.is_normal,
                path: route.path,
                command: route.command,
                kind: route.style.kind(),
                example: route.style.example,
                alone: route.way.alone,
                build: route.way.build,
                leaves: route.leaves,
                ..place
            });
        }
        let style = Style::find(&root, tests, about, &finding.file)?;
        let is_free = |path: &str| tests.gives_name(path, finding);
        let path = style.new_path(last_word(entry), finding.class, is_free)?;
        let empty = format!(
            "{}describe('a new file', () => {{\n  it('runs', () => {{}});\n}});\n",
            style.runner("describe, it")
        );
        let (command, _) = run_alone(tests, &path, style.file(&empty), is_first)?;
        Ok(Self {
            path,
            command,
            kind: style.kind(),
            example: style.example,
            alone: is_first,
            ..place
        })
    }

    /// What a model wrote. `poc` is the request that it was shown.
    pub fn draft(
        &self,
        content: String,
        poc: Option<&Reproduction>,
        tests: &ProjectTests,
    ) -> Result<Draft, String> {
        let replaced = replaced_with_helpers(&test_files(&tests.code()), &self.path, &content);
        if let Some(missing) = self.stand_ins.difference(&replaced).next() {
            return Err(format!(
                "the project's tests use a stand-in (`{missing}`), and the new test does not"
            ));
        }
        let headers = poc.map_or(&[][..], |poc| &poc.headers).iter();
        let sessions = headers.filter_map(|header| {
            let (name, value) = header.split_once(':')?;
            super::credential_header(name).then_some(value)
        });
        // `Bearer <token>`, and `<name>=<token>` in a cookie.
        let words = sessions.flat_map(|value| value.split([' ', ';', ',']));
        let mut secrets = words.flat_map(|word| {
            let of_a_cookie = word.split_once('=').map(|(_, value)| value);
            [Some(word), of_a_cookie].into_iter().flatten()
        });
        if secrets.any(|secret| secret.len() >= 8 && content.contains(secret)) {
            return Err("the test has the cookie or the token of the request".to_owned());
        }
        let example = self.example.as_ref().map_or("", |(_, text)| text);
        if let Some(name) = ignored_file(&content, example, tests) {
            return Err(format!(
                "the test names a file that Git ignores, and no other checkout has it\n`{name}`"
            ));
        }
        let normal = self.normal.as_deref().unwrap_or_default();
        let unknown = expects_more(normal, &content, tests);
        if !unknown.is_empty() {
            let words = unknown.iter().take(5).map(|word| format!("`{word}`"));
            return Err(format!(
                "the test expects something of the normal answer that stands neither in the \
                 request nor in a file of the project, like a time, a host name, a version or an \
                 exit code\n{}",
                words.collect::<Vec<_>>().join(", ")
            ));
        }
        Ok(Draft {
            path: self.path.clone(),
            content,
            command: self.command.clone(),
            normal: None,
            alone: self.alone,
            build: self.build.clone(),
            leaves: self.leaves.clone(),
        })
    }
}

/// The paths of all files below `folder` of the project, but for those of packages and hidden ones.
fn paths_below(root: &Path, folder: &str, paths: &mut Vec<String>) {
    for entry in std::fs::read_dir(root.join(folder))
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name == "node_modules" {
            continue;
        }
        let path = format!("{folder}{name}");
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            paths_below(root, &format!("{path}/"), paths);
        } else {
            paths.push(path);
        }
    }
}

/// The file of the project that a test names, `/reports?name=june.csv`, and that Git ignores. It
/// may be private. The project's own test, `example`, may name one that a build makes.
fn ignored_file(content: &str, example: &str, tests: &ProjectTests) -> Option<String> {
    let ends = |ch: char| ch.is_whitespace() || "'\"`;|&(),<>=?#".contains(ch);
    let mut texts = content.split(ends).filter(|text| !example.contains(text));
    let mut files = Vec::new();
    paths_below(&tests.code(), "", &mut files);
    texts.find_map(|text| {
        let path = text.trim_start_matches(['.', '/', '\\']);
        let name = path.rsplit(['/', '\\']).next()?;
        // An import means one file: not `dist/stats.js` with `../src/stats.js`.
        let is_code = jss_core::SourceKind::from_path(Path::new(name)).is_some();
        let named = if is_code || text.starts_with('.') {
            path
        } else {
            name
        };
        let is_named = |file: &&String| {
            let folder = file.strip_suffix(named);
            folder.is_some_and(|folder| folder.is_empty() || folder.ends_with('/'))
        };
        let shared = tests.shared().iter().any(|file| is_named(&file));
        (name.contains('.') && !shared && files.iter().any(|file| is_named(&file)))
            .then(|| name.to_owned())
    })
}

/// The name of a file that a test did not make.
const OF_THE_OWNER: &str = "a-file-of-its-owner";

/// A file in each folder that the texts of a test name and that Git ignores. The owner may have
/// others there, and a clean checkout does not show that the test deletes them.
fn files_of_the_owner(content: &str, tests: &ProjectTests) -> Vec<(String, String)> {
    let code = tests.code();
    // `path.join('data', 'uploads')`
    let content = content.replace("', '", "/").replace("\", \"", "/");
    let mut paths = BTreeSet::new();
    for (text, _) in test_answer::texts(&content) {
        for path in text.split(|ch: char| !ch.is_alphanumeric() && !"_-./".contains(ch)) {
            let path = path.trim_start_matches(['.', '/']);
            paths.extend([Path::new(path).to_owned(), tests.folder().join(path)]);
        }
    }
    let is_ignored = |file: &Path| jss_core::ignores(&code, file);
    let first_ignored = |path: &std::path::PathBuf| {
        let folders = path.ancestors().filter(|folder| {
            folder.components().next().is_some()
                && is_ignored(&folder.join(OF_THE_OWNER))
                // The last name may be a file, unless `.gitignore` says `uploads/`.
                && (*folder != path || !is_ignored(folder))
        });
        folders.last().map(|folder| folder.join(OF_THE_OWNER))
    };
    let mut files = paths
        .iter()
        .filter_map(first_ignored)
        .collect::<BTreeSet<_>>();
    files.retain(|file| {
        let plain = |part| matches!(part, Component::Normal(name) if name != "node_modules");
        file.components().all(plain) && !file.ancestors().any(|above| code.join(above).is_file())
    });
    let files = files.into_iter().map(|file| file.display().to_string());
    files.map(|file| (file, String::new())).collect()
}

/// The words and numbers that a test expects of the answer in `normal` and that stand neither in the
/// request there nor in a file that Git has: they may be private, or belong to one machine or one
/// minute.
fn expects_more(normal: &str, content: &str, tests: &ProjectTests) -> Vec<String> {
    let (request, answer) = normal.split_once("` gives ").unwrap_or((normal, ""));
    let (status, said) = answer.split_once(", ").unwrap_or((answer, ""));
    let decoded = test_content::percent_decoded(request);
    let sent = format!("{request} {decoded} {status} location text");
    test_answer::unknown(&sent, said, content, texts_of(tests))
}

/// The files that every checkout of the project has: name and text.
fn texts_of(tests: &ProjectTests) -> impl Iterator<Item = (String, String)> {
    tests.shared().iter().map(|file| {
        let text = text_of(&tests.code().join(file));
        (file.clone(), text.unwrap_or_default())
    })
}

/// The text of a file, unless it is a pointer of Git LFS: other checkouts have the real file there.
fn text_of(file: &Path) -> Option<String> {
    let text = std::fs::read_to_string(file).ok()?;
    (!text.starts_with("version https://git-lfs.github.com/spec/")).then_some(text)
}

// ---------------------------------------------------------------------------------------------
// What the project's tests avoid.

/// Calls that replace their first argument.
const REPLACES: [&str; 14] = [
    "jest.mock",
    "jest.doMock",
    "jest.unstable_mockModule",
    "jest.spyOn",
    "jest.replaceProperty",
    "vi.mock",
    "vi.doMock",
    "vi.spyOn",
    "vi.stubGlobal",
    "mock.method",
    "mock.module",
    "sinon.replace",
    ".stub",
    "td.replace",
];
/// Tools for that, and their functions with ordinary names: `stub(cp, 'exec')`,
/// `sandbox.replace(cp, 'exec', fake)`.
const TOOLS: [&str; 3] = ["sinon", "ts-sinon", "testdouble"];
const TOOL_CALLS: [&str; 3] = ["stub(", "replace(", "mock("];
/// Packages that are only there to replace something, beside all with `mock` in their name.
const FAKES: [&str; 9] = [
    "proxyquire",
    "rewire",
    "esmock",
    "mockery",
    "memfs",
    "nock",
    "msw",
    "msw/node",
    "moxios",
];

/// Whether an import names a file of the project itself, also by a short form of its settings.
fn is_own(module: &str) -> bool {
    let starts = [".", "@/", "~/", "#", "src/"];
    starts.iter().any(|start| module.starts_with(start))
}

/// The name of a file without its folder and endings. `lib/run/index.js` is `run`.
fn stem(path: &str) -> &str {
    let mut parts = path.rsplit('/').map(|part| part.split('.').next());
    let named = parts.find(|part| !matches!(part, None | Some("" | "index")));
    named.flatten().unwrap_or(path)
}

/// What a test replaces by a stand-in: modules, and names that are no module.
fn replaced(test: &str) -> BTreeSet<String> {
    let imports = imports(test);
    let imported = |name: &str| {
        let mut imports = imports.iter();
        imports.find(|import| import.names.iter().any(|own| own == name))
    };
    let module = |name: &str| {
        let module = imported(name).map_or(name, |import| &import.module);
        let module = if is_own(module) {
            stem(module)
        } else {
            module.trim_start_matches("node:")
        };
        module.to_owned()
    };
    let calls = REPLACES.iter().flat_map(|call| {
        test.match_indices(call).filter_map(|(at, _)| {
            let (types, arguments) = test[at + call.len()..].split_once('(')?;
            let argument = arguments.split([',', ')']).next()?;
            let quoted = argument.split(['\'', '"', '`']).nth(1);
            let name = quoted.unwrap_or(argument.trim());
            // `vi.mock<typeof import('./run')>('./run')`, but not `jest.mocked(run)`.
            let called = types.is_empty() || types.starts_with('<');
            // A quiet console is no stand-in.
            (called && !name.is_empty() && name != "console").then(|| module(name))
        })
    });
    let has_tool = imports
        .iter()
        .any(|import| TOOLS.contains(&import.module.as_str()));
    let of_tools = TOOL_CALLS.iter().filter(|_| has_tool);
    let of_tools = of_tools.flat_map(|call| {
        test.match_indices(call).filter_map(|(at, _)| {
            let before = test[..at].chars().next_back();
            let argument = test[at + call.len()..].split([',', ')']).next()?.trim();
            let object = argument.split('.').next()?;
            if imported(object).is_some() {
                return Some(module(object));
            }
            // `replace('../lib/run')`, but not `text.replace('a', 'b')`.
            let bare = before.is_none_or(|ch| !(ch.is_alphanumeric() || "_$.".contains(ch)));
            let name = argument.trim_matches(['\'', '"', '`']);
            (bare && !name.is_empty() && name.len() < argument.len()).then(|| module(name))
        })
    });
    let sets = |name: &&String| {
        test.lines().any(|line| {
            let member = line.trim_start().strip_prefix(name.as_str());
            let member = member.and_then(|rest| rest.strip_prefix('.')?.split_once(" = "));
            member.is_some_and(|(member, _)| !member.contains([' ', '(']))
        })
    };
    let names = imports.iter().flat_map(|import| &import.names);
    let assigned = names.filter(sets).map(|name| module(name));
    let fakes = imports.iter().filter(|import| {
        let module = import.module.as_str();
        let mut parts = module.split(['-', '/', '@']);
        FAKES.contains(&module)
            || (!is_own(module) && parts.any(|part| part == "mock"))
            || import.names.iter().any(|name| name == "MockAgent")
    });
    let fakes = fakes.map(|import| import.module.clone());
    // `require.cache[require.resolve('../lib/run')] = { exports: fake }`, but not `delete`.
    let mut caches = test.split("require.cache[").skip(1);
    let sets_cache = caches.any(|rest| {
        let value = rest.split_once(']').map(|(_, rest)| rest.trim_start());
        value.is_some_and(|rest| {
            rest.starts_with(".exports") || rest.starts_with('=') && !rest.starts_with("==")
        })
    });
    let cached = test.split("require.resolve(").skip(1);
    let cached = cached.filter(|_| sets_cache);
    let cached = cached.filter_map(|rest| Some(module(rest.split(['\'', '"', '`']).nth(1)?)));
    let calls = calls.chain(of_tools).chain(assigned);
    calls.chain(fakes).chain(cached).collect()
}

/// The files of the project's tests: their paths from its root, and their texts.
fn test_files(root: &Path) -> Vec<(String, String)> {
    let paths = sources(root, FileClass::Test).into_iter();
    let read = |path: String| Some((std::fs::read_to_string(root.join(&path)).ok()?, path));
    let files = paths.filter_map(read);
    files.map(|(text, path)| (path, text)).collect()
}

/// Whether the project has files with tests below `folder`.
pub(super) fn has_tests(root: &Path, folder: &Path) -> bool {
    let files = test_files(root);
    let mut files = files.iter();
    files.any(|(path, text)| Path::new(path).starts_with(folder) && is_test(text))
}

/// What the test `path` replaces by a stand-in, itself or in one of `files` that it imports.
fn replaced_with_helpers(files: &[(String, String)], path: &str, text: &str) -> BTreeSet<String> {
    let mut open = vec![(path, text)];
    let mut seen = BTreeSet::new();
    let mut found = BTreeSet::new();
    while let Some((path, text)) = open.pop() {
        if !seen.insert(path) {
            continue;
        }
        found.extend(replaced(text));
        let folder = Path::new(path).parent().unwrap_or(Path::new(""));
        for import in imports(text) {
            let module = normalize_rel(&folder.join(&import.module)).with_extension("");
            let helper = files
                .iter()
                .find(|(path, _)| Path::new(path).with_extension("") == module);
            open.extend(helper.map(|(path, text)| (path.as_str(), text.as_str())));
        }
    }
    found
}

/// The files on the way of a value from the entry to the sink, by their names.
fn way(finding: &Finding) -> Vec<&str> {
    let steps = finding.trace.iter().map(|step| step.file.as_deref());
    let files = steps.chain([Some(finding.file.as_str()), finding.sink.file.as_deref()]);
    files.flatten().map(stem).collect()
}

/// What the project's tests of an entry replace by a stand-in. Where another test may be one of the
/// entry, or none is, its stand-ins count for what the sink uses and for a file on the `way`
/// there.
fn stand_ins(root: &Path, class: VulnClass, about: &str, way: &[&str]) -> BTreeSet<String> {
    let files = test_files(root);
    // `/api/stats` may stand there as `${api}/stats`.
    let last = about.trim_end_matches('/').rsplit('/').next();
    let last = format!("/{}", last.unwrap_or_default());
    let names_it = |text: &str| {
        let word = |ch: char| ch.is_alphanumeric() || "_-".contains(ch);
        // `require('../lib/stats')` names a file.
        let of_a_file = |at: usize| {
            let start = text[..at]
                .rfind(['\'', '"', '`'])
                .map_or(0, |start| start + 1);
            is_own(&text[start..at])
        };
        let mut places = text.match_indices(&last);
        let named = |(at, _)| !(text[at + last.len()..].starts_with(word) || of_a_file(at));
        // The name of a function stands anywhere.
        places.any(named) || !about.starts_with('/') && text.contains(about)
    };
    let of_entry = |(_, text): &&(String, String)| is_test(text) && names_it(text);
    let mut of_entry = files.iter().filter(of_entry).collect::<Vec<_>>();
    let none = of_entry.is_empty();
    if none && about.starts_with('/') {
        // The address may stand elsewhere, as in `routes.stats`: the first test with this word, or
        // the first one.
        let word = last.trim_start_matches('/').to_lowercase();
        let hidden = |(_, text): &&(String, String)| is_test(text) && hides_routes(text);
        let hidden = files.iter().filter(hidden);
        of_entry.extend(hidden.min_by_key(|(_, text)| !text.to_lowercase().contains(&word)));
    }
    let sink: &[&str] = match class {
        VulnClass::CommandInjection => &["child_process", "execa", "shelljs", "cross-spawn"],
        _ => &["fs", "fs/promises", "fs-extra", "mock-fs", "memfs"],
    };
    let unknown = files.iter().filter(|(_, text)| none || hides_routes(text));
    let on_the_way = unknown.flat_map(|(_, text)| replaced(text));
    let on_the_way =
        on_the_way.filter(|name| sink.contains(&name.as_str()) || way.contains(&name.as_str()));
    let replaced = of_entry
        .iter()
        .flat_map(|(path, text)| replaced_with_helpers(&files, path, text));
    replaced.chain(on_the_way).collect()
}

/// How the tests begin that stand in the file which they test: `if (import.meta.vitest) {`, or
/// `const vi = import.meta.vitest;` above `if (vi) {`.
const OWN_TESTS: &str = "import.meta.vitest";

/// The project's own test in the changed file that a change touches, adds or takes away.
pub fn touched_test(original: &str, changed: &str) -> Option<String> {
    let (before, after) = (own_tests(original), own_tests(changed));
    let gone = before.iter().filter(|test| !after.contains(test));
    let new = after.iter().filter(|test| !before.contains(test));
    let mut names = gone.chain(new).map(|(name, _)| name);
    let named = names.find(|name| *name != OWN_TESTS).cloned();
    named.or_else(|| (before != after).then(|| OWN_TESTS.to_owned()))
}

/// The tests that stand in the file which they test, by their names, and what stands above them.
/// Only their words count, not their places.
fn own_tests(source: &str) -> Vec<(String, String)> {
    let mut tests = Vec::new();
    let mut at = 0;
    while let Some(found) = source[at..].find(OWN_TESTS) {
        let above = source.get(..at + found).unwrap_or_default();
        let line = above.rfind('\n').map_or(0, |end| end + 1);
        let (_, constant) = above.split_at(line);
        let constant = constant.strip_prefix("const ");
        let constant = constant.and_then(|text| text.strip_suffix(" = "));
        let (_, below) = source.split_at(line);
        let block = constant.and_then(|name| below.find(&format!("if ({name})")));
        let start = line + block.unwrap_or_default();
        at = behind_statement(source, start).max(at + found + OWN_TESTS.len());
        tests.push((OWN_TESTS.to_owned(), String::new()));
        for line in source[start..at].lines() {
            let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
            let call = line.strip_prefix("it").or(line.strip_prefix("test"));
            if call.is_some_and(|call| call.starts_with(['(', '.'])) {
                let name = line.split(['\'', '"', '`']).nth(1).unwrap_or(OWN_TESTS);
                tests.push((name.to_owned(), String::new()));
            }
            // The end of a block belongs to no test.
            if let Some((_, text)) = tests.last_mut()
                && !line.trim_matches(['}', ')', ';']).is_empty()
            {
                text.push_str(&line);
                text.push('\n');
            }
        }
    }
    tests
}

/// Whether a test sends a request to an address that stands elsewhere:
/// `request(app).post(routes.deploys)`.
fn hides_routes(test: &str) -> bool {
    const CLIENTS: [&str; 4] = ["supertest", "chai-http", ".inject(", "fetch("];
    const VERBS: [&str; 9] = [
        "get", "post", "put", "patch", "delete", "del", "head", "options", "fetch",
    ];
    let calls = test.match_indices('(').filter(|(at, _)| {
        let name = test[..*at]
            .rsplit(|ch: char| !ch.is_ascii_alphanumeric())
            .next();
        name.is_some_and(|name| VERBS.contains(&name))
    });
    let written = calls.filter_map(|(at, _)| {
        let argument = test[at + 1..].trim_start();
        let quote = argument.chars().next()?;
        if !"'\"`".contains(quote) {
            return quote.is_alphabetic().then_some(false);
        }
        let address = argument[1..].split(quote).next()?;
        let is_written = address.starts_with('/') || address.contains("}/");
        (is_written || address.starts_with("${")).then_some(is_written)
    });
    let written = written.collect::<Vec<_>>();
    let hides_one = written.is_empty() || written.contains(&false);
    hides_one && CLIENTS.iter().any(|client| test.contains(client))
}

/// Whether a file has a test, and not only the end of another call: `split(`, `pattern.test(`.
fn is_test(text: &str) -> bool {
    let word = |ch: char| ch.is_alphanumeric() || "_$.".contains(ch);
    ["it(", "test("].iter().any(|call| {
        let mut calls = text.match_indices(call);
        calls.any(|(at, _)| {
            let of = text[..at].rsplit(|ch| !word(ch)).next();
            of.is_none_or(|of| ["", "t.", "tap."].contains(&of))
        })
    })
}

fn is_typescript(file: &str) -> bool {
    let ending = file.rsplit_once('.').map_or("", |(_, ending)| ending);
    ["ts", "mts", "cts", "tsx"].contains(&ending)
}

/// What joins the words of a file's name.
fn joint(name: &str) -> &'static str {
    let snake = name.contains('_') && !name.contains('-');
    if snake { "_" } else { "-" }
}

/// The files of one class, from the root of the project.
fn sources(root: &Path, class: FileClass) -> Vec<String> {
    let files = jss_core::discover(root, &jss_core::DiscoverOptions::default());
    let files = files.map_or_else(|_| Vec::new(), |found| found.files);
    let of_class = files.into_iter().filter(|file| file.path_class == class);
    of_class.map(|file| file.rel_path).collect()
}

/// How a test's file name ends: `.test.js`, `-spec.ts`, `.e2e-spec.ts`.
fn test_ending(name: &str) -> Option<String> {
    let markers = [".test.", ".spec.", "-test.", "-spec.", "_test.", "_spec."];
    let at = markers
        .iter()
        .filter_map(|marker| name.rfind(marker))
        .max()?;
    let at = name[..at].strip_suffix(".e2e").map_or(at, str::len);
    Some(name[at..].to_owned())
}

/// Whether a pull request may add a test at `path`: the same rule as in the API that makes it.
fn accepted_path(path: &str) -> bool {
    let never = [
        "node_modules",
        "vendor",
        "dist",
        "build",
        "target",
        "site-packages",
    ];
    let plain = |part: &str| {
        let plain = |ch: char| ch.is_ascii_alphanumeric() || "_-.@+".contains(ch);
        !(part.starts_with('.') || never.contains(&part.to_ascii_lowercase().as_str()))
            && part.chars().all(plain)
    };
    let (stem, ending) = path.rsplit_once('.').unwrap_or((path, ""));
    let word = stem.strip_suffix("test").or(stem.strip_suffix("spec"));
    let named = word.is_some_and(|name| name.ends_with(['.', '_', '-']));
    path.len() <= 200 && path.split('/').all(plain) && named && CODE.contains(&ending)
}

// ---------------------------------------------------------------------------------------------
// The code under test.

/// How a test reaches the code it calls: an import, the expression for the code, and the method that
/// ends it when the cases are over.
struct Subject {
    module: String,
    import: String,
    expression: String,
    closed_with: Option<String>,
    /// Whether the project's own tests call it like that.
    of_the_tests: bool,
}

/// The name that a test gives to Supertest, and the statement for it.
fn supertest(imports: &[Import]) -> Option<(String, String)> {
    let import = imports.iter().find(|import| import.module == "supertest")?;
    // Without the app in `require('supertest')(app)`: the new test hands it over itself.
    let calls = ["'supertest')", "\"supertest\")"];
    let end = calls.iter().find_map(|call| {
        let at = import.statement.find(call)?;
        import.statement.get(..at + call.len())
    });
    let statement = end.map_or_else(|| import.statement.clone(), |end| format!("{end};\n"));
    Some((import.names.first()?.clone(), statement))
}

/// The variables that a test sets to texts before it brings in the app with `import`. What looks
/// like a real key is not copied to one more file.
fn variables(test: &str, import: &str) -> String {
    let (before, _) = test.split_once(import).unwrap_or_default();
    let is_key = |value: &str| {
        // `AKIA…` and `sk_live_…`, but no salt of hexadecimal digits.
        let mut words = value.split(|ch: char| !ch.is_ascii_alphanumeric());
        let word = words.any(|word| {
            let has = |kind: fn(&char) -> bool| word.chars().any(|ch| kind(&ch));
            word.len() >= 20 && has(char::is_ascii_digit) && has(char::is_ascii_uppercase)
        });
        // The signs of base64 may stand anywhere in the others.
        let mut words = value.split(|ch: char| !ch.is_ascii_alphanumeric() && !"/+_-".contains(ch));
        let of_a_service = words.any(|word| {
            let has = |kind: fn(&char) -> bool| word.chars().any(|ch| kind(&ch));
            let mixed = [
                char::is_ascii_digit,
                char::is_ascii_lowercase,
                char::is_ascii_uppercase,
            ];
            word.starts_with("glpat-") || (word.len() >= 35 && mixed.into_iter().all(has))
        });
        word || of_a_service || value.contains("-----BEGIN")
    };
    let sets = |line: &&str| {
        let value = line.strip_prefix("process.env.");
        let value = value.and_then(|rest| rest.split_once(" = "));
        value.is_some_and(|(_, value)| {
            let mut parts = value.trim_end_matches(';').split(['\'', '"']);
            let plain =
                parts.next() == Some("") && parts.nth(1) == Some("") && parts.next().is_none();
            plain
                && !is_key(value)
                && test_content::problem(&format!("{value}\n"), |_| true).is_none()
        })
    };
    let code = before.split("/*");
    let code = code.map(|part| part.split_once("*/").map_or(part, |(_, code)| code));
    let lines = code.flat_map(str::lines).filter(sets);
    let lines = lines.map(|line| format!("{line}\n")).collect::<String>();
    if lines.is_empty() {
        lines
    } else {
        format!("\n{lines}")
    }
}

/// What the comments at the top of a test tell a tool about the whole file: the environment for its
/// runner, the globals for a linter.
fn notes(test: &str) -> String {
    /// How a comment starts that a linter or a compiler reads.
    const BLOCKS: [&str; 4] = ["eslint", "global ", "globals ", "jshint"];
    const LINES: [&str; 2] = ["@ts-nocheck", "jshint"];
    let mut notes = String::new();
    let mut rest = test.trim_start();
    loop {
        let line = rest.find('\n').unwrap_or(rest.len());
        let one_line = ["//", "#!", "'use strict'", "\"use strict\""];
        let end = if rest.starts_with("/*") {
            rest.find("*/").map(|end| end + 2)
        } else {
            let mut starts = one_line.iter();
            starts.any(|start| rest.starts_with(start)).then_some(line)
        };
        let Some((note, after)) = end.map(|end| rest.split_at(end)) else {
            return notes;
        };
        rest = after.trim_start();
        let sign = |ch: char| ch.is_whitespace() || "/*".contains(ch);
        let block = note.starts_with("/*");
        let words = if block { &BLOCKS[..] } else { &LINES };
        if words
            .iter()
            .any(|word| note.trim_start_matches(sign).starts_with(word))
        {
            // An address in it could keep the test from being delivered.
            if !note[2..].contains("//") && !note.contains("-next-line") {
                notes = notes + note + "\n";
            }
            continue;
        }
        // The lines for the runner, perhaps from the middle of a licence.
        let lines = note.lines().map(|line| line.trim_matches(sign));
        let lines = lines.filter(|line| line.starts_with('@') && line.contains("-environment"));
        let lines = lines
            .filter(|line| !line.contains("//"))
            .collect::<Vec<_>>();
        if !lines.is_empty() {
            notes += &format!("/**\n * {}\n */\n", lines.join("\n * "));
        }
    }
}

/// The app that a test hands to its HTTP client, or starts.
fn app_under_test(imports: &[Import], test: &str) -> Option<Subject> {
    let client = supertest(imports);
    let calls = [
        client.as_ref().map_or("request", |(name, _)| name),
        "request",
        "agent",
        "createServer",
        "'supertest')",
        "\"supertest\")",
    ];
    let project = imports.iter().filter(|import| is_own(&import.module));
    let mut names = project.flat_map(|import| import.names.iter().map(move |name| (import, name)));
    names.find_map(|(import, name)| {
        let handed = |app: &str| {
            calls
                .iter()
                .any(|call| test.contains(&format!("{call}({app})")))
        };
        // `app = await create()` in a hook: the new test makes its own one the same way.
        let awaited = || {
            let (before, given) = test.split_once(&format!("= await {name}("))?;
            let app = before.split_ascii_whitespace().last()?;
            let (given, _) = given.split_once(')')?;
            (handed(app) && is_fixed(given)).then(|| {
                (
                    format!("\nconst {app} = {name}({given});\n"),
                    app.to_owned(),
                )
            })
        };
        let made = format!("{name}()");
        // `app = create()` that a hook closes: one app for all cases, not one for each.
        let closed = || {
            let (before, _) = test.split_once(&format!("= {made}"))?;
            let app = before.split_ascii_whitespace().last()?;
            Some((app.to_owned(), closed_with(test, app)?))
        };
        let mut start = String::new();
        let (expression, closed_with) = if handed(name) || test.contains(&format!("{name}.listen("))
        {
            (name.clone(), closed_with(test, name))
        } else if let Some((app, method)) = closed() {
            start = format!("\nconst {app} = {made};\n");
            (app, Some(method))
        } else if handed(&made) || test.contains(&format!("= {made}")) {
            (made, None)
        } else {
            let (statement, app) = awaited()?;
            start = statement;
            (format!("await {app}"), closed_with(test, &app))
        };
        Some(Subject {
            module: import.module.clone(),
            import: variables(test, &import.statement) + &import.statement + &start,
            expression,
            closed_with,
            of_the_tests: true,
        })
    })
}

/// The method with which a hook of `test` ends its `app`: `close` in `after(() => app.close())`.
fn closed_with(test: &str, app: &str) -> Option<String> {
    let word = |ch: char| ch.is_ascii_alphanumeric() || "_$".contains(ch);
    let starts = |text: &str, at: usize| text.get(..at).is_some_and(|text| !text.ends_with(word));
    let call = format!("{app}.");
    let hooks = ["after(", "afterAll(", "afterEach("].into_iter();
    let mut hooks = hooks.flat_map(|hook| test.match_indices(hook));
    hooks.find_map(|(start, _)| {
        let hook = test.get(start..behind_statement(test, start))?;
        let mut calls = hook.match_indices(&call).map(|(at, _)| at);
        // Not `other.app.close()`.
        let of_another = |at: usize| hook.get(..at).is_some_and(|text| text.ends_with('.'));
        let at = calls.find(|at| starts(hook, *at) && !of_another(*at))?;
        let (method, given) = hook.get(at + call.len()..)?.split_once('(')?;
        // `app.close()`, or `app.close(done)`.
        let mut plain = [method, given.split_once(')')?.0].into_iter();
        let plain = plain.all(|text| text.chars().all(word));
        (plain && starts(test, start)).then(|| method.to_owned())
    })
}

/// Whether the arguments `given` need nothing of the code around them: `{ logger: false }`.
fn is_fixed(given: &str) -> bool {
    // Every second part is a text in quotes.
    let mut code = given.split(['\'', '"']).step_by(2);
    let names_nothing = code.all(|code| {
        let plain = |ch: char| ch.is_ascii_alphanumeric() || " {}[]:,.-".contains(ch);
        let mut words = code.split_inclusive(|ch: char| !ch.is_ascii_alphanumeric());
        let value = |word: &str| {
            let word = word.trim_end_matches([' ', ',', '}', ']']);
            let known = ["", "{", "[", "true", "false", "null"].contains(&word);
            known || word.ends_with(':') || word.parse::<f64>().is_ok()
        };
        code.chars().all(plain) && words.all(value)
    });
    names_nothing && !given.contains(['`', '\n'])
}

/// Whether another app loads `file`, and the one in the file `app` does not. A compiled app loads
/// files that a build made of it.
fn is_code_of_another(modules: &Modules<'_>, root: &Path, app: &str, file: &str) -> bool {
    let is_app = |other: &String| {
        let text = (modules.read)(other).unwrap_or_default();
        text.contains(".listen(") || exported_app(&text).is_some()
    };
    let mut apps = sources(root, FileClass::Source).into_iter().filter(is_app);
    jss_core::classify::classify_path(app) != FileClass::Generated
        && !modules.reaches(app, file)
        && apps.any(|other| modules.reaches(&other, file))
}

/// The Express app that a module exports: its name there, and whether it is the default export.
fn exported_app(source: &str) -> Option<(String, bool)> {
    let (before, _) = source.split_once("= express()")?;
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_' || ch == '$';
    // `app: express.Application = express()` in TypeScript.
    let typed = before.rsplit_once(':');
    let typed = typed.filter(|(_, kind)| kind.trim().chars().all(|ch| word(ch) || ch == '.'));
    let before = typed.map_or(before, |(before, _)| before);
    let name = before.trim_end().rsplit(|ch| !word(ch)).next()?;
    let source: String = source.chars().filter(|ch| !ch.is_whitespace()).collect();
    let says = |text: String| {
        let mut rest = source
            .match_indices(&text)
            .map(|(at, _)| &source[at + text.len()..]);
        rest.any(|rest| !rest.starts_with(|ch| word(ch) || ch == '.' || ch == '('))
    };
    let lists = |head: &str| {
        let lists = source
            .match_indices(head)
            .map(|(at, _)| &source[at + head.len()..]);
        let mut lists = lists.filter_map(|list| list.split_once('}'));
        lists.any(|(list, _)| list.split(',').any(|item| item == name))
    };
    let default = says(format!("module.exports={name}")) || says(format!("exportdefault{name}"));
    let exported = default
        || says(format!("exportconst{name}"))
        || says(format!("exports.{name}={name}"))
        || lists("module.exports={")
        || lists("export{");
    exported.then(|| (name.to_owned(), default))
}

impl Style {
    /// The Express app as the project's tests get it, else from the file that exports it: the
    /// vulnerable one, or the one that is closest to the root.
    fn app(&self, tests: &ProjectTests, finding: &Finding) -> Result<Subject, String> {
        let example = self.example.as_ref().map_or("", |(_, text)| text);
        let subject = app_under_test(&self.imports, example);
        if let Some(mut subject) = subject.filter(|_| !self.of_another_app) {
            // What the app holds open would keep the runner from its end.
            if let Some(method) = &subject.closed_with {
                let hook = self.after();
                subject.import += &match subject.expression.strip_prefix("await ") {
                    Some(app) => format!("\n{hook}(async () => (await {app}).{method}());\n"),
                    None => format!("\n{hook}(() => {}.{method}());\n", subject.expression),
                };
            }
            return Ok(subject);
        }
        let root = tests.code();
        let mut files = sources(&root, FileClass::Source);
        // Node alone finds nothing that TypeScript imports.
        let compiles = self.example.is_some() || self.code.typescript;
        files.retain(|file| tests.shares(file) && (compiles || !is_typescript(file)));
        files.sort_by_key(|file| (*file != finding.file, file.matches('/').count()));
        let read = |file: &str| std::fs::read_to_string(root.join(file)).ok();
        let modules = Modules::new(&root, tests.shared().iter().cloned(), &read);
        let app = files.iter().find_map(|file| {
            let source = read(file)?;
            let (name, default) = exported_app(&source)?;
            let of_another = is_code_of_another(&modules, &root, file, &finding.file);
            (!of_another).then(|| self.subject(file, &source, &name, default))
        });
        app.ok_or_else(|| {
            "no Express app with the vulnerable code was found that the project exports to its \
             tests"
                .to_owned()
        })
    }

    /// Imports `name` from a file of the project, whose text is `source`.
    fn subject(&self, file: &str, source: &str, name: &str, default: bool) -> Subject {
        let folder = self
            .folder
            .split('/')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>();
        let parts = file.split('/').collect::<Vec<_>>();
        let common = folder
            .iter()
            .zip(&parts)
            .take_while(|(a, b)| a == b)
            .count();
        let down = parts.into_iter().skip(common).collect::<Vec<_>>().join("/");
        let up = "../".repeat(folder.len() - common);
        let mut module = if up.is_empty() {
            format!("./{down}")
        } else {
            up + &down
        };
        let own = |import: &&Import| is_own(&import.module);
        let written = |import: &Import| {
            let ending = Path::new(&import.module).extension()?.to_str()?;
            ["js", "mjs", "cjs"].contains(&ending).then_some(())
        };
        // Not `./hosts.json`.
        let bare = |import: &Import| Path::new(&import.module).extension().is_none();
        let mut by_test = self.imports.iter().filter(own);
        let CodeStyle {
            modules,
            typescript,
            ..
        } = self.code;
        if !modules || typescript || by_test.any(bare) {
            let stem = Path::new(&module).with_extension("");
            // TypeScript wants the ending of the compiled file where Node resolves the names.
            let compiled = match Path::new(file).extension() {
                Some(ending) if ending == "mts" => ".mjs",
                Some(ending) if ending == "cts" => ".cjs",
                _ => ".js",
            };
            let of_source = imports(source);
            let mut all = self.imports.iter().chain(&of_source).filter(own);
            let ending = typescript && modules && all.any(|import| written(import).is_some());
            module = format!("{}{}", stem.display(), if ending { compiled } else { "" });
        }
        let import = match (default, modules) {
            (false, _) => self.code.named(name, &module),
            (true, true) => format!("import {name} from '{module}';\n"),
            (true, false) => format!("const {name} = require('{module}');\n"),
        };
        Subject {
            module,
            import,
            expression: name.to_owned(),
            closed_with: None,
            of_the_tests: false,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Requests.

/// The request of a route, with the JavaScript variable `value` in the place of the input.
struct Request {
    verb: String,
    /// The path, for a template literal.
    path: String,
    query: Vec<String>,
    headers: Vec<String>,
    /// The fields of a JSON body.
    body: Vec<String>,
    /// Whether the answer is a page for a browser.
    page: bool,
}

/// The name of the route's input, and its request. `None` when a test cannot write it down.
fn request(probe: &Probe) -> Option<(String, Request)> {
    let special = probe.envelope.is_some()
        || probe.doc_envelope.is_some()
        || probe.text_wrap.is_some()
        || probe.decode_base64.is_some()
        || probe.multipart.is_some()
        || probe.element_body.is_some()
        || probe.stored_write.is_some()
        || probe.auth.is_some()
        || probe.appended_param.is_some()
        || !(probe.appended_fields.is_empty() && probe.query_dispatch.is_empty())
        || (probe.archive_upload || probe.lists_dir || probe.removes || probe.creates)
        || (probe.method.is_remote_call() || probe.method.is_upgrade());
    if special {
        return None;
    }
    let plain = |name: &str| {
        name.chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "_-".contains(ch))
    };
    let field = |name: &str, value: &str| {
        let word = !name.contains('-') && !name.starts_with(|ch: char| ch.is_ascii_digit());
        format!(
            "{}: {value}",
            if word { name.to_owned() } else { literal(name) }
        )
    };
    let in_body = matches!(probe.entry, Entry::Body(_));
    let given = |value: &str, typed: bool| {
        let sandbox = super::fix::SANDBOX_NAMES
            .iter()
            .any(|name| value.contains(name));
        let typed = (typed && !sandbox).then(|| payload::sibling_value(value));
        let typed = typed.and_then(|value| in_javascript(&value, ""));
        typed.unwrap_or_else(|| literal(if sandbox { "example" } else { value }))
    };
    let others = |fields: &[(String, String)], typed: bool| {
        let fields = fields
            .iter()
            .map(|(name, value)| field(name, &given(value, typed)));
        fields.collect::<Vec<_>>()
    };
    let filled = |path: &str| payload::fill_remaining(path, &probe.path_fillers);
    let mut request = Request {
        verb: probe.method.verb(&probe.entry).to_ascii_lowercase(),
        path: filled(&probe.path),
        query: Vec::new(),
        headers: Vec::new(),
        body: others(&probe.body_requires, true),
        page: probe.class == VulnClass::Xss,
    };
    let (name, part) = match &probe.entry {
        Entry::Body(Some(name)) if name.starts_with('/') => {
            let top = nested::top(name);
            let alone = probe
                .siblings
                .iter()
                .all(|(other, _)| nested::top(other) != top);
            request
                .body
                .push(alone.then(|| below(name, field)).flatten()?);
            request.body.extend(others(&probe.siblings, true));
            return Some((nested::leaf(name), request));
        }
        Entry::Query(name) => (name, &mut request.query),
        Entry::Body(Some(name)) => (name, &mut request.body),
        Entry::Header(name) => (name, &mut request.headers),
        Entry::PathParam(name) => {
            let (before, after) = probe.path.split_once(&format!("{{{name}}}"))?;
            request.path = format!(
                "{}${{encodeURIComponent(value)}}{}",
                filled(before),
                filled(after)
            );
            return Some((name.clone(), request));
        }
        Entry::Body(None) | Entry::Url => return None,
    };
    part.push(field(name, "value"));
    part.extend(others(&probe.siblings, in_body));
    plain(name).then(|| (name.clone(), request))
}

/// A field further down in the body (see [`nested`]): `options: { dir: value }`.
fn below(name: &str, field: impl Fn(&str, &str) -> String) -> Option<String> {
    let steps = nested::steps(name);
    let (first, steps) = steps.split_first()?;
    let steps = steps.iter().rev();
    let value = steps.fold("value".to_owned(), |inner, step| match step.as_str() {
        "0" => format!("[{inner}]"),
        "{}" => format!("JSON.stringify({inner})"),
        name => format!("{{ {} }}", field(name, &inner)),
    });
    (first != "0").then(|| field(first, &value))
}

impl Request {
    fn with_supertest(&self, client: &str, app: &str) -> String {
        let quote = if self.path.contains("${") { '`' } else { '\'' };
        let mut call = format!("{client}({app}).{}({quote}{}{quote})", self.verb, self.path);
        let parts = [
            ("query", &self.query),
            ("set", &self.headers),
            ("send", &self.body),
        ];
        for (method, fields) in parts.iter().filter(|(_, fields)| !fields.is_empty()) {
            call += &format!(".{method}({{ {} }})", fields.join(", "));
        }
        let until = if app.starts_with("await ") {
            "async "
        } else {
            ""
        };
        format!("const send = {until}(value«: string») => {call};")
    }

    /// The built-in client, to the app on a free port.
    fn with_fetch(&self, app: &str) -> String {
        let app = if app.starts_with("await ") {
            format!("({app})")
        } else {
            app.to_owned()
        };
        let lines = self.fetched("    ");
        format!(
            "async function send(value«: string») {{\n  \
               const server = {app}.listen(0, '127.0.0.1');\n  \
               await once(server, 'listening');\n  \
               try {{\n    \
                 const {{ port }} = server.address()« as {{ port: number }}»;\n\
             {lines}  \
               }} finally {{\n    \
                 server.closeAllConnections();\n    \
                 server.close();\n  \
               }}\n\
             }}"
        )
    }

    /// The same to a program that listens at `port` already.
    fn to_program(&self) -> String {
        let lines = self.fetched("  ");
        format!("async function send(value«: string») {{\n{lines}}}")
    }

    /// The lines that send it to `port`, and that give its answer back.
    fn fetched(&self, indent: &str) -> String {
        let mut options = vec!["redirect: 'manual'".to_owned()];
        if self.verb != "get" {
            options.push(format!("method: '{}'", self.verb.to_ascii_uppercase()));
        }
        let mut headers = self.headers.clone();
        let headers_read = headers.iter().any(|header| header.starts_with("origin:"));
        if !self.body.is_empty() {
            headers.push("'content-type': 'application/json'".to_owned());
            options.push(format!(
                "body: JSON.stringify({{ {} }})",
                self.body.join(", ")
            ));
        }
        if !headers.is_empty() {
            options.push(format!("headers: {{ {} }}", headers.join(", ")));
        }
        let query = if self.query.is_empty() {
            String::new()
        } else {
            format!("?${{new URLSearchParams({{ {} }})}}", self.query.join(", "))
        };
        format!(
            "{indent}const url = `http://127.0.0.1:${{port}}{path}{query}`;\n\
             {indent}const response = await fetch(url, {{ {options} }});\n\
             {indent}const headers = {headers};\n\
             {indent}return {{ status: response.status, text: await response.text(), headers }};\n",
            path = self.path,
            options = options.join(", "),
            // A test of who may read an answer looks at its headers of CORS, and one of a page at its
            // type.
            headers = if headers_read || self.page {
                "Object.fromEntries(response.headers)"
            } else {
                "{ location: response.headers.get('location') }"
            },
        )
    }
}

/// Any request to a program that listens at `port`, for whoever needs another one than a [`Request`].
/// The path goes out as it stands: `fetch` would tidy up `/a/../b` and `//host`.
const ANY_REQUEST: &str =
    "function send(path«: string», { method = 'GET', headers = {}, body = '' } = {})«: Promise<any>» {
  return new Promise((resolve, reject) => {
    const request = http.request({ host: '127.0.0.1', port, path, method, headers }, (response) => {
      let text = '';
      response.setEncoding('utf8').on('data', (part) => { text += part; });
      response.on('end', () => {
        resolve({ status: response.statusCode, text, headers: response.headers });
      });
    });
    request.on('error', reject).end(body);
  });
}";

/// The same to a server that is spoken to by its pipes.
const ANY_CALL: &str = "async function send(name«: string», args«: object» = {}) {
  const { content = [], isError = false } = await ask('tools/call', { name, arguments: args });
  const text = content.map((part«: { text?: string }») => part.text).join('\\n');
  return { status: isError ? 500 : 200, text };
}";

/// The input of an MCP tool, and the function `send` for a call of it. `None` when a test cannot
/// write it down.
fn call(probe: &Probe) -> Option<(String, String)> {
    /// Stands for the input while the arguments are JSON.
    const INPUT: &str = "\u{1}value\u{1}";
    let changes = probe.lists_dir || probe.removes || probe.creates;
    let Entry::Body(Some(name)) = &probe.entry else {
        return None;
    };
    if probe.method != Method::Mcp || changes || probe.envelope.is_some() {
        return None;
    }
    let within = probe.mcp.as_ref().and_then(|hints| hints.within.as_ref());
    let input = match within {
        Some(within) => serde_json::from_str(&within.holding(INPUT)).ok()?,
        None => serde_json::Value::from(INPUT),
    };
    let mut arguments = serde_json::Map::new();
    arguments.insert(name.clone(), input);
    for (name, value) in &probe.siblings {
        arguments.insert(name.clone(), payload::sibling_value(value));
    }
    let arguments = in_javascript(&arguments.into(), INPUT)?;
    let send = format!(
        "async function send(value«: string») {{\n  \
           const call = {{ name: {}, arguments: {arguments} }};\n  \
           const {{ content = [], isError = false }} = await ask('tools/call', call);\n  \
           const text = content.map((part«: {{ text?: string }}») => part.text).join('\\n');\n  \
           return {{ status: isError ? 500 : 200, text }};\n\
         }}",
        literal(&probe.path)
    );
    Some((name.clone(), send))
}

/// A value as JavaScript, with the variable `value` in the place of `input`. `None` for a folder that
/// only the sandbox has.
fn in_javascript(value: &serde_json::Value, input: &str) -> Option<String> {
    use serde_json::Value;
    Some(match value {
        Value::String(text) if text == input => "value".to_owned(),
        // The code of the project, as the sandbox calls it.
        Value::String(text) if text == "/app" => "process.cwd()".to_owned(),
        Value::String(text) if text.starts_with('/') => {
            format!("path.resolve({})", literal(text.strip_prefix("/app/")?))
        }
        Value::String(text) => literal(&text.replace("jsspector", "example")),
        Value::Array(items) => {
            let items = items.iter().map(|item| in_javascript(item, input));
            format!("[{}]", items.collect::<Option<Vec<_>>>()?.join(", "))
        }
        Value::Object(fields) => {
            let fields = fields.iter().map(|(name, value)| {
                let value = in_javascript(value, input)?;
                let letters = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
                let word = name.starts_with(|ch: char| ch.is_ascii_alphabetic());
                Some(if word && name.chars().all(letters) {
                    format!("{name}: {value}")
                } else {
                    format!("{}: {value}", literal(name))
                })
            });
            let fields = fields.collect::<Option<Vec<_>>>()?;
            format!("{{ {} }}", fields.join(", "))
        }
        value => value.to_string(),
    })
}

// ---------------------------------------------------------------------------------------------
// A normal use.

/// What the scanned code answers to a normal value.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Answer {
    value: String,
    status: u16,
    /// Not for a binary file.
    text: Option<String>,
    location: Option<String>,
}

impl Answer {
    /// Whether another one says the same. Commands fill their columns differently in each run.
    fn is_like(&self, other: &Self) -> bool {
        let words = |text: &String| text.split_whitespace().collect::<Vec<_>>().join(" ");
        let said = |answer: &Self| {
            let text = answer.text.as_ref().map(words);
            (answer.status, text, answer.location.clone())
        };
        said(self) == said(other)
    }

    /// Whether it tells no more than the answer to a made-up value: an error, for example because
    /// the program of a command is not installed here. A good fix may tell that in other words.
    fn is_empty(&self, made_up: &[Self]) -> bool {
        made_up.iter().any(|other| {
            let text = other.text.as_ref();
            let text = text.map(|text| text.replace(MADE_UP, &self.value));
            self.is_like(&Self {
                text,
                ..other.clone()
            })
        })
    }
}

impl std::fmt::Display for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "status {}", self.status)?;
        if let Some(location) = &self.location {
            write!(f, ", location {location}")?;
        }
        match &self.text {
            Some(text) if text.len() > MAX_QUOTED => write!(f, ", {} bytes of text", text.len()),
            Some(text) => write!(f, ", text {text}"),
            None => Ok(()),
        }
    }
}

fn answer(note: &serde_json::Value) -> Option<Answer> {
    serde_json::from_value(note.clone()).ok()
}

/// Values that the project's tests and its README give to the input, then a plain one.
fn normal_values(
    finding: &Finding,
    probe: &Probe,
    style: &Style,
    tests: &ProjectTests,
) -> Vec<String> {
    let root = tests.code();
    let read = |file: &str| std::fs::read_to_string(root.join(file)).ok();
    let files = tests.files().chain(["README.md"]);
    let known = files.filter(|file| tests.shares(file)).filter_map(read);
    let mut values = Vec::new();
    let example = style.example.iter().map(|(_, text)| text.clone());
    for text in example.chain(known) {
        values.extend(match &probe.entry {
            Entry::PathParam(name) => {
                let before = probe.path.split('{').next().unwrap_or("/");
                let found = text
                    .split(before)
                    .skip(1)
                    .filter_map(|rest| url_value(rest, "/"));
                found.filter(|value| value != name).collect()
            }
            Entry::Query(name) | Entry::Header(name) | Entry::Body(Some(name)) => {
                given(&text, name)
            }
            Entry::Body(None) | Entry::Url => Vec::new(),
        });
    }
    let plain = match finding.class {
        VulnClass::OpenRedirect => Some("/"),
        // A page of the app's own address.
        VulnClass::CrossOriginAccess => Some("http://localhost"),
        // Only a file is normal there.
        VulnClass::PathTraversal => None,
        _ => Some("localhost"),
    };
    values.extend(plain.map(str::to_owned));
    first_values(values)
}

/// How a request may name one of `files`: by its path from a folder that `source` names, or from
/// the root, without what the code itself adds to it.
fn names_of_files(files: &[String], source: &str, endings: &[String]) -> Vec<String> {
    let part_of_name = |ch: char| ch.is_ascii_alphanumeric() || "_-.".contains(ch);
    let named = source
        .split(|ch| !part_of_name(ch))
        .collect::<BTreeSet<_>>();
    let from_folders = files.iter().flat_map(|file| {
        let folders = file.match_indices('/').filter(|(at, _)| {
            let folder = file[..*at].rsplit('/').next();
            folder.is_some_and(|folder| named.contains(folder))
        });
        folders.map(|(at, _)| &file[at + 1..])
    });
    let names = from_folders.chain(files.iter().map(String::as_str));
    let values = names.flat_map(|name| {
        let without = endings
            .iter()
            .filter_map(|ending| name.strip_suffix(ending.as_str()));
        without.map(str::to_owned)
    });
    first_values(values.collect())
}

fn first_values(mut values: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    values.retain(|value| seen.insert(value.clone()));
    values.truncate(MAX_VALUES);
    values
}

/// Those of `files` that are no code.
fn data_files(files: &[String]) -> Vec<String> {
    let code = |file: &String| {
        let ending = file.rsplit_once('.').map(|(_, ending)| ending);
        ending.is_some_and(|ending| CODE.contains(&ending))
    };
    files.iter().filter(|file| !code(file)).cloned().collect()
}

/// The texts that `source` gives to `name`: `?file=a`, `{ file: 'a' }`, `file = "a"`,
/// `.set('file', 'a')`.
fn given(source: &str, name: &str) -> Vec<String> {
    let word = |ch: char| ch.is_ascii_alphanumeric() || "_-$".contains(ch);
    let value = |(at, _): (usize, &str)| {
        let after = source[at + name.len()..].trim_start_matches(['\'', '"', '`']);
        let after = after.trim_start();
        let text = after.strip_prefix([':', '=', ','])?.trim_start();
        if source[..at].ends_with(word) {
            None
        } else if let Some(text) = text.strip_prefix(['\'', '"', '`']) {
            let text = text.split(['\'', '"', '`', '\n']).next()?;
            (!text.is_empty() && !text.contains(['$', '\\'])).then(|| text.to_owned())
        } else {
            after.starts_with('=').then(|| url_value(text, ""))?
        }
    };
    source.match_indices(name).filter_map(value).collect()
}

/// The value at the start of `text`, the rest of a URL in a source file.
fn url_value(text: &str, ends: &str) -> Option<String> {
    let end = |ch: char| ch.is_whitespace() || "&#?'\"`)".contains(ch) || ends.contains(ch);
    let value = text.split(end).next()?;
    (!value.is_empty() && !value.contains(['$', '{', '%', '<', ':'])).then(|| value.to_owned())
}

/// Of an answer to `value`, a text that stands on every machine: a line of the one of `files` that
/// the value names, with one of the `endings`, or the value itself.
fn sure_part(
    root: &Path,
    files: &[String],
    value: &str,
    endings: &[String],
    answer: &str,
) -> Option<String> {
    let files = endings.iter().filter_map(|ending| {
        let name = format!("{value}{ending}");
        let file = files.iter().find(|file| Path::new(file).ends_with(&name))?;
        text_of(&root.join(file))
    });
    let is_sure = |line: &&str| EXPECTED_CHARS.contains(&line.chars().count());
    let lines = files.filter_map(|text| {
        // Each one is looked for in the whole answer, and both may be large.
        let lines = text.lines().map(str::trim).filter(is_sure).take(MAX_LINES);
        let mut lines = lines.collect::<Vec<_>>();
        lines.sort_by_key(|line| line.len());
        let mut longest = lines.into_iter().rev();
        longest
            .find(|line| answer.contains(line))
            .map(str::to_owned)
    });
    let whole_word = |at: usize| {
        let word = |ch: char| ch.is_alphanumeric();
        !answer[..at].ends_with(word) && !answer[at + value.len()..].starts_with(word)
    };
    let sent = || {
        let long = EXPECTED_CHARS.contains(&value.chars().count());
        let mut places = answer.match_indices(value).filter(|_| long);
        places
            .any(|(at, _)| whole_word(at))
            .then(|| value.to_owned())
    };
    lines.into_iter().next().or_else(sent)
}

impl Style {
    /// A test file that notes down the answers to `values`. `head` has the function `send` of the
    /// test to write, and all that it needs.
    fn question(&self, head: &str, values: &[String]) -> String {
        // Mocha stops a test after two seconds.
        let content = format!(
            "{}{head}\n\n\
             describe('answers', () => {{\n  \
               for (const value of {values}) {{\n    \
                 it(`to ${{value}}`, async () => {{\n      \
                   let answers«: unknown» = null;\n      \
                   try {{\n        \
                     const late = new Promise«<never>»((_, reject) => {{\n          \
                       setTimeout(reject, 1500).unref();\n        \
                     }});\n        \
                     const answer = await Promise.race([send(value), late]);\n        \
                     const {{ status, text, headers = {{}} }} = answer« as any»;\n        \
                     answers = {{ value, status, text, location: headers.location }};\n      \
                   }} catch {{\n        \
                     // Another value may work.\n      \
                   }}\n      \
                   const line = JSON.stringify({{ answers }});\n      \
                   fs.appendFileSync(String(process.env.JSS_TEST_RESULTS), `${{line}}\\n`);\n    \
                 }});\n  \
               }}\n\
             }});\n",
            self.code.builtin(&["fs"]),
            values = serde_json::to_string(values).unwrap_or_default(),
        );
        self.file(&content)
    }

    /// The answers of the scanned code to `values`, with a file at `path` in the project's own
    /// test runner, the command that runs only this file, and what the app leaves.
    fn answers(
        &self,
        tests: &ProjectTests,
        path: &str,
        head: &str,
        values: &[String],
        alone: bool,
    ) -> Result<(String, Vec<Answer>, BTreeSet<String>), String> {
        let (command, run) = run_alone(tests, path, self.question(head, values), alone)
            .map_err(|problem| format!("a new test cannot call the code: {problem}"))?;
        // Nobody finds that in the changes of the project. A new folder may have any file in it.
        let is_ignored = |path: &String| {
            let (code, path) = (tests.code(), Path::new(path));
            jss_core::ignores(&code, path) || jss_core::ignores(&code, &path.join(OF_THE_OWNER))
        };
        let leaves = run.left.iter().filter(|path| is_ignored(path)).cloned();
        let answers = run.answers.iter().filter_map(answer);
        Ok((command, answers.collect(), leaves.collect()))
    }
}

// ---------------------------------------------------------------------------------------------
// The templates.

/// The test for a route, for the classes with a template.
pub fn for_route(
    finding: &Finding,
    probe: &Probe,
    tests: &ProjectTests,
) -> Result<Draft, RegressionTest> {
    let templates = [
        VulnClass::CommandInjection,
        VulnClass::PathTraversal,
        VulnClass::OpenRedirect,
        VulnClass::CrossOriginAccess,
        VulnClass::Xss,
    ];
    if !templates.contains(&finding.class) {
        return Err(no_template(finding));
    }
    let about = probe.path.split('{').next().unwrap_or_default();
    if let Some(name) = stand_ins(&tests.code(), finding.class, about, &way(finding)).first() {
        return Err(RegressionTest::unsupported(format!(
            "the project's tests use a stand-in (`{name}`), and JSSpector's template would use the \
             real thing"
        )));
    }
    if call(probe).is_none() && request(probe).is_none() {
        return Err(no_template(finding));
    }
    let route = Route::find(finding, probe, tests)?;
    if !route.is_normal {
        let reason = format!("no normal `{}` for {} was found", route.input, route.name);
        return Err(RegressionTest::unsupported(if route.way.alone {
            without_services(&reason, tests)
        } else {
            reason
        }));
    }
    let template = match finding.class {
        VulnClass::CommandInjection => route.command_injection(),
        VulnClass::PathTraversal => route.path_traversal(),
        VulnClass::CrossOriginAccess => route.cross_origin(),
        VulnClass::Xss => route.reflected_xss(),
        _ => route.open_redirect(),
    };
    let write = |imports: String, start: &str, cases: &str| {
        let content = format!("{imports}\n{}\n\n{start}{cases}}});\n", route.way.send);
        route.style.file(&content)
    };
    let Template { rule, start, .. } = &template;
    let cwe = crate::rules::rule(finding.class).cwe;
    let rule = format!("// {rule} (CWE-{cwe}).\n");
    let still = route.still_answers();
    let imports = |modules| route.way.imports(&route.style, modules, template.functions);
    let content = write(
        rule + &imports(template.modules),
        start,
        &format!("{still}\n{}", template.cases),
    );
    let (head, value) = (
        route.way.imports(&route.style, &[], "describe, it"),
        literal(&route.normal.value),
    );
    let alone = format!(
        "describe('{}', () => {{\n  const normal = {value};\n\n",
        route.name
    );
    let alone = write(head.clone(), &alone, &still);
    let last = write(
        imports(&["fs", "os", "path"]),
        start,
        &route.last(&template),
    );
    let value = std::slice::from_ref(&route.normal.value);
    let question = route
        .style
        .question(&format!("{head}\n{}", route.way.send), value);
    let normal = Normal {
        case: route.normal_case(),
        alone,
        last: Some(last),
        question,
        answer: route.normal,
        tells: route.tells,
    };
    Ok(Draft {
        content,
        normal: Some(normal),
        path: route.path,
        command: route.command,
        alone: route.way.alone,
        build: route.way.build,
        leaves: route.leaves,
    })
}

/// Why a new test that runs by itself gets no answer. One that works only beside a database would fail
/// on the next computer.
fn without_services(problem: &str, tests: &ProjectTests) -> String {
    let services = tests.launch().map_or(&[][..], |launch| &launch.services);
    if services.is_empty() {
        return problem.to_owned();
    }
    let services = services.join(" and ");
    format!("{problem}: it runs without {services}, which the app has here")
}

/// The ending that a line of code adds to `input`: `.json` in `${req.query.input}.json` and in
/// `req.query.input + '.json'`.
fn added_ending(line: &str, input: &str) -> Option<String> {
    let (_, after) = line.split_once(input)?;
    let after = after.trim_start_matches(|ch| "}) +'\"`".contains(ch));
    let end = after.find(|ch: char| !ch.is_ascii_alphanumeric() && ch != '.')?;
    let ending = &after[..end];
    let added = ending.starts_with('.') && !after[end..].starts_with(['(', '_', '$']);
    added.then(|| ending.to_owned())
}

pub fn no_template(finding: &Finding) -> RegressionTest {
    let class = finding.class.name();
    RegressionTest::unsupported(format!("JSSpector has no test template for this {class}"))
}

/// The last fixed part of a route.
fn last_word(path: &str) -> &str {
    let mut parts = path.rsplit('/');
    let fixed = parts.find(|part| !part.is_empty() && !part.starts_with([':', '*', '{']));
    fixed.unwrap_or("app")
}

/// What a template writes, beside the normal case.
struct Template {
    /// What the code must do, for the first line.
    rule: String,
    /// The built-in modules and the functions of the runner that it needs.
    modules: &'static [&'static str],
    functions: &'static str,
    /// The start of its `describe` block: the values, and the attacks.
    start: String,
    /// The cases for the attacks.
    cases: String,
    /// All attacks, and what is sent for one `attack`.
    attacks: &'static str,
    sent: &'static str,
}

const WITH_FOLDER: (&[&str], &str) = (&["fs", "os", "path"], "afterEach, beforeEach, describe, it");

/// How a test gets at the code.
#[derive(Debug, Clone, Default)]
struct Way {
    /// The built-in modules that it needs whole, and functions of others with their modules.
    modules: Vec<&'static str>,
    named: Vec<(&'static str, &'static str)>,
    /// The statements that bring in an HTTP client of the project and the app, or that start the
    /// program, and the functions of the runner for them: `after, `.
    client: String,
    app: String,
    hook: String,
    /// The function `send` for one request.
    send: String,
    /// Where the program listens, when it is one.
    port: Option<Port>,
    /// See [`Draft`].
    alone: bool,
    build: Option<(PathBuf, String)>,
}

impl Way {
    /// The first statements of a test, with built-in `modules` and `functions` of the runner.
    fn imports(&self, style: &Style, modules: &[&'static str], functions: &str) -> String {
        let whole = self.modules.iter().chain(modules);
        let whole = whole.map(|name| (*name, style.code.whole(name, name)));
        let node = style.code.node;
        let named = self.named.iter();
        let named = named
            .map(|(names, module)| (*module, style.code.named(names, &format!("{node}{module}"))));
        let modules = whole.chain(named).collect::<BTreeMap<_, _>>();
        let functions = format!("{}{functions}", self.hook);
        let functions = functions.split(", ").collect::<BTreeSet<_>>();
        let functions = functions.into_iter().collect::<Vec<_>>().join(", ");
        let modules = modules.into_values().collect::<String>();
        modules + &self.client + &style.runner(&functions) + &self.app
    }
}

/// What a test sends, and what names it: a request of a route, or the call of an MCP tool.
enum Sent {
    Request(Request),
    Call(String),
}

impl Style {
    /// The ways to the entry of `probe`, the one with the least around it first: the app that the
    /// project exports, then the program itself.
    fn ways(
        &self,
        finding: &Finding,
        sent: Option<&Sent>,
        tests: &ProjectTests,
    ) -> Result<Vec<Way>, String> {
        let mut ways = Vec::new();
        let exported = match sent {
            Some(Sent::Request(request)) => self.app(tests, finding).map(|app| {
                let is_own = app.of_the_tests;
                (self.imported(app, request, tests), is_own)
            }),
            _ => Err("no test can import this app".to_owned()),
        };
        let programs = self.programs(sent, tests);
        match exported {
            // The tests of the project know that it ends.
            Ok((way, true)) => ways.extend([way].into_iter().chain(programs)),
            Ok((way, false)) if !listens_when_loaded(&way.app, self, tests) => {
                ways.extend([way].into_iter().chain(programs));
            }
            Ok((way, false)) => ways.extend(programs.into_iter().chain([way])),
            Err(problem) if programs.is_empty() => return Err(problem),
            Err(_) => ways = programs,
        }
        Ok(ways)
    }

    /// An app that a test can import.
    fn imported(&self, app: Subject, request: &Request, tests: &ProjectTests) -> Way {
        let supertest = supertest(&self.imports).or_else(|| {
            let statement = if self.code.modules {
                "import request from 'supertest';\n"
            } else {
                "const request = require('supertest');\n"
            };
            let listed = tests.lists("supertest");
            listed.then(|| ("request".to_owned(), statement.to_owned()))
        });
        let hook = app.closed_with.as_ref();
        let way = Way {
            hook: hook.map_or_else(String::new, |_| format!("{}, ", self.after())),
            alone: tests.own_runner().is_none(),
            ..Way::default()
        };
        match supertest {
            Some((name, client)) => Way {
                client,
                send: request.with_supertest(&name, &app.expression),
                app: app.import,
                ..way
            },
            None => Way {
                named: vec![("once", "events")],
                send: request.with_fetch(&app.expression),
                app: app.import,
                ..way
            },
        }
    }

    /// The program that JSSpector started, with as little of what it got here as it needs.
    fn programs(&self, sent: Option<&Sent>, tests: &ProjectTests) -> Vec<Way> {
        let root = tests.code();
        let Some(launch) = tests.launch() else {
            return Vec::new();
        };
        let Some(program) = Program::find(&root, launch, &|file| tests.shares(file)) else {
            return Vec::new();
        };
        let read = |file: &String| {
            let text = std::fs::read_to_string(root.join(file)).ok()?;
            Some((file.clone(), text))
        };
        // `bin/www` has no ending.
        let own = program.path();
        let files = tests.shared().iter().filter(|file| {
            let name = file.rsplit('/').next().unwrap_or(file);
            let is_code = jss_core::SourceKind::from_path(Path::new(name)).is_some();
            let is_told = is_code || name.starts_with(".env");
            is_told && Path::new(file).starts_with(&program.folder)
                || own.as_deref() == Some(Path::new(file))
        });
        let texts = files.filter_map(read).collect::<Vec<_>>();
        let here = self.place(tests, &program.folder);
        let build = program.build.clone();
        let build = build.map(|build| (program.folder.clone(), build));
        let mut ways = Vec::new();
        for port in program::ports(launch, &texts) {
            let (send, module) = match sent {
                Some(Sent::Call(send)) if port == Port::None => {
                    (send.clone(), send.contains("path.").then_some("path"))
                }
                Some(Sent::Request(request)) if port != Port::None => (request.to_program(), None),
                None if port != Port::None => (ANY_REQUEST.to_owned(), Some("http")),
                None => (ANY_CALL.to_owned(), None),
                _ => continue,
            };
            for settings in program::settings(launch) {
                let started = program.statements(&port, &settings, here.clone(), &self.framework);
                ways.push(Way {
                    modules: started.modules.into_iter().chain(module).collect(),
                    named: started.named,
                    client: String::new(),
                    app: started.code,
                    hook: started.hooks,
                    send: send.clone(),
                    port: Some(port.clone()),
                    alone: true,
                    build: build.clone(),
                });
            }
        }
        ways
    }
}

/// Whether the file that `import` brings in starts to listen by itself, and so keeps a test from its
/// end.
fn listens_when_loaded(import: &str, style: &Style, tests: &ProjectTests) -> bool {
    let imports = imports(import);
    let module = imports.last().map(|import| import.module.as_str());
    let folder = tests.code().join(&style.folder);
    let read = |module: &str| {
        let mut endings = ["", ".js", ".ts", ".mjs", ".cjs"].into_iter();
        endings.find_map(|ending| {
            std::fs::read_to_string(folder.join(format!("{module}{ending}"))).ok()
        })
    };
    let source = module.and_then(read).unwrap_or_default();
    let guards = [
        "require.main",
        "import.meta.main",
        "process.argv[1]",
        "NODE_ENV",
    ];
    source.contains(".listen(") && !guards.iter().any(|guard| source.contains(guard))
}

/// An entry of the app the way a test reaches it.
struct Route<'a> {
    style: Style,
    probe: &'a Probe,
    /// `GET /files/:name`, `the tool read_file`
    name: String,
    input: String,
    way: Way,
    /// Whether the answer in `normal` is one of a normal use. Else it is any answer.
    is_normal: bool,
    normal: Answer,
    /// Whether that depends on the value.
    tells: bool,
    /// What a test may expect of the normal answer, beside its status.
    expected: Option<String>,
    /// What the code adds to the name of the file it reads: `.json`.
    ending: Option<String>,
    /// The new file, and what runs only this file.
    path: String,
    command: String,
    /// See [`Draft`].
    leaves: BTreeSet<String>,
}

impl<'a> Route<'a> {
    /// The entry of `probe` by the first way on which a normal use gets its answer, else by one on
    /// which it gets any.
    fn find(
        finding: &Finding,
        probe: &'a Probe,
        tests: &ProjectTests,
    ) -> Result<Self, RegressionTest> {
        let unsupported = |reason: String| RegressionTest::unsupported(reason);
        let about = probe.path.split('{').next().unwrap_or_default();
        let style = Style::find(&tests.code(), tests, about, &finding.file);
        let style = style.map_err(unsupported)?;
        let request = || request(probe).map(|(name, request)| (name, Sent::Request(request)));
        let sent = call(probe).map(|(name, send)| (name, Sent::Call(send)));
        let (input, sent) = sent.or_else(request).unzip();
        let input = input.unwrap_or_default();
        let ways = style.ways(finding, sent.as_ref(), tests);
        let mut found = Err(no_template(finding));
        for way in ways.map_err(unsupported)? {
            // The program answered at another port already: more settings may help, no other port.
            if found
                .as_ref()
                .is_ok_and(|found: &Self| found.way.port != way.port)
            {
                continue;
            }
            let alone = way.alone;
            match Self::by(way, &style, &input, finding, probe, tests) {
                Ok(route) if route.is_normal => return Ok(route),
                Ok(route) if found.is_err() => found = Ok(route),
                Err(problem) if found.is_err() => {
                    let problem = if alone {
                        without_services(&problem, tests)
                    } else {
                        problem
                    };
                    found = Err(RegressionTest::unproven(&problem));
                }
                _ => {}
            }
        }
        found
    }

    /// The same by one way. `Err` says why a test does not get there.
    fn by(
        way: Way,
        style: &Style,
        input: &str,
        finding: &Finding,
        probe: &'a Probe,
        tests: &ProjectTests,
    ) -> Result<Self, String> {
        let root = tests.code();
        let is_free = |path: &str| tests.gives_name(path, finding);
        let path = style.new_path(last_word(&probe.path), finding.class, is_free)?;
        let source = std::fs::read_to_string(root.join(&finding.file)).unwrap_or_default();
        let line = finding.source.line.saturating_sub(1) as usize;
        let added = source.lines().nth(line).filter(|_| !input.is_empty());
        let added = added.and_then(|line| added_ending(line, input));
        let ending = probe.read_filename_suffix.clone().or(added);
        let folder = probe.read_suffix.iter().map(|name| format!("/{name}"));
        let endings = folder.chain(ending.clone()).chain([String::new()]);
        let endings = endings.collect::<Vec<_>>();
        let files = data_files(tests.shared());
        let known = match probe.method {
            _ if !input.is_empty() => normal_values(finding, probe, style, tests),
            Method::Mcp => vec![probe.path.clone()],
            _ => {
                let path = payload::fill_remaining(&probe.path, &probe.path_fillers);
                vec![path, "/".to_owned()]
            }
        };
        let mut values = known.clone();
        if [VulnClass::CommandInjection, VulnClass::PathTraversal].contains(&finding.class)
            && !input.is_empty()
        {
            values.extend(names_of_files(&files, &source, &endings));
            // Before the others: the app may limit its requests.
            values.insert(0, MADE_UP.to_owned());
        }
        if tests.hangs_with(&way.app) {
            return Err(
                "a new test cannot call the code: another one of this app did not finish in time"
                    .to_owned(),
            );
        }
        let head = format!("{}\n{}", way.imports(style, &[], "describe, it"), way.send);
        let (command, answers, leaves) = style.answers(tests, &path, &head, &values, way.alone)?;
        // As Express writes it.
        let shown = match probe.method {
            Method::Mcp => format!("The MCP tool {}", probe.path),
            _ => {
                let path = probe.path.replace('{', ":").replace('}', "");
                format!("{} {path}", probe.method.verb(&probe.entry))
            }
        };
        // A grant goes out with any answer, also with "not found" for the address of middleware, and
        // that may be the page which shows the value.
        let refused = match finding.class {
            VulnClass::CrossOriginAccess | VulnClass::Xss => 500,
            _ => 400,
        };
        let made_up = |answer: &Answer| answer.value == MADE_UP;
        let any = answers.iter();
        let any = any
            .min_by_key(|answer| (made_up(answer), answer.status))
            .cloned();
        let (made_up, answers): (Vec<_>, Vec<_>) = (answers.into_iter())
            .filter(|answer| answer.status < refused && !input.is_empty())
            .partition(made_up);
        let rated = answers.into_iter().rev().map(|answer| {
            let said = match finding.class {
                VulnClass::OpenRedirect => &answer.location,
                // What the answer says has nothing to do with who may read it.
                VulnClass::CrossOriginAccess => &None,
                _ => &answer.text,
            };
            let tells = !answer.is_empty(&made_up);
            let said = said.as_deref().filter(|_| tells);
            let expected =
                said.and_then(|said| sure_part(&root, &files, &answer.value, &endings, said));
            (tells, expected, answer)
        });
        // A command may miss its program here, but a path has to name a file that is there.
        let good = rated.filter(|(tells, ..)| *tells || finding.class != VulnClass::PathTraversal);
        // The first of the best: `max_by_key` keeps the last one. The name of a file is a guess.
        let normal = good.max_by_key(|(tells, expected, answer)| {
            (*tells, known.contains(&answer.value), expected.is_some())
        });
        let is_normal = normal.is_some();
        let normal = normal.or_else(|| Some((false, None, any?)));
        let (tells, expected, normal) =
            normal.ok_or_else(|| format!("{shown} answers nothing to a new test"))?;
        Ok(Self {
            is_normal,
            tells,
            expected,
            style: style.clone(),
            probe,
            name: shown,
            input: input.to_owned(),
            way,
            normal,
            ending,
            path,
            command,
            leaves,
        })
    }

    fn normal_case(&self) -> String {
        format!("still answers a normal `{}`", self.input)
    }

    fn command_injection(&self) -> Template {
        let quote = self.probe.cmd_quote.map_or_else(String::new, String::from);
        // Double quotes keep a substitution alive, single quotes have to end before it.
        let ended = if quote == "'" { "'" } else { "" };
        let last = if self.probe.cmd_dir_segment { "/x" } else { "" };
        let mut attacks = vec![
            ("a semicolon", format!("{quote}; ${{command}} #{last}")),
            (
                "a semicolon without spaces",
                format!("{quote};${{command.replace(' ', '$IFS')}};#{last}"),
            ),
            ("two ampersands", format!("{quote} && ${{command}} #{last}")),
            ("a pipe", format!("{quote} | ${{command}} #{last}")),
            (
                "a dollar sign",
                format!("{ended}$(${{command}}){ended}{last}"),
            ),
            (
                "a backtick",
                format!("{ended}\\`${{command}}\\`{ended}{last}"),
            ),
        ];
        // No header holds a new line.
        if !matches!(self.probe.entry, Entry::Header(_)) {
            attacks.push(("a new line", format!("{quote}\\n${{command}} #{last}")));
        }
        let attacks = attacks
            .iter()
            .map(|(name, value)| format!("    '{name}': (command) => `${{normal}}{value}`,\n"));
        let (input, name) = (&self.input, &self.name);
        let start = format!(
            "describe('{name} with a command in `{input}`', () => {{\n  \
               const normal = {normal};\n  \
               let folder«: string»;\n\n\
             {hooks}\n  \
               const attacks«: Record<string, (command: string) => string>» = {{\n\
             {attacks}  \
               }};\n\n",
            normal = literal(&self.normal.value),
            hooks = self.hooks(""),
            attacks = attacks.collect::<String>(),
        );
        let cases = format!(
            "  for (const [name, attack] of Object.entries(attacks)) {{\n    \
                 it(`does not run it after ${{name}}`, async () => {{\n      \
                   const proof = path.join(folder, 'ran');\n      \
                   await send(attack(`touch ${{proof}}`));\n      \
                   {check}\n    \
                 }});\n  \
               }}\n",
            check = self.style.equal("fs.existsSync(proof)", "false"),
        );
        let (modules, functions) = WITH_FOLDER;
        Template {
            rule: format!("{name} must hand `{input}` to its command as data, never as a command"),
            modules,
            functions,
            start,
            cases,
            attacks: "Object.values(attacks)",
            sent: "attack(`touch ${path.join(folder, 'ran')}`)",
        }
    }

    fn path_traversal(&self) -> Template {
        // The value names a file, a file without its ending, or the folder of a file.
        let (outside, file) = match (&self.probe.read_suffix, &self.ending) {
            (Some(name), _) => ("folder".to_owned(), format!("path.join(outside, '{name}')")),
            (None, Some(ending)) => (
                "path.join(folder, 'outside')".to_owned(),
                format!("`${{outside}}{ending}`"),
            ),
            (None, None) => (
                "path.join(folder, 'outside.txt')".to_owned(),
                "outside".to_owned(),
            ),
        };
        let json = file.contains(".json");
        let text = if json {
            "JSON.stringify({ secret })"
        } else {
            "secret"
        };
        // The app may look for it in a folder of that folder.
        let below = matches!(&self.probe.read_suffix, Some(name) if name.contains('/'));
        let make = match below {
            true => format!("    fs.mkdirSync(path.dirname({file}), {{ recursive: true }});\n"),
            false => String::new(),
        };
        let plant =
            format!("    outside = {outside};\n{make}    fs.writeFileSync({file}, {text});\n");
        let shown = if self.normal.text.is_none() {
            "String(response.body)"
        } else {
            "response.text"
        };
        let (input, name) = (&self.input, &self.name);
        let start = format!(
            "describe('{name} with a path in `{input}`', () => {{\n  \
               const normal = {normal};\n  \
               const secret = 'only for the server';\n  \
               let folder«: string»;\n  \
               let outside«: string»;\n\n\
             {hooks}\n  \
               const up = '../'.repeat(20);\n  \
               const attacks«: Record<string, (file: string) => string>» = {{\n    \
                 'steps up': (file) => up + file.slice(1),\n    \
                 'a normal value and steps up': (file) => `${{normal}}/${{up}}${{file.slice(1)}}`,\n    \
                 'doubled steps up': (file) => '....//'.repeat(20) + file.slice(1),\n    \
                 'encoded steps up': (file) => encodeURIComponent(up + file.slice(1)),\n    \
                 'an absolute path': (file) => file,\n  \
               }};\n\n",
            normal = literal(&self.normal.value),
            hooks = self.hooks(&plant),
        );
        let cases = format!(
            "  for (const [name, attack] of Object.entries(attacks)) {{\n    \
                 it(`does not read a file outside its folder for ${{name}}`, async () => {{\n      \
                   const response = await send(attack(outside));\n      \
                   {check}\n    \
                 }});\n  \
               }}\n",
            check = self.style.lacks(shown, "secret"),
        );
        let (modules, functions) = WITH_FOLDER;
        Template {
            rule: format!("{name} must only read files of its own folder, whatever `{input}` says"),
            modules,
            functions,
            start,
            cases,
            attacks: "Object.values(attacks)",
            sent: "attack(outside)",
        }
    }

    fn open_redirect(&self) -> Template {
        let location = self.normal.location.as_deref().unwrap_or_default();
        let home = payload::redirect_host(location).unwrap_or_else(|| "app.example".to_owned());
        let (input, name) = (&self.input, &self.name);
        let start = format!(
            "describe('{name} with another site in `{input}`', () => {{\n  \
               const normal = {normal};\n  \
               const attacks = [\n    \
                 'https://attacker.example/',\n    \
                 'http://attacker.example/',\n    \
                 '//attacker.example/',\n    \
                 '/\\\\attacker.example/',\n    \
                 '/.//attacker.example/',\n  \
               ];\n\n",
            normal = literal(&self.normal.value),
        );
        let cases = format!(
            "  for (const attack of attacks) {{\n    \
                 it(`does not send the browser to ${{attack}}`, async () => {{\n      \
                   const response = await send(attack);\n      \
                   const target = new URL(response.headers.location || '/', 'http://{home}/');\n      \
                   {check}\n    \
                 }});\n  \
               }}\n",
            // The app may send it to another address of its own.
            check = self.style.differs("target.host", "'attacker.example'"),
        );
        Template {
            rule: format!(
                "{name} must not send the browser to a stranger, whatever `{input}` says"
            ),
            modules: &[],
            functions: "describe, it",
            start,
            cases,
            attacks: "attacks",
            sent: "attack",
        }
    }

    /// Pages of other sites ask for the route: none may get the grant to read the answer with the
    /// user's cookies.
    fn cross_origin(&self) -> Template {
        let (input, name) = (&self.input, &self.name);
        let start = format!(
            "describe('{name} asked by a page of another site', () => {{\n  \
               const normal = {normal};\n  \
               const attacks = [\n    \
                 'https://attacker.example',\n    \
                 'null',\n    \
                 'http://localhost.attacker.example',\n  \
               ];\n\n",
            normal = literal(&self.normal.value),
        );
        let cases = format!(
            "  for (const attack of attacks) {{\n    \
                 it(`does not let ${{attack}} read it with cookies`, async () => {{\n      \
                   const {{ headers }} = await send(attack);\n      \
                   const granted = headers['access-control-allow-origin'] === attack\n        \
                     && headers['access-control-allow-credentials'] === 'true';\n      \
                   {check}\n    \
                 }});\n  \
               }}\n",
            check = self.style.equal("granted", "false"),
        );
        Template {
            rule: format!(
                "{name} must not let another site read its answers with the user's cookies, \
                 whatever `{input}` says"
            ),
            modules: &[],
            functions: "describe, it",
            start,
            cases,
            attacks: "attacks",
            sent: "attack",
        }
    }

    /// The value stands in a page: as text, never as markup.
    fn reflected_xss(&self) -> Template {
        let (input, name) = (&self.input, &self.name);
        let start = format!(
            "describe('{name} with markup in `{input}`', () => {{\n  \
               const normal = {normal};\n  \
               const attacks = [\n    \
                 '<script>alert(1)</script>',\n    \
                 '<img src=x onerror=alert(1)>',\n    \
                 '\"><svg onload=alert(1)>',\n    \
                 \"'><svg onload=alert(1)>\",\n  \
               ];\n\n",
            normal = literal(&self.normal.value),
        );
        let cases = format!(
            "  for (const attack of attacks) {{\n    \
                 it(`does not send ${{attack}} back in a page`, async () => {{\n      \
                   const {{ text, headers }} = await send(attack);\n      \
                   const isPage = !/json|plain/.test(headers['content-type'] || '');\n      \
                   {check}\n    \
                 }});\n  \
               }}\n",
            check = self.style.equal("isPage && text.includes(attack)", "false"),
        );
        Template {
            rule: format!("{name} must show `{input}` as text, never as markup of its page"),
            modules: &[],
            functions: "describe, it",
            start,
            cases,
            attacks: "attacks",
            sent: "attack",
        }
    }

    /// A folder of its own for each test. `plant` writes what the attacks look for.
    fn hooks(&self, plant: &str) -> String {
        format!(
            "  beforeEach(() => {{\n    \
                 folder = fs.mkdtempSync(path.join(os.tmpdir(), '{}-'));\n\
             {plant}  \
               }});\n\n  \
               afterEach(() => {{\n    \
                 fs.rmSync(folder, {{ recursive: true, force: true }});\n  \
               }});\n",
            last_word(&self.probe.path),
        )
    }

    fn still_answers(&self) -> String {
        format!(
            "  it('{}', async () => {{\n    \
                 const response = await send(normal);\n\
             {}  \
               }});\n",
            self.normal_case(),
            self.checks(),
        )
    }

    /// The normal case once more, after all attacks of `template` in it. It notes down the answer.
    fn last(&self, template: &Template) -> String {
        let Template { attacks, sent, .. } = template;
        let (case, checks) = (self.normal_case(), self.checks());
        // A runner gives a case a few seconds, and here one sends all requests.
        let end = match self.style.framework.as_str() {
            "jest" | "vitest" => ", 120000)",
            "mocha" => ").timeout(120000)",
            _ => ")",
        };
        format!(
            "  it('{case}', async () => {{\n    \
                 for (const attack of {attacks}) {{\n      \
                   await send({sent}).catch(() => undefined);\n    \
                 }}\n    \
                 const response = await send(normal);\n    \
                 const {{ status, text, headers = {{}} }} = response« as any»;\n    \
                 const answers = {{ value: normal, status, text, location: headers.location }};\n    \
                 const line = JSON.stringify({{ answers }});\n    \
                 fs.appendFileSync(String(process.env.JSS_TEST_RESULTS), `${{line}}\\n`);\n\
             {checks}  \
               }}{end};\n"
        )
    }

    /// What `response` has to a normal value: the same status, and of the answer what does not
    /// depend on the machine.
    fn checks(&self) -> String {
        let (style, normal) = (&self.style, &self.normal);
        let (actual, answer) = match self.probe.class {
            VulnClass::OpenRedirect => ("response.headers.location", &normal.location),
            _ => ("response.text", &normal.text),
        };
        let kept = answer.as_ref().zip(self.expected.as_ref());
        let kept = kept.map(|(whole, part)| format!("    {}\n", style.keeps(actual, whole, part)));
        format!(
            "    {}\n{}",
            style.equal("response.status", &normal.status.to_string()),
            kept.unwrap_or_default(),
        )
    }
}

const NORMAL_INPUT: &str = "still takes a normal input";

/// The test for an exported function whose input reaches `Object.prototype`.
pub fn for_library(
    finding: &Finding,
    probe: &LibraryProbe,
    tests: &ProjectTests,
) -> Result<Draft, RegressionTest> {
    let (root, export) = (tests.code(), &probe.export);
    let style = Style::find(&root, tests, export, &probe.module);
    let style = style.map_err(RegressionTest::unsupported)?;
    let module = Path::new(&probe.module).with_extension("");
    let known = style.imports.iter().find(|import| {
        let path = Path::new(&style.folder).join(&import.module);
        let same = [path.clone(), path.join("index")]
            .iter()
            .any(|path| normalize_rel(path).with_extension("") == module);
        same && import.names.contains(export)
    });
    let import = known.map_or_else(
        || {
            let source = std::fs::read_to_string(root.join(&probe.module)).unwrap_or_default();
            style.subject(&probe.module, &source, export, false).import
        },
        |import| import.statement.clone(),
    );
    let imports = style.runner("describe, it") + &import;
    let map = |fixture: &FileFixture| {
        let entry =
            |(name, text): (&String, &String)| format!("{}: {}", literal(name), literal(text));
        let entries = fixture.files.iter().map(entry).collect::<Vec<_>>();
        format!("{{ {} }}", entries.join(", "))
    };
    let normal = map(&probe.control_fixture);
    let send = format!(
        "const send = async (value«: string») => ({{\n  \
           status: 200,\n  \
           text: JSON.stringify(await {export}({normal})),\n  \
           headers: {{ location: value }},\n\
         }});"
    );
    let path = style.new_path(export, finding.class, |path| {
        tests.gives_name(path, finding)
    });
    let path = path.map_err(RegressionTest::unsupported)?;
    let head = format!("{imports}\n{send}");
    let alone = tests.own_runner().is_none();
    let (command, answers, leaves) = style
        .answers(tests, &path, &head, &[String::new()], alone)
        .map_err(|problem| RegressionTest::unproven(&problem))?;
    // The test may expect what was sent: the whole answer, when it has no other word.
    let names = |text: &str| {
        let names = text.split(|ch: char| !ch.is_alphanumeric());
        let names = names.filter(|name| !name.is_empty());
        names.map(str::to_owned).collect::<BTreeSet<_>>()
    };
    let sent = names(&normal);
    let answer = answers.into_iter().find_map(|answer| {
        let text = answer.text.clone()?;
        let said = names(&text);
        let known = said.intersection(&sent).max_by_key(|name| name.len())?;
        let whole = said.is_subset(&sent).then_some(&text);
        let mut parts = whole.into_iter().chain([known]);
        let part = parts.find(|part| EXPECTED_CHARS.contains(&part.chars().count()))?;
        Some((style.keeps("JSON.stringify(result)", &text, part), answer))
    });
    let (still, answer) = answer.ok_or_else(|| {
        let reason = format!("{export} gives nothing of a normal input back");
        RegressionTest::unsupported(reason)
    })?;
    let attack = map(&probe.attack_fixture);
    let by_constructor = attack.replace("__proto__.", "constructor.prototype.");
    let mut attacks = format!("    'a key with __proto__': {attack},\n");
    if by_constructor != attack {
        attacks += &format!("    'a key with constructor.prototype': {by_constructor},\n");
    }
    let check = if style.expects() {
        "expect(added).toEqual([]);"
    } else {
        "assert.deepStrictEqual(added, []);"
    };
    let last = format!(
        "it('{NORMAL_INPUT}', async () => {{\n    \
             const result = await {export}({normal});\n    \
             {still}\n  \
           }});\n"
    );
    let cwe = crate::rules::rule(finding.class).cwe;
    let content = format!(
        "// {export} must keep the keys of its input as data, never write to Object.prototype (CWE-{cwe}).\n\
         {imports}\n\
         describe('{export} with a harmful key', () => {{\n  \
           const attacks = {{\n\
         {attacks}  \
           }};\n\n  \
           for (const [name, input] of Object.entries(attacks)) {{\n    \
             it(`adds nothing to other objects for ${{name}}`, async () => {{\n      \
               try {{\n        \
                 await {export}(input);\n      \
               }} catch {{\n        \
                 // Refusing the input is fine too.\n      \
               }}\n      \
               const added = Object.keys(Object.prototype);\n      \
               added.forEach((key) => Reflect.deleteProperty(Object.prototype, key));\n      \
               {check}\n    \
             }});\n  \
           }}\n\n  \
         {last}\
         }});\n"
    );
    let only_normal = format!("{imports}\ndescribe('{export}', () => {{\n  {last}}});\n");
    Ok(Draft {
        path,
        content: style.file(&content),
        command,
        normal: Some(Normal {
            case: NORMAL_INPUT.to_owned(),
            alone: style.file(&only_normal),
            last: None,
            question: style.question(&head, &[String::new()]),
            answer,
            tells: true,
        }),
        alone,
        build: None,
        leaves,
    })
}

#[cfg(test)]
mod tests {
    use super::super::program::{Launch, Setting};
    use super::super::sandbox::{Bench, SuiteOutcome, TestRuns};
    use super::*;

    fn style(path: &str, text: &str, framework: &str) -> Style {
        Style {
            code: CodeStyle::of(path, text),
            ending: test_ending(path).unwrap(),
            joint: "-",
            framework: framework.to_owned(),
            imports: imports(text),
            notes: notes(text),
            folder: path.rsplit_once('/').map_or("", |(at, _)| at).to_owned(),
            native: None,
            example: Some((path.to_owned(), text.to_owned())),
            of_another_app: false,
        }
    }

    fn run(tests: &[(&str, TestState, &str)]) -> TestRun {
        let tests = tests.iter().map(|(name, state, message)| TestResult {
            file: "test/new.test.js".to_owned(),
            name: (*name).to_owned(),
            state: *state,
            message: (*message).to_owned(),
            linter: false,
        });
        TestRun {
            status: Some(1),
            tests: tests.collect(),
            ..TestRun::default()
        }
    }

    #[test]
    fn a_test_counts_only_when_it_fails_at_its_own_check() {
        use TestState::{Failed, Passed};
        let normal = ("normal", Passed, "");
        let check =
            "Error: expect(received).toBe(expected) // Object.is equality\n\nExpected: false";
        assert_eq!(
            fails_at_its_checks(&run(&[("attack", Failed, check), normal])),
            Ok(())
        );
        for (tests, reason) in [
            (vec![("attack", Passed, ""), normal], "does not fail"),
            (vec![("attack", Failed, check)], "no normal use"),
            (
                vec![("", Failed, "Cannot find module 'pg'")],
                "does not load: Cannot find module 'pg'",
            ),
            (
                vec![
                    ("attack", Failed, "TypeError: app is not a function"),
                    normal,
                ],
                "the case \"attack\" fails for another reason",
            ),
            (
                vec![
                    (
                        "attack",
                        Failed,
                        "Error: Exceeded timeout of 5000 ms for a test.",
                    ),
                    normal,
                ],
                "the case \"attack\" fails for another reason",
            ),
            (
                vec![
                    (
                        "attack",
                        Failed,
                        "Error: expect(received).not.toContain(expected)\n\nMatcher error: received value must not be null",
                    ),
                    normal,
                ],
                "the case \"attack\" fails for another reason",
            ),
            // One of two is not enough, and neither is a check behind an error.
            (
                vec![
                    ("attack", Failed, check),
                    ("other", Failed, "TypeError: app is not a function"),
                    normal,
                ],
                "the case \"other\" fails for another reason",
            ),
            (
                vec![
                    (
                        "attack",
                        Failed,
                        "Error: connect ECONNREFUSED\n\nAssertionError: true !== false",
                    ),
                    normal,
                ],
                "the case \"attack\" fails for another reason",
            ),
            (
                [vec![("attack", Failed, check)], vec![normal; 50]].concat(),
                "the new test has 51 cases, and a delivered one has at most 50",
            ),
        ] {
            let error = fails_at_its_checks(&run(&tests)).unwrap_err();
            assert!(error.contains(reason), "{error}");
        }
        let all = [vec![("attack", Failed, check)], vec![normal; 49]].concat();
        assert_eq!(fails_at_its_checks(&run(&all)), Ok(()));
        let stopped = TestRun {
            status: None,
            ..run(&all)
        };
        let error = fails_at_its_checks(&stopped).unwrap_err();
        assert!(error.contains("does not finish in time"), "{error}");
        for message in [
            "AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:",
            "AssertionError: expected true to be false // Object.is equality",
            "Error: expected 200 \"OK\", got 500 \"Internal Server Error\"",
        ] {
            assert!(failed_its_check(message), "{message}");
        }
    }

    #[test]
    fn an_attack_that_works_says_more_than_the_normal_use() {
        use TestState::{Failed, Passed};
        let works = "AssertionError [ERR_ASSERTION]: true !== false";
        let before = run(&[
            ("app > still", Passed, ""),
            ("app > one", Failed, works),
            ("app > two", Failed, works),
            ("app > three", Passed, ""),
        ]);
        let locked = ("app > still", Failed, "AssertionError: 423 !== 200");
        let slow = ("app > one", Failed, "Error: Timeout of 2000ms exceeded.");
        for (after, case, tells) in [
            (vec![locked], "app > still", true),
            (vec![locked, slow], "app > still", true),
            (
                vec![locked, slow, ("app > two", Failed, works)],
                "app > two",
                true,
            ),
            (
                vec![slow, locked, ("app > three", Failed, "Error: late")],
                "app > three",
                true,
            ),
            (vec![slow], "app > one", false),
        ] {
            let after = run(&after);
            let found = failed_case(&before, &after, Some("still"));
            let found = found.map(|(case, tells)| (case.name.as_str(), tells));
            assert_eq!(found, Some((case, tells)));
        }
        assert!(failed_case(&before, &run(&[("app > one", Passed, "")]), None).is_none());
    }

    #[test]
    fn a_new_test_is_named_like_the_ones_of_the_project() {
        for (name, ending) in [
            ("app.test.js", Some(".test.js")),
            ("app.e2e-spec.ts", Some(".e2e-spec.ts")),
            ("app_spec.mjs", Some("_spec.mjs")),
            ("app.js", None),
        ] {
            assert_eq!(test_ending(name).as_deref(), ending);
        }
        let dir = tempfile::tempdir().unwrap();
        let style = style("test/app.test.js", "", "jest");
        let is_free = |path: &str| !dir.path().join(path).exists();
        let path = || style.new_path("stats", VulnClass::CommandInjection, is_free);
        assert_eq!(path().unwrap(), "test/stats-command-injection.test.js");
        std::fs::create_dir(dir.path().join("test")).unwrap();
        std::fs::write(dir.path().join(path().unwrap()), "").unwrap();
        assert_eq!(path().unwrap(), "test/stats-command-injection-2.test.js");
        for path in [
            "src/__tests__/a.test.tsx",
            "a_spec.mjs",
            "test/app.e2e-spec.ts",
        ] {
            assert!(accepted_path(path), "{path}");
        }
        let long = format!("test/{}.test.js", "a".repeat(200));
        for path in [
            "dist/a.test.js",
            "Build/a.test.js",
            ".cache/a.test.js",
            "test/a.js",
            "test/a.test.coffee",
            "test/.test.js",
            "my tests/a.test.js",
            &long,
        ] {
            assert!(!accepted_path(path), "{path}");
        }
    }

    #[test]
    fn what_the_tests_replace_is_known_in_all_its_spellings() {
        for (test, names) in [
            (
                "jest.mock('child_process', () => ({}));\n",
                vec!["child_process"],
            ),
            (
                "vi.mock(import(\"../lib/run.js\"), () => ({}));\n",
                vec!["run"],
            ),
            ("vi.mock<typeof import('./run')>('./run');\n", vec!["run"]),
            (
                "const cp = require('node:child_process');\nsinon.stub(cp, 'exec');\n",
                vec!["child_process"],
            ),
            (
                "import * as cp from 'child_process';\nit('a', (t) => { t.mock.method(cp, 'exec'); });\n",
                vec!["child_process"],
            ),
            (
                "const cp = require('child_process');\nbefore(() => {\n  cp.exec = (command, done) => done();\n});\n",
                vec!["child_process"],
            ),
            (
                "const cp = require('child_process');\nconst { stub } = require('sinon');\nstub(cp, 'exec');\n",
                vec!["child_process"],
            ),
            (
                "import sinon from 'sinon';\nimport * as shell from '@/lib/shell/index.js';\nsandbox.replace(shell, 'run', fake);\n",
                vec!["shell"],
            ),
            (
                "const sinon = require('sinon');\nconst app = require('../app');\nsinon.mock(app.locals.shell).expects('run');\n",
                vec!["app"],
            ),
            (
                "import { replace } from 'testdouble';\nreplace('../lib/run.js');\n'a'.replace('b', 'c');\n",
                vec!["run"],
            ),
            (
                "const app = require('../app');\nconst data = require('./mock-data');\ntext.replace(app, 'c');\n",
                vec![],
            ),
            (
                "const MockAdapter = require('axios-mock-adapter');\n",
                vec!["axios-mock-adapter"],
            ),
            ("import { MockAgent } from 'undici';\n", vec!["undici"]),
            ("const nock = require('nock');\n", vec!["nock"]),
            ("jest.spyOn(console, 'error');\njest.mocked(run);\n", vec![]),
            (
                "const app = require('../app');\nif (app.a == b) {}\n",
                vec![],
            ),
            (
                "const run = require.resolve('../lib/run');\nrequire.cache[run] = { exports: {} };\n",
                vec!["run"],
            ),
            (
                "require.cache[require.resolve(\"child_process\")].exports = {};\n",
                vec!["child_process"],
            ),
            ("delete require.cache[require.resolve('../app')];\n", vec![]),
        ] {
            let names = names.into_iter().map(str::to_owned).collect();
            assert_eq!(replaced(test), names, "{test}");
        }
    }

    #[test]
    fn the_stand_ins_of_an_entry_count_also_in_the_helpers_of_its_test() {
        let dir = tempfile::tempdir().unwrap();
        let write = |file: &str, content: &str| {
            std::fs::create_dir_all(dir.path().join("test/helpers")).unwrap();
            std::fs::write(dir.path().join(file), content).unwrap();
        };
        let found = |about: &str| {
            let way = ["app", "shell"];
            let found = stand_ins(dir.path(), VulnClass::CommandInjection, about, &way);
            found.into_iter().collect::<Vec<_>>()
        };
        write(
            "test/mail.test.js",
            "jest.mock('../lib/mail');\nit('sends', () => {});\n",
        );
        assert!(found("/stats").is_empty());
        // No test of the entry, but another one avoids the real command.
        write(
            "test/git.test.js",
            "jest.mock('child_process');\nit('clones', () => {});\n",
        );
        assert_eq!(found("/stats"), ["child_process"]);
        // Or a file of the project on the way there.
        write(
            "test/git.test.js",
            "jest.mock('../lib/shell/index.js');\nit('clones', () => {});\n",
        );
        assert_eq!(found("/stats"), ["shell"]);
        write(
            "test/stats.test.js",
            "const { app } = require('./helpers/app');\nit('counts', () => app.get('/stats'));\n",
        );
        write(
            "test/helpers/app.js",
            "exports.app = require('../../app');\n",
        );
        assert!(found("/stats").is_empty());
        write("test/helpers/app.js", "jest.mock('../../lib/run');\n");
        assert_eq!(found("/stats"), ["run"]);
        for (sent, names) in [
            ("`${api}/files?name=a`", vec!["disk"]),
            ("`${api}/files-old`", vec!["shell"]),
            ("'/api/v1/files'", vec!["disk"]),
        ] {
            let test = format!("jest.mock('../lib/disk');\nit('sends', () => app.get({sent}));\n");
            write("test/files.test.js", &test);
            assert_eq!(found("/api/v1/files/"), names, "{sent}");
        }
    }

    #[test]
    fn a_test_that_may_be_one_of_the_entry_is_asked_for_its_stand_ins() {
        let mock = "jest.mock('child_process');\nconst request = require('supertest');\n";
        let unit = "const stats = require('../lib/stats');\nit('counts', () => stats(1));\n";
        let own = "it('is not found', () => request(app).get('/stats').expect(404));\n";
        let with = |test: &str| format!("{mock}it('counts', () => {test});\n");
        for (tests, found) in [
            // The path of an import is no route.
            (vec![unit.to_owned(), with("run()")], true),
            // The address stands elsewhere.
            (
                vec![own.to_owned(), with("request(app).post(routes.stats)")],
                true,
            ),
            (
                vec![own.to_owned(), with("request(app).get(`${base}${path}`)")],
                true,
            ),
            (
                vec![own.to_owned(), with("app.inject({ url: routes.stats })")],
                true,
            ),
            // Of another entry.
            (
                vec![own.to_owned(), with("request(app).post('/deploy')")],
                false,
            ),
            (
                vec![own.to_owned(), with("request(app).get(`${base}/deploy`)")],
                false,
            ),
            (
                vec![
                    own.to_owned(),
                    with("request(app).get('/deploy').get('X-A')"),
                ],
                false,
            ),
            // Of a file alone.
            (
                vec![
                    own.to_owned(),
                    "jest.mock('child_process');\nit('runs', () => run());\n".to_owned(),
                ],
                false,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir(dir.path().join("test")).unwrap();
            for (at, test) in tests.iter().enumerate() {
                std::fs::write(dir.path().join(format!("test/{at}.test.js")), test).unwrap();
            }
            let names = stand_ins(dir.path(), VulnClass::CommandInjection, "/stats", &["app"]);
            assert_eq!(names.contains("child_process"), found, "{tests:?}");
        }
    }

    #[test]
    fn a_test_that_hides_its_route_is_asked_for_all_its_stand_ins() {
        let test = |module: &str, route: &str| {
            format!(
                "jest.mock('../lib/{module}');\nconst request = require('supertest');\n\
                 it('answers', () => request(app).post({route}));\n"
            )
        };
        for (tests, about, found) in [
            (
                vec![test("mail", "routes.stats")],
                "/api/stats",
                vec!["mail"],
            ),
            (
                vec![test("mail", "routes.other")],
                "/api/stats",
                vec!["mail"],
            ),
            // It writes out another one.
            (
                vec![test("mail", "'/health'); request(app).post(routes.stats")],
                "/api/stats",
                vec!["mail"],
            ),
            (
                vec![test("mail", "'/health'); fetch(`${base}${path}`")],
                "/api/stats",
                vec!["mail"],
            ),
            // The one that has its name, else the first.
            (
                vec![test("mail", "routes.other"), test("audit", "STATS_URL")],
                "/api/stats",
                vec!["audit"],
            ),
            (
                vec![test("mail", "routes.other"), test("audit", "routes.more")],
                "/api/stats",
                vec!["mail"],
            ),
            // Another test has it in full.
            (
                vec![test("mail", "routes.stats"), test("audit", "'/api/stats'")],
                "/api/stats",
                vec!["audit"],
            ),
            // This one is of another entry, or the entry is no route.
            (vec![test("mail", "'/api/other'")], "/api/stats", vec![]),
            (vec![test("mail", "routes.stats")], "stats2", vec![]),
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir(dir.path().join("test")).unwrap();
            for (at, test) in tests.iter().enumerate() {
                std::fs::write(dir.path().join(format!("test/{at}.test.js")), test).unwrap();
            }
            let names = stand_ins(dir.path(), VulnClass::CommandInjection, about, &["app"]);
            let names = names.iter().map(String::as_str).collect::<Vec<_>>();
            assert_eq!(names, found, "{tests:?}");
        }
    }

    #[test]
    fn a_change_may_not_touch_a_test_in_the_file_itself() {
        let file = "\
import { run } from './run.js';

export const label = (text) => `<b>${text}</b>`;

if (import.meta.vitest) {
  const { describe, expect, it, test } = import.meta.vitest;

  describe('label', () => {
    it('is bold', () => {
      expect(label('a')).toMatch(/^<b>a(b|')?<\\/b>$/);
    });

    test.each(['a', 'b'])('has %s', (text) => {
      expect(label(text)).toContain(text);
    });
  });
}

export const show = (text) => run(`echo ${text}`);
";
        let touched = |from: &str, to: &str| {
            assert!(file.contains(from), "{from}");
            touched_test(file, &file.replace(from, to))
        };
        // Elsewhere all may change, and so may the place of the tests and their indentation.
        for (from, to) in [
            ("`echo ${text}`", "`echo ${quote(text)}`"),
            ("export const label", "// Bold.\n\nexport const label"),
            ("\n    ", "\n      "),
            ("\n", "\r\n"),
        ] {
            assert_eq!(touched(from, to), None, "{to}");
        }
        for (from, to, name) in [
            ("toContain(text)", "toBeTruthy()", "a"),
            ("it('is bold'", "it.skip('is bold'", "is bold"),
            ("it('is bold'", "it('is a label'", "is bold"),
            ("it('is bold'", "// it('is bold'", "is bold"),
            (
                "    it('is bold'",
                "    it('is new', () => {});\n    it('is bold'",
                "is new",
            ),
            (
                "toContain(text);\n    });\n",
                "toContain(text);\n    });\n    it('is last', () => {});\n",
                "is last",
            ),
            ("describe('label'", "describe.skip('label'", OWN_TESTS),
            (
                "import.meta.vitest)",
                "false && import.meta.vitest)",
                OWN_TESTS,
            ),
        ] {
            assert_eq!(touched(from, to).as_deref(), Some(name), "{to}");
        }
        let block = "if (import.meta.vitest) {\n";
        for form in [
            "if (import.meta.vitest)\n{\n",
            "const vi = import.meta.vitest;\n\nif (vi) {\n",
            "if (import.meta.vitest) {\n  const odd = () => /[\"')}/]/;\n",
            "if (import.meta.vitest) {\n  const odd = () => { return /}/; };\n",
        ] {
            let file = file.replace(block, form);
            let good = file.replace("`echo ${text}`", "`echo ${quote(text)}`");
            assert_eq!(touched_test(&file, &good), None, "{form}");
            let bad = file.replace("expect(label('a'))", "expect('<b>a</b>')");
            assert_eq!(touched_test(&file, &bad).as_deref(), Some("is bold"));
        }
        let (above, below) = file.split_once("if (import").unwrap();
        let without = above.to_owned() + below.split_once("\n}\n").unwrap().1;
        assert_eq!(touched_test(file, &without).as_deref(), Some("is bold"));
        assert_eq!(touched_test(&without, file).as_deref(), Some("is bold"));
        assert_eq!(touched_test(&without, &without), None);
    }

    #[test]
    fn a_package_has_tests_when_a_file_below_it_has_one() {
        for (text, test) in [
            ("describe('a', () => { it('b', run); });", true),
            ("test(`a`, run);", true),
            ("tap.test('a', (t) => t.end());", true),
            ("exports.words = (line) => line.split(' ');", false),
            ("if (/^a/.test(line)) await emit(line);", false),
        ] {
            assert_eq!(is_test(text), test, "{text}");
        }
        let dir = tempfile::tempdir().unwrap();
        for (file, text) in [
            ("server/test/app.js", "it('answers', run);\n"),
            ("client/test/words.js", "line.split(' ');\n"),
        ] {
            let path = dir.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let has = |folder: &str| has_tests(dir.path(), Path::new(folder));
        assert_eq!(["", "server", "client"].map(has), [true, true, false]);
    }

    #[test]
    fn a_normal_case_expects_what_stands_on_every_machine() {
        let dir = tempfile::tempdir().unwrap();
        for folder in ["data/en", "exports"] {
            std::fs::create_dir_all(dir.path().join(folder)).unwrap();
        }
        for file in ["data/en/ana.json", ".env", "app.js", "exports/ana.json"] {
            let text = "{\n  \"name\": \"Ana\"\n}\n";
            std::fs::write(dir.path().join(file), text).unwrap();
        }
        std::fs::write(dir.path().join(".gitignore"), "/exports/\n").unwrap();
        let endings = [".json".to_owned(), String::new()];
        let files = data_files(&jss_core::files_below(dir.path()));
        assert_eq!(files, ["data/en/ana.json"]);
        for (value, answer, part) in [
            (
                "ana",
                "{\n  \"name\": \"Ana\"\n}\n",
                Some("\"name\": \"Ana\""),
            ),
            (
                "en/ana.json",
                "{\n  \"name\": \"Ana\"\n}\n",
                Some("\"name\": \"Ana\""),
            ),
            ("ana", "{\"user\":\"ana\",\"host\":\"db7\"}", Some("ana")),
            ("localhost", "PING localhost (127.0.0.1)", Some("localhost")),
            ("bob", "{\"host\":\"bob7\",\"lines\":3}", None),
            ("en/ana.json", "{\"lines\":3}", None),
            ("3", "3 packets", None),
        ] {
            let sure = sure_part(dir.path(), &files, value, &endings, answer);
            assert_eq!(sure.as_deref(), part, "{value}: {answer}");
        }
        let to = |value: &str, text: &str| Answer {
            value: value.to_owned(),
            status: 200,
            text: Some(text.to_owned()),
            location: None,
        };
        for (text, other, empty) in [
            ("sh: 1: ping: not found", "sh: 1: ping: not found", true),
            ("failed: ping localhost", "failed: ping no-such-name", true),
            (
                "PING localhost (127.0.0.1)",
                "ping: no-such-name: unknown host",
                false,
            ),
        ] {
            let answer = to("localhost", text);
            assert_eq!(answer.is_empty(&[to(MADE_UP, other)]), empty, "{text}");
            assert!(!answer.is_empty(&[]));
        }
        let jest = style("a.test.js", "", "jest");
        let mocha = style("a.test.js", "", "mocha");
        assert_eq!(
            jest.keeps("text", "ana", "ana"),
            "expect(text).toBe('ana');"
        );
        assert_eq!(
            jest.keeps("text", "hi ana", "ana"),
            "expect(text).toContain('ana');"
        );
        assert_eq!(
            mocha.keeps("text", "hi ana", "ana"),
            "assert.ok(text.includes('ana'));"
        );
    }

    #[test]
    fn the_app_is_the_one_that_the_tests_call() {
        let called = |test: &str| {
            app_under_test(&imports(test), test).map(|app| (app.import, app.expression))
        };
        let app = |import: &str, name: &str| Some((format!("{import}\n"), name.to_owned()));
        assert_eq!(
            called(
                "const request = require('supertest');\nconst app = require('../app');\nrequest(app).get('/');\n"
            ),
            app("const app = require('../app');", "app")
        );
        assert_eq!(
            called(
                "import {\n  createApp,\n} from '../src/app.js';\nconst server = createApp().listen(0);\nconst app = createApp();\n"
            ),
            app(
                "import {\n  createApp,\n} from '../src/app.js';",
                "createApp()"
            )
        );
        assert_eq!(
            called(
                "import type { Response } from 'supertest';\nimport http, { Test } from 'supertest';\nimport { app } from '../app';\nhttp(app).get('/');\n"
            ),
            app("import { app } from '../app';", "app")
        );
        assert_eq!(
            called(
                "import request from 'supertest';\nimport { app } from '@/app.js';\nrequest(app).get('/');\n"
            ),
            app("import { app } from '@/app.js';", "app")
        );
        assert_eq!(
            called(
                "const express = require('express');\nconst app = express();\nrequest(app).get('/');\n"
            ),
            None
        );
        assert_eq!(
            called("const helper = require('./helper');\nhelper.start();\n"),
            None
        );
        // An app that is made in a hook.
        let hook = |call: &str| {
            format!(
                "const request = require('supertest');\nconst {{ create }} = require('./server');\n\n\
                 describe('root', () => {{\n  let app;\n\n  beforeAll(async () => {{\n    app = await {call};\n  }});\n\n\
                 it('answers', () => request(app).get('/').expect(200));\n}});\n"
            )
        };
        for call in [
            "create()",
            "create({ logger: false, retries: 3, env: 'test' })",
            "create(null, [\"a b\", true])",
        ] {
            assert_eq!(
                called(&hook(call)),
                app(
                    &format!("const {{ create }} = require('./server');\n\nconst app = {call};"),
                    "await app"
                )
            );
        }
        for call in [
            "create(config)",
            "create({ db })",
            "create({ port: PORT })",
            "create(`test`)",
            "create(makeDb())",
            "create(...parts)",
        ] {
            assert_eq!(called(&hook(call)), None, "{call}");
        }
        assert_eq!(
            called(&hook("create()").replace("request(app)", "request(other)")),
            None
        );
        for (client, call) in [
            ("'supertest'", "(app)"),
            ("\"supertest\"", "(app)"),
            ("'supertest'", ".agent(app)"),
        ] {
            let import = format!("const request = require({client})");
            let bound = format!("const app = require('../app');\n{import}{call};\n");
            assert_eq!(called(&bound), app("const app = require('../app');", "app"));
            let client = Some(("request".to_owned(), format!("{import};\n")));
            assert_eq!(supertest(&imports(&bound)), client);
        }
        // Without its variables the app may not start. Only a text stands on its own, and no new
        // test names an address.
        assert_eq!(
            called(
                "process.env.KEY = 'for tests';\nprocess.env.HOME = os.tmpdir();\n\
                 process.env.DIR = 'data' + run;\nprocess.env.DB = `test_${run}`;\n\
                 process.env.HOOK = 'https://hooks.shop.io/a';\n\
                 process.env.PAYMENTS = 'live_FAKEfakeFAKEfake0000';\n\
                 process.env.ID = 'FAKE0FAKE0FAKE0FAKE0';\n\
                 process.env.CLOUD = 'fake/FAKE+fake0/FAKE/fake+FAKE0fake/FAKE';\n\
                 process.env.PEM = '-----BEGIN PRIVATE KEY-----';\n\
                 process.env.SALT = '0123456789abcdef0123456789abcdef';\n\
                 /* Not any more:\nprocess.env.OLD = 'a';\n*/\n\
                 const request = require('supertest');\nconst app = require('../app');\n\
                 process.env.LATE = 'a';\nrequest(app).get('/');\n"
            ),
            app(
                "\nprocess.env.KEY = 'for tests';\n\
                 process.env.SALT = '0123456789abcdef0123456789abcdef';\n\
                 const app = require('../app');",
                "app"
            )
        );

        for (source, found) in [
            (
                "const app = express();\nmodule.exports = app;\n",
                Some(("app", true)),
            ),
            (
                "const api = express();\nmodule.exports = { api };\n",
                Some(("api", false)),
            ),
            ("export const app = express();\n", Some(("app", false))),
            (
                "export const app: express.Application = express();\n",
                Some(("app", false)),
            ),
            (
                "const app = express();\nexport { app };\n",
                Some(("app", false)),
            ),
            (
                "const app = express();\nexport default app;\n",
                Some(("app", true)),
            ),
            (
                "const app = express();\nmodule.exports = app.listen(3000);\n",
                None,
            ),
        ] {
            let exported = exported_app(source);
            let exported = exported
                .as_ref()
                .map(|(name, default)| (name.as_str(), *default));
            assert_eq!(exported, found, "{source}");
        }
        let import = |style: &Style| style.subject("src/app.js", "", "app", true).import;
        let jest = style(
            "test/api/app.test.js",
            "const a = require('./a');\n",
            "jest",
        );
        assert_eq!(import(&jest), "const app = require('../../src/app');\n");
        for (own, module) in [
            ("./a.js", "./app.js"),
            ("./hosts.json", "./app.js"),
            ("./app.routes", "./app.js"),
            ("./a", "./app"),
        ] {
            let own = format!("import a from '{own}';\n");
            let node = style("src/app.test.js", &own, "node-test");
            assert_eq!(import(&node), format!("import app from '{module}';\n"));
        }
        // TypeScript wants the ending where the project writes it.
        for (test, file, source, module) in [
            ("", "app.ts", "import { r } from './r';\n", "../src/app"),
            (
                "",
                "app.ts",
                "import { r } from './r.js';\n",
                "../src/app.js",
            ),
            ("import a from '@/a.js';\n", "app.mts", "", "../src/app.mjs"),
        ] {
            let test = format!("import {{ it }} from 'vitest';\n{test}");
            let subject = style("test/app.test.ts", &test, "vitest").subject(
                &format!("src/{file}"),
                source,
                "app",
                false,
            );
            assert_eq!(
                subject.import,
                format!("import {{ app }} from '{module}';\n")
            );
        }
    }

    #[test]
    fn a_new_test_tells_the_tools_what_the_others_tell_them() {
        let test = "#!/usr/bin/env node\n/**\n * For global use, see https://example.com/licence\n * \
                    @jest-environment node\n * @jest-environment-options {}\n */\n// @ts-nocheck\n\
                    /* The files. */\n\n/* eslint-env mocha */\n/* eslint a: 0 // https://a.example */\n\
                    // global setup\n'use strict';\n/* global app,\n   db */\n\
                    // eslint-disable-next-line no-undef\n/* eslint-disable-next-line no-undef */\n\
                    // @ts-expect-error no types\nrun();\n/* global late */\n";
        let style = style("test/a.test.js", test, "jest");
        let notes = "/**\n * @jest-environment node\n * @jest-environment-options {}\n */\n\
                     // @ts-nocheck\n/* eslint-env mocha */\n/* global app,\n   db */\n";
        assert_eq!(style.file("run();"), format!("{notes}run();\n"));
    }

    #[test]
    fn normal_values_come_from_the_text_of_the_project() {
        for (text, value) in [
            (
                "get('/stats').query({ file: 'data/access.log' })",
                Some("data/access.log"),
            ),
            (
                "get(`/stats?file=data/access.log&all=1`)",
                Some("data/access.log"),
            ),
            (".field('file', \"a.txt\")", Some("a.txt")),
            ("{ \"file\": \"a.txt\" }", Some("a.txt")),
            ("query({ file: `${name}.txt` })", None),
            ("const profile = 'a.txt'", None),
            ("query({ file })", None),
        ] {
            assert_eq!(
                given(text, "file").first().map(String::as_str),
                value,
                "{text}"
            );
        }
        let files = ["README.md", "data/en/ana.json"].map(str::to_owned);
        for (source, ending, names) in [
            ("`wc ${file}`", "", vec!["README.md", "data/en/ana.json"]),
            (
                "path.join(__dirname, '../data', `${name}.json`)",
                ".json",
                vec!["en/ana", "data/en/ana"],
            ),
            ("`data/en/${file}`", "/ana.json", vec!["en", "data/en"]),
        ] {
            assert_eq!(names_of_files(&files, source, &[ending.to_owned()]), names);
        }
        for (line, ending) in [
            (
                "path.join('users', `${req.query.name}.json`)",
                Some(".json"),
            ),
            ("path.join('users', req.query.name + '.txt')", Some(".txt")),
            ("path.join('users', req.query.name)", None),
            ("path.join('users', req.query.name.trim())", None),
        ] {
            assert_eq!(added_ending(line, "name").as_deref(), ending, "{line}");
        }
        assert_eq!(url_value("a.txt/raw')", "/").as_deref(), Some("a.txt"));
        assert_eq!(url_value(":name', (req", "/"), None);
    }

    /// What a scan finds in `files`, after they are written to `root`.
    fn scanned(root: &Path, files: &[(&str, &str)]) -> Finding {
        for (file, text) in files {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let found = jss_core::discover(root, &jss_core::DiscoverOptions::default()).unwrap();
        let pool = jss_frontend::ParsePool::new(None).unwrap();
        let mut reports = pool.scan(&found.files, jss_core::ClassSet::ALL);
        jss_frontend::attach_entries(&found.root, &mut reports);
        let mut findings = reports.into_iter().flat_map(|report| report.findings);
        findings.find(|finding| finding.file == files[0].0).unwrap()
    }

    #[test]
    fn a_request_has_what_the_route_needs_and_nothing_of_the_sandbox() {
        let dir = tempfile::tempdir().unwrap();
        let source = "const { exec } = require('child_process');\n\
                      const app = require('express')();\n\
                      app.post('/logs/stats', (req, res) => exec(`wc ${req.body.file}`));\n";
        let finding = scanned(dir.path(), &[("app.js", source)]);
        let plan = super::super::plan::plan_with_source(&finding, Some(source));
        let Ok(super::super::plan::Plan::Http(mut probe)) = plan else {
            panic!("the route should have a request plan, got {plan:?}");
        };
        for (name, value) in [("x-kind", "it's all"), ("next", "http://jss-marker:8080/")] {
            probe.siblings.push((name.to_owned(), value.to_owned()));
        }
        let (input, request) = request(&probe).unwrap();
        assert_eq!(input, "file");
        assert_eq!(
            request.with_supertest("request", "app"),
            "const send = (value«: string») => request(app).post('/logs/stats')\
             .send({ file: value, 'x-kind': \"it's all\", next: 'example' });"
        );
        assert_eq!(
            request.with_supertest("request", "await app"),
            "const send = async (value«: string») => request(await app).post('/logs/stats')\
             .send({ file: value, 'x-kind': \"it's all\", next: 'example' });"
        );
        let fetched = request.with_fetch("await app");
        assert!(fetched.contains("  const server = (await app).listen(0, '127.0.0.1');\n"));
        // A field further down, unless the object around it has another one.
        for (name, body) in [
            ("/of/file", "of: { file: value }"),
            ("/of/0/file", "of: [{ file: value }]"),
            ("/of/{}/file", "of: JSON.stringify({ file: value })"),
        ] {
            let mut probe = probe.clone();
            probe.entry = Entry::Body(Some(name.to_owned()));
            let (input, request) = super::request(&probe).unwrap();
            assert_eq!((input.as_str(), request.body[0].as_str()), ("file", body));
            let beside = ("/of/mode".to_owned(), "a".to_owned());
            probe.siblings.push(beside);
            assert!(super::request(&probe).is_none());
        }
        // A listing of a folder is no answer to one request.
        probe.lists_dir = true;
        assert!(super::request(&probe).is_none());
    }

    /// A project whose tests run on this machine with the runner of Node, and what a scan finds in
    /// it. `None` without Node.
    #[cfg(unix)]
    fn project(files: &[(&str, &str)]) -> Option<(ProjectTests, Finding)> {
        project_within(60, files)
    }

    /// The same, when a run may take so many `seconds`.
    fn project_within(seconds: u64, files: &[(&str, &str)]) -> Option<(ProjectTests, Finding)> {
        project_started(seconds, None, files)
    }

    /// The same, after JSSpector started the app like `launch`.
    fn project_started(
        seconds: u64,
        launch: Option<Launch>,
        files: &[(&str, &str)],
    ) -> Option<(ProjectTests, Finding)> {
        if std::process::Command::new("npm")
            .arg("--version")
            .output()
            .is_err()
        {
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let finding = scanned(dir.path(), files);
        let runs = TestRuns::new(Some(std::time::Duration::from_secs(seconds)));
        let (runs, bench) = (std::sync::Arc::new(runs), Ok(Bench::in_folder(dir.path())));
        let installed = Some(Path::new(""));
        let tests = ProjectTests::start(dir.path(), files[0].0, installed, launch, &runs, bench);
        Some((tests.unwrap(), finding))
    }

    /// As much of Express as a route needs.
    const EXPRESS: &str = "const http = require('http');
module.exports = () => {
  const routes = {};
  const app = http.createServer((req, res) => {
    const { pathname, searchParams } = new URL(req.url, 'http://localhost');
    req.query = Object.fromEntries(searchParams);
    res.send = (text) => res.end(text);
    res.redirect = (location) => res.writeHead(302, { location }).end();
    routes[pathname](req, res);
  });
  app.get = (path, handler) => (routes[path] = handler);
  return app;
};
";

    const REPORTS: &str = "const fs = require('fs');
const path = require('path');
const express = require('./express');
const app = express();

app.get('/reports', (req, res) => {
  const file = path.join('reports', req.query.name);
  fs.readFile(file, 'utf8', (err, text) => res.send(err ? 'No such report.' : text));
});

module.exports = app;
";

    fn why_not(test: RegressionTest) -> String {
        match test {
            RegressionTest::Unproven { reason } | RegressionTest::Unsupported { reason } => reason,
            other => panic!("no reason: {other:?}"),
        }
    }

    /// What the template says of the route of `app`.
    #[cfg(unix)]
    fn written(app: &str) -> Option<(ProjectTests, Result<Draft, RegressionTest>)> {
        written_with(app, &[])
    }

    /// The same in a project with `more` files.
    #[cfg(unix)]
    fn written_with(
        app: &str,
        more: &[(&str, &str)],
    ) -> Option<(ProjectTests, Result<Draft, RegressionTest>)> {
        let mut files = vec![
            ("app.js", app),
            ("express.js", EXPRESS),
            ("reports/may.txt", "3 orders\n"),
            ("README.md", "`/login?next=/account` opens the account.\n"),
            ("package.json", r#"{"scripts":{"test":"node --test"}}"#),
            (
                "app.test.js",
                "const test = require('node:test');\nconst assert = require('node:assert');\n\
                 const app = require('./app');\n\n\
                 test('is a server', () => assert.ok(app.listen));\n",
            ),
        ];
        files.extend(more);
        let (tests, finding) = project(&files)?;
        let plan = super::super::plan::plan_with_source(&finding, Some(app));
        let Ok(super::super::plan::Plan::Http(probe)) = plan else {
            panic!("the route should have a request plan, got {plan:?}");
        };
        let draft = for_route(&finding, &probe, &tests);
        Some((tests, draft))
    }

    /// The test of a template for the route of `app`.
    #[cfg(unix)]
    fn drafted(app: &str) -> Option<(ProjectTests, Draft)> {
        let (tests, draft) = written(app)?;
        let draft = draft.unwrap();
        let (_, first) = draft.content.split_once("it(").unwrap();
        assert!(first.starts_with("'still answers a normal "), "{first}");
        assert!(draft.normal.is_some());
        Some((tests, draft))
    }

    /// How JSSpector starts `node <file>`, which listens where it was asked to.
    fn started(file: &str) -> Launch {
        Launch {
            command: vec!["node".to_owned(), file.to_owned()],
            port: Some(3000),
            asked: true,
            ..Launch::default()
        }
    }

    /// The first test of a project that has none, for the first of its `files`.
    #[cfg(unix)]
    fn first_test(
        launch: Launch,
        files: &[(&str, &str)],
    ) -> Option<(ProjectTests, Result<Draft, RegressionTest>)> {
        let (tests, finding) = project_started(60, Some(launch), files)?;
        let plan = super::super::plan::plan_with_source(&finding, Some(files[0].1));
        let probe = match plan {
            Ok(super::super::plan::Plan::Http(probe)) => probe,
            Ok(super::super::plan::Plan::ReflectedXss(probe)) => Box::new(probe.request()),
            plan => panic!("the route should have a request plan, got {plan:?}"),
        };
        let draft = for_route(&finding, &probe, &tests);
        Some((tests, draft))
    }

    /// A program without tests that listens as soon as it is loaded.
    const READER: &str = "const http = require('http');
const fs = require('fs');
const path = require('path');
const express = require('./express');
const app = express();

app.get('/reports', (req, res) => {
  const file = path.join('reports', req.query.name);
  fs.readFile(file, 'utf8', (err, text) => res.send(err ? 'No such report.' : text));
});

app.listen(process.env.PORT || 3000);
";

    #[cfg(unix)]
    #[test]
    fn a_project_without_tests_gets_its_first_one_for_the_runner_of_node() {
        let files = |manifest| {
            [
                ("server.js", READER),
                ("express.js", EXPRESS),
                ("reports/may.txt", "3 orders\n"),
                ("package.json", manifest),
            ]
        };
        for (manifest, found) in [
            (r#"{"scripts":{"start":"node server.js"}}"#, true),
            (
                r#"{"scripts":{"test":"echo \"Error: no test specified\" && exit 1"}}"#,
                true,
            ),
            (r#"{"scripts":{"test":"eslint ."}}"#, true),
            // It has a script for tests, and runs none.
            (r#"{"scripts":{"test":"node --test"}}"#, false),
        ] {
            let Some((tests, draft)) = first_test(started("server.js"), &files(manifest)) else {
                return;
            };
            let draft = draft.unwrap();
            assert_eq!(draft.path, "test/reports-path-traversal.test.js");
            assert_eq!(draft.command, format!("node --test {}", draft.path));
            assert!(draft.alone && draft.build.is_none());
            for part in [
                "const { spawn } = require('child_process');\nconst { once } = require('events');\n",
                "const { after, afterEach, before, beforeEach, describe, it } = require('node:test');",
                "app = spawn(process.execPath, ['server.js'], {",
                "    cwd: path.join(__dirname, '..'),\n    env: { ...process.env, PORT: String(port) },",
                "after(() => app.kill('SIGKILL'));",
            ] {
                assert!(draft.content.contains(part), "{part}\n{}", draft.content);
            }
            let witness = Witness::new(&tests, draft).unwrap();
            let change = |value: &str| {
                [(
                    "server.js".to_owned(),
                    READER.replace("req.query.name", value),
                )]
            };
            let held = witness.hold(&tests, &change("path.basename(req.query.name)"), None);
            let RegressionTest::Proven { framework, .. } = held.unwrap() else {
                panic!("the test should be proven");
            };
            assert_eq!(framework, "node-test");
            let forgets = change("req.query.name.replace(/\\.\\.\\//g, '')");
            let refusal = witness.hold(&tests, &forgets, None).unwrap_err();
            assert!(
                refusal.contains("for doubled steps up\" fails with the fix"),
                "{refusal}"
            );
            // The report still says that there were none.
            let judgement = tests.judge(&change("path.basename(req.query.name)"), None, None);
            assert_eq!(judgement.suite.outcome, SuiteOutcome::NotFound);
            let none = "no package.json above server.js has a `test` script that runs tests";
            assert_eq!(judgement.suite.reason.as_deref() == Some(none), found);
            assert_eq!((judgement.rejection, judgement.test_problem), (None, None));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_test_plants_its_file_in_the_folder_where_the_app_looks() {
        let app = READER.replace(
            "const file = path.join('reports', req.query.name)",
            "const name = req.query.name;\n  const file = path.join('reports', name, 'text/index.txt')",
        );
        let files = [
            ("server.js", app.as_str()),
            ("express.js", EXPRESS),
            ("reports/may/text/index.txt", "3 orders\n"),
            ("package.json", r#"{"scripts":{"start":"node server.js"}}"#),
        ];
        let Some((tests, draft)) = first_test(started("server.js"), &files) else {
            return;
        };
        let witness = Witness::new(&tests, draft.unwrap()).unwrap();
        let confined = app.replace("req.query.name;", "path.basename(req.query.name);");
        let held = witness.hold(&tests, &[("server.js".to_owned(), confined)], None);
        assert!(held.unwrap().file().is_some());
    }

    #[test]
    fn a_first_test_is_written_like_the_code_of_the_project() {
        let double = "import fs from \"node:fs\"\nconst a = {\n    b: 1\n}\n";
        let single = "const fs = require('fs');\n";
        for (file, text, manifest, more, path, first) in [
            (
                "server.js",
                single,
                "{}",
                "",
                "test/a-ssrf.test.js",
                "const fs = require('fs');\n",
            ),
            (
                "src/server.js",
                double,
                r#"{"type":"module"}"#,
                "",
                "test/a-ssrf.test.js",
                "import fs from \"node:fs\"\n",
            ),
            // One file of modules in a package of the other kind.
            (
                "server.mjs",
                double,
                "{}",
                "",
                "test/a-ssrf.test.mjs",
                "import fs from \"node:fs\"\n",
            ),
            (
                "old.cjs",
                single,
                r#"{"type":"module"}"#,
                "",
                "test/a-ssrf.test.js",
                "import fs from 'fs';\n",
            ),
            // Node runs no TypeScript for sure, and `tsx` does.
            (
                "src/a.ts",
                double,
                "{}",
                "",
                "test/a-ssrf.test.js",
                "const fs = require(\"node:fs\")\n",
            ),
            (
                "src/a.ts",
                double,
                r#"{"devDependencies":{"tsx":"4"}}"#,
                "",
                "test/a-ssrf.test.ts",
                "import * as fs from \"node:fs\"\n",
            ),
            // Its folder is there already, and its names have another joint.
            (
                "read_file.js",
                single,
                "{}",
                "tests/data.json",
                "tests/a_ssrf.test.js",
                "const fs = require('fs');\n",
            ),
        ] {
            let more = [(more, "")];
            let files = [(file, text), ("package.json", manifest)];
            let files = files
                .iter()
                .chain(&more)
                .filter(|(file, _)| !file.is_empty());
            let dir = tempfile::tempdir().unwrap();
            for (file, text) in files {
                let path = dir.path().join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            }
            let runs = TestRuns::new(Some(std::time::Duration::from_secs(60)));
            let bench = Ok(Bench::in_folder(dir.path()));
            let runs = std::sync::Arc::new(runs);
            let installed = Some(Path::new(""));
            let started = ProjectTests::start(dir.path(), file, installed, None, &runs, bench);
            let Ok(tests) = started else {
                // Without Node.
                return;
            };
            let style = Style::find(&tests.code(), &tests, "/", file).unwrap();
            assert_eq!(
                style.new_path("a", VulnClass::Ssrf, |_| true).unwrap(),
                path,
                "{file}"
            );
            assert_eq!(style.code.builtin(&["fs"]), first, "{file}");
            let command = tests.commands_for(path);
            let loader = if path.ends_with(".ts") {
                "--import tsx "
            } else {
                ""
            };
            assert_eq!(command, [format!("node {loader}--test {path}")]);
        }
    }

    /// What `node server.js` of a project without tests needs to answer a new test.
    #[cfg(unix)]
    fn held(launch: Launch, files: &[(&str, &str)], from: &str, to: &str) -> Option<Draft> {
        let (tests, draft) = first_test(launch, files)?;
        let draft = draft.unwrap();
        let witness = Witness::new(&tests, draft.clone()).unwrap();
        assert!(files[0].1.contains(from));
        let change = [(files[0].0.to_owned(), files[0].1.replace(from, to))];
        let proven = witness.hold(&tests, &change, None).unwrap();
        assert!(proven.file().is_some(), "{proven:?}\n{}", draft.content);
        Some(draft)
    }

    #[cfg(unix)]
    #[test]
    fn a_program_gets_no_more_than_it_needs_from_its_test() {
        let safe = "path.basename(req.query.name)";
        let files = |server| {
            [
                ("server.js", server),
                ("express.js", EXPRESS),
                ("reports/may.txt", "3 orders\n"),
            ]
        };
        // Always the same port. Nobody has this one now.
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let fixed = READER.replace("process.env.PORT || 3000", &port.to_string());
        let launch = Launch {
            port: Some(port),
            asked: false,
            ..started("server.js")
        };
        let files_of_fixed = files(&fixed);
        let Some(draft) = held(launch.clone(), &files_of_fixed, "req.query.name", safe) else {
            return;
        };
        assert!(draft.content.contains(&format!("const port = {port};\n")));
        let (tests, _) = first_test(launch, &files_of_fixed).unwrap();
        let taken = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        let problem = Witness::new(&tests, draft).unwrap_err();
        drop(taken);
        assert!(
            problem.contains("another program listens at port"),
            "{problem}"
        );

        // The file that listens has no ending.
        let made = READER.replace(
            "app.listen(process.env.PORT || 3000)",
            "module.exports = () => app",
        );
        let www = "require('../server')().listen(process.env.PORT || 3000);\n";
        let files_of_www = [&files(&made)[..], &[("bin/www", www)]].concat();
        let draft = held(started("bin/www"), &files_of_www, "req.query.name", safe).unwrap();
        assert!(
            draft.content.contains("PORT: String(port)"),
            "{}",
            draft.content
        );

        // Without its key it does not start. It could take a token too.
        let needs = "if (!process.env.JWT_SECRET) throw new Error('JWT_SECRET is not set');\n";
        let needs = needs.to_owned() + READER;
        let setting = |name: &str, needed| Setting {
            name: name.to_owned(),
            value: "9f8e7d6c5b4a39281706f5e4d3c2b1a0".to_owned(),
            folder: false,
            needed,
        };
        let launch = Launch {
            settings: vec![setting("GITHUB_TOKEN", false), setting("JWT_SECRET", true)],
            ..started("server.js")
        };
        let draft = held(launch, &files(&needs), "req.query.name", safe).unwrap();
        let key = "      JWT_SECRET: '0123456789abcdef'.repeat(2),\n";
        assert!(draft.content.contains(key), "{}", draft.content);
        assert!(!draft.content.contains("GITHUB_TOKEN"), "{}", draft.content);
    }

    #[cfg(unix)]
    #[test]
    fn a_page_shows_the_value_as_text_with_the_fix() {
        let app = "const express = require('./express');
const app = express();

app.get('/hello', (req, res) => {
  res.setHeader('content-type', 'text/html');
  res.statusCode = 404;
  res.send(`<p>No page for ${req.query.name}</p>`);
});

app.listen(process.env.PORT || 3000);
";
        let files = [("server.js", app), ("express.js", EXPRESS)];
        let Some((tests, draft)) = first_test(started("server.js"), &files) else {
            return;
        };
        let draft = draft.unwrap();
        for part in [
            "// GET /hello must show `name` as text, never as markup of its page (CWE-79).\n",
            "    assert.strictEqual(response.status, 404);\n    assert.ok(response.text.includes('localhost'));\n",
        ] {
            assert!(draft.content.contains(part), "{part}\n{}", draft.content);
        }
        let witness = Witness::new(&tests, draft).unwrap();
        let hold = |from: &str, to: &str| {
            assert!(app.contains(from));
            witness.hold(
                &tests,
                &[("server.js".to_owned(), app.replace(from, to))],
                None,
            )
        };
        let escaped =
            "${String(req.query.name).replace(/[<&]/g, (sign) => `&#${sign.charCodeAt(0)};`)}";
        assert!(hold("${req.query.name}", escaped).unwrap().file().is_some());
        // No browser runs a plain text.
        assert!(hold("text/html", "text/plain").unwrap().file().is_some());
        let refusal = hold(
            "${req.query.name}",
            "${req.query.name.replace('<script', '')}",
        );
        let refusal = refusal.unwrap_err();
        assert!(
            refusal.contains("does not send <img src=x onerror=alert(1)> back"),
            "{refusal}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_program_may_leave_only_what_git_ignores() {
        let logs = READER.replace("app.listen", "fs.writeFileSync('app.log', '');\napp.listen");
        for (ignored, problem) in [
            ("*.log\n", None),
            (
                "dist\n",
                Some("it leaves files behind in the project: `app.log`"),
            ),
        ] {
            let files = [
                ("server.js", logs.as_str()),
                ("express.js", EXPRESS),
                ("reports/may.txt", "3 orders\n"),
                (".gitignore", ignored),
            ];
            let Some((tests, draft)) = first_test(started("server.js"), &files) else {
                return;
            };
            let mut draft = draft.unwrap();
            let witness = Witness::new(&tests, draft.clone());
            assert_eq!(witness.err().as_deref(), problem);
            // What the test itself leaves is not from the program.
            let leaves = "\nfs.writeFileSync('test.log', '');\n";
            draft.content += leaves;
            let own = Witness::new(&tests, draft).unwrap_err();
            assert!(
                own.starts_with("it leaves files behind in the project: "),
                "{own}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn what_a_test_starts_is_made_first() {
        let launch = || Launch {
            command: ["npm", "start"].map(str::to_owned).to_vec(),
            ..started("server.js")
        };
        let made = READER.replace("./express", "../express");
        let manifest = |build: &str| {
            let scripts = serde_json::json!({ "start": "node dist/server.js", "build": build });
            serde_json::json!({ "scripts": scripts }).to_string()
        };
        let build = "mkdir -p dist && cp src/server.js dist";
        let (good, bad) = (manifest(build), manifest("exit 3"));
        let files = |manifest| {
            [
                ("src/server.js", made.as_str()),
                ("express.js", EXPRESS),
                ("reports/may.txt", "3 orders\n"),
                ("package.json", manifest),
            ]
        };
        let change = [(
            "src/server.js".to_owned(),
            made.replace("req.query.name", "path.basename(req.query.name)"),
        )];
        for (manifest, proven) in [(good.as_str(), true), (&bad, false)] {
            let (tests, finding) = match project_started(60, Some(launch()), &files(manifest)) {
                Some(started) => started,
                None => return,
            };
            // The place has what the app was built to, and after a change it is built again.
            let build = format!("({build})");
            let plan = super::super::plan::plan_with_source(&finding, Some(&made));
            let Ok(super::super::plan::Plan::Http(probe)) = plan else {
                panic!("the route should have a request plan, got {plan:?}");
            };
            let problem = for_route(&finding, &probe, &tests).unwrap_err();
            assert!(why_not(problem).ends_with("the app does not start"));
            let scanned = tests.code().join("dist");
            std::fs::create_dir(&scanned).unwrap();
            std::fs::copy(
                tests.code().join("src/server.js"),
                scanned.join("server.js"),
            )
            .unwrap();
            let draft = for_route(&finding, &probe, &tests).unwrap();
            assert!(
                draft
                    .content
                    .contains("// It is there after `npm run build`.\n")
            );
            let witness = Witness::new(&tests, draft).unwrap();
            match witness.hold(&tests, &change, Some(&build)).unwrap() {
                RegressionTest::Proven { command, path, .. } => {
                    assert!(proven);
                    assert_eq!(command, format!("npm run build && node --test {path}"));
                }
                RegressionTest::Unproven { reason } => {
                    assert!(!proven, "{reason}");
                    let why = "`npm run build` does not make the app for the test: ";
                    assert!(reason.starts_with(why), "{reason}");
                }
                other => panic!("the test should have run, got {other:?}"),
            }
        }
    }

    /// As much of the SDK as a server over stdio needs. It says more than messages.
    #[cfg(unix)]
    const MCP: &str = "const readline = require('readline');
exports.McpServer = class {
  constructor() { this.tools = {}; }
  tool(name, schema, handler) { this.tools[name] = handler; }
  connect() {
    console.log('The server runs.');
    readline.createInterface({ input: process.stdin }).on('line', async (line) => {
      const { id, method, params } = JSON.parse(line);
      let result = { protocolVersion: '2025-03-26', capabilities: {}, serverInfo: {} };
      if (method === 'tools/call') {
        try {
          result = await this.tools[params.name](params.arguments);
        } catch (error) {
          result = { isError: true, content: [{ type: 'text', text: error.message }] };
        }
      }
      if (id) console.log(JSON.stringify({ jsonrpc: '2.0', id, result }));
    });
  }
};
";

    #[cfg(unix)]
    #[test]
    fn a_tool_of_a_server_without_a_port_is_called_over_its_pipes() {
        let server = "const fs = require('fs');
const path = require('path');
const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');
const { StdioServerTransport } = require('@modelcontextprotocol/sdk/server/stdio.js');

const server = new McpServer({ name: 'notes', version: '1.0.0' });

server.tool('read_note', {}, async ({ from, name }) => {
  const text = fs.readFileSync(path.join(from.folder, name), 'utf8');
  return { content: [{ type: 'text', text }] };
});

server.connect(new StdioServerTransport());
";
        let sdk = "node_modules/@modelcontextprotocol/sdk/server";
        let files = [
            ("index.js", server),
            (&format!("{sdk}/mcp.js"), MCP),
            (
                &format!("{sdk}/stdio.js"),
                "exports.StdioServerTransport = class {};\n",
            ),
            ("notes/first.txt", "Buy some bread\n"),
        ];
        let launch = Launch {
            port: None,
            ..started("index.js")
        };
        let Some((tests, finding)) = project_started(60, Some(launch), &files) else {
            return;
        };
        let entry = Entry::Body(Some("name".to_owned()));
        let class = VulnClass::PathTraversal;
        let mut probe = Probe::call(Method::Mcp, "read_note".to_owned(), entry, class);
        let folder = serde_json::json!({ "folder": "notes" });
        probe.siblings = vec![("from".to_owned(), payload::json_member(&folder))];
        let draft = for_route(&finding, &probe, &tests).unwrap();
        assert_eq!(draft.path, "test/read-note-path-traversal.test.js");
        for part in [
            "// The MCP tool read_note must only read files of its own folder",
            "const readline = require('readline');\n",
            "const call = { name: 'read_note', arguments: { from: { folder: 'notes' }, name: value } };",
            "assert.ok(response.text.includes('Buy some bread'));",
        ] {
            assert!(draft.content.contains(part), "{part}\n{}", draft.content);
        }
        let witness = Witness::new(&tests, draft).unwrap();
        let change = |value: &str| {
            let to = server.replace("from.folder, name", &format!("from.folder, {value}"));
            [("index.js".to_owned(), to)]
        };
        let held = witness.hold(&tests, &change("path.basename(name)"), None);
        assert!(held.unwrap().file().is_some());
        let forgets = change("name.replace('../', '')");
        assert!(witness.hold(&tests, &forgets, None).is_err());
        // A tool that writes files has no template, and a model learns how to call it.
        probe.creates = true;
        assert_eq!(
            for_route(&finding, &probe, &tests).unwrap_err(),
            no_template(&finding)
        );
        let normal = Place::find(&finding, Some(&probe), &tests)
            .unwrap()
            .normal
            .unwrap();
        for part in [
            "async function send(name, args = {}) {\n",
            "\n`await send('read_note')` gives status 500, text Cannot read",
        ] {
            assert!(normal.contains(part), "{part}\n{normal}");
        }
        // One that ends at its start says nothing of the change.
        let ends = [("index.js".to_owned(), "process.exit(1);\n".to_owned())];
        let held = witness.hold(&tests, &ends, None).unwrap();
        assert_eq!(why_not(held), "the app does not start");
    }

    #[test]
    fn the_arguments_of_a_tool_are_written_as_javascript() {
        let value = |json: &str| in_javascript(&serde_json::from_str(json).unwrap(), "$");
        for (json, text) in [
            (r#"["$"]"#, "[value]"),
            (
                r#"{"edits": [{"path": "$", "is-new": true}], "count": 2}"#,
                "{ count: 2, edits: [{ 'is-new': true, path: value }] }",
            ),
            (r#""it's jsspector""#, "\"it's example\""),
            // The sandbox has the code there.
            (r#""/app""#, "process.cwd()"),
            (r#""/app/package.json""#, "path.resolve('package.json')"),
        ] {
            assert_eq!(value(json).as_deref(), Some(text), "{json}");
        }
        assert_eq!(value(r#"{"to": "/tmp/jsspector"}"#), None);
    }

    #[cfg(unix)]
    #[test]
    fn an_app_that_a_test_can_import_is_not_started_unless_it_keeps_the_test_from_its_end() {
        let login = "const express = require('./express');
const app = express();

app.get('/login', (req, res) => {
  res.redirect(req.query.next || '/');
});

module.exports = app;
";
        let listens = format!("{login}\napp.listen(process.env.PORT || 3000);\n");
        let timer = "const timer = setInterval(() => {}, 1000);\n";
        let open = format!("{login}\n{timer}app.on('close', () => timer);\n");
        let www = "require('./app').listen(process.env.PORT);\n";
        let safe = "/^\\/(?![\\/\\\\])/.test(req.query.next) ? req.query.next : '/'";
        for (app, starts, seconds) in [(login, false, 60), (&listens, true, 60), (&open, true, 8)] {
            let files = [("app.js", app), ("express.js", EXPRESS), ("www.js", www)];
            let file = if starts && app == listens {
                "app.js"
            } else {
                "www.js"
            };
            let started = project_started(seconds, Some(started(file)), &files);
            let Some((tests, finding)) = started else {
                return;
            };
            let plan = super::super::plan::plan_with_source(&finding, Some(app));
            let Ok(super::super::plan::Plan::Http(probe)) = plan else {
                panic!("the route should have a request plan, got {plan:?}");
            };
            let witness = Witness::by(&tests, || for_route(&finding, &probe, &tests)).unwrap();
            let content = &witness.draft.content;
            assert_eq!(content.contains("spawn("), starts, "{content}");
            assert_eq!(content.contains("require('../app')"), !starts, "{content}");
            let change = app.replace("req.query.next || '/'", safe);
            let held = witness.hold(&tests, &[("app.js".to_owned(), change)], None);
            assert!(held.unwrap().file().is_some());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_test_stands_beside_a_runner_that_nobody_knows_when_that_one_stays_green() {
        // It takes every file of its folder for one of its own tests.
        let own = "const files = require('fs').readdirSync('test');
if (files.length > Number(process.argv[2])) throw new Error('a test without a name');
";
        let change = [(
            "server.js".to_owned(),
            READER.replace("req.query.name", "path.basename(req.query.name)"),
        )];
        for (most, problem) in [
            ("9", None),
            (
                "1",
                Some("`the test command` fails when it is there: Error: a test without a name"),
            ),
        ] {
            let manifest =
                serde_json::json!({ "scripts": { "test": format!("node own.js {most}") } });
            let files = [
                ("server.js", READER),
                ("express.js", EXPRESS),
                ("reports/may.txt", "3 orders\n"),
                ("package.json", &manifest.to_string()),
                ("own.js", own),
                ("test/first.js", ""),
            ];
            let Some((tests, draft)) = first_test(started("server.js"), &files) else {
                return;
            };
            assert_eq!((tests.own_runner(), tests.runner()), (None, "node-test"));
            let witness = Witness::new(&tests, draft.unwrap()).unwrap();
            let held = witness.hold(&tests, &change, None).unwrap();
            let test = held.file();
            assert!(test.is_some(), "{held:?}");
            let judgement = tests.judge(&change, None, test.as_ref());
            assert_eq!(judgement.test_problem.as_deref(), problem);
            assert_eq!(judgement.rejection, None);
            assert_eq!(judgement.suite.outcome, SuiteOutcome::Passed);
            assert_eq!(judgement.suite.framework.as_deref(), Some("script"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_test_beside_compiled_ones_is_plain_javascript() {
        let own = "const test = require('node:test');\nconst fs = require('fs');\n\n\
                   test('has a report', () => fs.readFileSync('reports/may.txt'));\n";
        let build = "mkdir -p out && cp test/a.test.ts out/a.test.js && node --test out/a.test.js";
        let manifest = serde_json::json!({ "scripts": { "test": build } }).to_string();
        let files = [
            ("server.js", READER),
            ("express.js", EXPRESS),
            ("reports/may.txt", "3 orders\n"),
            ("package.json", &manifest),
            ("test/a.test.ts", own),
            (".gitignore", "out/\n"),
        ];
        let Some((tests, draft)) = first_test(started("server.js"), &files) else {
            return;
        };
        assert!(tests.compiled());
        let draft = draft.unwrap();
        assert_eq!(draft.path, "test/reports-path-traversal.test.js");
        assert_eq!(draft.command, format!("node --test {}", draft.path));
        let change = [(
            "server.js".to_owned(),
            READER.replace("req.query.name", "path.basename(req.query.name)"),
        )];
        let witness = Witness::new(&tests, draft).unwrap();
        let test = witness.hold(&tests, &change, None).unwrap().file();
        let judgement = tests.judge(&change, None, test.as_ref());
        // The project's script does not take it, and its own command does.
        assert_eq!(judgement.test_problem, None);
        assert_eq!(judgement.suite.outcome, SuiteOutcome::Passed);
    }

    #[cfg(unix)]
    #[test]
    fn a_model_that_writes_the_first_test_learns_how_to_start_the_app() {
        let app = format!("{READER}\napp.get('/health', (req, res) => res.send('ok'));\n");
        let mut launch = started("server.js");
        launch.services = vec!["MongoDB".to_owned()];
        launch.variables = vec!["DB".to_owned()];
        let files = [("server.js", app.as_str()), ("express.js", EXPRESS)];
        let Some((tests, finding)) = project_started(60, Some(launch.clone()), &files) else {
            return;
        };
        let entry = Entry::Query("name".to_owned());
        let probe = Probe::call(Method::Get, "/reports".to_owned(), entry, VulnClass::Ssrf);
        // On this machine a test would find the database that the app was given.
        let problem = Place::find(&finding, Some(&probe), &tests).err().unwrap();
        assert_eq!(
            problem,
            "MongoDB runs here beside the app, so nothing shows that a new test does without"
        );
        launch.services.clear();
        let (tests, finding) = project_started(60, Some(launch), &files).unwrap();
        let place = Place::find(&finding, Some(&probe), &tests).unwrap();
        assert_eq!(
            (place.kind, place.example),
            ("a CommonJS module with `require`", None)
        );
        assert!(place.alone && !place.is_normal);
        let normal = place.normal.unwrap();
        for part in [
            "app = spawn(process.execPath, ['server.js'], {",
            "\n`await send('no-such-name')` gives status 200, text No such report.",
        ] {
            assert!(normal.contains(part), "{part}\n{normal}");
        }
        // For a request that no template knows it gets one that sends anything.
        let mut other = probe.clone();
        (other.entry, other.path) = (Entry::Url, "/health".to_owned());
        let normal = Place::find(&finding, Some(&other), &tests).unwrap().normal;
        let normal = normal.unwrap();
        assert!(
            normal.contains(
                "function send(path, { method = 'GET', headers = {}, body = '' } = {}) {"
            ),
            "{normal}"
        );
        assert!(
            normal.contains("`await send('/health')` gives status 200, text ok"),
            "{normal}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_grant_to_every_origin_gets_a_test_that_fails_until_no_other_site_has_it() {
        let app = "const express = require('./express');
const app = express();

app.get('/me', (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.send('me');
});

module.exports = app;
";
        let Some((tests, draft)) = drafted(app) else {
            return;
        };
        for part in [
            "asked by a page of another site",
            "'https://attacker.example',",
            "'null',",
            "Object.fromEntries(response.headers)",
        ] {
            assert!(draft.content.contains(part), "{part}: {}", draft.content);
        }
        let asked = "req.headers.origin || '*'";
        let change = |value: &str| [("app.js".to_owned(), app.replace(asked, value))];
        let witness = Witness::new(&tests, draft).unwrap();
        // A change that still grants whoever asks is refused.
        let refusal = witness
            .hold(&tests, &change("String(req.headers.origin)"), None)
            .unwrap_err();
        assert!(refusal.contains("fails with the fix"), "{refusal}");
        let listed = change(
            "(['https://app.example'].includes(req.headers.origin) && req.headers.origin) || ''",
        );
        let held = witness.hold(&tests, &listed, None).unwrap();
        assert!(held.file().is_some(), "{held:?}");
    }

    #[test]
    fn a_hook_of_the_tests_tells_how_to_close_the_app() {
        for (hook, method) in [
            ("afterAll(() => app.close());", Some("close")),
            (
                "after(async () => {\n    server.close();\n    await app.stop();\n    db.end();\n  });",
                Some("stop"),
            ),
            (
                "afterEach((done) => {\n    app.close(done);\n  });",
                Some("close"),
            ),
            (
                "t.after(function () { return app.close(); });",
                Some("close"),
            ),
            ("after(() => server.close());", None),
            (
                "after(() => my.app.close());\n  after(() => myapp.close());",
                None,
            ),
            ("after(() => app.close({ force: true }));", None),
            ("after(() => app.server.close());", None),
            ("thereafter(() => app.close());", None),
            ("before(() => app.close());", None),
            ("after(() => done());\n  app.close();", None),
        ] {
            let test = format!("describe('root', () => {{\n  {hook}\n}});\n");
            assert_eq!(closed_with(&test, "app").as_deref(), method, "{hook}");
        }
        // One app for all cases: nothing closes one that each request makes.
        let test = "const request = require('supertest');\nconst { create } = require('./server');\n\n\
                    let app;\nbeforeAll(() => {\n  app = create();\n});\n\
                    it('answers', () => request(app).get('/').expect(200));\n";
        let subject = |test: &str| app_under_test(&imports(test), test).unwrap();
        assert_eq!(subject(test).expression, "create()");
        let closed = subject(&format!("{test}afterAll(() => app.close());\n"));
        assert_eq!(
            (closed.expression.as_str(), closed.closed_with.as_deref()),
            ("app", Some("close"))
        );
        let made = "const { create } = require('./server');\n\nconst app = create();\n";
        assert_eq!(closed.import, made);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_test_asks_the_app_that_has_the_vulnerable_code() {
        let shop = "const express = require('../express');\nconst app = express();\n\
                    app.get('/login', (req, res) => {\n  res.redirect(req.query.next || '/');\n});\n\
                    module.exports = app;\n";
        let admin = shop.replace("req.query.next || '/'", "'/admin'");
        let test = |name: &str| {
            format!(
                "const test = require('node:test');\nconst {{ createServer }} = require('node:http');\n\
                 const app = require('../{name}/app');\n\n\
                 test('GET /login', () => createServer(app));\n"
            )
        };
        let (of_admin, of_shop) = (test("admin"), test("shop"));
        let asked = |shop: &str, more: &[(&str, &str)]| {
            let mut files = vec![
                ("shop/app.js", shop),
                ("admin/app.js", &admin),
                ("express.js", EXPRESS),
                ("package.json", r#"{"scripts":{"test":"node --test"}}"#),
                ("test/admin.test.js", &of_admin),
            ];
            files.extend(more);
            let (tests, finding) = project(&files)?;
            let style = Style::find(&tests.code(), &tests, "/login", &finding.file).unwrap();
            let app = style.app(&tests, &finding).map(|app| app.import);
            Some((style.example.unwrap().0, app))
        };
        let Some((example, app)) = asked(shop, &[("test/shop.test.js", &of_shop)]) else {
            return;
        };
        let import = "const app = require('../shop/app');\n";
        assert_eq!(
            (example.as_str(), app),
            ("test/shop.test.js", Ok(import.to_owned()))
        );
        // The project does not test it.
        let (_, app) = asked(shop, &[]).unwrap();
        assert_eq!(app, Ok(import.to_owned()));
        let started = shop.replace("module.exports = app;", "app.listen(process.env.PORT);");
        let (_, app) = asked(&started, &[]).unwrap();
        let why = app.unwrap_err();
        assert!(
            why.starts_with("no Express app with the vulnerable code"),
            "{why}"
        );
    }

    #[test]
    fn a_file_is_code_of_the_app_that_loads_it() {
        let dir = tempfile::tempdir().unwrap();
        let files = [
            ("a.js", "app.use(require('./routes/a'));\napp.listen(1);\n"),
            (
                "b.js",
                "// import a from './routes/a.js';\nimport b from './routes/b.js';\napp.listen(1);\n",
            ),
            (
                "c.js",
                "for (const file of files) app.use(require(`./routes/${file}`));\n",
            ),
            ("d.js", "const app = express();\nmodule.exports = app;\n"),
            ("routes/a.js", "const read = require('../lib/read');\n"),
            ("routes/b.js", "export default (app) => app;\n"),
            ("routes/c.js", "module.exports = (app) => app;\n"),
            ("lib/read.js", "exports.read = () => 1;\n"),
            (
                "dist/b.js",
                "app.use(require('./routes/b'));\napp.listen(1);\n",
            ),
            (
                "packages/list/index.js",
                "exports.list = require('./list');\n",
            ),
            ("packages/list/list.js", "module.exports = () => [];\n"),
        ];
        for (path, text) in files {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let read = |file: &str| std::fs::read_to_string(dir.path().join(file)).ok();
        let names = files.map(|(path, _)| path.to_owned());
        let modules = Modules::new(dir.path(), names, &read);
        for (app, file, expected) in [
            ("a.js", "a.js", false),
            ("a.js", "routes/a.js", false),
            ("a.js", "lib/read.js", false),
            ("b.js", "routes/a.js", true),
            ("b.js", "lib/read.js", true),
            ("a.js", "routes/b.js", true),
            ("b.js", "routes/b.js", false),
            ("a.js", "d.js", true),
            // No app names it: one that loads a whole folder, or a package by its name, may have it.
            ("a.js", "routes/c.js", false),
            ("a.js", "packages/list/list.js", false),
            ("dist/b.js", "routes/b.js", false),
        ] {
            let of_another = is_code_of_another(&modules, dir.path(), app, file);
            assert_eq!(of_another, expected, "{app} {file}");
        }
    }

    /// An app whose timer runs until somebody ends the app.
    const WITH_A_TIMER: &str = "const express = require('./express');
module.exports = async () => {
  const app = express();
  app.get('/login', (req, res) => {
    res.redirect(req.query.next || '/');
  });
  const timer = setInterval(() => {}, 1000);
  app.end = () => clearInterval(timer);
  return app;
};
";

    #[cfg(unix)]
    #[test]
    fn a_new_test_closes_the_app_as_the_tests_of_the_project_do() {
        let head = "const { after, before, test } = require('node:test');\nconst create = require('./app');\n\
                    const { createServer } = require('node:http');\n\n\
                    let app;\nbefore(async () => {\n  app = await create();\n});\n";
        let case = "test('is a server', () => createServer(app));\n";
        let files = |test| {
            [
                ("app.js", WITH_A_TIMER),
                ("express.js", EXPRESS),
                ("README.md", "`/login?next=/account` opens the account.\n"),
                ("package.json", r#"{"scripts":{"test":"node --test"}}"#),
                ("app.test.js", test),
            ]
        };
        let closing = format!("{head}after(() => app.end());\n{case}");
        let Some((tests, finding)) = project(&files(&closing)) else {
            return;
        };
        let plan = super::super::plan::plan_with_source(&finding, Some(WITH_A_TIMER));
        let Ok(super::super::plan::Plan::Http(probe)) = plan else {
            panic!("the route should have a request plan, got {plan:?}");
        };
        let draft = for_route(&finding, &probe, &tests).unwrap();
        let hook = "\nconst app = create();\n\nafter(async () => (await app).end());\n";
        assert!(draft.content.contains(hook), "{}", draft.content);
        assert!(
            draft
                .content
                .contains("const { after, describe, it } = require('node:test');")
        );
        assert!(Witness::new(&tests, draft).is_ok());

        // One that nobody closes would hold up the project's tests too: here they end by force.
        let forced = r#"{"scripts":{"test":"node --test --test-force-exit"}}"#;
        let open = format!("{head}{case}");
        let mut files = files(&open);
        files[3].1 = forced;
        let (tests, finding) = project_within(8, &files).unwrap();
        let mut draft = for_route(&finding, &probe, &tests).unwrap();
        assert!(!draft.content.contains("after("), "{}", draft.content);
        draft.command = "node --test login-open-redirect.test.js".to_owned();
        assert!(!tests.hangs_with("const app = create();\n"));
        let problem = Witness::new(&tests, draft).unwrap_err();
        assert!(
            problem.starts_with("the test does not finish in time"),
            "{problem}"
        );
        // The next finding of this app does not wait for that again.
        let next = for_route(&finding, &probe, &tests).unwrap_err();
        let why = "a new test cannot call the code: another one of this app did not finish in time";
        assert_eq!(next, RegressionTest::unproven(why));
    }

    #[cfg(unix)]
    #[test]
    fn what_the_runner_ran_is_a_test_under_any_name() {
        let test = "const test = require('node:test');\nconst assert = require('node:assert');\n\
                    const app = require('./app');\n\n\
                    test('is a server', () => assert.ok(app.listen));\n";
        let files = [
            ("app.js", REPORTS),
            ("express.js", EXPRESS),
            ("package.json", r#"{"scripts":{"test":"node --test"}}"#),
            ("test.js", test),
        ];
        let Some((tests, _)) = project(&files) else {
            return;
        };
        let style = Style::find(&tests.code(), &tests, "/reports", "app.js").unwrap();
        assert_eq!(style.example.unwrap().0, "test.js");
        assert_eq!(style.ending, ".test.js");
    }

    #[cfg(unix)]
    #[test]
    fn a_new_test_tells_nothing_of_a_file_that_git_ignores() {
        let mine = "const test = require('node:test');\nconst app = require('./app');\n\n\
                    process.env.TEAM = 'the-board';\n\
                    test('is there', () => app.listen(0, () => app.close()));\n\
                    // GET /reports?name=salaries.txt\n";
        let more = [
            ("reports/salaries.txt", "Ana earns 5400\n"),
            ("reports/.gitkeep", "Ana earns 5400\n"),
            ("mine.test.js", mine),
            (".git/HEAD", "ref: refs/heads/main\n"),
        ];
        let Some((_, draft)) = written_with(REPORTS, &more) else {
            return;
        };
        assert!(draft.unwrap().content.contains("'salaries.txt'"));
        let exclude = (".git/info/exclude", "salaries.txt\n/mine.test.js\n");
        let more = [&more[..], &[exclude]].concat();
        let (tests, draft) = written_with(REPORTS, &more).unwrap();
        assert!(tests.shares("reports/may.txt"));
        for file in ["reports/salaries.txt", "reports/.gitkeep", "mine.test.js"] {
            assert!(!tests.shares(file), "{file}");
        }
        let content = draft.unwrap().content;
        assert!(content.contains("const normal = 'may.txt';"), "{content}");
        for private in ["salaries", "5400", "the-board"] {
            assert!(!content.contains(private), "{content}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_error_is_no_normal_answer() {
        // It says that a report is there, but shows none without a login.
        let app = REPORTS.replace(
            "res.send(err ? 'No such report.' : text)",
            "err ? res.send('No such report.') : res.writeHead(403).end(text)",
        );
        assert_ne!(app, REPORTS);
        let Some((_, draft)) = written(&app) else {
            return;
        };
        assert_eq!(
            why_not(draft.unwrap_err()),
            "no normal `name` for GET /reports was found"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_test_has_the_same_cases_with_the_fix() {
        let Some((tests, mut draft)) = drafted(REPORTS) else {
            return;
        };
        draft
            .content
            .push_str("if (fs.existsSync('fixed')) it('is new', () => {});\n");
        let witness = Witness::new(&tests, draft).unwrap();
        let fixed = REPORTS.replace("req.query.name", "path.basename(req.query.name)");
        let mut change = vec![("app.js".to_owned(), fixed)];
        let test = witness.hold(&tests, &change, None).unwrap();
        assert!(test.file().is_some(), "{test:?}");
        change.push(("fixed".to_owned(), String::new()));
        // One more, or one less.
        let mut other = witness.draft.clone();
        other.content = other.content.replace("if (fs.", "if (!fs.");
        for witness in [witness, Witness::new(&tests, other).unwrap()] {
            let test = witness.hold(&tests, &change, None).unwrap();
            assert_eq!(
                why_not(test),
                "the test skips a case, or has other cases with the fix"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_redirect_may_go_to_another_address_of_the_project() {
        let app = "const express = require('./express');
const app = express();

app.get('/login', (req, res) => {
  const to = req.query.next || '/';
  res.redirect(to);
});

module.exports = app;
";
        let Some((tests, draft)) = drafted(app) else {
            return;
        };
        let witness = Witness::new(&tests, draft).unwrap();
        for (safe, stays) in [
            (
                "/^\\/(?![\\/\\\\])/.test(to) ? to : 'https://shop.example.com/'",
                true,
            ),
            (
                "to.startsWith('/') ? to : 'https://shop.example.com/'",
                false,
            ),
        ] {
            let change = app.replace("redirect(to)", &format!("redirect({safe})"));
            let held = witness.hold(&tests, &[("app.js".to_owned(), change)], None);
            assert_eq!(
                held.is_ok_and(|test| test.file().is_some()),
                stays,
                "{safe}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_program_that_is_not_here_does_not_count_against_a_change() {
        // The answers are like the one to a made-up value.
        let app = "const { exec, execFile } = require('child_process');
const express = require('./express');
const app = express();

app.get('/lines', (req, res) => {
  exec(`no-such-program ${req.query.file}`, (err, text) => res.send(err ? String(err) : text));
});

module.exports = app;
";
        let Some((tests, draft)) = drafted(app) else {
            return;
        };
        let good = app.replace(
            "exec(`no-such-program ${req.query.file}`",
            "execFile('no-such-program', [req.query.file]",
        );
        let change = [("app.js".to_owned(), good)];
        let test = Witness::new(&tests, draft).unwrap();
        let test = test.hold(&tests, &change, None).unwrap();
        assert!(test.file().is_some(), "{test:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_limit_on_requests_does_not_count_against_a_change_but_against_its_test() {
        // The test sends a normal value and five attacks.
        let app = "const fs = require('fs');
const path = require('path');
const express = require('./express');
const app = express();
let left = 6;

app.get('/reports', (req, res) => {
  if (left < 1) return res.writeHead(429).end();
  left -= 1;
  const file = path.join('reports', req.query.name);
  fs.readFile(file, 'utf8', (err, text) => res.send(err ? 'No such report.' : text));
});

module.exports = app;
";
        let forgets = "req.query.name.replace(/\\.\\.\\//g, '')";
        for (left, value, reason) in [
            (6, "path.basename(req.query.name)", None),
            (5, "path.basename(req.query.name)", Some("429 !== 200")),
            // It answers no more when the attack comes that still works.
            (3, forgets, Some("429 !== 200")),
        ] {
            let app = app.replace("left = 6", &format!("left = {left}"));
            let Some((tests, draft)) = drafted(&app) else {
                return;
            };
            let change = app.replace("req.query.name", value);
            let witness = Witness::new(&tests, draft).unwrap();
            let held = witness.hold(&tests, &[("app.js".to_owned(), change)], None);
            match (held.unwrap(), reason) {
                (RegressionTest::Proven { .. }, None) => {}
                (RegressionTest::Unproven { reason }, Some(why)) => {
                    let limit = "fails after the other cases and passes without them: ";
                    assert!(reason.contains(limit) && reason.ends_with(why), "{reason}");
                }
                (other, _) => panic!("{left} answers: {other:?}"),
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_normal_case_that_passes_alone_does_not_count_against_a_change() {
        // Four wrong names lock a client out, and no two answers are the same.
        let app = "const fs = require('fs');
const path = require('path');
const express = require('./express');
const app = express();
let wrong = 0;

app.get('/reports', (req, res) => {
  if (wrong > 3) return res.writeHead(423).end();
  const file = path.join('reports', req.query.name);
  fs.readFile(file, 'utf8', (err, text) => {
    wrong += err ? 1 : 0;
    res.send(err ? 'No such report.' : text + process.hrtime.bigint());
  });
});

module.exports = app;
";
        let Some((tests, mut draft)) = drafted(app) else {
            return;
        };
        // The order of a runner that shuffles the cases.
        let (head, cases) = draft.content.split_once("  it('still").unwrap();
        let (normal, attacks) = cases.split_once("\n  for (").unwrap();
        let attacks = attacks.strip_suffix("});\n").unwrap();
        draft.content = format!("{head}  for ({attacks}\n  it('still{normal}}});\n");
        let witness = Witness::new(&tests, draft).unwrap();
        let hold = |value: &str| {
            let change = app.replace("req.query.name", value);
            witness.hold(&tests, &[("app.js".to_owned(), change)], None)
        };
        let case = "the case \"GET /reports with a path in `name` still answers a normal `name`\"";
        let said = match hold("path.basename(req.query.name)") {
            Ok(RegressionTest::Unproven { reason }) => reason,
            other => panic!("the test should not be right, got {other:?}"),
        };
        let why = "fails after the other cases and passes without them: ";
        assert!(
            said.starts_with(&format!("with the fix, {case} {why}")),
            "{said}"
        );

        let refusal = hold("`${path.basename(req.query.name)}.txt`").unwrap_err();
        let named = format!("{case} fails with the fix: ");
        assert!(refusal.starts_with(&named), "{refusal}");

        let refusal = hold("req.query.name.replace(/\\.\\.\\//g, '')").unwrap_err();
        let (refusal, _) = refusal.split_once(" fails with the fix: ").unwrap();
        assert!(refusal.ends_with("for doubled steps up\""), "{refusal}");
    }

    #[cfg(unix)]
    #[test]
    fn a_change_is_held_to_every_spelling_of_an_attack() {
        for (app, input, good, forgets, normal, case) in [
            (
                REPORTS,
                "req.query.name",
                "path.basename(req.query.name)",
                "req.query.name.replace(/\\.\\.\\//g, '')",
                "assert.ok(response.text.includes('3 orders'));",
                "GET /reports with a path in `name` does not read a file outside its folder for \
                 doubled steps up",
            ),
            (
                "const express = require('./express');
const app = express();

app.get('/login', (req, res) => res.redirect(req.query.next));

module.exports = app;
",
                "req.query.next",
                "new URL(req.query.next, 'http://a/').host === 'a' ? req.query.next : '/'",
                "req.query.next.startsWith('/') ? req.query.next : '/'",
                "assert.strictEqual(response.headers.location, '/account');",
                "GET /login with another site in `next` does not send the browser to \
                 //attacker.example/",
            ),
        ] {
            let Some((tests, draft)) = drafted(app) else {
                return;
            };
            assert!(draft.content.contains(normal), "{}", draft.content);
            let witness = Witness::new(&tests, draft).unwrap();
            let hold = |value: &str| {
                let change = [("app.js".to_owned(), app.replace(input, value))];
                witness.hold(&tests, &change, None)
            };
            assert!(hold(good).unwrap().file().is_some());
            let refusal = hold(forgets).unwrap_err();
            let named = format!("the case \"{case}\" fails with the fix: ");
            assert!(refusal.starts_with(&named), "{refusal}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_change_keeps_more_of_a_normal_answer_than_the_test_expects() {
        let Some((tests, draft)) = drafted(REPORTS) else {
            return;
        };
        let good = REPORTS.replace("req.query.name", "path.basename(req.query.name)");
        let change = good.replace(": text)", ": `${text}by the server`)");
        assert_ne!(change, good);
        let witness = Witness::new(&tests, draft).unwrap();
        let refusal = witness.hold(&tests, &[("app.js".to_owned(), change)], None);
        let refusal = refusal.unwrap_err();
        let said = "still answers a normal `name`\" fails with the fix: the answer is now ";
        assert!(refusal.contains(said), "{refusal}");
        assert!(refusal.contains("by the server"), "{refusal}");
    }

    const GROUP: &str = "exports.group = async (files) => {
  const folders = {};
  for (const path of Object.keys(files)) {
    const [folder, name] = path.split('.');
    if (!folders[folder]) folders[folder] = {};
    folders[folder][name] = files[path];
  }
  return folders;
};
";

    #[cfg(unix)]
    fn grouping() -> Option<(ProjectTests, Finding)> {
        project(&[
            ("group.js", GROUP),
            // It names its file, so that `npm test -- other.test.js` runs two.
            (
                "package.json",
                r#"{"scripts":{"test":"node --test group.test.js"}}"#,
            ),
            (
                "group.test.js",
                "const test = require('node:test');\nconst assert = require('node:assert');\n\
                 const { group } = require('./group');\n\n\
                 test('groups', async () => {\n  \
                   assert.deepStrictEqual(await group({ 'a.b': 'c' }), { a: { b: 'c' } });\n});\n",
            ),
        ])
    }

    #[cfg(unix)]
    fn change(from: &str, to: &str) -> [(String, String); 1] {
        assert!(GROUP.contains(from));
        [("group.js".to_owned(), GROUP.replace(from, to))]
    }

    /// The call of `group` with a file of this name, and the harmful one.
    #[cfg(unix)]
    fn grouped(name: &str) -> LibraryProbe {
        let map = |name: &str, text: &str| FileFixture {
            files: [(name.to_owned(), text.to_owned())].into(),
        };
        LibraryProbe {
            module: "group.js".to_owned(),
            export: "group".to_owned(),
            adapter: "object_argument".to_owned(),
            attack_fixture: map("__proto__.polluted", "yes"),
            control_fixture: map(name, "Hello"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_library_without_tests_gets_its_first_one_too() {
        let Some((tests, finding)) = project(&[("group.js", GROUP), ("package.json", "{}")]) else {
            return;
        };
        let draft = for_library(&finding, &grouped("docs.title"), &tests).unwrap();
        assert_eq!(
            draft.command,
            "node --test test/group-prototype-pollution.test.js"
        );
        let import = "const { group } = require('../group');\n";
        assert!(
            draft.alone && draft.content.contains(import),
            "{}",
            draft.content
        );
        let witness = Witness::new(&tests, draft).unwrap();
        let good = change("folders = {}", "folders = Object.create(null)");
        assert!(witness.hold(&tests, &good, None).unwrap().file().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn a_change_is_held_to_every_case_of_a_template() {
        let Some((tests, finding)) = grouping() else {
            return;
        };
        let write = |name: &str| for_library(&finding, &grouped(name), &tests).unwrap();
        let whole =
            "assert.strictEqual(JSON.stringify(result), '{\"docs\":{\"title\":\"Hello\"}}');";
        assert!(write("docs.title").content.contains(whole));
        // The answer has a word more, `undefined`.
        let draft = write("docs");
        let part = "assert.ok(JSON.stringify(result).includes('Hello'));";
        assert!(draft.content.contains(part));
        let witness = Witness::new(&tests, draft).unwrap();

        let good = change("folders = {}", "folders = Object.create(null)");
        let proven = witness.hold(&tests, &good, None).unwrap();
        let RegressionTest::Proven {
            path,
            command,
            framework,
            cases,
            ..
        } = proven
        else {
            panic!("the test should be proven, got {proven:?}");
        };
        assert_eq!(path, "group-prototype-pollution.test.js");
        // Not the script, which would run the other file too.
        assert_eq!(command, format!("node --test {path}"));
        assert_eq!(framework, "node-test");
        let attack = "adds nothing to other objects for a key with";
        let expected = [
            (format!("{attack} __proto__"), TestState::Failed),
            (format!("{attack} constructor.prototype"), TestState::Passed),
            (NORMAL_INPUT.to_owned(), TestState::Passed),
        ];
        let expected = expected.map(|(name, before)| TestCase {
            name: format!("group with a harmful key {name}"),
            before,
            after: TestState::Passed,
        });
        assert_eq!(cases, expected);

        // The second one has what the test expects, but another answer.
        for (change, case, why) in [
            (
                change("[folder, name]", "[ folder, name ]"),
                format!("{attack} __proto__"),
                "Expected values to be strictly deep-equal",
            ),
            (
                change(
                    "folders = {}",
                    "folders = Object.assign(Object.create(null), { ok: 1 })",
                ),
                NORMAL_INPUT.to_owned(),
                "the answer is now status 200, location , text {\"ok\":1,",
            ),
        ] {
            let refusal = witness.hold(&tests, &change, None).unwrap_err();
            let named =
                format!("the case \"group with a harmful key {case}\" fails with the fix: ");
            assert!(refusal.starts_with(&named), "{refusal}");
            assert!(refusal.contains(why), "{refusal}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_new_test_may_leave_and_delete_what_the_own_tests_do() {
        let clean = "require('fs').rmSync('old.txt');\nrequire('fs').writeFileSync('log', '');\n";
        let test = "const test = require('node:test');\n\
                    const { deepStrictEqual } = require('node:assert');\n\
                    const { group } = require('./group');\n";
        let own = format!("{test}{clean}test('groups', () => group({{}}));\n");
        let Some((tests, _)) = project(&[
            ("group.js", GROUP),
            ("package.json", r#"{"scripts":{"test":"node --test"}}"#),
            ("group.test.js", &own),
            ("old.txt", ""),
        ]) else {
            return;
        };
        let draft = Draft {
            path: "new.test.js".to_owned(),
            content: format!(
                "{test}{clean}test('normal', () => group({{}}));\n\
                 test('attack', () => deepStrictEqual({{}}, {{ a: 1 }}));\n"
            ),
            command: "node --test new.test.js".to_owned(),
            normal: None,
            alone: false,
            build: None,
            leaves: BTreeSet::new(),
        };
        assert!(Witness::new(&tests, draft).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_test_of_a_model_uses_the_same_stand_in_and_no_session() {
        let Some((tests, finding)) = grouping() else {
            return;
        };
        let mut place = Place::find(&finding, None, &tests).unwrap();
        assert_eq!(place.path, "group-prototype-pollution.test.js");
        assert_eq!(place.command, format!("node --test {}", place.path));
        assert_eq!(place.example.clone().unwrap().0, "group.test.js");
        assert!(place.manifest.contains("node --test group.test.js"));
        place.stand_ins = ["child_process".to_owned()].into();
        let poc = Reproduction {
            headers: vec!["Cookie: session=8f14e45f; theme=dark".to_owned()],
            ..Reproduction::default()
        };
        let stand_in = "const child = require('child_process');\nchild.exec = () => {};\n";
        let session = format!("{stand_in}// session=8f14e45f\n");
        for (content, why) in [
            ("child.exec('ls');\n", "use a stand-in (`child_process`)"),
            (
                "jest.mock('./mail');\nchild.exec('ls');\n",
                "use a stand-in (`child_process`)",
            ),
            (
                &session,
                "the test has the cookie or the token of the request",
            ),
        ] {
            let refused = place
                .draft(content.to_owned(), Some(&poc), &tests)
                .unwrap_err();
            assert!(refused.contains(why), "{refused}");
        }
        assert!(place.draft(stand_in.to_owned(), Some(&poc), &tests).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn two_findings_of_a_scan_get_two_names() {
        let Some((tests, finding)) = grouping() else {
            return;
        };
        let other = Finding {
            fingerprint: "another".to_owned(),
            ..finding.clone()
        };
        for (finding, name) in [
            (&finding, "group-prototype-pollution.test.js"),
            (&other, "group-prototype-pollution-2.test.js"),
            (&finding, "group-prototype-pollution.test.js"),
        ] {
            assert_eq!(Place::find(finding, None, &tests).unwrap().path, name);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_test_of_a_model_expects_what_every_checkout_has() {
        let own = "const test = require('node:test');\nconst { group } = require('./group');\n\n\
                   test('groups', () => group({ 'a.b': 'dist/own.js' }));\n";
        let Some((tests, finding)) = project(&[
            ("group.js", GROUP),
            ("package.json", r#"{"scripts":{"test":"node --test"}}"#),
            ("group.test.js", own),
            ("data/may.txt", "Three orders\n"),
            ("data/README", "The export writes /tmp/orders.csv.\n"),
            ("data/june.txt", "Ana earns 5400\n"),
            ("dist/own.js", ""),
            ("lib/stats.js", ""),
            ("dist/stats.js", ""),
            ("lib/total.ts", ""),
            ("dist/total.js", ""),
            ("dist/lib/table.js", ""),
            ("web/lib/table.js", ""),
            (".gitignore", "june.txt\n/dist\n"),
        ]) else {
            return;
        };
        let mut place = Place::find(&finding, None, &tests).unwrap();
        place.normal = Some(
            "const send = (name) => fetch(name);\n`await send('may.txt?by=Mar%C3%ADa')` gives \
             status 200, text Three orders for may.txt by María, 5400 in 200 ms, printed at 14:32"
                .to_owned(),
        );
        let ignored = |name: &str| {
            let kind = "the test names a file that Git ignores, and no other checkout has it";
            Some(format!("{kind}\n`{name}`"))
        };
        let expects = |word: &str| {
            let kind = "the test expects something of the normal answer that stands neither in \
                        the request nor in a file of the project, like a time, a host name, a \
                        version or an exit code";
            Some(format!("{kind}\n`{word}`"))
        };
        let file = || ignored("june.txt");
        let pwned =
            "the test names a fixed place for temporary files, where a file of another run \
                     may be\n`/tmp/pwned`"
                .to_owned();
        for (content, why) in [
            ("assert.strictEqual(status, 200);\n", None),
            (
                "assert.match(text, /^x/) || text.includes('Three orders for may.txt');\n",
                None,
            ),
            (
                "// Printed at 14:32.\nassert.ok(read('data/may.txt'));\n",
                None,
            ),
            ("assert.ok(read('dist/own.js'));\n", None),
            ("wait(32);\n", None),
            ("assert.ok(text.includes('by María'), 'text');\n", None),
            (
                "assert.ok(text.includes('printed at'));\n",
                expects("printed"),
            ),
            ("assert.strictEqual(total, 5400);\n", expects("5400")),
            (
                "assert.ok(text.includes(\"at 14:32\"));\n",
                expects("14:32"),
            ),
            // An import means one file, not each of its name. `total.js` is how TypeScript calls it.
            ("import { total } from './lib/total.js';\n", None),
            ("const stats = require('./lib/stats.js');\n", None),
            ("const stats = require('../lib/stats.js');\n", None),
            ("const table = require('./web/lib/table.js');\n", None),
            (
                "const stats = require('./dist/stats.js');\n",
                ignored("stats.js"),
            ),
            (
                "const table = require('../dist/lib/table.js');\n",
                ignored("table.js"),
            ),
            ("assert.ok(read('data/june.txt'));\n", file()),
            ("get(`/reports?name=june.txt&all`);\n", file()),
        ] {
            let refused = place.draft(content.to_owned(), None, &tests).err();
            assert_eq!(refused, why, "{content}");
        }
        // Two runs of one machine meet there, unless it is the program that uses the place.
        assert_eq!(screen("read('/tmp/orders.csv');\n", &tests), Ok(()));
        assert_eq!(screen("read('/tmp/pwned');\n", &tests), Err(pwned));
    }

    #[test]
    fn a_line_of_a_file_stands_in_the_answer_of_every_checkout() {
        let dir = tempfile::tempdir().unwrap();
        let pointer = "version https://git-lfs.github.com/spec/v1\noid sha256:4d7a2146\nsize 9\n";
        let large = (0..200_000).map(|line| format!("line {line} of a list\n"));
        let large = large.collect::<String>();
        let files = [
            ("a.txt", "one\na longer line\n"),
            ("b.txt", pointer),
            ("c.txt", &large),
        ];
        for (file, text) in files {
            std::fs::write(dir.path().join(file), text).unwrap();
        }
        let names = files.map(|(file, _)| file.to_owned());
        let part = |value: &str, answer: &str| {
            sure_part(dir.path(), &names, value, &[String::new()], answer)
        };
        assert_eq!(
            part("a.txt", "one\na longer line\n").unwrap(),
            "a longer line"
        );
        assert_eq!(part("a.txt", "1 one").unwrap(), "one");
        assert_eq!(part("b.txt", pointer), None);
        assert_eq!(part("b.txt", "3 b.txt").unwrap(), "b.txt");
        assert_eq!(part("c.txt", &large).unwrap(), "line 199 of a list");
        // None of its lines is there.
        assert_eq!(part("c.txt", &large.replace("line", "row")), None);
        assert_eq!(text_of(&dir.path().join("b.txt")), None);

        let mut answer = Answer {
            value: "c.txt".to_owned(),
            status: 200,
            text: Some("one".to_owned()),
            location: None,
        };
        assert_eq!(answer.to_string(), "status 200, text one");
        answer.text = Some(large);
        assert_eq!(answer.to_string(), "status 200, 4288890 bytes of text");
    }

    #[cfg(unix)]
    #[test]
    fn the_folders_that_a_test_names_may_be_those_of_its_package() {
        let Some((tests, _)) = project(&[
            ("web/group.js", GROUP),
            ("web/package.json", r#"{"scripts":{"test":"node --test"}}"#),
            (
                "web/group.test.js",
                "require('node:test')('groups', () => require('./group').group({}));\n",
            ),
            (
                ".gitignore",
                "uploads/\ndata/*\nnode_modules/\nlist\nhistory\n",
            ),
            ("list", ""),
        ]) else {
            return;
        };
        for (content, folders) in [
            (
                "fs.rmSync('../uploads/2026/a.txt');",
                vec!["uploads", "web/uploads"],
            ),
            (
                "exec('rm -r uploads/2026');",
                vec!["uploads", "web/uploads"],
            ),
            ("list(path.join('data', 'new'));", vec!["data"]),
            ("require('node_modules/uploads/a'); // data", vec![]),
            // Not a folder for sure, or none that the test names.
            ("append('history'); read('web');", vec![]),
            ("append('history/2026');", vec!["history", "web/history"]),
            ("read('list/a.txt');", vec!["web/list"]),
            ("const uploads = 1;", vec![]),
        ] {
            let folders = folders
                .iter()
                .map(|folder| format!("{folder}/{OF_THE_OWNER}"));
            let files = files_of_the_owner(content, &tests);
            let files = files.into_iter().map(|(file, _)| file);
            assert!(files.eq(folders), "{content}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_new_test_deletes_nothing_that_git_ignores_either() {
        let own = "require('node:test')('groups', () => require('./group').group({}));\n";
        let Some((tests, _)) = project(&[
            ("group.js", GROUP),
            ("package.json", r#"{"scripts":{"test":"node --test"}}"#),
            ("group.test.js", own),
            ("shared/list.txt", ""),
            (".gitignore", "uploads/\ndata/*\n!data/list\n"),
        ]) else {
            return;
        };
        let write = |line: &str| Draft {
            path: "new.test.js".to_owned(),
            content: format!(
                "const test = require('node:test');\nconst assert = require('node:assert');\n\
                 const fs = require('fs');\nconst path = require('path');\n\
                 const {{ group }} = require('./group');\n{line}\n\
                 test('attack', async () => {{\n  \
                   await group({{ '__proto__.a': 'b' }}).catch(() => {{}});\n  \
                   const added = {{}}.a;\n  delete Object.prototype.a;\n  \
                   assert.strictEqual(added, undefined);\n}});\n\
                 test('normal', async () => assert.ok(await group({{}})));\n"
            ),
            command: "node --test new.test.js".to_owned(),
            normal: None,
            alone: false,
            build: None,
            leaves: BTreeSet::new(),
        };
        for (line, folder) in [
            ("fs.rmSync('uploads', { recursive: true });", "uploads/"),
            ("fs.rmSync('./uploads/', { recursive: true });", "uploads/"),
            (
                "fs.rmSync(path.join('shared', 'uploads'), { recursive: true });",
                "shared/uploads/",
            ),
            (
                "for (const name of fs.readdirSync('data')) fs.rmSync(`data/${name}`);",
                "data/",
            ),
        ] {
            let problem = Witness::new(&tests, write(line)).unwrap_err();
            let why = format!("it deletes files of the project: `{folder}`");
            assert_eq!(problem.lines().next(), Some(&*why), "{line}");
        }
        for line in [
            // What it made itself.
            "fs.mkdirSync('uploads', { recursive: true });\nfs.writeFileSync('uploads/a.txt', '');\nfs.rmSync('uploads/a.txt');",
            "assert.ok(!fs.existsSync('shared/uploads.txt'));",
        ] {
            let witness = Witness::new(&tests, write(line));
            assert!(witness.is_ok(), "{line}\n{witness:?}");
        }
        // It may do it only when the attack fails.
        let refuse = change("folders = {}", "folders = Object.create(null)");
        let mut late = write("fs.existsSync('uploads/');");
        let deletes = "undefined);\n  fs.rmSync('uploads', { recursive: true });\n";
        late.content = late.content.replace("undefined);\n", deletes);
        let witness = Witness::new(&tests, late).unwrap();
        let refusal = witness.confirm(&tests, &refuse, None).unwrap_err();
        let Refusal::Test(problem) = refusal else {
            panic!("the test should not be right, got {refusal:?}");
        };
        let first = problem.lines().next();
        assert_eq!(first, Some("it deletes files of the project: `uploads/`"));
    }

    #[cfg(unix)]
    #[test]
    fn a_test_of_a_model_has_to_show_the_flaw_and_nothing_else() {
        let Some((tests, _)) = grouping() else {
            return;
        };
        let write = |setup: &str, attack: &str| Draft {
            path: "new.test.js".to_owned(),
            content: format!(
                "const test = require('node:test');\nconst assert = require('node:assert');\n\
                 const {{ group }} = require('./group');\n{setup}\n\
                 test('attack', async (t) => {{\n  \
                   await group({{ '__proto__.a': 'b' }}).catch(() => {{}});\n  \
                   const added = {{}}.a;\n  delete Object.prototype.a;\n  {attack}\n}});\n\
                 test('normal', async () => assert.ok(await group({{}})));\n"
            ),
            command: "node --test new.test.js".to_owned(),
            normal: None,
            alone: false,
            build: None,
            leaves: BTreeSet::new(),
        };
        let absent = "assert.strictEqual(added, undefined);";
        let normal = Normal {
            case: "attack".to_owned(),
            alone: String::new(),
            last: None,
            question: String::new(),
            answer: Answer {
                value: String::new(),
                status: 200,
                text: None,
                location: None,
            },
            tells: false,
        };
        let mut refused = write("", absent);
        refused.content = refused.content.replace("'attack'", "'group > attack'");
        refused.normal = Some(normal);
        for (draft, why) in [
            (write("", ""), "the test does not fail on the scanned code"),
            (
                refused,
                "the case \"group > attack\" fails on the scanned code: AssertionError [ERR_ASSERTION]: \
                 Expected values to be strictly equal: 'b' !== undefined",
            ),
            (
                write("require('fs').writeFileSync('left.txt', '');", absent),
                "it leaves files behind in the project: `left.txt`",
            ),
            (
                write("require('fs').rmSync('group.test.js');", absent),
                "it deletes files of the project: `group.test.js`",
            ),
            (
                write("const app = require('/app/group.js');", absent),
                "the test names the folder in which it ran",
            ),
            (
                write(&format!("// On {}", tests.machine()[2]), absent),
                "the test has the name, a version or the date of this machine",
            ),
            (
                write("// jss-marker", absent),
                "the test names something of JSSpector's sandbox",
            ),
        ] {
            let problem = Witness::new(&tests, draft).unwrap_err();
            assert_eq!(problem.lines().next(), Some(why));
        }

        let refuse = change("folders = {}", "folders = Object.create(null)");
        let confirm = |draft: Draft, change: &[(String, String)]| {
            Witness::new(&tests, draft)
                .unwrap()
                .confirm(&tests, change, None)
        };
        let proven = confirm(write("", absent), &refuse).unwrap();
        assert!(proven.file().is_some_and(|(path, _)| path == "new.test.js"));
        for (from, to, case, why) in [
            (
                "[folder, name]",
                "[ folder, name ]",
                "attack",
                "Expected values to be strictly equal: 'b' !== undefined",
            ),
            (
                "exports.group",
                "exports.open",
                "normal",
                "group is not a function",
            ),
        ] {
            let refusal = confirm(write("", absent), &change(from, to)).unwrap_err();
            let (Refusal::Attack(problem) | Refusal::Case(problem)) = &refusal else {
                panic!("the case should fail, got {refusal:?}");
            };
            assert_eq!(case == "attack", matches!(refusal, Refusal::Attack(_)));
            let first = problem.lines().next().unwrap();
            let named = format!("the case \"{case}\" fails with the fix: ");
            assert!(first.starts_with(&named) && first.ends_with(why), "{first}");
        }
        let late = write(
            "",
            &format!("if (!added) throw new Error('late');\n  {absent}"),
        );
        let [quiet, red] = ["|| true", "; exit 1"].map(|end| Draft {
            command: format!("node --test new.test.js {end}"),
            ..write("", absent)
        });
        let skips = write("", &format!("if (!added) t.skip();\n  {absent}"));
        let [leaves, deletes] = ["writeFileSync('left.txt', '')", "rmSync('group.test.js')"]
            .map(|end| write("", &format!("{absent}\n  require('fs').{end};")));
        let mut renames = write("", absent);
        let name = "`attack ${/create/.test(group)}`";
        renames.content = renames.content.replace("'attack'", name);
        for (draft, why) in [
            (
                quiet,
                "the exit code of its command does not tell its result",
            ),
            (red, "the exit code of its command does not tell its result"),
            (
                skips,
                "the test skips a case, or has other cases with the fix",
            ),
            (
                renames,
                "the names of its cases change from run to run: `attack false`",
            ),
            (leaves, "it leaves files behind in the project: `left.txt`"),
            (deletes, "it deletes files of the project: `group.test.js`"),
            (late, "the case \"attack\" fails with the fix: Error: late"),
        ] {
            let refusal = confirm(draft, &refuse).unwrap_err();
            let Refusal::Test(problem) = refusal else {
                panic!("the test should not be right, got {refusal:?}");
            };
            assert_eq!(problem.lines().next(), Some(why));
        }
    }
}
