//! What the `test` script of a package runs, step by step. A linter would keep the tests from
//! running, and a second runner has to run although the first one failed.

use serde_json::Value;

use super::shell_line::{Answer, answers, is_flat, only_says, runs_no_test};

const RUNNERS: [&str; 4] = ["jest", "vitest", "mocha", "_mocha"];
/// Linters, formatters and type checkers. `tsc --noEmit` is one too.
const CHECKS: [&str; 14] = [
    "eslint",
    "standard",
    "semistandard",
    "ts-standard",
    "xo",
    "biome",
    "oxlint",
    "jshint",
    "tslint",
    "stylelint",
    "prettier",
    "dprint",
    "flow",
    "tsd",
];
/// Programs of packages, and then of the shell, whose results the tests may need.
const BUILDS: [&str; 10] = [
    "tsc", "babel", "swc", "esbuild", "rollup", "webpack", "tsup", "rimraf", "mkdirp", "shx",
];
const SHELL: [&str; 8] = ["echo", "mkdir", "rm", "cp", "mv", "true", ":", "exit"];
/// What the two programs for the coverage do behind the tests: a report, a minimum.
const COVERAGE: [&str; 2] = ["report", "check-coverage"];
/// They start a program that comes after their own options.
const WRAPPERS: [&str; 8] = [
    "npx",
    "node",
    "tsx",
    "cross-env",
    "c8",
    "nyc",
    "dotenv",
    "env-cmd",
];
/// With one of these a manager runs the script of another package, which may have the same name.
const ELSEWHERE: [&str; 13] = [
    "-w",
    "-ws",
    "--workspace",
    "--workspaces",
    "-C",
    "--prefix",
    "--dir",
    "--cwd",
    "-F",
    "--filter",
    "--filter-prod",
    "-r",
    "--recursive",
];
/// Commands of yarn or pnpm themselves, also where a script has such a name.
const OF_MANAGERS: [&str; 10] = [
    "audit", "check", "ci", "install", "outdated", "pack", "publish", "rebuild", "setup", "version",
];
/// More of them call each other in a circle.
pub(super) const MAX_SCRIPTS: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Kind {
    /// Runs tests with the runner that this command starts.
    Tests(String),
    /// What the tests may need: a build, an empty folder.
    Preparation,
    /// A linter, a formatter, a type checker.
    Check,
    /// A program that waits for changes and never ends.
    Waits,
    Unknown,
}

/// One step of a script, as a command for a shell in the folder of its package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Step {
    pub(super) command: String,
    pub(super) kind: Kind,
    /// The command is without an option of the script, or without what the script does with its
    /// output or its answer, so the script itself cannot run.
    shorter: bool,
    /// The script may end well although this command fails.
    hidden: bool,
    /// It is a script that runs as it is, with a runner in it.
    has_runner: bool,
}

/// How a package runs its tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct TestScript {
    /// Runs the script itself.
    pub(super) call: String,
    /// The script itself, or its steps where one has to be left out, to run apart or to end.
    pub(super) steps: Vec<Step>,
    /// The commands in it that start a test runner.
    pub(super) runners: Vec<String>,
    /// The linters, formatters and type checkers that are left out of the steps.
    pub(super) checks: Vec<String>,
    /// It calls itself, or more than [`MAX_SCRIPTS`].
    pub(super) endless: bool,
    /// It may end well although its tests fail.
    pub(super) hides_failures: bool,
}

impl TestScript {
    /// `call` runs the `test` script of the package. `None` when nothing in it runs tests: npm's
    /// placeholder, or only a linter.
    pub(super) fn read(manifest: &Value, call: &str) -> Option<Self> {
        let mut left = MAX_SCRIPTS;
        let steps = steps(manifest.get("scripts")?, "test", call, &mut left);
        let endless = left == 0;
        let runners = steps.iter().filter_map(|step| match &step.kind {
            Kind::Tests(command) => Some(command.clone()),
            _ => None,
        });
        let script = Self {
            call: call.to_owned(),
            hides_failures: hides_failures(&steps),
            steps: Vec::new(),
            runners: runners.collect(),
            checks: Vec::new(),
            endless,
        };
        if steps.iter().any(|step| step.kind == Kind::Unknown) {
            return Some(script.whole());
        }
        let left_out = |step: &Step| [Kind::Check, Kind::Waits].contains(&step.kind);
        let (left_out, steps) = steps.into_iter().partition::<Vec<_>, _>(left_out);
        let checks = left_out.into_iter();
        let checks = checks.filter(|step| step.kind == Kind::Check && !step.hidden);
        (!script.runners.is_empty()).then(|| Self {
            steps,
            checks: checks.map(|step| step.command).collect(),
            ..script
        })
    }

    /// The script as it is, whatever is known of it.
    pub(super) fn whole(&self) -> Self {
        Self {
            steps: vec![Step::new(&self.call, Kind::Unknown)],
            checks: Vec::new(),
            ..self.clone()
        }
    }

    /// Whether every step is known. Else the script runs as it is, and only its exit code counts.
    pub(super) fn known(&self) -> bool {
        self.steps.iter().all(|step| step.kind != Kind::Unknown)
    }
}

impl Step {
    fn new(command: &str, kind: Kind) -> Self {
        Self {
            command: command.to_owned(),
            kind,
            shorter: false,
            hidden: false,
            has_runner: false,
        }
    }

    fn runs_tests(&self) -> bool {
        self.has_runner || matches!(self.kind, Kind::Tests(_))
    }

    /// The script goes on whatever this command answers.
    fn hide(&mut self) {
        if self.kind != Kind::Preparation {
            self.shorter = true;
        } else if !self.hidden {
            self.command.push_str(" || true");
        }
        self.hidden = true;
    }

    /// Reads one command.
    fn read(command: &str) -> Self {
        let mut words = command.split_whitespace().collect::<Vec<_>>();
        let program = program(command);
        let is = |names: &[&str]| names.contains(&program);
        let runs_tests = is(&RUNNERS) || is(&["--test"]);
        // Outside of a script only `npx` finds the programs of the packages.
        let of_package = |word: &str| {
            known(word, false) == word && !SHELL.contains(&word) && !["node", "npx"].contains(&word)
        };
        if let Some(at) = words.iter().position(|word| !sets_variable(word))
            && words.get(at).is_some_and(|word| of_package(word))
        {
            words.insert(at, "npx");
        }
        // With one of these a program waits for changes and never ends.
        let waits = |at: usize, word: &str| match word.trim_end_matches("=true") {
            "--watch" | "--watchAll" => words.get(at + 1) != Some(&"false"),
            // For Jest it is the number of workers, for npm a workspace.
            "-w" => is(&["mocha", "vitest", "tsc"]),
            "watch" | "dev" => {
                at > 0
                    && words
                        .get(at - 1)
                        .is_some_and(|word| known(word, false) == "vitest")
            }
            _ => false,
        };
        let ending = words.iter().enumerate();
        let ending = ending.filter(|(at, word)| !waits(*at, word));
        let ending = ending.map(|(_, word)| *word).collect::<Vec<_>>();
        let shorter = ending.len() < words.len();
        let command = ending.join(" ");
        // `next lint`, `npx ng lint --fix`, `turbo run lint`, but not `turbo run lint unit`.
        let named = ending.iter().copied().filter(|word| {
            !word.starts_with('-')
                && !sets_variable(word)
                && !["cross-env", "npx", "run"].contains(word)
        });
        let named = named.collect::<Vec<_>>();
        let by_name = program.is_empty() && !runs_no_test(&command);
        let lints = is(&CHECKS)
            || ending.contains(&"--noEmit")
            || (by_name && matches!(named[..], [_, "lint"]));
        let kind = if lints {
            Kind::Check
        } else if shorter && !runs_tests {
            Kind::Waits
        } else if runs_tests {
            Kind::Tests(command.clone())
        } else if is(&BUILDS) || is(&SHELL) || is(&COVERAGE) {
            Kind::Preparation
        } else {
            Kind::Unknown
        };
        Self {
            command,
            kind,
            shorter,
            hidden: false,
            has_runner: false,
        }
    }
}

fn sets_variable(word: &str) -> bool {
    !word.starts_with('-') && word.contains('=')
}

/// The name of the program in one of the lists that `word` starts, or nothing. A path is one only
/// below `node_modules`: `test/flow.test.js` is a test.
fn known(word: &str, is_path: bool) -> &str {
    let name = match word.split_once("node_modules/") {
        Some((_, path)) => {
            let file = path.rsplit('/').next().unwrap_or(path);
            file.split('.').next().unwrap_or(file)
        }
        None if is_path => "",
        None => word,
    };
    let lists = [&RUNNERS[..], &CHECKS, &BUILDS, &SHELL, &WRAPPERS];
    let listed = lists.iter().any(|list| list.contains(&name));
    if listed { name } else { "" }
}

/// The program in one of the lists that a command starts, also behind those that only start another
/// one, or nothing. `--test` is the runner of Node.
fn program(command: &str) -> &str {
    // Variables, and the files that have some.
    let mut words = command
        .split_whitespace()
        .filter(|word| !sets_variable(word) && !word.contains(".env"));
    let mut starter = known(words.next().unwrap_or_default(), false);
    if !WRAPPERS.contains(&starter) {
        return starter;
    }
    // What stands behind an option may be its value: a runner further on is surer.
    let (mut found, mut may_be_value) = ("", false);
    for word in words {
        if word == "--test" {
            return word;
        }
        if word.starts_with('-') {
            may_be_value = word != "--" && !word.contains('=');
            continue;
        }
        let name = match starter {
            "c8" | "nyc" if COVERAGE.contains(&word) => word,
            _ => known(word, ["node", "tsx"].contains(&starter)),
        };
        if RUNNERS.contains(&name) {
            return name;
        }
        if WRAPPERS.contains(&name) {
            (starter, found, may_be_value) = (name, "", false);
            continue;
        }
        if found.is_empty() {
            found = name;
        }
        if !std::mem::take(&mut may_be_value) {
            break;
        }
    }
    found
}

/// Whether a script with these steps may end well although its tests fail. Without a runner that is
/// known, each unknown step may be the one that runs them.
fn hides_failures(steps: &[Step]) -> bool {
    let known = steps.iter().any(Step::runs_tests);
    let may_run_tests = |step: &Step| step.runs_tests() || !known && step.kind == Kind::Unknown;
    steps.iter().any(|step| step.hidden && may_run_tests(step))
}

/// The steps of the script `name`, which `call` runs with what npm runs before and after it. They
/// stay together in one step as long as none has to be left out, to run apart or to end.
///
/// Reads at most `left` scripts.
fn steps(scripts: &Value, name: &str, call: &str, left: &mut usize) -> Vec<Step> {
    let whole = |kind| vec![Step::new(call, kind)];
    let called = |names: &[&str]| names.iter().any(|start| name.starts_with(start));
    // By its name, where what it does tells nothing of tests.
    let kind = if name.contains("test") {
        None
    } else if called(&["lint", "format", "typecheck", "type-check"]) {
        Some(Kind::Check)
    } else if called(&["build", "compile", "clean"]) {
        Some(Kind::Preparation)
    } else {
        None
    };
    let may_read = *left > 0;
    *left = left.saturating_sub(1);
    let mut steps = Vec::new();
    let mut apart = true;
    for part in [format!("pre{name}"), name.to_owned(), format!("post{name}")] {
        let Some(script) = scripts.get(part).and_then(Value::as_str) else {
            continue;
        };
        if !may_read {
            return whole(kind.unwrap_or(Kind::Unknown));
        }
        let Some((commands, readable)) = commands(script) else {
            // Nobody knows what is in it, unless its name tells.
            apart = false;
            let unknown = kind.is_none().then(|| Step {
                hidden: true,
                has_runner: true,
                ..Step::new(call, Kind::Unknown)
            });
            steps.extend(unknown);
            continue;
        };
        apart &= readable;
        // Behind `cd client`, `npm test` is the script of another package.
        let mut elsewhere = false;
        for command in commands {
            let first = command.text.split_whitespace().next();
            elsewhere |= first.is_some_and(|word| ["cd", "pushd"].contains(&word));
            let calls = if elsewhere {
                Vec::new()
            } else {
                calls(command.text, scripts)
            };
            let mut own = Vec::new();
            if calls.is_empty() {
                own.push(command.read());
            }
            for (name, call) in calls {
                own.extend(self::steps(scripts, name, &call, left));
            }
            // A server and what is of the shell are no tests.
            let no_test = command.beside || runs_no_test(command.text);
            for mut step in own {
                let is_no_test = no_test && step.kind == Kind::Unknown && !step.has_runner;
                if !command.counts && !is_no_test {
                    step.hide();
                }
                steps.push(step);
            }
        }
    }
    let has_runner = steps.iter().any(Step::runs_tests);
    let unknown = |steps: &[Step]| {
        vec![Step {
            hidden: hides_failures(steps),
            has_runner,
            ..Step::new(call, Kind::Unknown)
        }]
    };
    if let Some(kind) = kind
        && !has_runner
    {
        return whole(kind);
    }
    if !apart {
        return unknown(&steps);
    }
    let of = |kind: &Kind| steps.iter().filter(|step| step.kind == *kind).count();
    let mut tests = steps.iter().filter_map(|step| match &step.kind {
        Kind::Tests(command) => Some(command.clone()),
        _ => None,
    });
    match (tests.next(), tests.next()) {
        _ if of(&Kind::Check) + of(&Kind::Unknown) > 0 => {}
        _ if steps.iter().any(|step| step.shorter) => {}
        (None, _) => return whole(Kind::Preparation),
        (Some(command), None) => return whole(Kind::Tests(command)),
        _ => {}
    }
    // Its steps would lose the options of the call.
    if without_output(call).ends_with(name) {
        steps
    } else {
        unknown(&steps)
    }
}

/// One command of a script, with the files that `| tee` writes for it.
struct Command<'a> {
    text: &'a str,
    files: String,
    /// The script fails when it does.
    counts: bool,
    /// It goes on beside the others.
    beside: bool,
}

impl Command<'_> {
    /// What prepares the tests may write a file for them. The output of the tests is for the tool.
    fn read(&self) -> Step {
        let step = Step::read(self.text);
        let quiet = without_output(self.text);
        if step.kind == Kind::Preparation {
            return Step {
                command: step.command + &self.files,
                ..step
            };
        }
        if quiet == self.text {
            return step;
        }
        Step {
            shorter: true,
            ..Step::read(quiet)
        }
    }
}

/// The commands of a script, and whether they can run one by one. `None`: nobody knows them.
fn commands(script: &str) -> Option<(Vec<Command<'_>>, bool)> {
    // Its commands are run by a shell again.
    let mut apart =
        is_flat(script) && !script.contains(['`', '\\', '\n']) && !script.contains("$(");
    let mut commands = Vec::<Command<'_>>::new();
    let mut answers = answers(script)?.into_iter().peekable();
    while let Some(answer) = answers.next() {
        let Answer {
            command: text,
            counts,
            beside,
        } = answer;
        let mut files = String::new();
        while let Some(file) = answers.next_if(|next| next.command.starts_with("tee ")) {
            files = files + " | " + file.command;
        }
        if files.is_empty() && only_says(text) {
            continue;
        }
        apart &= find_sign(without_output(text), &["<", ">", "("]).is_none();
        commands.push(Command {
            text,
            files,
            counts,
            beside,
        });
    }
    Some((commands, apart))
}

/// The first of `signs` outside of quotes, and where it is.
fn find_sign<'a>(script: &str, signs: &[&'a str]) -> Option<(usize, &'a str)> {
    let mut quote = None;
    script.char_indices().find_map(|(at, ch)| {
        match ch {
            _ if quote.is_some() => quote = quote.filter(|open| *open != ch),
            '\'' | '"' => quote = Some(ch),
            _ => {
                let mut signs = signs.iter();
                let sign = signs.find(|sign| script[at..].starts_with(**sign))?;
                return Some((at, *sign));
            }
        }
        None
    })
}

/// A command without the ends that write its output to a file: `> log`, `2>&1`.
fn without_output(command: &str) -> &str {
    // The file in `2>log`, nothing in `2>`.
    let file = |word: &str| {
        let sign = word.trim_start_matches(['1', '2', '&']).strip_prefix('>');
        sign.map(|file| file.trim_start_matches('>').is_empty())
    };
    let Some((before, last)) = command.trim_end().rsplit_once(' ') else {
        return command;
    };
    let before = before.trim_end();
    if last.contains(['\'', '"']) {
        return command;
    }
    let shorter = match file(last) {
        Some(false) => Some(before),
        _ => before
            .rsplit_once(' ')
            .filter(|(_, sign)| file(sign) == Some(true))
            .map(|(before, _)| before),
    };
    shorter.map_or(command, |before| without_output(before.trim_end()))
}

/// The scripts of the package that a command runs, each with its own call: `npm run unit`,
/// `yarn unit`, `run-s lint unit`.
fn calls<'a>(command: &'a str, scripts: &Value) -> Vec<(&'a str, String)> {
    let words = command.split_whitespace().collect::<Vec<_>>();
    let exists = |name: &&str| scripts.get(name).is_some();
    let is_option = |word: &&str| word.starts_with('-');
    let mut options = words.iter().take_while(|word| **word != "--");
    let elsewhere = options.any(|word| ELSEWHERE.contains(&word.split('=').next().unwrap_or(word)));
    match words.as_slice() {
        ["npm" | "yarn" | "pnpm", "run", name, ..]
        | ["npm", name @ ("test" | "start" | "stop" | "restart"), ..]
        | ["yarn" | "pnpm", name, ..]
            if exists(name)
                && !elsewhere
                && (words.get(1) == Some(&"run") || !OF_MANAGERS.contains(name)) =>
        {
            vec![(*name, command.to_owned())]
        }
        // One after the other the scripts show the same as at once, unless the first ends the rest.
        ["run-s" | "run-p" | "npm-run-all", names @ ..]
            if names.iter().all(|name| is_option(name) || exists(name))
                && !["-r", "--race"].iter().any(|race| names.contains(race)) =>
        {
            let names = names.iter().filter(|name| !is_option(name));
            names
                .map(|name| (*name, format!("npm run {name}")))
                .collect()
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The steps of a package with these scripts, or that nothing in them runs tests.
    fn read(scripts: Value) -> Option<(Vec<String>, bool)> {
        let script = TestScript::read(&serde_json::json!({ "scripts": scripts }), "npm test")?;
        let commands = script.steps.iter().map(|step| step.command.clone());
        Some((commands.collect(), script.known()))
    }

    #[test]
    fn a_script_runs_as_it_is_unless_a_step_has_to_be_left_out_or_to_run_apart_or_to_end() {
        for (test, steps) in [
            ("jest", vec!["npm test"]),
            ("jest --watchAll=false", vec!["npm test"]),
            ("echo \"running the tests\" && jest", vec!["npm test"]),
            ("rimraf dist && tsc && mocha dist/test", vec!["npm test"]),
            ("node --test test/", vec!["npm test"]),
            (
                "node --experimental-vm-modules node_modules/jest/bin/jest.js",
                vec!["npm test"],
            ),
            (
                "nyc --reporter lcov --check-coverage --lines 90 mocha 'test/**/*.js'",
                vec!["npm test"],
            ),
            ("dotenv -e .env.test -- vitest run", vec!["npm test"]),
            ("eslint . && jest --ci", vec!["npx jest --ci"]),
            (
                "tsc --noEmit && tsc -p . && NODE_ENV=test mocha",
                vec!["npx tsc -p .", "NODE_ENV=test npx mocha"],
            ),
            ("jest --watchAll", vec!["npx jest"]),
            ("jest --watchAll=true --ci", vec!["npx jest --ci"]),
            ("jest --watchAll false -w 2", vec!["npm test"]),
            ("vitest --watch --coverage", vec!["npx vitest --coverage"]),
            ("vitest watch src", vec!["npx vitest src"]),
            ("vitest run dev", vec!["npm test"]),
            ("mocha -w", vec!["npx mocha"]),
            ("tsc && node --test --watch", vec!["npx tsc", "node --test"]),
            ("tsc --watch && jest", vec!["npx jest"]),
            ("npx ng lint --fix && jest lint", vec!["npx jest lint"]),
            (
                "mocha test/unit && cross-env CI=1 mocha test/api",
                vec!["npx mocha test/unit", "npx cross-env CI=1 mocha test/api"],
            ),
        ] {
            let steps = steps.into_iter().map(str::to_owned).collect();
            assert_eq!(
                read(serde_json::json!({ "test": test })),
                Some((steps, true)),
                "{test}"
            );
        }
    }

    #[test]
    fn the_checks_that_are_left_out_are_known() {
        for (test, checks) in [
            ("jest", vec![]),
            (
                "eslint . && tsc --noEmit && jest",
                vec!["npx eslint .", "npx tsc --noEmit"],
            ),
            ("npm run lint && jest", vec!["npm run lint"]),
            // It would never end.
            ("tsc --watch && jest", vec![]),
            // The script goes on when it fails.
            ("eslint . || true; jest", vec![]),
            ("jest; eslint . > report.txt", vec!["npx eslint ."]),
            // The script runs as it is, and its exit code counts.
            ("eslint . && jest && node e2e/run.js", vec![]),
        ] {
            let scripts = serde_json::json!({ "test": test, "lint": "standard" });
            let manifest = serde_json::json!({ "scripts": scripts });
            let script = TestScript::read(&manifest, "npm test").unwrap();
            assert_eq!(script.checks, checks, "{test}");
        }
    }

    #[test]
    fn a_script_with_an_unknown_step_is_known_by_its_exit_code_only() {
        for test in [
            "jest && node e2e/run.js",
            "jest; node e2e/run.js",
            "jest || node notify.js",
            "jest || mocha",
            "jest | pino-pretty",
            "jest | prettier --stdin-filepath a.md",
            "jest & wait",
            "(jest)",
            "mocha < words.txt",
            "mocha > results.txt --bail",
            "(jest || true) && mocha",
            "(CI=1 jest --ci)",
            "mocha \"$(cat files.txt)\" || true",
            "mocha `cat files.txt` || true",
            "mocha test/a\\ b.js || true",
            "mocha || true\njest",
            "tap test/*.js",
            "tap test/*.js || true",
            "node test.js",
            "npm test",
            "npm run missing",
            "turbo run lint test",
            "run-s -c lint test:*",
            "npm-run-all --max-parallel 2 --parallel lint unit",
            "nx run-many -t lint unit",
            "make lint unit",
        ] {
            let whole = Some((vec!["npm test".to_owned()], false));
            assert_eq!(read(serde_json::json!({ "test": test })), whole, "{test}");
            // What stands before it can be read.
            let scripts = serde_json::json!({ "pretest": test, "test": "jest | tee log" });
            assert_eq!(read(scripts), whole, "{test}");
        }
    }

    #[test]
    fn what_a_script_does_with_the_answer_of_its_runner_is_left_out() {
        for (test, steps) in [
            ("mocha test | tee report.txt", vec!["npx mocha test"]),
            ("jest 2>&1 | tee -a report.txt", vec!["npx jest"]),
            ("jest --ci > report.txt 2>&1", vec!["npx jest --ci"]),
            ("jest --bail 2 >>report.txt", vec!["npx jest --bail 2"]),
            ("jest &> report.txt", vec!["npx jest"]),
            ("jest 1>> report.txt", vec!["npx jest"]),
            ("jest 2>/dev/null || true", vec!["npx jest"]),
            ("jest || :", vec!["npx jest"]),
            ("jest||exit 0", vec!["npx jest"]),
            ("jest; true", vec!["npx jest"]),
            ("jest; :", vec!["npx jest"]),
            ("jest ; exit 0;", vec!["npx jest"]),
            ("jest || echo failed", vec!["npx jest"]),
            (
                "mocha -g 'a > b' | tee \"a b\"",
                vec!["npx mocha -g 'a > b'"],
            ),
            ("mocha -g '1 || true'", vec!["npm test"]),
            ("mocha -g '1 > 2'", vec!["npm test"]),
            // The script ends with the first command that fails.
            ("jest || exit 1", vec!["npm test"]),
            ("eslint . && jest || echo no && exit 1", vec!["npx jest"]),
            // What it does before its tests.
            ("rimraf out; jest", vec!["npm test"]),
            ("echo '{}' > config.json && jest", vec!["npm test"]),
            (
                "echo '{}' > config.json && tsc || true; jest; mocha",
                vec![
                    "echo '{}' > config.json || true",
                    "npx tsc || true",
                    "npx jest",
                    "npx mocha",
                ],
            ),
            (
                "echo '{}' | tee config.json && jest; mocha",
                vec![
                    "echo '{}' | tee config.json || true",
                    "npx jest",
                    "npx mocha",
                ],
            ),
            ("npm run unit | tee report.txt", vec!["npm run unit"]),
            ("npm run all || true", vec!["npx tsc || true", "npx jest"]),
            (
                "npm run all > report.txt; mocha",
                vec!["npx tsc || true", "npx jest", "npx mocha"],
            ),
        ] {
            let (unit, all) = ("tsc && jest", "tsc || true; jest || true");
            let scripts = serde_json::json!({ "test": test, "unit": unit, "all": all });
            let steps = steps.into_iter().map(str::to_owned).collect();
            assert_eq!(read(scripts), Some((steps, true)), "{test}");
        }
    }

    #[test]
    fn a_script_that_ends_well_although_its_tests_fail_is_known() {
        for (test, hides) in [
            ("jest || node notify.js", true),
            ("jest | pino-pretty", true),
            ("jest; node report.js", true),
            ("jest && node e2e/run.js || true", true),
            ("tap test/*.js || true", true),
            ("tap test/*.js; node report.js", true),
            ("tap test/*.js; node tap.js", true),
            ("node test.js | node format.js", true),
            ("node test.js || rm -r out", true),
            ("npm run e2e", true),
            ("npm run build", true),
            ("npm run clean && node test.js", false),
            ("mocha $(cat files.txt) || true", true),
            ("npm run listed & node e2e/run.js", true),
            ("npm run listed && node e2e/run.js | node format.js", false),
            ("jest && npm run odd", true),
            ("jest && node e2e/run.js", false),
            ("jest && cat coverage/lcov.info | coveralls", false),
            ("node test.js && rm -rv out | tee log", false),
            ("node migrate.js; jest && node e2e/run.js", false),
            ("docker ps | grep db && jest", false),
            ("node server.js & jest", false),
            ("tap test/*.js", false),
            // These look at the answers themselves.
            ("tap test/*.js || exit 2", false),
            ("jest; code=$?; node report.js; exit $code", false),
            ("set -e; tap test/*.js; node report.js", false),
            ("set -o pipefail; jest | tee report.txt", false),
            ("tape test/*.js | tap-spec", false),
            ("tape test/*.js | npx faucet", false),
            ("jest || true", true),
        ] {
            let e2e = "node e2e/run.js || node notify.js";
            // The name of a script tells what it does, unless a runner is in it.
            let (build, clean) = (
                "(tsc; jest) | node format.js",
                "case x in x) rm -r out;; esac",
            );
            let (listed, odd) = (
                "mocha $(cat files.txt)",
                "case $MODE in x) node x.js;; esac",
            );
            let scripts = serde_json::json!({
                "test": test, "e2e": e2e, "build": build, "clean": clean, "listed": listed, "odd": odd
            });
            let manifest = serde_json::json!({ "scripts": scripts });
            let script = TestScript::read(&manifest, "npm test").unwrap();
            assert_eq!(script.hides_failures, hides, "{test}");
        }
    }

    #[test]
    fn the_scripts_that_every_scanner_reads_hide_a_failure_or_not() {
        for (test, hides) in super::super::shell_line::tests::scripts("jest") {
            let scripts = serde_json::json!({ "test": test });
            let manifest = serde_json::json!({ "scripts": scripts });
            let script = TestScript::read(&manifest, "npm test").unwrap();
            assert_eq!(script.hides_failures, hides, "{test}");
        }
    }

    #[test]
    fn a_script_of_another_package_does_not_call_itself() {
        for test in [
            "npm test --prefix client",
            "npm run test -C client",
            "npm run test --workspaces --if-present",
            "npm run test --workspace=client",
            "npm test -w client",
            "npm test -ws",
            "pnpm test --filter client",
            "pnpm test -r",
            "cd client && npm test",
            "(cd api && yarn test)",
            "pushd client && npm run test && popd",
            "for d in api client; do (cd $d && npm test) || exit 1; done",
            "sh -c 'cd client && npm test'",
        ] {
            let scripts = serde_json::json!({ "test": format!("jest && {test}") });
            let manifest = serde_json::json!({ "scripts": scripts });
            let script = TestScript::read(&manifest, "npm test").unwrap();
            assert!(!script.endless && !script.known(), "{test}");
        }
        // The script that goes elsewhere is over behind it.
        let scripts = serde_json::json!({
            "test": "npm run api && npm run unit",
            "api": "cd api && npm test",
            "unit": "npm test",
        });
        let script = TestScript::read(&serde_json::json!({ "scripts": scripts }), "npm test");
        assert!(script.unwrap().endless);
        let lint = serde_json::json!({
            "test": "npm run lint && jest",
            "lint": "eslint . && npm run lint --workspaces --if-present",
        });
        assert_eq!(read(lint), Some((vec!["npx jest".to_owned()], true)));
        // An option of the program, not of npm.
        let scripts = serde_json::json!({ "test": "npm run unit -- -w 2", "unit": "jest" });
        assert_eq!(read(scripts), Some((vec!["npm test".to_owned()], true)));
    }

    #[test]
    fn a_command_of_the_manager_itself_is_no_script() {
        for (command, endless) in [
            ("npm ci", false),
            ("yarn audit", false),
            ("pnpm audit", false),
            ("npm run ci", true),
            ("yarn check:all", true),
        ] {
            let scripts = serde_json::json!({
                "test": format!("{command} && jest"),
                "ci": "npm test",
                "audit": "npm test",
                "check:all": "npm test",
            });
            let manifest = serde_json::json!({ "scripts": scripts });
            let script = TestScript::read(&manifest, "npm test").unwrap();
            assert_eq!(script.endless, endless, "{command}");
        }
    }

    #[test]
    fn a_command_is_the_program_that_it_starts() {
        for (command, name) in [
            ("jest", "jest"),
            ("CI=1 mocha test/lint.test.js", "mocha"),
            ("node --test test/flow.test.js", "--test"),
            ("node --import tsx --test test/standard.test.ts", "--test"),
            ("tsx --test src/flow.test.ts", "--test"),
            ("npx tsx --test src/flow.test.ts", "--test"),
            // Neither a linter, nor a program of the shell, nor a build.
            ("node test/flow.js", ""),
            ("node test/echo.js", ""),
            ("node scripts/jest.js", ""),
            ("node flow test/jest", ""),
            ("./node_modules/.bin/eslint .", "eslint"),
            ("node node_modules/eslint/bin/eslint.js .", "eslint"),
            ("node -r ./test/babel.js node_modules/.bin/mocha", "mocha"),
            (
                "node --max-old-space-size=4096 node_modules/jest/bin/jest.js",
                "jest",
            ),
            (
                "BABEL_CONFIG=config/babel.js cross-env A=test/tsc.js jest",
                "jest",
            ),
            ("env-cmd -f env/flow.env jest", "jest"),
            ("env-cmd .env.test vitest run", "vitest"),
            ("dotenv -e .env.test -- mocha --reporter flow", "mocha"),
            ("npx --package eslint jest", "jest"),
            ("npx eslint test/jest", "eslint"),
            ("npx -- eslint jest", "eslint"),
            ("npx --yes=false eslint jest", "eslint"),
            ("nyc --reporter lcov mocha", "mocha"),
            ("nyc report --reporter text", "report"),
            ("c8 --lines 90 check-coverage", "check-coverage"),
            ("nyc npm run unit", ""),
            ("npm run jest", ""),
            ("make lint", ""),
            ("", ""),
        ] {
            assert_eq!(program(command), name, "{command}");
        }
    }

    #[test]
    fn a_program_that_is_not_known_runs_as_it_is_written() {
        for (test, steps, checks) in [
            ("make lint && jest", vec!["npx jest"], vec!["make lint"]),
            (
                "CI=1 next lint && jest",
                vec!["npx jest"],
                vec!["CI=1 next lint"],
            ),
            ("yarn lint && jest", vec!["npx jest"], vec!["yarn lint"]),
            ("eslint . && jest", vec!["npx jest"], vec!["npx eslint ."]),
            ("node flow lint && jest", vec!["npm test"], vec![]),
            ("rm -rf lint && jest", vec!["npm test"], vec![]),
            ("mkdir -p lint && jest", vec!["npm test"], vec![]),
            ("cd lint && jest", vec!["npm test"], vec![]),
        ] {
            let manifest = serde_json::json!({ "scripts": { "test": test } });
            let script = TestScript::read(&manifest, "npm test").unwrap();
            let own = script.steps.iter().map(|step| step.command.as_str());
            assert_eq!(own.collect::<Vec<_>>(), steps, "{test}");
            assert_eq!(script.checks, checks, "{test}");
        }
    }

    #[test]
    fn a_minimum_of_the_coverage_is_checked_behind_the_tests() {
        for program in ["nyc", "c8"] {
            let tests = format!("{program} --silent mocha");
            let minimum = format!("{program} check-coverage --lines 90");
            let report = format!("{program} report --reporter text");
            let known = |steps: &[String]| Some((steps.to_vec(), true));
            let test = format!("{tests} && {minimum}");
            let whole = ["npm test".to_owned()];
            assert_eq!(read(serde_json::json!({ "test": test })), known(&whole));
            let test = format!("eslint . && {tests} && {report} && {minimum}");
            let steps = [tests, report, minimum].map(|step| format!("npx {step}"));
            assert_eq!(read(serde_json::json!({ "test": test })), known(&steps));
        }
    }

    #[test]
    fn a_script_that_runs_no_test_is_no_suite() {
        for test in [
            "echo \"Error: no test specified\" && exit 1",
            "exit 0",
            "",
            "eslint .",
            "tsc --watch",
            "prettier --check . && tsc --noEmit",
            "next lint && turbo run lint",
        ] {
            assert_eq!(read(serde_json::json!({ "test": test })), None, "{test}");
        }
        assert_eq!(read(serde_json::json!({ "start": "node ." })), None);
    }

    #[test]
    fn the_scripts_that_a_script_calls_are_read_too() {
        let known = |steps: &[&str]| {
            let steps = steps.iter().map(|step| (*step).to_owned());
            Some((steps.collect::<Vec<_>>(), true))
        };
        let scripts = serde_json::json!({
            "test": "npm run lint && yarn unit",
            "lint": "node scripts/lint.js",
            "unit": "jest --ci",
        });
        assert_eq!(read(scripts), known(&["yarn unit"]));
        let scripts = serde_json::json!({
            "test": "npm-run-all --parallel lint unit",
            "lint": "eslint .",
            "unit": "jest",
        });
        assert_eq!(read(scripts), known(&["npm run unit"]));
        let scripts = serde_json::json!({
            "test": "run-s unit api",
            "unit": "mocha test/unit",
            "preapi": "eslint test/api",
            "api": "mocha test/api",
        });
        assert_eq!(
            read(scripts),
            known(&["npm run unit", "npx mocha test/api"])
        );
        let scripts = serde_json::json!({
            "pretest": "npm run build",
            "build": "node scripts/build.js",
            "test": "jest",
        });
        assert_eq!(read(scripts), known(&["npm test"]));
        // The end of the tests ends the build that waits for changes.
        let scripts = serde_json::json!({
            "test": "run-p --race watch unit",
            "watch": "tsc --watch",
            "unit": "jest",
        });
        assert_eq!(read(scripts), Some((vec!["npm test".to_owned()], false)));
        let scripts = serde_json::json!({
            "test": "npm run build && jest",
            "build": "webpack > build.log || cat build.log",
        });
        assert_eq!(read(scripts), known(&["npm test"]));
        for (name, script) in [
            ("build-and-test", "mkdir -p out && jest"),
            ("lint-and-test", "jest --ci"),
            ("build", "tsc && mocha dist"),
        ] {
            let scripts = serde_json::json!({ "test": format!("npm run {name}"), name: script });
            assert_eq!(read(scripts), known(&["npm test"]), "{name}");
        }
        let scripts = serde_json::json!({ "test": "jest", "posttest": "standard" });
        assert_eq!(read(scripts), known(&["npx jest"]));
        let scripts = serde_json::json!({ "test": "npm run unit", "unit": "jest --watch" });
        assert_eq!(read(scripts), known(&["npx jest"]));
        // Without the linter, its own options would be lost.
        let scripts = serde_json::json!({
            "test": "npm run unit -- --ci",
            "unit": "eslint . && jest",
        });
        let unknown = || Some((vec!["npm test".to_owned()], false));
        assert_eq!(read(scripts), unknown());
        let scripts = serde_json::json!({
            "test": "npm run lint-and-test",
            "lint-and-test": "node scripts/all.js",
        });
        assert_eq!(read(scripts), unknown());
        // The end of the tests ends the build.
        let scripts = serde_json::json!({
            "test": "run-p --race watch unit",
            "watch": "node build.js --forever",
            "unit": "jest",
        });
        assert_eq!(read(scripts), unknown());
    }

    #[test]
    fn scripts_that_call_each_other_without_end_are_not_read_for_ever() {
        let many = ["unit"; 12].join(" ");
        for (scripts, endless) in [
            (
                serde_json::json!({ "test": "run-s unit", "unit": format!("run-s {many}") }),
                true,
            ),
            (serde_json::json!({ "test": "jest && npm test" }), true),
            (
                serde_json::json!({ "test": "run-s unit unit", "unit": "jest" }),
                false,
            ),
        ] {
            let manifest = serde_json::json!({ "scripts": scripts });
            let script = TestScript::read(&manifest, "npm test").unwrap();
            assert_eq!((script.endless, script.known()), (endless, !endless));
        }
    }
}
