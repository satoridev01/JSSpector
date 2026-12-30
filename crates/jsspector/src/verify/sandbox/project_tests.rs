//! The project's own tests: where they are, and what a change breaks of what they answered without
//! it.

use super::super::program::Launch;
use super::super::regression_test;
use super::test_script::{Kind, MAX_SCRIPTS, TestScript};
use super::*;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Broken tests named in a report.
const MAX_NAMED: usize = 20;
/// For the start of the app and the requests of a new test, beside the time that the runner needs.
const A_NEW_TEST: Duration = Duration::from_secs(45);
/// The same where no run of the project's own tests shows how much time the runner needs.
const THE_FIRST_TEST: Duration = Duration::from_secs(100);
/// Of a test that is not there with a change, when nothing tells why.
const MISSING: &str = "it does not run any more";

/// What the project's own tests answered without a change and with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestSuite {
    pub outcome: SuiteOutcome,
    /// Why the outcome is not `passed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The test runner, `script` when only the project's own script is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framework: Option<String>,
    /// Runs the tests from the root of the project.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<TestCounts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<TestCounts>,
    /// The tests the change breaks.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub new_failures: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SuiteOutcome {
    /// Every test passes with the change.
    Passed,
    /// Some tests failed without the change too; it adds none.
    NoNewFailures,
    /// The change breaks a test that passed without it.
    Failed,
    /// The project has tests, but they could not run here.
    NotRun,
    /// The project has no tests that JSSpector recognizes.
    NotFound,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TestCounts {
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
}

impl TestSuite {
    pub fn without_run(outcome: SuiteOutcome, reason: &str) -> Self {
        Self {
            outcome,
            reason: Some(one_line(reason)),
            framework: None,
            command: None,
            before: None,
            after: None,
            new_failures: Vec::new(),
        }
    }
}

impl std::fmt::Display for TestSuite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.outcome {
            SuiteOutcome::Passed => "project tests pass with the fix",
            SuiteOutcome::NoNewFailures => "project tests: no new failures",
            SuiteOutcome::Failed => "project tests: broken by the change",
            SuiteOutcome::NotRun => "project tests did not run",
            SuiteOutcome::NotFound => "no project tests found",
        })?;
        if !self.new_failures.is_empty() {
            write!(f, ": {}", self.new_failures.join(", "))
        } else if let Some(reason) = &self.reason {
            write!(f, ": {reason}")
        } else {
            Ok(())
        }
    }
}

/// The package whose tests cover a file: the nearest folder above it with a script that runs tests.
#[derive(Debug, Clone)]
pub struct TestPackage {
    /// From the root of the project; empty for the root itself.
    folder: PathBuf,
    /// The nearest folder with a lockfile: an install there has all that the tests need.
    installed_from: PathBuf,
    manager: PackageManager,
    script: TestScript,
    /// The packages that the two folders list.
    packages: BTreeSet<String>,
    /// What npm tells the programs of its script, as assignments of a shell.
    variables: String,
}

impl TestPackage {
    pub(super) fn find(root: &Path, file: &str) -> Option<Self> {
        let mut folders = Path::new(file).ancestors().skip(1);
        folders.find_map(|folder| Self::in_folder(root, folder, TestScript::read))
    }

    /// For a file whose project has no script that runs tests: the nearest folder above it with a
    /// `package.json`, else the root.
    fn without_script(root: &Path, file: &str) -> Option<Self> {
        let folders = Path::new(file).ancestors().skip(1);
        let mut folders = folders
            .filter(|at| at.as_os_str().is_empty() || root.join(at).join("package.json").is_file());
        let none = |_: &serde_json::Value, _: &str| Some(TestScript::default());
        Self::in_folder(root, folders.next()?, none)
    }

    fn in_folder(
        root: &Path,
        folder: &Path,
        script: impl Fn(&serde_json::Value, &str) -> Option<TestScript>,
    ) -> Option<Self> {
        let locked = |folder: &Path| {
            ["package-lock.json", "yarn.lock", "pnpm-lock.yaml"]
                .iter()
                .any(|lock| root.join(folder).join(lock).is_file())
        };
        let manifest = |folder: &Path| -> serde_json::Value {
            let manifest = std::fs::read(root.join(folder).join("package.json"));
            serde_json::from_slice(&manifest.unwrap_or_default()).unwrap_or_default()
        };
        let installed_from = folder.ancestors().find(|at| locked(at)).unwrap_or(folder);
        let manager = package_manager(&root.join(installed_from));
        let call = match manager {
            PackageManager::Npm | PackageManager::Bun => "npm test",
            PackageManager::Yarn => "yarn test",
            PackageManager::Pnpm => "pnpm test",
        };
        let manifests = [manifest(folder), manifest(installed_from)];
        let lists = manifests.iter().flat_map(|manifest| {
            let lists = ["dependencies", "devDependencies"].map(|kind| manifest.get(kind));
            lists
                .into_iter()
                .flatten()
                .filter_map(|list| list.as_object())
        });
        Some(Self {
            script: script(&manifests[0], call)?,
            packages: lists.flat_map(|list| list.keys().cloned()).collect(),
            variables: npm_variables(&manifests[0]),
            folder: folder.to_path_buf(),
            installed_from: installed_from.to_path_buf(),
            manager,
        })
    }

    /// Installs all that the package lists.
    fn install_command(&self) -> String {
        in_folder(&self.installed_from, install_command(self.manager))
    }

    /// Adds the test runner `name` to the package.
    fn add_command(&self, name: &str) -> String {
        let add = match self.manager {
            PackageManager::Npm | PackageManager::Bun => {
                "npm install --no-audit --no-fund --save-dev"
            }
            PackageManager::Yarn => "yarn add --dev",
            PackageManager::Pnpm => "pnpm add --save-dev",
        };
        in_folder(&self.folder, &format!("{add} {name}"))
    }

    /// What one run of the whole suite does.
    fn commands(&self) -> Vec<TestCommand> {
        let command = |step: &test_script::Step| TestCommand {
            text: self.in_script(&step.command),
            tests: step.kind != Kind::Preparation,
        };
        self.script.steps.iter().map(command).collect()
    }

    /// `command` from the root of the project, as npm runs it in the script.
    fn in_script(&self, command: &str) -> String {
        let text = in_folder(&self.folder, command);
        if command == self.script.call {
            return text;
        }
        self.with_programs(&text)
    }

    /// `command` in a shell that finds the programs of the packages, and that knows what npm says of
    /// the package: a test may read its version.
    fn with_programs(&self, command: &str) -> String {
        let programs = self.folder.ancestors().map(|at| {
            let at = shell_quote(&at.display().to_string());
            format!("\"$PWD\"/{at}/node_modules/.bin:")
        });
        let programs = programs.collect::<String>();
        let folder = match self.folder.display().to_string() {
            root if root.is_empty() => root,
            folder => format!("/{}", shell_quote(&folder)),
        };
        let variables = &self.variables;
        format!(
            "export PATH={programs}\"$PATH\" INIT_CWD=\"$PWD\"{folder} \
             npm_package_json=\"$PWD\"{folder}/package.json{variables}; {command}"
        )
    }

    /// Runs the whole suite, from the root of the project.
    pub fn command(&self) -> String {
        let steps = self.script.steps.iter().map(|step| step.command.as_str());
        in_folder(&self.folder, &steps.collect::<Vec<_>>().join(" && "))
    }

    fn report(&self, framework: Option<&str>, outcome: SuiteOutcome, reason: &str) -> TestSuite {
        TestSuite {
            framework: framework.map(str::to_owned),
            command: Some(self.command()),
            ..TestSuite::without_run(outcome, reason)
        }
    }
}

/// The variables that npm sets for the test script of the package `manifest`: the name of the
/// script, and the fields that npm passes on, as `npm_package_config_port`.
fn npm_variables(manifest: &serde_json::Value) -> String {
    use serde_json::Value;
    fn add(name: &str, value: &Value, out: &mut String) {
        let text = match value {
            Value::Object(fields) => {
                return fields
                    .iter()
                    .for_each(|(key, value)| add(&format!("{name}_{key}"), value, out));
            }
            Value::Array(items) => {
                return items
                    .iter()
                    .enumerate()
                    .for_each(|(index, value)| add(&format!("{name}_{index}"), value, out));
            }
            Value::Null | Value::Bool(false) => String::new(),
            Value::String(text) => text.clone(),
            value => value.to_string(),
        };
        // A shell takes no other name.
        if name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        {
            out.push_str(&format!(" {name}={}", shell_quote(&text)));
        }
    }
    let mut out = " npm_command=test npm_lifecycle_event=test".to_owned();
    for field in ["name", "version", "config", "engines", "bin"] {
        if let Some(value) = manifest.get(field) {
            add(&format!("npm_package_{field}"), value, &mut out);
        }
    }
    out
}

/// `command`, which runs in `folder`, from the root of the project.
fn in_folder(folder: &Path, command: &str) -> String {
    if folder.as_os_str().is_empty() {
        return command.to_owned();
    }
    let folder = folder.display().to_string();
    let plain = |ch: char| ch.is_ascii_alphanumeric() || "/._-@+".contains(ch);
    if folder.chars().all(plain) {
        format!("cd {folder} && {command}")
    } else {
        format!("cd {} && {command}", shell_quote(&folder))
    }
}

/// What the tests of a package answer without a change.
#[derive(Debug, Clone)]
pub struct Baseline {
    run: TestRun,
    /// Whether the script runs as it is, because it does not pass in the form of this tool.
    whole: bool,
    /// Whether only the exit code of the whole command counts.
    by_exit_code: bool,
    /// Whether the script fails with the options that make a runner name its tests.
    plain: bool,
    /// Why a change cannot be compared with it.
    problem: Option<String>,
    /// Why only a part of it can: a step without names failed or did not run, the runner did not
    /// reach its end, or the script hides that a test fails.
    partial: Option<String>,
    /// What made the place ready for it.
    set_up: Vec<String>,
}

/// By the folder of the tests, and the folder whose packages the app has.
pub(super) type Baselines = BTreeMap<(PathBuf, Option<PathBuf>), Result<Baseline, Box<TestSuite>>>;

/// The runner of Node itself, for which nothing has to be installed.
const OF_NODE: &str = "node-test";

/// The project's own tests, ready to say what a change breaks, and the place where a new one runs.
#[derive(Debug)]
pub struct ProjectTests {
    workspace: PathBuf,
    package: TestPackage,
    bench: Bench,
    runs: Arc<TestRuns>,
    before: Baseline,
    /// What the report says of a project without tests, or whose tests cannot run here: they judge
    /// no change.
    silent: Option<TestSuite>,
    /// How the app was started here, when a test can do that too.
    launch: Option<Launch>,
}

/// Why no test can run here at all: what the report says of the project's own ones, and of a new
/// one.
#[derive(Debug)]
pub struct NoPlace {
    pub suite: TestSuite,
    pub reason: String,
}

/// Whether the project says of itself that it is there to be attacked: a training ground such as
/// Juice Shop. Its own tests carry out the attacks and want them to work, so they refuse each fix
/// that is right, and running them takes hours.
fn vulnerable_on_purpose(root: &Path) -> bool {
    const SAID_ANYWHERE: [&str; 9] = [
        "deliberately vulnerable",
        "deliberately insecure",
        "intentionally vulnerable",
        "intentionally insecure",
        "purposely vulnerable",
        "purposely insecure",
        "vulnerable by design",
        "insecure by design",
        "damn vulnerable",
    ];
    // Of its own description only: a scanner's text speaks of such applications as well.
    const SAID_OF_ITSELF: [&str; 3] = [
        "insecure web application",
        "vulnerable web application",
        "vulnerable node.js application",
    ];
    const OF_A_TOOL: [&str; 5] = ["scan", "detect", "protect", "prevent", "audit"];
    let read = |name: &str| std::fs::read_to_string(root.join(name)).unwrap_or_default();
    let manifest: serde_json::Value =
        serde_json::from_str(&read("package.json")).unwrap_or_default();
    let own = manifest.get("description").and_then(|own| own.as_str());
    let own = own.unwrap_or_default().to_lowercase();
    let has = |text: &str, words: &[&str]| words.iter().any(|word| text.contains(word));
    if has(&own, &OF_A_TOOL) {
        return false;
    }
    let first: String = read("README.md").chars().take(3000).collect();
    has(&own, &SAID_OF_ITSELF)
        || has(&own, &SAID_ANYWHERE)
        || has(&first.to_lowercase(), &SAID_ANYWHERE)
}

/// What a run of the whole suite has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum With {
    ChangeAndTest,
    Change,
    Nothing,
}

impl ProjectTests {
    /// Finds the tests that cover `file` and runs them without a change, once for each project of a
    /// scan. `installed` is the folder whose packages `bench` has. A project without tests gets a
    /// place for its first one.
    pub fn start(
        root: &Path,
        file: &str,
        installed: Option<&Path>,
        launch: Option<Launch>,
        runs: &Arc<TestRuns>,
        bench: Result<Bench, String>,
    ) -> Result<Self, Box<NoPlace>> {
        let own = TestPackage::find(root, file);
        let none = format!("no package.json above {file} has a `test` script that runs tests");
        let none = TestSuite::without_run(SuiteOutcome::NotFound, &none);
        let report = |reason: &str| match &own {
            Some(package) => package.report(None, SuiteOutcome::NotRun, reason),
            None => none.clone(),
        };
        let no_place = |reason: String| {
            let suite = report(&reason);
            Box::new(NoPlace { suite, reason })
        };
        let workspace = runs.workspace(root).map_err(no_place)?;
        let mut bench = bench.map_err(no_place)?;
        let measured = match &own {
            Some(_) if vulnerable_on_purpose(root) => Err(Box::new(report(
                "the project is vulnerable on purpose, and its own tests expect the flaws",
            ))),
            Some(package) => Self::measured(&workspace, package, installed, &mut bench, runs),
            None => Err(Box::new(none.clone())),
        };
        let (package, before, silent) = match measured {
            Ok((package, before)) => (package, before, None),
            Err(suite) => {
                let first = Baseline::without_tests(&workspace, &mut bench, runs);
                let (first, package) = match (first, TestPackage::without_script(root, file)) {
                    (Ok(first), Some(package)) => (first, package),
                    (Err(reason), _) => {
                        let suite = *suite;
                        return Err(Box::new(NoPlace { suite, reason }));
                    }
                    (_, None) => return Err(no_place("its folder is not known".to_owned())),
                };
                (package, first, Some(*suite))
            }
        };
        Ok(Self {
            before,
            workspace,
            package,
            bench,
            runs: Arc::clone(runs),
            silent,
            launch,
        })
    }

    /// What the tests of `package` answer without a change. `Err` is the report of those that cannot
    /// run here.
    fn measured(
        workspace: &Path,
        package: &TestPackage,
        installed: Option<&Path>,
        bench: &mut Bench,
        runs: &TestRuns,
    ) -> Result<(TestPackage, Baseline), Box<TestSuite>> {
        let not_run =
            |reason: String| Box::new(package.report(None, SuiteOutcome::NotRun, &reason));
        let project = (package.folder.clone(), installed.map(Path::to_path_buf));
        let known = runs.baselines.lock().ok();
        let before = match known.and_then(|known| known.get(&project).cloned()) {
            Some(before) => {
                // On this machine the place stays ready for the whole scan.
                if let (Ok(before), Bench::Docker { .. }) = (&before, &*bench) {
                    let set_up = bench.set_up(workspace, runs, &before.set_up);
                    set_up.map_err(not_run)?;
                }
                before
            }
            None => {
                let covered = installed == Some(package.installed_from.as_path());
                let before = Baseline::measure(workspace, package, covered, bench, runs);
                if let Ok(mut known) = runs.baselines.lock() {
                    known.insert(project, before.clone());
                }
                before
            }
        }?;
        let mut package = package.clone();
        if before.whole {
            package.script = package.script.whole();
        }
        Ok((package, before))
    }

    /// Runs `command`, which runs only a new test, on a clean copy with `files` written over it.
    /// With `alone` it has nothing of the services that the app was given here.
    pub fn run(
        &self,
        files: &[(String, String)],
        build: Option<&str>,
        command: &str,
        alone: bool,
    ) -> Result<TestRun, String> {
        let mut text = match self.own_runner() {
            Some(_) => self.package.with_programs(command),
            None => command.to_owned(),
        };
        let services = self.launch.iter().flat_map(|launch| &launch.services);
        if alone && matches!(self.bench, Bench::Local { .. }) {
            let services = services.cloned().collect::<Vec<_>>().join(" and ");
            if !services.is_empty() {
                return Err(format!(
                    "{services} runs here beside the app, so nothing shows that a new test does \
                     without"
                ));
            }
        }
        let given = self.launch.iter().flat_map(|launch| &launch.variables);
        let given = given.map(|name| format!(" {name}")).collect::<String>();
        if alone && !given.is_empty() {
            text = format!("unset{given}; {text}");
        }
        let job = Job {
            files,
            build,
            commands: &[TestCommand { text, tests: true }],
            plain: false,
            alone,
        };
        let limit = self.time_of_a_new_test();
        let mut run = (self.bench).run_within(&self.workspace, &self.runs, job, limit)?;
        run.tests.retain(|test| !test.linter);
        Ok(run)
    }

    fn time_of_a_new_test(&self) -> Duration {
        let run = &self.before.run;
        if self.silent.is_some() || run.status.is_none() {
            return THE_FIRST_TEST;
        }
        A_NEW_TEST + run.took * 2
    }

    /// For a new test of JSSpector that does not end without a change: the next one that starts
    /// the app with the same statements would not end either.
    pub fn note_that_hangs(&self, test: &str) {
        self.runs.note_that_hangs(test);
    }

    pub fn hangs_with(&self, app: &str) -> bool {
        self.runs.hangs_with(app)
    }

    /// The folder with the code of the project as it was scanned.
    pub fn code(&self) -> PathBuf {
        self.workspace.join("start")
    }

    /// The files of the project that everybody has. One that Git ignores may hold a secret, and the
    /// new test would fail elsewhere.
    pub fn shared(&self) -> &[String] {
        self.runs.shared()
    }

    /// Whether `file` is one of them.
    pub fn shares(&self, file: &str) -> bool {
        let shared = self.shared();
        shared
            .binary_search_by(|known| known.as_str().cmp(file))
            .is_ok()
    }

    /// Whether the new test of `finding` may have the name `path`: the project has no such file, and
    /// no other finding of the scan got it, because two changes that add one file cannot both be
    /// merged.
    pub fn gives_name(&self, path: &str, finding: &jss_core::Finding) -> bool {
        !self.code().join(path).exists() && self.runs.gives_name(path, &finding.fingerprint)
    }

    /// The folder of the package they belong to, from the root of the project.
    pub fn folder(&self) -> &Path {
        &self.package.folder
    }

    /// The project's test runner, when it is one whose tests are known by name.
    pub fn own_runner(&self) -> Option<&str> {
        let own = self.before.run.framework.as_deref();
        own.filter(|_| self.silent.is_none())
    }

    /// The runner of a new test: the project's own one, else the one that Node brings. A file for
    /// that one needs nothing that the project does not have, and its command tells how it runs.
    pub fn runner(&self) -> &str {
        self.own_runner().unwrap_or(OF_NODE)
    }

    /// Whether the runner of Node gets files that a build makes of the project's tests. A new test in
    /// their language would have to be built too, and one in plain JavaScript runs as it is.
    pub fn compiled(&self) -> bool {
        let mut files = self.files().peekable();
        let ran = self.own_runner() == Some(OF_NODE) && files.peek().is_some();
        ran && files.all(|file| !self.shares(file))
    }

    /// How a test can start the app.
    pub fn launch(&self) -> Option<&Launch> {
        self.launch.as_ref()
    }

    /// The files they are in.
    pub fn files(&self) -> impl Iterator<Item = &str> {
        let tests = self.before.run.tests.iter().filter(|test| !test.linter);
        let mut files = tests.map(|test| test.file.as_str());
        let mut last = "";
        std::iter::from_fn(move || {
            last = files.find(|file| *file != last)?;
            Some(last)
        })
    }

    /// What their own runs leave in the code: caches, the report of the coverage.
    pub fn leave(&self) -> &BTreeSet<String> {
        &self.before.run.left
    }

    /// The names, versions and dates of the machine they ran on.
    pub fn machine(&self) -> &[String] {
        &self.before.run.machine
    }

    /// Whether the project lists the package `name`, so that a test may import it.
    pub fn lists(&self, name: &str) -> bool {
        self.package.packages.contains(name)
    }

    /// Commands that may run only `file`, from the root of the project: the project's own script
    /// first, because it brings its settings, then its runner without the files the script names,
    /// then without those that Mocha's settings name, and at last without the coverage, which one
    /// file alone does not reach.
    pub fn commands_for(&self, file: &str) -> Vec<String> {
        let (runner, plain, uncovered) = match self.own_runner() {
            Some("jest") => ("jest", "npx jest", "--coverage=false"),
            Some("vitest") => ("vitest", "npx vitest run", "--coverage.enabled=false"),
            Some("mocha") => ("mocha", "npx mocha --no-config", ""),
            Some(OF_NODE) => ("--test", "node --test", ""),
            _ => return vec![self.command_of_node(file)],
        };
        let (package, script) = (&self.package, &self.package.script);
        let steps = script.steps.iter();
        let steps = steps.filter(|step| step.kind != Kind::Preparation);
        let own = steps.map(|step| {
            let npm = step.command.starts_with("npm ") && !step.command.contains(" -- ");
            format!("{}{}", step.command, if npm { " --" } else { "" })
        });
        let own = own.collect::<Vec<_>>();
        let alone = script.runners.iter();
        let alone = alone.map(|command| runner_alone(command, runner));
        // Mocha adds the files of `.mocharc` to those that it is told.
        let name = file.rsplit('/').next().unwrap_or(file);
        let others = own.iter().filter(|_| runner == "mocha");
        let others = others.map(|command| {
            // With and without the `./` that the settings may write before a name.
            format!("{command} --ignore '**/!({name})' --ignore './**/!({name})'")
        });
        let plain = [plain.to_owned(), format!("{plain} {uncovered}")];
        let file = Path::new(file).strip_prefix(&package.folder);
        let file = file.map_or_else(|_| String::new(), |file| file.display().to_string());
        let all = own.iter().cloned().chain(alone).chain(others).chain(plain);
        let mut commands = Vec::new();
        for command in all {
            let command = in_folder(&package.folder, &format!("{} {file}", command.trim_end()));
            if !commands.contains(&command) {
                commands.push(command);
            }
        }
        commands
    }

    /// Runs only `file` with the runner of Node. TypeScript needs the project's own `tsx`.
    fn command_of_node(&self, file: &str) -> String {
        let typescript = Path::new(file).extension().is_some_and(|ending| {
            let ending = ending.to_string_lossy();
            ending.ends_with("ts") || ending == "tsx"
        });
        let loader = if typescript { "--import tsx " } else { "" };
        let folder = &self.package.folder;
        let file = Path::new(file).strip_prefix(folder);
        let file = file.map_or_else(|_| String::new(), |file| file.display().to_string());
        in_folder(folder, &format!("node {loader}--test {file}"))
    }

    /// `command`, which runs only a new test, behind `first`, which makes what it needs in `folder`.
    pub fn after(&self, folder: &Path, first: &str, command: &str) -> String {
        let own = &self.package.folder;
        let start = in_folder(own, "");
        match command.strip_prefix(start.as_str()) {
            Some(command) if folder == own => format!("{start}{first} && {command}"),
            _ => format!("({}) && {command}", in_folder(folder, first)),
        }
    }

    /// Runs the whole suite with a change and its new `test`, when it has one.
    pub fn judge(
        &self,
        change: &[(String, String)],
        build: Option<&str>,
        test: Option<&(String, String)>,
    ) -> Judgement {
        if let Some(suite) = &self.silent {
            return Judgement {
                suite: suite.clone(),
                rejection: None,
                test_problem: None,
            };
        }
        let all = [change, test.map_or(&[], std::slice::from_ref)].concat();
        let run = |with, commands: &[TestCommand], plain| {
            let (files, build) = match with {
                With::ChangeAndTest => (all.as_slice(), build),
                With::Change => (change, build),
                With::Nothing => (&[][..], None),
            };
            let job = Job {
                files,
                build,
                commands,
                plain,
                alone: false,
            };
            self.bench.run(&self.workspace, &self.runs, job)
        };
        let commands = self.package.commands();
        let judgement = self.verdict(test.map(|(path, _)| path.as_str()), |with| {
            run(with, &commands, self.before.plain)
        });
        let checked = self.checked(judgement, test.is_some(), |with, check| {
            let check = TestCommand {
                text: self.package.in_script(check),
                tests: true,
            };
            run(with, &[check], true).ok()
        });
        checked.unwrap_or_else(|problem| Judgement {
            test_problem: Some(problem),
            // The numbers of the first one count the test.
            ..self.judge(change, build, None)
        })
    }

    /// Looks at the linters and type checkers that the tests run without, because the project's own
    /// command stops at one that fails. What fails without the change too says nothing, and neither
    /// does what cannot run here, or not in time. `Err` is a problem of the new test.
    fn checked(
        &self,
        mut judgement: Judgement,
        has_test: bool,
        run: impl Fn(With, &str) -> Option<TestRun>,
    ) -> Result<Judgement, String> {
        let good = [SuiteOutcome::Passed, SuiteOutcome::NoNewFailures];
        if judgement.rejection.is_some() || !good.contains(&judgement.suite.outcome) {
            return Ok(judgement);
        }
        let with_test = has_test && judgement.test_problem.is_none();
        for command in &self.package.script.checks {
            let check = in_folder(&self.package.folder, command);
            // The run of the check, and whether it fails. `None` when that is not known.
            let look = |with| run(with, command).and_then(|run| Some((run.status? != 0, run)));
            let with_all = if with_test {
                With::ChangeAndTest
            } else {
                With::Change
            };
            let Some((true, mut failed)) = look(with_all) else {
                continue;
            };
            let Some((false, before)) = look(With::Nothing) else {
                continue;
            };
            let mut by_the_test = false;
            if with_test {
                match look(With::Change) {
                    Some((true, alone)) => failed = alone,
                    Some((false, _)) => by_the_test = true,
                    None => continue,
                }
            }
            let errors = failed.output.lines();
            let errors = errors.filter(|line| line.contains("error TS"));
            let errors = errors.take(15).collect::<Vec<_>>();
            match errors.first() {
                Some(error) if by_the_test => {
                    return Err(one_line(&format!(
                        "the project's `{check}` fails when it is there: {error}"
                    )));
                }
                // The project does not build with the change.
                Some(error) => {
                    let reason = one_line(&format!(
                        "the project's `{check}` passed before the change and fails with it: {error}"
                    ));
                    return Ok(Judgement {
                        rejection: Some(format!("{reason}\n{}", errors.join("\n"))),
                        suite: TestSuite {
                            outcome: SuiteOutcome::Failed,
                            reason: Some(reason),
                            ..judgement.suite
                        },
                        test_problem: None,
                    });
                }
                None => {
                    let why = new_place(&failed.output, &before.output);
                    let why = why.unwrap_or_else(|| failed.complaint());
                    let found = format!(
                        "no test is broken, but the project's `{check}` fails with the change: {why}"
                    );
                    let reasons = judgement.suite.reason.take().into_iter().chain([found]);
                    let reasons = reasons.collect::<Vec<_>>().join("; ");
                    judgement.suite.reason = Some(one_line(&reasons));
                    judgement.suite.outcome = SuiteOutcome::NoNewFailures;
                }
            }
        }
        Ok(judgement)
    }

    /// Judges a change by `run`, with its new test at `test`.
    fn verdict(
        &self,
        test: Option<&str>,
        run: impl Fn(With) -> Result<TestRun, String>,
    ) -> Judgement {
        let judgement = self.compared(test, run);
        match &self.before.partial {
            Some(reason) if judgement.rejection.is_none() => Judgement {
                suite: self.report(SuiteOutcome::NotRun, None, reason),
                ..judgement
            },
            _ => judgement,
        }
    }

    /// A test is broken only when it fails with the change twice, and passes without it once more:
    /// some suites run only once, or name their tests anew in each run.
    fn compared(
        &self,
        test: Option<&str>,
        run: impl Fn(With) -> Result<TestRun, String>,
    ) -> Judgement {
        let judged = |suite| Judgement {
            suite,
            rejection: None,
            test_problem: None,
        };
        let not_run = |reason: &str| judged(self.report(SuiteOutcome::NotRun, None, reason));
        if let Some(problem) = &self.before.problem {
            return not_run(problem);
        }
        let limit = self.runs.limit().unwrap_or_default();
        let late = format!(
            "with the change the project's tests do not finish within {} seconds",
            limit.as_secs()
        );
        let hangs = |run: &TestRun| run.status.is_none();
        let slow = self.before.run.took * 2 >= limit;
        let first = match run(With::ChangeAndTest) {
            Ok(first) if hangs(&first) && slow => return not_run(&late),
            Ok(first) => first,
            Err(reason) => return not_run(&reason),
        };
        let with_test = |run: &TestRun, excused: &[TestResult]| {
            let mut suite = self.accept(run, excused);
            let own = |path| run.tests.iter().any(|other| other.file == path);
            if !run.tests.is_empty() && !test.is_none_or(own) {
                let found = "the new test runs only with its own command".to_owned();
                let reasons = suite.reason.take().into_iter().chain([found]);
                suite.reason = Some(reasons.collect::<Vec<_>>().join("; "));
            }
            judged(suite)
        };
        if self.disturbance(&first, test, &[]).is_none() {
            return with_test(&first, &[]);
        }
        // Without the new test: it may be what disturbs the others.
        let second = match run(With::Change) {
            Ok(second) if hangs(&second) && slow => return not_run(&late),
            // What fails with the change may keep the runner from ending too: it says the same again.
            Ok(second)
                if hangs(&second) && !hangs(&first) && !self.broken_by(&first).is_empty() =>
            {
                first.clone()
            }
            Ok(second) => second,
            Err(reason) => return not_run(&reason),
        };
        let mut broken = self.broken_by(&second);
        if hangs(&second) {
            return self.reject(&second, Vec::new(), &late);
        } else if !hangs(&first) {
            let seemed = self.broken_by(&first);
            broken.retain(|failure| seemed.iter().any(|other| same_test(other, failure)));
        }
        let mut excused = Vec::new();
        // One that was killed, or in which no test ran, is no answer, unless the change ended so too.
        let answers = |without: &TestRun| {
            !hangs(without) && (!without.silent || second.silent && same_end(&second, without))
        };
        if !broken.is_empty()
            && let Ok(without) = run(With::Nothing)
            && answers(&without)
        {
            (broken, excused) = self.confirmed(broken, &second, &without);
        }
        if !broken.is_empty() {
            let summary = if broken.iter().all(|test| test.file.is_empty()) {
                // No name tells what fails.
                let why = second.complaint();
                format!("the project's own tests passed before the change and fail with it: {why}")
            } else {
                "tests of the project that passed before the change fail with it".to_owned()
            };
            return self.reject(&second, broken, &one_line(&summary));
        }
        if self.disturbance(&first, test, &excused).is_none() {
            return judged(self.accept(&first, &excused));
        }
        let without_test = judged(self.accept(&second, &excused));
        if test.is_none() {
            return without_test;
        }
        let problem = match run(With::ChangeAndTest) {
            Ok(third) => match self.disturbance(&third, test, &excused) {
                Some(problem) => problem,
                None => return with_test(&third, &excused),
            },
            Err(reason) => reason,
        };
        Judgement {
            test_problem: Some(problem),
            ..without_test
        }
    }

    /// What went wrong in a run with the new test at `test`, beside what is `excused`.
    fn disturbance(
        &self,
        run: &TestRun,
        test: Option<&str>,
        excused: &[TestResult],
    ) -> Option<String> {
        let known = |failure: &TestResult| excused.iter().any(|other| same_test(other, failure));
        let broken = self.broken_by(run).into_iter();
        let mut others = broken.filter(|failure| Some(failure.file.as_str()) != test);
        if let Some(failure) = others.find(|failure| !known(failure)) {
            let (label, why) = (failure.label(), failure.complaint());
            return Some(format!("`{label}` fails when it is there: {why}"));
        }
        // A script that names its files one by one does not run it, and that is no harm.
        let own = run.tests.iter().filter(|test| !test.linter);
        let mut own = own.filter(|own| Some(own.file.as_str()) == test);
        let failed = own.find(|test| test.state != TestState::Passed)?;
        Some(format!(
            "`{}` fails among the project's tests: {}",
            failed.name,
            failed.complaint()
        ))
    }

    /// What passed without a change and fails in the run `after`, or is not there any more, and what
    /// else fails for the first time. A runner that did not reach its end without a change may have
    /// reached less this time.
    fn broken_by(&self, after: &TestRun) -> Vec<TestResult> {
        let failure = |(file, name): (&str, &str), message: &str| TestResult {
            file: file.to_owned(),
            name: name.to_owned(),
            state: TestState::Failed,
            message: message.to_owned(),
            linter: false,
        };
        if after.status.is_none() {
            return vec![failure(("", ""), "it does not finish in time")];
        }
        let now = tally(after, |test| &test.name);
        let before = tally(&self.before.run, |test| &test.name);
        // A hook, a group or a file has no result while it does well. Its error keeps tests from
        // running, and some runners call them skipped. A test that failed before is no such error,
        // also when its name changes from run to run.
        let only_in = |run: &TestRun, other: &Tallies<'_>, file: &str| {
            let failed = run.failed().filter(|test| test.file == file);
            let new = failed.filter(|test| !other.contains_key(&(file, test.name.as_str())));
            new.count()
        };
        let is_new = |test: &&TestResult| {
            let file = test.file.as_str();
            let known = test.linter || before.contains_key(&(file, test.name.as_str()));
            !known && only_in(after, &before, file) > only_in(&self.before.run, &now, file)
        };
        let errors = after.failed().filter(is_new).collect::<Vec<_>>();
        let broken = before.iter().filter_map(|(test, before)| {
            let error = errors
                .iter()
                .find(|error| error.file == test.0 || error.file.is_empty());
            let now = now.get(test);
            let skipped = now.filter(|_| error.is_none()).map_or(0, |now| now.skipped);
            let fine = now.map_or(0, |now| now.passed) + skipped;
            if fine >= before.passed || before.linter {
                return None;
            }
            let failed = now.and_then(|now| now.failed);
            let missing = (!self.before.run.silent).then_some(MISSING);
            let why = failed.or(error.map(|error| error.message.as_str()));
            Some(failure(*test, why.or(missing)?))
        });
        let mut broken = broken.collect::<Vec<_>>();
        for error in errors {
            if !broken.iter().any(|test| test.message == error.message) {
                broken.push(error.clone());
            }
        }
        let ended_well = self.before.by_exit_code && self.before.run.status == Some(0);
        if broken.is_empty() && ended_well && after.status != Some(0) {
            broken.push(failure(("", ""), &tail(&after.output, 15)));
        }
        broken
    }

    /// Splits what fails `with` a change by one more run `without` it: what passes there is broken,
    /// the rest is excused. Where the names in a file change from run to run, its tests are
    /// counted; one that only has another name is excused as passed.
    fn confirmed(
        &self,
        failures: Vec<TestResult>,
        with: &TestRun,
        without: &TestRun,
    ) -> (Vec<TestResult>, Vec<TestResult>) {
        let runs = [&self.before.run, with, without];
        let [names, _, names_now] = runs.map(|run| tally(run, |test| &test.name));
        let files = runs.map(|run| tally(run, |_| ""));
        let (mut broken, mut excused) = (Vec::new(), Vec::new());
        for failure in failures {
            let test = (failure.file.as_str(), failure.name.as_str());
            let passed = |names: &Tallies<'_>| names.get(&test).map(|test| test.passed);
            let [before, with_it, without_it] = files.each_ref().map(|files| {
                let file = files.get(&(failure.file.as_str(), ""));
                file.map_or(0, |file| match file.failed {
                    Some(_) => file.passed,
                    None => file.passed + file.skipped,
                })
            });
            if failure.file.is_empty() {
                let excuse = same_end(with, without);
                if excuse { &mut excused } else { &mut broken }.push(failure);
            } else if !names.contains_key(&test) {
                let fails = names_now.contains_key(&test);
                if fails { &mut excused } else { &mut broken }.push(failure);
            } else if let Some(now) = passed(&names_now) {
                let passes = Some(now) >= passed(&names);
                if passes { &mut broken } else { &mut excused }.push(failure);
            } else if without_it < before {
                excused.push(failure);
            } else if with_it < before {
                let failed = with.failed().filter(|test| test.file == failure.file);
                let mut named = failed.cloned().collect::<Vec<_>>();
                if named.is_empty() {
                    named.push(failure);
                }
                named.retain(|test| !broken.contains(test));
                broken.append(&mut named);
            } else {
                let state = TestState::Passed;
                excused.push(TestResult { state, ..failure });
            }
        }
        (broken, excused)
    }

    fn accept(&self, after: &TestRun, excused: &[TestResult]) -> TestSuite {
        let (linters, failed): (Vec<_>, Vec<_>) = after.failed().partition(|test| test.linter);
        let excused = excused
            .iter()
            .filter(|test| test.state == TestState::Failed);
        let excused = excused.collect::<Vec<_>>();
        if after.status == Some(0)
            && [&linters, &failed, &excused]
                .iter()
                .all(|tests| tests.is_empty())
        {
            return TestSuite {
                reason: None,
                ..self.report(SuiteOutcome::Passed, Some(after), "")
            };
        }
        let named = |tests: Vec<&TestResult>| {
            let names = tests.iter().take(3).map(|test| test.label());
            names.collect::<Vec<_>>().join(", ")
        };
        let reason = if !excused.is_empty() {
            let names = named(excused);
            format!("this fails now without the change too: {names}")
        } else if !failed.is_empty() {
            let names = named(failed);
            format!("these tests fail without the change too: {names}")
        } else if let Some(linter) = linters.first() {
            let (label, why) = (linter.label(), linter.complaint());
            format!("no test is broken, but a linter that runs as one fails: {label}: {why}")
        } else {
            let why = after.complaint();
            format!("no test is broken, but the command ends with an error: {why}")
        };
        self.report(SuiteOutcome::NoNewFailures, Some(after), &reason)
    }

    /// The judgement of a change that breaks `broken`. The reason has what a model needs to repair
    /// it.
    fn reject(&self, after: &TestRun, mut broken: Vec<TestResult>, summary: &str) -> Judgement {
        // A part of the script that fails may stop the others before their tests end.
        if broken.iter().any(|test| test.message != MISSING) {
            broken.retain(|test| test.message != MISSING);
        }
        let names = broken.iter().filter(|test| !test.file.is_empty());
        let names = names.map(TestResult::label).take(MAX_NAMED);
        Judgement {
            suite: TestSuite {
                new_failures: names.collect(),
                ..self.report(SuiteOutcome::Failed, Some(after), summary)
            },
            rejection: Some(match broken.as_slice() {
                [] => summary.to_owned(),
                broken => format!("{summary}:\n{}", explained(broken)),
            }),
            test_problem: None,
        }
    }

    pub fn report(
        &self,
        outcome: SuiteOutcome,
        after: Option<&TestRun>,
        reason: &str,
    ) -> TestSuite {
        let named = !self.before.by_exit_code;
        let framework = self.own_runner().filter(|_| named).unwrap_or("script");
        let counts = |run: &TestRun| named.then(|| TestCounts::of(run));
        TestSuite {
            before: after.and_then(|_| counts(&self.before.run)),
            // A run that was stopped told nothing.
            after: after.filter(|run| run.status.is_some()).and_then(counts),
            ..self.package.report(Some(framework), outcome, reason)
        }
    }
}

impl Baseline {
    /// Runs the tests without a change. `covered` says that the app's install has their packages.
    fn measure(
        workspace: &Path,
        package: &TestPackage,
        covered: bool,
        bench: &mut Bench,
        runs: &TestRuns,
    ) -> Result<Self, Box<TestSuite>> {
        let not_run =
            |reason: String| Box::new(package.report(None, SuiteOutcome::NotRun, &reason));
        if package.script.endless {
            // Each of its scripts would start more programs than the last, until the memory ends.
            return Err(not_run(format!(
                "the test script calls itself, or more than {MAX_SCRIPTS} others"
            )));
        }
        let answer = |bench: &Bench, package: &TestPackage, plain| {
            let job = Job {
                commands: &package.commands(),
                plain,
                ..Job::default()
            };
            bench.run(workspace, runs, job).map_err(not_run)
        };
        let mut set_up = Vec::new();
        set_up.extend((!covered).then(|| package.install_command()));
        bench.set_up(workspace, runs, &set_up).map_err(not_run)?;
        let mut run = answer(bench, package, false)?;
        if let Some(runner) = run.missing_runner() {
            let add = package.add_command(runner);
            let add = std::slice::from_ref(&add);
            bench.set_up(workspace, runs, add).map_err(not_run)?;
            set_up.extend_from_slice(add);
            run = answer(bench, package, false)?;
        }
        let framework = run.framework.clone();
        let without_answer = |outcome, reason: &str| {
            let framework = framework.as_deref().unwrap_or("script");
            Err(Box::new(package.report(Some(framework), outcome, reason)))
        };
        let script = &package.script;
        let (known, hides) = (script.known(), script.hides_failures);
        if run.status.is_none() {
            let limit = runs.limit().unwrap_or_default().as_secs();
            let late =
                format!("the tests did not finish within {limit} seconds, without any change");
            // A new test may run alone with the same runner.
            return Ok(Self {
                whole: false,
                by_exit_code: !known || framework.is_none(),
                plain: false,
                problem: Some(late),
                partial: None,
                set_up,
                run,
            });
        }
        // The script as it is decides whether the tests fail, unless it ends well in any case.
        let own = TestPackage {
            script: script.whole(),
            ..package.clone()
        };
        let plain = if run.is_green() || known && hides {
            None
        } else {
            Some(answer(bench, &own, true)?)
        };
        let green = plain.as_ref().filter(|run| run.is_green());
        let mut no_names = false;
        if let Some(green) = green {
            let named = known.then(|| answer(bench, &own, false).ok());
            let named = named.flatten().filter(TestRun::is_green);
            no_names = named.is_none();
            run = TestRun {
                framework: framework.clone(),
                ..named.unwrap_or_else(|| green.clone())
            };
        } else if known && run.says_no_tests() {
            // Settings that leave out `/tmp/` leave out the whole copy.
            let code = workspace.join("start");
            return if regression_test::has_tests(&code, &package.folder) {
                let none =
                    "the test script runs none of the project's test files in a temporary copy";
                without_answer(SuiteOutcome::NotRun, none)
            } else {
                let none = "the test script of the project runs no test";
                without_answer(SuiteOutcome::NotFound, none)
            };
        }
        let mut before = Self {
            whole: green.is_some(),
            by_exit_code: green.is_some() || !known || run.silent,
            plain: no_names,
            problem: None,
            partial: None,
            set_up,
            run,
        };
        let passed = TestCounts::of(&before.run).passed;
        if before.by_exit_code && before.run.status != Some(0) {
            let failed = before.run.failed().next().is_some();
            let last = plain.as_ref().filter(|_| !known && !failed);
            let why = last.unwrap_or(&before.run).complaint();
            let reason = Some(format!("the tests fail without any change: {why}"));
            // The tests with a name still tell what a change breaks.
            if passed == 0 {
                before.problem = reason;
            } else {
                before.partial = reason;
            }
        } else if !before.by_exit_code && passed == 0 {
            let why = before.run.complaint();
            before.problem = Some(format!("no test passes without any change: {why}"));
        }
        if !known && hides && before.run.status == Some(0) {
            let command = package.command();
            before.partial = Some(format!(
                "the project's `{command}` ends well also when its tests fail"
            ));
        }
        Ok(before)
    }
}

impl Baseline {
    /// For a project without tests that run here: makes the place ready for a new one. `Err` says why
    /// none can run there.
    fn without_tests(workspace: &Path, bench: &mut Bench, runs: &TestRuns) -> Result<Self, String> {
        bench.set_up(workspace, runs, &[])?;
        let runner = TestCommand {
            text: "node -e \"require('node:test')\"".to_owned(),
            tests: true,
        };
        let job = Job {
            commands: &[runner],
            plain: true,
            ..Job::default()
        };
        let run = bench.run(workspace, runs, job)?;
        if run.status != Some(0) {
            let version = run.machine.iter().find(|line| line.starts_with('v'));
            let node = version.map_or_else(String::new, |version| format!(" {version}"));
            return Err(format!(
                "the project has no test runner, and neither has its Node{node}"
            ));
        }
        Ok(Self {
            whole: false,
            by_exit_code: true,
            plain: false,
            problem: None,
            partial: None,
            set_up: Vec::new(),
            run,
        })
    }
}

impl TestCounts {
    fn of(run: &TestRun) -> Self {
        let count = |state| run.tests.iter().filter(|test| test.state == state).count();
        Self {
            passed: count(TestState::Passed),
            failed: count(TestState::Failed),
            skipped: count(TestState::Skipped),
        }
    }
}

/// What the whole suite says of a change.
#[derive(Debug)]
pub struct Judgement {
    pub suite: TestSuite,
    /// Why the change is no fix.
    pub rejection: Option<String>,
    /// Why its new test cannot stay.
    pub test_problem: Option<String>,
}

fn same_test(one: &TestResult, other: &TestResult) -> bool {
    one.file == other.file && one.name == other.name
}

/// Whether two runs ended with the same words, but for their numbers.
fn same_end(one: &TestRun, other: &TestRun) -> bool {
    let words = |run: &TestRun| run.complaint().replace(|ch: char| ch.is_ascii_digit(), "");
    one.status == other.status && words(one) == words(other)
}

/// What the tests of one name in one file answered, and the message of one that failed.
#[derive(Debug, Default)]
struct Tally<'a> {
    passed: usize,
    skipped: usize,
    failed: Option<&'a str>,
    linter: bool,
}

type Tallies<'a> = BTreeMap<(&'a str, &'a str), Tally<'a>>;

fn tally<'a>(run: &'a TestRun, name: impl Fn(&'a TestResult) -> &'a str) -> Tallies<'a> {
    let mut tallies = Tallies::new();
    for test in &run.tests {
        let tally = tallies.entry((test.file.as_str(), name(test))).or_default();
        tally.linter = test.linter;
        match test.state {
            TestState::Passed => tally.passed += 1,
            TestState::Skipped => tally.skipped += 1,
            TestState::Failed => tally.failed = Some(&test.message),
        }
    }
    tallies
}

/// The command that starts `runner`, with its options and without the files it names.
fn runner_alone(command: &str, runner: &str) -> String {
    let starts = |word: &str| {
        let name = word.rsplit('/').next().unwrap_or(word);
        name.split('.').next() == Some(runner)
    };
    let mut words = command.split_whitespace();
    let mut kept = Vec::new();
    for word in words.by_ref() {
        kept.push(word);
        if starts(word) {
            break;
        }
    }
    let mut previous = "";
    for word in words {
        let value = previous.starts_with('-') && !previous.contains('=');
        if value || word.starts_with('-') || word == "run" {
            kept.push(word);
        }
        previous = word;
    }
    kept.join(" ")
}

#[cfg(test)]
mod tests {
    use super::TestState::{Failed, Passed, Skipped};
    use super::*;
    use std::time::Duration;

    const FILE: &str = "test/app.test.js";
    const NEW: &str = "test/new.test.js";

    fn test(name: &str, state: TestState) -> TestResult {
        TestResult {
            file: FILE.to_owned(),
            name: name.to_owned(),
            state,
            message: format!("Error: {name} broke"),
            linter: false,
        }
    }

    fn run(status: i32, tests: &[(&str, TestState)]) -> TestRun {
        let tests = tests.iter().map(|(name, state)| test(name, *state));
        TestRun {
            status: Some(status),
            took: Duration::from_secs(1),
            framework: Some("jest".to_owned()),
            tests: tests.collect(),
            output: "Command failed".to_owned(),
            ..TestRun::default()
        }
    }

    /// `run`, and in it the new test.
    fn with_new(mut run: TestRun, state: TestState) -> TestRun {
        run.tests.push(TestResult {
            file: NEW.to_owned(),
            ..test("attack", state)
        });
        run
    }

    fn stopped() -> TestRun {
        TestRun {
            status: None,
            ..run(0, &[])
        }
    }

    fn project(before: TestRun) -> ProjectTests {
        let manifest = serde_json::json!({ "scripts": { "test": "jest" } });
        ProjectTests {
            workspace: PathBuf::new(),
            package: TestPackage {
                folder: PathBuf::new(),
                installed_from: PathBuf::new(),
                manager: PackageManager::Npm,
                script: TestScript::read(&manifest, "npm test").unwrap(),
                packages: BTreeSet::new(),
                variables: String::new(),
            },
            bench: Bench::in_image("", "none"),
            runs: Arc::new(TestRuns::new(Some(Duration::from_secs(10)))),
            before: Baseline {
                by_exit_code: before.tests.is_empty(),
                run: before,
                whole: false,
                plain: false,
                problem: None,
                partial: None,
                set_up: Vec::new(),
            },
            silent: None,
            launch: None,
        }
    }

    /// Judges a change whose runs answer `answers`, and nothing but these runs.
    fn judged(before: &TestRun, test: Option<&str>, answers: &[(With, TestRun)]) -> Judgement {
        let left = std::cell::Cell::new(answers);
        let judgement = project(before.clone()).verdict(test, |with| {
            let ((expected, answer), rest) = left.get().split_first().unwrap();
            left.set(rest);
            assert_eq!(with, *expected);
            Ok(answer.clone())
        });
        assert_eq!(left.get().len(), 0, "{judgement:?}");
        judgement
    }

    /// What the left-out check of a project says of a change that passed `suite`: `answers` are the
    /// exit codes and the outputs of its runs, and nothing but these runs.
    fn checked(
        suite: SuiteOutcome,
        test: bool,
        answers: &[(With, Option<i32>, &str)],
    ) -> Result<Judgement, String> {
        let mut project = project(run(0, &[]));
        project.package.script.checks = vec!["npx check".to_owned()];
        let judgement = Judgement {
            suite: TestSuite {
                reason: None,
                ..TestSuite::without_run(suite, "")
            },
            rejection: None,
            test_problem: None,
        };
        let left = std::cell::Cell::new(answers);
        let checked = project.checked(judgement, test, |with, check| {
            let ((expected, status, output), rest) = left.get().split_first().unwrap();
            left.set(rest);
            assert_eq!((with, check), (*expected, "npx check"));
            Some(TestRun {
                status: *status,
                output: (*output).to_owned(),
                ..TestRun::default()
            })
        });
        assert_eq!(left.get().len(), 0, "{checked:?}");
        checked
    }

    fn reason(judgement: &Judgement) -> &str {
        judgement.suite.reason.as_deref().unwrap_or_default()
    }

    #[test]
    fn a_new_test_alone_gets_little_more_time_than_the_suite_took() {
        let tests = project(run(0, &[("a", TestState::Passed)]));
        assert_eq!(tests.time_of_a_new_test(), Duration::from_secs(47));
    }

    #[test]
    fn one_run_is_enough_when_no_test_seems_broken() {
        let green = run(0, &[("a", Passed), ("b", Passed)]);
        let answer = [(With::ChangeAndTest, with_new(green.clone(), Passed))];
        let judgement = judged(&green, Some(NEW), &answer);
        assert_eq!(judgement.suite.outcome, SuiteOutcome::Passed);
        assert_eq!(judgement.suite.reason, None);
        let passed =
            |suite: &TestSuite| [suite.before, suite.after].map(|counts| counts.unwrap().passed);
        assert_eq!(passed(&judgement.suite), [2, 3]);
        assert_eq!((judgement.rejection, judgement.test_problem), (None, None));

        // A test that is skipped with the change is not broken.
        let skips = run(0, &[("a", Skipped), ("b", Passed)]);
        let judgement = judged(&green, None, &[(With::ChangeAndTest, skips)]);
        assert_eq!(judgement.suite.outcome, SuiteOutcome::Passed);

        for (before, after, why) in [
            (
                run(1, &[("a", Failed), ("b", Passed)]),
                run(1, &[("a", Failed), ("b", Passed)]),
                "these tests fail without the change too: test/app.test.js > a",
            ),
            (
                green.clone(),
                TestRun {
                    output: "Jest: coverage threshold for lines (90%) not met: 88%\nDone"
                        .to_owned(),
                    ..run(1, &[("a", Passed), ("b", Passed)])
                },
                "the command ends with an error: Jest: coverage threshold for lines (90%) not met: 88%",
            ),
        ] {
            let judgement = judged(&before, None, &[(With::ChangeAndTest, after)]);
            assert_eq!(judgement.suite.outcome, SuiteOutcome::NoNewFailures);
            assert!(reason(&judgement).ends_with(why), "{}", reason(&judgement));
            assert_eq!(judgement.rejection, None);
        }
    }

    #[test]
    fn a_test_is_broken_when_it_fails_twice_and_passes_without_the_change() {
        let green = run(0, &[("a", Passed), ("b", Passed)]);
        let red = run(1, &[("a", Passed), ("b", Failed)]);
        let gone = run(0, &[("a", Passed)]);
        let twice = |answer: &TestRun, without: &TestRun| {
            let answers = [
                (With::ChangeAndTest, with_new(answer.clone(), Passed)),
                (With::Change, answer.clone()),
                (With::Nothing, without.clone()),
            ];
            judged(&green, Some(NEW), &answers)
        };
        let silent = |status, tests: &[(&str, TestState)]| TestRun {
            silent: true,
            ..run(status, tests)
        };
        let killed = silent(137, &[]);
        let cut_off = silent(137, &[("a", Passed)]);
        // A run without an answer excuses nothing.
        for without in [
            &green,
            &stopped(),
            &killed,
            &cut_off,
            &silent(1, &[("", Failed)]),
        ] {
            for (answer, why) in [
                (&red, "Error: b broke"),
                (&gone, "it does not run any more"),
            ] {
                let judgement = twice(answer, without);
                assert_eq!(judgement.suite.outcome, SuiteOutcome::Failed);
                assert_eq!(judgement.suite.new_failures, ["test/app.test.js > b"]);
                assert!(judgement.rejection.unwrap().contains(why));
            }
        }
        // It can run only once.
        let judgement = twice(&red, &red);
        assert_eq!(judgement.suite.outcome, SuiteOutcome::NoNewFailures);
        assert!(reason(&judgement).ends_with("without the change too: test/app.test.js > b"));
        assert_eq!((judgement.rejection, judgement.test_problem), (None, None));
        // Then no test runs, with the change and without it, and both end in the same way.
        let ended = silent(1, &[]);
        let judgement = twice(&ended, &ended);
        assert_eq!(judgement.suite.outcome, SuiteOutcome::NoNewFailures);
        assert_eq!((judgement.rejection, judgement.test_problem), (None, None));
        assert_eq!(twice(&ended, &killed).suite.outcome, SuiteOutcome::Failed);
        let says = |output: &str| TestRun {
            output: output.to_owned(),
            ..silent(1, &[])
        };
        for (now, then, outcome) in [
            (
                "Error: port 4001 is taken",
                "Error: port 4002 is taken",
                SuiteOutcome::NoNewFailures,
            ),
            (
                "SyntaxError: Unexpected token ')'",
                "Error: ENOSPC: no space left on device",
                SuiteOutcome::Failed,
            ),
        ] {
            assert_eq!(twice(&says(now), &says(then)).suite.outcome, outcome);
        }

        // It fails now and then, and so does another one.
        let other = run(1, &[("a", Failed), ("b", Passed)]);
        for second in [green.clone(), other] {
            let answers = [
                (With::ChangeAndTest, with_new(red.clone(), Passed)),
                (With::Change, second),
                (With::ChangeAndTest, with_new(green.clone(), Passed)),
            ];
            let judgement = judged(&green, Some(NEW), &answers);
            assert_eq!(judgement.suite.outcome, SuiteOutcome::Passed);
            assert_eq!((judgement.rejection, judgement.test_problem), (None, None));
        }
    }

    #[test]
    fn tests_of_one_name_are_not_one_test() {
        let both = |file: &str, states: [TestState; 2]| {
            let mut both = run(1, &[("a", states[0]), ("a", states[1])]);
            both.tests[1].file = file.to_owned();
            both
        };
        let [own, other] = ["test/app.test.js", "test/other.test.js"];
        // One of two in a file.
        let green = both(own, [Passed, Passed]);
        let red = both(own, [Passed, Failed]);
        let answers = [
            (With::ChangeAndTest, red.clone()),
            (With::Change, red),
            (With::Nothing, green.clone()),
        ];
        let judgement = judged(&green, None, &answers);
        assert_eq!(judgement.suite.new_failures, ["test/app.test.js > a"]);
        // Each in its file, and none of them fails twice.
        let answers = [
            (With::ChangeAndTest, both(other, [Failed, Passed])),
            (With::Change, both(other, [Passed, Failed])),
        ];
        let judgement = judged(&both(other, [Passed, Passed]), None, &answers);
        assert_eq!(judgement.rejection, None);
    }

    #[test]
    fn a_file_that_does_not_load_breaks_its_tests() {
        let unloaded = run(1, &[("", Failed)]);
        let green = run(0, &[("a", Passed)]);
        let answers = [
            (With::ChangeAndTest, unloaded.clone()),
            (With::Change, unloaded),
            (With::Nothing, green.clone()),
        ];
        let judgement = judged(&green, None, &answers);
        assert_eq!(judgement.suite.new_failures, ["test/app.test.js > a"]);
        assert!(judgement.rejection.unwrap().contains("Error:  broke"));
    }

    #[test]
    fn a_hook_that_fails_only_with_the_change_breaks_what_it_keeps_from_running() {
        let hook = "group \"before all\" hook for \"b\"";
        let green = run(0, &[("a", Passed), ("b", Passed)]);
        let of_no_file = |name: &str, tests: &[(&str, TestState)]| {
            let mut run = run(1, tests);
            run.tests.push(TestResult {
                file: String::new(),
                ..test(name, Failed)
            });
            run
        };
        let judge = |before: &TestRun, after: &TestRun, without: &TestRun| {
            let answers = [
                (With::ChangeAndTest, after.clone()),
                (With::Change, after.clone()),
                (With::Nothing, without.clone()),
            ];
            judged(before, None, &answers)
        };
        for (after, broken, why) in [
            // Vitest, Mocha, and Mocha with a hook above all files.
            (
                run(1, &[("a", Passed), ("b", Skipped), ("", Failed)]),
                "test/app.test.js > b",
                "Error:  broke",
            ),
            (
                run(1, &[("a", Passed), (hook, Failed)]),
                "test/app.test.js > b",
                "hook for \"b\" broke",
            ),
            (
                of_no_file(hook, &[("a", Passed)]),
                "test/app.test.js > b",
                "hook for \"b\" broke",
            ),
            // One that runs behind the tests.
            (
                run(1, &[("a", Passed), ("b", Passed), ("", Failed)]),
                "test/app.test.js",
                "Error:  broke",
            ),
        ] {
            let judgement = judge(&green, &after, &green);
            assert_eq!(judgement.suite.outcome, SuiteOutcome::Failed, "{after:?}");
            assert_eq!(judgement.suite.new_failures, [broken]);
            let rejection = judgement.rejection.unwrap();
            assert!(rejection.contains(why), "{rejection}");
            // It fails without the change too.
            let judgement = judge(&green, &after, &after);
            assert_eq!(judgement.suite.outcome, SuiteOutcome::NoNewFailures);
            assert!(reason(&judgement).starts_with("this fails now without the change too: "));
        }
        let ends = of_no_file("\"after all\" hook", &[("a", Passed), ("b", Passed)]);
        let judgement = judge(&green, &ends, &green);
        assert_eq!(judgement.suite.outcome, SuiteOutcome::Failed);
        // It was there before, and so was the test that did not run.
        let before = run(1, &[("a", Passed), ("b", Skipped), ("", Failed)]);
        let judgement = judged(&before, None, &[(With::ChangeAndTest, before.clone())]);
        assert_eq!(judgement.suite.outcome, SuiteOutcome::NoNewFailures);
        // The tests have new names in each run.
        let [before, without] = ["id 1", "id 3"].map(|name| run(0, &[(name, Passed)]));
        let after = run(1, &[("id 2", Skipped), ("", Failed)]);
        let judgement = judge(&before, &after, &without);
        assert_eq!(judgement.suite.outcome, SuiteOutcome::Failed);
        let [before, after] = ["id 1", "id 2"].map(|name| run(1, &[(name, Failed), ("b", Passed)]));
        let judgement = judged(&before, None, &[(With::ChangeAndTest, after)]);
        assert_eq!(judgement.suite.outcome, SuiteOutcome::NoNewFailures);
    }

    #[test]
    fn a_part_without_names_is_excused_only_by_the_same_end() {
        let ends = |status, output: &str, tests| TestRun {
            output: output.to_owned(),
            ..run(status, tests)
        };
        let both = [("a", Passed), ("b", Passed)];
        let judge = |after: &TestRun, without: TestRun| {
            let mut tests = project(run(0, &both));
            tests.before.by_exit_code = true;
            tests.verdict(None, |with| {
                Ok(match with {
                    With::Nothing => without.clone(),
                    _ => after.clone(),
                })
            })
        };
        let red = ends(1, "Error: 3 of 9 numbers are wrong", &both);
        for (without, outcome) in [
            (ends(0, "", &both), SuiteOutcome::Failed),
            (ends(137, "Killed", &both), SuiteOutcome::Failed),
            (ends(1, "Error: no database", &both), SuiteOutcome::Failed),
            (
                ends(2, "Error: 3 of 9 numbers are wrong", &both),
                SuiteOutcome::Failed,
            ),
            (
                ends(1, "Error: 4 of 9 numbers are wrong", &both),
                SuiteOutcome::NoNewFailures,
            ),
        ] {
            let judgement = judge(&red, without);
            assert_eq!(judgement.suite.outcome, outcome);
            assert_eq!(judgement.suite.new_failures, Vec::<String>::new());
        }
        // The part that failed stopped the other one.
        let red = ends(1, "", &[("b", Failed)]);
        let judgement = judge(&red, run(0, &both));
        assert_eq!(judgement.suite.new_failures, ["test/app.test.js > b"]);
    }

    #[test]
    fn tests_with_new_names_in_each_run_are_counted() {
        let [before, first, second, third] = ["1", "2", "3", "4"]
            .map(|name| run(0, &[(&format!("id {name}"), Passed), ("b", Passed)]));
        let answers = |first: &TestRun, second: &TestRun| {
            [
                (With::ChangeAndTest, first.clone()),
                (With::Change, second.clone()),
                (With::Nothing, third.clone()),
            ]
        };
        let judgement = judged(&before, None, &answers(&first, &second));
        assert_eq!(judgement.suite.outcome, SuiteOutcome::Passed);

        let worse = run(1, &[("id 5", Failed), ("b", Passed)]);
        let judgement = judged(&before, None, &answers(&worse, &worse));
        assert_eq!(judgement.suite.outcome, SuiteOutcome::Failed);
        assert_eq!(judgement.suite.new_failures, ["test/app.test.js > id 5"]);
    }

    #[test]
    fn a_linter_that_runs_as_a_test_breaks_nothing() {
        let linted = |status, name: &str, state| {
            let mut run = run(status, &[("a", Passed), (name, state)]);
            run.tests.last_mut().unwrap().linter = true;
            run
        };
        let after = linted(1, "no-unused-vars", Failed);
        let before = linted(0, "ESLint", Passed);
        let judgement = judged(&before, None, &[(With::ChangeAndTest, after)]);
        assert_eq!(judgement.suite.outcome, SuiteOutcome::NoNewFailures);
        assert!(
            reason(&judgement)
                .contains("a linter that runs as one fails: test/app.test.js > no-unused-vars")
        );
        // The name of a test is no excuse for its failure.
        let green = run(0, &[("eslint", Passed)]);
        let red = run(1, &[("eslint", Failed)]);
        let answers = [
            (With::ChangeAndTest, red.clone()),
            (With::Change, red),
            (With::Nothing, green.clone()),
        ];
        let judgement = judged(&green, None, &answers);
        assert_eq!(judgement.suite.outcome, SuiteOutcome::Failed);
    }

    #[test]
    fn a_check_that_the_tests_run_without_is_looked_at_too() {
        use SuiteOutcome::{Failed, NoNewFailures, NotRun, Passed};
        use With::{Change, ChangeAndTest, Nothing};
        const TYPES: &str =
            "\nsrc/a.ts(2,7): error TS2322: Type 'string'.\nsrc/b.ts(1,1): error TS1005.\n";
        const STYLE: &str = "standard: Use it\n\n/app/a.js\n  2:80  error  Missing semicolon\n";
        // All is well, or as bad as before, or nobody knows.
        for answers in [
            vec![(ChangeAndTest, Some(0), "")],
            vec![(ChangeAndTest, Some(1), TYPES), (Nothing, Some(1), TYPES)],
            vec![(ChangeAndTest, None, "")],
            vec![(ChangeAndTest, Some(1), TYPES), (Nothing, None, "")],
            vec![
                (ChangeAndTest, Some(1), TYPES),
                (Nothing, Some(0), ""),
                (Change, None, ""),
            ],
        ] {
            let judgement = checked(Passed, true, &answers).unwrap();
            assert_eq!(judgement.suite.outcome, Passed, "{answers:?}");
            assert_eq!(judgement.rejection, None, "{answers:?}");
        }
        // The project does not compile with the change.
        let by_the_change = [
            (ChangeAndTest, Some(2), "a.test.ts(1,1): error TS7016."),
            (Nothing, Some(0), ""),
            (Change, Some(2), TYPES),
        ];
        let judgement = checked(NoNewFailures, true, &by_the_change).unwrap();
        assert_eq!(judgement.suite.outcome, Failed);
        assert_eq!(
            reason(&judgement),
            "the project's `npx check` passed before the change and fails with it: \
             src/a.ts(2,7): error TS2322: Type 'string'."
        );
        let rejection = judgement.rejection.unwrap();
        assert!(rejection.contains("src/b.ts(1,1)"), "{rejection}");
        let without_a_test = [(Change, Some(2), TYPES), (Nothing, Some(0), "")];
        let judgement = checked(Passed, false, &without_a_test).unwrap();
        assert_eq!(judgement.suite.outcome, Failed);
        // Only the new test does not.
        let by_the_test = [
            (ChangeAndTest, Some(2), TYPES),
            (Nothing, Some(0), ""),
            (Change, Some(0), ""),
        ];
        assert_eq!(
            checked(Passed, true, &by_the_test).unwrap_err(),
            "the project's `npx check` fails when it is there: \
             src/a.ts(2,7): error TS2322: Type 'string'."
        );
        // A linter breaks nothing.
        let style = [
            (ChangeAndTest, Some(1), STYLE),
            (Nothing, Some(0), ""),
            (Change, Some(0), ""),
        ];
        let judgement = checked(Passed, true, &style).unwrap();
        assert_eq!(judgement.suite.outcome, NoNewFailures);
        assert_eq!(judgement.rejection, None);
        assert_eq!(
            reason(&judgement),
            "no test is broken, but the project's `npx check` fails with the change: \
             /app/a.js:2:80 error Missing semicolon"
        );
        // Nothing to add to a suite that did not answer.
        assert_eq!(checked(NotRun, true, &[]).unwrap().suite.outcome, NotRun);
    }

    #[test]
    fn a_change_that_makes_the_tests_hang_is_no_fix() {
        let quick = run(0, &[("a", Passed)]);
        let late = "with the change the project's tests do not finish within 10 seconds";
        let twice = [(With::ChangeAndTest, stopped()), (With::Change, stopped())];
        let judgement = judged(&quick, Some(NEW), &twice);
        assert_eq!(judgement.suite.outcome, SuiteOutcome::Failed);
        assert_eq!(judgement.suite.after, None);
        assert_eq!(judgement.rejection.as_deref(), Some(late));

        // What failed in the first run may be what keeps the second one from ending.
        let red = run(1, &[("a", Failed)]);
        let once = |first: &TestRun, now: &TestRun| {
            let answers = [
                (With::ChangeAndTest, first.clone()),
                (With::Change, stopped()),
                (With::Nothing, now.clone()),
            ];
            judged(&quick, Some(NEW), &answers)
        };
        let judgement = once(&red, &quick);
        assert_eq!(judgement.suite.outcome, SuiteOutcome::Failed);
        assert!(judgement.rejection.unwrap().contains("Error: a broke"));
        let judgement = once(&with_new(red.clone(), Passed), &red);
        assert_eq!(judgement.suite.outcome, SuiteOutcome::NoNewFailures);
        assert_eq!(judgement.rejection, None);
        // Only the new test did not pass in it.
        let answers = [
            (With::ChangeAndTest, with_new(quick.clone(), Skipped)),
            (With::Change, stopped()),
        ];
        let judgement = judged(&quick, Some(NEW), &answers);
        assert_eq!(judgement.rejection.as_deref(), Some(late));

        // Tests that are slow without the change say nothing.
        let slow = TestRun {
            took: Duration::from_secs(6),
            ..quick.clone()
        };
        for answers in [
            vec![(With::ChangeAndTest, stopped())],
            vec![(With::ChangeAndTest, red), (With::Change, stopped())],
        ] {
            let judgement = judged(&slow, Some(NEW), &answers);
            assert_eq!(judgement.suite.outcome, SuiteOutcome::NotRun);
            assert_eq!(reason(&judgement), late);
            assert_eq!(judgement.rejection, None);
        }
    }

    #[test]
    fn a_new_test_that_disturbs_the_others_does_not_stay() {
        let green = run(0, &[("a", Passed), ("b", Passed)]);
        let disturbed = run(1, &[("a", Failed), ("b", Passed)]);
        for (answer, why) in [
            (
                with_new(disturbed, Passed),
                "`test/app.test.js > a` fails when it is there: Error: a broke",
            ),
            (
                with_new(green.clone(), Failed),
                "`attack` fails among the project's tests: Error: attack broke",
            ),
            (
                with_new(green.clone(), Skipped),
                "`attack` fails among the project's tests: Error: attack broke",
            ),
            (
                stopped(),
                "`the test command` fails when it is there: it does not finish in time",
            ),
        ] {
            let answers = [
                (With::ChangeAndTest, answer.clone()),
                (With::Change, green.clone()),
                (With::ChangeAndTest, answer),
            ];
            let judgement = judged(&green, Some(NEW), &answers);
            assert_eq!(judgement.test_problem.as_deref(), Some(why));
            assert_eq!(judgement.rejection, None);
            assert_eq!(judgement.suite.outcome, SuiteOutcome::Passed);
            // Without the new test.
            assert_eq!(judgement.suite.after.unwrap().passed, 2);
        }
    }

    #[test]
    fn a_new_test_that_only_its_own_command_runs_stays() {
        let alone = "the new test runs only with its own command";
        let failing = "these tests fail without the change too: test/app.test.js > b";
        for (state, reason) in [
            (Passed, alone.to_owned()),
            (Failed, format!("{failing}; {alone}")),
        ] {
            let same = run(i32::from(state == Failed), &[("a", Passed), ("b", state)]);
            let judgement = judged(&same, Some(NEW), &[(With::ChangeAndTest, same.clone())]);
            assert_eq!(judgement.suite.reason, Some(reason));
            assert_eq!(judgement.test_problem, None);
        }
    }

    #[test]
    fn without_names_only_the_exit_code_counts() {
        let [green, red, killed] = [0, 2, 137].map(|status| TestRun {
            silent: true,
            ..run(status, &[])
        });
        let judgement = judged(&green, None, &[(With::ChangeAndTest, green.clone())]);
        let suite = &judgement.suite;
        assert_eq!(suite.outcome, SuiteOutcome::Passed);
        assert_eq!(suite.framework.as_deref(), Some("script"));
        assert_eq!((suite.before, suite.after), (None, None));
        let answers = |without: &TestRun| {
            [
                (With::ChangeAndTest, red.clone()),
                (With::Change, red.clone()),
                (With::Nothing, without.clone()),
            ]
        };
        let judgement = judged(&green, None, &answers(&green));
        assert_eq!(judgement.suite.outcome, SuiteOutcome::Failed);
        assert!(reason(&judgement).ends_with("fail with it: Command failed"));
        assert!(
            judgement
                .rejection
                .unwrap()
                .contains("- the test command\n  Command failed")
        );
        let judgement = judged(&green, None, &answers(&red));
        assert_eq!(judgement.suite.outcome, SuiteOutcome::NoNewFailures);
        let judgement = judged(&green, None, &answers(&killed));
        assert_eq!(judgement.suite.outcome, SuiteOutcome::Failed);
    }

    #[test]
    fn a_suite_that_cannot_run_says_nothing_about_a_change() {
        let mut tests = project(run(1, &[]));
        tests.before.problem = Some("the tests fail without any change: no database".to_owned());
        let judgement = tests.verdict(Some(NEW), |_| Err("it ran".to_owned()));
        assert_eq!(judgement.suite.outcome, SuiteOutcome::NotRun);
        assert!(reason(&judgement).ends_with("no database"));
        assert_eq!((judgement.rejection, judgement.test_problem), (None, None));

        let judgement =
            project(run(0, &[("a", Passed)])).verdict(None, |_| Err("used up".to_owned()));
        assert_eq!(judgement.suite.outcome, SuiteOutcome::NotRun);
        assert_eq!(reason(&judgement), "used up");
    }

    /// Runs the tests of a package with this script and these files on this machine, twice for one
    /// scan.
    #[cfg(unix)]
    fn started(
        script: &str,
        files: &[(&str, &str)],
        seconds: u64,
    ) -> Option<Result<ProjectTests, Box<NoPlace>>> {
        if Command::new("npm").arg("--version").output().is_err() {
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let manifest = serde_json::json!({ "name": "server", "scripts": { "test": script } });
        let manifest = [("package.json", manifest.to_string())];
        let manifest = manifest.iter().map(|(path, text)| (*path, text.as_str()));
        for (path, content) in manifest.chain(files.iter().copied()) {
            use std::os::unix::fs::PermissionsExt;
            let path = dir.path().join("server").join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, content).unwrap();
            std::fs::set_permissions(path, PermissionsExt::from_mode(0o755)).unwrap();
        }
        let runs = Arc::new(TestRuns::new(Some(Duration::from_secs(seconds))));
        let start = || {
            let bench = Ok(Bench::in_folder(dir.path()));
            let installed = Some(Path::new("server"));
            ProjectTests::start(dir.path(), "server/app.js", installed, None, &runs, bench)
        };
        let took = |tests: &ProjectTests| tests.silent.is_none().then_some(tests.before.run.took);
        let first = start().ok().and_then(|tests| took(&tests));
        let again = start();
        // The second fix of a scan does not run them again.
        assert_eq!(first, again.as_ref().ok().and_then(took));
        Some(again)
    }

    #[cfg(unix)]
    #[test]
    fn a_suite_that_gives_no_answer_without_a_change_says_why() {
        let late = "the tests did not finish within 2 seconds, without any change";
        let circle = "the test script calls itself, or more than 100 others";
        let none = "the test script of the project runs no test";
        let left_out = "the test script runs none of the project's test files in a temporary copy";
        // A test file, and a stand-in for Jest that does not find it.
        let jest = "node_modules/jest/bin/jest.js";
        let finds_none = "console.log('No tests found, exiting with code 1');\nprocess.exit(1);\n";
        let files = [
            (jest, finds_none),
            ("app.test.js", "test('a', () => {});\n"),
        ];
        for (script, files, seconds, outcome, why) in [
            ("sleep 30", &[][..], 2, SuiteOutcome::NotRun, late),
            ("npm test", &[], 60, SuiteOutcome::NotRun, circle),
            ("node --test", &[], 60, SuiteOutcome::NotFound, none),
            (
                &format!("node {jest}"),
                &files,
                60,
                SuiteOutcome::NotRun,
                left_out,
            ),
        ] {
            let Some(started) = started(script, files, seconds) else {
                return;
            };
            // They judge no change, and the first new test has a place all the same.
            let suite = started.unwrap().judge(&[], None, None).suite;
            assert_eq!(
                (suite.outcome, suite.reason.as_deref()),
                (outcome, Some(why))
            );
            assert_eq!(suite.command.as_deref(), Some("cd server && npm test"));
            assert_eq!((suite.before, suite.after), (None, None));
        }
        let suite = started("node server.js", &[], 60).unwrap();
        let why = "no package.json above server/app.js has a `test` script that runs tests";
        assert!(suite.is_ok());
        let suite = started("eslint .", &[], 60).unwrap().unwrap();
        let suite = suite.judge(&[], None, None).suite;
        assert_eq!(suite.outcome, SuiteOutcome::NotFound);
        assert_eq!(suite.reason.as_deref(), Some(why));
        let red = started("echo 'Error: no database' && test -f db", &[], 60)
            .unwrap()
            .unwrap();
        let suite = red.judge(&[], None, None).suite;
        assert_eq!(suite.outcome, SuiteOutcome::NotRun);
        let why = "the tests fail without any change: Error: no database";
        assert_eq!(suite.reason.as_deref(), Some(why));
    }

    #[cfg(unix)]
    #[test]
    fn a_new_test_runs_also_where_the_others_do_not_end() {
        let open = "require('node:test')('waits', (t, done) => setTimeout(done, 60000));\n";
        let new = "require('node:test')('is new', () => {});\n";
        let late = "the tests did not finish within 3 seconds, without any change";
        for (script, own, commands) in [
            // Its runner is known, and it runs one file alone.
            (
                "node --test",
                Some(OF_NODE),
                &[
                    "cd server && npm test -- new.test.js",
                    "cd server && node --test new.test.js",
                ][..],
            ),
            ("sleep 30", None, &["cd server && node --test new.test.js"]),
        ] {
            let Some(tests) = started(script, &[("open.test.js", open)], 3) else {
                return;
            };
            let tests = tests.unwrap();
            assert_eq!(tests.own_runner(), own, "{script}");
            assert_eq!(tests.commands_for("server/new.test.js"), commands);
            let file = [("server/new.test.js".to_owned(), new.to_owned())];
            let run = tests
                .run(&file, None, commands.last().unwrap(), false)
                .unwrap();
            assert_eq!(
                (run.status, run.tests.len()),
                (Some(0), 1),
                "{}",
                run.output
            );
            let judgement = tests.judge(&[], None, None);
            assert_eq!(judgement.suite.outcome, SuiteOutcome::NotRun);
            assert_eq!(judgement.suite.reason.as_deref(), Some(late));
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_old_node_has_no_place_for_a_first_test() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let programs = dir.path().join("bin");
        std::fs::create_dir(&programs).unwrap();
        // It knows its version, and no module `node:test`.
        let node = "#!/bin/sh\n[ $1 = --version ] && echo v16.20.2\n";
        std::fs::write(programs.join("node"), node).unwrap();
        std::fs::set_permissions(programs.join("node"), PermissionsExt::from_mode(0o755)).unwrap();
        let mut bench = Bench::in_folder(dir.path());
        if let Bench::Local { env, .. } = &mut bench {
            let path = format!("{}:/usr/bin:/bin", programs.display());
            env.push(("PATH".to_owned(), path));
        }
        let runs = Arc::new(TestRuns::new(Some(Duration::from_secs(60))));
        let place = ProjectTests::start(dir.path(), "app.js", None, None, &runs, Ok(bench));
        let NoPlace { suite, reason } = *place.unwrap_err();
        assert_eq!(suite.outcome, SuiteOutcome::NotFound);
        let why = "the project has no test runner, and neither has its Node v16.20.2";
        assert_eq!(reason, why);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_test_that_runs_alone_is_told_of_no_service() {
        let mut tests = match started("node --test", &[], 60) {
            Some(tests) => tests.unwrap(),
            None => return,
        };
        tests.launch = Some(Launch {
            variables: vec!["MONGO_URL".to_owned(), "REDIS_URL".to_owned()],
            ..Launch::default()
        });
        if let Bench::Local { env, .. } = &mut tests.bench {
            env.push(("MONGO_URL".to_owned(), "mongodb://mongo".to_owned()));
        }
        let show = "echo \"${MONGO_URL-none} ${npm_package_name-none}\"";
        let said = |alone| tests.run(&[], None, show, alone).unwrap().output;
        assert_eq!(
            [said(false), said(true)],
            ["mongodb://mongo none", "none none"]
        );
        // Its command makes what it needs first.
        let after =
            |folder: &str, command| tests.after(Path::new(folder), "npm run build", command);
        let test = "cd server && node --test a.test.js";
        assert_eq!(
            after("server", test),
            "cd server && npm run build && node --test a.test.js"
        );
        assert_eq!(
            after("web", test),
            format!("(cd web && npm run build) && {test}")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_script_that_fails_only_with_the_options_of_this_tool_runs_as_it_is() {
        let script = "test -z \"$NODE_OPTIONS\" && test ! -f broken";
        let Some(tests) = started(script, &[], 60) else {
            return;
        };
        let tests = tests.unwrap();
        let change = |file: &str| [(file.to_owned(), String::new())];
        for (file, outcome) in [
            ("server/fixed", SuiteOutcome::Passed),
            ("server/broken", SuiteOutcome::Failed),
        ] {
            let judgement = tests.judge(&change(file), None, None);
            assert_eq!(judgement.suite.outcome, outcome);
            assert_eq!(judgement.suite.framework.as_deref(), Some("script"));
            assert_eq!(
                judgement.rejection.is_some(),
                outcome == SuiteOutcome::Failed
            );
        }
        // One that hides its answer did not fail either.
        let script = "test -z \"$NODE_OPTIONS\" && node -e 0 | node -e 0";
        let tests = started(script, &[], 60).unwrap().unwrap();
        let why = "the project's `cd server && npm test` ends well also when its tests fail";
        assert_eq!(reason(&tests.judge(&[], None, None)), why);
    }

    /// Like Mocha, it tells its reporter of a test before the test has put the file system back, or
    /// nobody does so.
    #[cfg(unix)]
    const RUNNER: &str = "\
        const { existsSync, renameSync } = require('fs');\n\
        const reporter = process.argv.find((arg) => arg.startsWith('--reporter='));\n\
        const tell = {};\n\
        const on = (event, listener) => { tell[event] = listener; };\n\
        new (require(reporter.slice('--reporter='.length)))({ on });\n\
        const test = (name) => ({ file: 'app.test.js', fullTitle: () => name });\n\
        const folder = require('path').dirname(process.env.JSS_TEST_RESULTS);\n\
        const back = () => renameSync(`${folder}-away`, folder);\n\
        const broken = existsSync('broken');\n\
        tell.pass(test('starts'));\n\
        renameSync(folder, `${folder}-away`);\n\
        tell.pass(test('reads a file'));\n\
        if (process.argv.includes('left')) process.on('exit', back);\n\
        else back();\n\
        tell[broken ? 'fail' : 'pass'](test('answers'), new Error('broken'));\n\
        process.exitCode = broken ? 1 : 0;\n\
        if (process.argv.includes('killed')) process.kill(process.pid, 'SIGTERM');\n";

    #[cfg(unix)]
    #[test]
    fn no_result_is_lost_while_a_test_replaces_the_file_system() {
        let mocha = "node_modules/mocha/bin/mocha.js";
        for (script, framework, passed) in [
            (format!("node {mocha}"), "mocha", Some([3, 2])),
            // Nothing can write these: the exit code tells of the one that is broken.
            (format!("node {mocha} left"), "script", None),
            (format!("node {mocha} left || true"), "script", None),
        ] {
            let Some(tests) = started(&script, &[(mocha, RUNNER)], 60) else {
                return;
            };
            let [good, bad] = good_and_bad(&tests.unwrap());
            assert_eq!(good.suite.outcome, SuiteOutcome::Passed, "{script}");
            let suite = bad.suite;
            assert_eq!(suite.outcome, SuiteOutcome::Failed, "{script}");
            assert_eq!(suite.framework.as_deref(), Some(framework));
            let counts = suite.before.zip(suite.after);
            let counts = counts.map(|(before, after)| [before.passed, after.passed]);
            assert_eq!(counts, passed);
        }
    }

    /// Judges a change that breaks nothing, and one that breaks a test.
    #[cfg(unix)]
    fn good_and_bad(tests: &ProjectTests) -> [Judgement; 2] {
        ["server/fixed", "server/broken"].map(|file| {
            let change = [(file.to_owned(), String::new())];
            tests.judge(&change, None, None)
        })
    }

    #[cfg(unix)]
    #[test]
    fn the_projects_own_command_decides_when_its_steps_alone_are_not_green() {
        let mocha = "node_modules/mocha/bin/mocha.js";
        let eslint = "node_modules/eslint/bin/eslint.js";
        let script = format!("node {eslint} && node {mocha}");
        // Without the preload nobody asks it for names.
        let plain = "if (!process.env.NODE_OPTIONS) process.exit(0);";
        for else_it in ["exit(1)", "exit(console.log('0 passing'))"] {
            // Only npm sets it.
            let needs = "npm_execpath";
            let runner = format!("if (!process.env.{needs}) process.{else_it};\n{plain}\n{RUNNER}");
            let Some(tests) = started(&script, &[(eslint, ""), (mocha, &runner)], 60) else {
                return;
            };
            let [good, bad] = good_and_bad(&tests.unwrap());
            assert_eq!(good.suite.outcome, SuiteOutcome::Passed, "{good:?}");
            assert_eq!(bad.suite.outcome, SuiteOutcome::Failed);
            assert_eq!(bad.suite.new_failures, ["app.test.js > answers"]);
            for suite in [good.suite, bad.suite] {
                assert_eq!(suite.command.as_deref(), Some("cd server && npm test"));
            }
        }
        // The runner stays known when it ends well only without the preload.
        let runner = format!("{plain}\n{RUNNER}process.exitCode = 1;\n");
        let tests = started(&script, &[(eslint, ""), (mocha, &runner)], 60).unwrap();
        assert_eq!(tests.unwrap().own_runner(), Some("mocha"));
        // Neither is green.
        let runner = "const own = process.env.npm_execpath;\n\
                      console.log(own ? 'Error: no network' : 'Error: no database');\n\
                      process.exit(1);\n";
        let tests = started(&script, &[(eslint, ""), (mocha, runner)], 60).unwrap();
        let [suite, _] = good_and_bad(&tests.unwrap()).map(|judgement| judgement.suite);
        assert_eq!(suite.outcome, SuiteOutcome::NotRun);
        let why = "the tests fail without any change: Error: no database";
        assert_eq!(suite.reason.as_deref(), Some(why));
        assert_eq!(suite.command, Some(format!("cd server && node {mocha}")));
        // One that ends well in any case decides nothing.
        let runner = RUNNER.replace("tell.pass(test('starts'))", "tell.fail(test('starts'))");
        let script = format!("node {eslint}; node {mocha} || true");
        let tests = started(&script, &[(eslint, ""), (mocha, &runner)], 60).unwrap();
        let [good, bad] = good_and_bad(&tests.unwrap()).map(|judgement| judgement.suite);
        assert_eq!(good.outcome, SuiteOutcome::NoNewFailures);
        assert_eq!(good.framework.as_deref(), Some("mocha"));
        assert_eq!(bad.new_failures, ["app.test.js > answers"]);
    }

    /// One test needs a database, so the own command does not decide. The other ones read what npm
    /// says of the package.
    #[cfg(unix)]
    #[test]
    fn the_tests_know_what_npm_says_of_the_package() {
        let mocha = "node_modules/mocha/bin/mocha.js";
        let known = "\
            const told = Object.entries(process.env).filter(([name]) => /^npm_(pack|life|comm)|^INIT/.test(name));\n\
            const here = require('fs').realpathSync('.');\n\
            const own = JSON.stringify(told.map(([name, value]) => [name, value.replace(here, '.')]).sort());\n\
            const known = own === JSON.stringify(EXPECTED);\n\
            tell[known ? 'pass' : 'fail'](test('knows its package'), new Error(own));\n\
            tell.fail(test('asks the database'), new Error('no database'));\n\
            process.exitCode = 1;\n";
        let expected = serde_json::json!([
            ["INIT_CWD", "."],
            ["npm_command", "test"],
            ["npm_lifecycle_event", "test"],
            ["npm_package_bin_tool", "cli.js"],
            ["npm_package_config_hosts_0", "a b"],
            ["npm_package_config_hosts_1", "it's"],
            ["npm_package_config_port", "8080"],
            ["npm_package_config_quiet", ""],
            ["npm_package_json", "./package.json"],
            ["npm_package_name", "server"],
            ["npm_package_version", "2.1.0"],
        ]);
        let runner = RUNNER.split("tell[broken").next().unwrap().to_owned();
        let runner = runner + &known.replace("EXPECTED", &expected.to_string());
        let manifest = serde_json::json!({
            "name": "server",
            "version": "2.1.0",
            "description": "none of them",
            "config": { "port": 8080, "quiet": false, "hosts": ["a b", "it's"] },
            "bin": { "tool": "cli.js", "other-tool": "other.js" },
            "scripts": { "test": "eslint . && npx mocha" },
        });
        let run = format!("#!/bin/sh\nexec node {mocha} \"$@\"");
        let files = [
            ("package.json", &*manifest.to_string()),
            (mocha, &runner),
            ("node_modules/.bin/mocha", &run),
        ];
        let Some(tests) = started("", &files, 60) else {
            return;
        };
        let tests = tests.unwrap();
        let failed = tests.before.run.failed().map(TestResult::complaint);
        assert_eq!(failed.collect::<Vec<_>>(), ["Error: no database"]);
    }

    #[cfg(unix)]
    #[test]
    fn the_programs_of_the_packages_are_found_and_none_is_fetched() {
        let run = "#!/bin/sh\nexec node node_modules/mocha/bin/mocha.js";
        let lint = "#!/bin/sh\ntest ! -f broken || { echo 'app.js:1:1: broken'; exit 1; }";
        let fetch = "#!/bin/sh\necho \"fetched $*\" >&2; exit 1";
        let quiet = RUNNER.replace("broken ? 'fail' : 'pass'", "'pass'");
        let quiet = quiet.replace("broken ? 1 : 0", "0");
        let files = [
            ("node_modules/mocha/bin/mocha.js", quiet.as_str()),
            ("node_modules/.bin/mocha", run),
            // The packages of a workspace lie in the folder above.
            ("../node_modules/.bin/own", lint),
            ("node_modules/.bin/npx", fetch),
        ];
        let Some(tests) = started("own lint && eslint . || exit 1; mocha", &files, 60) else {
            return;
        };
        let tests = tests.unwrap();
        assert_eq!(tests.own_runner(), Some("mocha"));
        let [good, bad] = good_and_bad(&tests);
        assert_eq!(good.suite.outcome, SuiteOutcome::Passed);
        assert_eq!(
            good.suite.command.as_deref(),
            Some("cd server && npx mocha")
        );
        assert_eq!(bad.suite.outcome, SuiteOutcome::NoNewFailures);
        let why = "no test is broken, but the project's `cd server && own lint` fails with the \
                   change: app.js:1:1: broken";
        assert_eq!(reason(&bad), why);
    }

    #[cfg(unix)]
    #[test]
    fn a_hook_that_fails_is_told_with_its_error() {
        let vitest = "\
            const [fs, path] = [require('fs'), require('path')];\n\
            const option = process.argv.find((arg) => arg.startsWith('--outputFile='));\n\
            const broken = fs.existsSync('broken');\n\
            const test = (title, status) => ({ title, status, fullName: title });\n\
            const tests = [test('starts', 'passed'), test('answers', broken ? 'skipped' : 'passed')];\n\
            const file = { name: path.resolve('app.test.js'), assertionResults: tests, message: '' };\n\
            file.status = broken ? 'failed' : 'passed';\n\
            if (broken) console.error('Error: the hook broke');\n\
            fs.writeFileSync(option.split('=')[1], JSON.stringify({ testResults: [file] }));\n\
            process.exitCode = broken ? 1 : 0;\n";
        let node = "\
            const { after, describe, it } = require('node:test');\n\
            describe('group', () => {\n\
              after(() => {\n\
                if (require('fs').existsSync('broken')) throw new Error('the hook broke');\n\
              });\n\
              it('answers', () => {});\n\
            });\n";
        for (script, file, broken) in [
            (
                "node node_modules/vitest/vitest.js",
                ("node_modules/vitest/vitest.js", vitest),
                "server/app.test.js > answers",
            ),
            (
                "node --test",
                ("app.test.js", node),
                "server/app.test.js > group",
            ),
        ] {
            let Some(tests) = started(script, &[file], 60) else {
                return;
            };
            let [good, bad] = good_and_bad(&tests.unwrap());
            assert_eq!(good.suite.outcome, SuiteOutcome::Passed, "{script}");
            assert_eq!(bad.suite.outcome, SuiteOutcome::Failed, "{script}");
            assert_eq!(bad.suite.new_failures, [broken]);
            let rejection = bad.rejection.unwrap();
            assert!(rejection.contains("Error: the hook broke"), "{rejection}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_suite_that_ends_badly_after_its_tests_still_tells_what_a_change_breaks() {
        let mocha = "node_modules/mocha/bin/mocha.js";
        // A process that is killed says nothing at its end.
        let script = format!("node {mocha} killed");
        let Some(tests) = started(&script, &[(mocha, RUNNER)], 60) else {
            return;
        };
        let [good, bad] = good_and_bad(&tests.unwrap());
        assert_eq!(bad.suite.outcome, SuiteOutcome::Failed);
        assert_eq!(bad.suite.new_failures, ["app.test.js > answers"]);
        assert!(bad.rejection.unwrap().contains("Error: broken"));
        assert_eq!(good.suite.outcome, SuiteOutcome::NotRun);
        let why = "the tests fail without any change: ";
        assert!(reason(&good).starts_with(why), "{}", reason(&good));
        assert_eq!(good.rejection, None);
    }

    #[cfg(unix)]
    #[test]
    fn a_place_that_cannot_be_made_ready_is_the_reason() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = r#"{"scripts":{"test":"node --test"}}"#;
        std::fs::write(dir.path().join("package.json"), manifest).unwrap();
        let mut bench = Bench::in_folder(dir.path());
        if let Bench::Local { build, .. } = &mut bench {
            *build = Some("echo no compiler >&2; exit 1".to_owned());
        }
        let runs = Arc::new(TestRuns::new(Some(Duration::from_secs(60))));
        let installed = Some(Path::new(""));
        let started = ProjectTests::start(dir.path(), "app.js", installed, None, &runs, Ok(bench));
        let suite = started.unwrap().judge(&[], None, None).suite;
        assert_eq!(suite.outcome, SuiteOutcome::NotRun);
        assert!(suite.reason.unwrap().ends_with(" failed: no compiler"));
    }

    #[cfg(unix)]
    #[test]
    fn a_script_that_hides_a_failure_proves_nothing_while_it_is_green() {
        let mocha = "node_modules/mocha/bin/mocha.js";
        let red = RUNNER.replace("tell.pass(test('starts'))", "tell.fail(test('starts'))");
        let ends_well = "the project's `cd server && npm test` ends well also when its tests fail";
        for (runner, more, why) in [
            (RUNNER, "|| node -e 0", ends_well),
            // It was red before.
            (&red, "|| node -e 0", ends_well),
            (
                RUNNER,
                "killed || node -e 'process.exit(3)'",
                "the tests fail without any change: ",
            ),
        ] {
            let script = format!("node {mocha} {more}");
            let Some(tests) = started(&script, &[(mocha, runner)], 60) else {
                return;
            };
            let [good, bad] = good_and_bad(&tests.unwrap());
            assert_eq!(good.suite.outcome, SuiteOutcome::NotRun);
            assert!(reason(&good).starts_with(why), "{}", reason(&good));
            assert_eq!(good.rejection, None);
            assert_eq!(bad.suite.outcome, SuiteOutcome::Failed);
            assert_eq!(bad.suite.new_failures, ["app.test.js > answers"]);
            assert!(bad.rejection.is_some());
        }
    }

    #[test]
    fn a_suite_of_which_only_a_part_answers_says_so() {
        let reason_before = "the tests fail without any change: no database";
        let judged = |silent: bool, after: TestRun, runs: &[With]| {
            let mut tests = project(TestRun {
                silent,
                ..run(1, &[("a", Passed), ("b", Passed)])
            });
            tests.before.by_exit_code = true;
            tests.before.partial = Some(reason_before.to_owned());
            let left = std::cell::Cell::new(runs);
            let judgement = tests.verdict(Some(NEW), |with| {
                let (expected, rest) = left.get().split_first().unwrap();
                left.set(rest);
                assert_eq!(with, *expected);
                Ok(match with {
                    With::Nothing => run(1, &[("a", Passed), ("b", Passed)]),
                    With::Change => run(
                        1,
                        &after
                            .tests
                            .iter()
                            .filter(|test| test.file != NEW)
                            .map(|test| (test.name.as_str(), test.state))
                            .collect::<Vec<_>>(),
                    ),
                    With::ChangeAndTest => after.clone(),
                })
            });
            assert_eq!(left.get().len(), 0, "{judgement:?}");
            judgement
        };
        let is_unknown = |judgement: &Judgement| {
            assert_eq!(judgement.suite.outcome, SuiteOutcome::NotRun);
            assert_eq!(reason(judgement), reason_before);
            assert_eq!(
                (&judgement.rejection, &judgement.test_problem),
                (&None, &None)
            );
        };
        let good = with_new(run(1, &[("a", Passed), ("b", Passed)]), Passed);
        is_unknown(&judged(false, good, &[With::ChangeAndTest]));
        // It ended before the last test, and before the new one.
        let earlier = run(1, &[("a", Passed)]);
        is_unknown(&judged(true, earlier.clone(), &[With::ChangeAndTest]));

        let thrice = [With::ChangeAndTest, With::Change, With::Nothing];
        let bad = with_new(run(1, &[("a", Passed), ("b", Failed)]), Passed);
        for (silent, after) in [(false, bad.clone()), (true, bad), (false, earlier)] {
            let judgement = judged(silent, after, &thrice);
            assert_eq!(judgement.suite.outcome, SuiteOutcome::Failed);
            assert_eq!(judgement.suite.new_failures, ["test/app.test.js > b"]);
            assert!(judgement.rejection.is_some());
        }
    }

    #[test]
    fn a_runner_that_is_not_installed_is_known_by_the_shells_error() {
        let missing = |output: &str| {
            let run = TestRun {
                output: output.to_owned(),
                ..run(127, &[])
            };
            run.missing_runner()
        };
        assert_eq!(missing("> mocha\n\nsh: 1: mocha: not found"), Some("mocha"));
        assert_eq!(missing("sh: jest: command not found"), Some("jest"));
        assert_eq!(missing("sh: 1: eslint: not found"), None);
        assert_eq!(missing("Error: test/mocha: not found"), None);
    }

    #[test]
    fn one_file_runs_with_the_projects_settings_first() {
        let mut tests = project(run(0, &[("a", Passed)]));
        assert_eq!(
            tests.commands_for(NEW),
            [
                "npm test -- test/new.test.js",
                "npx jest test/new.test.js",
                "npx jest --coverage=false test/new.test.js",
            ]
        );
        tests.before.run.framework = Some("vitest".to_owned());
        let last = "npx vitest run --coverage.enabled=false test/new.test.js";
        assert_eq!(tests.commands_for(NEW).pop().as_deref(), Some(last));
        let script = serde_json::json!({ "scripts": { "test": "eslint . && mocha -r ./setup 'test/**/*.js' --exit" } });
        tests.package.script = TestScript::read(&script, "npm test").unwrap();
        tests.package.folder = PathBuf::from("server side");
        tests.before.run.framework = Some("mocha".to_owned());
        assert_eq!(
            tests.commands_for("server side/test/new.test.js"),
            [
                "cd 'server side' && npx mocha -r ./setup 'test/**/*.js' --exit test/new.test.js",
                "cd 'server side' && npx mocha -r ./setup --exit test/new.test.js",
                "cd 'server side' && npx mocha -r ./setup 'test/**/*.js' --exit \
                 --ignore '**/!(new.test.js)' --ignore './**/!(new.test.js)' test/new.test.js",
                "cd 'server side' && npx mocha --no-config test/new.test.js",
            ]
        );
    }

    #[test]
    fn the_suite_is_the_nearest_one_above_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let write = |file: &str, content: &str| {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        };
        let command = |file: &str| TestPackage::find(root, file).map(|package| package.command());
        write("server/src/app.js", "");
        write(
            "server/package.json",
            r#"{"scripts":{"start":"node src/app.js"}}"#,
        );
        assert_eq!(command("server/src/app.js"), None);
        write("package.json", r#"{"scripts":{"test":"jest"}}"#);
        write("yarn.lock", "");
        assert_eq!(command("server/src/app.js").as_deref(), Some("yarn test"));
        write("server/package.json", r#"{"scripts":{"test":"mocha"}}"#);
        assert_eq!(
            command("server/src/app.js").as_deref(),
            Some("cd server && yarn test")
        );
        // The install of the whole workspace has what the tests of one member need.
        let install = |file: &str| TestPackage::find(root, file).unwrap().install_command();
        assert!(install("server/src/app.js").contains(" corepack enable && (yarn install"));
        write("server/package-lock.json", "{}");
        assert_eq!(
            command("server/src/app.js").as_deref(),
            Some("cd server && npm test")
        );
        assert!(install("server/src/app.js").starts_with("cd server && npm ci"));
    }

    #[test]
    fn a_training_ground_is_not_held_to_its_own_tests() {
        let dir = tempfile::tempdir().unwrap();
        let says = |description: &str, readme: &str| {
            let manifest = serde_json::json!({ "description": description });
            std::fs::write(dir.path().join("package.json"), manifest.to_string()).unwrap();
            std::fs::write(dir.path().join("README.md"), readme).unwrap();
            vulnerable_on_purpose(dir.path())
        };
        assert!(says(
            "Probably the most sophisticated insecure web application",
            ""
        ));
        assert!(says(
            "",
            "# Goats\n\nA deliberately vulnerable shop to learn from."
        ));
        assert!(!says(
            "A shop",
            "# Shop\n\nReport a vulnerable web application to us."
        ));
        assert!(!says(
            "Scans any insecure web application",
            "Tried on a deliberately vulnerable shop."
        ));
        assert!(!says("A shop", ""));
    }
}
