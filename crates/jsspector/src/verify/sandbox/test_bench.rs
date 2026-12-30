//! Where the project's own tests run, and what one run answers. Every run finds the scanned code as
//! it was before the tool started an app or attacked it, in the same folder, with an empty folder
//! for temporary files.

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// Preloaded into every Node process of a run, so that each test is known by its name.
const TEST_RESULTS_JS: &str = include_str!("../test_results.cjs");
/// First on a run's `PATH`: a script that sets `NODE_OPTIONS` itself drops the preload.
const NODE_WRAPPER: &str =
    "#!/bin/sh\nexec \"$JSS_NODE\" \"--require=$JSS_TESTS/node_modules/results.cjs\" \"$@\"\n";
/// The file with the results. Some runners print its name.
const RESULTS: &str = "jss-test-results";
const MAX_OUTPUT: u64 = 50 * 1024 * 1024;
/// All runs of a scan together get this many times the limit of one.
const MAX_RUNS: u32 = 4;
/// Broken tests shown to a model with their messages.
const MAX_EXPLAINED: usize = 5;

/// What a refusal says when the command that makes the project fails with the new test in place.
pub const NO_BUILD: &str = "does not make the app for the test";

/// What all runs of the project's tests in one scan share.
#[derive(Debug, Default)]
pub struct TestRuns {
    /// For one run; `None` when no code of the tests may run.
    limit: Option<Duration>,
    used: Mutex<Duration>,
    /// `start` has the code that every run finds, and on this machine `app` is where it works. With
    /// it come the files of the code that everybody has: none that Git ignores, no hidden ones.
    workspace: OnceLock<Result<(TempDir, Vec<String>), String>>,
    pub(super) baselines: Mutex<Baselines>,
    /// The names of the new tests, each with the fingerprint of its finding.
    names: Mutex<BTreeMap<String, String>>,
    /// The new tests that did not finish on the scanned code.
    hanging: Mutex<Vec<String>>,
    /// Why the project cannot be built where its tests run: no new test can be shown there.
    broken_build: OnceLock<String>,
}

impl TestRuns {
    pub fn new(limit: Option<Duration>) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    pub fn limit(&self) -> Option<Duration> {
        self.limit
    }

    /// Keeps `problem`, with which a new test was refused, when it is one of the project's build and
    /// not of the test at `path`: no other test repairs that, for this fix or the next ones.
    pub fn note_broken_build(&self, problem: &str, path: &str) -> bool {
        let of_the_build = problem.contains(NO_BUILD) && !problem.contains(path);
        if of_the_build {
            let _ = self.broken_build.set(problem.to_owned());
        }
        of_the_build
    }

    pub fn broken_build(&self) -> Option<&str> {
        self.broken_build.get().map(String::as_str)
    }

    pub(super) fn note_that_hangs(&self, test: &str) {
        if let Ok(mut hanging) = self.hanging.lock() {
            hanging.push(test.to_owned());
        }
    }

    pub(super) fn hangs_with(&self, app: &str) -> bool {
        let hanging = self.hanging.lock();
        hanging.is_ok_and(|hanging| hanging.iter().any(|test| test.contains(app)))
    }

    fn used(&self) -> Duration {
        self.used.lock().map_or(Duration::ZERO, |used| *used)
    }

    /// When a search for a fix that starts now and may take `budget` has to end: the runs do not
    /// count against it.
    pub fn deadline(&self, budget: Duration) -> impl Fn() -> Instant + '_ {
        let (started, used) = (Instant::now(), self.used());
        move || started + budget + self.used().saturating_sub(used)
    }

    /// Does `work` in the time that is left for it.
    fn timed<T>(&self, work: impl FnOnce(Duration) -> Result<T, String>) -> Result<T, String> {
        let limit = self.limit.unwrap_or_default();
        let time = limit.min(self.for_all().saturating_sub(self.used()));
        if time.is_zero() {
            return Err(self.used_up());
        }
        let started = Instant::now();
        let result = work(time);
        if let Ok(mut used) = self.used.lock() {
            *used += started.elapsed();
        }
        result
    }

    fn for_all(&self) -> Duration {
        self.limit.unwrap_or_default().saturating_mul(MAX_RUNS)
    }

    fn used_up(&self) -> String {
        format!(
            "the {} seconds that all runs of the project's tests get in one scan are used up",
            self.for_all().as_secs()
        )
    }

    /// Keeps the code of `root` for the runs, before the tool starts an app there.
    pub fn keep_code(&self, root: &Path) {
        if self.limit.is_some() {
            // An error is the reason why the tests do not run.
            let _ = self.workspace(root);
        }
    }

    /// The folder of the runs, made at the first call.
    pub(super) fn workspace(&self, root: &Path) -> Result<PathBuf, String> {
        let workspace = self.workspace.get_or_init(|| {
            let folder = test_dir()?;
            let start = folder.path().join("start");
            copy_code(root, &start).map_err(copying)?;
            // The copy has no data of Git, and not what stands above `root`.
            let mut shared = jss_core::files_below(root);
            shared.retain(|file| start.join(file).exists());
            Ok((folder, shared))
        });
        let (folder, _) = workspace.as_ref().map_err(Clone::clone)?;
        folder.path().canonicalize().map_err(copying)
    }

    /// Whether the new test of the finding `fingerprint` gets the name `path`.
    pub(super) fn gives_name(&self, path: &str, fingerprint: &str) -> bool {
        let Ok(mut names) = self.names.lock() else {
            return true;
        };
        let owner = names.entry(path.to_owned());
        owner.or_insert_with(|| fingerprint.to_owned()) == fingerprint
    }

    /// The files that a new test may name or quote, sorted by their paths from the root.
    pub(super) fn shared(&self) -> &[String] {
        let workspace = self.workspace.get().and_then(|made| made.as_ref().ok());
        workspace.map_or(&[], |(_, shared)| shared)
    }
}

/// Where the project's tests run: never the checkout, nor the folder or container that the running
/// app uses.
#[derive(Debug)]
pub enum Bench {
    /// Each run in a new container of `image`, on `network`.
    Docker {
        image: String,
        network: String,
        /// The folder with the packages, when the image does not have them.
        packages: Option<PathBuf>,
        /// With the code in it.
        built: Vec<BuiltImage>,
    },
    /// Each run on this machine, in the folder of [`TestRuns`].
    Local {
        /// The checkout, where the app's packages are installed.
        packages: PathBuf,
        /// The home folder and the tools of the app's own install, and the app's databases.
        home: PathBuf,
        tool_dir: Option<PathBuf>,
        env: Vec<(String, String)>,
        /// The app's build step, until it ran here.
        build: Option<String>,
    },
}

/// An image built for the tests only: it goes with them.
#[derive(Debug)]
pub struct BuiltImage(String);

impl Drop for BuiltImage {
    fn drop(&mut self) {
        let _ = docker(&["rmi", "-f", &self.0]);
    }
}

/// What one run does with a new copy of the code.
#[derive(Debug, Clone, Copy, Default)]
pub struct Job<'a> {
    /// Written over the code.
    pub files: &'a [(String, String)],
    /// Makes the files take effect where the project runs compiled code.
    pub build: Option<&'a str>,
    pub commands: &'a [TestCommand],
    /// Without the options that make a runner name its tests.
    pub plain: bool,
    /// Without the services that the app was given here, as on another computer.
    pub alone: bool,
}

/// A command of a run, from the root of the project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestCommand {
    pub text: String,
    /// Whether it runs tests. When another one fails, the run ends there.
    pub tests: bool,
}

/// One test of a run. A file that did not load is a failed test without a name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TestResult {
    /// From the root of the project.
    pub file: String,
    pub name: String,
    pub state: TestState,
    pub message: String,
    /// Whether it is no test: a plugin of the runner reports what a linter says of the file.
    pub linter: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TestState {
    Passed,
    Failed,
    Skipped,
}

impl TestResult {
    pub(super) fn label(&self) -> String {
        match (self.file.as_str(), self.name.as_str()) {
            ("", "") => "the test command".to_owned(),
            (file, "") => file.to_owned(),
            (file, name) => format!("{file} > {name}"),
        }
    }

    /// Why it failed, in one line.
    pub fn complaint(&self) -> String {
        if self.name.is_empty() {
            return telling_line(&self.message);
        }
        let lines = useful_lines(&self.message).take(4).collect::<Vec<_>>();
        one_line(&lines.join(" "))
    }
}

/// One run of the project's tests.
#[derive(Debug, Clone, Default)]
pub struct TestRun {
    /// The exit code; `None` when the run was stopped at its limit.
    pub status: Option<i32>,
    pub took: Duration,
    /// The test runner, when it is one whose tests are known by name.
    pub framework: Option<String>,
    pub tests: Vec<TestResult>,
    /// Whether one of its commands ran no test that is known by name, or some that nobody knows.
    pub silent: bool,
    /// What a test itself noted down (see [`super::regression_test`]).
    pub answers: Vec<serde_json::Value>,
    /// The files that it left new, changed or removed in the code, or the new folders they are in.
    pub left: BTreeSet<String>,
    /// Those that it removed.
    pub removed: BTreeSet<String>,
    /// The names, versions and dates of the machine it ran on.
    pub machine: Vec<String>,
    /// The last lines it printed.
    pub output: String,
}

impl TestRun {
    pub fn failed(&self) -> impl Iterator<Item = &TestResult> {
        let failed = |test: &&TestResult| test.state == TestState::Failed;
        self.tests.iter().filter(failed)
    }

    /// The test runner that the script calls, when it is not installed: some projects expect it to be
    /// on every machine and do not list it.
    pub(super) fn missing_runner(&self) -> Option<&'static str> {
        let missing = |name: &&str| {
            [": not found", ": command not found"]
                .iter()
                .any(|error| self.output.contains(&format!(" {name}{error}")))
        };
        ["jest", "vitest", "mocha"].into_iter().find(missing)
    }

    /// Whether it ends well, and not because there is no test.
    pub(super) fn is_green(&self) -> bool {
        self.status == Some(0) && !self.says_no_tests()
    }

    /// Whether the runner says itself that there is no test.
    pub(super) fn says_no_tests(&self) -> bool {
        let says = |line: &str| {
            let line = line.trim_start_matches(['#', 'ℹ', ' ']);
            line == "tests 0"
                || line.starts_with("0 passing")
                || line.contains("No tests found")
                || line.contains("No test files found")
        };
        self.tests.is_empty() && self.output.lines().any(says)
    }

    /// Its failed tests with their messages, else what it printed.
    pub fn details(&self) -> String {
        let failed = self.failed().cloned().collect::<Vec<_>>();
        if failed.is_empty() {
            return tail(&self.output, 15);
        }
        explained(&failed)
    }

    /// Why the run did not pass, in one line.
    pub fn complaint(&self) -> String {
        let last = || {
            // An assertion has its values below it.
            let output = self.output.replace(":\n\n", ": ");
            let telling = useful_lines(&output).filter(|line| is_telling(line));
            let last = telling.last().or_else(|| useful_lines(&output).last());
            one_line(last.unwrap_or("it printed nothing"))
        };
        self.failed()
            .next()
            .map_or_else(last, TestResult::complaint)
    }
}

/// The first failures with the start of their messages, for a model.
pub(super) fn explained(failures: &[TestResult]) -> String {
    let mut lines = Vec::new();
    for failure in failures.iter().take(MAX_EXPLAINED) {
        lines.push(format!("- {}", failure.label()));
        let message = failure.message.lines().take(15);
        lines.extend(message.map(|line| format!("  {line}")));
    }
    lines.join("\n")
}

/// The lines of an error without code, the marks below it, headings and the stack.
fn useful_lines(text: &str) -> impl Iterator<Item = &str> {
    let shows_code = |line: &str| {
        let line = line.trim_start_matches(['>', ' ']);
        let line = line.trim_start_matches(|ch: char| ch.is_ascii_digit());
        line.trim_start().starts_with('|')
    };
    let marks = |line: &str| line.chars().all(|ch| "~^- ".contains(ch));
    let mut below = text.lines().map(str::trim).skip(1);
    text.lines().map(str::trim).filter(move |line| {
        let marked = (below.next()).is_some_and(|below| !below.is_empty() && marks(below));
        let heads = line.starts_with(['●', '⎯', '❯']) || line.starts_with("at ");
        !(marks(line) || marked || heads || shows_code(line))
    })
}

fn is_telling(line: &str) -> bool {
    [
        "Error",
        "error:",
        "error TS",
        "ERR!",
        "Cannot find",
        "not found",
        "threshold",
    ]
    .iter()
    .any(|word| line.contains(word))
}

/// The line of an error that says the most.
pub fn telling_line(text: &str) -> String {
    let telling = useful_lines(text).find(|line| is_telling(line));
    let line = telling.or_else(|| useful_lines(text).next());
    one_line(line.unwrap_or("it printed nothing"))
}

/// The line in which a linter names the place that a change brings: `a.js:2:1: Missing semicolon.`,
/// or `2:1  error  Missing semicolon` below the name of the file. Prettier names only the file.
/// `before` is the output without the change: it may have warnings, which stay or move down.
pub(super) fn new_place(output: &str, before: &str) -> Option<String> {
    let before = before.lines().map(str::trim).collect::<BTreeSet<_>>();
    let mut above = "";
    let lines = output.lines().map(str::trim);
    let named = lines.clone().find(|line| line.starts_with("[warn] "));
    let places = lines.filter_map(|line| {
        let mut numbers = line.split(|ch: char| ch != ':' && !ch.is_ascii_digit());
        let place = |numbers: &str| {
            let (row, column) = numbers.trim_matches(':').split_once(':')?;
            (!row.is_empty() && !column.is_empty()).then_some(())
        };
        if numbers.any(|numbers| place(numbers).is_some()) {
            return Some((above, line));
        }
        above = line;
        None
    });
    let telling = |(_, line): &(&str, &str)| {
        let old = before.contains(line);
        (old, line.to_lowercase().contains("warning"))
    };
    let place = places.min_by_key(telling).map(|(above, line)| {
        let alone = line.starts_with(|ch: char| ch.is_ascii_digit());
        match above {
            file if alone && !file.is_empty() => one_line(&format!("{file}:{line}")),
            _ => one_line(line),
        }
    });
    place.or_else(|| named.map(one_line))
}

/// `text` as one sentence of a report.
pub fn one_line(text: &str) -> String {
    let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
    words.chars().take(300).collect()
}

impl Bench {
    /// Runs in containers of `image`, which has the packages of the app, on `network`.
    pub fn in_image(image: &str, network: &str) -> Self {
        Self::Docker {
            image: image.to_owned(),
            network: network.to_owned(),
            packages: None,
            built: Vec::new(),
        }
    }

    /// Makes the place ready for the tests: with the code in `workspace`, the packages of the app,
    /// and what `commands` install.
    pub(super) fn set_up(
        &mut self,
        workspace: &Path,
        runs: &TestRuns,
        commands: &[String],
    ) -> Result<(), String> {
        let folders = self.folders(workspace);
        let ready = runs.timed(|time| match self {
            Self::Docker {
                image,
                packages,
                built,
                ..
            } => {
                let mut dockerfile = format!("FROM {image}\n");
                if let Some(from) = &packages {
                    let to = workspace.join("packages");
                    std::fs::create_dir_all(&to).map_err(copying)?;
                    copy_packages(from, &to)?;
                    dockerfile.push_str("COPY packages /app\n");
                }
                if built.is_empty() {
                    // What the image has only because the app was started from it.
                    dockerfile.push_str("RUN rm -rf .env /app/.git /app/jsspector-Dockerfile-*\n");
                    dockerfile.push_str("COPY start /app\nWORKDIR /app\n");
                }
                let from = PackageStore::configured();
                if from == PackageStore::Stock && !commands.is_empty() {
                    let script = file_line(PACKAGE_STORE_SCRIPT, PACKAGE_STORE_JS.as_bytes());
                    dockerfile.push_str(&from.alone(&script));
                }
                for command in commands {
                    dockerfile.push_str(&from.fetching("", command));
                }
                let tag = format!("jsspector-verify:{}-tests", run_id());
                build_from_dockerfile(&dockerfile, &tag, &workspace.display().to_string())?;
                image.clone_from(&tag);
                built.push(BuiltImage(tag));
                *packages = None;
                Ok(())
            }
            Self::Local {
                packages,
                home,
                tool_dir,
                build,
                ..
            } => {
                let (start, app) = (workspace.join("start"), workspace.join("app"));
                renew(workspace).map_err(copying)?;
                copy_packages(packages, &app)?;
                for command in commands.iter().cloned().chain(build.take()) {
                    run_local_setup(&app, &command, tool_dir.as_deref(), home, Some(time))?;
                }
                std::fs::remove_dir_all(&start).map_err(copying)?;
                copy_code(&app, &start).map_err(copying)
            }
        });
        ready.map_err(|error| readable(&error, &folders))
    }

    /// The folders of the runs and their script, each with its name in a report.
    fn folders(&self, workspace: &Path) -> Vec<(String, &'static str)> {
        let named = |folder: &Path, name| (folder.display().to_string(), name);
        match self {
            Self::Docker { .. } => vec![
                named(Path::new("/app"), ""),
                named(Path::new("/jss-tests/run.sh"), "sh"),
            ],
            Self::Local { home, .. } => vec![
                named(&workspace.join("app"), ""),
                named(&workspace.join("tmp"), "/tmp"),
                named(&workspace.join("home"), "~"),
                named(home, "~"),
                named(&workspace.join("run/run.sh"), "sh"),
            ],
        }
    }

    pub(super) fn run(
        &self,
        workspace: &Path,
        runs: &TestRuns,
        job: Job<'_>,
    ) -> Result<TestRun, String> {
        self.run_within(workspace, runs, job, Duration::MAX)
    }

    /// As [`Self::run`], in `limit` when that is less.
    pub(super) fn run_within(
        &self,
        workspace: &Path,
        runs: &TestRuns,
        job: Job<'_>,
        limit: Duration,
    ) -> Result<TestRun, String> {
        let run = runs.timed(|time| self.run_for(workspace, job, time.min(limit)))?;
        if run.status.is_none() && run.took < limit && Some(run.took) < runs.limit {
            return Err(runs.used_up());
        }
        Ok(run)
    }

    fn run_for(&self, workspace: &Path, job: Job<'_>, time: Duration) -> Result<TestRun, String> {
        let failed = |error: io::Error| format!("preparing a run of the tests: {error}");
        let (shared, app) = (workspace.join("run"), workspace.join("app"));
        let (home, temporary) = (workspace.join("home"), workspace.join("tmp"));
        for folder in [&shared, &home, &temporary] {
            if folder.exists() {
                std::fs::remove_dir_all(folder).map_err(failed)?;
            }
            std::fs::create_dir(folder).map_err(failed)?;
        }
        let write = |name: &str, content: &str| {
            let path = shared.join(name);
            path.parent().map_or(Ok(()), std::fs::create_dir_all)?;
            std::fs::write(path, content)
        };
        // No measure of the coverage counts what stands below `node_modules`.
        write("node_modules/results.cjs", TEST_RESULTS_JS).map_err(failed)?;
        write("node/node", NODE_WRAPPER).map_err(failed)?;
        write("run.sh", &run_script(job)).map_err(failed)?;
        std::fs::create_dir(shared.join("files")).map_err(failed)?;
        for (file, content) in job.files {
            write(&format!("files/{file}"), content).map_err(failed)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // The container may run as another user. Nobody else on this machine reaches the
            // folder: its parent is private.
            let mode = std::fs::Permissions::from_mode(0o777);
            std::fs::set_permissions(&shared, mode.clone()).map_err(failed)?;
            std::fs::set_permissions(shared.join("node/node"), mode).map_err(failed)?;
        }
        let name = format!("jss-verify-tests-{}", run_id());
        let process = match self {
            Self::Docker { image, network, .. } => {
                let network = if job.alone { "none" } else { network };
                let mount = format!("{}:/jss-tests", shared.display());
                // When the scan is stopped, the container ends without it.
                let end = time.as_secs().saturating_add(30).to_string();
                let mut args = vec!["run", "--rm", "--name", &name, "--network", network];
                args.extend(["--cap-drop", "ALL", "--security-opt", "no-new-privileges"]);
                args.extend(["--pids-limit", "1024", "--memory", "4g", "--cpus", "2"]);
                args.extend(["--tmpfs", "/tmp:exec", "-w", "/app"]);
                args.extend(["-e", "JSS_TESTS=/jss-tests", "-v", &mount, image]);
                args.extend(["timeout", "-s", "KILL", &end, "sh", "/jss-tests/run.sh"]);
                let mut docker = Command::new("docker");
                docker.args(docker_args(&args));
                docker
            }
            Self::Local { tool_dir, env, .. } => {
                renew(workspace).map_err(failed)?;
                let mut shell = Command::new("sh");
                isolate_local_command(&mut shell, &home, tool_dir.as_deref())?;
                shell
                    .arg(shared.join("run.sh"))
                    .current_dir(&app)
                    .env("TMPDIR", &temporary)
                    .env("JSS_TESTS", &shared)
                    .envs(env.iter().cloned());
                shell
            }
        };
        let printed = || std::fs::metadata(shared.join("output")).map_or(0, |file| file.len());
        let started = Instant::now();
        let ended = run_while(process, || {
            started.elapsed() < time && printed() <= MAX_OUTPUT
        });
        let took = started.elapsed();
        match self {
            Self::Local { .. } => end_processes_of(workspace),
            Self::Docker { .. } if matches!(ended, Err(BuildStop::TimedOut(_))) => {
                remove_container(&name);
            }
            Self::Docker { .. } => {}
        }
        if printed() > MAX_OUTPUT {
            return Err("the project's tests printed more than 50 MB".to_owned());
        }
        let read = |name: &str| {
            let bytes = std::fs::read(shared.join(name)).unwrap_or_default();
            String::from_utf8_lossy(&bytes).into_owned()
        };
        let status = match ended {
            Err(BuildStop::TimedOut(_)) => None,
            Err(BuildStop::NotRun(error)) => return Err(error),
            Ok(output) => Some(
                read("status")
                    .trim()
                    .parse()
                    .map_err(|_| tail(&String::from_utf8_lossy(&output.stderr), 3))?,
            ),
        };
        let folders = self.folders(workspace);
        let mut run = read_results(&read(RESULTS), &folders);
        let output = read("output");
        let output = output.lines().filter(|line| !line.contains(RESULTS));
        run.output = tail(
            &readable(&output.collect::<Vec<_>>().join("\n"), &folders),
            50,
        );
        // Jest and Vitest do not say in their report why a hook failed.
        for test in &mut run.tests {
            if test.state == TestState::Failed && test.message.is_empty() {
                test.message = telling_line(&run.output);
            }
        }
        (run.left, run.removed) = left_behind(&read("before"), &read("after"));
        run.machine = read("machine").lines().map(str::to_owned).collect();
        Ok(TestRun {
            status,
            took,
            ..run
        })
    }
}

/// The script of one run, in the folder with the code. A command that runs tests is followed by the
/// next one whatever it answered. The `npx` in front of a program fetches none: it only stands there
/// for people, whose shell does not find the programs of the packages.
fn run_script(job: Job<'_>) -> String {
    let build = job
        .build
        .map_or_else(String::new, |build| format!("({build}) >/dev/null 2>&1\n"));
    let options = if job.plain {
        ""
    } else {
        "export NODE_OPTIONS=\"--require=$JSS_TESTS/node_modules/results.cjs\" PATH=\"$JSS_TESTS/node:$PATH\"\n"
    };
    let commands = job.commands.iter().map(|command| {
        let text = &command.text;
        if command.tests {
            format!(
                "({text})\ncode=$?\necho '{{\"ended\":true}}' >>\"$JSS_TEST_RESULTS\"\n\
                 [ $code = 0 ] || status=$code\n"
            )
        } else {
            format!("({text}) || {{ status=$?; break; }}\n")
        }
    });
    let commands = commands.collect::<String>();
    format!(
        "cp -R \"$JSS_TESTS/files/.\" . || exit\n\
         unset PORT HOST NODE_EXTRA_CA_CERTS TS_NODE_TRANSPILE_ONLY\n\
         export CI=true npm_config_loglevel=silent\n\
         {{ uname -n; node --version; date +%F; }} >\"$JSS_TESTS/machine\" 2>/dev/null\n\
         {build}\
         files() {{ find . -name node_modules -prune -o -type f -exec cksum {{}} +; }}\n\
         files >\"$JSS_TESTS/before\"\n\
         export JSS_TEST_RESULTS=\"$JSS_TESTS/{RESULTS}\" JSS_NODE=\"$(command -v node)\"\n\
         {options}\
         npx() {{ case $1 in -*) command npx \"$@\";; *) \"$@\";; esac; }}\n\
         status=0\n\
         while :; do\n{commands}break\ndone >\"$JSS_TESTS/output\" 2>&1 </dev/null\n\
         files >\"$JSS_TESTS/after\"\n\
         echo $status >\"$JSS_TESTS/status\"\n"
    )
}

/// Reads the lines that `test_results.cjs` and [`run_script`] wrote.
fn read_results(results: &str, folders: &[(String, &str)]) -> TestRun {
    let mut run = TestRun::default();
    let mut names = false;
    // How many tests are here, and how many ran.
    let (mut here, mut all) = (0, 0);
    for line in results.lines() {
        if let Ok(test) = serde_json::from_str::<TestResult>(line) {
            names |= !test.name.is_empty();
            here += 1;
            let name = readable(&test.name, folders);
            run.tests.push(TestResult {
                file: readable(&test.file, folders),
                name: name.split_whitespace().collect::<Vec<_>>().join(" "),
                message: readable(&test.message, folders),
                ..test
            });
        } else if let Ok(mut note) = serde_json::from_str::<serde_json::Value>(line) {
            if note.get("ended").is_some() {
                run.silent |= !std::mem::take(&mut names) || here != all;
            } else if let Some(tests) = note.get("tests").and_then(serde_json::Value::as_u64) {
                all += tests;
            } else if let Some(framework) = note.get("framework").and_then(|name| name.as_str()) {
                run.framework.get_or_insert_with(|| framework.to_owned());
            }
            run.answers
                .extend(note.get_mut("answers").map(serde_json::Value::take));
        }
    }
    run
}

/// Text of a run for people who do not know this tool: without colours and control characters, and
/// with the names that `folders` gives to the folders of the run.
fn readable(text: &str, folders: &[(String, &str)]) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\u{1b}' => {
                let _ = match chars.next() {
                    Some('[') => chars.find(|ch| ('@'..='~').contains(ch)),
                    Some(']') => chars.find(|ch| ['\u{7}', '\\'].contains(ch)),
                    other => other,
                };
            }
            '\r' => out.push('\n'),
            ch if ch.is_control() && !['\n', '\t'].contains(&ch) => {}
            ch => out.push(ch),
        }
    }
    let word = |ch: char| ch.is_alphanumeric() || "_-.".contains(ch);
    for (folder, shown) in folders {
        let text = std::mem::take(&mut out);
        let mut rest = text.as_str();
        while let Some((before, after)) = rest.split_once(folder) {
            rest = after;
            let part_of_a_name =
                before.ends_with(word) || after.starts_with(|ch: char| ch != '.' && word(ch));
            if part_of_a_name {
                out.push_str(before);
                out.push_str(folder);
                continue;
            }
            out.push_str(before.strip_suffix("file://").unwrap_or(before));
            out.push_str(shown);
            if shown.is_empty() {
                rest = after.strip_prefix('/').unwrap_or(after);
                out.push_str(if rest == after { "." } else { "" });
            }
        }
        out.push_str(rest);
    }
    out
}

/// What differs between two lists of `cksum`, and the files that are only in the first.
fn left_behind(before: &str, after: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    // The run was stopped before it wrote the second list.
    if after.is_empty() {
        return Default::default();
    }
    let lines = |list: &str| list.lines().map(str::to_owned).collect::<BTreeSet<_>>();
    let path = |line: &String| {
        let path = line.splitn(3, ' ').nth(2)?;
        Some(PathBuf::from(path.trim_start_matches("./")))
    };
    let (before, after) = (lines(before), lines(after));
    let files = before.iter().filter_map(path).collect::<BTreeSet<_>>();
    let known = files.iter().flat_map(|path| path.ancestors());
    let known = known.collect::<BTreeSet<_>>();
    let changed = before.symmetric_difference(&after).filter_map(path);
    let changed = changed.map(|path| {
        let new = path.ancestors().take_while(|at| !known.contains(*at));
        new.last().unwrap_or(&path).display().to_string()
    });
    let still = after.iter().filter_map(path).collect();
    let removed = files.difference(&still);
    let removed = removed.map(|path| path.display().to_string());
    (changed.collect(), removed.collect())
}

/// A private folder for the tests. Its name does not start with a dot: web servers and test
/// runners ignore files below such a folder.
fn test_dir() -> Result<TempDir, String> {
    tempfile::Builder::new()
        .prefix("jss-tests-")
        .tempdir()
        .map_err(|error| format!("creating a folder for the tests: {error}"))
}

fn copying(error: io::Error) -> String {
    format!("copying the code for the tests: {error}")
}

/// Copies the code in `from` over the folder `to`: links as links, without the packages and the
/// data of Git, which may hold a token.
fn copy_code(from: &Path, to: &Path) -> io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let (name, kind) = (entry.file_name(), entry.file_type()?);
        let target = to.join(&name);
        if name == ".git" || name == "node_modules" {
            continue;
        } else if kind.is_dir() {
            copy_code(&entry.path(), &target)?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), target)?;
        } else if kind.is_symlink() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(std::fs::read_link(entry.path())?, target)?;
        }
    }
    Ok(())
}

/// Copies the packages that are installed in `from`, and not in `to` yet.
fn copy_packages(from: &Path, to: &Path) -> Result<(), String> {
    for entry in std::fs::read_dir(from).map_err(copying)?.flatten() {
        let target = to.join(entry.file_name());
        if entry.file_name() == "node_modules" {
            if target.exists() {
                continue;
            }
            let mut copy = Command::new("cp");
            copy.arg("-R").arg(entry.path()).arg(&target);
            let output = copy.output().map_err(copying)?;
            if !output.status.success() {
                let error = tail(&String::from_utf8_lossy(&output.stderr), 3);
                return Err(format!("copying the packages for the tests: {error}"));
            }
        } else if target.is_dir() && !target.is_symlink() {
            copy_packages(&entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Makes the folder `app` of the runs on this machine what each of them starts from. Only the
/// packages stay there from run to run.
fn renew(folder: &Path) -> io::Result<()> {
    fn clear(folder: &Path) -> io::Result<()> {
        for entry in std::fs::read_dir(folder)? {
            let entry = entry?;
            if entry.file_name() == "node_modules" {
                continue;
            } else if entry.file_type()?.is_dir() {
                clear(&entry.path())?;
                // It stays when it has packages.
                let _ = std::fs::remove_dir(entry.path());
            } else {
                std::fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }
    let app = folder.join("app");
    std::fs::create_dir_all(&app)?;
    clear(&app)?;
    copy_code(&folder.join("start"), &app)
}

/// Ends what a run on this machine left behind, whatever process group it moved to: every process
/// that works in the folder of the runs, or has it in its environment. Linux only, as on a
/// disposable worker.
fn end_processes_of(folder: &Path) {
    let name = folder.display().to_string();
    let entries = std::fs::read_dir("/proc").into_iter().flatten().flatten();
    let left = entries.filter_map(|entry| {
        let pid = entry.file_name().into_string().ok()?;
        let environment = std::fs::read(entry.path().join("environ")).unwrap_or_default();
        let works_there = std::fs::read_link(entry.path().join("cwd"))
            .is_ok_and(|works_in| works_in.starts_with(folder));
        let started_there = String::from_utf8_lossy(&environment).contains(&name);
        ((works_there || started_there) && pid.bytes().all(|byte| byte.is_ascii_digit()))
            .then_some(pid)
    });
    let left = left.collect::<Vec<_>>();
    if !left.is_empty() {
        let _ = Command::new("sh")
            .args(["-c", &format!("kill -KILL {}", left.join(" "))])
            .stderr(Stdio::null())
            .status();
    }
}

#[cfg(test)]
impl Bench {
    /// On this machine, with the packages that are in `root`.
    pub fn in_folder(root: &Path) -> Self {
        Self::Local {
            packages: root.to_path_buf(),
            home: root.join("home"),
            tool_dir: None,
            env: Vec::new(),
            build: None,
        }
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;

    /// Some files, scanned and ready for runs on this machine.
    struct Scan {
        root: TempDir,
        runs: TestRuns,
        bench: Bench,
    }

    impl Scan {
        fn new(seconds: u64, files: &[(&str, &str)]) -> Self {
            let root = test_dir().unwrap();
            for (file, text) in files {
                let path = root.path().join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            }
            let runs = TestRuns::new(Some(Duration::from_secs(seconds)));
            runs.keep_code(root.path());
            // The app runs in the checkout: with a marker in it, and after an attack.
            std::fs::write(root.path().join("app.js"), "with a marker\n").unwrap();
            std::fs::write(root.path().join("attacked"), "").unwrap();
            let mut bench = Bench::in_folder(root.path());
            let workspace = runs.workspace(root.path()).unwrap();
            bench.set_up(&workspace, &runs, &[]).unwrap();
            Self { root, runs, bench }
        }

        fn workspace(&self) -> PathBuf {
            self.runs.workspace(self.root.path()).unwrap()
        }

        fn run(&self, files: &[(&str, &str)], command: &str) -> Result<TestRun, String> {
            let owned = |(file, text): &(&str, &str)| ((*file).to_owned(), (*text).to_owned());
            let files = files.iter().map(owned).collect::<Vec<_>>();
            let command = TestCommand {
                text: command.to_owned(),
                tests: true,
            };
            let job = Job {
                files: &files,
                commands: &[command],
                ..Job::default()
            };
            self.bench.run(&self.workspace(), &self.runs, job)
        }
    }

    #[test]
    fn every_run_finds_the_code_as_it_was_scanned() {
        let scan = Scan::new(
            60,
            &[
                ("app.js", "scanned\n"),
                ("lib/a.js", "a\n"),
                ("node_modules/pkg/index.js", "installed\n"),
                (".git/config", "a token\n"),
            ],
        );
        let look = "pwd; cat app.js node_modules/pkg/index.js; LC_ALL=C ls -A . lib \"$TMPDIR\"; \
                    echo >>lib/a.js; mkdir -p new/deep; echo >new/deep/a; echo >lib/b; echo >\"$TMPDIR/lock\"; \
                    rm app.js";
        let fixed = scan
            .run(&[("app.js", "fixed\n"), ("test/new.js", "")], look)
            .unwrap();
        let files = "app.js\nlib\nnode_modules";
        assert_eq!(
            fixed.output,
            format!(".\nfixed\ninstalled\n.:\n{files}\ntest\n\n/tmp:\n\nlib:\na.js")
        );
        let left = fixed.left.iter().map(String::as_str).collect::<Vec<_>>();
        assert_eq!(left, ["app.js", "lib/a.js", "lib/b", "new"]);
        assert_eq!(fixed.removed, ["app.js".to_owned()].into());

        let next = scan.run(&[], look).unwrap();
        assert_eq!(
            next.output,
            format!(".\nscanned\ninstalled\n.:\n{files}\n\n/tmp:\n\nlib:\na.js")
        );
        assert_eq!(next.status, Some(0));
        assert_eq!(next.machine.len(), 3);
    }

    #[test]
    fn a_run_gets_no_port_and_knows_that_nobody_watches() {
        let mut scan = Scan::new(60, &[]);
        if let Bench::Local { env, .. } = &mut scan.bench {
            for (name, value) in [("PORT", "3000"), ("DATABASE_URL", "sqlite:a")] {
                env.push((name.to_owned(), value.to_owned()));
            }
        }
        let show =
            "echo \"${PORT-no port} $CI $DATABASE_URL ${CARGO_MANIFEST_DIR-no secret} $HOME/a\"";
        let run = scan.run(&[], show).unwrap();
        assert_eq!(run.output, "no port true sqlite:a no secret ~/a");
    }

    #[test]
    fn a_run_goes_on_after_tests_that_fail_but_not_after_a_build_that_fails() {
        let scan = Scan::new(60, &[("app.js", "scanned\n")]);
        let run = |first: &str, tests| {
            let commands = [(first, tests), ("echo api", true)].map(|(text, tests)| TestCommand {
                text: text.to_owned(),
                tests,
            });
            let job = Job {
                commands: &commands,
                ..Job::default()
            };
            let run = scan.bench.run(&scan.workspace(), &scan.runs, job).unwrap();
            assert_eq!(run.left, ["made".to_owned()].into());
            (run.status, run.output)
        };
        let unit = run("echo unit; echo >made; exit 3", true);
        assert_eq!(unit, (Some(3), "unit\napi".to_owned()));
        let build = run("echo build; echo >made; exit 2", false);
        assert_eq!(build, (Some(2), "build".to_owned()));
    }

    #[test]
    fn the_coverage_does_not_count_the_preload() {
        let scan = Scan::new(60, &[]);
        let loaded = "node -p 'Object.keys(require.cache)[0]'";
        let Ok(run) = scan.run(&[], loaded) else {
            return;
        };
        let path = "/node_modules/results.cjs";
        assert!(run.output.ends_with(path), "{}", run.output);
    }

    #[test]
    fn a_runner_that_finds_no_tests_says_so() {
        for (output, none) in [
            (
                "No tests found, exiting with code 1\nRun with `--passWithNoTests`",
                true,
            ),
            (
                " RUN  v3.2.4 .\n\nNo test files found, exiting with code 1",
                true,
            ),
            ("\n  0 passing (2ms)\n", true),
            ("ℹ tests 0\nℹ suites 0", true),
            ("# tests 0\n# suites 0", true),
            ("ℹ tests 10\nℹ pass 10", false),
            ("  10 passing (2ms)", false),
            ("Cannot find module './app'", false),
        ] {
            let run = TestRun {
                output: output.to_owned(),
                ..TestRun::default()
            };
            assert_eq!(run.says_no_tests(), none, "{output}");
        }
        // The last part of a script has none, but the first one has.
        let test = r#"{"file":"a.js","name":"a","state":"passed","message":"","linter":false}"#;
        let run = TestRun {
            output: "No tests found, exiting with code 0".to_owned(),
            ..read_results(test, &[])
        };
        assert!(!run.says_no_tests());
    }

    #[test]
    fn a_run_that_only_asks_the_app_ends_whatever_the_app_holds_open() {
        let shows = "console.log(process.argv.join('\\n'));\n";
        let open = "const { it } = require('node:test');\nit('answers', () => {});\n\
                    setInterval(() => {}, 1000);\n";
        let files = [
            ("node_modules/jest/bin/jest.js", shows),
            ("node_modules/mocha/bin/mocha.js", shows),
            ("open.test.js", open),
        ];
        let scan = Scan::new(20, &files);
        for (runner, option) in [("jest", "--forceExit"), ("mocha", "--exit")] {
            let command = format!("node node_modules/{runner}/bin/{runner}.js a.test.js");
            let run = |command: &str| scan.run(&[], command).unwrap().output;
            assert!(!run(&command).contains(option));
            let output = run(&format!("export JSS_TEST_ENDS=1; {command}"));
            assert!(output.contains(option), "{output}");
        }
        let run = scan
            .run(&[], "export JSS_TEST_ENDS=1; node --test open.test.js")
            .unwrap();
        assert_eq!(
            (run.status, run.tests.len()),
            (Some(0), 1),
            "{}",
            run.output
        );
        // Without that it takes the time that it gets.
        let command = TestCommand {
            text: "node --test open.test.js".to_owned(),
            tests: true,
        };
        let job = Job {
            commands: &[command],
            ..Job::default()
        };
        let limit = Duration::from_secs(3);
        let run = (scan.bench).run_within(&scan.workspace(), &scan.runs, job, limit);
        let run = run.unwrap();
        assert!(run.status.is_none() && run.took < Duration::from_secs(15));
    }

    #[test]
    fn a_run_over_its_limit_ends_with_every_process_it_started() {
        let scan = Scan::new(3, &[]);
        // On Linux also one that left the process group of the run.
        let away = if cfg!(target_os = "linux") {
            "setsid "
        } else {
            ""
        };
        let command = format!("{away}sleep 60 & echo $! >\"$JSS_TESTS/pid\"; sleep 60");
        let run = scan.run(&[], &command).unwrap();
        assert_eq!(run.status, None);
        assert!(run.took >= Duration::from_secs(3) && run.took < Duration::from_secs(20));

        let pid = std::fs::read_to_string(scan.workspace().join("run/pid")).unwrap();
        let runs = || {
            let mut kill = Command::new("kill");
            kill.args(["-0", pid.trim()]).stderr(Stdio::null());
            kill.status().unwrap().success()
        };
        for _ in 0..50 {
            if !runs() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("process {} still runs", pid.trim());
    }

    #[test]
    fn all_runs_of_a_scan_share_four_times_the_limit() {
        let scan = Scan::new(10, &[]);
        let deadline = scan.runs.deadline(Duration::from_secs(60));
        let planned = deadline();
        let use_up = |seconds| *scan.runs.used.lock().unwrap() = Duration::from_secs_f32(seconds);

        // A run that is stopped only because too little is left says nothing about the project.
        use_up(39.5);
        let over =
            "the 40 seconds that all runs of the project's tests get in one scan are used up";
        assert_eq!(scan.run(&[], "sleep 20").unwrap_err(), over);
        assert_eq!(scan.run(&[], "true").unwrap_err(), over);
        // They do not count against the search for a fix.
        assert!(deadline() >= planned + Duration::from_secs(39));
        use_up(0.0);
        assert_eq!(scan.run(&[], "true").unwrap().status, Some(0));
    }

    #[test]
    fn a_run_that_prints_too_much_is_stopped() {
        let scan = Scan::new(60, &[]);
        let run = scan.run(&[], "head -c 52428801 /dev/zero; sleep 50");
        assert_eq!(
            run.unwrap_err(),
            "the project's tests printed more than 50 MB"
        );
        assert!(scan.runs.used() < Duration::from_secs(50));
    }

    #[test]
    fn a_failed_preparation_is_told_without_the_folders_of_a_run() {
        let mut scan = Scan::new(60, &[]);
        let fails = "echo \"in $PWD and $HOME/.npm\" >&2; exit 1".to_owned();
        let ready = scan.bench.set_up(&scan.workspace(), &scan.runs, &[fails]);
        let error = ready.unwrap_err();
        assert!(error.ends_with(" failed:\nin . and ~/.npm"), "{error}");
        let run = scan.run(&[], "npx no-such-program").unwrap();
        assert_eq!(run.status, Some(127));
        assert!(run.complaint().starts_with("sh: "), "{}", run.output);
    }

    #[test]
    fn results_are_told_without_the_folders_and_the_colours_of_a_run() {
        let folders = [("/w/app".to_owned(), ""), ("/w/tmp".to_owned(), "/tmp")];
        for (text, shown) in [
            (
                "at /w/app/test/a.js:3 and /w/tmp/x",
                "at test/a.js:3 and /tmp/x",
            ),
            ("file:///w/app/a.js", "a.js"),
            ("in /w/app.", "in .."),
            ("cd /w/app && ls", "cd . && ls"),
            ("/new/w/app/a and /w/apple", "/new/w/app/a and /w/apple"),
            (
                "\u{1b}[31mred\u{1b}[0m \u{1b}]8;;http://a\u{7}link\u{8}",
                "red link",
            ),
            ("1%\r2%", "1%\n2%"),
        ] {
            assert_eq!(readable(text, &folders), shown, "{text}");
        }
        let results = [
            r#"{"framework":"jest"}"#,
            r#"{"file":"/w/app/test/a.js","name":"a\n  b","state":"failed","message":"in /w/app/a.js","linter":false}"#,
            r#"{"tests":1}"#,
            r#"{"ended":true}"#,
            r#"{"answers":{"value":"a"}}"#,
            "not json",
        ];
        let named = read_results(&results.join("\n"), &folders);
        assert_eq!(named.framework.as_deref(), Some("jest"));
        assert_eq!(named.tests[0].label(), "test/a.js > a b");
        assert_eq!(named.tests[0].message, "in a.js");
        assert_eq!((named.answers.len(), named.silent), (1, false));
        // The second command names no test, or not all: its exit code tells what it says.
        for second in ["", results[1], &format!("{}\n{{\"tests\":2}}", results[1])] {
            let results = [&results.join("\n"), second, r#"{"ended":true}"#].join("\n");
            assert!(read_results(&results, &folders).silent, "{second}");
        }
    }

    #[test]
    fn a_linter_names_the_place_and_the_file_above_it() {
        for (output, place) in [
            (
                "\ntest/a.js\n  1:1  error  'it' is not defined  no-undef\n  2:1  error  Again\n\n✖ 2 problems",
                Some("test/a.js:1:1 error 'it' is not defined no-undef"),
            ),
            (
                "standard: Use JavaScript Standard Style\n  test/a.js:3:4: Extra semicolon. (semi)",
                Some("test/a.js:3:4: Extra semicolon. (semi)"),
            ),
            (
                "Checking formatting...\n[warn] test/a.js\n[warn] Code style issues found in the above file.",
                Some("[warn] test/a.js"),
            ),
            ("it ends with an error", None),
        ] {
            assert_eq!(new_place(output, "").as_deref(), place, "{output}");
        }

        // What was there before is not what the change brings, also when it moved down.
        let before = "a.js\n  1:1  warning  No console\n  7:1  warning  No comment\n";
        for (output, place) in [
            (
                "a.js\n  1:1  warning  No console\n  8:1  warning  No comment\n\ntest/a.js\n  2:9  error  Too long",
                "test/a.js:2:9 error Too long",
            ),
            (
                "a.js\n  1:1  warning  No console\n  5:2  error  Too long\n  8:1  warning  No comment",
                "a.js:5:2 error Too long",
            ),
            // `--max-warnings 2`
            (
                "a.js\n  1:1  warning  No console\n  2:1  warning  No alert\n  7:1  warning  No comment",
                "a.js:2:1 warning No alert",
            ),
            (before, "a.js:1:1 warning No console"),
        ] {
            assert_eq!(
                new_place(output, before).as_deref(),
                Some(place),
                "{output}"
            );
        }
    }

    #[test]
    fn a_reason_is_the_line_of_the_error_that_tells_the_most() {
        for (output, line) in [
            (
                "  ● Test suite failed to run\n\n    Cannot find module 'pg' from 'db.js'\n\n    > 1 | require('pg')\n        | ^\n      at Object.<anonymous> (db.js:1:1)",
                "Cannot find module 'pg' from 'db.js'",
            ),
            (
                "db.js:3\n  throw new Error('no key');\n  ^\n\nError: API_KEY is not set\n    at a.js:3",
                "Error: API_KEY is not set",
            ),
            ("just\nsome lines", "just"),
            ("", "it printed nothing"),
        ] {
            assert_eq!(telling_line(output), line, "{output}");
        }
        let run = |output: &str| TestRun {
            output: output.to_owned(),
            ..TestRun::default()
        };
        let printed =
            "ok\nAssertionError: Expected values to be equal:\n\n404 !== 200\n\n  at a.js:3";
        let line = "AssertionError: Expected values to be equal: 404 !== 200";
        assert_eq!(run(printed).complaint(), line);
        assert_eq!(run("one\ntwo").complaint(), "two");
        assert_eq!(run("").complaint(), "it printed nothing");
        assert_eq!(one_line(&"word ".repeat(100)).len(), 300);
    }

    #[test]
    fn a_build_that_no_test_can_repair_is_remembered() {
        let runs = TestRuns::new(None);
        let of_the_test =
            format!("`npm run build` {NO_BUILD}: test/login.test.ts(3,1): error TS2304");
        assert!(!runs.note_broken_build(&of_the_test, "test/login.test.ts"));
        assert!(!runs.note_broken_build("the test does not load", "test/login.test.ts"));
        assert_eq!(runs.broken_build(), None);
        let of_the_project = format!("`npm run build` {NO_BUILD}: no fonts here");
        assert!(runs.note_broken_build(&of_the_project, "test/login.test.ts"));
        assert_eq!(runs.broken_build(), Some(of_the_project.as_str()));
    }
}
