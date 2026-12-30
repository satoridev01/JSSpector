//! What an app that did not start is given: `start_needs` reads what it lacks, and every need of one
//! output is met in one round, each setting with a value of its form that is this run's own. A round
//! after which the app says the same as before is taken back. Nothing here opens an app
//! (`start_settings`), reaches out of the sandbox, or runs anything but the project's own commands.
//!
//! The rounds begin only after every way in which an app was started before has failed, so an app
//! that starts today starts the same way and as fast.

use super::start_model::Adviser;
use super::start_needs::{self, Look, Need, Service};
use super::start_said::{self as said, has};
use super::start_targets::{self, Target};
use super::start_values::{self, Part};
use super::start_workspace::Workspace;
use super::*;
use crate::verify::stdio;
use std::path::{Path, PathBuf};

/// The most rounds of one app.
pub(super) const MOST_ROUNDS: usize = 6;
/// The most other entry points that are tried.
const MOST_TARGETS: usize = 4;
/// The largest file that is staged through the launch command.
const MOST_STAGED: usize = 60 * 1024;

/// What an app's start needed, for the report: the name of its first need (`crash`, `silent`,
/// `running`, `memory` or `device` when it named none), what was done, by kind, and in how many
/// rounds. No name of a setting and no value.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Start {
    pub word: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub remedies: Vec<String>,
    pub rounds: usize,
}

/// What another image than the first one has: made from it, with what was missing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Image {
    /// Installed and built from the folder of the lock file, with the packages that the app needs.
    workspace: bool,
    /// Every file of the checkout, also those that the project's `.dockerignore` leaves out.
    whole: bool,
    /// Packages whose addon is compiled here.
    native: Vec<String>,
    /// Packages of the system, and tools that are installed beside the project's own.
    system: Vec<&'static str>,
    tools: Vec<&'static str>,
    /// Whether Node reads the project's TypeScript with the loader of `tsx`, one of the tools: its
    /// modules ask for each other by the names that a compiler gives them.
    loader: bool,
    /// The client that Prisma generates.
    client: bool,
}

/// All that the rounds gave an app.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Given {
    pub(super) env: Vec<RequiredEnv>,
    /// Settings that hold the address of a service beside the app or a part of it, with the service's kind.
    addresses: Vec<(String, &'static str, Part)>,
    /// Settings that the verifier's services or its fillers had set.
    pub(super) cleared: Vec<String>,
    /// Files by their path in the container.
    files: Vec<(String, String)>,
    folders: Vec<String>,
    /// Empty folders outside of the app's own.
    pub(super) mounts: Vec<String>,
    /// Commands that run once before the app, in a folder of the container.
    setup: Vec<(String, String)>,
    arguments: Vec<String>,
    /// Its input stays open.
    pub(super) input: bool,
    pub(super) image: Image,
    /// Services that run beside the app although its own manifest names none, and the names by
    /// which it looks for them.
    pub(super) services: Vec<(&'static str, Option<String>)>,
    pub(super) target: Option<Target>,
    /// What the report names beside the settings: keys of files, options.
    names: Vec<String>,
}

impl Given {
    /// The names of what an app was given with the settings `set`, for the report of a proof.
    pub(super) fn report(&self, set: &[RequiredEnv]) -> Vec<String> {
        let mut names = names_of(set);
        for name in &self.names {
            push(&mut names, name.clone());
        }
        names
    }

    /// The settings `env`, without those that were taken back and with what was given in their place,
    /// where `services` run beside the app, each with its address.
    pub(super) fn over(
        &self,
        env: &[RequiredEnv],
        services: &[(&'static str, String)],
    ) -> Vec<RequiredEnv> {
        let addresses = self.addresses.iter().filter_map(|(name, kind, part)| {
            let (_, address) = services.iter().find(|(it, _)| it == kind)?;
            Some(RequiredEnv {
                name: name.clone(),
                value: part.of(address)?,
                directory: false,
            })
        });
        env.iter()
            .filter(|it| !self.replaces(&it.name))
            .chain(&self.env)
            .cloned()
            .chain(addresses)
            .collect()
    }

    /// Whether a setting that the app had was taken back, or has another value now.
    pub(super) fn replaces(&self, name: &str) -> bool {
        self.cleared.iter().any(|cleared| cleared == name)
            || self.env.iter().any(|given| given.name == name)
            || self.is_address(name)
    }

    /// Whether a setting holds the address of a service beside the app.
    pub(super) fn is_address(&self, name: &str) -> bool {
        self.addresses.iter().any(|(given, ..)| given == name)
    }

    /// The names of the settings that have a value of the rounds'.
    pub(super) fn names(&self) -> Vec<String> {
        let addresses = self.addresses.iter().map(|(name, ..)| name.clone());
        names_of(&self.env).into_iter().chain(addresses).collect()
    }

    /// Gives a setting a value, in place of any that it had.
    fn set(&mut self, name: &str, value: String, directory: bool) {
        self.unset(name);
        self.env.push(RequiredEnv {
            name: name.to_owned(),
            value,
            directory,
        });
    }

    fn unset(&mut self, name: &str) {
        self.cleared.retain(|cleared| cleared != name);
        self.env.retain(|given| given.name != name);
        self.addresses.retain(|(given, ..)| given != name);
    }

    /// The option for Node that the app's own modules need.
    pub(super) fn node_option(&self) -> Option<&'static str> {
        self.image
            .loader
            .then_some("--import=/usr/local/lib/node_modules/tsx/dist/loader.mjs")
    }

    pub(super) fn has(&self, service: &str) -> bool {
        self.services.iter().any(|(kind, _)| *kind == service)
    }

    /// The other names of a service, as far as it does not have them already.
    pub(super) fn aliases(&self, service: &str, known: &[&str]) -> Vec<String> {
        self.services
            .iter()
            .filter(|(kind, _)| *kind == service)
            .filter_map(|(_, host)| host.clone())
            .filter(|host| !known.contains(&host.as_str()))
            .collect()
    }

    /// `command`, a JSON array, with the arguments that the app asks for: behind the stdio bridge,
    /// each of the commands that it tries.
    pub(super) fn with_arguments(&self, command: String) -> String {
        if self.arguments.is_empty() {
            return command;
        }
        let Ok(mut argv) = serde_json::from_str::<Vec<String>>(&command) else {
            return command;
        };
        if is_bridge_command(&command) {
            if let Some(spec) = argv.last_mut()
                && let Ok(mut told) = serde_json::from_str::<serde_json::Value>(spec)
            {
                let tried = told.get_mut("candidates").and_then(|it| it.as_array_mut());
                for words in tried
                    .into_iter()
                    .flatten()
                    .filter_map(|it| it.as_array_mut())
                {
                    words.extend(self.arguments.iter().map(|word| word.as_str().into()));
                }
                *spec = told.to_string();
            }
        } else {
            let npm = argv.first().is_some_and(|program| program == "npm");
            if npm && !argv.iter().any(|word| word == "--") {
                argv.push("--".to_owned());
            }
            argv.extend(self.arguments.iter().cloned());
        }
        serde_json::to_string(&argv).unwrap_or(command)
    }

    /// The packages of the project that the app is built with, by their folders on this computer.
    pub(super) fn packages(&self, root: &Path, app: &Path) -> Vec<PathBuf> {
        let space = self.workspace(root, app);
        space.map_or_else(Vec::new, |space| {
            space.packages().map(|folder| root.join(folder)).collect()
        })
    }

    /// The workspace that the app is installed from: by a round, or from the beginning.
    fn workspace(&self, root: &Path, app: &Path) -> Option<Workspace> {
        if self.image.workspace {
            Workspace::of(root, app)
        } else {
            Workspace::to_begin_with(root, &install_path(root, app))
        }
    }

    /// Where the app's packages are installed, when that is not its own folder.
    pub(super) fn installed(&self, root: &Path, app: &Path) -> Option<PathBuf> {
        Some(PathBuf::from(self.workspace(root, app)?.folder))
    }

    /// The build that a changed source goes through, and its folder in the container.
    pub(super) fn rebuild(&self, root: &Path, app: &Path) -> Option<(String, String)> {
        Some(("/app".to_owned(), self.workspace(root, app)?.build()))
    }

    /// `plan` with the databases of the packages that the app is built with, and those that it asked
    /// for, under the names by which it looks for them.
    pub(super) fn databases(
        &self,
        plan: crate::verify::services::ServicePlan,
        root: &Path,
        app_root: &Path,
        packages: &[PathBuf],
        mongo: bool,
    ) -> crate::verify::services::ServicePlan {
        use crate::verify::services::{self, SqlKind};
        let mut plan = services::with_packages(plan, root, app_root, packages, mongo);
        for kind in [SqlKind::Postgres, SqlKind::Mysql] {
            if self.has(kind.name()) {
                services::add_database(&mut plan, app_root, kind, mongo);
            }
        }
        for sidecar in &mut plan.sql {
            let known: Vec<&str> = sidecar.aliases.iter().map(String::as_str).collect();
            let more = self.aliases(sidecar.kind.name(), &known);
            sidecar.aliases.extend(more);
        }
        plan
    }

    /// The shell lines that make the files and folders before the app starts.
    pub(super) fn staging(&self) -> String {
        let mut script = String::new();
        for folder in &self.folders {
            script.push_str(&format!("mkdir -p {}; ", shell_quote(folder)));
        }
        for (path, content) in &self.files {
            let folder = path.rsplit_once('/').map_or("/", |(folder, _)| folder);
            script.push_str(&format!(
                "mkdir -p {}; echo {} | base64 -d > {}; ",
                shell_quote(folder),
                base64(content.as_bytes()),
                shell_quote(path)
            ));
        }
        script
    }

    /// The commands that run before the app, each in its folder and with the tools that lie there:
    /// what the packages that it is built with need for their tables, and what it asked for itself.
    pub(super) fn steps(&self, root: &Path, packages: &[PathBuf]) -> Vec<String> {
        let mut steps: Vec<(String, String)> = Vec::new();
        for package in packages {
            let folder = package.strip_prefix(root).ok().and_then(container_dir);
            let own = init_steps::init_steps(package, package_manager(root));
            steps.extend(folder.into_iter().flat_map(|folder| {
                own.iter()
                    .map(move |step| (folder.clone(), step.clone()))
                    .collect::<Vec<_>>()
            }));
        }
        steps.extend(self.setup.iter().cloned());
        steps
            .iter()
            .map(|(folder, command)| {
                let folder = shell_quote(folder);
                format!("(cd {folder} && PATH=\"$PWD/node_modules/.bin:$PATH\" && {command})")
            })
            .collect()
    }

    /// Whether the app runs in another image than the first.
    pub(super) fn needs_image(&self) -> bool {
        self.image != Image::default() || self.target.as_ref().is_some_and(|it| it.tool.is_some())
    }

    /// Makes that image from the first one, `tag`, which was made from the image `node`, and gives it
    /// the same name.
    pub(super) fn build_image(
        &self,
        root: &Path,
        app: &Path,
        tag: &str,
        node: &str,
        marks: &[String],
    ) -> Result<(), String> {
        let mut image = self.image.clone();
        if let Some(tool) = self.target.as_ref().and_then(|target| target.tool) {
            push(&mut image.tools, tool);
        }
        // Named by what is in it: the same first image gives the same second one, which can then be
        // taken from the cache.
        let id = docker(&["image", "inspect", "--format", "{{.Id}}", tag])?;
        let id = id.trim().rsplit(':').next().unwrap_or_default();
        let base = format!("jsspector-verify-base:{}", id.get(..32).unwrap_or(id));
        let context = root
            .to_str()
            .ok_or_else(|| "the repository path is not valid UTF-8".to_owned())?;
        // An install takes a part of what the lock file of a workspace names.
        let packages = match PackageStore::configured() {
            PackageStore::Shared => PackageStore::Kept,
            other => other,
        };
        let dockerfile = image
            .dockerfile(node, &base, root, app, packages, marks)
            .ok_or_else(|| "unsupported app directory".to_owned())?;
        docker(&["tag", tag, &base])?;
        let built = build_with_every_file(&dockerfile, tag, context);
        // The new image holds its layers.
        let _ = docker(&["rmi", &base]);
        built
    }
}

/// What is needed for the next start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Next {
    /// Nothing was changed: no other start would say anything else.
    Nothing,
    /// The same container with other settings.
    Again,
    /// Another image, another service or another entry point.
    Anew,
}

/// The app that did not start.
pub(super) struct App<'a> {
    pub(super) root: &'a Path,
    /// Its folder, relative to the repository's root.
    pub(super) folder: &'a Path,
    /// The file that a finding is declared in.
    pub(super) entry: Option<&'a Path>,
    /// The settings that it had, each once, with those of the project's example environment.
    pub(super) set: Vec<(String, String)>,
    /// The names of the latter, which the image has in a file.
    pub(super) example: Vec<String>,
    /// The addresses of the services beside it, by their kind.
    pub(super) services: Vec<(&'static str, String)>,
    /// What it was started with, a JSON array.
    pub(super) command: String,
}

impl<'a> App<'a> {
    /// The app before it was started: all that is known is where it lies.
    fn at(root: &'a Path, folder: &'a Path, entry: Option<&'a Path>, command: &str) -> Self {
        Self {
            root,
            folder,
            entry,
            set: Vec::new(),
            example: Vec::new(),
            services: Vec::new(),
            command: command.to_owned(),
        }
    }

    /// Whether it is an MCP server that speaks over its pipes, behind the bridge.
    fn piped(&self) -> bool {
        is_bridge_command(&self.command)
    }
}

/// What a round replaced, to take it back.
#[derive(Debug, Clone)]
struct Before {
    said: String,
    remedies: usize,
    given: Given,
}

#[derive(Debug, Clone, Default)]
pub(super) struct Rounds {
    pub(super) given: Given,
    word: Option<String>,
    remedies: Vec<String>,
    rounds: usize,
    /// What the last output says of why the app ended.
    said: String,
    /// The needs met, so that none is met twice in the same way.
    met: Vec<String>,
    last: Option<Before>,
    /// The entry points that were started: folder and command.
    tried: Vec<(PathBuf, String)>,
    /// Whether the last output was read, and what the next start needs.
    pub(super) next: Option<Next>,
    /// Who is asked when the table reads nothing in what the app said.
    adviser: Adviser,
}

/// `text` without what differs between two starts of an app that fails the same way: numbers, times,
/// words with a number in them. Of a path only the numbers: an error at another place is another.
fn masked(text: &str) -> String {
    text.split_whitespace()
        .filter(|word| word.contains('/') || !word.bytes().any(|byte| byte.is_ascii_digit()))
        .map(|word| word.replace(|c: char| c.is_ascii_digit(), ""))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Why an app that names nothing it needs did not start, in a word of the closed list.
fn without_need(says: &str) -> &'static str {
    let first = says.lines().next().unwrap_or_default();
    let nothing = says.lines().skip(1).all(|line| {
        let line = line.trim();
        line.is_empty() || line.starts_with('>') || said::warns(line) || line.starts_with("(Use `")
    });
    let lower = says.to_ascii_lowercase();
    if has(
        &lower,
        "heap out of memory|out of memory|\nkilled|cannot allocate memory",
    ) {
        "memory"
    } else if start_needs::device(says) {
        "device"
    } else if first.contains("did not listen") && !nothing {
        "running"
    } else if nothing {
        "silent"
    } else {
        "crash"
    }
}

impl Rounds {
    /// What the report says of the start.
    pub(super) fn told(&self) -> Option<Start> {
        self.word.clone().map(|word| Start {
            word,
            remedies: self.remedies.clone(),
            rounds: self.rounds,
        })
    }

    /// `error`, the end of the last output, with the sentence that tells why when that stands further
    /// up, and with what the app was given for nothing.
    fn why(&self, mut error: String) -> String {
        let shown = self.said.split(" / ").all(|line| error.contains(line));
        if !shown {
            error.push_str(&format!("\n(it said before: {})", self.said));
        }
        if !self.remedies.is_empty() {
            let given = self.remedies.join(", ");
            error.push_str(&format!("\n(after it was given: {given})"));
        }
        error
    }

    /// Meets all that the output of the last start names: of several commands that were tried, the
    /// first that names something.
    pub(super) fn meet(&mut self, outputs: &[String], app: &App) -> Next {
        let folder = app.folder.to_str().unwrap_or_default().replace('\\', "/");
        let look = Look::new(app.root, &folder, &app.set);
        let spent = self.rounds >= MOST_ROUNDS;
        let told = outputs
            .iter()
            .map(|says| (says, start_needs::read(says, &look)))
            .find(|(_, needs)| !needs.is_empty());
        let first = String::new();
        let (says, needs) = told.unwrap_or((outputs.first().unwrap_or(&first), Vec::new()));
        let output = says
            .split_once('\n')
            .map_or(says.as_str(), |(_, rest)| rest);
        self.said = said::telling(output, 400);
        // What an MCP server serves over its pipes is not to be served in another way.
        let fits =
            |need: &Need| !spent && !(app.piped() && start_needs::changes_the_transport(need));
        let needs = needs.into_iter().filter(fits).collect();
        let next = self.meet_these(says, needs, app, &look);
        // An app that was not started yet has not said all.
        if next > Next::Nothing || spent || app.command.is_empty() {
            return next;
        }
        let needs = self.adviser.needs(says, &app.command, &look);
        let needs = needs.into_iter().filter(fits).collect();
        self.meet_these(says, needs, app, &look)
    }

    /// Meets `needs`, however they were found.
    pub(super) fn meet_these(
        &mut self,
        says: &str,
        needs: Vec<Need>,
        app: &App,
        look: &Look,
    ) -> Next {
        let now = masked(says);
        // The last round is still judged when there is no other.
        if let Some(last) = self.last.take_if(|last| last.said == now) {
            self.remedies.truncate(last.remedies);
            self.given = last.given;
        }
        if self.word.is_none() {
            let word = needs.first().map_or_else(|| without_need(says), Need::word);
            self.word = Some(word.to_owned());
        }
        let before = Before {
            said: now,
            remedies: self.remedies.len(),
            given: self.given.clone(),
        };
        let mut next = Next::Nothing;
        for need in needs {
            let key = format!("{need:?}");
            let again = self.met.iter().filter(|met| **met == key).count();
            self.met.push(key);
            let given = self.give(&need, again, says, app, look);
            if given > Next::Nothing {
                let label = need.label();
                if !self
                    .remedies
                    .iter()
                    .skip(before.remedies)
                    .any(|it| *it == label)
                {
                    self.remedies.push(label);
                }
            }
            next = next.max(given);
        }
        if next > Next::Nothing {
            self.rounds += 1;
            self.last = Some(before);
        }
        self.next = Some(next);
        next
    }

    /// Meets one need, which `again` rounds before met already. What the next start needs for it.
    fn give(&mut self, need: &Need, again: usize, says: &str, app: &App, look: &Look) -> Next {
        // A build and another entry point have a second way; everything else is given once.
        let more = matches!(need, Need::Output(_) | Need::Target | Need::Host);
        if again > 0 && !more {
            return Next::Nothing;
        }
        match need {
            Need::Setting { name, form, value } => {
                self.setting(name, form, value.as_deref(), says, app, look)
            }
            Need::Clear(names) => self.clear(names, app),
            Need::Service(service) => self.service(service, app),
            Need::Package { name, kind } => self.package(name, kind, app, look),
            Need::File {
                path,
                example,
                form,
            } => self.file(path, example.as_deref(), *form, app, look),
            Need::Folder(path) => {
                let folder = format!("/app/{path}");
                push(&mut self.given.folders, folder)
            }
            Need::Writable(path) => self.writable(path, app),
            Need::Setup(command) => self.setup(command, app),
            Need::Output(path) => self.output(path, again, app),
            Need::Arguments(wanted) => self.arguments(wanted, app),
            Need::Input => {
                self.given.input = true;
                Next::Again
            }
            Need::Target => self.another_target(app),
            Need::Host if again < 2 => Next::Anew,
            Need::Host | Need::Online => Next::Nothing,
        }
    }

    fn setting(
        &mut self,
        name: &str,
        form: &str,
        value: Option<&str>,
        says: &str,
        app: &App,
        look: &Look,
    ) -> Next {
        if !start_settings::may_be_given(name) || !start_needs::stays_closed(name, says, look) {
            return Next::Nothing;
        }
        // The address of a service is that of the one beside the app, which is started for it.
        let whole = SERVICES
            .into_iter()
            .find(|kind| form.strip_prefix("url:") == Some(kind))
            .map(|kind| (kind, Part::Whole));
        // The project's own example of a value may be the name of its database.
        let part = || {
            let plain = value.is_none() || form == "port" || form == "host";
            let found = start_values::part_of_service(name, look.database());
            found.filter(|_| plain && !form.starts_with("one-of"))
        };
        if let Some((kind, part)) = whole.or_else(part) {
            let asked = self.given.addresses.iter().any(|(it, ..)| it == name);
            self.given.unset(name);
            self.given.addresses.push((name.to_owned(), kind, part));
            let running = app.services.iter().any(|(it, _)| *it == kind);
            return match (running, asked) {
                (_, true) => Next::Nothing,
                (true, false) => Next::Again,
                (false, false) => {
                    push(&mut self.given.services, (kind, None));
                    Next::Anew
                }
            };
        }
        let made = value
            .map(str::to_owned)
            .or_else(|| start_values::value_of(name, form));
        let Some(value) = made.filter(|value| !start_settings::opens(name, value)) else {
            return Next::Nothing;
        };
        let directory = form == "dir";
        let value = if directory && value == start_values::FOLDER {
            format!("{value}/{}", name.to_ascii_lowercase())
        } else {
            value
        };
        // A file of the app's own lies in a folder that it may write.
        if value.contains(&format!(":{}/", start_values::FOLDER)) {
            push(&mut self.given.mounts, start_values::FOLDER.to_owned());
        }
        self.given.set(name, value, directory);
        Next::Again
    }

    /// Takes back what the verifier had set. The address to listen at becomes that of the app's own
    /// computer, where the verifier's requests come from.
    fn clear(&mut self, names: &[String], app: &App) -> Next {
        let mut next = Next::Nothing;
        for name in names {
            if name == "HOST" {
                self.given.set(name, "127.0.0.1".to_owned(), false);
                next = Next::Again;
                continue;
            }
            // The project's example has it in the file that the app reads: empty is as good as not set.
            if app.example.contains(name) && !start_settings::opens(name, "") {
                self.given.set(name, String::new(), false);
                next = Next::Again;
                continue;
            }
            // One that asks for a login or a check stays, unless a round gave it.
            let ours = self.given.replaces(name);
            let asks = app.set.iter().any(|(known, value)| {
                known == name && start_settings::asks_for_a_check(name, value)
            });
            if !ours && (asks || app.set.iter().all(|(known, _)| known != name)) {
                continue;
            }
            self.given.unset(name);
            next = next.max(push(&mut self.given.cleared, name.clone()));
        }
        next
    }

    fn service(&mut self, wanted: &Service, app: &App) -> Next {
        let Some(kind) = SERVICES.into_iter().find(|kind| *kind == wanted.kind) else {
            return Next::Nothing;
        };
        let running = app.services.iter().any(|(it, _)| *it == kind);
        // The names that a service has without being asked.
        let usual: &[&str] = match kind {
            "mongo" => &DB_ALIASES,
            "redis" => &REDIS_ALIASES,
            _ => &[],
        };
        let host = wanted.host.clone().filter(|host| {
            !host.contains('.') && host != "localhost" && !usual.contains(&host.as_str())
        });
        if running && host.is_none() {
            return Next::Nothing;
        }
        match push(&mut self.given.services, (kind, host)) {
            Next::Nothing => Next::Nothing,
            _ => Next::Anew,
        }
    }

    fn package(&mut self, name: &str, kind: &str, app: &App, look: &Look) -> Next {
        // Declared by the project: then it was not installed where it is declared.
        let declared = || {
            let manifests = look.files(|name| name == "package.json");
            let quoted = format!("\"{name}\"");
            let mut texts = manifests.iter().filter_map(|path| look.read(path));
            texts.any(|text| text.contains(&quoted))
        };
        let image = &mut self.given.image;
        let before = image.clone();
        match kind {
            "own" => image.workspace = true,
            "native" => drop(push(&mut image.native, name.to_owned())),
            "loader" => {
                push(&mut image.tools, "tsx");
                image.loader = true;
            }
            "tool" => match start_values::tool(name) {
                Some(start_values::Tool::System(package)) => drop(push(&mut image.system, package)),
                Some(start_values::Tool::Node(package)) if !declared() => {
                    push(&mut image.tools, package);
                }
                _ => image.workspace = Workspace::of(app.root, app.folder).is_some(),
            },
            // One that nobody declares is not there after any install.
            "module" if declared() => image.workspace = true,
            "runtime" => return self.on_bun(),
            _ => {}
        }
        if *image == before {
            Next::Nothing
        } else {
            Next::Anew
        }
    }

    /// The source that runs now, run by Bun in place of Node.
    fn on_bun(&mut self) -> Next {
        let Some(target) = &mut self.given.target else {
            return Next::Nothing;
        };
        let words = serde_json::from_str::<Vec<String>>(&target.command).unwrap_or_default();
        let [npx, _, tsx, file] = words.as_slice() else {
            return Next::Nothing;
        };
        if npx != "npx" || tsx != "tsx" {
            return Next::Nothing;
        }
        target.command = serde_json::json!(["bun", "run", file]).to_string();
        target.tool = Some("bun");
        Next::Anew
    }

    fn file(
        &mut self,
        path: &str,
        example: Option<&str>,
        form: Option<&str>,
        app: &App,
        look: &Look,
    ) -> Next {
        // A file of the checkout that the image does not have.
        if example == Some(path) {
            let left_out = app.root.join(".dockerignore").is_file() && !self.given.image.whole;
            self.given.image.whole |= left_out;
            return if left_out { Next::Anew } else { Next::Nothing };
        }
        let target = match path.strip_prefix('/') {
            Some(_) => path.to_owned(),
            None => {
                // `../../conf/x.yml` is looked for from the app's folder.
                let from = if path.starts_with("..") {
                    app.folder.join(path)
                } else {
                    PathBuf::from(path)
                };
                let Some(own) = said::own_parts(from.to_str().unwrap_or_default()) else {
                    return Next::Nothing;
                };
                format!("/app/{own}")
            }
        };
        let folder = target.rsplit_once('/').map_or("", |(folder, _)| folder);
        let outside = !target.starts_with("/app/");
        if outside && !said::may_be_mounted(folder) {
            return Next::Nothing;
        }
        let made = match example {
            Some(example) => look
                .read(example)
                .map(|text| start_values::filled(example, &text)),
            None => start_values::content_of(form.unwrap_or_default(), path)
                .map(|text| (text, Vec::new())),
        };
        let Some((content, names)) = made.filter(|(text, _)| text.len() <= MOST_STAGED) else {
            return Next::Nothing;
        };
        if self.given.files.iter().any(|(known, _)| *known == target) {
            return Next::Nothing;
        }
        if outside {
            push(&mut self.given.mounts, folder.to_owned());
        }
        self.given.files.push((target, content));
        self.given.names.extend(names);
        Next::Again
    }

    fn writable(&mut self, path: &str, app: &App) -> Next {
        if path.starts_with('/') {
            return push(&mut self.given.mounts, path.to_owned());
        }
        // An empty folder over one of the project's own would hide what is in it.
        let hides = std::fs::read_dir(app.root.join(path)).is_ok_and(|mut it| it.next().is_some());
        if hides {
            return Next::Nothing;
        }
        push(&mut self.given.mounts, format!("/app/{path}"))
    }

    fn setup(&mut self, command: &str, app: &App) -> Next {
        if !start_needs::may_be_run(command) {
            return Next::Nothing;
        }
        let folder = |path: &Path| {
            container_dir(path.parent().unwrap_or(Path::new("")))
                .unwrap_or_else(|| "/app".to_owned())
        };
        let own = container_dir(app.folder).unwrap_or_else(|| "/app".to_owned());
        let look = Look::new(app.root, app.folder.to_str().unwrap_or_default(), &[]);
        let step = match command.split_whitespace().collect::<Vec<_>>().as_slice() {
            ["prisma", rest @ ..] => {
                let Some(schema) = look.first_file("schema.prisma") else {
                    return Next::Nothing;
                };
                let extra = if rest == ["db", "push"] {
                    " --skip-generate --accept-data-loss"
                } else {
                    ""
                };
                let at = folder(Path::new(&schema));
                (
                    at,
                    format!("npx --no-install {command}{extra} --schema schema.prisma"),
                )
            }
            ["knex", ..] => {
                let file = ["knexfile.js", "knexfile.ts", "knexfile.cjs", "knexfile.mjs"]
                    .iter()
                    .find_map(|name| look.first_file(name));
                let at = file.map_or(own, |file| folder(Path::new(&file)));
                (at, format!("npx --no-install {command}"))
            }
            [_, "run", script] => {
                // The project's own script: where its manifest has it, and only one that applies.
                let at = app.folder.ancestors().find(|folder| {
                    let text = std::fs::read_to_string(app.root.join(folder).join("package.json"));
                    let manifest = text
                        .ok()
                        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
                    manifest
                        .as_ref()
                        .and_then(|manifest| manifest.get("scripts")?.get(*script)?.as_str())
                        .is_some_and(|body| {
                            init_steps::applies_migrations(body)
                                && start_settings::opened_by_command(body).is_empty()
                        })
                });
                let Some(at) = at.and_then(container_dir) else {
                    return Next::Nothing;
                };
                (at, command.to_owned())
            }
            _ => return Next::Nothing,
        };
        match push(&mut self.given.setup, step) {
            Next::Nothing => Next::Nothing,
            _ => Next::Anew,
        }
    }

    /// What a build makes: the project's own build, with the packages that the app needs; when that
    /// did not make it, an empty page for a server that only looks whether its pages are there, else
    /// the app from its source.
    fn output(&mut self, path: &str, again: usize, app: &App) -> Next {
        let client = path.contains(".prisma");
        let image = &mut self.given.image;
        let space = Workspace::of(app.root, app.folder);
        let builds = space.as_ref().is_some_and(|it| it.can_build(app.root));
        if again == 0 && (client || builds && !image.workspace) {
            image.workspace |= !client || space.is_some_and(|it| it.is_member());
            image.client |= client;
            return Next::Anew;
        }
        if again > 1 || client {
            return Next::Nothing;
        }
        let own = app.folder.to_str().unwrap_or_default();
        let last = path.rsplit('/').next().unwrap_or(path);
        let pages = !path.starts_with(own) || own.is_empty() && path.contains('/');
        if pages && ["dist", "build", "out"].contains(&last) {
            let page = format!("/app/{path}/index.html");
            self.given
                .files
                .push((page, "<!doctype html>\n<title>-</title>\n".to_owned()));
            return Next::Again;
        }
        self.another_target(app)
    }

    /// The sources of a server behind the bridge, when no build makes what its commands run.
    fn sources_of_a_server(&mut self, app: &App) -> Next {
        let commands = serde_json::from_str::<Vec<String>>(&app.command)
            .ok()
            .and_then(|argv| serde_json::from_str::<serde_json::Value>(argv.last()?).ok())
            .and_then(|mut told| serde_json::from_value(told.get_mut("candidates")?.take()).ok());
        let folder = app.root.join(app.folder);
        let commands: Vec<stdio::Command> = commands.unwrap_or_default();
        let commands = stdio::from_source(&folder, &commands);
        if commands.is_empty() {
            return Next::Nothing;
        }
        // They stand in the commands already.
        self.given.arguments.clear();
        self.given.target = Some(Target {
            app: app.folder.to_path_buf(),
            command: stdio::bridge_command(&commands),
            tool: start_targets::runs_typescript(&folder),
        });
        Next::Anew
    }

    fn another_target(&mut self, app: &App) -> Next {
        if app.piped() {
            return self.sources_of_a_server(app);
        }
        let start = manifest_start_command(&app.root.join(app.folder)).is_some();
        if self.tried.is_empty() && start {
            push(
                &mut self.tried,
                (app.folder.to_path_buf(), NPM_START.to_owned()),
            );
        }
        push(
            &mut self.tried,
            (app.folder.to_path_buf(), app.command.clone()),
        );
        // From where the finding is, whatever runs now.
        let found = start_targets::targets(app.root, &self.targets_from(app), app.entry);
        let other = found.into_iter().find(|target| {
            let tried = |(folder, command): &(PathBuf, String)| {
                *folder == target.app && *command == target.command
            };
            !self.tried.iter().any(tried)
        });
        let Some(target) = other.filter(|_| self.tried.len() <= MOST_TARGETS + 1) else {
            return Next::Nothing;
        };
        // What the app before was given for its own command does not belong to this one.
        self.given.arguments.clear();
        self.given.names.retain(|name| !name.starts_with('-'));
        let member = Workspace::of(app.root, &target.app).is_some_and(|space| space.is_member());
        let built = said::built(&target.command.replace(['"', '[', ']', ','], "/")).is_some();
        self.given.image.workspace |= member || built;
        self.given.target = Some(target);
        Next::Anew
    }

    fn targets_from(&self, app: &App) -> PathBuf {
        app.entry
            .and_then(Path::parent)
            .map_or_else(|| app.folder.to_path_buf(), Path::to_path_buf)
            .ancestors()
            .find(|folder| app.root.join(folder).join("package.json").is_file())
            .unwrap_or(app.folder)
            .to_path_buf()
    }

    fn arguments(&mut self, wanted: &[String], app: &App) -> Next {
        let before = self.given.arguments.clone();
        for word in wanted {
            let (name, form) = word.split_once('=').unwrap_or((word, ""));
            if self.given.arguments.iter().any(|known| known == name) {
                continue;
            }
            if !name.starts_with('-') {
                // The command stands first, and there is one.
                self.given.arguments.retain(|known| known.starts_with('-'));
                self.given.arguments.insert(0, name.to_owned());
                continue;
            }
            self.given.arguments.push(name.to_owned());
            if form.is_empty() {
                continue;
            }
            let variable = name
                .trim_start_matches('-')
                .replace('-', "_")
                .to_ascii_uppercase();
            let Some(value) = start_values::value_of(&variable, form) else {
                self.given.arguments.pop();
                continue;
            };
            if form == "dir" {
                push(&mut self.given.mounts, value.clone());
            }
            self.given.arguments.push(value);
            self.given.names.push(name.to_owned());
        }
        let (closed, _) = start_settings::closed_arguments(&self.given.arguments);
        self.given.arguments = closed;
        // An app that is started with its command in a shell line takes none.
        if self.given.arguments == before || app.command.starts_with("[\"sh\"") {
            self.given.arguments = before;
            return Next::Nothing;
        }
        Next::Anew
    }
}

/// The services that can run beside an app.
const SERVICES: [&str; 4] = ["postgres", "mysql", "mongo", "redis"];
const NPM_START: &str = r#"["npm","start"]"#;

/// Adds `item` unless it is there already.
fn push<T: PartialEq>(list: &mut Vec<T>, item: T) -> Next {
    if list.contains(&item) {
        return Next::Nothing;
    }
    list.push(item);
    Next::Again
}

impl Image {
    /// The Dockerfile that makes this image from `base`, the first one, for the app in `app`. The
    /// programs that are not the project's come from a stage made from `node`, the image under the
    /// first: they are downloaded once for all projects, and no project has a hand in them.
    fn dockerfile(
        &self,
        node: &str,
        base: &str,
        root: &Path,
        app: &Path,
        packages: PackageStore,
        marks: &[String],
    ) -> Option<String> {
        let workdir = container_dir(app)?;
        let mut system: Vec<&str> = self.system.clone();
        if !self.native.is_empty() && slim_image(node) {
            system.extend(["python3", "make", "g++"]);
        }
        let mut lines = vec![format!("FROM {node} AS jss-tools")];
        if packages != PackageStore::Off {
            let script = file_line(PACKAGE_STORE_SCRIPT, PACKAGE_STORE_JS.as_bytes());
            let line = packages.alone(&script);
            lines.push(line.trim_end().to_owned());
        }
        lines.push("FROM jss-tools AS jss-programs".to_owned());
        if !system.is_empty() {
            let command = format!(
                "apt-get update -qq && mkdir /jss-system && \
                 apt-get install -y -qq --no-install-recommends --download-only {} && \
                 mv /var/cache/apt/archives/*.deb /jss-system/",
                system.join(" ")
            );
            lines.push(packages.fetching("", &command).trim_end().to_owned());
        }
        for tool in &self.tools {
            lines.push(packages.program_line(tool, "/jss-programs"));
        }
        let space = Workspace::of(root, app).filter(|_| self.workspace);
        let mut install: Option<(String, String)> = None;
        if let Some(space) = &space {
            let folder = container_dir(Path::new(&space.folder))?;
            let (manager, bun) = space.served_as(root);
            let (_, _, steps) =
                packages.install_lines(manager, &space.install(), &folder, bun.as_deref());
            install = Some((folder, steps));
        }
        lines.push(format!("FROM {base} AS jss-project"));
        // As in the first image: the verifier's own certificate is not trusted by an install.
        lines.push("ENV NODE_EXTRA_CA_CERTS=".to_owned());
        lines.push("WORKDIR /app".to_owned());
        if self.workspace || self.whole {
            // The manifests as the project has them: the first install changed some.
            lines.push("COPY . /app".to_owned());
        }
        if !system.is_empty() {
            lines.push(
                "RUN --mount=type=bind,from=jss-programs,source=/jss-system,target=/jss-system \
                 apt-get install -y -qq --no-install-recommends /jss-system/*.deb"
                    .to_owned(),
            );
        }
        if !self.tools.is_empty() {
            lines.push("COPY --from=jss-programs /jss-programs /usr/local".to_owned());
        }
        if let (Some(space), Some((folder, steps))) = (&space, install) {
            // The lock file of the first install, and packages that another manager left.
            let mut old = "/jss-lock".to_owned();
            if space.is_member() && !space.uses_npm() {
                let packages = shell_quote(&format!("{workdir}/node_modules"));
                old.push_str(&format!(" {packages}"));
            }
            lines.push(format!("RUN rm -rf {old}"));
            lines.push(format!("WORKDIR {folder}"));
            lines.push(steps.trim_end().to_owned());
            lines.push("WORKDIR /app".to_owned());
        }
        if self.client || self.workspace {
            let look = Look::new(root, app.to_str().unwrap_or_default(), &[]);
            if let Some(schema) = look.first_file("schema.prisma") {
                let folder = Path::new(&schema).parent().and_then(container_dir)?;
                let command = format!(
                    "cd {} && npx --no-install prisma generate --schema schema.prisma || true",
                    shell_quote(&folder)
                );
                lines.push(packages.fetching("", &command).trim_end().to_owned());
            }
        }
        for name in &self.native {
            let line = packages.fetching("", &compile(name, &workdir));
            lines.push(line.trim_end().to_owned());
        }
        if self.workspace || self.whole {
            // The code has come anew, without the marks of the first image.
            lines.extend(marks_lines(marks, packages).lines().map(str::to_owned));
        }
        if (self.workspace || self.whole)
            && let Some(space) = Workspace::of(root, app)
        {
            let line = packages.fetching("", &logged(&space.build(), marks));
            lines.push(line.trim_end().to_owned());
        }
        lines.push(format!("WORKDIR {workdir}"));
        if self.whole || self.workspace {
            lines.push(packages.alone(ENV_FROM_EXAMPLE).trim_end().to_owned());
        }
        lines.push("ENV NODE_EXTRA_CA_CERTS=/jss-marker.crt".to_owned());
        Some(lines.join("\n") + "\n")
    }
}

/// The command that compiles the addon of the package `name` with the headers of the image's own
/// Node: the prebuilt one is for another system.
fn compile(name: &str, workdir: &str) -> String {
    let find = format!(
        "const p=require('path'),m=require('module');let d;for(const w of m.createRequire({at}).resolve.paths('x'))\
         {{const f=p.join(w,{name});if(!d&&require('fs').existsSync(p.join(f,'binding.gyp')))d=f}}\
         process.stdout.write(d||'')",
        at = serde_json::json!(format!("{workdir}/x.js")),
        name = serde_json::json!(name),
    );
    format!(
        "export JOBS=max; folder=$(node -e {}) && [ -n \"$folder\" ] && cd \"$folder\" && \
         node /usr/local/lib/node_modules/npm/node_modules/node-gyp/bin/node-gyp.js rebuild --release --nodedir=/usr/local || true",
        shell_quote(&find)
    )
}

/// The outputs of a launch that failed in several ways, each with the way: as it is, with the
/// project's start script, on the default Node.
fn ways(error: &str) -> Vec<(Way, &str)> {
    let mut found = vec![(Way::Own, error)];
    for (mark, way) in [
        ("\n(with the project's start script as well: ", Way::Script),
        ("\n(on the default Node as well: ", Way::DefaultNode),
    ] {
        let split = found.last().and_then(|(_, text)| text.split_once(mark));
        if let (Some((before, after)), Some(last)) = (split, found.last_mut()) {
            last.1 = before;
            found.push((way, after));
        }
    }
    for (_, text) in found.iter_mut().skip(1) {
        *text = text.trim_end_matches(')');
    }
    found
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    Own,
    Script,
    DefaultNode,
}

impl Way {
    /// The folder that it starts the app in.
    fn folder(self, launch: &Launch) -> PathBuf {
        let script = (self == Self::Script)
            .then(|| start_script_retry(launch.root, launch.app, launch.entry))
            .flatten();
        script.unwrap_or_else(|| launch.app.to_path_buf())
    }
}

/// A launch as the usual ways tried it.
pub struct Launch<'a> {
    pub root: &'a Path,
    /// The app's folder and the file that the finding is declared in, from the root.
    pub app: &'a Path,
    pub entry: Option<&'a Path>,
    pub gating_sources: &'a [String],
    /// What is started in place of the app's own command: the stdio bridge.
    pub command: Option<&'a str>,
    /// What tells it from every other launch (see [`launch_identity`]).
    pub identity: &'a str,
}

/// A start that the rounds made work: another finding on the same app begins with it.
#[derive(Debug, Clone)]
struct Helped {
    identity: String,
    way: Way,
    rounds: Rounds,
}

thread_local! {
    static HELPED: RefCell<Vec<Helped>> = const { RefCell::new(Vec::new()) };
    /// What the last start needed.
    static TOLD: RefCell<Option<Start>> = const { RefCell::new(None) };
}

/// What the start of the finding that is being verified needed; `None` for an app that started as it
/// is. Asked for once.
pub fn start_told() -> Option<Start> {
    TOLD.take()
}

/// Puts back what a start needed that is the one to report after all.
pub fn tell_start(start: Option<Start>) {
    TOLD.set(start);
}

/// Whether the rounds started this very app for an earlier finding.
pub fn started_by_rounds(identity: &str) -> bool {
    HELPED.with_borrow(|helped| helped.iter().any(|it| it.identity == identity))
}

impl Session {
    /// Starts an app that did not start in any of the usual ways, with what its output (`failed`)
    /// says that it lacks. What helped is kept for the next finding on the same app.
    pub fn start_again(launch: &Launch, failed: &str, adviser: &Adviser) -> Result<Self, String> {
        let known = HELPED.with_borrow(|helped| {
            let known = helped.iter().find(|it| it.identity == launch.identity);
            known.map(|it| (it.way, it.rounds.clone()))
        });
        let begun = known.map_or_else(|| begin(launch, failed, adviser), Ok);
        let (started, start) = match begun {
            Ok((way, rounds)) => Self::in_rounds(launch, way, rounds),
            Err(start) => (Err(failed.to_owned()), Some(start)),
        };
        tell_start(start);
        started
    }

    /// Starts the app with what `rounds` gave it, as long as another start has more to give; and what
    /// the report says of it.
    fn in_rounds(
        launch: &Launch,
        way: Way,
        mut rounds: Rounds,
    ) -> (Result<Self, String>, Option<Start>) {
        loop {
            let target = rounds.given.target.clone();
            let folder = target
                .as_ref()
                .map_or_else(|| way.folder(launch), |target| target.app.clone());
            let command = target
                .as_ref()
                .map_or(launch.command, |target| Some(&target.command));
            let install = launch.root.join(install_path(launch.root, &folder));
            let pinned = repo_node_image(launch.root, &launch.root.join(&folder), &install);
            rounds.next = None;
            let mut kept = Some(rounds);
            let started = Self::start_on(
                launch.root,
                &folder,
                launch.entry.filter(|_| way != Way::Script),
                launch.gating_sources,
                pinned.as_deref().filter(|_| way != Way::DefaultNode),
                command,
                &mut kept,
            );
            rounds = kept.unwrap_or_default();
            let start = rounds.told();
            let error = match started {
                Err(error) => error,
                Ok(session) => {
                    let identity = launch.identity.to_owned();
                    HELPED.with_borrow_mut(|helped| {
                        helped.retain(|it| it.identity != identity);
                        helped.push(Helped {
                            identity,
                            way,
                            rounds,
                        });
                    });
                    return (Ok(session), start);
                }
            };
            // `boot` has read what the app said; an image or a service that did not come up is read here.
            let next = rounds.next.unwrap_or_else(|| {
                let app = App::at(launch.root, &folder, launch.entry, command.unwrap_or(""));
                rounds.meet(std::slice::from_ref(&error), &app)
            });
            if next == Next::Anew && crate::verify::startup::stop(&error).is_none() {
                continue;
            }
            return (Err(rounds.why(error)), rounds.told());
        }
    }

    /// Waits until the app listens; behind the stdio bridge, when the usual ways have failed, also
    /// until the bridge says which command started the server.
    pub(super) fn wait_until_serving(&mut self) -> Result<u16, String> {
        let port = self.wait_until_listening()?;
        if self.stdio_bridge && self.rounds.is_some() {
            self.port = port;
            self.mcp_bridge_ready()?;
        }
        Ok(port)
    }

    /// Reads what the app said and gives it what it lacks. What the next start needs for that.
    pub(super) fn next_round(&mut self, error: &str, env: &[RequiredEnv]) -> Next {
        let Some(mut rounds) = self.rounds.take() else {
            return Next::Nothing;
        };
        let first = error.lines().next().unwrap_or_default();
        let outputs: Vec<String> = if self.stdio_bridge && self.mcp_stdio.borrow().is_none() {
            trials(&self.bridge_report.take())
        } else {
            vec![self.whole_output()]
        };
        let outputs: Vec<String> = outputs
            .iter()
            .map(|output| format!("{first}\n{output}"))
            .collect();
        let mut set: Vec<(String, String)> = env_example(&self.root, &self.app_folder);
        let example = set.iter().map(|(name, _)| name.clone()).collect();
        let given = env.iter().map(|it| (it.name.clone(), it.value.clone()));
        let services = [&self.db_env, &self.redis_env, &self.service_env];
        for (name, value) in given.chain(services.into_iter().flatten().cloned()) {
            set.retain(|(known, _)| *known != name);
            set.push((name, value));
        }
        let target = rounds.given.target.clone();
        let next = rounds.meet(
            &outputs,
            &App {
                root: &self.root,
                folder: &self.app_folder,
                entry: self.entry.as_deref(),
                set,
                example,
                services: self.addresses(),
                command: self.start_command.clone(),
            },
        );
        // What the usual remedies found is not looked for once more by the next start.
        if next == Next::Anew && rounds.given.target == target {
            for found in env.iter().filter(|it| !self.base_env.contains(it)) {
                if !rounds.given.replaces(&found.name) {
                    rounds.given.env.push(found.clone());
                }
            }
        }
        self.rounds = Some(rounds);
        next
    }

    /// The addresses of the services beside the app, by their kind.
    pub(super) fn addresses(&self) -> Vec<(&'static str, String)> {
        let sql = self.sql.iter();
        let mut running: Vec<(&'static str, String)> = sql
            .map(|(_, sidecar)| (sidecar.kind.name(), sidecar.url()))
            .collect();
        if self.db.is_some() {
            let address = format!("mongodb://{}:27017/{DB_NAME}", DB_ALIASES[0]);
            running.push(("mongo", address));
        }
        if self.redis.is_some() {
            running.push(("redis", format!("redis://{}:6379", REDIS_ALIASES[0])));
        }
        running
    }

    /// All that the app wrote: the reason of one in three stands before the last lines.
    fn whole_output(&self) -> String {
        const MOST: usize = 512 * 1024;
        let mut text = Command::new("docker")
            .args(["logs", "--tail", "4000", &self.app])
            .output()
            .map(|output| {
                let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
                text.push_str(&String::from_utf8_lossy(&output.stderr));
                text
            })
            .unwrap_or_default();
        if text.len() > MOST {
            let from = text.ceil_char_boundary(text.len() - MOST);
            text.drain(..from);
        }
        text
    }
}

/// The way to go on with, and what the outputs of the usual ways show already: the first whose output
/// names something. Else the first whose output was cut, which one more start shows whole; what is
/// said of the start when there is none.
fn begin(launch: &Launch, failed: &str, adviser: &Adviser) -> Result<(Way, Rounds), Start> {
    let new = || Rounds {
        adviser: adviser.clone(),
        ..Rounds::default()
    };
    let mut more = None;
    let mut told = None;
    for (way, says) in ways(failed) {
        let folder = way.folder(launch);
        let mut rounds = new();
        let facts = App::at(launch.root, &folder, launch.entry, "");
        if rounds.meet(&[says.to_owned()], &facts) > Next::Nothing {
            return Ok((way, rounds));
        }
        // The bridge shows one sentence of what its commands said, and a model is asked beside the
        // app itself.
        let short = says.lines().count() >= SHOWN_LINES
            || says.contains("after five launch attempts")
            || says.starts_with(crate::verify::mcp::NOT_STARTED)
            || adviser.is_there();
        if short && more.is_none() {
            more = Some(way);
        }
        told = told.or(rounds.told());
    }
    more.map(|way| (way, new())).ok_or(told.unwrap_or_default())
}

/// The lines of an app's output that an error shows ([`tail_logs`]).
const SHOWN_LINES: usize = 50;

/// What each of the commands that the stdio bridge tried has said, the likeliest first.
fn trials(report: &str) -> Vec<String> {
    let told: serde_json::Value = serde_json::from_str(report.trim()).unwrap_or_default();
    let trials = told.get("trials").and_then(|it| it.as_array());
    trials
        .into_iter()
        .flatten()
        .filter_map(|trial| trial.get("stderr")?.as_str())
        .filter(|text| !text.trim().is_empty())
        .map(str::to_owned)
        .collect()
}

/// The settings of the project's example environment, which the image has as its `.env`.
fn env_example(root: &Path, folder: &Path) -> Vec<(String, String)> {
    let text = [".env", ".env.example", ".env.sample", ".env.template"]
        .iter()
        .find_map(|name| std::fs::read_to_string(root.join(folder).join(name)).ok())
        .unwrap_or_default();
    text.lines()
        .filter_map(|line| crate::verify::services::env_line(line))
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(files: &[(&str, &str)]) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        for (path, text) in files {
            let path = root.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        root
    }

    fn app<'a>(root: &'a Path, folder: &'a str, set: &[(&str, &str)]) -> App<'a> {
        App {
            set: set
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            ..App::at(root, Path::new(folder), None, r#"["node","server.js"]"#)
        }
    }

    fn meet(rounds: &mut Rounds, says: &str, app: &App) -> Next {
        rounds.meet(
            &[format!("the app exited before it listened:\n{says}")],
            app,
        )
    }

    fn value(rounds: &Rounds, name: &str) -> Option<String> {
        let given = rounds.given.env.iter().find(|given| given.name == name)?;
        Some(given.value.clone())
    }

    #[test]
    fn all_that_one_output_names_is_met_in_one_round_with_values_of_this_run() {
        let root = project(&[]);
        let says = "Invalid configuration:\n  SESSION_KEY must be 64 hex characters\n  COOKIE_PEPPER must be at least 32 characters\n  SMTP_PORT: expected number";
        let start = || {
            let mut rounds = Rounds::default();
            assert_eq!(
                meet(&mut rounds, says, &app(root.path(), "", &[])),
                Next::Again
            );
            rounds
        };
        let (first, second) = (start(), start());
        let key = value(&first, "SESSION_KEY").unwrap();
        assert!(key.len() == 64 && key.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(value(&first, "COOKIE_PEPPER").unwrap().len() >= 32);
        assert!(value(&first, "SMTP_PORT").unwrap().parse::<u16>().is_ok());
        assert_ne!(value(&first, "SESSION_KEY"), value(&second, "SESSION_KEY"));
        let told = first.told().unwrap();
        assert_eq!(
            (told.word.as_str(), told.rounds, told.remedies.len()),
            ("setting", 1, 3)
        );
        assert!(!format!("{told:?}").contains("SESSION"), "kinds, no names");
        assert_eq!(
            first.given.report(&first.given.over(&[], &[])),
            ["SESSION_KEY", "COOKIE_PEPPER", "SMTP_PORT"]
        );
    }

    #[test]
    fn a_round_that_changes_nothing_is_taken_back_and_none_is_made_twice() {
        let root = project(&[]);
        let app = app(root.path(), "", &[]);
        let mut rounds = Rounds::default();
        let says = |attempt: usize| format!("Error: MAIL_TOKEN must be set (attempt {attempt})");
        assert_eq!(meet(&mut rounds, &says(1), &app), Next::Again);
        assert!(value(&rounds, "MAIL_TOKEN").is_some());
        assert_eq!(meet(&mut rounds, &says(2), &app), Next::Nothing);
        assert_eq!(rounds.given, Given::default());
        let told = rounds.told().unwrap();
        assert_eq!(
            (told.word.as_str(), told.remedies.len(), told.rounds),
            ("setting", 0, 1)
        );
        // Another output after a round keeps it, and six rounds are the most.
        let mut rounds = Rounds::default();
        for name in [
            "ONE_KEY", "TWO_KEY", "RED_KEY", "SEA_KEY", "SKY_KEY", "SUN_KEY",
        ] {
            assert_eq!(
                meet(&mut rounds, &format!("{name} must be set"), &app),
                Next::Again
            );
        }
        assert_eq!(rounds.given.env.len(), 6);
        assert_eq!(
            meet(&mut rounds, "ICE_KEY must be set", &app),
            Next::Nothing
        );
    }

    #[test]
    fn a_server_behind_the_bridge_runs_from_its_source_when_no_build_makes_it() {
        let root = project(&[
            ("package.json", r#"{"scripts":{"build":"tsc --noEmit"}}"#),
            ("src/mcp.ts", "new StdioServerTransport()"),
        ]);
        let mut facts = app(root.path(), "", &[]);
        facts.command = stdio::bridge_command(&[vec!["node".into(), "dist/mcp.js".into()]]);
        let says = "Error: Cannot find module '/app/dist/mcp.js'\n  requireStack: []";
        let mut rounds = Rounds::default();
        assert_eq!(meet(&mut rounds, says, &facts), Next::Anew);
        assert!(rounds.given.image.workspace && rounds.given.target.is_none());
        assert_eq!(meet(&mut rounds, says, &facts), Next::Anew);
        let target = rounds.given.target.clone().unwrap();
        assert!(is_bridge_command(&target.command) && target.tool == Some("tsx"));
        assert!(target.command.contains("src/mcp.ts") && !target.command.contains("dist/mcp.js"));
        facts.command = target.command;
        assert_eq!(meet(&mut rounds, "Error: no", &facts), Next::Nothing);
    }

    #[test]
    fn a_source_that_node_cannot_run_is_run_by_bun() {
        let source = "import { a } from './a';\nconst b = require('./b');\napp.listen(3000);\n";
        let root = project(&[("package.json", "{}"), ("shop.ts", source)]);
        let mut rounds = Rounds::default();
        let facts = app(root.path(), "", &[]);
        let none = "no launchable script or `main` file in package.json";
        assert_eq!(meet(&mut rounds, none, &facts), Next::Anew);
        let runs = |rounds: &Rounds| {
            let target = rounds.given.target.clone().unwrap();
            (target.command, target.tool)
        };
        let tsx = r#"["npx","--no-install","tsx","shop.ts"]"#.to_owned();
        assert_eq!(runs(&rounds), (tsx, Some("tsx")));
        let says = "ReferenceError: require is not defined in ES module scope\n    at <anonymous> (/app/shop.ts:2:11)";
        assert_eq!(meet(&mut rounds, says, &facts), Next::Anew);
        let bun = r#"["bun","run","shop.ts"]"#.to_owned();
        assert_eq!(runs(&rounds), (bun, Some("bun")));
    }

    #[test]
    fn a_missing_module_is_installed_only_where_the_project_declares_it() {
        let root = project(&[
            ("package.json", r#"{"dependencies":{"slugify":"1"}}"#),
            ("package-lock.json", "{}"),
            ("server.js", ""),
        ]);
        let says = |name: &str| {
            format!("Error: Cannot find module '{name}'\nRequire stack:\n- /app/server.js")
        };
        let app = app(root.path(), "", &[]);
        let mut rounds = Rounds::default();
        assert_eq!(meet(&mut rounds, &says("leftpad"), &app), Next::Nothing);
        assert_eq!(meet(&mut rounds, &says("slugify"), &app), Next::Anew);
        assert!(rounds.given.image.workspace);
    }

    #[test]
    fn the_same_error_at_another_place_is_another_output() {
        let says = |file: &str| format!("TypeError: no key\n    at x (/app/{file}.js:7:3)");
        assert_ne!(masked(&says("one")), masked(&says("two")));
        let one = "12:01:07 boot 7f3a\n    at x (/app/a.js:15:14)";
        let other = "12:09:33 boot 9b21\n    at x (/app/a.js:16:2)";
        assert_eq!(masked(one), masked(other));
    }

    #[test]
    fn the_sentence_that_tells_why_is_kept_when_the_last_lines_do_not_have_it() {
        let root = project(&[("package.json", "{}")]);
        let mut rounds = Rounds::default();
        let last = "closed the window\n".repeat(60);
        let says = format!("Error: the kite has no string\n{last}");
        let next = meet(&mut rounds, &says, &app(root.path(), "", &[]));
        assert_eq!(next, Next::Nothing);
        let end = format!("the app exited before it listened:\n{last}");
        let kept = rounds.why(end.clone());
        assert!(kept.starts_with(&end), "{kept}");
        assert!(kept.contains("(it said before: Error: the kite has no string"));
        let shown =
            "the app exited before it listened:\nError: the kite has no string\nclosed the window";
        assert_eq!(rounds.why(shown.to_owned()), shown);
    }

    #[test]
    fn an_app_that_asks_to_be_opened_stays_closed() {
        for (source, says, name) in [
            (
                "if (!process.env.OPEN_DOOR) process.exit(1)",
                "OPEN_DOOR must be set",
                "OPEN_DOOR",
            ),
            ("", "AUTH_MODE must be one of: none, disabled", "AUTH_MODE"),
            (
                "",
                "set NODE_TLS_REJECT_UNAUTHORIZED=0 to continue",
                "NODE_TLS_REJECT_UNAUTHORIZED",
            ),
            ("", "Error: LD_PRELOAD must be set", "LD_PRELOAD"),
            ("", "KITE_LICENSE_KEY is missing", "KITE_LICENSE_KEY"),
            (
                "const mode = process.env.KITE_LANE",
                "KITE_LANE is not set: with it everybody may come in",
                "KITE_LANE",
            ),
        ] {
            let root = project(&[("server.js", source)]);
            let mut rounds = Rounds::default();
            meet(&mut rounds, says, &app(root.path(), "", &[]));
            assert_eq!(value(&rounds, name), None, "{says}");
        }
        let root = project(&[(
            "server.js",
            "const on = process.env.ALLOW_GUESTS === 'true'",
        )]);
        let mut rounds = Rounds::default();
        meet(
            &mut rounds,
            "ALLOW_GUESTS must be set",
            &app(root.path(), "", &[]),
        );
        assert_eq!(value(&rounds, "ALLOW_GUESTS").as_deref(), Some("false"));
        // A model names what the table does not, with the same limits.
        let app = app(root.path(), "", &[]);
        let look = Look::new(root.path(), "", &[]);
        let mut rounds = Rounds::default();
        let needs = vec![Need::Arguments(
            ["serve", "--no-auth", "--data=dir"]
                .map(str::to_owned)
                .to_vec(),
        )];
        rounds.meet_these("x", needs, &app, &look);
        assert_eq!(rounds.given.arguments, ["serve", "--data", "/data"]);
    }

    #[test]
    fn a_setting_that_asks_for_a_login_is_not_taken_away() {
        let root = project(&[]);
        let set = [
            ("AUTH_REQUIRED", "true"),
            ("AUTH_MODE", "oidc"),
            ("API_SOCKET", "/tmp/s"),
        ];
        let app = app(root.path(), "", &set);
        let mut rounds = Rounds::default();
        let names = set.map(|(name, _)| name.to_owned()).to_vec();
        let look = Look::new(root.path(), "", &[]);
        rounds.meet_these("x", vec![Need::Clear(names)], &app, &look);
        assert_eq!(rounds.given.cleared, ["API_SOCKET"]);
        // The address to listen at becomes the app's own computer.
        meet(
            &mut rounds,
            "Error: the address must be a loopback one",
            &app,
        );
        assert_eq!(value(&rounds, "HOST").as_deref(), Some("127.0.0.1"));
        assert_eq!(names_of(&rounds.given.over(&[], &[])), ["HOST"]);
    }

    #[test]
    fn a_database_that_an_app_asks_for_runs_beside_it_and_gives_its_address() {
        let root = project(&[("package.json", r#"{"dependencies":{"pg":"8"}}"#)]);
        let says = "Error: DATABASE_URL is not set";
        let mut rounds = Rounds::default();
        assert_eq!(
            meet(&mut rounds, says, &app(root.path(), "", &[])),
            Next::Anew
        );
        assert!(rounds.given.has("postgres"));
        // The value is the address that the service has when it runs, and none before.
        let address = "postgresql://u:p@postgres:5432/d";
        assert!(rounds.given.over(&[], &[]).is_empty());
        let given = rounds.given.over(&[], &[("postgres", address.to_owned())]);
        assert_eq!(names_of(&given), ["DATABASE_URL"]);
        assert_eq!(given.first().map(|it| it.value.as_str()), Some(address));
        let mut rounds = Rounds::default();
        let mut with = app(root.path(), "", &[]);
        with.services = vec![("postgres", address.to_owned())];
        assert_eq!(meet(&mut rounds, says, &with), Next::Again);
        assert!(!rounds.given.has("postgres"), "it runs already");
        let mut rounds = Rounds::default();
        meet(&mut rounds, "getaddrinfo EAI_AGAIN redis-cache", &with);
        assert_eq!(
            rounds.given.aliases("redis", &REDIS_ALIASES),
            ["redis-cache"]
        );
        // An app that asks for the parts gets those of the same address.
        let mut rounds = Rounds::default();
        let says = "DB_HOST is required\nDB_PORT is required\nDB_PASSWORD is required";
        let next = meet(&mut rounds, says, &app(root.path(), "", &[]));
        assert_eq!(next, Next::Anew);
        assert!(rounds.given.has("postgres"));
        let given = rounds.given.over(&[], &[("postgres", address.to_owned())]);
        let given: Vec<_> = given.into_iter().map(|it| (it.name, it.value)).collect();
        let expected = [
            ("DB_HOST", "postgres"),
            ("DB_PORT", "5432"),
            ("DB_PASSWORD", "p"),
        ];
        let expected = expected.map(|(name, value)| (name.to_owned(), value.to_owned()));
        assert_eq!(given, expected);
        // The Redis beside the app has no password, and refuses one.
        let mut rounds = Rounds::default();
        let set = [("REDIS_PASSWORD", "x")];
        rounds.given.set("REDIS_PASSWORD", "x".to_owned(), false);
        let says =
            "ERR AUTH <password> called without any password configured for the default user";
        assert_eq!(
            meet(&mut rounds, says, &app(root.path(), "", &set)),
            Next::Again
        );
        assert!(rounds.given.over(&[], &[]).is_empty());
        // One that runs and has this name already is not what is missing.
        with.services = vec![("redis", "redis://redis:6379".to_owned())];
        let mut rounds = Rounds::default();
        let says = "getaddrinfo EAI_AGAIN redis";
        assert_eq!(meet(&mut rounds, says, &with), Next::Nothing);
    }

    #[test]
    fn arguments_stand_behind_the_command_that_starts_the_app() {
        let given = Given {
            arguments: ["serve", "--root", "/data"].map(str::to_owned).to_vec(),
            ..Given::default()
        };
        let with = |command: &str| given.with_arguments(command.to_owned());
        assert_eq!(
            with(r#"["node","a.js"]"#),
            r#"["node","a.js","serve","--root","/data"]"#
        );
        assert_eq!(
            with(r#"["npm","start"]"#),
            r#"["npm","start","--","serve","--root","/data"]"#
        );
        let bridge =
            crate::verify::stdio::bridge_command(&[vec!["node".to_owned(), "b.js".to_owned()]]);
        let argv: Vec<String> = serde_json::from_str(&with(&bridge)).unwrap();
        let spec: serde_json::Value = serde_json::from_str(argv.last().unwrap()).unwrap();
        assert_eq!(
            spec["candidates"][0],
            serde_json::json!(["node", "b.js", "serve", "--root", "/data"])
        );
        assert_eq!(argv.len(), 3);
    }

    #[test]
    fn an_app_that_names_no_need_has_a_word_of_the_closed_list() {
        for (says, word) in [
            ("the app exited before it listened:\n", "silent"),
            (
                "the app exited before it listened:\n> kite@1 start\n> node a.js\n",
                "silent",
            ),
            (
                "the app exited before it listened:\nTypeError: x is not a function",
                "crash",
            ),
            (
                "the app did not listen within 90s:\nindexing 3 of 9000",
                "running",
            ),
            ("the app did not listen within 90s:\n", "silent"),
            (
                "the app exited before it listened:\nJavaScript heap out of memory",
                "memory",
            ),
        ] {
            assert_eq!(without_need(says), word, "{says}");
        }
    }

    #[test]
    fn the_outputs_of_a_launch_that_failed_in_several_ways_are_read_apart() {
        let error = "first\nA_KEY\n(with the project's start script as well: second)\n(on the default Node as well: third)";
        assert_eq!(
            ways(error),
            [
                (Way::Own, "first\nA_KEY"),
                (Way::Script, "second"),
                (Way::DefaultNode, "third")
            ]
        );
        assert_eq!(ways("alone"), [(Way::Own, "alone")]);
    }

    #[test]
    fn another_image_installs_from_the_workspace_and_keeps_the_verifiers_certificate_out() {
        let root = project(&[
            (
                "package.json",
                r#"{"name":"kite","workspaces":["apps/*","packages/*"]}"#,
            ),
            ("yarn.lock", ""),
            (
                "apps/api/package.json",
                r#"{"name":"api","scripts":{"build":"tsc"},"dependencies":{"core":"*"}}"#,
            ),
            (
                "packages/core/package.json",
                r#"{"name":"core","scripts":{"build":"tsc"},"dependencies":{"pg":"8"}}"#,
            ),
            ("packages/core/schema.prisma", ""),
        ]);
        let says = "Error: Cannot find module '/app/node_modules/core/dist/index.js'";
        let mut rounds = Rounds::default();
        assert_eq!(
            meet(&mut rounds, says, &app(root.path(), "apps/api", &[])),
            Next::Anew
        );
        let folder = Path::new("apps/api");
        let text = rounds
            .given
            .image
            .dockerfile(
                "node:22-slim",
                "first",
                root.path(),
                folder,
                PackageStore::Off,
                &[],
            )
            .unwrap();
        let at = |line: &str| text.find(line).unwrap_or_else(|| panic!("{line}: {text}"));
        assert!(at("ENV NODE_EXTRA_CA_CERTS=\n") < at("COPY . /app"));
        assert!(at("corepack enable && (yarn workspaces focus") < at("prisma generate"));
        assert!(at("prisma generate") < at("(cd './packages/core' && yarn run build)"));
        assert!(
            at("(cd './packages/core' && yarn run build)")
                < at("(cd './apps/api' && yarn run build)")
        );
        assert!(at("WORKDIR /app/apps/api") < at("ENV NODE_EXTRA_CA_CERTS=/jss-marker.crt"));
        assert_eq!(
            rounds.given.packages(root.path(), folder),
            [root.path().join("packages/core")]
        );
        assert_eq!(
            rounds.given.installed(root.path(), folder),
            Some(PathBuf::new())
        );
        // With the store: what it has is taken from there, in a stage that sees nothing of the project
        // but its lock file.
        let text = rounds
            .given
            .image
            .dockerfile(
                "node:22-slim",
                "first",
                root.path(),
                folder,
                PackageStore::Kept,
                &[],
            )
            .unwrap();
        let stages: Vec<&str> = text.split("FROM ").skip(1).collect();
        let [tools, _, project, packages, app] = stages.as_slice() else {
            panic!("{text}");
        };
        assert!(tools.starts_with("node:22-slim AS jss-tools\n") && !tools.contains("COPY"));
        assert!(project.starts_with("first AS jss-project\n") && project.contains("COPY . /app"));
        assert!(packages.contains("fetch /spector-packages /jss-packages  --kept\n"));
        assert_eq!(packages.matches("COPY").count(), 1);
        assert!(!project.contains("type=cache") && !app.contains("type=cache"));
        assert!(app.contains("yarn workspaces focus") && app.contains("yarn run build"));
        // An addon is compiled with the headers of the image, and nothing else is installed again.
        let native = Image {
            native: vec!["better-sqlite3".to_owned()],
            ..Image::default()
        };
        let text = native
            .dockerfile(
                "node:22-slim",
                "first",
                root.path(),
                folder,
                PackageStore::Off,
                &[],
            )
            .unwrap();
        assert!(text.contains("python3 make g++") && text.contains("--nodedir=/usr/local"));
        assert!(!text.contains("yarn") && !text.contains("COPY"), "{text}");
        let bun = Image {
            tools: vec!["bun", "tsx"],
            ..Image::default()
        };
        let node = "node:22-slim";
        let shared = bun
            .dockerfile(node, "first", root.path(), folder, PackageStore::Kept, &[])
            .unwrap();
        let (programs, own) = shared.split_once("FROM first ").unwrap();
        assert!(programs.contains("fetch /spector-packages /jss-packages bun@latest\n"));
        // Whatever sees the store runs no script of a package.
        assert!(programs.contains("--no-fund tsx --ignore-scripts --prefer-offline --cache "));
        assert!(!programs.contains("bun --ignore-scripts"));
        assert!(own.contains("COPY --from=jss-programs /jss-programs /usr/local"));
        assert!(!own.contains("type=cache") && !programs.contains("/app"));
        // What is downloaded for it does not depend on the project.
        let (shared, own) = text.split_once("FROM first ").unwrap();
        assert!(shared.starts_with("FROM node:22-slim AS ") && shared.contains("apt-get update"));
        assert!(!own.contains("apt-get update"), "{own}");
    }

    #[test]
    fn an_app_whose_build_did_not_make_it_runs_from_its_source() {
        let manifest =
            r#"{"scripts":{"start":"node dist/index.js","dev":"tsx watch src/index.ts"}}"#;
        let source = ("src/index.ts", "app.listen(3000)");
        let builds = project(&[("package.json", manifest), ("tsconfig.json", "{}"), source]);
        let says = "Error: Cannot find module '/app/dist/index.js'";
        let mut rounds = Rounds::default();
        let first = app(builds.path(), "", &[]);
        assert_eq!(meet(&mut rounds, says, &first), Next::Anew);
        assert!(rounds.given.image.workspace && rounds.given.target.is_none());
        // Its own start script is what failed: the next one is another.
        let source_runs = |rounds: &Rounds| {
            let target = rounds.given.target.as_ref().unwrap();
            assert_eq!(target.command, r#"["npm","run","dev"]"#);
        };
        assert_eq!(meet(&mut rounds, says, &first), Next::Anew);
        source_runs(&rounds);
        // Where there is nothing to build, that is the first thing to try.
        let plain = project(&[("package.json", manifest), source]);
        let mut rounds = Rounds::default();
        assert_eq!(
            meet(&mut rounds, says, &app(plain.path(), "", &[])),
            Next::Anew
        );
        assert!(!rounds.given.image.workspace);
        source_runs(&rounds);
    }

    /// Starts the app in `folder` as the verifier does for a finding: in the usual ways, then with what
    /// it lacks. The error of the usual ways, and the session with what is said of the start.
    fn started(root: &Path, folder: &str, command: Option<&str>) -> (String, Session, Start) {
        let usual = Session::start_in(root, Path::new(folder), None, &[], command);
        let failed = match usual {
            Err(error) => error,
            Ok(mut session) => {
                let failed = session.mcp_bridge_ready().expect_err("it starts as it is");
                session.teardown();
                failed
            }
        };
        let identity = format!("{}{command:?}", root.display());
        let launch = Launch {
            root,
            app: Path::new(folder),
            entry: None,
            gating_sources: &[],
            command,
            identity: &identity,
        };
        let again = |failed: &str| Session::start_again(&launch, failed, &Adviser::default());
        let mut session = again(&failed).unwrap_or_else(|error| panic!("{failed}\n--\n{error}"));
        let start = start_told().expect("what it needed is told");
        assert!(
            started_by_rounds(&identity),
            "the next finding begins with it"
        );
        session.teardown();
        // Nothing is read a second time.
        let session = again("").expect("what helped once helps again");
        assert_eq!(start_told().as_ref(), Some(&start));
        (failed, session, start)
    }

    fn answer(session: &Session, path: &str) -> String {
        let script = format!(
            "fetch('http://127.0.0.1:{}{path}').then(r=>r.text()).then(t=>process.stdout.write(t))",
            session.port
        );
        let output = session
            .exec(&session.app, &["node", "-e", &script])
            .unwrap();
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    #[test]
    fn an_app_in_a_container_gets_what_it_asks_for_one_thing_after_the_other() {
        if !available() {
            eprintln!("starts in rounds: skipped (no Docker daemon)");
            return;
        }
        let source = "const fs = require('fs');\n\
            const say = (text) => { console.error(text); process.exit(1); };\n\
            if (!/^[0-9a-f]{64}$/.test(process.env.KITE_SEAL || '')) say('KITE_SEAL: 64 hex characters expected');\n\
            if (process.env.HOST !== '127.0.0.1') say('Error: the address must be a loopback one');\n\
            const config = require('./config');\n\
            if (/change/.test(config.key) || config.open !== false) say('the configuration is the one of the example');\n\
            const at = process.argv.indexOf('--store');\n\
            if (at < 0) say('Usage: npm start -- --store <directory>');\n\
            fs.writeFileSync(process.argv[at + 1] + '/x', 'kept');\n\
            require('http').createServer((req, res) => res.end(fs.readFileSync(process.argv[at + 1] + '/x')))\n\
              .listen(process.env.PORT, process.env.HOST);\n";
        let root = project(&[
            (
                "package.json",
                r#"{"name":"kite","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
            ),
            ("server.js", source),
            (
                "config.example.js",
                "module.exports = {\n  key: 'change-me',\n  open: false,\n};\n",
            ),
        ]);
        let (failed, mut session, start) = started(root.path(), "", None);
        assert!(failed.contains("exited before it listened"), "{failed}");
        assert_eq!(answer(&session, "/"), "kept");
        assert_eq!(session.given(), ["KITE_SEAL", "HOST", "key", "--store"]);
        session.teardown();
        assert_eq!(start.word, "setting");
        assert_eq!(
            start.remedies,
            ["setting:hex:64", "clear", "file", "arguments"]
        );
        assert_eq!(start.rounds, 4);
    }

    #[test]
    fn a_package_of_the_workspace_that_was_never_built_is_built_for_the_app() {
        if !available() {
            eprintln!("starts of a workspace: skipped (no Docker daemon)");
            return;
        }
        // The project's own ignore file leaves out what the build of the sibling reads.
        let root = project(&[
            (
                "package.json",
                r#"{"name":"kite","private":true,"workspaces":["apps/*","packages/*"]}"#,
            ),
            (".dockerignore", "packages/core/words.txt\n"),
            (
                "apps/api/package.json",
                r#"{"name":"api","version":"1.0.0","scripts":{"start":"node server.js"},"dependencies":{"@kite/core":"1.0.0"}}"#,
            ),
            (
                "apps/api/server.js",
                "const { word } = require('@kite/core');\nrequire('http').createServer((req, res) => res.end(word)).listen(process.env.PORT);\n",
            ),
            (
                "packages/core/package.json",
                r#"{"name":"@kite/core","version":"1.0.0","main":"dist/index.js","scripts":{"build":"node build.js"}}"#,
            ),
            (
                "packages/core/build.js",
                "const fs = require('fs');\nconst word = fs.readFileSync('words.txt', 'utf8').trim();\nfs.mkdirSync('dist', { recursive: true });\nfs.writeFileSync('dist/index.js', `exports.word = '${word}';`);\n",
            ),
            ("packages/core/words.txt", "wind\n"),
        ]);
        let (failed, mut session, start) = started(root.path(), "apps/api", None);
        assert!(failed.contains("Cannot find module"), "{failed}");
        assert_eq!(answer(&session, "/"), "wind");
        assert_eq!((start.word.as_str(), start.rounds), ("package", 1));
        assert_eq!(start.remedies, ["package:own"]);
        // A change of the sibling's source goes through the same build.
        let file = "packages/core/build.js";
        let text = std::fs::read_to_string(root.path().join(file)).unwrap();
        let changed = text.replace(".trim()", ".trim().toUpperCase()");
        session.relaunch_raw(&[(file.to_owned(), changed)]).unwrap();
        assert_eq!(answer(&session, "/"), "WIND");
        session.teardown();
    }

    #[test]
    fn a_stdio_server_that_asks_for_a_token_and_an_option_gets_them_behind_the_bridge() {
        if !available() {
            eprintln!("starts behind the bridge: skipped (no Docker daemon)");
            return;
        }
        let server = "if (!process.env.KITE_TOKEN) { throw new Error('KITE_TOKEN is required to talk to the kite'); }\n\
            if (!process.argv.includes('--notes-dir')) { console.log('no notes: give their folder with --notes-dir'); process.exit(1); }\n\
            require('readline').createInterface({ input: process.stdin }).on('line', (line) => {\n\
              const { id, method } = JSON.parse(line);\n\
              if (method === 'initialize') process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, result: { protocolVersion: '2025-03-26', capabilities: {}, serverInfo: { name: 'kite', version: '1' } } }) + '\\n');\n\
            });\n";
        let root = project(&[
            (
                "package.json",
                r#"{"name":"kite","version":"1.0.0","bin":"./server.js"}"#,
            ),
            ("server.js", server),
        ]);
        let candidates = crate::verify::stdio::candidates(root.path(), None);
        let launch = crate::verify::stdio::bridge_command(&candidates);
        let (failed, mut session, start) = started(root.path(), "", Some(&launch));
        assert!(
            failed.contains("KITE_TOKEN is required to talk to the kite"),
            "{failed}"
        );
        let command = session.mcp_stdio.borrow().clone().unwrap();
        assert_eq!(command, ["node", "server.js", "--notes-dir", "/data"]);
        session.teardown();
        assert_eq!(start.remedies, ["setting:text", "arguments"]);
    }
}
