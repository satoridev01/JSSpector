//! The markers of all findings of a run, in the files of an app before its image is built.
//!
//! The marker of one finding (see [`super::super::sink_binding`]) was put into the running app: that took a new
//! start, and of an app with a build step the whole build once more, for each finding. On a computer that
//! verifies all day it was the largest work of all. Now the image has them all, and each finding looks for its
//! own. What cannot be marked like this, or does not start with the marks, goes the old way.

use super::super::arrives;
use super::super::sink_binding::{Binding, RECORDER_JS, instrument_all, quieted};
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

/// A file of the checkout as the app gets it.
struct Marked {
    original: String,
    contents: String,
}

/// The marked files of one checkout.
pub(super) struct Marks {
    root: std::path::PathBuf,
    files: BTreeMap<String, Marked>,
    /// How each finding is bound, by its fingerprint.
    bindings: BTreeMap<String, Binding>,
    /// Files that the app does not get marked: it did not start with them.
    left_out: RefCell<BTreeSet<String>>,
}

thread_local! {
    static MARKS: RefCell<Option<Rc<Marks>>> = const { RefCell::new(None) };
}

/// What begins the token of a marker that an image has.
pub(super) const TOKEN: &str = "jssmark-";

/// So much of the code gets marks. It comes to the image in steps of a hundred thousand characters, and an
/// image has 127 layers at most; the findings in further files are marked when their turn comes.
const MOST_BYTES: usize = 1_500_000;

/// The marks of one run. They end with it, however it ends.
pub struct OfOneRun {
    before: Option<Rc<Marks>>,
}

impl Drop for OfOneRun {
    fn drop(&mut self) {
        MARKS.set(self.before.take());
    }
}

/// From now on every app of the checkout `root` gets the markers of all `findings`.
pub fn mark_all<'a>(
    root: &std::path::Path,
    findings: impl Iterator<Item = &'a jss_core::Finding>,
) -> OfOneRun {
    let marks = (!local_runtime_requested()).then(|| Marks::of(root, findings));
    OfOneRun {
        before: MARKS.replace(marks.flatten().map(Rc::new)),
    }
}

/// The marks for an app of the checkout `root`, if this run has any left.
pub(super) fn of_this_run(root: &std::path::Path) -> Option<Rc<Marks>> {
    let marks = MARKS.with_borrow(Clone::clone)?;
    let any = marks.root == root && marks.files().next().is_some();
    any.then_some(marks)
}

impl Marks {
    fn of<'a>(
        root: &std::path::Path,
        findings: impl Iterator<Item = &'a jss_core::Finding>,
    ) -> Option<Self> {
        let canary = Canary::new(String::new())
            .with_callback_host(configured_callback_host().ok()?)
            .with_marker_host(Some(payload::MARKER_HOST.to_owned()));
        let mut of_files: BTreeMap<String, Vec<(&jss_core::Finding, Binding)>> = BTreeMap::new();
        for finding in findings.filter(|finding| !configured_once(finding)) {
            let binding = Binding::for_finding(finding, String::new(), String::new());
            let known = of_files.entry(binding.file.clone()).or_default();
            known.push((finding, binding));
        }
        let (mut files, mut bindings) = (BTreeMap::new(), BTreeMap::new());
        let mut all = 0;
        for (file, mut bound) in of_files {
            let Ok(original) = std::fs::read_to_string(root.join(&file)) else {
                continue;
            };
            if container_dir(std::path::Path::new(&file)).is_none()
                || runs_at_the_edge(&file, &original)
            {
                continue;
            }
            // The place of the sink names its marker: two findings that end in one call share it. It is the
            // same in each run, so an image is built once for all of them.
            let mut places: BTreeMap<(usize, usize), Binding> = BTreeMap::new();
            bound.retain_mut(|(finding, binding)| {
                let Ok(place) = binding.settle(&original) else {
                    return false;
                };
                binding.token = token(&file, &original, place);
                binding.callback_url = canary.service_url_for_token(&binding.token);
                binding.look = looks(finding).then(|| arrives::Mark::of(&binding.token));
                let shared = places.entry(place).or_insert_with(|| binding.clone());
                shared.look = shared.look.take().or_else(|| binding.look.clone());
                true
            });
            let Some(contents) = instrument_all(&original, &places) else {
                continue;
            };
            // Whatever is chosen from the scan, the files that are marked are the same ones.
            if all + contents.len() > MOST_BYTES {
                continue;
            }
            all += contents.len();
            for (finding, binding) in bound {
                if contents.contains(&binding.token) {
                    bindings.insert(finding.fingerprint.clone(), binding);
                }
            }
            files.insert(file, Marked { original, contents });
        }
        (!bindings.is_empty()).then(|| Self {
            root: root.to_path_buf(),
            files,
            bindings,
            left_out: RefCell::default(),
        })
    }

    /// The files that an app gets now. One that changed since it was read (a fix was applied to the
    /// checkout) stays as it is.
    fn files(&self) -> impl Iterator<Item = (&String, &Marked)> {
        self.files.iter().filter(|(file, marked)| {
            !self.left_out.borrow().contains(*file)
                && std::fs::read_to_string(self.root.join(file))
                    .is_ok_and(|now| now == marked.original)
        })
    }

    /// The commands that write the marked files over those of the checkout, where the image has them.
    pub(super) fn steps(&self) -> Vec<String> {
        let mut steps: Vec<String> = Vec::new();
        for (file, marked) in self.files() {
            let Some(path) = container_dir(std::path::Path::new(file)) else {
                continue;
            };
            let path = shell_quote(&path);
            // A shell takes 128 KB in one word.
            for (at, part) in marked.contents.as_bytes().chunks(60_000).enumerate() {
                let to = if at == 0 { ">" } else { ">>" };
                let written = in_lines(part);
                steps.push(format!(
                    "if [ -f {path} ]; then echo {written} | base64 -d {to} {path}; fi"
                ));
            }
        }
        if !steps.is_empty() {
            steps.push(file_line("/jss-sink-binding.js", RECORDER_JS.as_bytes()));
        }
        steps
    }

    /// The marker of `finding` in the image.
    pub(super) fn binding(&self, finding: &jss_core::Finding) -> Option<Binding> {
        let binding = self.bindings.get(&finding.fingerprint)?;
        let there = self.files().any(|(file, _)| *file == binding.file);
        there.then(|| binding.clone())
    }

    /// The file of the checkout as the app has it.
    pub(super) fn contents(&self, file: &str) -> Option<&str> {
        let mut files = self.files();
        files
            .find(|(own, _)| *own == file)
            .map(|(_, marked)| marked.contents.as_str())
    }

    /// Whether the build of an app that starts all the same has failed over a mark. It then runs without what
    /// was not built, or in the mode of its developers, where a gate may stand open.
    pub(super) fn broke_the_build(&self, log: &str) -> bool {
        let named = |line: &str| self.files().any(|(file, _)| names_the_file(line, file));
        let lines: Vec<&str> = log
            .lines()
            .filter(|line| !line.trim_start().starts_with(['>', '$']))
            .collect();
        if log.contains(BUILD_FAILED) {
            return lines.iter().any(|line| named(line));
        }
        // The packages of a workspace are built one after the other, and none of them says how it ended.
        let speaks = |at: usize| {
            let near = lines.iter().skip(at.saturating_sub(2)).take(5);
            near.into_iter().any(|line| line.contains("rror"))
        };
        let mut all = lines.iter().enumerate();
        all.any(|(at, line)| named(line) && speaks(at))
    }

    /// The app did not start: whether the marks may be the reason, by what it `said`. The next image goes
    /// without the files that it names, or without any when it only speaks of the marker.
    pub(super) fn may_be_at_fault(&self, said: &str) -> bool {
        // A package manager repeats the command that it runs, and that may name the file.
        let own = said
            .lines()
            .filter(|line| !line.trim_start().starts_with(['>', '$']));
        let said = &own.collect::<Vec<_>>().join("\n");
        let mut named: Vec<String> = self.files().map(|(file, _)| file.clone()).collect();
        let speaks_of = |file: &String| names_the_file(said, file);
        if named.iter().any(speaks_of) {
            named.retain(speaks_of);
        } else if !["__jsspectorRecordSink", "/jss-sink-binding.js"]
            .iter()
            .any(|own| said.contains(own))
        {
            return false;
        }
        if named.is_empty() {
            return false;
        }
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            let tells = |line: &&str| {
                line.contains("__jsspectorRecordSink")
                    || named.iter().any(|file| names_the_file(line, file))
            };
            let why = said.lines().find(tells).unwrap_or_default();
            let why: String = why.trim().chars().take(400).collect();
            eprintln!("[verify] marks left out of {} files: {why}", named.len());
        }
        self.left_out.borrow_mut().extend(named);
        true
    }
}

/// Whether a build or an app that failed speaks of `file`: by its path from the checkout, or from the
/// folder of a package in it.
fn names_the_file(said: &str, file: &str) -> bool {
    let mut path = file;
    loop {
        // The last two parts of a path are enough to know it by; a name alone is not.
        let parts = path.split('/').count();
        if (parts >= 2 || path == file) && said.contains(path) {
            return true;
        }
        match path.split_once('/') {
            Some((_, rest)) if parts > 2 => path = rest,
            _ => return false,
        }
    }
}

/// Whether the project runs `file` where no code can be made at run time: Next refuses to build it with the
/// marker, and all other marks would be lost with this one.
fn runs_at_the_edge(file: &str, source: &str) -> bool {
    let name = file.rsplit('/').next().unwrap_or(file);
    let stem = name.split('.').next().unwrap_or(name);
    let quoted = |word: &str| {
        source.contains(&format!("'{word}'")) || source.contains(&format!("\"{word}\""))
    };
    stem == "middleware"
        || source.contains("runtime") && (quoted("edge") || quoted("experimental-edge"))
}

/// Six bytes of a hash would do; these are twelve.
fn token(file: &str, source: &str, (start, end): (usize, usize)) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for part in [file, source, &format!("{start}-{end}")] {
        hash.update(part.len().to_le_bytes());
        hash.update(part);
    }
    let digest = hash.finalize();
    let letters: String = digest
        .iter()
        .take(12)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{TOKEN}{letters}")
}

/// The commands that write changed `files` into an image, in the place of the marks.
pub(super) fn written(files: &[(String, String)]) -> Result<Vec<String>, String> {
    let mut steps = Vec::new();
    for (file, contents) in files {
        let path = container_dir(std::path::Path::new(file))
            .ok_or_else(|| format!("unsupported path `{file}`"))?;
        let folder = path.rsplit_once('/').map_or("/", |(folder, _)| folder);
        let (folder, path) = (shell_quote(folder), shell_quote(&path));
        let contents = quieted(contents);
        for (at, part) in contents.as_bytes().chunks(60_000).enumerate() {
            let to = if at == 0 { ">" } else { ">>" };
            let part = in_lines(part);
            steps.push(format!(
                "mkdir -p {folder} && echo {part} | base64 -d {to} {path}"
            ));
        }
    }
    steps.push(file_line("/jss-sink-binding.js", RECORDER_JS.as_bytes()));
    Ok(steps)
}

/// Whether an image was not built for what the marks add to it: one of their own steps, or one layer more than
/// an image may have. An install that fails does so without them as well, and takes minutes.
pub(super) fn made_the_image_fail(error: &str) -> bool {
    ["max depth exceeded", "]; then echo ", BUILD_LOG]
        .iter()
        .any(|own| error.contains(own))
        && super::super::startup::stop(error).is_none()
}

/// Where an image has what the builds of an app with marks said.
pub(super) const BUILD_LOG: &str = "/jss-build.log";
/// Stands in there when the app's own build script has failed.
pub(super) const BUILD_FAILED: &str = "jss-build-failed";

/// All that the image of an app is made from, to make it again without the marks: the project's own tests
/// run there.
pub(super) struct CleanImage {
    pub(super) root: std::path::PathBuf,
    pub(super) app: std::path::PathBuf,
    pub(super) app_root: std::path::PathBuf,
    pub(super) install_root: std::path::PathBuf,
    pub(super) install_workdir: String,
    pub(super) workdir: String,
    pub(super) start_command: String,
    pub(super) port: u16,
    pub(super) build_env: Vec<(String, String)>,
    pub(super) node_image: Option<String>,
    pub(super) given: start_rounds::Given,
    pub(super) tag: String,
    pub(super) built: std::cell::OnceCell<Option<String>>,
}

impl CleanImage {
    /// Builds the image `tag` with these `marks`.
    pub(super) fn build(&self, tag: &str, marks: &[String]) -> Result<(), String> {
        build_image(
            &self.root,
            &self.app_root,
            &self.install_root,
            &self.install_workdir,
            &self.workdir,
            tag,
            &self.start_command,
            self.port,
            &self.build_env,
            self.node_image.as_deref(),
            marks,
        )?;
        if !self.given.needs_image() {
            return Ok(());
        }
        let node = self.node_image.clone();
        let node = node.unwrap_or_else(|| base_image(&self.install_root));
        let built = self
            .given
            .build_image(&self.root, &self.app, tag, &node, marks);
        if built.is_err() {
            let _ = docker(&["rmi", "-f", tag]);
        }
        built
    }

    /// The image without marks, built when it is asked for the first time.
    pub(super) fn ready(&self) -> Option<&str> {
        let build = || self.build(&self.tag, &[]).is_ok().then(|| self.tag.clone());
        self.built.get_or_init(build).as_deref()
    }
}

/// Whether the marker of `finding` also shows what the call was given.
pub(super) fn looks(finding: &jss_core::Finding) -> bool {
    arrives::signs(finding.class).is_some() || finding.source.inputs.len() > 1
}

/// CORS middleware and an upload storage engine are configured once, when the app starts, never during the
/// request: their proofs are the response granting a per-run origin with credentials, and the per-run
/// upload served back as a page.
pub(super) fn configured_once(finding: &jss_core::Finding) -> bool {
    (finding.class == jss_core::VulnClass::CrossOriginAccess && finding.sink.api.ends_with("()"))
        || (finding.class == jss_core::VulnClass::UnrestrictedUpload
            && finding.sink.api.ends_with("Storage"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use jss_core::{Auth, Finding, SinkLoc, SourceLoc, VulnClass};

    /// A finding for the call `call` in the file, by its place there.
    fn finding(root: &std::path::Path, file: &str, call: &str, route: &str) -> Finding {
        let source = std::fs::read_to_string(root.join(file)).unwrap();
        let at = source.find(call).unwrap();
        let (line, col) = crate::verify::place_at(&source, at).unwrap();
        let (api, rest) = call.split_once('(').unwrap();
        Finding {
            file: file.to_owned(),
            sink: SinkLoc {
                file: None,
                api: api.to_owned(),
                arg: rest.trim_end_matches(')').to_owned(),
                line,
                col,
            },
            class: VulnClass::PathTraversal,
            severity: jss_core::Severity::High,
            confidence: "certain",
            auth: Auth::NoneDetected,
            function: route.to_owned(),
            entry: Some(route.to_owned()),
            entry_at: None,
            source: SourceLoc {
                kind: "http",
                expr: "req.query.name".to_owned(),
                line,
                col,
                inputs: Vec::new(),
            },
            stored_by: None,
            trace: Vec::new(),
            key: route.to_owned(),
            fingerprint: route.replace(" /", "-"),
        }
    }

    fn checkout(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, contents) in files {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        dir
    }

    #[test]
    fn every_finding_gets_its_marker_and_those_of_one_call_share_it() {
        let dir = checkout(&[
            (
                "a.js",
                "exports.a = (p, q) => [fs.readFile(p), fs.readFile(q)];\n",
            ),
            (
                "src/middleware.ts",
                "export const m = (p: string) => fs.readFile(p);\n",
            ),
            (
                "app/x/route.ts",
                "export const runtime = 'edge';\nexport const GET = (p: string) => fs.readFile(p);\n",
            ),
            ("b.js", "exports.b = (p) => fs.readFile(p);\n"),
        ]);
        let of = |file: &str, call: &str, route: &str| finding(dir.path(), file, call, route);
        let all = [
            of("a.js", "fs.readFile(p)", "GET /1"),
            of("a.js", "fs.readFile(p)", "GET /2"),
            of("a.js", "fs.readFile(q)", "GET /3"),
            of("src/middleware.ts", "fs.readFile(p)", "GET /4"),
            of("app/x/route.ts", "fs.readFile(p)", "GET /5"),
            of("b.js", "fs.readFile(p)", "GET /6"),
        ];
        let marks = Marks::of(dir.path(), all.iter()).unwrap();
        let tokens: Vec<_> = all
            .iter()
            .map(|finding| marks.binding(finding).map(|binding| binding.token))
            .collect();
        assert!(tokens[0].as_ref().unwrap().starts_with(TOKEN));
        assert_eq!(tokens[0], tokens[1]);
        assert_ne!(tokens[0], tokens[2]);
        // Next would not build a file of the edge with a marker: it gets one when its turn comes.
        assert_eq!((&tokens[3], &tokens[4]), (&None, &None));
        let written = |marks: &Marks| {
            let steps = marks.steps().join("\n");
            ["/app/a.js", "/app/b.js", "/jss-sink-binding.js"].map(|path| steps.contains(path))
        };
        assert_eq!(written(&marks), [true, true, true]);
        // The next run has the same tokens, in whatever order and however often it is told of a finding:
        // its image is there already.
        let again = Marks::of(dir.path(), all.iter().rev().chain(&all[..2])).unwrap();
        assert_eq!(again.steps(), marks.steps());
        // An app that speaks of a file does without its marks, and one that names none has another reason.
        assert!(!marks.may_be_at_fault("Error: connect ECONNREFUSED 127.0.0.1:5432"));
        assert!(
            !marks
                .may_be_at_fault("> build\n> tsup a.js b.js --format esm\n\nError: no such format")
        );
        assert!(marks.may_be_at_fault("./b.js:1:20 error: this is no way to write a program"));
        assert_eq!(written(&marks), [true, false, true]);
        assert!(marks.binding(&all[5]).is_none() && marks.binding(&all[0]).is_some());
        // A file that a fix has changed since is not put back.
        std::fs::write(dir.path().join("a.js"), "exports.a = () => [];\n").unwrap();
        assert_eq!(marks.steps(), Vec::<String>::new());
        assert!(!marks.may_be_at_fault("a.js: __jsspectorRecordSink"));
        // A very old Node may not even load what comes with the marks.
        let marks = Marks::of(dir.path(), all.iter()).unwrap();
        assert!(marks.may_be_at_fault("/jss-sink-binding.js:8\nTypeError: no such thing"));
        assert_eq!(marks.steps(), Vec::<String>::new());
    }

    #[test]
    fn a_build_that_fails_over_a_mark_is_told_from_one_that_fails_anyway() {
        let dir = checkout(&[("lib/api.ts", "export const a = (p: string) => fetch(p);\n")]);
        let of = finding(dir.path(), "lib/api.ts", "fetch(p)", "GET /1");
        let marks = Marks::of(dir.path(), std::iter::once(&of)).unwrap();
        let edge = "Failed to compile.\n\n./lib/api.ts\nDynamic Code Evaluation not allowed in Edge Runtime\n";
        assert!(marks.broke_the_build(&format!("{edge}{BUILD_FAILED}\n")));
        assert!(!marks.broke_the_build(&format!("Error: no DATABASE_URL\n{BUILD_FAILED}\n")));
        // A warning is no failure, and the packages of a workspace only have words for theirs.
        assert!(!marks.broke_the_build("./lib/api.ts\n12:3  Warning: unexpected any\n"));
        assert!(marks.broke_the_build("x\nlib/api.ts(3,7): error TS2322: no\n"));
        assert!(!marks.broke_the_build("> tsup lib/api.ts\n\nError: no such format\n"));
    }

    #[test]
    fn as_many_files_are_marked_as_an_image_has_layers_for() {
        let text = |n: usize| {
            format!(
                "exports.f{n} = (p) => fetch(p);\n{}",
                "// long\n".repeat(20_000)
            )
        };
        let files: Vec<(String, String)> =
            (0..12).map(|n| (format!("f{n:02}.js"), text(n))).collect();
        let named: Vec<(&str, &str)> = files
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        let dir = checkout(&named);
        let all: Vec<Finding> = named
            .iter()
            .map(|(file, _)| finding(dir.path(), file, "fetch(p)", &format!("GET /{file}")))
            .collect();
        let marks = Marks::of(dir.path(), all.iter()).unwrap();
        assert_eq!(
            all.iter()
                .filter(|one| marks.binding(one).is_some())
                .count(),
            9
        );
        assert!(
            marks_lines(&marks.steps(), PackageStore::Off)
                .matches("RUN ")
                .count()
                < 30
        );
        // Whoever attacks the last ones finds the same image.
        let others = Marks::of(dir.path(), all.iter().rev()).unwrap();
        assert_eq!(others.steps(), marks.steps());
    }

    #[test]
    fn a_large_file_comes_in_parts_that_a_shell_and_docker_take() {
        let large = format!(
            "exports.b = (p) => fs.readFile(p);\n{}",
            "// ä\n".repeat(40_000)
        );
        let dir = checkout(&[("b.js", large.as_str())]);
        let of = finding(dir.path(), "b.js", "fs.readFile(p)", "GET /1");
        let marks = Marks::of(dir.path(), std::iter::once(&of)).unwrap();
        let steps = marks.steps();
        assert!(steps.len() > 3);
        assert!(steps.iter().all(|step| step.len() < 100_000));
        let text = marks_lines(&steps, PackageStore::Off);
        assert!(text.lines().all(|line| line.len() < 65_000));
        // The parts make the file again.
        let there = dir.path().join("there.js");
        std::fs::write(&there, "old").unwrap();
        let there = there.to_str().unwrap();
        for step in steps.iter().filter(|step| step.contains("/app/b.js")) {
            let step = step.replace("\\\n", "").replace("/app/b.js", there);
            let done = Command::new("sh").args(["-c", &step]).status().unwrap();
            assert!(done.success());
        }
        let contents = &marks.files["b.js"].contents;
        assert_eq!(&std::fs::read_to_string(there).unwrap(), contents);
    }

    #[test]
    fn a_file_is_known_by_the_end_of_its_path() {
        let file = "apps/web/app/api/x/route.ts";
        assert!(names_the_file("./app/api/x/route.ts:3:1\nType error", file));
        assert!(names_the_file(
            "/app/apps/web/app/api/x/route.ts(3,1): error TS2",
            file
        ));
        assert!(!names_the_file(
            "./app/api/y/route.ts:3:1\nType error",
            file
        ));
        assert!(names_the_file("server.js:3", "server.js"));
    }

    #[test]
    fn the_marks_come_behind_the_install_and_before_the_build() {
        let marks = ["echo the-marks".to_owned()];
        let text = |marks: &[String]| {
            dockerfile_from(
                None,
                "node:22-slim",
                "/app",
                "/app",
                r#"["npm","run","start"]"#,
                3000,
                PackageManager::Npm,
                Some("build"),
                false,
                None,
                &[],
                PackageStore::Off,
                marks,
            )
        };
        let (marked, clean) = (text(&marks), text(&[]));
        let at = |line: &str| {
            marked
                .find(line)
                .unwrap_or_else(|| panic!("{line}: {marked}"))
        };
        assert!(at("COPY . /app") < at("npm install"));
        assert!(at("npm install") < at("echo the-marks"));
        assert!(at("echo the-marks") < at("npm run build --if-present"));
        assert!(!clean.contains(BUILD_LOG) && clean.contains("RUN npm run build --if-present"));
        // All that is made before is the same with and without.
        let before = marked.split("RUN echo the-marks").next().unwrap();
        assert!(clean.starts_with(before), "{before}\n---\n{clean}");
    }

    /// An app that a program of its own builds, which notes each build and does not take what `refuses`
    /// says.
    fn built_app(refuses: &str) -> tempfile::TempDir {
        let build = format!(
            "const fs = require('fs');\n\
             fs.appendFileSync('/builds', 'one\\n');\n\
             fs.mkdirSync('dist', {{ recursive: true }});\n\
             for (const name of fs.readdirSync('src')) {{\n\
               const text = fs.readFileSync('src/' + name, 'utf8');\n\
               if ({refuses}) {{ console.error('src/' + name + ': error: not in our style'); process.exit(1); }}\n\
               fs.writeFileSync('dist/' + name, text);\n\
             }}\n"
        );
        checkout(&[
            (
                "package.json",
                r#"{"name":"built","version":"1.0.0","scripts":{"build":"node build.js","start":"node dist/server.js"}}"#,
            ),
            ("build.js", &build),
            (
                "src/server.js",
                "const url = require('url'), read = require('./read'), show = require('./show');\n\
                 require('http').createServer((req, res) => {\n\
                   const u = url.parse(req.url, true);\n\
                   try {\n\
                     if (u.pathname === '/read') return res.end(read(u.query.name));\n\
                     if (u.pathname === '/show') return res.end(show(u.query.name));\n\
                     res.statusCode = 404; res.end('no');\n\
                   } catch (e) { res.statusCode = 500; res.end('failed'); }\n\
                 }).listen(process.env.PORT || 3000, '0.0.0.0');\n",
            ),
            (
                "src/read.js",
                "const fs = require('fs')\nmodule.exports = (name) => fs.readFileSync('/etc/' + name)\n",
            ),
            (
                "src/show.js",
                "const fs = require('fs')\nmodule.exports = (name) => fs.readFileSync('/etc/' + name)\n",
            ),
        ])
    }

    fn attack(route: &str) -> Attempt {
        Attempt {
            verb: "GET",
            target: format!("{route}?name=passwd"),
            body: None,
            headers: Vec::new(),
            signal: Signal::ResponseContains("root:x:0:0:root:".to_owned()),
        }
    }

    fn told_by(session: &Session, command: &str) -> String {
        let output = session.exec(&session.app, &["sh", "-c", command]).unwrap();
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }

    #[test]
    fn an_app_is_built_once_and_started_once_for_all_its_findings() {
        if !available() {
            eprintln!("marks of an app: skipped (no Docker daemon reachable)");
            return;
        }
        let dir = built_app("false");
        let call = "fs.readFileSync('/etc/' + name)";
        let one = finding(dir.path(), "src/read.js", call, "GET /read");
        let two = finding(dir.path(), "src/show.js", call, "GET /show");
        let _marks = mark_all(dir.path(), [&one, &two].into_iter());
        let mut session = Session::start(dir.path()).expect("the app should start with its marks");
        let begun = || docker(&["inspect", "-f", "{{.State.StartedAt}}", &session.app]).unwrap();
        let started = begun();
        session.activate_sink(&one).unwrap();
        assert!(session.send(&attack("/read")).is_some());
        // The same effect at the call of the other finding is not this one.
        assert!(session.send(&attack("/show")).is_none());
        session.activate_sink(&two).unwrap();
        assert!(session.send(&attack("/show")).is_some());
        assert!(session.send(&attack("/read")).is_none());
        let begun = || docker(&["inspect", "-f", "{{.State.StartedAt}}", &session.app]).unwrap();
        assert_eq!(begun(), started, "nothing was started anew");
        assert_eq!(
            told_by(&session, "cat /builds"),
            "one",
            "nothing was built anew"
        );
        assert_eq!(
            told_by(&session, "grep -l jssmark- dist/*"),
            "dist/read.js\ndist/show.js"
        );
        // A changed file is built and started as ever, with the marker of the finding at hand.
        let fixed = "const fs = require('fs')\n\
                     module.exports = (name) => fs.readFileSync('/etc/' + (name === 'hosts' ? name : 'hostname'))\n";
        session
            .relaunch_with_files_allowing_removed_sink(
                &[("src/show.js".to_owned(), fixed.to_owned())],
                false,
            )
            .unwrap();
        assert!(session.send(&attack("/show")).is_none());
        assert_eq!(told_by(&session, "cat /builds"), "one\none");
        // The project's own tests get the code without any marks.
        let Bench::Docker { image, .. } = session.test_bench() else {
            panic!("a container has its tests in one");
        };
        let look = "grep -rl jssmark- /app/src /app/dist; ls /app/dist; test ! -e /jss-build.log";
        let run = [
            "run",
            "--rm",
            "--network",
            "none",
            "--entrypoint",
            "sh",
            &image,
            "-c",
            look,
        ];
        assert_eq!(docker(&run).unwrap().trim(), "read.js\nserver.js\nshow.js");
        session.teardown();
        assert!(docker(&["image", "inspect", &image]).is_err());
    }

    /// The compiler of this app is a program of its own that lies where `npx` looks for `tsc`.
    #[test]
    fn an_app_that_was_compiled_before_the_marks_is_compiled_again() {
        if !available() {
            eprintln!("an app compiled too early: skipped (no Docker daemon reachable)");
            return;
        }
        let dir = built_app("false");
        let at = |name: &str| dir.path().join(name);
        std::fs::write(
            at("package.json"),
            r#"{"name":"early","version":"1.0.0","scripts":{"postinstall":"node node_modules/.bin/tsc","start":"node dist/server.js"},"devDependencies":{"typescript":"file:./ts"}}"#,
        )
        .unwrap();
        std::fs::write(
            at("tsconfig.json"),
            r#"{"compilerOptions":{"outDir":"dist"}}"#,
        )
        .unwrap();
        std::fs::create_dir(at("ts")).unwrap();
        let compiler = std::fs::read_to_string(at("build.js")).unwrap();
        let compiler = compiler
            .replace("'src'", "'/app/src'")
            .replace("'src/'", "'/app/src/'");
        let compiler = compiler
            .replace("'dist'", "'/app/dist'")
            .replace("'dist/'", "'/app/dist/'");
        let compiler = compiler.replace("name, text)", "name.replace('.ts', '.js'), text)");
        std::fs::write(at("ts/tsc.js"), format!("#!/usr/bin/env node\n{compiler}")).unwrap();
        std::fs::write(
            at("ts/package.json"),
            r#"{"name":"typescript","version":"5.0.0","bin":{"tsc":"tsc.js"}}"#,
        )
        .unwrap();
        for name in ["read", "show", "server"] {
            std::fs::rename(at(&format!("src/{name}.js")), at(&format!("src/{name}.ts"))).unwrap();
        }
        let call = "fs.readFileSync('/etc/' + name)";
        let one = finding(dir.path(), "src/read.ts", call, "GET /read");
        let _marks = mark_all(dir.path(), std::iter::once(&one));
        let mut session = Session::start(dir.path()).expect("the compiled app should start");
        assert_eq!(told_by(&session, "grep -c jssmark- src/read.ts"), "1");
        assert!(session.marked_in_the_image(&one).is_none());
        session.activate_sink(&one).unwrap();
        assert!(session.send(&attack("/read")).is_some());
        session.teardown();
    }

    #[test]
    fn an_app_whose_build_a_mark_has_broken_is_built_without_it() {
        if !available() {
            eprintln!("a build broken by a mark: skipped (no Docker daemon reachable)");
            return;
        }
        // It starts all the same, in the mode of its developers, where no gate stands.
        let dir = built_app("name === 'read.js' && text.includes('jssmark-')");
        let at = |name: &str| dir.path().join(name);
        let manifest = std::fs::read_to_string(at("package.json")).unwrap();
        std::fs::write(
            at("package.json"),
            manifest.replace("node dist/server.js", "node start.js"),
        )
        .unwrap();
        std::fs::write(
            at("start.js"),
            "const built = require('fs').existsSync('dist/server.js');\n\
             if (!built) console.log('development mode');\n\
             require(built ? './dist/server.js' : './src/server.js');\n",
        )
        .unwrap();
        let call = "fs.readFileSync('/etc/' + name)";
        let one = finding(dir.path(), "src/read.js", call, "GET /read");
        let two = finding(dir.path(), "src/show.js", call, "GET /show");
        let _marks = mark_all(dir.path(), [&one, &two].into_iter());
        let mut session = Session::start(dir.path()).expect("the app should start");
        assert_eq!(
            told_by(&session, "ls dist | tr '\\n' ' '"),
            "read.js server.js show.js"
        );
        assert!(session.marked_in_the_image(&one).is_none());
        assert!(session.marked_in_the_image(&two).is_some());
        session.activate_sink(&one).unwrap();
        assert!(session.send(&attack("/read")).is_some());
        session.teardown();
    }

    /// [`built_app`] in TypeScript, whose compiler needs `after` to make what can run.
    fn compiled_app(after: &str) -> tempfile::TempDir {
        let dir = built_app("false");
        let at = |name: &str| dir.path().join(name);
        std::fs::write(
            at("package.json"),
            r#"{"name":"compiled","version":"1.0.0","scripts":{"build":"tsc && node after.js","start":"node dist/server.js"},"devDependencies":{"typescript":"file:./ts"}}"#,
        )
        .unwrap();
        std::fs::write(
            at("tsconfig.json"),
            r#"{"compilerOptions":{"outDir":"dist"}}"#,
        )
        .unwrap();
        std::fs::write(at("after.js"), after).unwrap();
        std::fs::create_dir(at("ts")).unwrap();
        let compiler = std::fs::read_to_string(at("build.js")).unwrap();
        let compiler = compiler.replace("name, text)", "name.replace('.ts', '.js'), text)");
        std::fs::write(at("ts/tsc.js"), format!("#!/usr/bin/env node\n{compiler}")).unwrap();
        std::fs::write(
            at("ts/package.json"),
            r#"{"name":"typescript","version":"5.0.0","bin":{"tsc":"tsc.js"}}"#,
        )
        .unwrap();
        for name in ["read", "show", "server"] {
            let text = std::fs::read_to_string(at(&format!("src/{name}.js"))).unwrap();
            std::fs::remove_file(at(&format!("src/{name}.js"))).unwrap();
            std::fs::write(at(&format!("src/{name}.ts")), text.replace("'./", "'@/")).unwrap();
        }
        dir
    }

    const ALIASES: &str = "const fs = require('fs');\n\
        for (const name of fs.readdirSync('dist')) {\n\
          const text = fs.readFileSync('dist/' + name, 'utf8');\n\
          fs.writeFileSync('dist/' + name, text.split(\"'@/\").join(\"'./\"));\n\
        }\n";

    #[test]
    fn a_fix_is_tried_with_the_build_that_makes_the_app_run() {
        if !available() {
            eprintln!("a fix and the project's build: skipped (no Docker daemon reachable)");
            return;
        }
        let call = "fs.readFileSync('/etc/' + name)";
        // What the compiler writes does not run before the project's own script has been over it.
        let dir = compiled_app(ALIASES);
        let one = finding(dir.path(), "src/read.ts", call, "GET /read");
        let marks = mark_all(dir.path(), std::iter::once(&one));
        let mut session = Session::start(dir.path()).expect("the compiled app should start");
        session.activate_sink(&one).unwrap();
        assert!(session.marker_of_the_image);
        assert!(session.send(&attack("/read")).is_some());
        assert_eq!(session.builds_in_place_again(), Ok(()));
        assert!(session.send(&attack("/read")).is_some() && session.last_sink_hit.get());
        let fixed = "const fs = require('fs')\nmodule.exports = (name) => name === 'may' ? fs.readFileSync('/etc/' + name) : 'no'\n";
        let change = [("src/read.ts".to_owned(), fixed.to_owned())];
        session
            .relaunch_with_files_allowing_removed_sink(&change, false)
            .unwrap();
        assert!(session.send(&attack("/read")).is_none());
        session.teardown();
        drop(marks);
        // A build that works only once in the same place has another one in an image.
        let dir = compiled_app(&format!("{ALIASES}fs.unlinkSync('after.js');\n"));
        let one = finding(dir.path(), "src/read.ts", call, "GET /read");
        let _marks = mark_all(dir.path(), std::iter::once(&one));
        let mut session = Session::start(dir.path()).expect("the compiled app should start");
        session.activate_sink(&one).unwrap();
        assert_eq!(session.builds_in_place_again(), Ok(()));
        assert!(session.built_by_image);
        session.teardown();
    }

    #[test]
    fn a_change_gets_an_image_of_its_own_when_the_app_cannot_be_built_where_it_runs() {
        if !available() {
            eprintln!("a change in an image: skipped (no Docker daemon reachable)");
            return;
        }
        let dir = built_app("false");
        let at = |name: &str| dir.path().join(name);
        // Like many a bundler it empties its folder first, and needs more memory than a container of the app has.
        let build = std::fs::read_to_string(at("build.js")).unwrap();
        let needs = "const fs = require('fs');\n\
            fs.rmSync('dist', { recursive: true, force: true });\n\
            const most = '/sys/fs/cgroup/memory.max';\n\
            if (fs.existsSync(most) && fs.readFileSync(most, 'utf8').trim() !== 'max') throw new Error('out of memory');\n";
        std::fs::write(
            at("build.js"),
            build.replacen("const fs = require('fs');\n", needs, 1),
        )
        .unwrap();
        let call = "fs.readFileSync('/etc/' + name)";
        let one = finding(dir.path(), "src/read.js", call, "GET /read");
        let _marks = mark_all(dir.path(), std::iter::once(&one));
        for turn in 0..2 {
            let mut session = Session::start(dir.path()).expect("the app should start");
            session.activate_sink(&one).unwrap();
            assert!(session.marker_of_the_image && session.send(&attack("/read")).is_some());
            assert_eq!(session.builds_in_place_again(), Ok(()));
            assert!(session.built_by_image, "turn {turn}");
            assert!(session.send(&attack("/read")).is_some() && session.last_sink_hit.get());
            let fixed = "const fs = require('fs')\nmodule.exports = (name) => name === 'may' ? fs.readFileSync('/etc/' + name) : 'no'\n";
            let change = |text: &str| [("src/read.js".to_owned(), text.to_owned())];
            session
                .relaunch_with_files_allowing_removed_sink(&change(fixed), false)
                .unwrap();
            assert!(session.send(&attack("/read")).is_none());
            // A change that does not even build is refused with what the build says.
            let broken = format!("{fixed}module.exports = {{\n");
            let refused = session.relaunch_with_files_allowing_removed_sink(&change(&broken), true);
            assert!(refused.is_err());
            session
                .relaunch_with_files_allowing_removed_sink(
                    &change(&std::fs::read_to_string(at("src/read.js")).unwrap()),
                    false,
                )
                .unwrap();
            assert!(session.send(&attack("/read")).is_some() && session.last_sink_hit.get());
            // Another test may have such an image at the same time.
            let of_a_change = format!("{}{}", session.tag, super::super::runtime::OF_A_CHANGE);
            let there = || {
                docker(&["images", "-q", &of_a_change])
                    .unwrap()
                    .trim()
                    .len()
            };
            assert!(there() > 0);
            session.teardown();
            assert_eq!(there(), 0);
        }
    }

    #[test]
    fn an_app_that_does_not_start_with_a_mark_starts_without_it() {
        if !available() {
            eprintln!("an app without a mark: skipped (no Docker daemon reachable)");
            return;
        }
        let dir = built_app("name === 'read.js' && text.includes('jssmark-')");
        let call = "fs.readFileSync('/etc/' + name)";
        let one = finding(dir.path(), "src/read.js", call, "GET /read");
        let two = finding(dir.path(), "src/show.js", call, "GET /show");
        let _marks = mark_all(dir.path(), [&one, &two].into_iter());
        let mut session = Session::start(dir.path()).expect("the app should start without a mark");
        assert!(session.marked_in_the_image(&one).is_none());
        session.activate_sink(&two).unwrap();
        assert!(session.send(&attack("/show")).is_some());
        // The other one is marked when its turn comes, as every finding was before.
        session.activate_sink(&one).unwrap();
        assert!(session.send(&attack("/read")).is_some());
        session.teardown();
    }
}
