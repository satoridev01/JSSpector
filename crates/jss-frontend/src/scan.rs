//! `scan` v0 driver: parse each selected file and run the taint spike on it, under the same
//! stack and panic discipline as parsing (see `process`).

use jss_core::content;
use jss_core::{
    ClassSet, Finding, LineIndex, SinkLoc, SourceFile, SourceLoc, TraceStep, VulnClass, Work,
    classify,
};
use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::Span;
use rayon::prelude::*;

use crate::components;
use crate::parse::{parse_options, source_type, typed_fallbacks};
use crate::process::{
    ParseFailure, ParsePool, guarded, on_parser_stack, read_capped, template_tag,
};
use crate::taint::{self, ExtSink, Linking, RawFinding, Summaries};

/// One file's route templates: function -> templates.
type Templates = BTreeMap<String, Vec<taint::RouteTemplate>>;

/// What analyzing one file yields: findings, whether the walk was capped, summaries, the lowered
/// module, route templates and constants.
type Analysis = (
    Vec<Finding>,
    bool,
    Summaries,
    ir::Module,
    Templates,
    BTreeMap<String, String>,
    BTreeSet<String>,
    taint::StoredFields,
    Vec<crate::tokens::Call>,
    components::Views,
    crate::declared::Checks,
);
use jss_core::ir;
use std::collections::{BTreeMap, BTreeSet};

/// What happened to one scanned file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanStatus {
    Scanned,
    /// Not analyzed: the reason (too large, not UTF-8, template, fatal syntax error, ...).
    Skipped(String),
    /// The parser or the walker panicked (contained).
    Panicked(String),
}

/// The scan of one file.
#[derive(Debug, Clone)]
pub struct ScanReport {
    pub rel_path: String,
    pub status: ScanStatus,
    /// The walker hit its depth cap somewhere in the file.
    pub truncated: bool,
    pub findings: Vec<Finding>,
    /// This file's functions whose parameters reach a sink, located for other files.
    pub(crate) summaries: Summaries,
    /// Its components, what they hold for their templates, and the pages that show them.
    pub(crate) views: components::Views,
    /// The file lowered to the owned IR: imports, exports, functions (calls and flows), entry
    /// points and mounts.
    pub module: ir::Module,
    /// Functions of this file that register routes from their parameters.
    templates: BTreeMap<String, Vec<taint::RouteTemplate>>,
    /// Constants of this file (enum members, `const` strings).
    pub(crate) constants: BTreeMap<String, String>,
    /// Constructors that lift a pack's local cap, called in this file.
    constructed: BTreeSet<String>,
    /// The fields this file stores from request data.
    pub(crate) stored: taint::StoredFields,
    /// The calls of this file that sign or check a token.
    pub(crate) tokens: Vec<crate::tokens::Call>,
    /// The request schemas of this file and what checks its routes have.
    pub(crate) checks: crate::declared::Checks,
}

/// What every file's scan needs to know about the scan root.
struct Context<'a> {
    all: &'a BTreeSet<String>,
    workspace: &'a jss_core::resolve::Workspace,
    reexports: BTreeMap<String, BTreeSet<String>>,
    templates: taint::Templates,
    constants: BTreeMap<String, BTreeMap<String, String>>,
    exports: BTreeMap<String, BTreeMap<String, String>>,
    /// Every class extending or implementing a class or interface, transitively:
    /// (file, name) -> [(file, name)].
    subclasses: BTreeMap<(String, String), Vec<(String, String)>>,
    /// What the versions of its packages say, per directory of a scanned file.
    versions: &'a BTreeMap<String, Versions>,
    /// Packages required by sinks, resolved from each file's package and its ancestors.
    packages: &'a BTreeMap<String, Option<BTreeSet<String>>>,
    /// The round's summary names by last segment.
    external_names: BTreeMap<String, Vec<String>>,
    /// Properties every typed assignment gives the same class (see [`property_types`]).
    properties: BTreeMap<String, taint::ClassRef>,
    /// The fields requests store, from every file of the last round.
    stored: taint::StoredFields,
    /// The kinds of client that the repository serves (see [`served_kinds`]).
    serving: BTreeSet<String>,
}

impl ParsePool {
    /// Scans every file of a class in `selection`, in parallel. Reports come back in input
    /// order; files that are not scanned have no report.
    ///
    /// Two passes: the first collects every file's helper summaries, the second scans with
    /// them, so a call into another file's function reaches its sinks. Functions are linked by
    /// name, and only names that are unique in the scan root are used.
    pub fn scan(&self, files: &[SourceFile], selection: ClassSet) -> Vec<ScanReport> {
        let all: BTreeSet<String> = files.iter().map(|f| f.rel_path.clone()).collect();
        // The scan root, from any file: its absolute path minus its root-relative one.
        let root = files.first().and_then(|f| {
            let abs = f.abs_path.to_string_lossy().replace('\\', "/");
            abs.strip_suffix(&f.rel_path).map(std::path::PathBuf::from)
        });
        let workspace = root
            .as_ref()
            .map(|r| jss_core::resolve::Workspace::load(r))
            .unwrap_or_default();
        let versions = versions_by_dir(files, root.as_deref());
        let packages = project_packages_by_dir(files, root.as_deref());
        let run = |external: &Summaries,
                   reexports: BTreeMap<String, BTreeSet<String>>,
                   templates: taint::Templates,
                   constants: BTreeMap<String, BTreeMap<String, String>>,
                   exports: BTreeMap<String, BTreeMap<String, String>>,
                   subclasses: BTreeMap<(String, String), Vec<(String, String)>>,
                   properties: BTreeMap<String, taint::ClassRef>,
                   stored: taint::StoredFields,
                   serving: BTreeSet<String>|
         -> Vec<ScanReport> {
            let context = Context {
                all: &all,
                workspace: &workspace,
                reexports,
                templates,
                constants,
                exports,
                subclasses,
                versions: &versions,
                packages: &packages,
                external_names: taint::index_names(external),
                properties,
                stored,
                serving,
            };
            self.install(|| {
                files
                    .par_iter()
                    .filter_map(|file| {
                        match guarded(|| scan_file(file, selection, external, &context)) {
                            Ok(report) => report,
                            Err(panic) => Some(report(file, ScanStatus::Panicked(panic))),
                        }
                    })
                    .collect()
            })
        };
        // Each round lets a summary cross one more file: a route, its controller, a service,
        // a helper. Stop when nothing new is learned (at most `CROSS_FILE_HOPS` rounds).
        let mut external = Summaries::new();
        // What the last round ran on: summaries, templates, constants, exports and re-exports
        // (counted). A round on the same inputs would give the same reports.
        let mut known = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
        let mut reports = run(
            &external,
            BTreeMap::new(),
            taint::Templates::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            taint::StoredFields::new(),
            BTreeSet::new(),
        );
        for _ in 1..CROSS_FILE_HOPS {
            let reexports = reexport_closure(&reports);
            let templates: taint::Templates = reports
                .iter()
                .filter(|r| !r.templates.is_empty())
                .map(|r| (r.rel_path.clone(), r.templates.clone()))
                .collect();
            let template_count: usize = templates
                .values()
                .flat_map(BTreeMap::values)
                .map(Vec::len)
                .sum();
            let constants: BTreeMap<String, BTreeMap<String, String>> = reports
                .iter()
                .filter(|r| !r.constants.is_empty())
                .map(|r| (r.rel_path.clone(), r.constants.clone()))
                .collect();
            let constant_count: usize = constants.values().map(BTreeMap::len).sum();
            let exports: BTreeMap<String, BTreeMap<String, String>> = reports
                .iter()
                .filter(|r| !r.module.exports.is_empty())
                .map(|r| (r.rel_path.clone(), r.module.exports.clone()))
                .collect();
            let stored = stored_fields(&reports);
            let serving = served_kinds(&reports);
            let merged = merge(&reports);
            let now = (
                count(&merged),
                template_count,
                constant_count,
                exports.values().map(BTreeMap::len).sum(),
                reexports.values().map(BTreeSet::len).sum(),
                stored.len(),
                serving.len(),
            );
            if now == known {
                break;
            }
            known = now;
            external = merged;
            let subclasses = subclass_closure(&reports);
            let properties = property_types(&reports);
            reports = run(
                &external, reexports, templates, constants, exports, subclasses, properties,
                stored, serving,
            );
        }
        crate::tokens::judge(&mut reports, root.as_deref());
        if let Some(root) = &root {
            components::settle(root, &mut reports);
        }
        apply_local_caps(&mut reports);
        reports
    }
}

/// The kinds of client that the repository serves: something is registered for such a client, or a
/// server for it is made (see [`taint::models::Pack::servers`]).
fn served_kinds(reports: &[ScanReport]) -> BTreeSet<String> {
    taint::models::model()
        .servers
        .iter()
        .filter(|server| {
            reports.iter().any(|report| {
                report
                    .module
                    .entries
                    .iter()
                    .any(|entry| entry.kind == server.kind)
                    || server
                        .new
                        .iter()
                        .chain(&server.calls)
                        .any(|n| report.constructed.contains(n))
            })
        })
        .map(|server| server.kind.clone())
        .collect()
}

/// Caps findings of the source kinds a pack caps unless the repository constructs one of the
/// listed classes (an MCP server reachable only over stdio: its arguments are the model's).
fn apply_local_caps(reports: &mut [ScanReport]) {
    let caps = &taint::models::model().local_caps;
    if caps.is_empty() {
        return;
    }
    let constructed: BTreeSet<&str> = reports
        .iter()
        .flat_map(|r| r.constructed.iter().map(String::as_str))
        .collect();
    let holding: Vec<&taint::models::LocalCap> = caps
        .iter()
        .filter(|c| {
            !c.unless_new
                .iter()
                .any(|n| constructed.contains(n.as_str()))
        })
        .collect();
    for finding in reports.iter_mut().flat_map(|r| r.findings.iter_mut()) {
        for cap in &holding {
            if finding.source.kind == cap.kind && finding.severity < cap.cap {
                finding.severity = cap.cap;
            }
        }
    }
}

/// The directory part of a root-relative path (`""` at the root).
fn parent_dir(rel_path: &str) -> &str {
    rel_path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// What the versions of the packages that a file is written for say about it.
#[derive(Debug, Default)]
struct Versions {
    /// Request props that hold no objects (`express` 5 parses query strings with the simple parser).
    scalar_props: Vec<String>,
    /// The elements take no script URL (React 19).
    jsx_urls_checked: bool,
}

/// [`Versions`] per directory of a scanned file: from the nearest `package.json` that depends on a
/// package that a pack asks for. Unknown versions (`*`, `latest`, a git URL) say nothing.
fn versions_by_dir(
    files: &[SourceFile],
    root: Option<&std::path::Path>,
) -> BTreeMap<String, Versions> {
    let model = taint::models::model();
    let scalar = &model.scalar_props_from;
    let checked = model
        .url_attributes
        .as_ref()
        .map_or(&[][..], |spec| spec.jsx_checked_from.as_slice());
    let mut by_dir: BTreeMap<String, Versions> = BTreeMap::new();
    let Some(root) = root else { return by_dir };
    let mut manifests = Manifests {
        root,
        read: BTreeMap::new(),
    };
    for file in files {
        let dir = parent_dir(&file.rel_path);
        if by_dir.contains_key(dir) {
            continue;
        }
        let mut from = |package: &str, major: u64| {
            let found = manifests.major_of(dir, package);
            found.is_some_and(|found| found >= major)
        };
        let versions = Versions {
            scalar_props: scalar
                .iter()
                .filter(|gate| from(&gate.package, gate.major))
                .flat_map(|gate| gate.props.iter().cloned())
                .collect(),
            jsx_urls_checked: checked.iter().any(|gate| from(&gate.package, gate.major)),
        };
        by_dir.insert(dir.to_owned(), versions);
    }
    by_dir
}

/// The `package.json` files of a scan root, each read once.
struct Manifests<'a> {
    root: &'a std::path::Path,
    read: BTreeMap<std::path::PathBuf, Option<serde_json::Value>>,
}

impl Manifests<'_> {
    fn manifest(&mut self, dir: &std::path::Path) -> Option<&serde_json::Value> {
        self.read
            .entry(dir.join("package.json"))
            .or_insert_with_key(|path| {
                std::fs::read(path)
                    .ok()
                    .filter(|bytes| bytes.len() < 1 << 20)
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            })
            .as_ref()
    }

    /// The major version of `package` that the nearest `package.json` above `dir` asks for.
    fn major_of(&mut self, dir: &str, package: &str) -> Option<u64> {
        let mut cursor = self.root.join(dir);
        loop {
            let spec = self.manifest(&cursor).and_then(|manifest| {
                ["dependencies", "devDependencies", "peerDependencies"]
                    .iter()
                    .find_map(|section| manifest.get(section)?.get(package)?.as_str())
                    .map(str::to_owned)
            });
            if let Some(spec) = spec {
                return match spec.strip_prefix("catalog:") {
                    Some(_) => self.major_of_the_catalog(package),
                    None => major_version(&spec),
                };
            }
            if cursor.as_path() == self.root {
                return None;
            }
            match cursor.parent() {
                Some(parent) if parent.starts_with(self.root) => cursor = parent.to_path_buf(),
                _ => return None,
            }
        }
    }

    /// The version that a workspace keeps in one place for all its packages: in its
    /// `pnpm-workspace.yaml`, or in the root's `package.json` (Bun). `None` when the catalogs differ.
    fn major_of_the_catalog(&mut self, package: &str) -> Option<u64> {
        let quotes = |c: char| matches!(c, '\'' | '"' | ' ');
        let text = std::fs::read_to_string(self.root.join("pnpm-workspace.yaml"));
        let mut majors: Vec<Option<u64>> = text
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.rsplit_once(": "))
            .filter(|(name, _)| name.trim_matches(quotes) == package)
            .map(|(_, version)| major_version(version.trim_matches(quotes)))
            .collect();
        let root = self.root.to_path_buf();
        if let Some(manifest) = self.manifest(&root) {
            let catalogs = [
                manifest.get("catalog"),
                manifest.pointer("/workspaces/catalog"),
            ];
            let versions = catalogs.into_iter().flatten();
            majors.extend(
                versions
                    .filter_map(|catalog| catalog.get(package)?.as_str())
                    .map(major_version),
            );
        }
        let first = *majors.first()?;
        majors
            .iter()
            .all(|major| *major == first)
            .then_some(first)?
    }
}

/// Packages a gated sink may use, per source directory. Only the file's nearest package and
/// its ancestors count: a MongoDB dependency in an unrelated monorepo sibling must not turn a
/// Knex/PostgreSQL method with the same name into a NoSQL sink. `None` means no manifest was
/// found on that path, so the conservative single-file behavior remains available.
fn project_packages_by_dir(
    files: &[SourceFile],
    root: Option<&std::path::Path>,
) -> BTreeMap<String, Option<BTreeSet<String>>> {
    let wanted = &taint::models::model().sink_packages;
    let mut by_dir = BTreeMap::new();
    let Some(root) = root else { return by_dir };
    let mut manifests: BTreeMap<std::path::PathBuf, Option<BTreeSet<String>>> = BTreeMap::new();
    let mut saw_any_manifest = false;
    for file in files {
        let dir = parent_dir(&file.rel_path);
        if by_dir.contains_key(dir) {
            continue;
        }
        let mut found = BTreeSet::new();
        if root.join(".meteor").is_dir() {
            found.insert("meteor".to_owned());
        }
        let mut seen_manifest = false;
        let mut cursor = root.join(dir);
        loop {
            let deps = manifests
                .entry(cursor.join("package.json"))
                .or_insert_with_key(|path| {
                    let bytes = std::fs::read(path).ok().filter(|b| b.len() < 1 << 20)?;
                    let manifest: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
                    let mut deps = BTreeSet::new();
                    for section in [
                        "dependencies",
                        "devDependencies",
                        "peerDependencies",
                        "optionalDependencies",
                    ] {
                        if let Some(map) = manifest.get(section).and_then(|s| s.as_object()) {
                            deps.extend(map.keys().filter(|k| wanted.contains(*k)).cloned());
                        }
                    }
                    Some(deps)
                });
            if let Some(deps) = deps {
                seen_manifest = true;
                saw_any_manifest = true;
                found.extend(deps.iter().cloned());
            }
            if cursor.as_path() == root {
                break;
            }
            match cursor.parent() {
                Some(parent) if parent.starts_with(root) => cursor = parent.to_path_buf(),
                _ => break,
            }
        }
        by_dir.insert(dir.to_owned(), seen_manifest.then_some(found));
    }
    if saw_any_manifest {
        for packages in by_dir.values_mut() {
            packages.get_or_insert_with(BTreeSet::new);
        }
    }
    by_dir
}

/// The major version a dependency spec starts from: `^5.3.0` -> 5, `~4.18` -> 4, `5.x` -> 5.
fn major_version(spec: &str) -> Option<u64> {
    let digits: String = spec
        .trim_start_matches(|c: char| !c.is_ascii_digit() && "^~=<> v".contains(c))
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// Most files a value is followed across: route -> controller -> registry -> service ->
/// storage -> adapter -> helper. Rounds stop earlier once a round learns nothing new.
pub const CROSS_FILE_HOPS: usize = 8;

/// Properties typed by assignment across the repository (`config.database = new
/// DatabaseController(..)`): those whose every typed assignment names the same class. A
/// property assigned two different classes anywhere is left out. One that holds an object of a
/// library (`state.page = await browser.newPage()`) says nothing about the classes of ours.
fn property_types(reports: &[ScanReport]) -> BTreeMap<String, taint::ClassRef> {
    let mut seen: BTreeMap<&str, BTreeSet<&taint::ClassRef>> = BTreeMap::new();
    for report in reports {
        for (property, class) in &report.module.properties {
            seen.entry(property.as_str()).or_default().insert(class);
        }
    }
    for classes in seen.values_mut() {
        if classes.iter().any(|class| !taint::is_library(class)) {
            classes.retain(|class| !taint::is_library(class));
        }
    }
    seen.into_iter()
        .filter(|(_, classes)| classes.len() == 1)
        .filter_map(|(property, classes)| {
            let class = classes.into_iter().next()?;
            Some((property.to_owned(), class.clone()))
        })
        .collect()
}

/// Every field some file stores from request data, by name; the first file (in path order) names
/// the write when several do.
pub(crate) fn stored_fields(reports: &[ScanReport]) -> taint::StoredFields {
    let mut all = taint::StoredFields::new();
    for report in reports {
        for (field, write) in &report.stored {
            all.entry(field.clone()).or_insert_with(|| write.clone());
        }
    }
    all
}

/// Every class that extends or implements each class or interface, transitively (at most 64
/// per base), from every module's class declarations.
fn subclass_closure(reports: &[ScanReport]) -> BTreeMap<(String, String), Vec<(String, String)>> {
    let mut direct: BTreeMap<(String, String), Vec<(String, String)>> = BTreeMap::new();
    for report in reports {
        for class in &report.module.classes {
            for base in &class.bases {
                direct
                    .entry(base.clone())
                    .or_default()
                    .push((report.rel_path.clone(), class.name.clone()));
            }
        }
    }
    let mut closure = BTreeMap::new();
    for base in direct.keys() {
        let mut found: Vec<(String, String)> = Vec::new();
        let mut queue: Vec<(String, String)> = direct.get(base).cloned().unwrap_or_default();
        while let Some(class) = queue.pop() {
            if found.contains(&class) || found.len() >= 64 {
                continue;
            }
            if let Some(more) = direct.get(&class) {
                queue.extend(more.iter().cloned());
            }
            found.push(class);
        }
        found.sort();
        closure.insert(base.clone(), found);
    }
    closure
}

/// File -> every file it re-exports, followed through chains of barrels.
fn reexport_closure(reports: &[ScanReport]) -> BTreeMap<String, BTreeSet<String>> {
    let direct: BTreeMap<&str, &[String]> = reports
        .iter()
        .map(|r| (r.rel_path.as_str(), r.module.reexports.as_slice()))
        .collect();
    let mut closure = BTreeMap::new();
    for (file, targets) in &direct {
        if targets.is_empty() {
            continue;
        }
        let mut seen = BTreeSet::new();
        let mut stack: Vec<&str> = targets.iter().map(String::as_str).collect();
        while let Some(next) = stack.pop() {
            if seen.len() > 500 || !seen.insert(next.to_owned()) {
                continue;
            }
            if let Some(more) = direct.get(next) {
                stack.extend(more.iter().map(String::as_str));
            }
        }
        closure.insert((*file).to_owned(), seen);
    }
    closure
}

fn count(summaries: &Summaries) -> usize {
    summaries.values().map(Vec::len).sum()
}

/// Merges per-file summaries. A name defined in several files keeps every definition: callers
/// link to the one their import resolves to.
fn merge(reports: &[ScanReport]) -> Summaries {
    let mut merged = Summaries::new();
    for report in reports {
        for (name, list) in &report.summaries {
            merged
                .entry(name.clone())
                .or_default()
                .extend(list.iter().cloned());
        }
    }
    merged
}

fn report(file: &SourceFile, status: ScanStatus) -> ScanReport {
    ScanReport {
        rel_path: file.rel_path.clone(),
        status,
        truncated: false,
        findings: Vec::new(),
        summaries: Summaries::new(),
        views: components::Views::default(),
        module: ir::Module::default(),
        templates: BTreeMap::new(),
        constants: BTreeMap::new(),
        constructed: BTreeSet::new(),
        stored: taint::StoredFields::new(),
        tokens: Vec::new(),
        checks: crate::declared::Checks::default(),
    }
}

fn scan_file(
    file: &SourceFile,
    selection: ClassSet,
    external: &Summaries,
    context: &Context<'_>,
) -> Option<ScanReport> {
    if !matches!(file.work(selection), Work::Parse) {
        return None;
    }
    if let Err(skip) = content::check_size(file.size) {
        return Some(report(file, ScanStatus::Skipped(skip.message)));
    }
    let bytes = match read_capped(&file.abs_path, file.size) {
        Ok(bytes) => bytes,
        Err(err) => {
            return Some(report(
                file,
                ScanStatus::Skipped(format!("unreadable: {err}")),
            ));
        }
    };
    if !selection.contains(classify::with_header(file.path_class, &bytes)) {
        return None;
    }
    let text = match content::check(&bytes) {
        Ok(text) => text,
        Err(skip) => return Some(report(file, ScanStatus::Skipped(skip.message))),
    };
    let outcome = on_parser_stack(text, |allocator| {
        scan_text(allocator, file, text, external, context)
    });
    Some(match outcome {
        Ok(Ok((
            findings,
            truncated,
            summaries,
            module,
            templates,
            constants,
            constructed,
            stored,
            tokens,
            views,
            checks,
        ))) => ScanReport {
            rel_path: file.rel_path.clone(),
            status: ScanStatus::Scanned,
            truncated,
            findings,
            summaries,
            views,
            module,
            templates,
            constants,
            constructed,
            stored,
            tokens,
            checks,
        },
        Ok(Err(reason)) => report(file, ScanStatus::Skipped(reason)),
        Err(ParseFailure::Panicked(panic)) => report(file, ScanStatus::Panicked(panic)),
        Err(ParseFailure::NoStack { bytes, error }) => report(
            file,
            ScanStatus::Skipped(format!("no {bytes}-byte parser stack: {error}")),
        ),
    })
}

/// Parses `text` (as its kind, then as TypeScript for Flow-ish JavaScript; the Flow eraser is
/// not used in v0) and walks the first program that parsed.
fn scan_text(
    allocator: &Allocator,
    file: &SourceFile,
    text: &str,
    external: &Summaries,
    context: &Context<'_>,
) -> Result<Analysis, String> {
    let primary = source_type(file.kind, file.package_type);
    let mut candidates = vec![primary];
    if let Some(fallbacks) = typed_fallbacks(file.kind, file.package_type) {
        candidates.extend(fallbacks);
    }
    let mut first_error = None;
    for (attempt, source_type) in candidates.into_iter().enumerate() {
        let ret = Parser::new(allocator, text, source_type)
            .with_options(parse_options())
            .parse();
        if ret.fatal_error {
            if attempt == 0 {
                let outcome = crate::parse::ParseOutcome {
                    statements: 0,
                    syntax_errors: ret.diagnostics.len(),
                    fatal: true,
                    flow: ret.is_flow_language,
                    first_error: ret.diagnostics.first().map(|e| crate::parse::SyntaxError {
                        message: e.message.to_string(),
                        offset: e
                            .labels
                            .iter()
                            .find(|l| l.primary())
                            .or_else(|| e.labels.first())
                            .map(|l| l.offset()),
                    }),
                };
                if let Some(message) = template_tag(text, &outcome) {
                    return Err(format!("template: {message}"));
                }
                first_error = outcome.first_error.map(|e| e.message);
            }
            continue;
        }
        return Ok(analyze(&ret.program, file, text, external, context));
    }
    // Flow-typed JavaScript: blank the Flow-only syntax (offsets kept) and read it as TypeScript.
    if let Some(fallbacks) = typed_fallbacks(file.kind, file.package_type) {
        let pragma = text.contains("@flow");
        for typed in fallbacks {
            let Some(erased) = crate::flow::erased_text(text, typed, pragma) else {
                continue;
            };
            let ret = Parser::new(allocator, &erased, typed)
                .with_options(parse_options())
                .parse();
            if !ret.fatal_error {
                return Ok(analyze(&ret.program, file, text, external, context));
            }
        }
    }
    Err(format!(
        "fatal syntax error: {}",
        first_error.unwrap_or_else(|| "unknown".to_owned())
    ))
}

/// Walks a parsed program (whose offsets are those of `text`) and packages what it found.
fn analyze(
    program: &oxc_ast::ast::Program<'_>,
    file: &SourceFile,
    text: &str,
    external: &Summaries,
    context: &Context<'_>,
) -> Analysis {
    let versions = context.versions.get(parent_dir(&file.rel_path));
    let linking = Linking {
        stored: &context.stored,
        file: &file.rel_path,
        files: context.all,
        workspace: context.workspace,
        reexports: &context.reexports,
        templates: &context.templates,
        constants: &context.constants,
        exports: &context.exports,
        subclasses: &context.subclasses,
        scalar_props: versions.map_or(&[], |versions| versions.scalar_props.as_slice()),
        jsx_urls_checked: versions.is_some_and(|versions| versions.jsx_urls_checked),
        packages: context
            .packages
            .get(parent_dir(&file.rel_path))
            .and_then(Option::as_ref),
        external_names: &context.external_names,
        properties: &context.properties,
        serving: &context.serving,
    };
    let mut result = taint::scan_file_program(program, &linking, external);
    // `const auth = expressjwt({ secret })`: the finding is in `auth`, which routes lead to.
    let middlewares = std::mem::take(&mut result.facts.token_middlewares);
    for raw in &mut result.findings {
        if raw.class == VulnClass::JwtForgery
            && let Some(name) = middlewares.get(&raw.call.start)
        {
            raw.function.clone_from(name);
        }
    }
    let token_calls = std::mem::take(&mut result.facts.token_calls);
    let index = LineIndex::new(text);
    let views = components::Views::of(&mut result, text, |raw| {
        to_finding(raw, &file.rel_path, text, &index)
    });
    let findings = result
        .findings
        .iter()
        .map(|raw| to_finding(raw, &file.rel_path, text, &index))
        .collect();
    let tokens = token_calls
        .into_iter()
        .map(|mut call| {
            if let Some(name) = middlewares.get(&call.call.start) {
                call.function.clone_from(name);
            }
            crate::tokens::Call::locate(call, text, &index)
        })
        .collect();
    let mut summaries = result.summaries;
    for summary in summaries.values_mut().flatten() {
        summary.defined_in = Some(file.rel_path.clone());
        // Derived from another file's summary: this file's own steps come first in the trace.
        if let Some(ext) = &mut summary.ext {
            let ours: Vec<TraceStep> = summary
                .steps
                .iter()
                .map(|(offset, note)| {
                    let step = index.line_col(*offset);
                    TraceStep {
                        file: Some(file.rel_path.clone()),
                        line: step.line,
                        col: step.column,
                        note: note.clone(),
                    }
                })
                .collect();
            ext.steps.splice(0..0, ours);
        }
        if summary.ext.is_none() {
            let at = index.line_col(summary.call.start);
            summary.ext = Some(ExtSink {
                file: file.rel_path.clone(),
                line: at.line,
                col: at.column,
                arg: snippet(text, summary.arg),
                steps: summary
                    .steps
                    .iter()
                    .map(|(offset, note)| {
                        let step = index.line_col(*offset);
                        TraceStep {
                            file: Some(file.rel_path.clone()),
                            line: step.line,
                            col: step.column,
                            note: note.clone(),
                        }
                    })
                    .collect(),
            });
        }
    }
    let facts = result.facts;
    let line = |offset: u32| index.line_col(offset).line;
    let mut functions: BTreeMap<String, ir::Function> = facts
        .functions
        .iter()
        .map(|(name, (offset, params))| {
            (
                name.clone(),
                ir::Function {
                    name: name.clone(),
                    line: line(*offset),
                    params: params.clone(),
                    calls: Vec::new(),
                    flows: Vec::new(),
                    returns_local: facts.returned_locals.get(name).cloned(),
                    makes_handler: facts.handler_factories.contains(name),
                    settles: facts.settled.get(name).cloned().unwrap_or_default(),
                },
            )
        })
        .collect();
    for (name, calls) in &facts.calls {
        let function = functions
            .entry(name.clone())
            .or_insert_with(|| ir::Function {
                name: name.clone(),
                ..ir::Function::default()
            });
        function.calls = calls
            .iter()
            .map(|(callee, offset, args)| ir::Call {
                callee: callee.clone(),
                line: line(*offset),
                args: args.clone(),
            })
            .collect();
    }
    for (name, list) in &summaries {
        let function = functions
            .entry(name.clone())
            .or_insert_with(|| ir::Function {
                name: name.clone(),
                ..ir::Function::default()
            });
        for summary in list.iter().filter(|s| {
            s.api != taint::VALIDATES
                && s.api != taint::SCALARS
                && s.api != taint::INSTANCE
                && s.api != taint::PREDICATE
                && s.api != taint::LOOSE
                && s.api != taint::LISTED
        }) {
            let to = if summary.api == taint::RETURNS {
                ir::FlowTarget::Return
            } else {
                let ext = summary.ext.as_ref();
                ir::FlowTarget::Sink {
                    class: summary.class,
                    severity: summary.severity,
                    api: summary.api.clone(),
                    file: ext.map_or_else(|| file.rel_path.clone(), |e| e.file.clone()),
                    line: ext.map_or(0, |e| e.line),
                }
            };
            let flow = ir::Flow {
                param: summary.param,
                field: summary.field.clone(),
                to,
            };
            if !function.flows.contains(&flow) {
                function.flows.push(flow);
            }
        }
    }
    let mut checks = crate::declared::Checks {
        defined: facts.defined,
        routes: BTreeMap::new(),
    };
    for route in &facts.routes {
        let span = (route.span.start, route.span.end);
        let check = facts.checks.get(&span).cloned();
        checks
            .routes
            .entry((line(route.span.start), route.method.clone()))
            .and_modify(|other| {
                if *other != check {
                    *other = None;
                }
            })
            .or_insert(check);
    }
    let module = ir::Module {
        file: file.rel_path.clone(),
        imports: facts.imports,
        exports: facts.exports,
        functions: functions.into_values().collect(),
        entries: facts
            .routes
            .iter()
            .map(|r| ir::Entry {
                receiver: r.receiver.clone(),
                receiver_file: r.receiver_file.clone(),
                method: r.method.clone(),
                path: r.path.clone(),
                handler: r.handler.clone(),
                handlers: facts
                    .route_handlers
                    .get(&(r.span.start, r.span.end))
                    .map(|handlers| {
                        handlers
                            .iter()
                            .filter(|(handler, _)| handler != &r.handler)
                            .map(|(handler, auth)| ir::EntryHandler {
                                handler: handler.clone(),
                                auth: *auth,
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                line: line(r.span.start),
                at: r.at.clone(),
                auth: r.auth,
                kind: r.kind.to_owned(),
                inputs: facts
                    .inputs
                    .get(&r.handler)
                    .map(|set| set.iter().cloned().collect())
                    .unwrap_or_default(),
                lines: None,
            })
            .chain(facts.scoped_routes.iter().map(|(r, within)| ir::Entry {
                receiver: r.receiver.clone(),
                receiver_file: r.receiver_file.clone(),
                method: r.method.clone(),
                path: r.path.clone(),
                handler: r.handler.clone(),
                handlers: Vec::new(),
                line: line(r.span.start),
                at: r.at.clone(),
                auth: r.auth,
                kind: r.kind.to_owned(),
                inputs: Vec::new(),
                lines: Some((line(within.start), line(within.end))),
            }))
            .collect(),
        used: facts
            .used
            .into_iter()
            .map(|used| ir::Used {
                on: used.on,
                handlers: used.handlers,
                line: line(used.at),
            })
            .collect(),
        reexports: facts.reexports,
        classes: facts.classes,
        properties: facts.properties,
        made: facts.made,
        handed: facts.handed,
        instances: BTreeMap::new(),
        mounts: facts
            .mounts
            .into_iter()
            .map(|mount| ir::Mount {
                receiver: mount.receiver,
                prefix: mount.prefix,
                target: mount.target,
                target_file: mount.target_file,
                target_export: mount.target_export,
                auth: mount.auth,
                line: line(mount.span.start),
            })
            .collect(),
    };
    (
        findings,
        result.truncated,
        summaries,
        module,
        result.templates,
        result.constants,
        facts.constructed,
        result.stored,
        tokens,
        views,
        checks,
    )
}

pub(crate) fn snippet(text: &str, span: Span) -> String {
    let raw = text
        .get(span.start as usize..span.end as usize)
        .unwrap_or("");
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > 120 {
        let mut cut: String = collapsed.chars().take(117).collect();
        cut.push_str("...");
        cut
    } else {
        collapsed
    }
}

fn to_finding(raw: &RawFinding, file: &str, text: &str, index: &LineIndex) -> Finding {
    let at = |offset: u32| index.line_col(offset);
    let source_at = at(raw.origin.span.start);
    let sink_at = at(raw.call.start);
    let source_expr = snippet(text, raw.origin.span);
    let sink = match &raw.ext {
        Some(ext) => SinkLoc {
            file: Some(ext.file.clone()),
            api: raw.api.clone(),
            arg: ext.arg.clone(),
            line: ext.line,
            col: ext.col,
        },
        None => SinkLoc {
            file: None,
            api: raw.api.clone(),
            arg: snippet(text, raw.arg),
            line: sink_at.line,
            col: sink_at.column,
        },
    };
    let mut trace: Vec<TraceStep> = raw
        .origin
        .steps
        .iter()
        .map(|(offset, note)| {
            let step = at(*offset);
            TraceStep {
                file: None,
                line: step.line,
                col: step.column,
                note: note.clone(),
            }
        })
        .collect();
    if let Some(ext) = &raw.ext {
        trace.extend(ext.steps.iter().cloned());
    }
    // `if (name.includes('a')) exec(name)`: what a check asks of an address says something only
    // where the value is used as one.
    use jss_core::VulnClass::{OpenRedirect, Ssrf};
    if !matches!(raw.class, Ssrf | OpenRedirect) {
        trace.retain(|step| jss_core::LooseCheck::of_note(&step.note).is_none());
    }
    Finding {
        file: file.to_owned(),
        sink,
        class: raw.class,
        severity: raw.severity,
        confidence: "heuristic",
        auth: raw.auth,
        function: raw.function.clone(),
        entry: None,
        entry_at: None,
        source: SourceLoc {
            kind: raw.origin.kind,
            expr: source_expr,
            line: source_at.line,
            col: source_at.column,
            inputs: raw.origin.inputs.located(),
        },
        stored_by: None,
        trace,
        key: String::new(),
        fingerprint: String::new(),
    }
}

/// Removes exact duplicate witnesses, fills in each remaining finding's line-independent key and
/// fingerprint, then sorts the findings for output (severity first).
///
/// The key is `class|file|function|sink api|source expr|ordinal`; the ordinal tells apart
/// findings that share the rest, counted in source order (sink position, then source position).
/// Severity plays no part, so call this on every finding before filtering by severity: a key
/// then never depends on the filters or on how a finding was rated.
pub fn finalize(findings: &mut Vec<Finding>) {
    fn identity(f: &Finding) -> (jss_core::VulnClass, &str, &str, &str, &str) {
        (f.class, &f.file, &f.function, &f.sink.api, &f.source.expr)
    }
    fn position(f: &Finding) -> (Option<&str>, u32, u32, u32, u32) {
        (
            f.sink.file.as_deref(),
            f.sink.line,
            f.sink.col,
            f.source.line,
            f.source.col,
        )
    }
    findings.sort_by(|a, b| {
        identity(a)
            .cmp(&identity(b))
            .then_with(|| position(a).cmp(&position(b)))
            .then_with(|| a.cmp(b))
    });
    // Linking can discover the same cross-file witness through equivalent summary paths. They
    // describe one vulnerability and must not consume separate ordinals/fingerprints.
    findings.dedup();
    // One tainted source expression can reach the same sink location through more than one entry
    // path — e.g. a DOM handler invoked both at module load and again from a `popstate`/navigation
    // handler, each carrying `location.href` into the same `innerHTML =`. These witnesses describe
    // one vulnerability at one sink; keep only the most direct one (the shortest trace) so a single
    // finding and fingerprint represent it rather than one per entry path. The sink position is part
    // of the collapse key, so genuinely distinct sinks that merely share a source expression keep
    // their separate findings and ordinals.
    fn collapse_key(
        f: &Finding,
    ) -> (
        jss_core::VulnClass,
        &str,
        &str,
        &str,
        &str,
        &str,
        Option<&str>,
        u32,
        u32,
    ) {
        (
            f.class,
            &f.file,
            &f.function,
            &f.sink.api,
            &f.source.expr,
            f.source.kind,
            f.sink.file.as_deref(),
            f.sink.line,
            f.sink.col,
        )
    }
    // Equal collapse keys are contiguous: the sort above orders by identity (which includes the
    // source expression) and then by sink position, the leading components of the key.
    let mut collapsed: Vec<Finding> = Vec::with_capacity(findings.len());
    for finding in findings.drain(..) {
        if let Some(last) = collapsed.last_mut()
            && collapse_key(last) == collapse_key(&finding)
        {
            if finding.trace.len() < last.trace.len() {
                *last = finding;
            }
            continue;
        }
        collapsed.push(finding);
    }
    *findings = collapsed;
    let mut previous: Option<String> = None;
    let mut ordinal = 0u32;
    for finding in findings.iter_mut() {
        let base = format!(
            "{}|{}|{}|{}|{}",
            finding.class.name(),
            finding.file,
            finding.function,
            finding.sink.api,
            finding.source.expr
        );
        ordinal = if previous.as_deref() == Some(base.as_str()) {
            ordinal + 1
        } else {
            0
        };
        finding.key = format!("{base}|{ordinal}");
        finding.fingerprint = jss_core::finding::fingerprint(&finding.key);
        previous = Some(base);
    }
    findings.sort_by(|a, b| {
        (
            a.severity,
            a.class,
            &a.file,
            a.sink.line,
            a.sink.col,
            &a.source.expr,
        )
            .cmp(&(
                b.severity,
                b.class,
                &b.file,
                b.sink.line,
                b.sink.col,
                &b.source.expr,
            ))
            .then_with(|| a.key.cmp(&b.key))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use jss_core::{Auth, Severity};

    fn finding() -> Finding {
        Finding {
            file: "route.js".to_owned(),
            sink: SinkLoc {
                file: Some("db.js".to_owned()),
                api: "db.query".to_owned(),
                arg: "sql".to_owned(),
                line: 20,
                col: 3,
            },
            class: VulnClass::SqlInjection,
            severity: Severity::High,
            confidence: "heuristic",
            auth: Auth::NoneDetected,
            function: "handler".to_owned(),
            entry: Some("POST /run".to_owned()),
            entry_at: None,
            source: SourceLoc {
                kind: "http",
                expr: "req.body".to_owned(),
                line: 4,
                col: 15,
                inputs: Vec::new(),
            },
            stored_by: None,
            trace: vec![TraceStep {
                file: Some("db.js".to_owned()),
                line: 18,
                col: 9,
                note: "interpolated into a template".to_owned(),
            }],
            key: String::new(),
            fingerprint: String::new(),
        }
    }

    #[test]
    fn exact_duplicate_witnesses_share_one_finding() {
        let item = finding();
        let mut findings = vec![item.clone(), item];

        finalize(&mut findings);

        assert_eq!(findings.len(), 1);
        assert!(findings[0].key.ends_with("|0"));
        assert_eq!(findings[0].fingerprint.len(), 16);
    }

    #[test]
    fn same_source_into_one_sink_via_two_paths_collapses_to_shortest() {
        // One DOM source expression reaches the same sink location through two entry paths: a
        // direct module-load call (short trace) and a longer popstate -> navigate chain. They are
        // one vulnerability at one sink; the most direct witness survives.
        let mut direct = finding();
        direct.class = VulnClass::Xss;
        direct.source = SourceLoc {
            kind: "dom",
            expr: "location.href".to_owned(),
            line: 193,
            col: 19,
            inputs: Vec::new(),
        };
        direct.sink = SinkLoc {
            file: Some("router.js".to_owned()),
            api: ".innerHTML =".to_owned(),
            arg: "el.innerHTML".to_owned(),
            line: 79,
            col: 7,
        };
        direct.function = "<module>".to_owned();
        direct.trace = vec![TraceStep {
            file: Some("router.js".to_owned()),
            line: 51,
            col: 9,
            note: "read by .get()".to_owned(),
        }];

        let mut indirect = direct.clone();
        indirect.source.line = 188;
        indirect.source.col = 14;
        indirect.trace = vec![
            TraceStep {
                file: Some("router.js".to_owned()),
                line: 114,
                col: 21,
                note: "assigned to `href`".to_owned(),
            },
            TraceStep {
                file: Some("router.js".to_owned()),
                line: 144,
                col: 7,
                note: "passed to `updateActiveNav()`".to_owned(),
            },
            TraceStep {
                file: Some("router.js".to_owned()),
                line: 51,
                col: 9,
                note: "read by .get()".to_owned(),
            },
        ];

        let mut findings = vec![indirect, direct];
        finalize(&mut findings);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].source.line, 193);
        assert_eq!(findings[0].trace.len(), 1);
        assert!(findings[0].key.ends_with("|0"));
    }

    #[test]
    fn distinct_sink_witnesses_keep_distinct_ordinals() {
        let first = finding();
        let mut second = first.clone();
        second.sink.line = 21;
        let mut findings = vec![second, first];

        finalize(&mut findings);

        assert_eq!(findings.len(), 2);
        assert_ne!(findings[0].fingerprint, findings[1].fingerprint);
    }
}
