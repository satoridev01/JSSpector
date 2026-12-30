//! Components of the browser with a template of their own (Angular): whether a template shows what
//! their class trusts, and at which address of the app the browser shows the component.
//!
//! The class and its template are two files, often with a third one between them (a pipe), and the
//! address stands in a fourth. So the walk of a class only keeps what may matter here (see
//! [`Views`]), and it is put together once all files are walked.

use std::collections::BTreeSet;
use std::path::{Component as PathPart, Path, PathBuf};

use jss_core::{Auth, Finding, Severity, SinkLoc, VulnClass};
use oxc_span::Span;

use crate::scan::ScanReport;
use crate::taint::models::{ComponentSpec, has, model};
use crate::taint::{Landed, RawFinding, ScanResult};

/// Deepest nesting of components, and of tables of the router, that is followed.
const MAX_NESTING: usize = 4;

/// A class with a template, or a pipe: a function that templates call by its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub class: String,
    pub pipe: bool,
    /// The element that stands for the component, or the name of the pipe.
    pub name: Option<String>,
    pub template: Option<String>,
    pub template_url: Option<String>,
}

/// A row in a table of the router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// The path from the top of the table, without a slash in front: `orders/:id`.
    pub path: String,
    pub component: Option<String>,
    /// The file that is loaded for it: the component's, or the one with a further `table`.
    pub file: Option<String>,
    pub table: bool,
    /// What it asks before it opens (`canActivate`).
    pub guards: Vec<String>,
}

/// What a class holds under a name.
type Held = (String, String);

/// What the walk of a file keeps for its templates.
#[derive(Debug, Clone, Default)]
pub struct Views {
    components: Vec<Component>,
    pages: Vec<Page>,
    /// The router keeps the path behind a `#`.
    hash: bool,
    /// Values that a class trusts, and where it holds them: findings once a template shows them.
    trusted: Vec<(Finding, Vec<Held>)>,
    /// Values of the address as they are, for a pipe or a method that trusts them in a template:
    /// the finding without its sink, and whether the value is the start of its text.
    plain: Vec<(Held, Finding, bool)>,
}

impl Views {
    /// Takes what is for the templates out of the `result` of a file, whose text is `text`.
    pub(crate) fn of(
        result: &mut ScanResult,
        text: &str,
        located: impl Fn(&RawFinding) -> Finding,
    ) -> Self {
        let Some(spec) = &model().components else {
            return Self::default();
        };
        let (trusting, findings) = std::mem::take(&mut result.findings)
            .into_iter()
            .partition(|raw| trusts(spec, &raw.api).is_some());
        result.findings = findings;
        let trusting: Vec<RawFinding> = trusting;
        let components = std::mem::take(&mut result.facts.components);
        let landed: Vec<Landed> = std::mem::take(&mut result.landed)
            .into_iter()
            .filter(|it| components.iter().any(|c| !c.pipe && c.class == it.class))
            .collect();
        let held = |it: &Landed| (it.class.clone(), it.name.clone());
        let trusted = trusting
            .iter()
            .map(|raw| {
                let holds = landed.iter().filter(|it| it.came_through(raw)).map(held);
                (located(raw), holds.collect())
            })
            .collect();
        let plain = landed
            .iter()
            .map(|it| {
                let raw = RawFinding {
                    class: VulnClass::Xss,
                    severity: Severity::High,
                    api: String::new(),
                    arg: Span::new(0, 0),
                    call: Span::new(0, 0),
                    function: it.class.clone(),
                    origin: it.origin.clone(),
                    ext: None,
                    auth: Auth::NoneDetected,
                    start: false,
                };
                (held(it), located(&raw), it.origin.prefix)
            })
            .collect();
        Self {
            components,
            pages: std::mem::take(&mut result.facts.pages),
            hash: spec.hash_marks.iter().any(|mark| text.contains(mark)),
            trusted,
            plain,
        }
    }
}

/// What a method trusts a value as: markup, or an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum As {
    Html,
    Url,
}

/// Whether the call only marks its argument as trusted, and gives it back.
pub(crate) fn hands_back(api: &str) -> bool {
    let spec = model().components.as_ref();
    spec.is_some_and(|spec| trusts(spec, api).is_some())
}

fn trusts(spec: &ComponentSpec, api: &str) -> Option<As> {
    let method = api.rsplit('.').next().unwrap_or(api);
    if has(&spec.trusts_html, method) {
        Some(As::Html)
    } else {
        has(&spec.trusts_url, method).then_some(As::Url)
    }
}

/// Puts the findings of trusted values that a template shows back into the `reports`.
pub(crate) fn settle(root: &Path, reports: &mut [ScanReport]) {
    let Some(spec) = &model().components else {
        return;
    };
    let of_interest =
        |report: &ScanReport| !report.views.trusted.is_empty() || !report.views.plain.is_empty();
    if !reports.iter().any(of_interest) {
        return;
    }
    let project = Project::of(root, reports, spec);
    let mut shown: Vec<Vec<Finding>> = Vec::with_capacity(reports.len());
    for (at, report) in reports.iter().enumerate() {
        let mut findings = Vec::new();
        for (finding, held) in &report.views.trusted {
            let Some(kind) = trusts(spec, &finding.sink.api) else {
                continue;
            };
            if held.iter().any(|held| project.shows(at, held, kind)) {
                findings.push(finding.clone());
            }
        }
        for (held, finding, start) in &report.views.plain {
            findings.extend(project.trusted_by_a_template(at, held, finding, *start));
        }
        shown.push(findings);
    }
    for (report, findings) in reports.iter_mut().zip(shown) {
        report.findings.extend(findings);
    }
}

/// Names the page of each finding that the address of a component's page reaches: `PAGE /#/search`.
pub(crate) fn name_pages(root: &Path, reports: &mut [ScanReport]) {
    let Some(spec) = &model().components else {
        return;
    };
    let on_a_page = |finding: &Finding| {
        has(&model().page_kinds, finding.source.kind)
            && finding.entry.as_deref() == Some(&format!("PAGE {}", finding.file))
    };
    let wanted = |report: &ScanReport| {
        !report.views.components.is_empty() && report.findings.iter().any(on_a_page)
    };
    if !reports.iter().any(wanted) || reports.iter().all(|r| r.views.pages.is_empty()) {
        return;
    }
    let project = Project::of(root, reports, spec);
    let mut named = Vec::new();
    for (at, report) in reports.iter().enumerate() {
        let classes: Vec<&Component> = report.views.components.iter().collect();
        for (index, finding) in report.findings.iter().enumerate() {
            let own = finding.function.split('.').next();
            let class = match classes.as_slice() {
                [only] => Some(*only),
                all => all.iter().copied().find(|c| Some(c.class.as_str()) == own),
            };
            if on_a_page(finding)
                && let Some(class) = class
                && let Some((path, auth)) = project.address(at, &class.class, 0)
            {
                named.push((at, index, path, auth));
            }
        }
    }
    drop(project);
    for (at, index, path, auth) in named {
        if let Some(finding) = reports
            .get_mut(at)
            .and_then(|report| report.findings.get_mut(index))
        {
            finding.entry = Some(format!("PAGE {path}"));
            crate::routes::raise_auth(finding, auth);
        }
    }
}

/// An attribute of a template that takes the value of an expression.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Binding {
    tag: String,
    /// The property, without what says that it is bound: `innerHTML` for `[innerHTML]`.
    name: String,
    value: String,
}

/// A template, as far as values are concerned.
#[derive(Debug, Default)]
struct Template {
    tags: BTreeSet<String>,
    bindings: Vec<Binding>,
    /// Names that the template itself gives to a value: `@for (row of rows)`.
    aliases: Vec<(String, String)>,
}

struct Project<'a> {
    spec: &'a ComponentSpec,
    reports: &'a [ScanReport],
    /// Of each report: the package that its file belongs to.
    packages: Vec<PathBuf>,
    /// Of each component: its report, itself, and its template.
    components: Vec<(usize, &'a Component, Template)>,
}

impl<'a> Project<'a> {
    fn of(root: &Path, reports: &'a [ScanReport], spec: &'a ComponentSpec) -> Self {
        let packages = reports.iter().map(|r| package_of(root, &r.rel_path));
        let of_report = |(at, report): (usize, &'a ScanReport)| {
            report.views.components.iter().map(move |component| {
                let text = match (&component.template, &component.template_url) {
                    (Some(text), _) => Some(text.clone()),
                    (None, Some(url)) => read_beside(root, &report.rel_path, url),
                    (None, None) => None,
                };
                (at, component, read_template(&text.unwrap_or_default()))
            })
        };
        Self {
            spec,
            reports,
            packages: packages.collect(),
            components: reports.iter().enumerate().flat_map(of_report).collect(),
        }
    }

    /// The components of the package that the report `at` is of.
    fn beside(&self, at: usize) -> impl Iterator<Item = &(usize, &'a Component, Template)> {
        let own = self.packages.get(at);
        self.components
            .iter()
            .filter(move |(other, ..)| self.packages.get(*other) == own)
    }

    fn template(&self, at: usize, class: &str) -> Option<&Template> {
        self.components
            .iter()
            .find(|(report, component, _)| *report == at && component.class == class)
            .map(|(_, _, template)| template)
    }

    /// Whether the binding runs a value that is trusted as `kind`.
    fn runs(&self, binding: &Binding, kind: As) -> bool {
        match kind {
            As::Html => {
                let mut names = self.spec.html_bindings.iter();
                names.any(|name| name.eq_ignore_ascii_case(&binding.name))
            }
            As::Url => model().url_attribute(&binding.tag, &binding.name).is_some(),
        }
    }

    /// Whether the template of the class shows what it holds, trusted as `kind`.
    fn shows(&self, at: usize, (class, name): &Held, kind: As) -> bool {
        self.template(at, class)
            .is_some_and(|template| self.shown_by(at, template, name, kind, 0))
    }

    fn shown_by(&self, at: usize, template: &Template, name: &str, kind: As, depth: usize) -> bool {
        template.bindings.iter().any(|binding| {
            template.takes(&binding.value, name)
                && (self.runs(binding, kind)
                    // `<app-card [body]="html">`: the template of that component has it now.
                    || depth < MAX_NESTING
                        && self.beside(at).any(|(other, component, inner)| {
                            component.name.as_deref() == Some(&binding.tag)
                                && self.shown_by(*other, inner, &binding.name, kind, depth + 1)
                        }))
        })
    }

    /// The findings of a value that the template itself has trusted: `[innerHTML]="q | safeHtml"`,
    /// `[innerHTML]="trusted(q)"`. `finding` has all but the sink.
    fn trusted_by_a_template(
        &self,
        at: usize,
        (class, name): &Held,
        finding: &Finding,
        start: bool,
    ) -> Vec<Finding> {
        let Some(template) = self.template(at, class) else {
            return Vec::new();
        };
        let mut out: Vec<Finding> = Vec::new();
        for binding in &template.bindings {
            let mut calls = Vec::new();
            for (file, component, _) in self.beside(at).filter(|(_, c, _)| c.pipe) {
                if let Some((value, _)) = component
                    .name
                    .as_deref()
                    .and_then(|pipe| piped(&binding.value, pipe))
                {
                    calls.push((*file, format!("{}.transform", component.class), value));
                }
            }
            if let Some((method, given)) = binding.value.split_once('(') {
                let method = method.trim().trim_start_matches("this.");
                calls.push((at, format!("{class}.{method}"), given));
            }
            for (file, function, value) in calls {
                let known = self.reports.get(file);
                let known = known.and_then(|report| report.summaries.get(&function));
                for summary in known.into_iter().flatten().filter(|s| s.param == 0) {
                    let Some(kind) = trusts(self.spec, &summary.api) else {
                        continue;
                    };
                    let (true, true, true, Some(ext)) = (
                        self.runs(binding, kind),
                        kind == As::Html || start,
                        template.takes(value, name),
                        &summary.ext,
                    ) else {
                        continue;
                    };
                    let mut finding = finding.clone();
                    finding.severity = summary.severity;
                    finding.sink = SinkLoc {
                        file: (ext.file != finding.file).then(|| ext.file.clone()),
                        api: summary.api.clone(),
                        arg: ext.arg.clone(),
                        line: ext.line,
                        col: ext.col,
                    };
                    finding.trace.extend(ext.steps.iter().cloned());
                    let same = |known: &Finding| {
                        (&known.sink, &known.source) == (&finding.sink, &finding.source)
                    };
                    if !out.iter().any(same) {
                        out.push(finding);
                    }
                }
            }
        }
        out
    }

    /// The address at which the browser shows the component, and the login that it asks for.
    fn address(&self, at: usize, class: &str, depth: usize) -> Option<(String, Auth)> {
        let file = &self.reports.get(at)?.rel_path;
        let own = |report: &usize| self.packages.get(*report) == self.packages.get(at);
        let beside = || (0..self.reports.len()).filter(own);
        let of_the_component = |page: &Page| match (&page.component, &page.file) {
            (_, _) if page.table => false,
            (Some(name), None) => name == class,
            (Some(name), Some(loaded)) => name == class && loaded == file,
            (None, Some(loaded)) => loaded == file,
            (None, None) => false,
        };
        let mut found: Vec<(usize, String, Auth)> = Vec::new();
        for table in beside() {
            let pages = self.reports.get(table).map(|r| r.views.pages.as_slice());
            for page in pages
                .unwrap_or_default()
                .iter()
                .filter(|p| of_the_component(p))
            {
                for (above, auth) in self.above(table, 0) {
                    let path = format!("{above}/{}", page.path);
                    // A name to fill in is less certain, and `**` is what nothing else has.
                    let open = path.matches(':').count() + 10 * path.matches('*').count();
                    found.push((open, path, auth.max(asked(&page.guards))));
                }
            }
        }
        // The first of the best ones, as the router has it.
        let best = found.iter().map(|(open, ..)| *open).min();
        if let Some((_, path, auth)) = found.into_iter().find(|(open, ..)| Some(*open) == best) {
            let hash = beside().any(|r| self.reports.get(r).is_some_and(|r| r.views.hash));
            let path = path
                .split('/')
                .filter(|part| !part.is_empty() && *part != "**")
                .map(|part| match part.strip_prefix(':') {
                    Some(name) => format!("/{{{name}}}"),
                    None => format!("/{part}"),
                })
                .collect::<String>();
            let path = if path.is_empty() { "/" } else { &path };
            return Some((format!("{}{path}", if hash { "/#" } else { "" }), auth));
        }
        // Shown by another component: at its address.
        let component = self
            .components
            .iter()
            .find(|(r, c, _)| *r == at && c.class == class)?;
        let element = component.1.name.as_deref()?;
        if depth >= MAX_NESTING {
            return None;
        }
        self.beside(at)
            .filter(|(_, _, template)| template.tags.contains(element))
            .find_map(|(other, outer, _)| self.address(*other, &outer.class, depth + 1))
    }

    /// The paths under which the table in the report `at` hangs, each with the login of the way there.
    fn above(&self, at: usize, depth: usize) -> Vec<(String, Auth)> {
        let mut out = Vec::new();
        let file = self.reports.get(at).map(|r| r.rel_path.as_str());
        for (other, report) in self.reports.iter().enumerate() {
            for page in report.views.pages.iter().filter(|page| page.table) {
                let Some(loaded) = &page.file else { continue };
                // The file that is loaded has the table, or imports the one that has it.
                let imports = || {
                    let loaded = self.reports.iter().find(|r| r.rel_path == *loaded);
                    loaded.is_some_and(|loaded| {
                        let mut imports = loaded.module.imports.iter();
                        imports.any(|import| import.resolved.as_deref() == file)
                    })
                };
                if other == at
                    || depth >= MAX_NESTING
                    || Some(loaded.as_str()) != file && !imports()
                {
                    continue;
                }
                for (above, auth) in self.above(other, depth + 1) {
                    let path = format!("{above}/{}", page.path);
                    out.push((path, auth.max(asked(&page.guards))));
                }
            }
        }
        if out.is_empty() {
            out.push((String::new(), Auth::NoneDetected));
        }
        out
    }
}

/// The login that the guards of a page ask for, by their names.
fn asked(guards: &[String]) -> Auth {
    let known = guards.iter().filter_map(|guard| model().auth_of(guard));
    known.max().unwrap_or_default()
}

/// The folder of the nearest `package.json` above `file`.
fn package_of(root: &Path, file: &str) -> PathBuf {
    let above = Path::new(file).ancestors().skip(1);
    above
        .into_iter()
        .find(|folder| root.join(folder).join("package.json").is_file())
        .unwrap_or(Path::new(""))
        .to_path_buf()
}

/// The text of the file that `url` names from `file`, inside of the project.
fn read_beside(root: &Path, file: &str, url: &str) -> Option<String> {
    let mut path = Path::new(file).parent()?.to_path_buf();
    for part in Path::new(url.trim_start_matches('/')).components() {
        match part {
            PathPart::Normal(name) => path.push(name),
            PathPart::ParentDir if path.pop() => {}
            PathPart::CurDir => {}
            _ => return None,
        }
    }
    let path = root.join(path);
    let small = std::fs::metadata(&path).is_ok_and(|it| it.len() < 2 << 20);
    small.then(|| std::fs::read_to_string(path).ok())?
}

impl Template {
    /// Whether the expression takes the value that the class holds as `name`.
    fn takes(&self, expression: &str, name: &str) -> bool {
        self.takes_within(expression, name, MAX_NESTING)
    }

    fn takes_within(&self, expression: &str, name: &str, depth: usize) -> bool {
        mentions(expression, name)
            || depth > 0
                && self.aliases.iter().any(|(alias, of)| {
                    alias != name
                        && mentions(expression, alias)
                        && self.takes_within(of, name, depth - 1)
                })
    }
}

fn is_name(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '$')
}

/// Whether `expression` reads `name` itself: not a member so called, nor a word in a text.
fn mentions(expression: &str, name: &str) -> bool {
    expression.match_indices(name).any(|(at, _)| {
        let before = expression.get(..at).unwrap_or_default();
        let after = expression.get(at + name.len()..).unwrap_or_default();
        let member = before.ends_with('.') && !before.ends_with("this.");
        let in_a_text = |quote: char| before.matches(quote).count() % 2 == 1;
        !(member
            || before.ends_with(is_name)
            || after.starts_with(is_name)
            || in_a_text('\'')
            || in_a_text('"'))
    })
}

/// What `expression` gives to the pipe `name`, and what stands behind it.
fn piped<'e>(expression: &'e str, name: &str) -> Option<(&'e str, &'e str)> {
    expression.match_indices('|').find_map(|(at, _)| {
        let rest = expression.get(at + 1..)?.trim_start().strip_prefix(name)?;
        (!rest.starts_with(is_name)).then_some((expression.get(..at)?, rest))
    })
}

fn read_template(text: &str) -> Template {
    let mut template = Template::default();
    let mut alias = |name: &str, of: &str| {
        if !name.is_empty() && name.chars().all(is_name) {
            template.aliases.push((name.to_owned(), of.to_owned()));
        }
    };
    // `@for (row of rows; track row.id)`, `@if (found; as it)`, `@let html = found.html;`
    for (at, _) in text.match_indices('@') {
        let rest = text.get(at + 1..).unwrap_or_default();
        if let Some(rest) = rest.strip_prefix("let ") {
            if let Some((name, value)) = rest.split_once('=') {
                alias(name.trim(), value.split(';').next().unwrap_or_default());
            }
        } else if let Some(rest) = rest.strip_prefix("for") {
            let head = rest.trim_start().strip_prefix('(').unwrap_or_default();
            let head = head.split([';', '{']).next().unwrap_or_default();
            if let Some((name, of)) = head.split_once(" of ") {
                alias(name.trim(), of);
            }
        } else if let Some(rest) = rest.strip_prefix("if") {
            let head = rest.trim_start().strip_prefix('(').unwrap_or_default();
            let head = head.split('{').next().unwrap_or_default();
            if let Some((value, name)) = head.rsplit_once(" as ") {
                alias(name.trim().trim_end_matches(')').trim(), value);
            }
        }
    }
    for (tag, name, value) in attributes(text) {
        template.tags.insert(tag.clone());
        if name == "*ngFor" {
            // `*ngFor="let row of rows; let i = index"`
            let head = value.split(';').next().unwrap_or_default();
            if let Some((row, of)) = head.split_once(" of ") {
                let row = row.trim().trim_start_matches("let ").trim();
                template.aliases.push((row.to_owned(), of.to_owned()));
            }
            continue;
        }
        if name == "*ngIf" {
            if let Some((of, name)) = value.split_once(" as ") {
                let name = name.split([';', ' ']).find(|part| !part.is_empty());
                let name = name.unwrap_or_default().to_owned();
                template.aliases.push((name, of.to_owned()));
            }
            continue;
        }
        let bound = name
            .strip_prefix('[')
            .and_then(|name| name.trim_start_matches('(').split([']', ')']).next())
            .or_else(|| name.strip_prefix("bind-"))
            .map(|name| (name, value.as_str()))
            // `href="{{ url }}"`
            .or_else(|| {
                let (_, inner) = value.split_once("{{")?;
                Some((name.as_str(), inner.split("}}").next().unwrap_or(inner)))
            });
        if let Some((name, value)) = bound {
            template.bindings.push(Binding {
                tag,
                name: name.trim_start_matches("attr.").to_owned(),
                value: value.to_owned(),
            });
        }
    }
    template
}

/// Every attribute of the markup, with its element, and each element once without any.
fn attributes(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some((_, tag)) = rest.split_once('<') {
        if let Some(comment) = tag.strip_prefix("!--") {
            rest = comment.split_once("-->").map_or("", |(_, after)| after);
            continue;
        }
        let end = tag.find(|c: char| !(is_name(c) || matches!(c, '-' | ':')));
        let (name, mut inside) = tag.split_at(end.unwrap_or(tag.len()));
        rest = inside;
        if name.is_empty() {
            continue;
        }
        out.push((name.to_owned(), String::new(), String::new()));
        loop {
            inside = inside.trim_start_matches(|c: char| c.is_whitespace() || c == '/');
            if inside.is_empty() || inside.starts_with('>') {
                break;
            }
            let end = inside
                .find(|c: char| c.is_whitespace() || matches!(c, '=' | '>'))
                .unwrap_or(inside.len());
            // A quote or an equals sign alone: no attribute, and nothing to stop at either.
            let (attribute, after) =
                inside.split_at(end.max(inside.chars().next().map_or(1, char::len_utf8)));
            let Some(value) = after.trim_start().strip_prefix('=').map(str::trim_start) else {
                inside = after;
                continue;
            };
            let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''));
            let (value, after) = match quote {
                Some(quote) => {
                    let value = value.get(1..).unwrap_or_default();
                    value.split_once(quote).unwrap_or((value, ""))
                }
                None => value.split_at(
                    value
                        .find(|c: char| c.is_whitespace() || c == '>')
                        .unwrap_or(value.len()),
                ),
            };
            out.push((name.to_owned(), attribute.to_owned(), value.to_owned()));
            inside = after;
        }
        rest = inside;
    }
    out
}

#[cfg(test)]
mod tests {
    const HEAD: &str = "import { Component, Pipe } from '@angular/core';\n\
        import { ActivatedRoute } from '@angular/router';\n\
        import { DomSanitizer } from '@angular/platform-browser';\n";

    /// Each finding of a project with these files: what names its sink, where that is, and its page.
    fn found(files: &[(&str, &str)]) -> Vec<(String, String, String)> {
        let dir = tempfile::tempdir().unwrap();
        let manifest = ("package.json", r#"{"name":"web","version":"1.0.0"}"#);
        for (name, text) in files.iter().chain([&manifest]) {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let found = jss_core::discover(dir.path(), &jss_core::DiscoverOptions::default()).unwrap();
        let pool = crate::ParsePool::new(None).unwrap();
        let mut reports = pool.scan(&found.files, jss_core::ClassSet::ALL);
        crate::attach_entries(&found.root, &mut reports);
        let findings = reports.into_iter().flat_map(|report| report.findings);
        let mut out: Vec<_> = findings
            .map(|finding| {
                let place = finding.sink.file.unwrap_or(finding.file);
                let api = finding.sink.api.rsplit('.').next().unwrap().to_owned();
                (api, place, finding.entry.unwrap_or_default())
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// A component with this `body` and this template, and nothing else.
    fn shown_by(body: &str, template: &str) -> usize {
        let text = format!(
            "{HEAD}@Component({{ selector: 'app-a', template: `{template}` }})\n\
             export class A {{\n\
               html: any; url: any; rows: any[] = []; found: any = {{}};\n\
               constructor(private route: ActivatedRoute, private sanitizer: DomSanitizer) {{}}\n\
               {body}\n}}\n"
        );
        found(&[("src/a.component.ts", &text)]).len()
    }

    #[test]
    fn a_trusted_value_of_the_address_is_found_where_the_template_binds_it() {
        const SHOWN: &str = "<p [innerHTML]=\"html\"></p>";
        for body in [
            "ngOnInit() { this.html = this.sanitizer.bypassSecurityTrustHtml(this.route.snapshot.queryParams.q); }",
            "ngOnInit() { let q: string = this.route.snapshot.queryParams['q']; if (q) { q = q.trim(); this.html = this.sanitizer.bypassSecurityTrustHtml(q); } else { this.html = undefined; } }",
            "ngOnInit() { const q = this.route.snapshot.queryParamMap.get('q'); this.html = this.sanitizer.bypassSecurityTrustHtml(`<b>${q}</b>`); }",
            "ngOnInit() { this.html = this.sanitizer.bypassSecurityTrustHtml(this.route.snapshot.params.id); }",
            "ngOnInit() { this.html = this.sanitizer.bypassSecurityTrustHtml(this.route.snapshot.fragment); }",
            "ngOnInit() { this.route.queryParams.subscribe((p) => { this.html = this.sanitizer.bypassSecurityTrustHtml(p.q); }); }",
            "ngOnInit() { this.route.queryParams.subscribe({ next: (p) => { this.html = this.sanitizer.bypassSecurityTrustHtml(p['q']); } }); }",
            "ngOnInit() { this.route.queryParamMap.pipe(takeUntil(this.gone), map((p) => p.get('q'))).subscribe((q) => { this.html = this.sanitizer.bypassSecurityTrustHtml(q); }); }",
            "ngOnInit() { this.html = this.sanitizer.bypassSecurityTrustHtml(decodeURIComponent(window.location.search)); }",
            "ngOnInit() { this.html = this.trusted(this.route.snapshot.queryParams.q); } trusted(v: string) { return this.sanitizer.bypassSecurityTrustHtml(v); }",
            "q = this.route.snapshot.queryParams.q; ngOnInit() { this.html = this.sanitizer.bypassSecurityTrustHtml(this.q); }",
            "ngOnInit() { this.html.set(this.sanitizer.bypassSecurityTrustHtml(this.route.snapshot.queryParams.q)); }",
        ] {
            assert_eq!(shown_by(body, SHOWN), 1, "{body}");
        }
        let body = "ngOnInit() { this.html = this.sanitizer.bypassSecurityTrustHtml(this.route.snapshot.queryParams.q); }";
        for template in [
            "<p [innerHTML]=\"html\"></p>",
            "<p [innerHtml]='html'>a</p>",
            "<iframe [srcdoc]=\"html\"></iframe>",
            "<!-- <b> --><p class=a (click)=\"go(1 > 2)\" bind-innerHTML=\"html\"></p>",
            "@if (html; as it) { <p [innerHTML]=\"it\"></p> }",
        ] {
            assert_eq!(shown_by(body, template), 1, "{template}");
        }
        for template in [
            "<p>{{ html }}</p>",
            "<p [title]=\"html\"></p>",
            "<p [innerHTML]=\"other.html\"></p>",
            "<p [innerHTML]=\"'html'\"></p>",
            "<p [innerHTML]=\"htmlOfMine\"></p>",
            "<!-- <p [innerHTML]=\"html\"></p> -->",
        ] {
            assert_eq!(shown_by(body, template), 0, "{template}");
        }
        let rows = "ngOnInit() { this.rows.push({ text: this.sanitizer.bypassSecurityTrustHtml(this.route.snapshot.queryParams.q) }); }";
        for template in [
            "<li *ngFor=\"let row of rows; let i = index\" [innerHTML]=\"row.text\"></li>",
            "@for (row of rows; track row.text) { <li [innerHTML]=\"row.text\"></li> }",
        ] {
            assert_eq!(shown_by(rows, template), 1, "{template}");
        }
        let part = "ngOnInit() { this.found.html = this.sanitizer.bypassSecurityTrustHtml(this.route.snapshot.queryParams.q); }";
        assert_eq!(shown_by(part, "<p [innerHTML]=\"found.html\"></p>"), 1);
        let getter = "get safe() { return this.sanitizer.bypassSecurityTrustHtml(this.route.snapshot.queryParams.q); }";
        assert_eq!(shown_by(getter, "<p [innerHTML]=\"safe\"></p>"), 1);
    }

    #[test]
    fn a_value_that_angular_or_the_code_has_cleaned_is_no_finding() {
        const SHOWN: &str = "<p [innerHTML]=\"html\"></p>";
        for body in [
            // Angular itself cleans what nobody trusts.
            "ngOnInit() { this.html = this.route.snapshot.queryParams.q; }",
            "ngOnInit() { this.html = this.sanitizer.sanitize(SecurityContext.HTML, this.route.snapshot.queryParams.q); }",
            "ngOnInit() { this.html = this.sanitizer.bypassSecurityTrustHtml(this.sanitizer.sanitize(SecurityContext.HTML, this.route.snapshot.queryParams.q)); }",
            "ngOnInit() { this.html = this.sanitizer.bypassSecurityTrustHtml(DOMPurify.sanitize(this.route.snapshot.queryParams.q)); }",
            "ngOnInit() { this.html = this.sanitizer.bypassSecurityTrustHtml(`<b>${Number(this.route.snapshot.queryParams.q)}</b>`); }",
            "ngOnInit() { this.html = this.sanitizer.bypassSecurityTrustHtml('<b>Hello</b>'); }",
            // What the app's own server stores is another matter.
            "ngOnInit() { this.http.get('/api/news').subscribe((news) => { this.html = this.sanitizer.bypassSecurityTrustHtml(news.text); }); }",
            "ngOnInit() { this.route.queryParams.pipe(map((p) => Number(p.q))).subscribe((q) => { this.html = this.sanitizer.bypassSecurityTrustHtml(q); }); }",
        ] {
            assert_eq!(shown_by(body, SHOWN), 0, "{body}");
        }
        // The same names in a file that is none of Angular's.
        let text = "export function show(el, route) { el.innerHTML = route.snapshot.params.id; }";
        assert_eq!(found(&[("src/a.js", text)]), []);
    }

    #[test]
    fn a_trusted_address_counts_where_the_browser_runs_it() {
        let whole = "ngOnInit() { this.url = this.sanitizer.bypassSecurityTrustResourceUrl(this.route.snapshot.queryParams.u); }";
        assert_eq!(shown_by(whole, "<iframe [src]=\"url\"></iframe>"), 1);
        assert_eq!(shown_by(whole, "<a [attr.href]=\"url\">go</a>"), 1);
        assert_eq!(shown_by(whole, "<a href=\"{{ url }}\">go</a>"), 1);
        assert_eq!(shown_by(whole, "<img [src]=\"url\">"), 0);
        let begun = "ngOnInit() { this.url = this.sanitizer.bypassSecurityTrustResourceUrl('https://player.example/' + this.route.snapshot.queryParams.u); }";
        assert_eq!(shown_by(begun, "<iframe [src]=\"url\"></iframe>"), 0);
    }

    #[test]
    fn a_pipe_that_trusts_what_it_is_given_is_the_sink_of_the_value_before_it() {
        let pipe = format!(
            "{HEAD}@Pipe({{ name: 'safeHtml' }})\nexport class SafeHtmlPipe {{\n\
               constructor(private sanitizer: DomSanitizer) {{}}\n\
               transform(v: string) {{ return this.sanitizer.bypassSecurityTrustHtml(v); }}\n}}\n"
        );
        let clean = pipe.replace("TrustHtml(v)", "TrustHtml(DOMPurify.sanitize(v))");
        let component = format!(
            "{HEAD}@Component({{ selector: 'app-news', templateUrl: './news.component.html' }})\n\
             export class NewsComponent {{\n  text: string; plain = 'a';\n\
               constructor(private route: ActivatedRoute) {{}}\n\
               ngOnInit() {{ this.text = this.route.snapshot.queryParams.text; }}\n}}\n"
        );
        let with = |pipe: &str, template: &str| {
            found(&[
                ("src/safe.pipe.ts", pipe),
                ("src/news.component.ts", &component),
                ("src/news.component.html", template),
            ])
        };
        let shown = "<p [innerHTML]=\"text | safeHtml\"></p>";
        assert_eq!(
            with(&pipe, shown),
            [(
                "bypassSecurityTrustHtml".to_owned(),
                "src/safe.pipe.ts".to_owned(),
                "PAGE src/news.component.ts".to_owned()
            )]
        );
        assert_eq!(with(&clean, shown), []);
        for template in [
            "<p [innerHTML]=\"plain | safeHtml\"></p>",
            "<p [innerHTML]=\"text | safeHtmlOfOthers\"></p>",
            "<p [title]=\"text | safeHtml\"></p>",
            "<p [innerHTML]=\"text\"></p>",
        ] {
            assert_eq!(with(&pipe, template), [], "{template}");
        }
        // A method in the place of the pipe.
        let own = "ngOnInit() { this.url = this.route.snapshot.queryParams.q; } safe(v: string) { return this.sanitizer.bypassSecurityTrustHtml(v); }";
        assert_eq!(shown_by(own, "<p [innerHTML]=\"safe(url)\"></p>"), 1);
        assert_eq!(shown_by(own, "<p [innerHTML]=\"safe(rows)\"></p>"), 0);
    }

    #[test]
    fn a_finding_has_the_address_at_which_the_router_shows_its_component() {
        let component = |selector: &str, class: &str, template: &str| {
            format!(
                "{HEAD}@Component({{ selector: '{selector}', template: `{template}` }})\n\
                 export class {class} {{\n  html: any;\n\
                   constructor(private route: ActivatedRoute, private sanitizer: DomSanitizer) {{}}\n\
                   ngOnInit() {{ this.html = this.sanitizer.bypassSecurityTrustHtml(this.route.snapshot.queryParams.q); }}\n}}\n"
            )
        };
        const SHOWN: &str = "<p [innerHTML]=\"html\"></p>";
        let search = component("app-search", "SearchComponent", SHOWN);
        let inner = component("app-inner", "InnerComponent", SHOWN);
        let outer = component("app-outer", "OuterComponent", "<app-inner></app-inner>");
        let lazy = component("app-lazy", "LazyComponent", SHOWN);
        let order = component("app-order", "OrderComponent", SHOWN);
        let shop = "import { RouterModule } from '@angular/router';\n\
            import { OrderComponent } from './order.component';\n\
            export const Shop = RouterModule.forChild([{ path: 'orders/:id', component: OrderComponent }]);\n";
        let pages = |options: &str| {
            let table = format!(
                "import {{ RouterModule, Routes }} from '@angular/router';\n\
                 const routes: Routes = [\n\
                   {{ path: '**', component: SearchComponent }},\n\
                   {{ path: 'search', component: SearchComponent }},\n\
                   {{ path: 'admin', canActivate: [AdminGuard], children: [{{ path: 'outer', component: OuterComponent }}] }},\n\
                   {{ path: 'lazy', loadComponent: () => import('./lazy.component').then((m) => m.LazyComponent) }},\n\
                   {{ path: 'shop', loadChildren: () => import('./shop.module').then((m) => m.ShopModule) }},\n\
                 ];\n\
                 export const Routing = RouterModule.forRoot(routes{options});\n"
            );
            let found = found(&[
                ("src/app.routing.ts", &table),
                ("src/shop.module.ts", shop),
                ("src/search.component.ts", &search),
                ("src/inner.component.ts", &inner),
                ("src/outer.component.ts", &outer),
                ("src/lazy.component.ts", &lazy),
                ("src/order.component.ts", &order),
            ]);
            found
                .into_iter()
                .map(|(_, file, page)| format!("{file} {page}"))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            pages(", { useHash: true }"),
            [
                "src/inner.component.ts PAGE /#/admin/outer",
                "src/lazy.component.ts PAGE /#/lazy",
                "src/order.component.ts PAGE /#/shop/orders/{id}",
                "src/search.component.ts PAGE /#/search",
            ]
        );
        assert_eq!(pages("")[3], "src/search.component.ts PAGE /search");
    }
}
