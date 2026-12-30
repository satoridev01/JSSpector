//! The packages of a project's own workspace: which of them an app needs, and how they are installed
//! and built from the folder that the lock file is in.
//!
//! An app in a workspace (`apps/api`) is first installed and built in its own folder, as a package
//! that stands alone. Many do not run like that: a tool that they start with is declared at the root
//! only, and a package beside them, whose `main` is `dist/index.js`, was never built.

use super::runtime::COREPACK;
use super::shell_quote;
use super::start_said::path_byte;
use super::{PackageManager, declared_bun_spec};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// One package of the project, by its manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Member {
    name: String,
    /// Relative to the repository's root, without a slash at an end; empty for the root itself.
    folder: String,
    /// The names of all that it depends on.
    needs: Vec<String>,
    /// The scripts that make what others load, in the order in which they are run.
    builds: Vec<String>,
}

/// All packages of the project.
#[derive(Debug, Default)]
pub(super) struct Members {
    list: Vec<Member>,
}

/// Scripts that write sources that the build then reads.
const GENERATES: [&str; 5] = [
    "generate",
    "codegen",
    "db:generate",
    "prisma:generate",
    "build:types",
];
/// The script that builds, the likeliest first.
const BUILDS: [&str; 5] = ["build", "compile", "build:lib", "build:server", "prepack"];

impl Members {
    pub(super) fn of(root: &Path) -> Self {
        let mut list = Vec::new();
        let mut pending = std::collections::VecDeque::from([(root.to_path_buf(), 0)]);
        while let Some((folder, depth)) = pending.pop_front().filter(|_| list.len() < 400) {
            if let Some(manifest) = manifest(&folder)
                && let Ok(own) = folder.strip_prefix(root)
            {
                list.extend(Member::of(&manifest, own));
            }
            let mut folders: Vec<PathBuf> = std::fs::read_dir(&folder)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                .map(|entry| entry.path())
                .filter(|path| {
                    let name = path.file_name().unwrap_or_default().to_string_lossy();
                    !name.starts_with('.') && !matches!(name.as_ref(), "node_modules" | "dist")
                })
                .collect();
            folders.sort();
            if depth < 5 {
                pending.extend(folders.into_iter().map(|folder| (folder, depth + 1)));
            }
        }
        Self { list }
    }

    fn named(&self, name: &str) -> Option<&Member> {
        self.list
            .iter()
            .find(|member| member.name == name && !name.is_empty())
    }

    /// The folder of the project's own package `name`.
    pub(super) fn folder(&self, name: &str) -> Option<&str> {
        self.named(name).map(|member| member.folder.as_str())
    }

    fn at(&self, folder: &str) -> Option<&Member> {
        self.list.iter().find(|member| member.folder == folder)
    }

    /// The packages of the project that the one in `folder` needs, each after those that it needs
    /// itself; without the one in `folder`.
    fn below(&self, folder: &str) -> Vec<&Member> {
        fn visit<'a>(
            members: &'a Members,
            member: &'a Member,
            seen: &mut Vec<&'a str>,
            order: &mut Vec<&'a Member>,
        ) {
            if seen.contains(&member.folder.as_str()) {
                return;
            }
            seen.push(&member.folder);
            for next in member.needs.iter().filter_map(|name| members.named(name)) {
                visit(members, next, seen, order);
            }
            order.push(member);
        }
        let mut order = Vec::new();
        if let Some(member) = self.at(folder) {
            visit(self, member, &mut Vec::new(), &mut order);
        }
        order.retain(|member| member.folder != folder && !member.folder.is_empty());
        order
    }

    /// The folders of the packages that need the one in `folder`, the nearest first.
    pub(super) fn above(&self, folder: &str) -> Vec<&str> {
        let Some(own) = self.at(folder).filter(|own| !own.name.is_empty()) else {
            return Vec::new();
        };
        let mut found: Vec<&str> = self
            .list
            .iter()
            .filter(|member| member.needs.contains(&own.name) && !member.folder.is_empty())
            .map(|member| member.folder.as_str())
            .collect();
        found.sort_by_key(|folder| (folder.matches('/').count(), folder.len()));
        found
    }
}

impl Member {
    fn of(manifest: &Value, folder: &Path) -> Option<Self> {
        let folder = folder.to_str()?.replace('\\', "/");
        // Both become words of a line of a Dockerfile: one that is not plain is not used at all.
        let plain = |text: &str| {
            text.bytes()
                .all(|byte| path_byte(byte) || matches!(byte, b'~' | b'[' | b']' | b'(' | b')'))
        };
        if !plain(&folder) {
            return None;
        }
        let text = |key: &str| manifest.get(key).and_then(Value::as_str);
        let needs = [
            "dependencies",
            "devDependencies",
            "peerDependencies",
            "optionalDependencies",
        ]
        .iter()
        .filter_map(|section| manifest.get(section)?.as_object())
        .flat_map(|section| section.keys().cloned())
        .collect();
        let script = |name: &&&str| {
            manifest
                .get("scripts")
                .and_then(|scripts| scripts.get(**name))
                .and_then(Value::as_str)
                .is_some_and(|script| !script.trim().is_empty())
        };
        let builds = GENERATES
            .iter()
            .filter(script)
            .chain(BUILDS.iter().find(script))
            .map(|name| (*name).to_owned())
            .collect();
        Some(Self {
            name: text("name")
                .filter(|name| plain(name))
                .unwrap_or_default()
                .to_owned(),
            folder,
            needs,
            builds,
        })
    }
}

const LOCKS: [&str; 6] = [
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
];

/// Whether the workspace in `folder` lists the package in `name`, by the patterns of its manifest or of
/// pnpm's own file.
fn lists(folder: &Path, name: &str) -> bool {
    let texts = |list: &Value| -> Vec<String> {
        let list = list.as_array().or_else(|| list.get("packages")?.as_array());
        let texts = list.into_iter().flatten().filter_map(Value::as_str);
        texts.map(str::to_owned).collect()
    };
    let mut patterns = manifest(folder)
        .and_then(|manifest| manifest.get("workspaces").map(texts))
        .unwrap_or_default();
    let own = std::fs::read_to_string(folder.join("pnpm-workspace.yaml")).unwrap_or_default();
    if let Ok(own) = serde_norway::from_str::<Value>(&own) {
        patterns.extend(texts(&own));
    }
    let fits = |pattern: &str| {
        let pattern = pattern.trim_start_matches("./").trim_end_matches('/');
        globset::GlobBuilder::new(pattern)
            .literal_separator(true)
            .build()
            .is_ok_and(|glob| glob.compile_matcher().is_match(name))
    };
    let (without, with): (Vec<_>, Vec<_>) = patterns
        .iter()
        .partition(|pattern| pattern.starts_with('!'));
    with.iter().any(|pattern| fits(pattern))
        && !without
            .iter()
            .any(|pattern| fits(pattern.trim_start_matches('!')))
}

fn manifest(folder: &Path) -> Option<Value> {
    serde_json::from_str(&std::fs::read_to_string(folder.join("package.json")).ok()?).ok()
}

/// What installs the packages of a workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Manager {
    Npm,
    Yarn,
    Pnpm,
    Bun,
}

impl Manager {
    /// By the project's own word, else by the lock file.
    fn of(root: &Path) -> Self {
        let declared = manifest(root).and_then(|manifest| {
            let named = manifest.get("packageManager")?.as_str()?.to_owned();
            Some(match named.split('@').next()? {
                "npm" => Self::Npm,
                "yarn" => Self::Yarn,
                "pnpm" => Self::Pnpm,
                "bun" => Self::Bun,
                _ => return None,
            })
        });
        let has = |name: &str| root.join(name).is_file();
        declared.unwrap_or_else(|| {
            if has("pnpm-lock.yaml") || has("pnpm-workspace.yaml") {
                Self::Pnpm
            } else if has("yarn.lock") {
                Self::Yarn
            } else if has("bun.lock") || has("bun.lockb") {
                Self::Bun
            } else {
                Self::Npm
            }
        })
    }

    /// The command that runs a script of the package in the folder it stands in.
    fn run(self) -> &'static str {
        match self {
            Self::Npm => "npm run",
            Self::Yarn => "yarn run",
            Self::Pnpm => "pnpm run",
            Self::Bun => "bun run",
        }
    }
}

/// An app and the workspace that it belongs to.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Workspace {
    /// The folder of the lock file, relative to the repository's root.
    pub(super) folder: String,
    manager: Manager,
    /// The app's own folder.
    app: String,
    /// The names of the app and of the root.
    names: (String, String),
    /// The folders of the packages that the app needs.
    below: Vec<String>,
    /// The packages to build, in their order: those that the app needs, then the app itself.
    builds: Vec<(String, Vec<String>)>,
}

impl Workspace {
    /// The workspace of the app in `app`: the nearest folder above it that declares one or has a lock
    /// file, else its own.
    pub(super) fn of(root: &Path, app: &Path) -> Option<Self> {
        let app = app.to_str()?.replace('\\', "/");
        let app = app.trim_matches('/').to_owned();
        let above: Vec<&Path> = Path::new(&app).ancestors().collect();
        let declares = |folder: &&&Path| {
            let folder = root.join(folder);
            folder.join("pnpm-workspace.yaml").is_file()
                || manifest(&folder).is_some_and(|manifest| manifest.get("workspaces").is_some())
        };
        let locked = |folder: &&&Path| {
            LOCKS
                .iter()
                .any(|name| root.join(folder).join(name).is_file())
        };
        let folder = above
            .iter()
            .find(declares)
            .or_else(|| above.iter().find(locked))
            .or_else(|| {
                above
                    .iter()
                    .find(|folder| root.join(folder).join("package.json").is_file())
            })?
            .to_str()?
            .to_owned();
        let members = Members::of(root);
        let below = members.below(&app);
        let builds = below
            .iter()
            .copied()
            .chain(members.at(&app))
            .filter(|member| !member.builds.is_empty())
            .map(|member| (member.folder.clone(), member.builds.clone()))
            .collect();
        let name = |folder: &str| {
            let member = members.at(folder);
            member.map_or(String::new(), |member| member.name.clone())
        };
        Some(Self {
            manager: Manager::of(&root.join(&folder)),
            names: (name(&app), name(&folder)),
            below: below.iter().map(|member| member.folder.clone()).collect(),
            folder,
            app,
            builds,
        })
    }

    /// The workspace of the app in `app` when its first install has to begin there: the app has no lock
    /// file, the workspace it is listed in has one, and not npm's, which finds that by itself. Installed
    /// alone by npm such an app got none of the versions that it has: npm asked the registry for all of
    /// them again, minutes on a slow line, or stopped at the first `workspace:*`.
    pub(super) fn to_begin_with(root: &Path, app: &Path) -> Option<Self> {
        let space = Self::of(root, app).filter(|space| space.is_member() && !space.uses_npm())?;
        let any = |folder: &str, names: &[&str]| {
            let folder = root.join(folder);
            names.iter().any(|name| folder.join(name).is_file())
        };
        let theirs = match space.manager {
            Manager::Yarn => &["yarn.lock"][..],
            Manager::Pnpm => &["pnpm-lock.yaml"],
            Manager::Bun => &["bun.lock", "bun.lockb"],
            Manager::Npm => &[],
        };
        let listed = lists(&root.join(&space.folder), &space.within());
        (any(&space.folder, theirs) && !any(&space.app, &LOCKS) && listed).then_some(space)
    }

    /// The app's folder from the one of the workspace.
    fn within(&self) -> String {
        let below = self.app.strip_prefix(&format!("{}/", self.folder));
        below.unwrap_or(&self.app).to_owned()
    }

    /// Whether the app is one of several packages, and not the root itself.
    pub(super) fn is_member(&self) -> bool {
        self.app != self.folder
    }

    /// Whether npm installs it: then what the app's own install left stays of use.
    pub(super) fn uses_npm(&self) -> bool {
        self.manager == Manager::Npm
    }

    /// Whether there is anything to build: a script of the app or of a package that it needs, or a
    /// compiler's configuration.
    pub(super) fn can_build(&self, root: &Path) -> bool {
        !self.builds.is_empty() || root.join(&self.app).join("tsconfig.json").is_file()
    }

    /// The folders of the packages that the app needs, without its own.
    pub(super) fn packages(&self) -> impl Iterator<Item = &str> {
        self.below.iter().map(String::as_str)
    }

    /// How the store of packages serves its installation, and the version of Bun that it runs with.
    pub(super) fn served_as(&self, root: &Path) -> (PackageManager, Option<String>) {
        match self.manager {
            Manager::Npm => (PackageManager::Npm, None),
            Manager::Yarn => (PackageManager::Yarn, None),
            Manager::Pnpm => (PackageManager::Pnpm, None),
            Manager::Bun => {
                let named = declared_bun_spec(&root.join(&self.folder));
                let version = named.unwrap_or_else(|| "latest".to_owned());
                (PackageManager::Bun, Some(version))
            }
        }
    }

    /// The app's own folder, when [`Self::install`] takes the packages of this app only.
    pub(super) fn alone(&self) -> Option<&str> {
        let chooses = matches!(self.manager, Manager::Pnpm | Manager::Bun);
        (chooses && self.is_member() && !self.names.0.is_empty()).then_some(self.app.as_str())
    }

    /// The command that installs, in the workspace's folder, what the app and the packages below it
    /// need, and no other package's: the line is the scarcest thing. All of it only where the package
    /// manager does not take the choice.
    pub(super) fn install(&self) -> String {
        let folder = &self.within();
        let quiet = "--no-audit --no-fund";
        let (app, root) = (shell_quote(&self.names.0), shell_quote(&self.names.1));
        let only = self.is_member() && !self.names.0.is_empty();
        match self.manager {
            Manager::Npm if self.is_member() => {
                let folder = shell_quote(folder);
                format!(
                    "npm install --workspace {folder} --include-workspace-root {quiet} || \
                     npm install --workspace {folder} --include-workspace-root {quiet} --legacy-peer-deps || \
                     npm install {quiet} --legacy-peer-deps --ignore-scripts || true"
                )
            }
            Manager::Npm => format!(
                "npm install {quiet} || npm install {quiet} --legacy-peer-deps --ignore-scripts || true"
            ),
            Manager::Yarn => {
                let focus = if only && !self.names.1.is_empty() {
                    format!("yarn workspaces focus {app} {root} || ")
                } else {
                    String::new()
                };
                format!(
                    "{COREPACK} && ({focus}yarn install --frozen-lockfile || yarn install) || true"
                )
            }
            Manager::Pnpm => {
                let only = if only {
                    let below = shell_quote(&format!("{}...", self.names.0));
                    format!(" --filter {below} --filter .")
                } else {
                    String::new()
                };
                format!(
                    "{COREPACK} && (pnpm install{only} --frozen-lockfile || \
                     pnpm install{only} --no-frozen-lockfile || pnpm install --no-frozen-lockfile) || true"
                )
            }
            Manager::Bun => {
                let only = if only {
                    format!(" --filter {app}")
                } else {
                    String::new()
                };
                format!(
                    "(command -v bun >/dev/null || npm install --global {quiet} bun) && \
                     (bun install{only} --frozen-lockfile || bun install) || true"
                )
            }
        }
    }

    /// The commands, for the root of the code, that build the packages that the app needs, without the
    /// app: a package whose `main` is `dist/index.js` has none before.
    pub(super) fn build_below(&self) -> Option<String> {
        let steps = self.steps(|folder| folder != self.app);
        (!steps.is_empty()).then(|| format!("{}; true", steps.join("; ")))
    }

    fn steps(&self, wanted: impl Fn(&str) -> bool) -> Vec<String> {
        let run = self.manager.run();
        let mut steps: Vec<String> = Vec::new();
        for (folder, scripts) in self.builds.iter().filter(|(folder, _)| wanted(folder)) {
            let folder = shell_quote(&format!("./{folder}"));
            for script in scripts {
                steps.push(format!("(cd {folder} && {run} {script})"));
            }
        }
        steps
    }

    /// The commands, for the root of the code, that build the packages that the app needs and then the
    /// app itself. A step that fails does not end the others: many a build has done its work before a
    /// last part of it fails.
    pub(super) fn build(&self) -> String {
        let mut steps = self.steps(|_| true);
        // A compiler that stops at a type error still writes what it can when it is asked to.
        let app = shell_quote(&format!("./{}", self.app));
        steps.push(format!(
            "(cd {app} && [ -f tsconfig.json ] && [ ! -e dist ] && [ ! -e build ] && \
             npx --no-install tsc -p tsconfig.json --noEmitOnError false)"
        ));
        format!("{}; true", steps.join("; "))
    }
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

    #[test]
    fn an_app_without_a_lock_file_begins_with_the_install_of_its_workspace() {
        let pnpm =
            "# ours\npackages:\n  - 'apps/*' # all\n  - \"libs/{one,two}\"\n  - '!apps/old'\n";
        let root = project(&[
            (
                "package.json",
                r#"{"name":"kite","packageManager":"pnpm@9.1.0"}"#,
            ),
            ("pnpm-workspace.yaml", pnpm),
            ("pnpm-lock.yaml", ""),
            (
                "apps/api/package.json",
                r#"{"name":"api","scripts":{"build":"tsup"},"dependencies":{"one":"workspace:*"}}"#,
            ),
            ("apps/old/package.json", r#"{"name":"old"}"#),
            ("apps/own/package.json", r#"{"name":"own"}"#),
            ("apps/own/package-lock.json", "{}"),
            (
                "libs/one/package.json",
                r#"{"name":"one","scripts":{"build":"tsc"}}"#,
            ),
            ("libs/three/package.json", r#"{"name":"three"}"#),
            ("demo/package.json", r#"{"name":"demo"}"#),
        ]);
        let begins = |app: &str| Workspace::to_begin_with(root.path(), Path::new(app));
        let space = begins("apps/api").unwrap();
        assert!(
            space
                .install()
                .contains("pnpm install --filter 'api...' --filter . --frozen-lockfile")
        );
        assert_eq!(
            space.build_below().unwrap(),
            "(cd './libs/one' && pnpm run build); true"
        );
        assert!(begins("libs/one").unwrap().build_below().is_none());
        // Left out by the workspace, not in it, with a lock file of its own, and the root itself.
        for app in ["apps/old", "libs/three", "demo", "apps/own", ""] {
            assert_eq!(begins(app), None, "{app}");
        }
        // npm finds its workspace by itself, and without a lock file nobody knows better than npm.
        for (lock, found) in [
            ("yarn.lock", true),
            ("bun.lock", true),
            ("package-lock.json", false),
            ("none", false),
        ] {
            let root = project(&[
                (
                    "package.json",
                    r#"{"name":"kite","workspaces":{"packages":["./apps/*/"]}}"#,
                ),
                (lock, ""),
                ("apps/api/package.json", r#"{"name":"api"}"#),
            ]);
            let space = Workspace::to_begin_with(root.path(), Path::new("apps/api"));
            assert_eq!(space.is_some(), found, "{lock}");
        }
    }

    #[test]
    fn the_packages_that_an_app_needs_are_built_before_it_and_the_others_are_not() {
        let root = project(&[
            (
                "package.json",
                r#"{"name":"kite","workspaces":["apps/*","packages/*"],"scripts":{"build":"turbo build"}}"#,
            ),
            ("package-lock.json", "{}"),
            (
                "apps/api/package.json",
                r#"{"name":"@kite/api","scripts":{"build":"tsup"},"dependencies":{"@kite/core":"*","helmet":"8"}}"#,
            ),
            (
                "apps/web/package.json",
                r#"{"name":"@kite/web","scripts":{"build":"next build"}}"#,
            ),
            (
                "packages/core/package.json",
                r#"{"name":"@kite/core","scripts":{"build":"tsc","codegen":"x"},"devDependencies":{"@kite/types":"*"}}"#,
            ),
            (
                "packages/types/package.json",
                r#"{"name":"@kite/types","scripts":{"compile":"tsc"},"dependencies":{"@kite/core":"*"}}"#,
            ),
        ]);
        let space = Workspace::of(root.path(), Path::new("apps/api")).unwrap();
        assert_eq!((space.folder.as_str(), space.manager), ("", Manager::Npm));
        let order: Vec<&str> = space
            .builds
            .iter()
            .map(|(folder, _)| folder.as_str())
            .collect();
        assert_eq!(order, ["packages/types", "packages/core", "apps/api"]);
        assert!(space.build().contains(
            "(cd './packages/core' && npm run codegen); (cd './packages/core' && npm run build)"
        ));
        assert!(
            space
                .install()
                .contains("--workspace 'apps/api' --include-workspace-root")
        );
        assert_eq!(
            Members::of(root.path()).above("packages/core"),
            ["apps/api", "packages/types"]
        );
    }

    #[test]
    fn a_workspace_is_installed_by_the_tool_that_its_project_names() {
        let app = ("apps/api/package.json", r#"{"name":"api"}"#);
        for (files, wanted) in [
            (
                vec![
                    ("package.json", r#"{"name":"kite"}"#),
                    ("pnpm-workspace.yaml", ""),
                    ("package-lock.json", ""),
                    app,
                ],
                "pnpm install --filter 'api...' --filter . --frozen-lockfile",
            ),
            (
                vec![
                    ("package.json", r#"{"name":"kite","workspaces":["apps/*"]}"#),
                    ("yarn.lock", ""),
                    app,
                ],
                "yarn workspaces focus 'api' 'kite' || yarn install",
            ),
            (
                vec![
                    ("package.json", r#"{"name":"kite","workspaces":["apps/*"]}"#),
                    ("bun.lock", ""),
                    app,
                ],
                "bun install --filter 'api' --frozen-lockfile",
            ),
            (
                vec![
                    (
                        "package.json",
                        r#"{"packageManager":"npm@11.0.0","workspaces":["apps/*"]}"#,
                    ),
                    ("yarn.lock", ""),
                    app,
                ],
                "npm install --workspace 'apps/api'",
            ),
        ] {
            let root = project(&files);
            let space = Workspace::of(root.path(), Path::new("apps/api")).unwrap();
            assert!(space.install().contains(wanted), "{}", space.install());
        }
        // A package that stands alone is its own workspace, and is not filtered.
        let root = project(&[(
            "server/package.json",
            r#"{"name":"api","scripts":{"build":"tsc"}}"#,
        )]);
        let space = Workspace::of(root.path(), Path::new("server")).unwrap();
        assert_eq!(space.folder, "server");
        assert!(
            !space.install().contains("--workspace"),
            "{}",
            space.install()
        );
        assert!(
            space
                .build()
                .starts_with("(cd './server' && npm run build)")
        );
    }

    #[test]
    fn a_name_that_is_no_package_name_is_in_no_command() {
        for name in [
            "x'; id; '",
            "x\\nCOPY --from=private / /",
            "$(id)",
            "x <<EOF",
        ] {
            let app = format!(r#"{{"name":"{name}","scripts":{{"build":"tsc"}}}}"#);
            let root = project(&[
                ("package.json", r#"{"name":"kite","workspaces":["apps/*"]}"#),
                ("pnpm-lock.yaml", ""),
                ("apps/api/package.json", &app),
            ]);
            let space = Workspace::of(root.path(), Path::new("apps/api")).unwrap();
            assert!(!space.install().contains("--filter"), "{}", space.install());
            assert!(!space.build().contains('\n') && !space.build().contains("id"));
        }
    }
}
