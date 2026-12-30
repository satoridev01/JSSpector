//! The other entry points of a project, for a start that ran something else than the app, or had
//! nothing to run: a script under another name than `start`, a source file that listens, the package
//! that uses the one a finding is in.
//!
//! Which of them is right is not known here. The likeliest comes first, and the rounds try few.

use super::package_file;
use super::start_needs::Look;
use super::start_said::{built, has};
use super::start_workspace::Members;
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

/// Another way to start the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Target {
    /// The package that is started, relative to the repository's root.
    pub(super) app: PathBuf,
    /// What starts it: a JSON array, as the image's command.
    pub(super) command: String,
    /// A tool that it starts with and that the project does not declare.
    pub(super) tool: Option<&'static str>,
}

/// Names of scripts that start a server, the likeliest first.
const SCRIPTS: [&str; 26] = [
    "start",
    "start:prod",
    "start:production",
    "start:server",
    "server:start",
    "start:http",
    "start:api",
    "start:web",
    "serve",
    "server",
    "http",
    "api",
    "web",
    "app",
    "start:dev",
    "start:local",
    "dev:server",
    "server:dev",
    "dev:api",
    "dev:http",
    "dev:web",
    "dev",
    "develop",
    "development",
    "start:development",
    "watch",
];

/// A command of a script that serves no route of the app's own: the pages of a front end, another
/// platform's runtime, a desktop or telephone app, a compiler that only watches.
fn serves_nothing(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    let pages = has(
        &lower,
        "react-scripts|vue-cli-service|ng serve|gatsby|webpack|parcel|snowpack|vite|astro|storybook|electron|\
         tauri|expo|wrangler|vercel|netlify|turbo |lerna |nx |esbuild|tailwindcss",
    );
    // `concurrently "vite" "tsx watch server.ts"` serves both.
    let server = has(
        &lower,
        "tsx |ts-node|nodemon|node |bun |next |nest |fastify|deno |vite-node",
    );
    let compiles = has(&lower, "tsc -w|tsc --watch") && !server;
    pages && !server || compiles || lower.trim().is_empty()
}

fn scripts_of(folder: &Path) -> Map<String, Value> {
    std::fs::read_to_string(folder.join("package.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|mut manifest| manifest.get_mut("scripts").map(Value::take))
        .and_then(|scripts| match scripts {
            Value::Object(scripts) => Some(scripts),
            _ => None,
        })
        .unwrap_or_default()
}

fn run_script(name: &str) -> String {
    let command = if name == "start" {
        vec!["npm", "start"]
    } else {
        vec!["npm", "run", name]
    };
    serde_json::json!(command).to_string()
}

/// Whether the source starts a server when it is run: it listens, or hands its app to one that does.
fn listens(text: &str) -> bool {
    has(
        text,
        ".listen(|Bun.serve(|Deno.serve(|serve({|serve(app|startStandaloneServer(",
    )
}

/// The tool that runs TypeScript, unless the package in `folder` has it itself: one that is declared
/// further up is not found from every folder.
pub(super) fn runs_typescript(folder: &Path) -> Option<&'static str> {
    let own = std::fs::read_to_string(folder.join("package.json"))
        .is_ok_and(|text| text.contains("\"tsx\""));
    (!own).then_some("tsx")
}

/// The command that runs a source file in the package `folder`.
fn run_source(root: &Path, folder: &Path, file: &str) -> Target {
    let text = std::fs::read_to_string(root.join(folder).join(file)).unwrap_or_default();
    let typed = [".ts", ".tsx", ".mts", ".cts", ".jsx"]
        .iter()
        .any(|ending| file.ends_with(ending));
    let (command, tool) = if text.contains("Bun.") || text.contains("from 'bun'") {
        (vec!["bun", "run", file], Some("bun"))
    } else if typed {
        (
            vec!["npx", "--no-install", "tsx", file],
            runs_typescript(&root.join(folder)),
        )
    } else {
        (vec!["node", file], None)
    };
    Target {
        app: folder.to_path_buf(),
        command: serde_json::json!(command).to_string(),
        tool,
    }
}

/// The nearest folder above `file` that has a manifest.
fn package_of(root: &Path, file: &Path) -> PathBuf {
    file.ancestors()
        .skip(1)
        .find(|folder| root.join(folder).join("package.json").is_file())
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf()
}

/// The other entry points for the app in `app` whose finding is declared in `entry`, the likeliest
/// first.
pub(super) fn targets(root: &Path, app: &Path, entry: Option<&Path>) -> Vec<Target> {
    let own = entry.map_or_else(|| app.to_path_buf(), |entry| package_of(root, entry));
    let mut found: Vec<Target> = Vec::new();
    let mut folders: Vec<PathBuf> = vec![own.clone(), app.to_path_buf()];
    // A package that others are made of is served by one of those that need it.
    let above = Members::of(root);
    let above = above.above(own.to_str().unwrap_or_default());
    folders.extend(above.into_iter().map(PathBuf::from));
    folders.push(PathBuf::new());
    let mut seen: Vec<PathBuf> = Vec::new();
    folders.retain(|folder| {
        let new = !seen.contains(folder);
        seen.push(folder.clone());
        new && root.join(folder).is_dir()
    });
    let script = |folder: &Path, name: &str| Target {
        app: folder.to_path_buf(),
        command: run_script(name),
        tool: None,
    };
    // The script that runs the finding's very file (`"api": "ts-node src/api/index.ts"`).
    for folder in &folders {
        let Some(file) = entry
            .and_then(|entry| entry.strip_prefix(folder).ok())
            .and_then(Path::to_str)
            .filter(|file| file.contains('.'))
        else {
            continue;
        };
        for (name, command) in scripts_of(&root.join(folder)) {
            let command = command.as_str().unwrap_or_default();
            let runs = command.contains(file) && !has(&name, "test|build|lint|format|type");
            if runs && !serves_nothing(command) {
                found.push(script(folder, &name));
            }
        }
    }
    for folder in &folders {
        let scripts = scripts_of(&root.join(folder));
        let named = SCRIPTS.iter().filter(|name| {
            scripts
                .get(**name)
                .and_then(Value::as_str)
                .is_some_and(|command| !serves_nothing(command))
        });
        found.extend(named.take(2).map(|name| script(folder, name)));
        if *folder == own {
            found.extend(sources(root, folder, entry));
        }
        found.extend(main(root, folder));
    }
    let mut once: Vec<Target> = Vec::new();
    for target in found {
        if !once.contains(&target) {
            once.push(target);
        }
    }
    once
}

/// The source files of a package that listen: the finding's own, then those with the name of an
/// entry, then the nearest to its folder.
fn sources(root: &Path, folder: &Path, entry: Option<&Path>) -> Vec<Target> {
    let own = entry
        .and_then(|entry| entry.strip_prefix(folder).ok())
        .and_then(Path::to_str);
    let look = Look::new(root, folder.to_str().unwrap_or_default(), &[]);
    let mut files: Vec<&str> = look
        .code()
        .iter()
        .filter(|(_, text)| listens(text))
        .filter_map(|(path, _)| Path::new(path).strip_prefix(folder).ok()?.to_str())
        .filter(|file| {
            !has(
                file,
                "test|spec|example|fixture|mock|script|bench|.config.|e2e|node_modules",
            )
        })
        // A package below has its own way to start.
        .filter(|file| package_of(root, &folder.join(file)) == folder)
        .collect();
    files.sort_by_key(|file| {
        let stem = file.rsplit('/').next().unwrap_or(file);
        let stem = stem.split('.').next().unwrap_or(stem);
        let named = ["server", "index", "main", "app", "http", "start"].contains(&stem);
        (Some(*file) != own, !named, file.matches('/').count(), *file)
    });
    files
        .iter()
        .take(2)
        .map(|file| run_source(root, folder, file))
        .collect()
}

/// The file that the package's manifest names, when it is one that the build makes.
fn main(root: &Path, folder: &Path) -> Option<Target> {
    let whole = root.join(folder);
    let text = std::fs::read_to_string(whole.join("package.json")).ok()?;
    let manifest: Value = serde_json::from_str(&text).ok()?;
    let bin = manifest.get("bin").and_then(|bin| {
        let first = bin.as_object().and_then(|bins| bins.values().next());
        bin.as_str().or_else(|| first?.as_str())
    });
    let file = bin.or_else(|| manifest.get("main")?.as_str())?;
    let file = file.trim_start_matches("./");
    let plain = [".js", ".mjs", ".cjs"]
        .iter()
        .any(|ending| file.ends_with(ending))
        && !file.starts_with('/')
        && !file.split('/').any(|part| part == "..");
    let made = built(file).is_some() || package_file(&whole, file).is_some();
    (plain && made).then(|| Target {
        app: folder.to_path_buf(),
        command: serde_json::json!(["node", file]).to_string(),
        tool: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(files: &[(&str, &str)], app: &str, entry: &str) -> Vec<(String, String)> {
        let root = tempfile::tempdir().unwrap();
        for (path, text) in files {
            let path = root.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        targets(root.path(), Path::new(app), Some(Path::new(entry)))
            .into_iter()
            .map(|target| (target.app.display().to_string(), target.command))
            .collect()
    }

    fn pair(app: &str, command: &str) -> (String, String) {
        (app.to_owned(), command.to_owned())
    }

    #[test]
    fn the_script_that_runs_the_findings_file_comes_first() {
        let manifest = r#"{"scripts":{"build":"tsc src/api/index.ts","kite-api":"npx ts-node src/api/index.ts","dev":"tsx watch src/cli.ts"}}"#;
        let files = [("package.json", manifest), ("src/api/index.ts", "")];
        assert_eq!(
            found(&files, "", "src/api/index.ts"),
            [
                pair("", r#"["npm","run","kite-api"]"#),
                pair("", r#"["npm","run","dev"]"#)
            ]
        );
    }

    #[test]
    fn a_source_that_listens_is_run_with_what_runs_its_language() {
        let files = [
            (
                "package.json",
                r#"{"main":"./dist/index.js","devDependencies":{"tsx":"4"}}"#,
            ),
            ("src/server.ts", "app.listen(3000)"),
            ("src/deep/other.ts", "app.listen(3001)"),
            ("test/server.ts", "app.listen(3002)"),
            ("src/routes.ts", "router.get('/')"),
        ];
        assert_eq!(
            found(&files, "", "src/routes.ts"),
            [
                pair("", r#"["npx","--no-install","tsx","src/server.ts"]"#),
                pair("", r#"["npx","--no-install","tsx","src/deep/other.ts"]"#),
                pair("", r#"["node","dist/index.js"]"#),
            ]
        );
        let bun = [
            ("package.json", "{}"),
            ("server.ts", "Bun.serve({ fetch })"),
        ];
        assert_eq!(
            found(&bun, "", "server.ts"),
            [pair("", r#"["bun","run","server.ts"]"#)]
        );
    }

    #[test]
    fn a_package_that_others_use_is_served_by_one_of_them_and_pages_serve_no_route() {
        let files = [
            ("package.json", r#"{"workspaces":["apps/*","packages/*"]}"#),
            (
                "packages/core/package.json",
                r#"{"name":"core","scripts":{"dev":"tsc --watch"}}"#,
            ),
            ("packages/core/src/a.ts", ""),
            (
                "apps/web/package.json",
                r#"{"name":"web","dependencies":{"core":"*"},"scripts":{"dev":"vite"}}"#,
            ),
            (
                "apps/api/package.json",
                r#"{"name":"api","dependencies":{"core":"*"},"scripts":{"dev":"tsx watch src/main.ts"}}"#,
            ),
        ];
        assert_eq!(
            found(&files, "", "packages/core/src/a.ts"),
            [pair("apps/api", r#"["npm","run","dev"]"#)]
        );
    }
}
