//! The first-run steps a deployment takes before it starts its server: applying the database
//! schema.
//!
//! An app whose tables come from migrations starts against an empty database in the sandbox and
//! listens fine, but every route that touches a table answers 500 (`relation "users" does not
//! exist`), so a real sink behind it is never reached. Before the server starts, the app container
//! applies the schema the way the project's own tooling does: Prisma (`migrate deploy`, or `db push`
//! when it keeps no migrations), drizzle-kit (`migrate`, or `push`), the project's own migration
//! script (TypeORM, knex, Sequelize, or any other runner it wraps), else knex's and Sequelize's
//! CLIs on their default layout. Only the project's own installed tools run, never one fetched
//! from the network (the sandbox has none), and only against the sandbox's own databases. The
//! steps are best effort and bounded: a step that fails or hangs leaves the app to start as before.
//! Seed scripts are not run: their sample accounts and data are not part of a deployment.

use super::*;

/// Seconds every first-run step together may take before the server starts anyway.
pub(super) const INIT_TIMEOUT_S: u64 = 60;

/// Migration scripts a project defines, most deployment-like first. A script that creates a
/// migration (`prisma migrate dev`, `migration:generate`) or resets data is never one of these.
const MIGRATION_SCRIPTS: [&str; 16] = [
    "migrate:deploy",
    "db:migrate:deploy",
    "migrate:prod",
    "db:migrate:prod",
    "migration:run",
    "migrations:run",
    "typeorm:migration:run",
    "migrate:latest",
    "db:migrate",
    "migrate",
    "migrate:up",
    "db:push",
    "db:sync",
    "db:init",
    "init:db",
    "db:setup",
];

fn manifest(app_root: &std::path::Path) -> Option<serde_json::Value> {
    serde_json::from_str(&std::fs::read_to_string(app_root.join("package.json")).ok()?).ok()
}

fn declares(manifest: &serde_json::Value, name: &str) -> bool {
    ["dependencies", "devDependencies", "optionalDependencies"]
        .iter()
        .filter_map(|section| manifest.get(section).and_then(serde_json::Value::as_object))
        .any(|deps| deps.contains_key(name))
}

/// Whether a script body only applies existing migrations, rather than creating, resetting or
/// seeding: `prisma migrate dev` creates one and may prompt, `migrate reset` drops the data.
fn applies_migrations(body: &str) -> bool {
    let body = body.to_ascii_lowercase();
    ![
        "migrate dev",
        "migrate reset",
        "migration:generate",
        "migration:create",
        "migrate:make",
        "migration:revert",
        "migrate:rollback",
        "db:drop",
        "seed",
        "studio",
        "--watch",
    ]
    .iter()
    .any(|word| body.contains(word))
}

/// Whether a directory holds at least one entry (a migration).
fn has_entries(dir: &std::path::Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_some())
}

/// The shell steps, in order, that apply the app's database schema before it starts.
pub(super) fn init_steps(app_root: &std::path::Path, pm: PackageManager) -> Vec<String> {
    let Some(manifest) = manifest(app_root) else {
        return Vec::new();
    };
    let mut steps = Vec::new();
    let schema = super::super::services::prisma_schema_files(app_root);
    if declares(&manifest, "prisma") && !schema.is_empty() {
        let migrations = schema
            .first()
            .and_then(|file| file.parent())
            .map(|dir| dir.join("migrations"));
        if migrations.is_some_and(|dir| has_entries(&dir)) {
            steps.push("command -v prisma >/dev/null && prisma migrate deploy".to_owned());
        } else {
            steps.push(
                "command -v prisma >/dev/null && prisma db push --skip-generate --accept-data-loss"
                    .to_owned(),
            );
        }
    }
    let drizzle_config = ["ts", "js", "mjs", "cjs", "mts", "json"]
        .iter()
        .any(|ext| app_root.join(format!("drizzle.config.{ext}")).is_file());
    if declares(&manifest, "drizzle-kit") && drizzle_config {
        let journaled = [
            "drizzle",
            "migrations",
            "src/db/migrations",
            "db/migrations",
        ]
        .iter()
        .any(|dir| app_root.join(dir).join("meta/_journal.json").is_file());
        steps.push(if journaled {
            "command -v drizzle-kit >/dev/null && drizzle-kit migrate".to_owned()
        } else {
            "command -v drizzle-kit >/dev/null && drizzle-kit push --force".to_owned()
        });
    }
    if !steps.is_empty() {
        return steps;
    }
    let scripts = manifest
        .get("scripts")
        .and_then(serde_json::Value::as_object);
    if let Some(name) = MIGRATION_SCRIPTS.iter().find(|name| {
        scripts
            .and_then(|scripts| scripts.get(**name))
            .and_then(serde_json::Value::as_str)
            .is_some_and(applies_migrations)
    }) {
        let run = match pm {
            PackageManager::Npm => "npm run",
            PackageManager::Yarn => "yarn run",
            PackageManager::Pnpm => "pnpm run",
        };
        steps.push(format!("{run} {name}"));
        return steps;
    }
    let knexfile = ["js", "ts", "cjs", "mjs"]
        .iter()
        .any(|ext| app_root.join(format!("knexfile.{ext}")).is_file());
    if declares(&manifest, "knex") && knexfile {
        steps.push("command -v knex >/dev/null && knex migrate:latest".to_owned());
    } else if declares(&manifest, "sequelize-cli")
        && (app_root.join(".sequelizerc").is_file() || has_entries(&app_root.join("migrations")))
    {
        steps.push("command -v sequelize-cli >/dev/null && sequelize-cli db:migrate".to_owned());
    }
    steps
}

/// The shell fragment that runs `steps` in the app's directory before its server starts, with the
/// project's own tools first on `PATH`, bounded by [`INIT_TIMEOUT_S`] and never failing the launch.
/// Its output goes to `/tmp/jss-init.log`, and one line saying how it ended to the app's log.
pub(super) fn init_fragment(steps: &[String], install_workdir: &str) -> Option<String> {
    if steps.is_empty() {
        return None;
    }
    let script = format!(
        "PATH=\"$PWD/node_modules/.bin:{install_workdir}/node_modules/.bin:$PATH\"; export PATH; {}",
        steps.join("; ")
    );
    let script = shell_quote(&script);
    Some(format!(
        "(if command -v timeout >/dev/null 2>&1; then timeout {INIT_TIMEOUT_S} sh -c {script}; \
         else sh -c {script}; fi >/tmp/jss-init.log 2>&1; \
         echo \"[jsspector] database schema steps exited $?\" >&2; true) && "
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &std::path::Path, rel: &str, text: &str) {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn prisma_applies_its_migrations_or_pushes_its_schema() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "package.json",
            r#"{"dependencies":{"@prisma/client":"5"},"devDependencies":{"prisma":"5"},
                "scripts":{"migrate":"prisma migrate dev"}}"#,
        );
        write(
            root,
            "prisma/schema.prisma",
            "datasource db {\n  provider = \"postgresql\"\n  url = env(\"DATABASE_URL\")\n}\n",
        );
        assert_eq!(
            init_steps(root, PackageManager::Npm),
            vec![
                "command -v prisma >/dev/null && prisma db push --skip-generate --accept-data-loss"
                    .to_owned()
            ]
        );
        write(
            root,
            "prisma/migrations/20240101_init/migration.sql",
            "CREATE TABLE a();",
        );
        assert_eq!(
            init_steps(root, PackageManager::Npm),
            vec!["command -v prisma >/dev/null && prisma migrate deploy".to_owned()]
        );
    }

    #[test]
    fn a_project_migration_script_runs_but_never_one_that_creates_or_seeds() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "package.json",
            r#"{"dependencies":{"typeorm":"0.3","pg":"8"},
                "scripts":{"migration:generate":"typeorm migration:generate",
                           "db:migrate":"npm run seed && typeorm migration:run",
                           "migration:run":"typeorm-ts-node-commonjs migration:run -d src/data-source.ts"}}"#,
        );
        assert_eq!(
            init_steps(root, PackageManager::Pnpm),
            vec!["pnpm run migration:run".to_owned()]
        );
        write(
            root,
            "package.json",
            r#"{"dependencies":{"knex":"3"},"scripts":{"seed":"knex seed:run"}}"#,
        );
        write(root, "knexfile.js", "module.exports = {};");
        assert_eq!(
            init_steps(root, PackageManager::Npm),
            vec!["command -v knex >/dev/null && knex migrate:latest".to_owned()]
        );
        write(root, "package.json", r#"{"dependencies":{"express":"4"}}"#);
        assert!(init_steps(root, PackageManager::Npm).is_empty());
    }

    #[test]
    fn drizzle_migrates_a_journal_or_pushes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "package.json",
            r#"{"dependencies":{"drizzle-orm":"0.30"},"devDependencies":{"drizzle-kit":"0.20"}}"#,
        );
        write(root, "drizzle.config.ts", "export default {};");
        assert_eq!(
            init_steps(root, PackageManager::Npm),
            vec!["command -v drizzle-kit >/dev/null && drizzle-kit push --force".to_owned()]
        );
        write(root, "drizzle/meta/_journal.json", "{}");
        assert_eq!(
            init_steps(root, PackageManager::Npm),
            vec!["command -v drizzle-kit >/dev/null && drizzle-kit migrate".to_owned()]
        );
    }

    #[test]
    fn the_fragment_is_bounded_and_never_fails_the_launch() {
        assert_eq!(init_fragment(&[], "/app"), None);
        let fragment = init_fragment(&["npm run migrate".to_owned()], "/app").expect("a fragment");
        assert!(fragment.contains(&format!("timeout {INIT_TIMEOUT_S} sh -c")));
        assert!(fragment.contains("/app/node_modules/.bin"));
        assert!(fragment.contains(">/tmp/jss-init.log 2>&1"));
        assert!(fragment.ends_with("; true) && "));
        // The step itself is one quoted argument of `sh -c`.
        assert!(fragment.contains("'PATH="));
    }
}
