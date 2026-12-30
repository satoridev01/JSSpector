//! The first-run steps a deployment takes before it starts its server: applying the database
//! schema. Beside them, the stand-in that keeps Next's builds in production mode.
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
pub(super) fn applies_migrations(body: &str) -> bool {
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

/// Makes `next build` and `next start` run in production mode, whatever `NODE_ENV` says. The
/// sandbox runs apps in development mode, in which the build that follows a changed file and the
/// server of a build both come out broken and answer every route with 500. `next dev` keeps the
/// mode. It stands in the place of the project's `next` launcher, here or in a workspace above, so
/// that it also holds for a command that is run in the container later. The stand-in reads as shell
/// and as JavaScript, since some scripts give the launcher to `node`. A launcher that cannot be
/// replaced stays as it is.
const NEXT_IN_PRODUCTION: &str = r#"{ d=$PWD; while [ -n "$d" ]; do n=$d/node_modules/.bin/next; [ -f "$n" ] && [ ! -e "$n.jss-own" ] && printf '#!/bin/sh\n":" //; case "$1" in build|start) export NODE_ENV=production;; esac; exec "$0.jss-own" "$@"\nif (["build", "start"].includes(process.argv[2])) process.env.NODE_ENV = "production";\nrequire(process.argv[1] + ".jss-own");\n' >"$n.jss-new" && chmod +x "$n.jss-new" && mv "$n" "$n.jss-own" && mv "$n.jss-new" "$n"; d=${d%/*}; done; }"#;

/// Clerk's server packages, each with the names under which it reads its publishable and its secret
/// key.
const CLERK_PACKAGES: [(&str, &str, &str); 11] = {
    const PUBLIC: &str = "CLERK_PUBLISHABLE_KEY";
    const SECRET: &str = "CLERK_SECRET_KEY";
    [
        ("@clerk/express", PUBLIC, SECRET),
        ("@clerk/fastify", PUBLIC, SECRET),
        ("@clerk/backend", PUBLIC, SECRET),
        ("@clerk/clerk-sdk-node", PUBLIC, SECRET),
        ("@clerk/remix", PUBLIC, SECRET),
        ("@clerk/react-router", PUBLIC, SECRET),
        ("@clerk/tanstack-react-start", PUBLIC, SECRET),
        ("@hono/clerk-auth", PUBLIC, SECRET),
        ("@clerk/nextjs", "NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY", SECRET),
        ("@clerk/astro", "PUBLIC_CLERK_PUBLISHABLE_KEY", SECRET),
        (
            "@clerk/nuxt",
            "NUXT_PUBLIC_CLERK_PUBLISHABLE_KEY",
            "NUXT_CLERK_SECRET_KEY",
        ),
    ]
};

/// A publishable key of the form that Clerk reads: the base64 of a host and a `$`. The host
/// resolves nowhere. It is the key of a live instance, which unlike a development one sends no
/// visitor without a session away to fetch one.
const CLERK_PUBLIC_VALUE: &str = "pk_live_anNzLWZpbGxlci50ZXN0JA==";

/// Clerk's middleware stands in front of every route, and refuses each request while it has no
/// keys: a key that the app never reads itself, so that nothing else gives it. With keys of the
/// right form, a visitor without a session is signed out, as on an installation. A key that is
/// already set stays.
fn clerk_keys(manifest: &serde_json::Value) -> Option<String> {
    let mut keys: Vec<(&str, &str)> = Vec::new();
    for (_, public, secret) in CLERK_PACKAGES
        .iter()
        .filter(|(package, _, _)| declares(manifest, package))
    {
        for key in [
            (*public, CLERK_PUBLIC_VALUE),
            (*secret, STRONG_FILLER_SECRET),
        ] {
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    let keys: Vec<String> = keys
        .iter()
        .map(|(name, value)| format!("{name}=\"${{{name}:-{value}}}\""))
        .collect();
    (!keys.is_empty()).then(|| format!("export {}", keys.join(" ")))
}

/// The shell steps, in order, that the app needs before it starts: the keys that a library of its
/// sign-in refuses to serve without, those that apply its database schema, and the one that keeps
/// the builds of Next in production mode.
pub(super) fn init_steps(app_root: &std::path::Path, pm: PackageManager) -> Vec<String> {
    let Some(manifest) = manifest(app_root) else {
        return Vec::new();
    };
    let mut steps: Vec<String> = clerk_keys(&manifest).into_iter().collect();
    steps.extend(schema_steps(app_root, pm, &manifest));
    if declares(&manifest, "next") {
        steps.push(NEXT_IN_PRODUCTION.to_owned());
    }
    steps
}

/// The steps that apply the app's database schema.
fn schema_steps(
    app_root: &std::path::Path,
    pm: PackageManager,
    manifest: &serde_json::Value,
) -> Vec<String> {
    let mut steps = Vec::new();
    let schema = super::super::services::prisma_schema_files(app_root);
    if declares(manifest, "prisma") && !schema.is_empty() {
        let migrations = schema
            .first()
            .and_then(|file| file.parent())
            .map(|dir| dir.join("migrations"));
        if migrations.is_some_and(|dir| has_entries(&dir)) {
            // Migrations that do not apply to an empty database (one that a later commit no longer
            // matches) left the app without tables; its schema file still says what it needs.
            steps.push(
                "command -v prisma >/dev/null && { prisma migrate deploy || \
                 prisma db push --skip-generate --accept-data-loss; }"
                    .to_owned(),
            );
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
    if declares(manifest, "drizzle-kit") && drizzle_config {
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
            PackageManager::Npm | PackageManager::Bun => "npm run",
            PackageManager::Yarn => "yarn run",
            PackageManager::Pnpm => "pnpm run",
        };
        steps.push(format!("{run} {name}"));
        return steps;
    }
    let knexfile = ["js", "ts", "cjs", "mjs"]
        .iter()
        .any(|ext| app_root.join(format!("knexfile.{ext}")).is_file());
    if declares(manifest, "knex") && knexfile {
        steps.push("command -v knex >/dev/null && knex migrate:latest".to_owned());
    } else if declares(manifest, "sequelize-cli")
        && (app_root.join(".sequelizerc").is_file() || has_entries(&app_root.join("migrations")))
    {
        steps.push("command -v sequelize-cli >/dev/null && sequelize-cli db:migrate".to_owned());
    }
    steps
}

/// The shell fragment that goes in front of the app's launch: the keys among `steps`, which the
/// launching shell itself must export, the schema steps, then the stand-in for Next's launcher,
/// which is no database step and says nothing in the log.
pub(super) fn init_fragment(steps: &[String], install_workdir: &str) -> Option<String> {
    let (keys, steps): (Vec<&String>, Vec<&String>) = steps
        .iter()
        .partition(|step| step.contains(CLERK_PUBLIC_VALUE));
    let (next, steps): (Vec<&String>, Vec<&String>) = steps
        .into_iter()
        .partition(|step| *step == NEXT_IN_PRODUCTION);
    let mut fragment: String = keys.iter().map(|step| format!("{step} && ")).collect();
    fragment.push_str(&bounded_steps(&steps, install_workdir).unwrap_or_default());
    if !next.is_empty() {
        fragment.push_str(&format!("{NEXT_IN_PRODUCTION} && "));
    }
    (!fragment.is_empty()).then_some(fragment)
}

/// Runs `steps` with the project's own tools first on `PATH`, bounded by [`INIT_TIMEOUT_S`] and
/// never failing the launch. Their output goes to `/tmp/jss-init.log`, and one line saying how
/// they ended to the app's log.
fn bounded_steps(steps: &[&String], install_workdir: &str) -> Option<String> {
    if steps.is_empty() {
        return None;
    }
    let steps: Vec<&str> = steps.iter().map(|step| step.as_str()).collect();
    let script = format!(
        "PATH=\"$PWD/node_modules/.bin:{install_workdir}/node_modules/.bin:$PATH\"; export PATH; {}",
        steps.join("; ")
    );
    let script = shell_quote(&script);
    Some(format!(
        "(if command -v timeout >/dev/null 2>&1; then timeout {INIT_TIMEOUT_S} sh -c {script}; \
         else sh -c {script}; fi >/tmp/jss-init.log 2>&1; \
         code=$?; echo \"[jsspector] database schema steps exited $code\" >&2; \
         [ $code = 0 ] || tail -n 8 /tmp/jss-init.log >&2; true) && "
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
            vec![
                "command -v prisma >/dev/null && { prisma migrate deploy || prisma db push --skip-generate --accept-data-loss; }"
                    .to_owned()
            ]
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

    #[cfg(unix)]
    #[test]
    fn next_builds_and_serves_in_production_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "package.json", r#"{"dependencies":{"next":"16"}}"#);
        let steps = init_steps(root, PackageManager::Npm);
        let fragment = init_fragment(&steps, "/app").expect("a fragment");
        // A launcher of a workspace, above the app's own directory, that says what it got.
        write(
            root,
            "node_modules/.bin/next",
            "#!/bin/sh\necho \"$NODE_ENV $*\"\n",
        );
        let next = root.join("node_modules/.bin/next");
        std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::create_dir_all(root.join("apps/web")).unwrap();
        let run = |script: String| {
            let output = std::process::Command::new("sh")
                .args(["-c", &script])
                .current_dir(root.join("apps/web"))
                .env("NODE_ENV", "development")
                .output()
                .unwrap();
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        // Twice, as at a restart of the container.
        run(format!("{fragment}true"));
        let said = run(format!(
            "{fragment}for c in build start dev; do ../../node_modules/.bin/next $c -p 1; done"
        ));
        assert_eq!(
            said,
            "production build -p 1\nproduction start -p 1\ndevelopment dev -p 1\n"
        );
        // A launcher in JavaScript, given to `node` as some scripts do.
        std::fs::remove_file(next.with_extension("jss-own")).unwrap();
        write(
            root,
            "node_modules/.bin/next",
            "#!/usr/bin/env node\nconsole.log(process.env.NODE_ENV, process.argv[2]);\n",
        );
        std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o755)).unwrap();
        run(format!("{fragment}true"));
        if std::process::Command::new("node")
            .arg("-v")
            .output()
            .is_ok()
        {
            let said = run("node ../../node_modules/.bin/next build".to_owned());
            assert_eq!(said, "production build\n");
        }
        // It stands beside the schema steps, not among them.
        let with_schema: Vec<String> = std::iter::once("npm run migrate".to_owned())
            .chain(steps)
            .collect();
        let fragment = init_fragment(&with_schema, "/app").expect("a fragment");
        assert!(fragment.ends_with(&format!("true) && {NEXT_IN_PRODUCTION} && ")));
        write(root, "package.json", r#"{"dependencies":{"express":"4"}}"#);
        assert!(init_steps(root, PackageManager::Npm).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn clerk_gets_keys_of_its_own_form_and_keeps_those_that_are_set() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "package.json",
            r#"{"dependencies":{"@clerk/express":"1","@clerk/backend":"1"}}"#,
        );
        let steps = init_steps(root, PackageManager::Npm);
        let fragment = init_fragment(&steps, "/app").expect("a fragment");
        // The launching shell exports them itself, so that the app inherits them.
        let script =
            format!("{fragment}exec sh -c 'echo $CLERK_PUBLISHABLE_KEY; echo $CLERK_SECRET_KEY'");
        let output = std::process::Command::new("sh")
            .args(["-c", &script])
            .env_remove("CLERK_PUBLISHABLE_KEY")
            .env("CLERK_SECRET_KEY", "given")
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!("{CLERK_PUBLIC_VALUE}\ngiven\n")
        );
        // Next reads the publishable key under its own name.
        write(
            root,
            "package.json",
            r#"{"dependencies":{"@clerk/nextjs":"6"}}"#,
        );
        let steps = init_steps(root, PackageManager::Npm);
        assert!(steps[0].starts_with("export NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY="));
        // A package of the browser only asks nothing of the server.
        write(
            root,
            "package.json",
            r#"{"dependencies":{"@clerk/clerk-react":"5"}}"#,
        );
        assert!(init_steps(root, PackageManager::Npm).is_empty());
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
