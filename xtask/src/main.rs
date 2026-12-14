//! Development tasks for JSSpector. Run with `cargo xtask <task>`.

mod corpus;
mod replay;
mod self_heal;

use std::process::Command;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

fn parse_fraction(value: &str) -> Result<f64, String> {
    let parsed = value
        .parse::<f64>()
        .map_err(|_| "expected a number from 0 to 1".to_owned())?;
    if !parsed.is_finite() || !(0.0..=1.0).contains(&parsed) {
        return Err("expected a number from 0 to 1".to_owned());
    }
    Ok(parsed)
}

#[derive(Parser)]
#[command(name = "xtask", about = "JSSpector development tasks")]
struct Cli {
    #[command(subcommand)]
    task: Task,
}

#[derive(Subcommand)]
enum Task {
    /// Run the same checks as CI: rustfmt, clippy (warnings are errors) and the test suite.
    Ci,
    /// Score `jsspector scan` against the verified CVE-replay pairs (fetches repositories).
    Replay {
        /// Where repositories are fetched (blobless, sparse; reused between runs).
        #[arg(long, default_value = "target/replay")]
        cache: std::path::PathBuf,
        /// Score at most this many pairs.
        #[arg(long)]
        limit: Option<usize>,
        /// Only this repository (`owner/name`).
        #[arg(long)]
        repo: Option<String>,
        /// Write the JSON report here instead of stdout.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
        /// The scanner binary [default: target/release/jsspector].
        #[arg(long)]
        binary: Option<std::path::PathBuf>,
    },
    /// Fetch a corpus of repositories and scan all of it: per-repository reports,
    /// `summary.json`, and a table. With --verify, run each app in this disposable environment
    /// and include dynamic exploitation evidence.
    Corpus {
        /// The repositories: a file with `owner/name[@commit]` per line (`#` comments).
        #[arg(long, required_unless_present = "repos")]
        list: Option<std::path::PathBuf>,
        /// The repositories inline, separated by spaces: `owner/name[@commit] ...`.
        #[arg(long, conflicts_with = "list")]
        repos: Option<String>,
        /// Where repositories are fetched (reused between runs).
        #[arg(long, default_value = "target/corpus")]
        dir: std::path::PathBuf,
        /// Only fetch.
        #[arg(long, conflicts_with = "no_fetch")]
        fetch_only: bool,
        /// Scan what is already fetched.
        #[arg(long)]
        no_fetch: bool,
        /// The scanner binary [default: target/release/jsspector].
        #[arg(long)]
        binary: Option<std::path::PathBuf>,
        /// Where the reports and summary.json go.
        #[arg(long, default_value = "target/corpus-reports")]
        out: std::path::PathBuf,
        /// Scanner threads per repository.
        #[arg(long, default_value_t = 8)]
        threads: usize,
        /// Run `jsspector scan --verify=strict` and include exploitation/PoC evidence.
        #[arg(long)]
        verify: bool,
        /// Lowest finding severity to report and dynamically verify.
        #[arg(long, default_value = "low", value_parser = ["critical", "high", "medium", "low"])]
        min_severity: String,
        /// Repositories fetched at once.
        #[arg(long, default_value_t = 8)]
        jobs: usize,
        /// Print each repository's findings at or above this severity.
        #[arg(long, value_name = "SEVERITY")]
        show: Option<String>,
        /// A previous summary.json: print the repositories whose counts changed.
        #[arg(long, value_name = "SUMMARY")]
        compare: Option<std::path::PathBuf>,
    },
    /// Grow JSSpector against the historical exploitability benchmark. Missing detections and
    /// failed reproductions are offered to a repair agent in an isolated scanner worktree; only repairs
    /// that detect and exploit the exact pinned case are applied to this checkout.
    SelfHeal {
        /// Historical exploitability benchmark.
        #[arg(
            long,
            default_value = "target/self-heal/exploitability-regressions.json"
        )]
        bench: std::path::PathBuf,
        /// Durable replay identities updated after successful verification.
        #[arg(long, default_value = "corpus/regressions/exploitability-targets.json")]
        targets: std::path::PathBuf,
        /// Checkout, issue-snapshot and diagnostic cache.
        #[arg(long, default_value = "target/self-heal")]
        cache: std::path::PathBuf,
        /// Optional shared checkout and issue-snapshot cache. Diagnostics remain isolated under
        /// `--cache`, while A/B configurations reuse identical pinned inputs from this directory.
        #[arg(long)]
        hydration_cache: Option<std::path::PathBuf>,
        /// Only recover this historical finding ID.
        #[arg(long, conflicts_with = "repo")]
        case: Option<String>,
        /// Recover unresolved historical findings only for this owner/repository.
        #[arg(long, value_name = "OWNER/REPO", conflicts_with = "case")]
        repo: Option<String>,
        /// Recover at most this many unresolved cases.
        #[arg(long)]
        limit: Option<usize>,
        /// Diagnostic cases evaluated concurrently. Repair mode remains serialized.
        #[arg(long, default_value_t = 1)]
        jobs: usize,
        /// Audit every exploitable benchmark case, including identities already recovered by an
        /// earlier self-heal generation. Intended for release/backfill measurement.
        #[arg(long, requires = "no_repair")]
        all_cases: bool,
        /// Include reviewed false-positive and not-reproduced fixtures in a diagnostic audit.
        /// A negative fixture passes only when it remains unverified; it is never repaired.
        #[arg(long, requires_all = ["no_repair", "all_cases"])]
        include_negative_cases: bool,
        /// Audit only cases whose Satori snapshot did not already contain a proven fix.
        #[arg(long, requires_all = ["no_repair", "all_cases"])]
        missing_fixes: bool,
        /// Measure exploitation only. By default diagnostic audits also attempt and measure fixes.
        #[arg(long, requires = "no_repair")]
        no_fix: bool,
        /// Sonnet fix candidates attempted for each verified exploit.
        #[arg(long, default_value_t = 3, requires = "no_repair")]
        fix_attempts: usize,
        /// Per-finding fix proof budget in seconds.
        #[arg(long, default_value_t = 1200, requires = "no_repair")]
        fix_timeout: u64,
        /// Model used for fix generation during an end-to-end audit.
        #[arg(long, default_value = "claude-sonnet-5-5", requires = "no_repair")]
        fix_model: String,
        /// Record exact replay examples in a private store while staging anonymous public recipes.
        #[arg(long, requires = "no_repair")]
        learn_fixes: bool,
        /// Directory for anonymous fix and exploit recipe stages.
        #[arg(long, requires = "no_repair")]
        stage_recipes: Option<std::path::PathBuf>,
        /// Run the same single-Opus adversarial review used by online publication.
        #[arg(long, requires_all = ["no_repair", "stage_recipes"])]
        peer_review: bool,
        /// Opus peer-review budget per finding in seconds.
        #[arg(long, default_value_t = 600, requires = "peer_review")]
        peer_review_timeout: u64,
        /// Update existing Satori findings with peer-approved proven fixes.
        #[arg(long, requires = "peer_review")]
        sync_fixes: bool,
        /// Merge peer-approved anonymous stages into this checkout's public recipe corpora.
        #[arg(long, requires = "peer_review")]
        promote_stages: bool,
        /// Previous audit.json. Fail if exploit or proven-fix coverage regresses.
        #[arg(long, requires = "no_repair")]
        baseline_audit: Option<std::path::PathBuf>,
        /// Prebuilt scanner used for a read-only release/reference audit. The harness records its
        /// version and digest and adapts to flags supported by that exact binary.
        #[arg(long, requires = "no_repair")]
        scanner: Option<std::path::PathBuf>,
        /// Required proven-fix coverage, as a fraction from 0 to 1.
        #[arg(long, value_parser = parse_fraction, requires = "no_repair")]
        minimum_fix_rate: Option<f64>,
        /// Private machine-readable diagnostic report [default: <cache>/audit.json].
        #[arg(long)]
        audit_output: Option<std::path::PathBuf>,
        /// Validate and diagnose, but never invoke the repair agent or modify this checkout.
        #[arg(long)]
        no_repair: bool,
        /// Push validated automatic commits to the configured upstream branch. If the remote moved,
        /// rebase once, rerun all gates, and retry without overwriting remote work.
        #[arg(long, conflicts_with = "no_repair")]
        push: bool,
        /// Maximum repair attempts per case.
        #[arg(long, default_value_t = 3)]
        repair_attempts: usize,
        /// Model used for generic scanner repairs.
        #[arg(long, default_value = "claude-sonnet-5-5", hide = true)]
        repair_model: String,
        /// Effort used for generic scanner repairs.
        #[arg(long, default_value = "high", hide = true)]
        repair_effort: String,
        /// Maximum agent turns in one repair attempt.
        #[arg(long, default_value_t = 160, hide = true)]
        repair_max_turns: usize,
        /// Shared wall-clock repair budget per case, in seconds.
        #[arg(long, default_value_t = 2400)]
        repair_budget: u64,
    },
    /// Promote anonymous learned exploit/fix recipes as a patch release. This is the data-evolution
    /// half of JSSpector's evolve loop; exact replay examples are never staged.
    PromoteRecipes {
        /// Commit and validate locally without publishing the branch and release tag.
        #[arg(long)]
        no_push: bool,
    },
}

fn main() -> Result<()> {
    match Cli::parse().task {
        Task::Ci => ci(),
        Task::Replay {
            cache,
            limit,
            repo,
            out,
            binary,
        } => {
            let root = workspace_root()?;
            let cache = if cache.is_absolute() {
                cache
            } else {
                root.join(cache)
            };
            replay::run(&replay::Options {
                root,
                cache,
                limit,
                repo,
                out,
                binary,
            })
        }
        Task::Corpus {
            list,
            repos,
            dir,
            fetch_only,
            no_fetch,
            binary,
            out,
            threads,
            verify,
            min_severity,
            jobs,
            show,
            compare,
        } => {
            let root = workspace_root()?;
            let text = match (&list, repos) {
                (Some(path), _) => std::fs::read_to_string(path)
                    .with_context(|| format!("read {}", path.display()))?,
                (None, Some(repos)) => repos,
                (None, None) => bail!("give --list or --repos"),
            };
            let repos = corpus::parse_list(&text)?;
            if repos.is_empty() {
                bail!("the corpus list is empty");
            }
            let absolute = |path: std::path::PathBuf| {
                if path.is_absolute() {
                    path
                } else {
                    root.join(path)
                }
            };
            corpus::run(&corpus::Options {
                repos,
                dir: absolute(dir),
                fetch: !no_fetch,
                scan: !fetch_only,
                binary: absolute(binary.unwrap_or_else(|| "target/release/jsspector".into())),
                out: absolute(out),
                threads,
                verify,
                min_severity,
                jobs,
                show,
                compare,
            })
        }
        Task::SelfHeal {
            bench,
            targets,
            cache,
            hydration_cache,
            case,
            repo,
            limit,
            jobs,
            all_cases,
            include_negative_cases,
            missing_fixes,
            no_fix,
            fix_attempts,
            fix_timeout,
            fix_model,
            learn_fixes,
            stage_recipes,
            peer_review,
            peer_review_timeout,
            sync_fixes,
            promote_stages,
            baseline_audit,
            scanner,
            minimum_fix_rate,
            audit_output,
            no_repair,
            push,
            repair_attempts,
            repair_model,
            repair_effort,
            repair_max_turns,
            repair_budget,
        } => {
            let root = workspace_root()?;
            let absolute = |path: std::path::PathBuf| {
                if path.is_absolute() {
                    path
                } else {
                    root.join(path)
                }
            };
            let bench = absolute(bench);
            let targets = absolute(targets);
            let cache = absolute(cache);
            let hydration_cache = hydration_cache.map(absolute);
            let audit_output = audit_output.map(absolute);
            let stage_recipes = stage_recipes.map(absolute);
            let baseline_audit = baseline_audit.map(absolute);
            let scanner = scanner.map(absolute);
            self_heal::run(&self_heal::Options {
                root,
                bench,
                targets,
                cache,
                hydration_cache,
                case,
                repo,
                limit,
                jobs,
                all_cases,
                include_negative_cases,
                missing_fixes,
                no_fix,
                fix_attempts,
                fix_timeout: std::time::Duration::from_secs(fix_timeout),
                fix_model,
                learn_fixes,
                stage_recipes,
                peer_review,
                peer_review_timeout: std::time::Duration::from_secs(peer_review_timeout),
                sync_fixes,
                promote_stages,
                baseline_audit,
                scanner,
                minimum_fix_rate,
                audit_output,
                repair: !no_repair,
                push,
                repair_attempts,
                repair_model,
                repair_effort,
                repair_max_turns,
                repair_budget: std::time::Duration::from_secs(repair_budget),
            })
        }
        Task::PromoteRecipes { no_push } => {
            let root = workspace_root()?;
            self_heal::promote_recipes(&root, !no_push)
        }
    }
}

fn is_workspace_root(path: &std::path::Path) -> bool {
    path.join("Cargo.toml").is_file()
        && path.join("xtask/Cargo.toml").is_file()
        && path.join("crates/jsspector/Cargo.toml").is_file()
}

fn workspace_root_from(start: &std::path::Path) -> Option<std::path::PathBuf> {
    start
        .ancestors()
        .find(|candidate| is_workspace_root(candidate))
        .map(std::path::Path::to_path_buf)
}

/// Resolve the checkout at runtime. A compile-time `CARGO_MANIFEST_DIR` can name a different
/// worktree when several clones deliberately share one Cargo target directory.
fn workspace_root() -> Result<std::path::PathBuf> {
    if let Some(explicit) = std::env::var_os("JSSPECTOR_SOURCE_ROOT") {
        let explicit = std::path::PathBuf::from(explicit);
        if !is_workspace_root(&explicit) {
            bail!(
                "JSSPECTOR_SOURCE_ROOT is not a JSSpector workspace: {}",
                explicit.display()
            );
        }
        return Ok(explicit);
    }
    let current = std::env::current_dir().context("read current directory")?;
    if let Some(root) = workspace_root_from(&current) {
        return Ok(root);
    }
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .filter(|candidate| is_workspace_root(candidate))
        .map(std::path::Path::to_path_buf)
        .context("locate the JSSpector workspace; run xtask inside it or set JSSPECTOR_SOURCE_ROOT")
}

fn ci() -> Result<()> {
    packs_only()?;
    cargo(&["fmt", "--all", "--check"])?;
    cargo(&[
        "clippy",
        "--workspace",
        "--all-targets",
        "--locked",
        "--",
        "-D",
        "warnings",
    ])?;
    cargo(&["test", "--workspace", "--locked"])?;
    eprintln!("xtask ci: all checks passed");
    Ok(())
}

/// Engine files that must not hold framework or library knowledge.
const ENGINE_FILES: &[&str] = &[
    "crates/jss-frontend/src/taint/mod.rs",
    "crates/jss-frontend/src/taint/guards.rs",
];

/// Generic labels the engine may use although a pack also mentions them.
const ENGINE_LABELS: &[&str] = &[
    // The engine reads regex literals and `new RegExp(...)` itself; the regex pack lists the
    // constructor as a ReDoS sink.
    "RegExp",
    // Source-kind labels.
    "stored",
    "http",
    "socket",
    "param",
    "context",
    // JavaScript itself (CommonJS, dynamic import).
    "exports",
    "require",
    "import",
    // Pack schema vocabulary.
    "all",
    "first",
    "second",
    "after-first",
    "input",
    "callback",
    "last-callback",
    "object-of-functions",
    "resolver-map",
    // Generic HTTP and handler vocabulary shared by many runtimes and packs.
    "GET",
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "request",
    "handler",
    "route",
    "methods",
    "middlewares",
    "auth",
    "protect",
    "preHandler",
    "upgrade",
    "fetch",
    // Built-in JavaScript collection and event method names.
    "sort",
    "reverse",
    "filter",
    "slice",
    "concat",
    "once",
    "addListener",
];

/// The plan's rule: all framework knowledge lives in the YAML packs. Fails when a string literal
/// in the engine (outside its tests) is a name some pack lists.
fn packs_only() -> Result<()> {
    let root = workspace_root()?;
    let mut names = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir(root.join("packs")).context("packs/")? {
        let text = std::fs::read_to_string(entry?.path())?;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("");
            // Values only: list items and the right side of `key: value`.
            let values = match line.split_once(':') {
                Some((_, rest)) => rest,
                None => line,
            };
            for word in values.split(|c: char| !(c.is_alphanumeric() || "_$./-".contains(c))) {
                if word.len() > 2 && !word.chars().all(|c| c.is_ascii_digit()) {
                    names.insert(word.to_owned());
                }
            }
        }
    }
    let mut offenders = Vec::new();
    for file in ENGINE_FILES {
        let text = std::fs::read_to_string(root.join(file))?;
        let engine = text.split("\nmod tests {").next().unwrap_or(&text);
        for (number, line) in engine.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            for literal in line.split('"').skip(1).step_by(2) {
                if names.contains(literal) && !ENGINE_LABELS.contains(&literal) {
                    offenders.push(format!("{file}:{}: \"{literal}\"", number + 1));
                }
            }
        }
    }
    if !offenders.is_empty() {
        bail!(
            "framework names in the engine (move them to a pack):\n{}",
            offenders.join("\n")
        );
    }
    eprintln!("xtask ci: the engine holds no pack names");
    Ok(())
}

/// Runs a cargo subcommand with the same cargo binary that launched xtask.
fn cargo(args: &[&str]) -> Result<()> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    eprintln!("$ cargo {}", args.join(" "));
    let status = Command::new(&cargo)
        .args(args)
        .status()
        .with_context(|| format!("failed to run {cargo}"))?;
    if !status.success() {
        bail!("`cargo {}` failed ({status})", args.join(" "));
    }
    Ok(())
}

#[cfg(test)]
mod workspace_tests {
    use super::*;

    #[test]
    fn runtime_workspace_resolution_follows_the_invoking_checkout() -> Result<()> {
        let checkout = tempfile::tempdir()?;
        std::fs::create_dir_all(checkout.path().join("xtask/src"))?;
        std::fs::create_dir_all(checkout.path().join("crates/jsspector"))?;
        for path in [
            checkout.path().join("Cargo.toml"),
            checkout.path().join("xtask/Cargo.toml"),
            checkout.path().join("crates/jsspector/Cargo.toml"),
        ] {
            std::fs::write(path, "[package]\nname='fixture'\nversion='0.0.0'\n")?;
        }

        assert_eq!(
            workspace_root_from(&checkout.path().join("xtask/src")),
            Some(checkout.path().to_path_buf())
        );
        Ok(())
    }
}
