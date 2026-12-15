//! `scan --verify`: confirm a finding by running the scanned app in a throwaway Docker container,
//! or directly inside an already-disposable job sandbox, and sending the request the finding
//! implies. Opt-in; nothing here runs without `--verify`.
//!
//! The work splits in two: [`plan`] and [`payload`] decide what to send and how to recognize a
//! hit, with no I/O (unit-tested directly); [`sandbox`] builds the image, starts the app with no
//! network reach beyond a marker service, sends the requests and tears everything down. A
//! finding the planner cannot drive is reported `skipped` with the reason, never a false
//! "clean".

mod browser;
mod exploit_recipe_runtime;
mod exploit_recipes;
mod fix;
mod mcp;
mod payload;
mod plan;
mod recipe_runtime;
mod recipes;
mod reflected;
mod sandbox;
mod services;
mod sink_binding;
mod startup;
mod stdio;

use jss_core::{Finding, VulnClass};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ExploitPlanFile {
    schema_version: u8,
    #[serde(default)]
    ranking: Vec<String>,
    #[serde(default)]
    findings: std::collections::BTreeMap<String, ExploitHint>,
}

/// A model may suggest only request routing and shape. It cannot provide an oracle, change the
/// vulnerability class, or declare success; the ordinary sink binding and dynamic controls remain
/// authoritative.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ExploitHint {
    method: Option<String>,
    path: Option<String>,
    entry: Option<ExploitEntryHint>,
    #[serde(default)]
    siblings: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExploitEntryHint {
    kind: String,
    name: Option<String>,
}

const VERIFY_PROGRESS_PREFIX: &str = "@@JSSPECTOR_VERIFY@@";
static VERIFY_PROGRESS_EPOCH: OnceLock<Instant> = OnceLock::new();

/// Seconds a candidate may keep probing once its app is ready, without a sink signal (a sink hit
/// or part of the canary), before the verifier stops sending its payloads and moves on to the next
/// candidate. The online controller sets it a little under its own per-candidate watchdog: that
/// watchdog can only kill the whole verification, which loses every candidate still queued behind
/// the slow one. Unset, probing is unbounded.
const PROBE_BUDGET_ENV: &str = "JSS_VERIFY_PROBE_BUDGET_S";

/// How many budgets a candidate gets from its first sink signal. Of 230 timed verified exploits
/// in the online runs, 95% reproduced within 10s of the first signal and the slowest within 241s;
/// a sink the app executes on every request, whatever the payload, signals on every request too,
/// and once let one candidate probe until the whole repository's time ran out, twice.
const PROBE_SIGNAL_BUDGETS: u32 = 2;

/// The running candidate's probing deadline, and whether a request was refused because it passed.
#[derive(Clone, Copy)]
struct ProbeClock {
    deadline: Option<Instant>,
    budget: Duration,
    spent: bool,
    signaled: bool,
}

thread_local! {
    // Candidates are verified one at a time on one thread, and the clock follows the same progress
    // events the controller's watchdog follows, so the two agree on when a candidate's time is up.
    static PROBE_CLOCK: std::cell::Cell<ProbeClock> = const {
        std::cell::Cell::new(ProbeClock {
            deadline: None,
            budget: Duration::ZERO,
            spent: false,
            signaled: false,
        })
    };
}

fn probe_budget() -> Option<Duration> {
    std::env::var(PROBE_BUDGET_ENV)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
}

fn track_probe_clock(event: &str, evidence: Option<&str>, budget: Option<Duration>) {
    PROBE_CLOCK.with(|clock| {
        let mut state = clock.get();
        match event {
            "candidate_started" => {
                state = ProbeClock {
                    deadline: None,
                    budget: Duration::ZERO,
                    spent: false,
                    signaled: false,
                };
            }
            "app_ready" => {
                state.deadline = budget.map(|budget| Instant::now() + budget);
                state.budget = budget.unwrap_or(Duration::ZERO);
            }
            // The first sink signal restarts the clock with PROBE_SIGNAL_BUDGETS budgets, once;
            // an answered request alone (`route_reachable`) earns nothing.
            "positive_evidence" if evidence != Some("route_reachable") => {
                if state.signaled {
                    return;
                }
                state.signaled = true;
                state.deadline = state.deadline.map(|deadline| {
                    deadline.max(Instant::now() + state.budget * PROBE_SIGNAL_BUDGETS)
                });
            }
            "fix_started" => state.deadline = None,
            _ => return,
        }
        clock.set(state);
    });
}

/// Whether the running candidate's probing time is up. Each refusal is remembered, so its verdict
/// can say the payloads were not all sent.
fn probe_budget_refuses() -> bool {
    PROBE_CLOCK.with(|clock| {
        let mut state = clock.get();
        let refused = state
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline);
        if refused {
            state.spent = true;
            clock.set(state);
        }
        refused
    })
}

/// A candidate whose probing ran out of time did not send every payload, so a negative result is
/// not evidence: it is reported as skipped, with the reason, never as not reproduced.
fn qualify_probe_budget(outcome: Outcome) -> Outcome {
    let state = PROBE_CLOCK.with(std::cell::Cell::get);
    match outcome {
        Outcome::Verified { .. } => outcome,
        _ if state.spent && state.signaled => Outcome::Skipped {
            reason: format!(
                "probing stopped {}s after the first sink signal without reproducing it; the remaining payloads were not sent",
                (state.budget * PROBE_SIGNAL_BUDGETS).as_secs()
            ),
        },
        _ if state.spent => Outcome::Skipped {
            reason: format!(
                "probing stopped at its {}s time budget with no sink signal; the remaining payloads were not sent",
                state.budget.as_secs()
            ),
        },
        other => other,
    }
}

fn emit_verify_progress(event: &str, finding: Option<&Finding>, evidence: Option<&str>) {
    emit_verify_progress_timed(event, finding, evidence, None);
}

fn emit_verify_progress_timed(
    event: &str,
    finding: Option<&Finding>,
    evidence: Option<&str>,
    duration: Option<Duration>,
) {
    emit_verify_progress_detailed(event, finding, evidence, duration, &[]);
}

fn emit_verify_progress_detailed(
    event: &str,
    finding: Option<&Finding>,
    evidence: Option<&str>,
    duration: Option<Duration>,
    attributes: &[(&str, serde_json::Value)],
) {
    track_probe_clock(event, evidence, probe_budget());
    startup::track(event, startup::budget_from_env());
    if std::env::var_os("JSS_VERIFY_PROGRESS").is_none() {
        return;
    }
    let elapsed = VERIFY_PROGRESS_EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis();
    let mut payload = serde_json::json!({
        "schema": 1,
        "event": event,
        "elapsed_ms": elapsed,
    });
    if let serde_json::Value::Object(fields) = &mut payload {
        if let Some(finding) = finding {
            fields.insert(
                "fingerprint".to_owned(),
                serde_json::Value::String(finding.fingerprint.clone()),
            );
        }
        if let Some(evidence) = evidence {
            fields.insert(
                "evidence".to_owned(),
                serde_json::Value::String(evidence.to_owned()),
            );
        }
        if let Some(duration) = duration {
            fields.insert(
                "duration_ms".to_owned(),
                serde_json::Value::from(duration.as_millis() as u64),
            );
        }
        for (name, value) in attributes {
            fields.insert((*name).to_owned(), value.clone());
        }
    }
    eprintln!("{VERIFY_PROGRESS_PREFIX}{payload}");
}

fn emit_recipe_progress(
    kind: &str,
    id: &str,
    event: &str,
    finding: &Finding,
    outcome: Option<&str>,
    duration: Option<Duration>,
) {
    let mut attributes = vec![
        ("recipe_kind", serde_json::Value::String(kind.to_owned())),
        ("recipe_id", serde_json::Value::String(id.to_owned())),
        ("recipe_event", serde_json::Value::String(event.to_owned())),
    ];
    if let Some(outcome) = outcome {
        attributes.push(("outcome", serde_json::Value::String(outcome.to_owned())));
    }
    emit_verify_progress_detailed(
        "recipe_progress",
        Some(finding),
        None,
        duration,
        &attributes,
    );
}

fn deterministic_fix_recipe(strategy: &str) -> Option<&str> {
    strategy.strip_prefix("deterministic-recipe:")
}

fn outcome_name(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Verified { .. } => "verified",
        Outcome::NotReproduced { .. } => "not-reproduced",
        Outcome::Skipped { .. } => "skipped",
    }
}

fn prove_fix_with_progress(
    target: fix::Target<'_>,
    finding: &Finding,
    root: &std::path::Path,
    outcome: &Outcome,
    options: &FixOptions,
) -> FixOutcome {
    let started = Instant::now();
    emit_verify_progress("fix_started", Some(finding), None);
    let result = fix::prove(target, finding, root, outcome, options);
    let rejected = match &result {
        FixOutcome::Proven { rejected, .. } | FixOutcome::Unproven { rejected, .. } => {
            rejected.as_slice()
        }
        FixOutcome::Unsupported { .. } => &[],
    };
    for attempt in rejected {
        if let Some(id) = deterministic_fix_recipe(&attempt.strategy) {
            emit_recipe_progress("fix", id, "attempt", finding, None, None);
            emit_recipe_progress("fix", id, "fix_materialized", finding, None, None);
            emit_recipe_progress(
                "fix",
                id,
                "proof_rejected",
                finding,
                Some(&attempt.reason),
                None,
            );
        }
    }
    if let FixOutcome::Proven { strategy, .. } = &result
        && let Some(id) = deterministic_fix_recipe(strategy)
    {
        emit_recipe_progress("fix", id, "attempt", finding, None, None);
        emit_recipe_progress("fix", id, "fix_materialized", finding, None, None);
        emit_recipe_progress(
            "fix",
            id,
            "fix_proven",
            finding,
            Some("proven"),
            Some(started.elapsed()),
        );
    }
    let attributes = match &result {
        FixOutcome::Proven {
            strategy,
            model,
            attempts,
            ..
        } => vec![
            ("outcome", serde_json::Value::String("proven".to_owned())),
            ("strategy", serde_json::Value::String(strategy.clone())),
            ("attempts", serde_json::Value::from(*attempts as u64)),
            (
                "model",
                model.as_ref().map_or(serde_json::Value::Null, |model| {
                    serde_json::Value::String(model.clone())
                }),
            ),
        ],
        FixOutcome::Unproven { attempts, .. } => vec![
            ("outcome", serde_json::Value::String("unproven".to_owned())),
            ("attempts", serde_json::Value::from(*attempts as u64)),
        ],
        FixOutcome::Unsupported { .. } => vec![(
            "outcome",
            serde_json::Value::String("unsupported".to_owned()),
        )],
    };
    emit_verify_progress_detailed(
        "fix_finished",
        Some(finding),
        Some(match &result {
            FixOutcome::Proven { .. } => "proven",
            FixOutcome::Unproven { .. } => "unproven",
            FixOutcome::Unsupported { .. } => "unsupported",
        }),
        Some(started.elapsed()),
        &attributes,
    );
    result
}

pub use exploit_recipes::promote_staged_recipe as promote_staged_exploit_recipe;
pub use fix::{FixOptions, FixOutcome};
pub use recipes::promote_staged_recipe;

/// Public exploit knowledge is always tried before a model-proposed request shape. `stage` is
/// controller-owned and receives only anonymous request-shape or proof-family knowledge from a
/// verified result.
#[derive(Debug, Clone, Default)]
pub struct ExploitOptions {
    pub recipes: Option<std::path::PathBuf>,
    pub allow_unpublished_recipes: bool,
    pub stage: Option<std::path::PathBuf>,
}

/// Order parsed-URL fields by how strongly they identify the value that reaches the sink.
///
/// SSRF usually exposes its carrier directly as a URL-shaped field in the request handler, while
/// filesystem and execution sinks commonly receive a broad parsed-query object through a helper
/// (`listFolders(options)` -> `options.q`). In the latter case the helper-local member is much
/// closer to the sink than unrelated members read elsewhere in a monolithic router. Preserve
/// source order within each group and deduplicate across them.
fn ordered_url_query_params(
    class: VulnClass,
    direct: Vec<String>,
    forwarded: Vec<String>,
) -> Vec<String> {
    let forwarded_first = matches!(
        class,
        VulnClass::PathTraversal | VulnClass::CommandInjection | VulnClass::CodeInjection
    );
    let (first, second) = if forwarded_first {
        (forwarded, direct)
    } else {
        (direct, forwarded)
    };
    let mut ordered = Vec::new();
    for param in first.into_iter().chain(second) {
        if !ordered.contains(&param) {
            ordered.push(param);
        }
    }
    ordered
}

/// Runs verified apps in this already-disposable environment (a CI or Satori job) instead of a
/// Docker container: `scan --local`.
pub fn use_local_runtime() {
    sandbox::request_local_runtime();
}

/// A negative-control request and the response it produced. Differential verifiers attach these to
/// the reproduction so a downstream reviewer can audit the claimed contrast instead of seeing only
/// the successful leg.
#[derive(Debug, Clone, Serialize)]
pub struct ControlObservation {
    pub label: String,
    pub method: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    pub response: String,
}

/// What verification concluded about one finding.
// Successful verification carries the complete auditable PoC. Keeping it inline avoids an
// allocation on every result and preserves the simple outcome API used throughout the verifier.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum Outcome {
    /// The app reproduced the finding; `how` names the request that did it.
    Verified { how: String, poc: Reproduction },
    /// Every derived request was sent and none tripped the marker.
    NotReproduced { tried: usize },
    /// The finding was not driven; `reason` says why.
    Skipped { reason: String },
}

/// The exact request that reproduced a finding plus a copyable, parameterized command and the
/// signal the sandbox observed. Keeping this in the JSON report makes `verified` independently
/// auditable instead of forcing callers to infer a proof from debug stderr.
#[derive(Debug, Clone, Serialize)]
pub struct Reproduction {
    pub command: String,
    pub method: String,
    pub target: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    pub evidence: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub response: String,
    /// The stdout of `command` when JSSpector executed that exact command again. The transcript is
    /// either an independently oracle-checked reproduction or, for a state/callback oracle, bound
    /// to the statically selected sink during the same request. Absent on protocol-specific
    /// reproductions whose displayed helper command is not itself the executed transport.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    /// The corresponding stderr. `Some("")` is intentionally serialized: it proves the command was
    /// captured and produced no diagnostic, rather than that no transcript exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// `oracle-proof` means the exact command independently reproduced the response signal and
    /// traversed the statically selected sink. `sink-bound-transcript` means a state/callback oracle
    /// proved the exploit separately and this exact command succeeded while traversing that sink.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_safety: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub controls: Vec<ControlObservation>,
}

impl Reproduction {
    /// The proof that may leave the verifier process. Every field comes from the isolated
    /// verification sandbox and is evidence an operator needs to audit the finding, so preserve it
    /// verbatim. Infrastructure credentials must be kept out of this structure at collection time.
    pub fn report_safe(&self) -> Self {
        self.clone()
    }
}

/// Headers whose values carry an authenticated session. This is used only while constructing
/// negative controls and multi-step reproductions; report serialization preserves their values.
const CREDENTIAL_HEADERS: [&str; 9] = [
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-access-token",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
];
fn credential_header(name: &str) -> bool {
    CREDENTIAL_HEADERS
        .iter()
        .any(|header| name.trim().eq_ignore_ascii_case(header))
}

impl Outcome {
    /// A short, stable label for a report property: `verified`, `not-reproduced` or `skipped`.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Verified { .. } => "verified",
            Self::NotReproduced { .. } => "not-reproduced",
            Self::Skipped { .. } => "skipped",
        }
    }
}

/// A finding's verdict, for the report.
#[derive(Debug, Clone)]
pub struct Verdict {
    pub fingerprint: String,
    pub entry: Option<String>,
    pub class: String,
    pub outcome: Outcome,
    /// The proven fix (or why there is none), when the finding verified and fixes are enabled.
    pub fix: Option<FixOutcome>,
    /// `native`, `recipe`, or `ai`; success is still decided by the ordinary dynamic oracle.
    pub exploit_strategy: String,
    /// The anonymous public recipe that produced the verified request, when one did.
    pub exploit_recipe: Option<String>,
}

/// How a run should behave when the selected execution runtime is not reachable.
pub enum Missing {
    /// Mark every finding skipped (the default: `--verify` is best-effort).
    Skip,
    /// Fail the command (`--verify=strict`): the user asked to verify and means it.
    Fail,
}

fn exploit_hints() -> std::collections::BTreeMap<String, ExploitHint> {
    let Some(path) = std::env::var_os("JSS_EXPLOIT_PLAN") else {
        return std::collections::BTreeMap::new();
    };
    let Ok(metadata) = std::fs::metadata(&path) else {
        return std::collections::BTreeMap::new();
    };
    if metadata.len() > 1024 * 1024 {
        return std::collections::BTreeMap::new();
    }
    let Ok(bytes) = std::fs::read(path) else {
        return std::collections::BTreeMap::new();
    };
    let Ok(plan) = serde_json::from_slice::<ExploitPlanFile>(&bytes) else {
        return std::collections::BTreeMap::new();
    };
    if plan.schema_version != 1 {
        return std::collections::BTreeMap::new();
    }
    let _ = plan.ranking;
    plan.findings
}

fn safe_hint_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'[' | b']')
        })
}

fn hinted_method(value: &str) -> Option<plan::Method> {
    Some(match value.to_ascii_uppercase().as_str() {
        "GET" => plan::Method::Get,
        "POST" => plan::Method::Post,
        "PUT" => plan::Method::Put,
        "PATCH" => plan::Method::Patch,
        "DELETE" => plan::Method::Delete,
        "ANY" => plan::Method::Any,
        "USE" => plan::Method::Use,
        _ => return None,
    })
}

fn hinted_entry(value: &ExploitEntryHint) -> Option<plan::Entry> {
    let name = value.name.as_deref();
    Some(match value.kind.as_str() {
        "query" if name.is_some_and(safe_hint_name) => plan::Entry::Query(name?.to_owned()),
        "body" if name.is_none_or(safe_hint_name) => plan::Entry::Body(name.map(str::to_owned)),
        "path" if name.is_some_and(safe_hint_name) => plan::Entry::PathParam(name?.to_owned()),
        "header" if name.is_some_and(safe_hint_name) => plan::Entry::Header(name?.to_owned()),
        "url" if name.is_none() => plan::Entry::Url,
        _ => return None,
    })
}

fn alternative_plan(base: &plan::Plan, hint: &ExploitHint) -> Option<plan::Plan> {
    let mut alternative = base.clone();
    let probe = match &mut alternative {
        plan::Plan::Http(probe) => probe,
        _ => return None,
    };
    if let Some(method) = hint.method.as_deref().and_then(hinted_method) {
        probe.method = method;
    }
    if let Some(path) = hint
        .path
        .as_deref()
        .filter(|path| path.starts_with('/') && path.len() <= 512)
    {
        probe.path = path.to_owned();
    }
    if let Some(entry) = hint.entry.as_ref().and_then(hinted_entry) {
        probe.entry = entry;
    }
    for (name, value) in hint.siblings.iter().take(16) {
        if !safe_hint_name(name) || value.len() > 256 {
            continue;
        }
        match probe
            .siblings
            .iter_mut()
            .find(|(existing, _)| existing == name)
        {
            Some(slot) => slot.1 = value.clone(),
            None => probe.siblings.push((name.clone(), value.clone())),
        }
    }
    (alternative != *base).then_some(alternative)
}

#[derive(Debug, Clone)]
enum AlternativeSource {
    Recipe(String),
    Ai(ExploitHint),
}

#[derive(Debug, Clone)]
struct AlternativePlan {
    plan: plan::Plan,
    source: AlternativeSource,
}

#[derive(Debug, Clone)]
struct ExploitPreference {
    recipe: String,
    oracle_profile: String,
}

#[derive(Debug, Clone, Default)]
struct ExploitCandidates {
    /// The native planner could not identify a request entry, so a promoted typed recipe rebuilt
    /// the primary plan from current-checkout evidence.  Kept separate from alternatives so every
    /// later enrichment pass applies to the rescued plan too.
    primary_recipe: Option<String>,
    preferred: Option<ExploitPreference>,
    alternatives: Vec<AlternativePlan>,
}

/// Verifies `findings` against the app rooted at `root`. Returns one verdict per finding, in the
/// same order. Builds at most one HTTP image and one browser image, reused across findings.
pub fn run_configured(
    root: &std::path::Path,
    findings: &[Finding],
    missing: Missing,
    fix_options: &FixOptions,
    exploit_options: &ExploitOptions,
) -> Result<Vec<Verdict>, String> {
    run_with_policy(root, findings, missing, fix_options, exploit_options, false)
}

/// [`run_configured`], but once one selected finding is reproduced, return skipped verdicts for
/// the rest.
/// This is used by corpus/backlog verification, where one proven TP is enough to advance the
/// repository and spending the remaining runtime budget cannot change that decision.
pub fn run_until_first_configured(
    root: &std::path::Path,
    findings: &[Finding],
    missing: Missing,
    fix_options: &FixOptions,
    exploit_options: &ExploitOptions,
) -> Result<Vec<Verdict>, String> {
    run_with_policy(root, findings, missing, fix_options, exploit_options, true)
}

fn run_with_policy(
    root: &std::path::Path,
    findings: &[Finding],
    missing: Missing,
    fix_options: &FixOptions,
    exploit_options: &ExploitOptions,
    stop_after_verified: bool,
) -> Result<Vec<Verdict>, String> {
    if let Some(reason) = sandbox::local_runtime_refusal() {
        return Err(reason.to_owned());
    }
    // A custom or convention-based router may leave a handler without an inventory entry. For an
    // HTTP finding, try a conservative route derived from a recognized controller/routes tree.
    // A wrong guess can only fail to reproduce; it never creates a verified outcome by itself.
    let owned: Vec<Finding> = findings
        .iter()
        .map(|finding| {
            if finding.entry.is_none() && finding.source.kind == "http" {
                // A conventional routing directory, or — failing that — a route the module registers
                // on a host-provided web-server service (`webServer.register({ path, handler })`), for
                // a plug-in that publishes no inventory entry. Either only creates a request
                // candidate; a wrong guess can still only fail to reproduce.
                let entry = plan::derive_http_entry(finding).or_else(|| {
                    std::fs::read_to_string(root.join(&finding.file))
                        .ok()
                        .and_then(|source| plan::registered_route_entry(&source))
                });
                if let Some(entry) = entry {
                    let mut derived = finding.clone();
                    derived.entry = Some(entry);
                    return derived;
                }
            }
            finding.clone()
        })
        .collect();
    let findings = owned.as_slice();
    // Plan each finding, giving the planner the handler's own source so it can resolve a request
    // input the finding only names coarsely (a `req.headers` source whose specific header the
    // handler reads in a host/URL position).
    let mut plans: Vec<Result<plan::Plan, plan::Skip>> = findings
        .iter()
        .map(|finding| {
            let source = std::fs::read_to_string(root.join(&finding.file)).ok();
            plan::plan_with_source(finding, source.as_deref())
        })
        .collect();
    let recipes = exploit_recipes::Book::published(
        exploit_options.recipes.as_deref(),
        exploit_options.allow_unpublished_recipes,
    );
    let mut primary_recipes = vec![None; plans.len()];
    for ((finding, planned), primary_recipe) in findings
        .iter()
        .zip(plans.iter_mut())
        .zip(primary_recipes.iter_mut())
    {
        if planned.is_ok() {
            continue;
        }
        for recipe in recipes.lookup_without_base(root, finding) {
            emit_recipe_progress("exploit", recipe.id(), "match", finding, None, None);
            let Some(resolved) = recipe.resolve_without_base(root, finding) else {
                continue;
            };
            emit_recipe_progress("exploit", recipe.id(), "plan_rescued", finding, None, None);
            *primary_recipe = Some(resolved.id);
            *planned = Ok(resolved.plan);
            break;
        }
    }
    // A coarse whole-query source can be forwarded into a helper and destructured there before one
    // member reaches a sink function. Retarget the request to that member and retain the source-
    // derived branch/shape siblings; otherwise the verifier may inject a selector such as
    // `provider` while the dangerous `token_secret_name` remains untouched.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if finding.source.kind == "http"
            && finding.source.expr.trim_end().ends_with(".query")
            && let Ok(plan::Plan::Http(probe)) = planned
            && matches!(probe.entry, plan::Entry::Query(_))
            && let Ok(route_source) = std::fs::read_to_string(root.join(&finding.file))
        {
            let sink_file = finding.sink.file.as_deref().unwrap_or(&finding.file);
            if let Ok(sink_source) = std::fs::read_to_string(root.join(sink_file))
                && let Some((field, siblings)) = plan::forwarded_query_context(
                    &route_source,
                    &sink_source,
                    finding.sink.line,
                    &finding.sink.arg,
                )
            {
                probe.entry = plan::Entry::Query(field);
                for sibling in siblings {
                    if probe.siblings.iter().all(|(name, _)| name != &sibling.0) {
                        probe.siblings.push(sibling);
                    }
                }
            }
        }
    }
    // A route the host app mounts under a prefix the module declares (`mountPath: "/auth"`).
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if let Ok(plan::Plan::Http(probe)) = planned
            && let Some(at) = &finding.entry_at
            && let Ok(source) = std::fs::read_to_string(root.join(&at.file))
            && let Some(prefix) = plan::declared_mount_prefix(&source)
            && !probe.path.starts_with(&format!("{prefix}/"))
        {
            probe.path = if probe.path == "/" {
                prefix
            } else {
                format!("{prefix}{}", probe.path)
            };
        }
    }
    // Sibling routes the same handler is also registered on (`router.put('/a', c.save).put('/b',
    // c.save)`): a single controller method mounted on several paths often writes only on the branch
    // its route selects, so the write-overwrite oracle tries each. Read from the route source.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if let Ok(plan::Plan::Http(probe)) = planned
            && let Some(at) = &finding.entry_at
            && let Ok(source) = std::fs::read_to_string(root.join(&at.file))
        {
            let method = finding
                .function
                .rsplit(['.', ' '])
                .next()
                .unwrap_or(finding.function.as_str());
            let literals = plan::handler_route_literals(&source, method);
            if literals.len() > 1 {
                probe.alt_paths = plan::sibling_paths(&probe.path, &literals);
            }
        }
    }
    // Other request parameters the handler requires alongside the tainted one: without them it
    // rejects the request before the sink is reached. Read from the handler source.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if let Ok(plan::Plan::Http(probe)) = planned
            && let Some((part, target)) = probe.entry_part().map(|(p, t)| (p, t.to_owned()))
            && let Ok(source) = std::fs::read_to_string(root.join(&finding.file))
        {
            let handler = finding
                .entry_at
                .as_ref()
                .filter(|at| at.file == finding.file)
                .map(|at| plan::route_handler_source(&source, at.line, finding.source.line))
                .unwrap_or_else(|| plan::handler_source(&source, finding.source.line));
            let mut siblings = plan::required_siblings(handler, part, &target);
            // A handler may reach its sink only on a guarded branch (`else if (agentKey)`,
            // `if (mode === 'raw')`); the member that gates it must be present, or the request takes
            // a different branch and never reaches the sink. Add any such field of the same part.
            let guard_siblings = plan::guard_required_fields(
                &source,
                part,
                &target,
                &plan::guard_anchor_lines(finding),
            );
            for (name, value) in &guard_siblings {
                if siblings.iter().all(|(k, _)| k != name) {
                    siblings.push((name.clone(), value.clone()));
                }
            }
            // A handler that dispatches on the raw request URL (`if (req.originalUrl.indexOf(
            // "action=createdir") !== -1)`) reaches the sink only when the URL carries that fragment;
            // add each such `key=value` gate as a query sibling so the request takes the branch the
            // sink sits on. Empty for a handler with no raw-URL dispatch.
            for (name, value) in
                plan::url_substring_query_gates(&source, &plan::guard_anchor_lines(finding))
            {
                if siblings.iter().all(|(k, _)| *k != name) {
                    siblings.push((name, value));
                }
            }
            // Drop any sibling that selects a branch the flow does not pass through: a field whose
            // positive `if (req.<part>.<field>) { ... }` block holds none of the flow anchors reaches
            // the sink only when the field is ABSENT (the handler falls through to the `else`). Setting
            // it would divert control into the wrong branch and the sink would never run
            // (`if (req.query.openFolderOnly) {...} else { <tainted flow> }`). A field whose branch
            // does enclose the flow is a real gate kept by `guard_required_fields` above.
            let mut diverting =
                plan::diverting_guard_fields(&source, part, &plan::guard_anchor_lines(finding));
            // The same divert-away-from-sink concern, but for a field the handler copies into a local
            // before branching on it (`var keep = req.body.keep; if (keep == 'yes') {...} else {sink}`,
            // `if (tempId != undefined) {...}`): resolve the field through its locals so sending it does
            // not route control into a branch that skips or crashes before the sink.
            for name in plan::diverting_local_guard_fields(
                &source,
                part,
                &plan::guard_anchor_lines(finding),
            ) {
                if !diverting.contains(&name) {
                    diverting.push(name);
                }
            }
            // A "create new vs. reuse existing" selector whose positive branch provisions the
            // directory the sink's post-join flow depends on must be SENT, not diverted: the
            // complementary branch (taken when the field is absent) reads attacker-absent filesystem
            // state and throws before the sink. Keep the field and pin it to the value that enters the
            // provisioning branch (`makenew == "true"`), overriding any generic placeholder.
            let provisioning =
                plan::provisioning_branch_fields(&source, part, &plan::guard_anchor_lines(finding));
            diverting.retain(|name| provisioning.iter().all(|(field, _)| field != name));
            siblings.retain(|(name, _)| !diverting.contains(name));
            for (name, value) in &provisioning {
                match siblings.iter_mut().find(|(existing, _)| existing == name) {
                    Some(slot) => slot.1 = value.clone(),
                    None => siblings.push((name.clone(), value.clone())),
                }
            }
            if part == "body"
                && finding.class == VulnClass::NosqlInjection
                && let Some(model) = finding.sink.api.split('.').next()
                && !model.is_empty()
                && let Some(spec) = plan::import_source_path(&source, model)
                && let Some(model_source) = resolve_import_source(root, &finding.file, &spec)
            {
                for (field, value) in plan::mongoose_schema_fillers(&model_source) {
                    if let Some((_, current)) = siblings
                        .iter_mut()
                        .find(|(name, current)| *name == field && current == "jsspector")
                    {
                        *current = value;
                    }
                }
            }
            if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                eprintln!(
                    "[verify] handler-siblings entry={:?} source={}:{} guards={guard_siblings:?} siblings={siblings:?}",
                    probe.entry, finding.file, finding.source.line,
                );
            }
            for (name, value) in std::mem::take(&mut probe.siblings) {
                if siblings.iter().all(|(seen, _)| seen != &name) {
                    siblings.push((name, value));
                }
            }
            probe.siblings = siblings;
            if finding.class == VulnClass::NosqlInjection
                && let plan::Entry::Body(Some(primary)) = &probe.entry
            {
                let filter_siblings = plan::nosql_filter_sibling_fields(&finding.sink.arg, primary);
                for (name, value) in &mut probe.siblings {
                    if filter_siblings.contains(name) {
                        *value = payload::NOSQL_OPERATOR_PLACEHOLDER.to_owned();
                    }
                }
            }
            if part == "body" {
                probe.multipart = plan::multipart_form(&source, &target);
                // The tainted body field may be an array of objects the handler iterates, with the
                // sink reading one element property (`for (const t of tasks) fetch(t.downloadUrl)`):
                // the payload must then be a one-element array whose object carries the marker under
                // that property and the element-level guard properties the sink branch requires.
                if matches!(probe.entry, plan::Entry::Body(Some(_))) {
                    probe.element_body = plan::element_body(&source, &target, finding);
                    if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                        eprintln!(
                            "[verify] element-body entry={:?} field={target} element_body={:?}",
                            probe.entry, probe.element_body,
                        );
                    }
                }
            }
        }
    }
    // A route often reaches the sink on only one value of a non-payload path segment
    // (`if (platform === 'truuze')`), or rejects unknown segments outright; fill those slots with the
    // literal a guard enclosing the sink pins them to, instead of the generic placeholder.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if let Ok(plan::Plan::Http(probe)) = planned
            && let Ok(source) = std::fs::read_to_string(root.join(&finding.file))
        {
            probe.path_fillers = plan::path_slot_fillers(
                &source,
                &probe.path,
                &probe.entry,
                &plan::guard_anchor_lines(finding),
            );
        }
    }
    // A route whose express-validator middleware constrains a non-payload path parameter
    // (`param("email").isEmail()`, `param("id").isMongoId()`) rejects the generic `1` slot
    // placeholder before the sink. Resolve the route's validator middleware and use a type-valid
    // filler for every constrained path slot except the payload-bearing one.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if let Ok(plan::Plan::Http(probe)) = planned
            && probe.path.contains('{')
            && let Some(at) = &finding.entry_at
            && let Ok(route_src) = std::fs::read_to_string(root.join(&at.file))
        {
            let payload_slot = match &probe.entry {
                plan::Entry::PathParam(name) => Some(name.as_str()),
                _ => None,
            };
            let resolve = |name: &str| resolve_middleware_source(root, &at.file, &route_src, name);
            let mined = plan::validator_path_fillers(
                &route_src,
                at.line,
                &probe.path,
                payload_slot,
                &resolve,
            );
            if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                let roots = plan::route_middleware_roots(&route_src, at.line);
                let resolved = roots
                    .iter()
                    .map(|name| (name.clone(), resolve(name).is_some()))
                    .collect::<Vec<_>>();
                eprintln!(
                    "[verify] validator-path at={}:{} path={} roots={resolved:?} mined={mined:?}",
                    at.file, at.line, probe.path
                );
            }
            for (slot, value) in mined {
                if probe.path_fillers.iter().all(|(name, _)| *name != slot) {
                    probe.path_fillers.push((slot, value));
                }
            }
        }
    }
    // A route whose express-validator middleware marks query parameters required
    // (`query("year").isInt()`, `query("month").isInt({ min: 0, max: 11 })`) and whose handler
    // enforces the result (`extractErrorsFromRequest`/`validationResult`) returns a 400 before the
    // sink unless those parameters are present and type-valid. Mine them from the route's validator
    // chain and carry a type-valid filler for each as a sibling query parameter, so the tainted value
    // reaches the sink instead of the validation error. The payload-bearing query field is skipped so
    // its operator object is never overwritten by a scalar filler.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if let Ok(plan::Plan::Http(probe)) = planned
            && let Some(at) = &finding.entry_at
            && let Ok(route_src) = std::fs::read_to_string(root.join(&at.file))
        {
            let payload_field = match &probe.entry {
                plan::Entry::Query(name) => name.as_str(),
                _ => "",
            };
            let resolve = |name: &str| resolve_middleware_source(root, &at.file, &route_src, name);
            let mined = plan::validator_query_fillers(&route_src, at.line, payload_field, &resolve);
            let optional = plan::validator_optional_query_fields(&route_src, at.line, &resolve);
            let guarded = std::fs::read_to_string(root.join(&finding.file))
                .ok()
                .map(|source| {
                    plan::guard_required_fields(
                        &source,
                        "query",
                        payload_field,
                        &plan::guard_anchor_lines(finding),
                    )
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect::<std::collections::BTreeSet<_>>()
                })
                .unwrap_or_default();
            probe.siblings.retain(|(field, _)| {
                field == payload_field || !optional.contains(field) || guarded.contains(field)
            });
            if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                eprintln!(
                    "[verify] validator-query at={}:{} payload={payload_field:?} optional={optional:?} mined={mined:?}",
                    at.file, at.line
                );
            }
            for (field, value) in mined {
                if probe.siblings.iter().all(|(name, _)| *name != field) {
                    probe.siblings.push((field, value));
                }
            }
        }
    }
    // A sink reached only past a guard on a body field the payload does not itself ride (the payload
    // enters through a path segment or query parameter, but `const { id } = req.body; if (!id) throw`
    // rejects the request first). Mine those required body fields so the request carries them and
    // reaches the sink. Only when the payload is not already in the body (that part's siblings cover
    // it) and the method can carry a body.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if let Ok(plan::Plan::Http(probe)) = planned
            && !matches!(probe.entry, plan::Entry::Body(_))
            && probe.method.verb(&probe.entry) != "GET"
            && let Ok(source) = std::fs::read_to_string(root.join(&finding.file))
        {
            probe.body_requires = plan::guard_required_fields(
                &source,
                "body",
                "",
                &plan::guard_anchor_lines(finding),
            );
            // A handler that forwards the whole request body into the sink path (`Service.update(
            // req.params.map, req.body)`) where downstream code requires it to be an object rejects or
            // crashes on a body-less request before the sink. Send a minimal JSON object body so a
            // path/query-delivered payload passes the body-shape precondition and reaches the sink.
            probe.body_object = plan::handler_consumes_whole_body(&source);
        }
    }
    // A route guarded by express-validator middleware (`body("device_names").exists().isArray(...)`)
    // rejects the request with a 400 before the sink unless the body carries every field the chain
    // requires. Mine those required fields from the validator arrays the route mounts — resolving the
    // middleware through the route's imports/requires, including `module-alias` specifiers — and carry
    // a type-valid filler for each, so a body-delivered payload (a whole-body NoSQL operator object or
    // a named body field) reaches the sink instead of the validation error.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if let Ok(plan::Plan::Http(probe)) = planned
            && matches!(probe.entry, plan::Entry::Body(_))
            && let Some(at) = &finding.entry_at
            && let Ok(route_src) = std::fs::read_to_string(root.join(&at.file))
        {
            let payload_field = match &probe.entry {
                plan::Entry::Body(Some(name)) => name.clone(),
                _ => String::new(),
            };
            let resolve = |name: &str| resolve_middleware_source(root, &at.file, &route_src, name);
            let mined =
                plan::validator_required_body_fields(&route_src, at.line, &payload_field, &resolve);
            let optional = plan::validator_optional_body_fields(&route_src, at.line, &resolve);
            // Handler-wide mining is deliberately generous, but an attached validator is more
            // precise about request shape. Omit fields it explicitly marks optional instead of
            // sending a scalar that may violate `.isArray()`/`.isObject()`. Keep a field when the
            // sink's own guarded control-flow proves it is a real precondition.
            let guarded = std::fs::read_to_string(root.join(&finding.file))
                .ok()
                .map(|source| {
                    plan::guard_required_fields(
                        &source,
                        "body",
                        &payload_field,
                        &plan::guard_anchor_lines(finding),
                    )
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect::<std::collections::BTreeSet<_>>()
                })
                .unwrap_or_default();
            probe.siblings.retain(|(field, _)| {
                field == &payload_field || !optional.contains(field) || guarded.contains(field)
            });
            let payload_filler =
                plan::validator_body_field_filler(&route_src, at.line, &payload_field, &resolve);
            if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                let idents = plan::route_middleware_idents(&route_src, at.line);
                let resolved: Vec<(String, bool, bool)> = idents
                    .iter()
                    .map(|n| {
                        let src = resolve(n);
                        let has = src.is_some();
                        let arr = src
                            .as_deref()
                            .map(|s| plan::defines_const_array(s, n))
                            .unwrap_or(false);
                        (n.clone(), has, arr)
                    })
                    .collect();
                eprintln!(
                    "[verify] validator-siblings entry={:?} at={}:{} payload={payload_field:?} idents={resolved:?} optional={optional:?} mined={mined:?}",
                    probe.entry, at.file, at.line
                );
            }
            apply_body_validator_fillers(
                &mut probe.siblings,
                &mut probe.body_query_override,
                &payload_field,
                payload_filler,
                mined,
            );
        }
    }
    // A sink that reads a property of a tainted object the handler forwarded whole into a callee module
    // (`addPrinter(req.body)` then, inside that module, `fs.writeFile(printer.logFilePath, ...)` where
    // `logFilePath` is built from `entry.id`) is reported by the engine with the sink *property* name
    // (`logFilePath`) as its request field — but no such field exists on the request: the attacker
    // controls a different field (`id`) the property is derived from. Resolve that real controlling
    // field from the sink module, and carry the sibling fields that module validates as required so the
    // request passes the callee's own validation and reaches the sink. Only when the sink lives in a
    // different module than the handler (the taint crosses into a callee); generic, mined by convention.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        let Ok(plan::Plan::Http(probe)) = planned else {
            continue;
        };
        let plan::Entry::Body(Some(member)) = &probe.entry else {
            continue;
        };
        let member = member.clone();
        let Some(sink_file) = finding.sink.file.as_deref() else {
            continue;
        };
        if sink_file == finding.file {
            continue;
        }
        let Ok(sink_src) = std::fs::read_to_string(root.join(sink_file)) else {
            continue;
        };
        let tainted = plan::tainted_identifiers(finding, &probe.entry);
        let Some(real_field) = plan::derived_sink_field(&sink_src, &member, &tainted) else {
            continue;
        };
        let required = plan::object_required_string_fields(&sink_src, &tainted);
        probe.entry = plan::Entry::Body(Some(real_field.clone()));
        for field in required {
            if field != real_field && probe.siblings.iter().all(|(name, _)| name != &field) {
                probe.siblings.push((field, "jsspector".to_owned()));
            }
        }
    }
    // A SQL injection whose tainted value is interpolated in a table-identifier position
    // (`FROM ${tbl}`): mine the columns the statements interpolating that identifier reference and the
    // body fields the handler reads, so the probe can replace the table with a sub-select that both
    // satisfies those columns and returns a database-computed value.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if let Ok(plan::Plan::Http(probe)) = planned
            && finding.class == jss_core::VulnClass::SqlInjection
            && let Ok(source) = std::fs::read_to_string(root.join(&finding.file))
        {
            probe.sql = plan::sql_plan_for(finding, &probe.entry, &source);
            // A value-position injection (`WHERE email = '${x}'`) is not an identifier substitution;
            // record how to break out of the enclosing quote so the exercise phase can drive a
            // boolean differential. Only when no identifier plan already claimed the finding.
            if probe.sql.is_none() {
                probe.sql_value = plan::sql_value_plan_for(finding, &probe.entry, &source);
            }
        }
    }
    // An entry that forwards the request URL often reaches its sink only for paths the handler
    // recognizes, and may read the tainted value from a query parameter of the parsed URL rather
    // than from the path — the outbound host of an SSRF, or the file path of a traversal. Mine the
    // gate paths (for an upgrade entry or a URL-sourced forward proxy/file read) and, for the
    // URL-sourced case, the query parameters, so the request can be sent the way the handler reads it.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if let Ok(plan::Plan::Http(probe)) = planned {
            let url_sourced = probe.entry == plan::Entry::Url
                && matches!(
                    probe.class,
                    jss_core::VulnClass::Ssrf
                        | jss_core::VulnClass::PathTraversal
                        | jss_core::VulnClass::CommandInjection
                        | jss_core::VulnClass::CodeInjection
                );
            if probe.method.is_upgrade() || url_sourced {
                // A catch-all entry (`req.url` dispatched by `http.createServer`) recognizes the
                // path and reads the tainted query parameter inside the route module that owns the
                // sink, not the entry file. Mine the gate paths and query parameters from both the
                // handler file and the sink's own file so the request is sent the way the dispatched
                // handler reads it.
                let files = [Some(finding.file.as_str()), finding.sink.file.as_deref()];
                for file in files.into_iter().flatten() {
                    let Ok(source) = std::fs::read_to_string(root.join(file)) else {
                        continue;
                    };
                    // In a large catch-all router, lead with branches that actually read a
                    // URL-shaped query field. The broad gate list remains as a fallback, but its
                    // fixed cap must not hide a relevant route found later in the module.
                    let anchors = if file == finding.file {
                        plan::guard_anchor_lines(finding)
                    } else {
                        Vec::new()
                    };
                    let query_gates = plan::url_query_gate_paths(&source);
                    let nearby_gates = plan::gate_paths_near(&source, &anchors);
                    let broad_gates = plan::gate_paths(&source);
                    let gates: Vec<String> = if probe.class == jss_core::VulnClass::Ssrf {
                        query_gates
                            .into_iter()
                            .chain(nearby_gates)
                            .chain(broad_gates)
                            .collect()
                    } else {
                        nearby_gates
                            .into_iter()
                            .chain(query_gates)
                            .chain(broad_gates)
                            .collect()
                    };
                    for gate in gates {
                        if !probe.gate_paths.contains(&gate) {
                            probe.gate_paths.push(gate);
                        }
                    }
                    if url_sourced {
                        let direct = plan::url_search_params(&source);
                        // The handler may parse the URL here but read its fields in a helper it
                        // forwards the whole search-parameters object to (possibly in another
                        // module). For filesystem/execution sinks those helper-local fields are
                        // closer to the sink than unrelated members of a broad `options` object;
                        // SSRF retains direct URL-shaped fields first.
                        let forwarded = plan::forwarded_search_params(
                            &source,
                            &|fn_name| resolve_module_source(root, file, &source, fn_name),
                            &plan::guard_anchor_lines(finding),
                        );
                        for param in ordered_url_query_params(probe.class, direct, forwarded) {
                            if !probe.url_query_params.contains(&param) {
                                probe.url_query_params.push(param);
                            }
                        }
                    }
                }
            }
            if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                eprintln!(
                    "[verify] request plan fingerprint={} entry={:?} gates={:?} query-params={:?}",
                    finding.fingerprint, probe.entry, probe.gate_paths, probe.url_query_params
                );
            }
        }
    }

    // A coarse `req.query` SSRF whose handler is a query-selector dispatcher (`const q = req.query;
    // switch (q.action) { case 'x': fetchHelper(q.url) }`) reaches the request sink only inside the
    // branch the selector chooses, and picks the outbound host from another query member it reads there.
    // The engine resolves the entry to one of those members, but with no selector the request takes no
    // branch and never reaches the sink. Mine each dispatch branch, plus the path(s) the entry wrapper
    // dispatches on (a module worker that routes `url.pathname === '/api'` to the handler), so the marker
    // is driven in each candidate member under the right branch and route.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if let Ok(plan::Plan::Http(probe)) = planned
            && probe.class == jss_core::VulnClass::Ssrf
            && matches!(probe.entry, plan::Entry::Query(_))
            && let Ok(source) = std::fs::read_to_string(root.join(&finding.file))
        {
            let dispatch = plan::query_dispatch_cases(&source);
            if !dispatch.is_empty() {
                let files = [
                    finding.entry_at.as_ref().map(|at| at.file.as_str()),
                    Some(finding.file.as_str()),
                    finding.sink.file.as_deref(),
                ];
                for file in files.into_iter().flatten() {
                    let Ok(src) = std::fs::read_to_string(root.join(file)) else {
                        continue;
                    };
                    for gate in plan::gate_paths(&src) {
                        if !probe.gate_paths.contains(&gate) {
                            probe.gate_paths.push(gate);
                        }
                    }
                }
                if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                    eprintln!(
                        "[verify] query-dispatch entry={:?} gates={:?} cases={dispatch:?}",
                        probe.entry, probe.gate_paths,
                    );
                }
                probe.query_dispatch = dispatch;
            }
        }
    }

    // A URL-sourced forward proxy / file sink that reads several query parameters off the parsed
    // request URL reaches its sink only when the parameters other than the payload carrier are also
    // present and valid (`if (!url || !type) return`; `const filter = FILTERS[type]; if (!filter)
    // return`). Mine a valid filler for each parameter so the payload-bearing request carries its
    // required siblings instead of being rejected before the sink.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if let Ok(plan::Plan::Http(probe)) = planned
            && probe.entry == plan::Entry::Url
            && probe.url_query_params.len() > 1
            && matches!(
                probe.class,
                jss_core::VulnClass::Ssrf
                    | jss_core::VulnClass::PathTraversal
                    | jss_core::VulnClass::CommandInjection
                    | jss_core::VulnClass::CodeInjection
            )
            && let Ok(source) = std::fs::read_to_string(root.join(&finding.file))
        {
            let params = probe.url_query_params.clone();
            probe.siblings = plan::url_query_fillers(&source, &params, &|name| {
                resolve_module_source(root, &finding.file, &source, name)
            });
        }
    }

    // An SSRF whose tainted body field is a structured document a parse function turns into an object
    // before the sink reads one of its members (`const parsed = parseDocument(body); fetch(
    // `${parsed.endpoint}/...`)`) never reaches the sink with a raw URL: the input must be a document
    // the parser accepts. Mine the document scaffold and the member->JSON-key mapping from the handler
    // and the parse function's own source (resolving an import when the function lives in another
    // module), so the payload can be packed the way the handler actually reads it.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if let Ok(plan::Plan::Http(probe)) = planned
            && probe.class == jss_core::VulnClass::Ssrf
            && matches!(probe.entry, plan::Entry::Body(Some(_)))
            && let Ok(handler) = std::fs::read_to_string(root.join(&finding.file))
            && let Some(fn_name) = plan::parse_transform_fn(finding, &probe.entry, &handler)
            && let Some(module_src) = resolve_module_source(root, &finding.file, &handler, &fn_name)
        {
            probe.doc_envelope = plan::doc_envelope(finding, &probe.entry, &handler, &module_src);
        }
    }

    // A handler may require the tainted value itself to carry a literal delimiter before it reaches
    // the sink (`username?.match(/#{(.*)}/) !== null`, then `username.substring(2,
    // username.length - 1)`): a hand-rolled wrap convention distinct from the JSON-packing
    // `envelope`/`doc_envelope` above. Mined from the finding's own file for every identifier its
    // trace names (the sink's own argument and everything it was assigned from along the way), so
    // it is found whichever alias the handler actually tests. Mutually exclusive with the JSON
    // envelopes: only one wrapping convention applies to a given value.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if let Ok(plan::Plan::Http(probe)) = planned
            && probe.envelope.is_none()
            && probe.doc_envelope.is_none()
            && matches!(
                probe.class,
                jss_core::VulnClass::CodeInjection
                    | jss_core::VulnClass::CommandInjection
                    | jss_core::VulnClass::PathTraversal
                    | jss_core::VulnClass::Ssrf
            )
            && let Ok(source) = std::fs::read_to_string(root.join(&finding.file))
        {
            let tainted = plan::tainted_identifiers(finding, &probe.entry);
            probe.text_wrap = plan::text_wrap(&source, &tainted);
        }
    }

    // A sink the handler reaches only on a branch guarded by a session it looks up from a request
    // cookie it reads itself (`const u = sessions.get(req.cookies.token); if (u) { fetch(url) }`) is
    // not driveable by an anonymous request even though no route-level auth middleware flagged it:
    // the in-handler check is an exploit precondition, and an authenticated user still reaches the
    // sink. Mint a genuine session by exercising the app's own registration/login routes, mined by
    // generic auth vocabulary from the route-registration source, and carry the returned token back
    // under the cookie the handler reads. A session the app itself never issues cannot be forged, so
    // this only reaches a sink a real logged-in request would, never one that is actually closed.
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        if let Ok(plan::Plan::Http(probe)) = planned
            && probe.auth.is_none()
            && let Ok(handler) = std::fs::read_to_string(root.join(&finding.file))
            && let Some(cookie) = plan::session_cookie_gate(&handler, finding.sink.line as usize)
        {
            // Routes are registered in the entry/app module and sometimes in the handler's own file;
            // mine both for the login and registration endpoints.
            let mut login = Vec::new();
            let mut register = Vec::new();
            let route_files = [
                finding.entry_at.as_ref().map(|at| at.file.as_str()),
                Some(finding.file.as_str()),
            ];
            for file in route_files.into_iter().flatten() {
                let Ok(src) = std::fs::read_to_string(root.join(file)) else {
                    continue;
                };
                let (l, r) = plan::auth_endpoints(&src);
                for p in l {
                    if !login.contains(&p) {
                        login.push(p);
                    }
                }
                for p in r {
                    if !register.contains(&p) {
                        register.push(p);
                    }
                }
            }
            if !login.is_empty() {
                probe.auth = Some(plan::AuthBootstrap {
                    cookie,
                    register_paths: register,
                    login_paths: login,
                    default_credentials: false,
                    route_gate: false,
                });
            }
        }
    }

    // A sink whose route-level authentication is a framework request-middleware (a Next.js
    // `middleware`/matcher, a global request proxy) is reported by the engine as having no in-handler
    // auth check, yet an anonymous probe is turned away with 401 before the sink. Such a sink is still
    // exploitable on a realistic deployment: the app's own login route issues a session for the
    // first-run default credential (the public default an operator is expected to change), after which
    // the sink is reachable. Mint that session through the app's own login route and carry it back on
    // the gated request. A session the app itself never issues cannot be forged, so this reaches only
    // a sink an open/default-credentialed deployment already exposes. Generic: the middleware and
    // login routes are found by framework convention and auth vocabulary, never by app-specific names.
    for planned in plans.iter_mut() {
        if let Ok(plan::Plan::Http(probe)) = planned
            && probe.auth.is_none()
            && let Some(login_paths) = plan::framework_auth_login_paths(root, &probe.path)
        {
            probe.auth = Some(plan::AuthBootstrap {
                cookie: String::new(),
                register_paths: Vec::new(),
                login_paths,
                default_credentials: true,
                route_gate: false,
            });
        }
    }

    // A sink behind a classic request-level auth middleware the app mounts on itself (an Express /
    // Connect `app.use(requireAuth())`, or a path-mounted `app.use('/api', requireAuth())` covering the
    // route) is reported by the engine as having no in-handler auth check, yet an anonymous probe is
    // turned away with 401 before the sink. The gate is real route-level authentication a deployment
    // configures; reproduce it like the framework-middleware case above by minting a session through
    // the app's own login route with the deployment's configured credential. The middleware and login
    // routes are found by convention and auth vocabulary, never by app-specific names.
    for planned in plans.iter_mut() {
        if let Ok(plan::Plan::Http(probe)) = planned
            && probe.auth.is_none()
            && let Some(login_paths) = plan::request_middleware_login_paths(root, &probe.path)
        {
            probe.auth = Some(plan::AuthBootstrap {
                cookie: String::new(),
                register_paths: Vec::new(),
                login_paths,
                default_credentials: true,
                route_gate: false,
            });
        }
    }

    // A sink behind route-level login middleware the engine recognized (auth `user`) is reachable by
    // any account the app lets a visitor create. Mine the app's own registration and login routes —
    // from the entry and handler modules first, then from every route source in the project when the
    // auth routes live elsewhere — so the sandbox can register a throwaway account, log in, and replay
    // the request with that session. No login route means no honest way in: skip with that reason.
    let mut project_endpoints: Option<(Vec<String>, Vec<String>)> = None;
    for (finding, planned) in findings.iter().zip(plans.iter_mut()) {
        // A reflected XSS behind login signs in the same way before its browser loads the page.
        let boot = match planned {
            Ok(plan::Plan::Http(probe)) => probe.auth.as_mut(),
            Ok(plan::Plan::ReflectedXss(probe)) => probe.auth.as_mut(),
            _ => None,
        };
        let Some(boot) = boot else {
            continue;
        };
        if !boot.route_gate || !boot.login_paths.is_empty() {
            continue;
        }
        let handler = std::fs::read_to_string(root.join(&finding.file)).ok();
        let mut login = Vec::new();
        let mut register = Vec::new();
        let route_files = [
            finding.entry_at.as_ref().map(|at| at.file.as_str()),
            Some(finding.file.as_str()),
        ];
        for file in route_files.into_iter().flatten() {
            let Ok(src) = std::fs::read_to_string(root.join(file)) else {
                continue;
            };
            let (l, r) = plan::auth_endpoints(&src);
            push_unique(&mut login, l);
            push_unique(&mut register, r);
        }
        if login.is_empty() || register.is_empty() {
            let (l, r) = project_endpoints
                .get_or_insert_with(|| plan::project_auth_endpoints(root))
                .clone();
            push_unique(&mut login, l);
            push_unique(&mut register, r);
        }
        // Keep the route plan even when no login endpoint exists. `Auth::User` is a static
        // precondition and the selected runtime may deliberately disable that gate (for example a
        // packaged server whose local/default start script selects its `NONE` auth mode). The
        // sandbox probes the concrete route first: an actual 401/403 still requires a real session
        // and is skipped honestly when none can be minted; an open runtime is exercised
        // anonymously instead of being discarded before it starts.
        boot.cookie = handler
            .as_deref()
            .and_then(|src| plan::session_cookie_gate(src, finding.sink.line as usize))
            .unwrap_or_else(|| "token".to_owned());
        boot.login_paths = login;
        boot.register_paths = register;
    }

    // Reusable verified request-shape knowledge comes before fresh AI advice. Both are bounded
    // alternatives, never replacements for the native plan, and run through the identical sink
    // marker, exploit oracle and negative controls. Schema-v1 route/sibling knowledge remains
    // guidance only; a promoted schema-v2 recipe may select the corresponding compiled resolver,
    // which recovers every concrete route, field and value from this checkout at runtime.
    let hints = exploit_hints();
    let candidates: Vec<ExploitCandidates> = findings
        .iter()
        .zip(&plans)
        .zip(primary_recipes)
        .map(|((finding, planned), primary_recipe)| {
            let Some(base) = planned.as_ref().ok() else {
                return ExploitCandidates::default();
            };
            let mut alternatives = Vec::new();
            let matched = recipes.lookup_for(root, finding, base);
            let mut preferred = None;
            for recipe in matched {
                emit_recipe_progress("exploit", recipe.id(), "match", finding, None, None);
                let Some(resolved) = recipe.resolve(root, finding, base) else {
                    continue;
                };
                if preferred.is_none()
                    && let Some(oracle_profile) = recipe.oracle_profile()
                {
                    preferred = Some(ExploitPreference {
                        recipe: recipe.id().to_owned(),
                        oracle_profile: oracle_profile.to_owned(),
                    });
                }
                if resolved.plan != *base
                    && alternatives
                        .iter()
                        .all(|alternative: &AlternativePlan| alternative.plan != resolved.plan)
                {
                    alternatives.push(AlternativePlan {
                        plan: resolved.plan,
                        source: AlternativeSource::Recipe(resolved.id),
                    });
                }
            }
            if let Some(hint) = hints.get(&finding.fingerprint)
                && let Some(plan) = alternative_plan(base, hint)
                && alternatives
                    .iter()
                    .all(|alternative| alternative.plan != plan)
            {
                alternatives.push(AlternativePlan {
                    plan,
                    source: AlternativeSource::Ai(hint.clone()),
                });
            }
            ExploitCandidates {
                primary_recipe,
                preferred,
                alternatives,
            }
        })
        .collect();

    // A reflected XSS runs the app (like an HTTP finding) and additionally drives a headless browser
    // against the live response; a socket.io finding's event is emitted against the very same app
    // session. All three need the HTTP app session.
    let needs_http = plans.iter().any(|p| {
        matches!(
            p,
            Ok(plan::Plan::Http(_))
                | Ok(plan::Plan::ReflectedXss(_))
                | Ok(plan::Plan::Socket(_))
                | Ok(plan::Plan::Mcp(_))
        )
    });
    let needs_browser = plans
        .iter()
        .any(|p| matches!(p, Ok(plan::Plan::Browser(_))));

    // Nothing drivable: answer without building anything.
    if !needs_http && !needs_browser {
        return Ok(findings
            .iter()
            .zip(&plans)
            .map(|(f, p)| {
                let reason = match p {
                    Err(skip) => skip.0.clone(),
                    Ok(_) => "not attempted".to_owned(),
                };
                verdict(f, Outcome::Skipped { reason })
            })
            .collect());
    }
    if !sandbox::available() {
        let runtime = if std::env::var("JSS_VERIFY_RUNTIME").as_deref() == Ok("local") {
            "the local verifier needs Node.js on PATH"
        } else {
            "--verify needs a running Docker daemon; none is reachable (start Docker, set JSS_VERIFY_RUNTIME=local inside a disposable sandbox, or drop --verify)"
        };
        return match missing {
            Missing::Fail => Err(runtime.to_owned()),
            Missing::Skip => Ok(findings
                .iter()
                .map(|f| {
                    verdict(
                        f,
                        Outcome::Skipped {
                            reason: runtime.to_owned(),
                        },
                    )
                })
                .collect()),
        };
    }

    // Build the sessions the plans need. A build failure for one phase skips only that phase's
    // findings, with the failure as the reason.
    // An HTTP finding runs against the package that serves its route: a repo can hold several
    // apps (a web front end and a separate API or worker service). One session per launched
    // server (see `session_key`), started on first use and reused.
    let mut http = HttpSessions::default();
    let mut browser: Option<Result<sandbox::BrowserSession, String>> = None;

    let mut order: Vec<_> = findings
        .iter()
        .zip(&plans)
        .zip(&candidates)
        .enumerate()
        .map(|(index, ((finding, plan), candidates))| (index, finding, plan, candidates))
        .collect();
    if stop_after_verified {
        // Reuse learned knowledge first. An exact replay is only a scheduling hint: the exploit and
        // fix are both executed and proved again against this checkout before they are trusted.
        order.sort_by_key(|(_, finding, _, _)| {
            std::cmp::Reverse(fix::has_exact_replay(root, finding, fix_options))
        });
    }

    let mut reproduced = false;
    let mut verdicts: Vec<(usize, Verdict)> = order
        .into_iter()
        .map(|(index, finding, plan, candidates)| {
            if stop_after_verified && reproduced {
                return (
                    index,
                    verdict(
                        finding,
                        Outcome::Skipped {
                            reason: "not attempted after an earlier selected finding verified"
                                .to_owned(),
                        },
                    ),
                );
            }
            let candidate_started = Instant::now();
            emit_verify_progress("candidate_started", Some(finding), None);
            let mut fix = None;
            let mut exploit_strategy = "native".to_owned();
            let mut exploit_recipe = None;
            let outcome = match plan {
                Err(skip) => Outcome::Skipped {
                    reason: skip.0.clone(),
                },
                // A socket.io event is carried by the same probe machinery as an HTTP request, so the
                // same exploit, oracles and fix proof apply to both.
                Ok(plan::Plan::Http(probe) | plan::Plan::Socket(probe)) => {
                    let index = acquire_http_session(&mut http, root, finding);
                    match http.slots.get_mut(index).map(|(_, session)| session) {
                        Some(Ok(session)) => {
                            emit_verify_progress("app_ready", Some(finding), None);
                            let (outcome, winning_probe, verified_profile) = match session
                                .activate_sink(finding)
                            {
                                Ok(()) => {
                                    let primary_recipe = candidates.primary_recipe.as_deref();
                                    let primary_recipe_started = Instant::now();
                                    if let Some(id) = primary_recipe {
                                        emit_recipe_progress(
                                            "exploit", id, "attempt", finding, None, None,
                                        );
                                        emit_verify_progress_detailed(
                                            "exploit_recipe_primary_started",
                                            Some(finding),
                                            None,
                                            None,
                                            &[(
                                                "exploit_recipe",
                                                serde_json::Value::String(id.to_owned()),
                                            )],
                                        );
                                    }
                                    let preference = candidates.preferred.as_ref();
                                    let preference_is_primary = preference.is_some_and(|value| {
                                        primary_recipe == Some(value.recipe.as_str())
                                    });
                                    let preference_started = Instant::now();
                                    if let Some(preference) = preference {
                                        if !preference_is_primary {
                                            emit_recipe_progress(
                                                "exploit",
                                                &preference.recipe,
                                                "attempt",
                                                finding,
                                                None,
                                                None,
                                            );
                                        }
                                        emit_verify_progress_detailed(
                                            "exploit_recipe_preference_started",
                                            Some(finding),
                                            None,
                                            None,
                                            &[
                                                (
                                                    "exploit_recipe",
                                                    serde_json::Value::String(
                                                        preference.recipe.clone(),
                                                    ),
                                                ),
                                                (
                                                    "oracle_profile",
                                                    serde_json::Value::String(
                                                        preference.oracle_profile.clone(),
                                                    ),
                                                ),
                                            ],
                                        );
                                    }
                                    let exercised = session.exercise_preferred(
                                        probe,
                                        preference.map(|value| value.oracle_profile.as_str()),
                                    );
                                    let primary = session.qualify(exercised);
                                    let primary_profile =
                                        session.verified_exploit_profile(probe.as_ref());
                                    let learnable_profile =
                                        session.learnable_verified_exploit_profile(probe.as_ref());
                                    if let Some(id) = primary_recipe {
                                        emit_verify_progress_detailed(
                                            "exploit_recipe_primary_finished",
                                            Some(finding),
                                            Some(outcome_name(&primary)),
                                            Some(primary_recipe_started.elapsed()),
                                            &[(
                                                "exploit_recipe",
                                                serde_json::Value::String(id.to_owned()),
                                            )],
                                        );
                                        if matches!(primary, Outcome::Verified { .. }) {
                                            emit_recipe_progress(
                                                "exploit",
                                                id,
                                                "sink_reached",
                                                finding,
                                                Some("verified"),
                                                None,
                                            );
                                            emit_recipe_progress(
                                                "exploit",
                                                id,
                                                "oracle_verified",
                                                finding,
                                                Some("verified"),
                                                Some(primary_recipe_started.elapsed()),
                                            );
                                        } else {
                                            emit_recipe_progress(
                                                "exploit",
                                                id,
                                                "proof_rejected",
                                                finding,
                                                Some(outcome_name(&primary)),
                                                Some(primary_recipe_started.elapsed()),
                                            );
                                        }
                                    }
                                    if let Some(preference) = preference {
                                        let accelerated =
                                            matches!(primary, Outcome::Verified { .. })
                                                && primary_profile
                                                    == Some(preference.oracle_profile.as_str())
                                                && session.exploit_preference_accelerated(
                                                    probe.as_ref(),
                                                    &preference.oracle_profile,
                                                );
                                        emit_verify_progress_detailed(
                                            "exploit_recipe_preference_finished",
                                            Some(finding),
                                            Some(outcome_name(&primary)),
                                            Some(preference_started.elapsed()),
                                            &[
                                                (
                                                    "exploit_recipe",
                                                    serde_json::Value::String(
                                                        preference.recipe.clone(),
                                                    ),
                                                ),
                                                (
                                                    "oracle_profile",
                                                    serde_json::Value::String(
                                                        preference.oracle_profile.clone(),
                                                    ),
                                                ),
                                                (
                                                    "accelerated",
                                                    serde_json::Value::Bool(accelerated),
                                                ),
                                            ],
                                        );
                                        if !preference_is_primary
                                            && matches!(primary, Outcome::Verified { .. })
                                        {
                                            emit_recipe_progress(
                                                "exploit",
                                                &preference.recipe,
                                                "sink_reached",
                                                finding,
                                                Some("verified"),
                                                None,
                                            );
                                            emit_recipe_progress(
                                                "exploit",
                                                &preference.recipe,
                                                "oracle_verified",
                                                finding,
                                                Some("verified"),
                                                Some(preference_started.elapsed()),
                                            );
                                        } else if !preference_is_primary {
                                            emit_recipe_progress(
                                                "exploit",
                                                &preference.recipe,
                                                "proof_rejected",
                                                finding,
                                                Some(outcome_name(&primary)),
                                                Some(preference_started.elapsed()),
                                            );
                                        }
                                    }
                                    if matches!(primary, Outcome::Verified { .. }) {
                                        if let Some(id) = primary_recipe {
                                            exploit_strategy = "recipe".to_owned();
                                            exploit_recipe = Some(id.to_owned());
                                        } else if let Some(preference) = preference
                                            && primary_profile
                                                == Some(preference.oracle_profile.as_str())
                                            && session.exploit_preference_accelerated(
                                                probe.as_ref(),
                                                &preference.oracle_profile,
                                            )
                                        {
                                            exploit_strategy = "recipe".to_owned();
                                            exploit_recipe = Some(preference.recipe.clone());
                                        }
                                        (primary, probe.as_ref(), learnable_profile)
                                    } else {
                                        let mut winner = None;
                                        for alternative in &candidates.alternatives {
                                            let plan::Plan::Http(alternative_probe) =
                                                &alternative.plan
                                            else {
                                                continue;
                                            };
                                            let alternative_started = Instant::now();
                                            let (started, finished) = match alternative.source {
                                                AlternativeSource::Recipe(_) => (
                                                    "exploit_recipe_started",
                                                    "exploit_recipe_finished",
                                                ),
                                                AlternativeSource::Ai(_) => {
                                                    ("ai_plan_started", "ai_plan_finished")
                                                }
                                            };
                                            match &alternative.source {
                                                AlternativeSource::Recipe(id) => {
                                                    emit_recipe_progress(
                                                        "exploit", id, "attempt", finding, None,
                                                        None,
                                                    );
                                                    emit_verify_progress_detailed(
                                                        started,
                                                        Some(finding),
                                                        None,
                                                        None,
                                                        &[(
                                                            "exploit_recipe",
                                                            serde_json::Value::String(id.clone()),
                                                        )],
                                                    )
                                                }
                                                AlternativeSource::Ai(_) => emit_verify_progress(
                                                    started,
                                                    Some(finding),
                                                    None,
                                                ),
                                            }
                                            let exercised =
                                                session.exercise(alternative_probe.as_ref());
                                            let advised = session.qualify(exercised);
                                            let learnable_profile = session
                                                .learnable_verified_exploit_profile(
                                                    alternative_probe.as_ref(),
                                                );
                                            match &alternative.source {
                                                AlternativeSource::Recipe(id) => {
                                                    emit_verify_progress_detailed(
                                                        finished,
                                                        Some(finding),
                                                        Some(outcome_name(&advised)),
                                                        Some(alternative_started.elapsed()),
                                                        &[(
                                                            "exploit_recipe",
                                                            serde_json::Value::String(id.clone()),
                                                        )],
                                                    )
                                                }
                                                AlternativeSource::Ai(_) => {
                                                    emit_verify_progress_timed(
                                                        finished,
                                                        Some(finding),
                                                        Some(outcome_name(&advised)),
                                                        Some(alternative_started.elapsed()),
                                                    )
                                                }
                                            }
                                            if let AlternativeSource::Recipe(id) =
                                                &alternative.source
                                            {
                                                if matches!(advised, Outcome::Verified { .. }) {
                                                    emit_recipe_progress(
                                                        "exploit",
                                                        id,
                                                        "sink_reached",
                                                        finding,
                                                        Some("verified"),
                                                        None,
                                                    );
                                                    emit_recipe_progress(
                                                        "exploit",
                                                        id,
                                                        "oracle_verified",
                                                        finding,
                                                        Some("verified"),
                                                        Some(alternative_started.elapsed()),
                                                    );
                                                } else {
                                                    emit_recipe_progress(
                                                        "exploit",
                                                        id,
                                                        "proof_rejected",
                                                        finding,
                                                        Some(outcome_name(&advised)),
                                                        Some(alternative_started.elapsed()),
                                                    );
                                                }
                                            }
                                            if matches!(advised, Outcome::Verified { .. }) {
                                                match &alternative.source {
                                                    AlternativeSource::Recipe(id) => {
                                                        exploit_strategy = "recipe".to_owned();
                                                        exploit_recipe = Some(id.clone());
                                                    }
                                                    AlternativeSource::Ai(hint) => {
                                                        exploit_strategy = "ai".to_owned();
                                                        if let Some(directory) =
                                                            exploit_options.stage.as_deref()
                                                        {
                                                            let base =
                                                                plan::Plan::Http(probe.clone());
                                                            match exploit_recipes::stage_verified(
                                                                directory,
                                                                finding,
                                                                &base,
                                                                Some(hint),
                                                                learnable_profile,
                                                            ) {
                                                                Ok(Some(path)) => {
                                                                    emit_verify_progress(
                                                                        "exploit_recipe_staged",
                                                                        Some(finding),
                                                                        path.to_str(),
                                                                    )
                                                                }
                                                                Ok(None) => {}
                                                                Err(error) => emit_verify_progress(
                                                                    "exploit_recipe_stage_failed",
                                                                    Some(finding),
                                                                    Some(&error),
                                                                ),
                                                            }
                                                        }
                                                    }
                                                }
                                                winner = Some((
                                                    advised,
                                                    alternative_probe.as_ref(),
                                                    learnable_profile,
                                                ));
                                                break;
                                            }
                                        }
                                        winner.unwrap_or((primary, probe.as_ref(), None))
                                    }
                                }
                                Err(reason) => (Outcome::Skipped { reason }, probe.as_ref(), None),
                            };
                            if exploit_strategy == "native"
                                && let Some(directory) = exploit_options.stage.as_deref()
                            {
                                let base = plan::Plan::Http(probe.clone());
                                match exploit_recipes::stage_verified(
                                    directory,
                                    finding,
                                    &base,
                                    None,
                                    verified_profile,
                                ) {
                                    Ok(Some(path)) => emit_verify_progress(
                                        "exploit_recipe_staged",
                                        Some(finding),
                                        path.to_str(),
                                    ),
                                    Ok(None) => {}
                                    Err(error) => emit_verify_progress(
                                        "exploit_recipe_stage_failed",
                                        Some(finding),
                                        Some(&error),
                                    ),
                                }
                            }
                            if fix_options.enabled && matches!(outcome, Outcome::Verified { .. }) {
                                fix = Some(prove_fix_with_progress(
                                    fix::Target::Http {
                                        session,
                                        probe: winning_probe,
                                    },
                                    finding,
                                    root,
                                    &outcome,
                                    fix_options,
                                ));
                            }
                            outcome
                        }
                        Some(Err(err)) => Outcome::Skipped {
                            reason: format!("the app could not be launched: {err}"),
                        },
                        None => Outcome::Skipped {
                            reason: "not attempted".to_owned(),
                        },
                    }
                }
                // An MCP tool call: resolved against the server's own tool list, so a fix is proven
                // against the exact (tool, argument) pair that verified, not the open probe. A server
                // that speaks only stdio is started behind the bridge when it does not listen.
                Ok(plan::Plan::Mcp(probe)) => {
                    let (outcome, proof) = verify_mcp(&mut http, root, finding, probe, fix_options);
                    fix = proof;
                    outcome
                }
                Ok(plan::Plan::ReflectedXss(probe)) => {
                    let index = acquire_http_session(&mut http, root, finding);
                    match http.slots.get_mut(index).map(|(_, session)| session) {
                        Some(Ok(session)) => {
                            emit_verify_progress("app_ready", Some(finding), None);
                            let outcome = match session.activate_sink(finding) {
                                Ok(()) => session.exercise_reflected_xss(probe),
                                Err(reason) => Outcome::Skipped { reason },
                            };
                            let outcome = session.qualify(outcome);
                            if fix_options.enabled && matches!(outcome, Outcome::Verified { .. }) {
                                fix = Some(prove_fix_with_progress(
                                    fix::Target::ReflectedXss { session, probe },
                                    finding,
                                    root,
                                    &outcome,
                                    fix_options,
                                ));
                            }
                            outcome
                        }
                        Some(Err(err)) => Outcome::Skipped {
                            reason: format!("the app could not be launched: {err}"),
                        },
                        None => Outcome::Skipped {
                            reason: "not attempted".to_owned(),
                        },
                    }
                }
                Ok(plan::Plan::Browser(probe)) => {
                    match browser.get_or_insert_with(|| sandbox::BrowserSession::start(root)) {
                        Ok(session) => {
                            emit_verify_progress("app_ready", Some(finding), None);
                            let outcome = match session.activate_sink(finding) {
                                Ok(()) => session.exercise(probe),
                                Err(reason) => Outcome::Skipped { reason },
                            };
                            if fix_options.enabled && matches!(outcome, Outcome::Verified { .. }) {
                                fix = Some(prove_fix_with_progress(
                                    fix::Target::Browser { session, probe },
                                    finding,
                                    root,
                                    &outcome,
                                    fix_options,
                                ));
                            }
                            outcome
                        }
                        Err(err) => Outcome::Skipped {
                            reason: format!("the browser phase could not start: {err}"),
                        },
                    }
                }
            };
            let outcome = qualify_probe_budget(outcome);
            let result = Verdict {
                fix,
                exploit_strategy,
                exploit_recipe,
                ..verdict(finding, outcome)
            };
            let mut attributes = vec![
                (
                    "outcome",
                    serde_json::Value::String(outcome_name(&result.outcome).to_owned()),
                ),
                (
                    "exploit_strategy",
                    serde_json::Value::String(result.exploit_strategy.clone()),
                ),
            ];
            if let Some(recipe) = &result.exploit_recipe {
                attributes.push(("exploit_recipe", serde_json::Value::String(recipe.clone())));
            }
            emit_verify_progress_detailed(
                "candidate_finished",
                Some(finding),
                Some(outcome_name(&result.outcome)),
                Some(candidate_started.elapsed()),
                &attributes,
            );
            reproduced |= matches!(&result.outcome, Outcome::Verified { .. });
            (index, result)
        })
        .collect();
    // Scheduling must not perturb the scanner's stable finding/verdict order.
    verdicts.sort_by_key(|(index, _)| *index);
    let verdicts = verdicts.into_iter().map(|(_, verdict)| verdict).collect();

    for (_, session) in &mut http.slots {
        if let Ok(session) = session {
            session.teardown();
        }
    }
    if let Some(Ok(session)) = browser.as_mut() {
        session.teardown();
    }
    Ok(verdicts)
}

/// Appends each of `items` to `into` unless already present, keeping first-seen order (the ranking
/// the endpoint miner produced).
fn push_unique(into: &mut Vec<String>, items: Vec<String>) {
    for item in items {
        if !into.contains(&item) {
            into.push(item);
        }
    }
}

/// The live app sessions of one verification, and the launches that failed in it.
#[derive(Default)]
struct HttpSessions {
    /// One slot per launched server (see `sandbox::session_key`).
    slots: Vec<(std::path::PathBuf, Result<sandbox::Session, String>)>,
    /// Each launch that failed, by its `sandbox::launch_identity`, with its error. A broken app
    /// fails the same way for every candidate that would launch it identically: building and
    /// starting it again for each of them only spends their startup budgets on the same error.
    failed: Vec<(String, String)>,
    /// Launches that ran out of time once. A slow boot can be the host's load rather than the app,
    /// so such a launch gets one more try before it is remembered as failed.
    timed_out: Vec<String>,
}

/// The index into `http` of the app session that serves `finding`'s route, freshly launched for
/// this finding alone. A second finding on the same app (same `session_key`) gets a brand new
/// session, not the live one its predecessor already drove: one finding's write, its planted
/// NoSQL differential record, or any other exploitation side effect must never leak into the
/// next finding's own verdict. The teardown-and-relaunch cost is paid once per finding, matching
/// the isolation the local runtime already keeps when switching between different apps (see
/// below); here it additionally covers two findings that share the very same app. A launch that
/// already failed in this verification is not tried again: the slot gets its error at once. Shared
/// by the HTTP and reflected-XSS dispatch, which both run the live application; the latter
/// additionally drives a browser against its response.
fn acquire_http_session(
    http: &mut HttpSessions,
    root: &std::path::Path,
    finding: &Finding,
) -> usize {
    acquire_http_session_with(http, root, finding, None)
}

/// [`acquire_http_session`], launching `launch` in place of the app's own start command: how an MCP
/// server that speaks only stdio is served, through the bridge, from its own package.
fn acquire_http_session_with(
    http: &mut HttpSessions,
    root: &std::path::Path,
    finding: &Finding,
    launch: Option<&StdioLaunch>,
) -> usize {
    let declared = finding
        .entry_at
        .as_ref()
        .map_or(&finding.file, |at| &at.file);
    let declared = std::path::Path::new(declared);
    let app = launch.map_or_else(
        || sandbox::app_dir(root, declared),
        |launch| launch.app.clone(),
    );
    let command = launch.map(|launch| launch.command.as_str());
    let key = sandbox::session_key(root, &app, declared);
    let gating = gating_env_sources(root, finding);
    let identity = sandbox::launch_identity(root, &app, Some(declared), &gating, command);
    let runtime_started = Instant::now();
    emit_verify_progress("runtime_started", Some(finding), None);
    let existing = http.slots.iter().position(|(existing, _)| *existing == key);
    if let Some(index) = existing
        && let Some(slot) = http.slots.get_mut(index)
        && let Ok(session) = &mut slot.1
    {
        session.teardown();
    }
    if let Some((_, error)) = http.failed.iter().find(|(failed, _)| *failed == identity) {
        let error = format!(
            "{error}\n(this launch already failed for an earlier candidate; not tried again)"
        );
        emit_verify_progress_timed(
            "runtime_finished",
            Some(finding),
            Some("failed_before"),
            Some(runtime_started.elapsed()),
        );
        return place_session(http, existing, key, Err(error));
    }
    if let Some(index) = existing {
        // Drop the old session before starting its replacement: a local session holds the
        // process-wide fixture lock until it is dropped, and the new one waits for that lock, so
        // starting it while the old one is still in the slot would wait forever.
        if let Some(slot) = http.slots.get_mut(index) {
            slot.1 = Err("relaunching".to_owned());
        }
        let session = sandbox::Session::start_in(root, &app, Some(declared), &gating, command);
        finish_launch(http, finding, &identity, &session, runtime_started);
        return place_session(http, existing, key, session);
    }
    // Local verification plants process-global fixtures such as the `/tmp/jss-canary-read` fixtures
    // and launch shims. Unlike Docker sessions, two local app sessions cannot safely coexist: the
    // second would either consume the first session's token or refuse to overwrite its files. Tear the
    // previous app down before switching packages. A later finding for that package may rebuild it,
    // which is slower but preserves isolation and makes every verdict independent of finding order.
    if sandbox::local_runtime_requested() {
        for (_, session) in http.slots.iter_mut() {
            if let Ok(session) = session {
                session.teardown();
            }
        }
        http.slots.clear();
    }
    let session = sandbox::Session::start_in(root, &app, Some(declared), &gating, command);
    finish_launch(http, finding, &identity, &session, runtime_started);
    place_session(http, None, key, session)
}

/// Puts `session` in the slot at `existing`, or in a new one, and returns its index.
fn place_session(
    http: &mut HttpSessions,
    existing: Option<usize>,
    key: std::path::PathBuf,
    session: Result<sandbox::Session, String>,
) -> usize {
    if let Some(index) = existing
        && let Some(slot) = http.slots.get_mut(index)
    {
        *slot = (key, session);
        return index;
    }
    http.slots.push((key, session));
    http.slots.len() - 1
}

/// Reports how a launch ended, and remembers a failed one by its identity.
fn finish_launch(
    http: &mut HttpSessions,
    finding: &Finding,
    identity: &str,
    session: &Result<sandbox::Session, String>,
    started: Instant,
) {
    let status = if session.is_ok() { "ready" } else { "failed" };
    emit_verify_progress_timed(
        "runtime_finished",
        Some(finding),
        Some(status),
        Some(started.elapsed()),
    );
    let Err(error) = session else {
        return;
    };
    if http.failed.iter().any(|(failed, _)| failed == identity) {
        return;
    }
    if sandbox::launch_timed_out(error) && !http.timed_out.iter().any(|seen| seen == identity) {
        http.timed_out.push(identity.to_owned());
        return;
    }
    http.failed.push((identity.to_owned(), error.clone()));
}

/// What a finding that could not be verified because its app never started says first.
const LAUNCH_FAILED: &str = "the app could not be launched";

/// How to start the stdio MCP server a finding is in: the package it belongs to and the exec-form
/// command that runs the bridge over the commands that may start it.
struct StdioLaunch {
    /// The package directory, relative to the repository root.
    app: std::path::PathBuf,
    command: String,
}

/// The package a file belongs to: its nearest ancestor directory with a `package.json`. A server
/// that speaks only stdio has no `start` script, so the package that is "launchable" for an app that
/// listens is not what is wanted here; the server's own package is, since its `bin` and its build
/// are what start it.
fn enclosing_package(root: &std::path::Path, file: &std::path::Path) -> std::path::PathBuf {
    let mut dir = file.parent();
    while let Some(current) = dir {
        if current.as_os_str().is_empty() {
            break;
        }
        if root.join(current).join("package.json").is_file() {
            return current.to_path_buf();
        }
        dir = current.parent();
    }
    std::path::PathBuf::new()
}

/// The launch of the stdio MCP server of the package a finding is in, or `None` when nothing in the
/// package suggests how to start one (see [`stdio::candidates`]).
fn stdio_launch(root: &std::path::Path, finding: &Finding) -> Option<StdioLaunch> {
    let declared = finding
        .entry_at
        .as_ref()
        .map_or(&finding.file, |at| &at.file);
    let declared = std::path::Path::new(declared);
    let app = enclosing_package(root, declared);
    let candidates = stdio::candidates(&root.join(&app), declared.strip_prefix(&app).ok());
    (!candidates.is_empty()).then(|| StdioLaunch {
        command: stdio::bridge_command(&candidates),
        app,
    })
}

/// One attempt at an MCP finding in a session started with `launch` (or the app's own start
/// command): the exploit, and a fix proof against the exact call that verified.
fn verify_mcp_once(
    http: &mut HttpSessions,
    root: &std::path::Path,
    finding: &Finding,
    probe: &plan::Probe,
    fix_options: &fix::FixOptions,
    launch: Option<&StdioLaunch>,
) -> (Outcome, Option<fix::FixOutcome>) {
    let index = acquire_http_session_with(http, root, finding, launch);
    match http.slots.get_mut(index).map(|(_, session)| session) {
        Some(Ok(session)) => {
            emit_verify_progress("app_ready", Some(finding), None);
            let outcome = match session.activate_sink(finding) {
                Ok(()) => session.exercise(probe),
                Err(reason) => Outcome::Skipped { reason },
            };
            let outcome = session.qualify(outcome);
            let mut proof = None;
            if fix_options.enabled && matches!(outcome, Outcome::Verified { .. }) {
                let resolved = session
                    .resolved_mcp_probe()
                    .unwrap_or_else(|| probe.clone());
                proof = Some(prove_fix_with_progress(
                    fix::Target::Http {
                        session,
                        probe: &resolved,
                    },
                    finding,
                    root,
                    &outcome,
                    fix_options,
                ));
            }
            (outcome, proof)
        }
        Some(Err(err)) => (
            Outcome::Skipped {
                reason: format!("{LAUNCH_FAILED}: {err}"),
            },
            None,
        ),
        None => (
            Outcome::Skipped {
                reason: "not attempted".to_owned(),
            },
            None,
        ),
    }
}

/// Verifies an MCP finding. The server is first met the way any app is: launched, and found
/// listening over Streamable HTTP or the legacy event stream. When nothing listens — the app could
/// not be launched as a server, or answered no MCP endpoint — it is a server that speaks only stdio,
/// and is launched again behind the bridge, which serves it over HTTP (see [`stdio`]). Both reasons
/// are kept when neither way worked.
fn verify_mcp(
    http: &mut HttpSessions,
    root: &std::path::Path,
    finding: &Finding,
    probe: &plan::Probe,
    fix_options: &fix::FixOptions,
) -> (Outcome, Option<fix::FixOutcome>) {
    let first = verify_mcp_once(http, root, finding, probe, fix_options, None);
    let Outcome::Skipped { reason } = &first.0 else {
        return first;
    };
    if !(reason.starts_with(LAUNCH_FAILED) || reason.contains(mcp::NO_ENDPOINT)) {
        return first;
    }
    let Some(bridge) = stdio_launch(root, finding) else {
        return first;
    };
    match verify_mcp_once(http, root, finding, probe, fix_options, Some(&bridge)) {
        (Outcome::Skipped { reason: stdio }, proof) => (
            Outcome::Skipped {
                reason: format!("{stdio} (as an HTTP server: {reason})"),
            },
            proof,
        ),
        verified => verified,
    }
}

/// Applies the express-validator body requirements mined for one route. The payload field's own
/// typed filler is retained as a sibling for specialized body/query overwrite probes and for any
/// request construction that needs a validator-valid scalar. The body builder removes this sibling
/// when that field itself carries the operator. The same filler remains the scalar body half of a
/// body/query overwrite probe when that specialized case is enabled.
fn apply_body_validator_fillers(
    siblings: &mut Vec<(String, String)>,
    body_query_override: &mut Option<String>,
    payload_field: &str,
    payload_filler: Option<String>,
    required: Vec<(String, String)>,
) {
    if body_query_override.is_some()
        && let Some(value) = payload_filler.clone()
    {
        *body_query_override = Some(value);
    }
    if !payload_field.is_empty()
        && let Some(value) = payload_filler
        && siblings.iter().all(|(field, _)| field != payload_field)
    {
        siblings.push((payload_field.to_owned(), value));
    }
    for (field, value) in required {
        if let Some((_, current)) = siblings.iter_mut().find(|(name, _)| *name == field) {
            // Validator metadata is more precise than the handler-wide neutral filler: preserve the
            // field but replace `jsspector` with the declared array/object/scalar shape.
            *current = value;
        } else {
            siblings.push((field, value));
        }
    }
}

/// The source of the module that defines `fn_name`, for a parse function the handler consumes: the
/// handler's own source when the function is local, otherwise the imported module resolved relative to
/// the handler file (trying the common JavaScript module file names). `None` when it cannot be found.
fn resolve_module_source(
    root: &std::path::Path,
    handler_file: &str,
    handler: &str,
    fn_name: &str,
) -> Option<String> {
    if plan::defines_function(handler, fn_name) {
        return Some(handler.to_owned());
    }
    let spec = plan::import_source_path(handler, fn_name)?;
    resolve_relative_source(root, handler_file, &spec)
}

/// The source text a relative module `spec` imported from `from_file` resolves to, trying the common
/// JavaScript module file names and an `index.*`. Confined to the repository tree. `None` for a bare
/// package specifier or a file that cannot be read.
fn resolve_relative_source(root: &std::path::Path, from_file: &str, spec: &str) -> Option<String> {
    // Only resolve relative specifiers; a bare package import is not part of the app tree.
    if !spec.starts_with('.') {
        return None;
    }
    let dir = std::path::Path::new(from_file).parent()?;
    let base = dir.join(spec);
    let base_str = base.to_string_lossy().into_owned();
    let canonical_root = root.canonicalize().ok()?;
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    // The specifier as written first (it may already name a file, extension and all).
    candidates.push(base.clone());
    for ext in ["js", "mjs", "cjs", "ts", "jsx", "tsx"] {
        // Append the extension to the whole path (`./device.validators` -> `device.validators.js`)
        // rather than replacing its last dotted segment, so a dotted module file name resolves.
        candidates.push(std::path::PathBuf::from(format!("{base_str}.{ext}")));
        candidates.push(base.join(format!("index.{ext}")));
    }
    for candidate in candidates {
        let Ok(candidate) = canonical_root.join(candidate).canonicalize() else {
            continue;
        };
        if !candidate.starts_with(&canonical_root) {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(candidate) {
            return Some(text);
        }
    }
    None
}

/// The source of the module that defines a route middleware `name`: the route file itself when it
/// declares the middleware (a local `const name = [...]` validator array or function), else the
/// module it imports/`require`s `name` from — resolved through a relative specifier or a
/// `module-alias` `_moduleAliases` entry. Confined to the repository tree.
fn resolve_middleware_source(
    root: &std::path::Path,
    route_file: &str,
    route_src: &str,
    name: &str,
) -> Option<String> {
    // Resolve an explicit import/require binding before testing for a local function. The generic
    // function-body recognizer deliberately accepts several assignment forms and can otherwise
    // mistake `const name = require(...)` for a function when a later object literal supplies the
    // first `{` after that binding.
    if let Some(spec) = plan::import_or_require_source_path(route_src, name) {
        return resolve_import_source(root, route_file, &spec);
    }
    if plan::defines_const_array(route_src, name) || plan::defines_function(route_src, name) {
        return Some(route_src.to_owned());
    }
    None
}

/// The source a module specifier resolves to from `from_file`: a relative specifier through
/// [`resolve_relative_source`], or a bare specifier through a `module-alias` `_moduleAliases` entry
/// (`@validators/device.validators`). `None` for an unresolved or non-aliased package specifier.
fn resolve_import_source(root: &std::path::Path, from_file: &str, spec: &str) -> Option<String> {
    if spec.starts_with('.') {
        return resolve_relative_source(root, from_file, spec);
    }
    if let Some(rest) = spec.strip_prefix("@/") {
        let mut dir = std::path::Path::new(from_file).parent();
        while let Some(current) = dir {
            if root.join(current).join("tsconfig.json").is_file() {
                let rooted = current.join("src").join(rest);
                if let Some(source) = resolve_rooted_source(root, &rooted.to_string_lossy()) {
                    return Some(source);
                }
            }
            dir = current.parent();
        }
    }
    let rooted = resolve_module_alias(root, from_file, spec)?;
    resolve_rooted_source(root, &rooted)
}

/// A bare specifier rewritten through the nearest enclosing `package.json`'s `module-alias`
/// `_moduleAliases` map (`@validators/x` with `"@validators": "validators"` declared in
/// `src/app/package.json` -> `src/app/validators/x`), as a repository-root-relative path without an
/// extension. `None` when no ancestor package declares the alias.
fn resolve_module_alias(root: &std::path::Path, from_file: &str, spec: &str) -> Option<String> {
    let (alias, rest) = match spec.split_once('/') {
        Some((a, r)) => (a, Some(r)),
        None => (spec, None),
    };
    let mut dir = std::path::Path::new(from_file).parent();
    while let Some(d) = dir {
        let pkg = root.join(d).join("package.json");
        if let Ok(text) = std::fs::read_to_string(&pkg)
            && let Ok(json) = serde_json::from_str::<serde_json::Value>(&text)
            && let Some(target) = json
                .get("_moduleAliases")
                .and_then(|v| v.as_object())
                .and_then(|m| m.get(alias))
                .and_then(|v| v.as_str())
        {
            let target = target.trim_start_matches("./").trim_end_matches('/');
            let mut path = d.to_path_buf();
            if !target.is_empty() && target != "." {
                path = path.join(target);
            }
            if let Some(rest) = rest {
                path = path.join(rest);
            }
            return Some(path.to_string_lossy().into_owned());
        }
        dir = d.parent();
    }
    None
}

/// The source text of a repository-root-relative module path (without extension), trying the common
/// JavaScript file names and an `index.*`. Confined to the repository tree.
fn resolve_rooted_source(root: &std::path::Path, rooted: &str) -> Option<String> {
    let canonical_root = root.canonicalize().ok()?;
    let base = std::path::Path::new(rooted);
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    // Try the specifier as written first (it may already name a file, extension and all).
    candidates.push(base.to_path_buf());
    for ext in ["js", "mjs", "cjs", "ts", "jsx", "tsx"] {
        // Append the extension to the whole specifier (`device.validators` -> `device.validators.js`)
        // rather than replacing its last dotted segment, so a module whose file name itself contains a
        // dot resolves correctly.
        candidates.push(std::path::PathBuf::from(format!("{rooted}.{ext}")));
        candidates.push(base.join(format!("index.{ext}")));
    }
    for candidate in candidates {
        let Ok(candidate) = canonical_root.join(candidate).canonicalize() else {
            continue;
        };
        if !candidate.starts_with(&canonical_root) {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(candidate) {
            return Some(text);
        }
    }
    None
}

/// The source texts the sandbox scans for a credential the finding's sink is gated on: the sink's own
/// module and the modules it imports one hop out (where a `createGithubAuthEnv`-style helper reads the
/// token). Bounded to relative imports within the repository tree. Empty when the sink file cannot be
/// read.
fn gating_env_sources(root: &std::path::Path, finding: &Finding) -> Vec<String> {
    // The credential gate that must be satisfied to reach the sink may sit either in the sink's own
    // module (the branch directly around the call) or in the entry/handler module that calls into it
    // (an integration the route requires configured before it forwards the request). Scan both files
    // and their relative imports so a gate read anywhere along that path is reproduced.
    let sink_file = finding
        .sink
        .file
        .as_deref()
        .unwrap_or(finding.file.as_str());
    // The route may be registered in a third module (`app.use('/mcp', createMcpProxy(base))` in
    // `app.js`, whose `if (process.env.MCP_SERVER_URL)` gate must be satisfied for the handler to be
    // mounted at all), distinct from both the sink's module and the handler's. Scan it too.
    let entry_file = finding.entry_at.as_ref().map(|at| at.file.as_str());
    let mut sources = Vec::new();
    let mut seen_files = Vec::new();
    for file in [Some(sink_file), Some(finding.file.as_str()), entry_file]
        .into_iter()
        .flatten()
    {
        if seen_files.iter().any(|f| f == file) {
            continue;
        }
        seen_files.push(file.to_owned());
        let Ok(src) = std::fs::read_to_string(root.join(file)) else {
            continue;
        };
        for spec in plan::relative_import_specifiers(&src) {
            if let Some(text) = resolve_relative_source(root, file, &spec) {
                sources.push(text);
            }
        }
        sources.push(src);
    }
    sources
}

fn verdict(finding: &Finding, outcome: Outcome) -> Verdict {
    Verdict {
        fingerprint: finding.fingerprint.clone(),
        entry: finding.entry.clone(),
        class: finding.class.name().to_owned(),
        outcome,
        fix: None,
        exploit_strategy: "native".to_owned(),
        exploit_recipe: None,
    }
}

/// Renders the verification section of the text report: a line per finding that was driven, then
/// a count. Nothing when no finding was driven.
pub fn write_text(
    out: &mut dyn std::io::Write,
    verdicts: &[Verdict],
    color: bool,
) -> std::io::Result<()> {
    if verdicts.is_empty() {
        return Ok(());
    }
    let (bold, green, red, yellow, dim, reset) = if color {
        (
            "\x1b[1m", "\x1b[32m", "\x1b[31m", "\x1b[33m", "\x1b[2m", "\x1b[0m",
        )
    } else {
        ("", "", "", "", "", "")
    };
    let (mut verified, mut not_reproduced, mut skipped) = (0, 0, 0);
    writeln!(out, "\n  {bold}Verification{reset}")?;
    for v in verdicts {
        let entry = v.entry.as_deref().unwrap_or(&v.class);
        match &v.outcome {
            Outcome::Verified { how, .. } => {
                verified += 1;
                writeln!(
                    out,
                    "  {green}✔ verified{reset} {entry} {dim}{}{reset}  ({how})",
                    v.fingerprint
                )?;
                match &v.fix {
                    Some(FixOutcome::Proven {
                        strategy,
                        file,
                        diff,
                        attempts,
                        recipes,
                        ..
                    }) => {
                        let guided = if recipes.is_empty() {
                            String::new()
                        } else {
                            format!(", {} recipe(s)", recipes.len())
                        };
                        writeln!(
                            out,
                            "    {green}✔ fix proven{reset} {file} {dim}({strategy}, {attempts} attempt(s){guided}){reset}"
                        )?;
                        for line in diff.lines() {
                            let tint = if line.starts_with("+++") || line.starts_with("---") {
                                dim
                            } else if line.starts_with('+') {
                                green
                            } else if line.starts_with('-') {
                                red
                            } else if line.starts_with("@@") {
                                dim
                            } else {
                                ""
                            };
                            writeln!(out, "      {tint}{line}{reset}")?;
                        }
                    }
                    Some(FixOutcome::Unproven {
                        reason, attempts, ..
                    }) => writeln!(
                        out,
                        "    {yellow}• fix unproven{reset} {dim}after {attempts} attempt(s): {reason}{reset}"
                    )?,
                    Some(FixOutcome::Unsupported { reason }) => {
                        writeln!(out, "    {dim}• no fix: {reason}{reset}")?;
                    }
                    None => {}
                }
            }
            Outcome::NotReproduced { tried } => {
                not_reproduced += 1;
                writeln!(
                    out,
                    "  {yellow}• not reproduced{reset} {entry} {dim}{}{reset}  ({tried} request(s) sent)",
                    v.fingerprint
                )?;
            }
            Outcome::Skipped { .. } => skipped += 1,
        }
    }
    writeln!(
        out,
        "  {dim}verified {verified}, not reproduced {not_reproduced}, skipped {skipped}{reset}"
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        ExploitEntryHint, ExploitHint, Reproduction, alternative_plan,
        apply_body_validator_fillers, enclosing_package, hinted_entry, hinted_method,
        ordered_url_query_params, resolve_import_source, resolve_middleware_source,
        resolve_module_source,
    };
    use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc, TraceStep, VulnClass};

    #[test]
    fn a_candidate_past_its_probe_budget_stops_probing_and_is_skipped() {
        use super::{
            Outcome, PROBE_CLOCK, probe_budget_refuses, qualify_probe_budget, track_probe_clock,
        };
        use std::time::Duration;
        let spent = Some(Duration::ZERO);
        let not_reproduced = || Outcome::NotReproduced { tried: 40 };

        // No deadline runs before the app is ready, nor without a budget.
        track_probe_clock("candidate_started", None, spent);
        assert!(!probe_budget_refuses());
        track_probe_clock("app_ready", None, None);
        assert!(!probe_budget_refuses());
        assert!(matches!(
            qualify_probe_budget(not_reproduced()),
            Outcome::NotReproduced { tried: 40 }
        ));

        // Past the deadline every request is refused and the negative verdict is withheld.
        track_probe_clock("candidate_started", None, spent);
        track_probe_clock("app_ready", None, spent);
        assert!(probe_budget_refuses());
        match qualify_probe_budget(not_reproduced()) {
            Outcome::Skipped { reason } => {
                assert!(reason.contains("0s time budget"), "{reason}");
                assert!(reason.contains("not sent"), "{reason}");
            }
            other => panic!("expected skipped, got {}", super::outcome_name(&other)),
        }

        // The next candidate starts with a clean clock.
        track_probe_clock("candidate_started", None, spent);
        assert!(!probe_budget_refuses());
        assert!(matches!(
            qualify_probe_budget(not_reproduced()),
            Outcome::NotReproduced { .. }
        ));

        // An answered request keeps the deadline; starting a fix lifts it.
        track_probe_clock("app_ready", None, spent);
        track_probe_clock("positive_evidence", Some("route_reachable"), spent);
        assert!(probe_budget_refuses());
        track_probe_clock("candidate_started", None, spent);
        track_probe_clock("app_ready", None, spent);
        track_probe_clock("fix_started", None, spent);
        assert!(!probe_budget_refuses());

        // The first sink signal restarts the clock with two budgets, once: a sink that fires on
        // every request cannot keep a candidate probing for good.
        let deadline = || PROBE_CLOCK.with(std::cell::Cell::get).deadline;
        let minute = Some(Duration::from_secs(60));
        track_probe_clock("candidate_started", None, minute);
        track_probe_clock("app_ready", None, minute);
        let ready = deadline().expect("a deadline once the app is ready");
        track_probe_clock("positive_evidence", Some("sink_hit"), minute);
        let signaled = deadline().expect("a sink signal extends the deadline, it does not lift it");
        assert!(
            signaled >= ready + Duration::from_secs(59),
            "{signaled:?} vs {ready:?}"
        );
        assert!(signaled <= std::time::Instant::now() + Duration::from_secs(120));
        track_probe_clock("positive_evidence", Some("canary_partial"), minute);
        assert_eq!(deadline(), Some(signaled), "only the first signal extends");
        assert!(!probe_budget_refuses());

        track_probe_clock("candidate_started", None, spent);
        track_probe_clock("app_ready", None, spent);
        track_probe_clock("positive_evidence", Some("sink_hit"), spent);
        assert!(probe_budget_refuses());
        match qualify_probe_budget(not_reproduced()) {
            Outcome::Skipped { reason } => {
                assert!(reason.contains("after the first sink signal"), "{reason}");
            }
            other => panic!("expected skipped, got {}", super::outcome_name(&other)),
        }
    }

    #[test]
    fn ai_exploit_advice_is_limited_to_request_shape() {
        assert_eq!(hinted_method("post"), Some(super::plan::Method::Post));
        assert_eq!(hinted_method("CONNECT"), None);
        assert_eq!(
            hinted_entry(&ExploitEntryHint {
                kind: "query".to_owned(),
                name: Some("target[url]".to_owned()),
            }),
            Some(super::plan::Entry::Query("target[url]".to_owned()))
        );
        assert_eq!(
            hinted_entry(&ExploitEntryHint {
                kind: "query".to_owned(),
                name: Some("x; id".to_owned()),
            }),
            None
        );
        assert_eq!(
            hinted_entry(&ExploitEntryHint {
                kind: "url".to_owned(),
                name: None,
            }),
            Some(super::plan::Entry::Url)
        );
    }

    #[test]
    fn ai_request_shape_is_an_alternative_and_never_replaces_the_mined_plan() {
        let finding = Finding {
            file: "server.js".to_owned(),
            sink: SinkLoc {
                file: None,
                api: "fetch".to_owned(),
                arg: "url".to_owned(),
                line: 1,
                col: 1,
            },
            class: VulnClass::Ssrf,
            severity: Severity::High,
            confidence: "heuristic",
            auth: Auth::NoneDetected,
            function: "GET /original".to_owned(),
            entry: Some("GET /original".to_owned()),
            entry_at: None,
            source: SourceLoc {
                kind: "http",
                expr: "req.query.url".to_owned(),
                line: 1,
                col: 1,
            },
            stored_by: None,
            trace: Vec::<TraceStep>::new(),
            key: "k".to_owned(),
            fingerprint: "f".to_owned(),
        };
        let deterministic = super::plan::plan(&finding).unwrap();
        let hinted = alternative_plan(
            &deterministic,
            &ExploitHint {
                method: Some("POST".to_owned()),
                path: Some("/alternate".to_owned()),
                entry: Some(ExploitEntryHint {
                    kind: "body".to_owned(),
                    name: Some("target".to_owned()),
                }),
                siblings: [("mode".to_owned(), "raw".to_owned())]
                    .into_iter()
                    .collect(),
            },
        )
        .unwrap();
        let super::plan::Plan::Http(original) = deterministic else {
            panic!("expected an HTTP plan");
        };
        let super::plan::Plan::Http(alternate) = hinted else {
            panic!("expected an HTTP alternative");
        };
        assert_eq!(original.path, "/original");
        assert_eq!(original.entry, super::plan::Entry::Query("url".to_owned()));
        assert_eq!(alternate.path, "/alternate");
        assert_eq!(alternate.method, super::plan::Method::Post);
        assert_eq!(
            alternate.entry,
            super::plan::Entry::Body(Some("target".to_owned()))
        );
        assert_eq!(
            alternate.siblings,
            vec![("mode".to_owned(), "raw".to_owned())]
        );
    }

    #[test]
    fn report_safe_keeps_the_complete_sandbox_proof() {
        let proof = Reproduction {
            command: "curl --header 'Cookie: secret' /profile | grep -F -m 1 -o -- '77'".to_owned(),
            method: "GET".to_owned(),
            target: "/profile".to_owned(),
            headers: vec!["Cookie: secret".to_owned()],
            body: None,
            evidence: "computed 77".to_owned(),
            response: "private profile containing 77 token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqc3NwZWN0b3IifQ.signature".to_owned(),
            stdout: Some("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqc3NwZWN0b3IifQ.signature\"}\n".to_owned()),
            stderr: Some(String::new()),
            exit_code: Some(0),
            output_safety: Some("oracle-proof".to_owned()),
            controls: Vec::new(),
        };
        let safe = proof.report_safe();
        assert!(safe.stdout.as_deref().is_some_and(|stdout| {
            stdout.contains("HTTP/1.1 200 OK") && stdout.contains("eyJhbGciOiJIUzI1NiJ9")
        }));
        assert!(safe.response.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(safe.command.contains("secret"));

        let mut unfiltered = proof;
        unfiltered.command = "curl --header 'Cookie: secret' /profile".to_owned();
        unfiltered.stdout = Some("private profile containing 77".to_owned());
        assert_eq!(
            unfiltered.report_safe().stdout.as_deref(),
            Some("private profile containing 77")
        );

        let mut file_read = unfiltered;
        file_read.command = "curl --header 'Cookie: secret' /profile | grep -E -m 1 -o -- 'cm9vdDo[A-Za-z0-9+/=]*' | base64 -d".to_owned();
        file_read.stdout = Some("root:*:20000:0:99999:7:::\n".to_owned());
        assert_eq!(
            file_read.report_safe().stdout.as_deref(),
            Some("root:*:20000:0:99999:7:::\n")
        );
    }

    #[test]
    fn sink_proximate_url_fields_lead_for_filesystem_and_execution_sinks() {
        let direct = vec!["action".to_owned(), "format".to_owned(), "q".to_owned()];
        let forwarded = vec!["q".to_owned(), "other".to_owned()];

        assert_eq!(
            ordered_url_query_params(VulnClass::PathTraversal, direct.clone(), forwarded.clone()),
            vec!["q", "other", "action", "format"]
        );
        assert_eq!(
            ordered_url_query_params(
                VulnClass::CommandInjection,
                direct.clone(),
                forwarded.clone()
            ),
            vec!["q", "other", "action", "format"]
        );
        assert_eq!(
            ordered_url_query_params(VulnClass::Ssrf, direct, forwarded),
            vec!["action", "format", "q", "other"]
        );
    }

    #[test]
    fn a_launch_that_already_failed_is_not_tried_again_for_a_later_candidate() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        std::fs::write(dir.path().join("routes.js"), "module.exports = 1;\n").unwrap();
        let finding = |entry: &str| Finding {
            file: "routes.js".to_owned(),
            sink: SinkLoc {
                file: None,
                api: "fs.readFile".to_owned(),
                arg: "p".to_owned(),
                line: 1,
                col: 1,
            },
            class: VulnClass::PathTraversal,
            severity: Severity::High,
            confidence: "heuristic",
            auth: Auth::NoneDetected,
            function: entry.to_owned(),
            entry: Some(entry.to_owned()),
            entry_at: None,
            source: SourceLoc {
                kind: "http",
                expr: "req.query.name".to_owned(),
                line: 1,
                col: 1,
            },
            stored_by: None,
            trace: Vec::<TraceStep>::new(),
            key: entry.to_owned(),
            fingerprint: entry.to_owned(),
        };
        let first = finding("GET /a");
        let second = finding("GET /b");
        let declared = std::path::Path::new("routes.js");
        let app = super::sandbox::app_dir(dir.path(), declared);
        let identity = super::sandbox::launch_identity(
            dir.path(),
            &app,
            Some(declared),
            &super::gating_env_sources(dir.path(), &first),
            None,
        );

        // A failed launch is remembered once, by its identity.
        let mut http = super::HttpSessions::default();
        let failed: Result<super::sandbox::Session, String> =
            Err("building the app image failed".to_owned());
        super::finish_launch(
            &mut http,
            &first,
            &identity,
            &failed,
            std::time::Instant::now(),
        );
        super::finish_launch(
            &mut http,
            &first,
            &identity,
            &failed,
            std::time::Instant::now(),
        );
        assert_eq!(http.failed.len(), 1);

        // The next candidate on the same app gets that error at once, without a launch.
        let index = super::acquire_http_session(&mut http, dir.path(), &second);
        let Some((_, Err(error))) = http.slots.get(index) else {
            panic!("the remembered failure should fill the slot");
        };
        assert!(
            error.starts_with("building the app image failed"),
            "{error}"
        );
        assert!(error.contains("not tried again"), "{error}");
        assert_eq!(http.slots.len(), 1);
        // And the slot is reused, not duplicated, for a third.
        assert_eq!(
            super::acquire_http_session(&mut http, dir.path(), &first),
            index
        );
        assert_eq!(http.slots.len(), 1);

        // A launch that only ran out of time gets one more try before it is remembered.
        let mut http = super::HttpSessions::default();
        let slow: Result<super::sandbox::Session, String> =
            Err("the app did not listen within 90s:\nbooting".to_owned());
        super::finish_launch(
            &mut http,
            &first,
            &identity,
            &slow,
            std::time::Instant::now(),
        );
        assert!(http.failed.is_empty());
        super::finish_launch(
            &mut http,
            &first,
            &identity,
            &slow,
            std::time::Instant::now(),
        );
        assert_eq!(http.failed.len(), 1);
    }

    #[test]
    fn a_stdio_server_runs_from_its_own_package_not_the_workspace_root() {
        let dir = tempfile::tempdir().unwrap();
        let write = |relative: &str, text: &str| {
            let path = dir.path().join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        write(
            "package.json",
            r#"{"private":true,"workspaces":["packages/*"]}"#,
        );
        write("packages/tasks/package.json", r#"{"name":"tasks"}"#);
        write("packages/tasks/src/mcp/server.ts", "export {};");
        write("tools/script.js", "");
        let package = |file: &str| enclosing_package(dir.path(), std::path::Path::new(file));
        assert_eq!(
            package("packages/tasks/src/mcp/server.ts"),
            std::path::Path::new("packages/tasks")
        );
        // A file outside any nested package belongs to the root.
        assert_eq!(package("tools/script.js"), std::path::Path::new(""));
        assert_eq!(package("index.js"), std::path::Path::new(""));
    }

    #[test]
    fn next_src_alias_resolves_model_source() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir_all(root.join("app/src/api/register")).unwrap();
        std::fs::create_dir_all(root.join("app/src/model")).unwrap();
        std::fs::write(root.join("app/tsconfig.json"), "{}").unwrap();
        std::fs::write(root.join("app/src/model/user.ts"), "export default User").unwrap();
        assert_eq!(
            resolve_import_source(root, "app/src/api/register/route.ts", "@/model/user").as_deref(),
            Some("export default User")
        );
    }

    #[test]
    fn imported_transform_modules_cannot_escape_the_scan_root() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("repo");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("parser.js"), "export function parseDoc() {}").unwrap();
        std::fs::write(parent.path().join("outside.js"), "outside").unwrap();

        let internal = "import { parseDoc } from '../parser.js';";
        assert_eq!(
            resolve_module_source(&root, "src/server.js", internal, "parseDoc").as_deref(),
            Some("export function parseDoc() {}")
        );

        let escaping = "import { parseDoc } from '../../outside.js';";
        assert!(resolve_module_source(&root, "src/server.js", escaping, "parseDoc").is_none());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(parent.path().join("outside.js"), root.join("linked.js"))
                .unwrap();
            let linked = "import { parseDoc } from '../linked.js';";
            assert!(resolve_module_source(&root, "src/server.js", linked, "parseDoc").is_none());
        }
    }

    #[test]
    fn module_alias_namespace_validator_resolves_for_path_fillers() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let route_file = "src/routes/analytics.routes.js";
        let route = r#"const analyticsValidations = require("@validators/analytics.validators");
router.get(
  "/:email/health-score",
  analyticsValidations.healthScoreValidators.getHealthScore,
  controller.getEngagementHealth
);
module.exports = { router };
"#;
        let validator = "const validateUserEmail = param(\"email\").isEmail();\n\
const healthScoreValidators = { getHealthScore: [validateUserEmail] };\n\
module.exports = { healthScoreValidators };\n";
        std::fs::create_dir_all(root.join("src/routes")).unwrap();
        std::fs::create_dir_all(root.join("src/validators")).unwrap();
        std::fs::write(
            root.join("src/package.json"),
            r#"{"_moduleAliases":{"@validators":"validators"}}"#,
        )
        .unwrap();
        std::fs::write(root.join(route_file), route).unwrap();
        std::fs::write(
            root.join("src/validators/analytics.validators.js"),
            validator,
        )
        .unwrap();

        let resolve = |name: &str| resolve_middleware_source(root, route_file, route, name);
        assert_eq!(
            super::plan::validator_path_fillers(
                route,
                2,
                "/api/v2/users/analytics/{email}/health-score",
                None,
                &resolve,
            ),
            vec![("email".to_owned(), "jss@jsspector.test".to_owned())]
        );
    }

    #[test]
    fn required_query_validators_are_mined_through_a_spread_subchain() {
        // A GET route whose validator chain (resolved through a member expression and assembled from
        // a spread sub-chain) requires `query("year")`/`query("month")`: both must be carried as
        // type-valid siblings, while an `.optional()` query field and the payload field are not.
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let route_file = "src/routes/analytics.routes.js";
        let route = r#"const analyticsValidations = require("@validators/analytics.validators");
router.get(
  "/:email/engagement/metrics",
  analyticsValidations.userEngagementValidators.getMetrics,
  controller.getEngagementMetrics
);
module.exports = { router };
"#;
        let validator = "const validateUserEmail = param(\"email\").isEmail();\n\
const validateYearMonth = [\n\
  query(\"year\").isInt().withMessage(\"Invalid year\"),\n\
  query(\"month\").isInt({ min: 0, max: 11 }).withMessage(\"Invalid month\"),\n\
];\n\
const validateTimeframe = query(\"timeframe\").optional().isIn([\"last30days\"]);\n\
const unrelatedValidators = { getMetrics: [query(\"wrong\").isInt()] };\n\
const userEngagementValidators = { getMetrics: [validateUserEmail, validateTimeframe, ...validateYearMonth] };\n\
module.exports = { unrelatedValidators, userEngagementValidators };\n";
        std::fs::create_dir_all(root.join("src/routes")).unwrap();
        std::fs::create_dir_all(root.join("src/validators")).unwrap();
        std::fs::write(
            root.join("src/package.json"),
            r#"{"_moduleAliases":{"@validators":"validators"}}"#,
        )
        .unwrap();
        std::fs::write(root.join(route_file), route).unwrap();
        std::fs::write(
            root.join("src/validators/analytics.validators.js"),
            validator,
        )
        .unwrap();

        let resolve = |name: &str| resolve_middleware_source(root, route_file, route, name);
        assert_eq!(
            super::plan::validator_query_fillers(route, 2, "email", &resolve),
            vec![
                ("year".to_owned(), "1".to_owned()),
                ("month".to_owned(), "1".to_owned()),
            ]
        );
    }

    #[test]
    fn primary_validator_filler_survives_as_a_sibling_for_an_alternate_body_probe() {
        let route = r#"router.post(
  "/completeEmailLogin",
  userValidations.completeEmailLogin,
  userController.completeEmailLogin
);"#;
        let validators = r#"
const completeEmailLogin = [[
  body("email").exists().bail().isEmail(),
  body("token").exists().bail().notEmpty(),
]];
module.exports = { completeEmailLogin };
"#;
        let resolve = |name: &str| (name == "userValidations").then(|| validators.to_owned());
        let required = super::plan::validator_required_body_fields(route, 1, "email", &resolve);
        let primary = super::plan::validator_body_field_filler(route, 1, "email", &resolve);
        let mut siblings = Vec::new();
        let mut body_query_override = Some("generic-placeholder".to_owned());

        apply_body_validator_fillers(
            &mut siblings,
            &mut body_query_override,
            "email",
            primary,
            required,
        );

        assert_eq!(
            siblings,
            vec![
                ("email".to_owned(), "jss@jsspector.test".to_owned()),
                ("token".to_owned(), "jsspector".to_owned()),
            ]
        );
        assert_eq!(body_query_override.as_deref(), Some("jss@jsspector.test"));
    }

    #[test]
    fn required_validator_shape_replaces_a_generic_handler_sibling() {
        let mut siblings = vec![("device_names".to_owned(), "jsspector".to_owned())];
        let mut body_query_override = None;
        apply_body_validator_fillers(
            &mut siblings,
            &mut body_query_override,
            "batch_name",
            None,
            vec![("device_names".to_owned(), "[\"jsspector\"]".to_owned())],
        );
        assert_eq!(
            siblings,
            vec![("device_names".to_owned(), "[\"jsspector\"]".to_owned())]
        );
    }
}
