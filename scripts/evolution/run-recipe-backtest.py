#!/usr/bin/env python3
"""Run the five deterministic recipe configurations on identical pinned cases.

The heavy work is delegated to ``xtask self-heal`` so every configuration uses the same scanner,
checkout cache and dynamic proof gates.  Model fixing is forcibly disabled.  A non-zero audit exit
does not abort the matrix: blocked cases are an expected measurement and the durable audit JSON is
still collected.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


CONFIGURATIONS = {
    "no-recipes": {"detection": False, "exploit": False, "fix": False},
    "exploit": {"detection": False, "exploit": True, "fix": False},
    "fix": {"detection": False, "exploit": False, "fix": True},
    "both": {"detection": False, "exploit": True, "fix": True},
    "detection": {"detection": True, "exploit": True, "fix": True},
}


def configuration_order(seed: str) -> list[str]:
    names = list(CONFIGURATIONS)
    digest = hashlib.sha256(seed.encode()).digest()
    offset = int.from_bytes(digest[:4], "big") % len(names)
    ordered = names[offset:] + names[:offset]
    if digest[4] & 1:
        ordered.reverse()
    return ordered


def private_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.chmod(0o600)
    temporary.replace(path)


def balanced_cases(
    bench: dict[str, Any], limit: int, seed: str, partition: str = "all"
) -> list[dict[str, Any]]:
    """Select class-balanced positives plus reviewed negative fixtures.

    ``limit`` bounds each side independently: a smoke run keeps its positive coverage while still
    exercising up to the same number of repository-pinned near-misses.
    """

    groups: dict[str, list[dict[str, Any]]] = {}
    for value in bench.get("cases", []):
        if (
            not isinstance(value, dict)
            or str(value.get("expected_exploitability", "")).casefold()
            != "exploitable"
            or (
                partition != "all"
                and str(value.get("partition", "")).casefold() != partition
            )
        ):
            continue
        groups.setdefault(str(value.get("class", "unknown")), []).append(value)
    for class_name, values in groups.items():
        values.sort(
            key=lambda case: hashlib.sha256(
                (
                    f"{seed}\0{class_name}\0{case.get('repository')}\0"
                    f"{case.get('finding_id')}"
                ).encode()
            ).digest()
        )
    selected: list[dict[str, Any]] = []
    classes = sorted(groups)
    while len(selected) < limit and classes:
        remaining: list[str] = []
        for class_name in classes:
            values = groups[class_name]
            if values and len(selected) < limit:
                selected.append(values.pop(0))
            if values:
                remaining.append(class_name)
        classes = remaining
    negatives = [
        value
        for value in bench.get("cases", [])
        if isinstance(value, dict)
        and (
            value.get("label") == "negative"
            or str(value.get("expected_outcome", "")).casefold()
            in {"false_positive", "not-reproduced", "rejected"}
        )
        and (
            partition == "all"
            or str(value.get("partition", "")).casefold() == partition
        )
    ]
    negatives.sort(
        key=lambda case: hashlib.sha256(
            (
                f"{seed}\0negative\0{case.get('class')}\0{case.get('repository')}\0"
                f"{case.get('finding_id')}"
            ).encode()
        ).digest()
    )
    return [*selected, *negatives[:limit]]


def environment_for(configuration: str) -> dict[str, str]:
    enabled = CONFIGURATIONS[configuration]
    environment = os.environ.copy()
    # Non-interactive SSH and CI shells often omit user-installed binaries even though both
    # `cargo` and `satori-v2` are installed in their standard per-user locations.  The backtest
    # hydrates pinned Satori evidence, so silently measuring an empty matrix without the CLI would
    # be a false result.
    path = environment.get("PATH", "")
    user_bins = [Path.home() / ".cargo/bin", Path.home() / ".local/bin"]
    environment["PATH"] = os.pathsep.join(
        [*(str(item) for item in user_bins), path]
    )
    environment["JSSPECTOR_BACKTEST_DETERMINISTIC"] = "1"
    # Every arm runs the same pinned, clean repository revisions. Reuse the verifier's
    # content-addressed application image so dependency installation and production builds happen
    # once per immutable checkout, while every finding still gets a fresh container, network,
    # canary, sink marker and proof sandwich. Dirty trees remain uncacheable in the Rust runtime.
    environment["JSS_VERIFY_IMAGE_CACHE"] = "1"
    # Guidance is deliberately inert in production. The A/B harness is the only place where an
    # anonymous, typed, validated recipe may execute before it earns candidate/stable maturity.
    environment["JSSPECTOR_EVALUATE_GUIDANCE_RECIPES"] = "1"
    for kind in ("detection", "exploit", "fix"):
        key = f"JSSPECTOR_DISABLE_{kind.upper()}_RECIPES"
        if enabled[kind]:
            environment.pop(key, None)
        else:
            environment[key] = "1"
    # A fix strategy is guidance for the model, so its A/B needs the model: the arm that offers fix
    # recipes and the arm that offers none both let it write fixes, on the same findings. The other
    # arms keep fixes deterministic, so they cost no model calls.
    if configuration in STRATEGY_ARMS:
        environment["JSSPECTOR_EVALUATE_FIX_STRATEGIES"] = "1"
    else:
        environment.pop("JSSPECTOR_EVALUATE_FIX_STRATEGIES", None)
    return environment


# The arms in which the model writes fixes: the strategy A/B's treatment and control.
STRATEGY_ARMS = frozenset({"fix", "no-recipes"})


def isolated_environment(configuration: str, directory: Path) -> dict[str, str]:
    """Use public embedded recipes without allowing private exact replays to contaminate A/B."""

    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o700)
    fix_store = directory / "fix"
    exploit_store = directory / "exploit"
    for store in (fix_store, exploit_store):
        store.mkdir(parents=True, exist_ok=True)
        store.chmod(0o700)
    environment = environment_for(configuration)
    environment["JSSPECTOR_FIX_RECIPES"] = str(fix_store.resolve())
    environment["JSSPECTOR_EXPLOIT_RECIPES"] = str(exploit_store.resolve())
    return environment


def summarize(report: dict[str, Any]) -> dict[str, Any]:
    metrics = report.get("metrics") if isinstance(report.get("metrics"), dict) else {}
    configuration = (
        report.get("configuration")
        if isinstance(report.get("configuration"), dict)
        else {}
    )
    return {
        "scanner": configuration.get("scanner"),
        "total": report.get("total", 0),
        "elapsed_ms": report.get("elapsed_ms", 0),
        "detected": metrics.get("detected", 0),
        "exploit_proven": metrics.get("exploit_proven", 0),
        "deterministic_exploits": metrics.get("deterministic_exploits", 0),
        "native_exploits": metrics.get("native_exploits", 0),
        "recipe_exploits": metrics.get("recipe_exploits", 0),
        "fix_attempted": metrics.get("fix_attempted", 0),
        "fix_proven": metrics.get("fix_proven", 0),
        "recipe_fixes": metrics.get("recipe_fixes", 0),
        "llm_fixes": metrics.get("llm_fixes", 0),
        "deterministic_recipe_fix_rate": metrics.get(
            "deterministic_recipe_fix_rate", 0.0
        ),
        "detection_rate": metrics.get("detection_rate", 0.0),
        "exploit_rate": metrics.get("exploit_rate", 0.0),
        "fix_rate": metrics.get("fix_rate", 0.0),
        "duration_ms": metrics.get("duration_ms", {}),
        "time_to_first_verified_ms": metrics.get("time_to_first_verified_ms"),
        "time_to_first_fix_ms": metrics.get("time_to_first_fix_ms"),
        "verified_per_hour": metrics.get("verified_per_hour", 0.0),
        "proven_fixes_per_hour": metrics.get("proven_fixes_per_hour", 0.0),
        "case_worker_minutes": metrics.get("case_worker_minutes", 0.0),
        "case_worker_minutes_per_verified": metrics.get(
            "case_worker_minutes_per_verified", 0.0
        ),
        "case_worker_minutes_per_fix": metrics.get("case_worker_minutes_per_fix", 0.0),
        "timeouts": metrics.get("timeouts", 0),
        "timeout_rate": metrics.get("timeout_rate", 0.0),
        "operational_failure_rate": metrics.get("operational_failure_rate", 0.0),
        "benign_control_regressions": metrics.get("benign_control_regressions", 0),
        "false_positive_publications": metrics.get("false_positive_publications", 0),
        "incorrect_published_fixes": metrics.get("incorrect_published_fixes", 0),
        "positive_cases": metrics.get("positive_cases", report.get("total", 0)),
        "negative_cases": metrics.get("negative_cases", 0),
        "negative_fixture_passes": metrics.get("negative_fixture_passes", 0),
        "negative_fixture_failures": metrics.get("negative_fixture_failures", 0),
        "recipe_contributions": metrics.get("recipe_contributions", {}),
        "by_class": metrics.get("by_class", {}),
    }


COMPARABLE_METRICS = (
    "detected",
    "exploit_proven",
    "deterministic_exploits",
    "native_exploits",
    "recipe_exploits",
    "fix_attempted",
    "fix_proven",
    "recipe_fixes",
    "llm_fixes",
    "elapsed_ms",
    "case_worker_minutes",
    "timeouts",
)


def comparison_delta(
    baseline_name: str,
    candidate_name: str,
    results: dict[str, Any],
) -> dict[str, Any] | None:
    baseline = results.get(baseline_name, {}).get("metrics")
    candidate = results.get(candidate_name, {}).get("metrics")
    if not isinstance(baseline, dict) or not isinstance(candidate, dict):
        return None
    deltas: dict[str, float | int] = {}
    for name in COMPARABLE_METRICS:
        before = baseline.get(name, 0)
        after = candidate.get(name, 0)
        if isinstance(before, (int, float)) and isinstance(after, (int, float)):
            deltas[name] = after - before
    return {
        "baseline": baseline_name,
        "candidate": candidate_name,
        "baseline_scanner": baseline.get("scanner"),
        "candidate_scanner": candidate.get("scanner"),
        "deltas": deltas,
    }


def comparison_matrix(results: dict[str, Any]) -> dict[str, Any]:
    pairs = (
        ("released-to-current-native", "released-baseline", "no-recipes"),
        ("released-to-current-recipes", "released-baseline", "both"),
        ("current-recipe-lift", "no-recipes", "both"),
    )
    return {
        label: value
        for label, baseline, candidate in pairs
        if (value := comparison_delta(baseline, candidate, results)) is not None
    }


def recipe_evidence(
    report: dict[str, Any],
    cases_by_id: dict[str, dict[str, Any]],
    configuration: str,
) -> list[dict[str, Any]]:
    """Bind private runtime recipe events to their pinned repository-level fixture metadata."""

    events: list[dict[str, Any]] = []
    for result in report.get("results", []):
        if not isinstance(result, dict):
            continue
        finding_id = result.get("finding_id")
        case = cases_by_id.get(finding_id) if isinstance(finding_id, str) else None
        if not isinstance(case, dict):
            continue
        outcome = str(case.get("expected_outcome", "unknown")).casefold()
        label = case.get("label")
        if label not in {"positive", "negative"}:
            label = (
                "positive"
                if outcome == "verified"
                else "negative"
                if outcome in {"false_positive", "not-reproduced", "rejected"}
                else "unknown"
            )
        source = case.get("source") if isinstance(case.get("source"), dict) else {}
        sink = case.get("sink") if isinstance(case.get("sink"), dict) else {}
        runtime = runtime_finding(result)
        if runtime is not None:
            source = runtime.get("source") if isinstance(runtime.get("source"), dict) else source
            sink = runtime.get("sink") if isinstance(runtime.get("sink"), dict) else sink
        flow = "traced" if runtime and runtime.get("trace") else "direct"
        shape = case.get("shape") or ":".join(
            part
            for part in (
                str(case.get("class", "unknown")),
                str(source.get("kind", "unknown")),
                str(sink.get("family") or sink.get("api") or "unknown"),
                flow,
            )
            if part
        )
        for raw in result.get("recipe_events", []):
            if not isinstance(raw, dict):
                continue
            recipe_id = raw.get("recipe_id")
            recipe_kind = raw.get("recipe_kind")
            recipe_event = raw.get("recipe_event")
            if not all(
                isinstance(value, str) and value
                for value in (recipe_id, recipe_kind, recipe_event)
            ):
                continue
            events.append(
                {
                    "recipe_id": recipe_id,
                    "recipe_kind": recipe_kind,
                    "recipe_event": recipe_event,
                    "repository": case.get("repository"),
                    "revision": case.get("revision"),
                    "finding_id": finding_id,
                    "fingerprint": result.get("fingerprint"),
                    "shape": shape,
                    "partition": case.get("partition"),
                    "label": label,
                    "configuration": configuration,
                    "outcome": raw.get("outcome"),
                    "duration_ms": result.get("elapsed_ms", 0),
                }
            )
    return events


def runtime_finding(result: dict[str, Any]) -> dict[str, Any] | None:
    """Read only the private report already produced for this pinned case.

    Public recipes remain anonymous; the richer source/sink/flow shape exists solely in the
    permission-restricted evidence bundle used by governance.
    """

    report_path = result.get("dynamic_report") or result.get("static_report")
    if not isinstance(report_path, str) or not report_path:
        return None
    try:
        report = json.loads(Path(report_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    findings = report.get("findings") if isinstance(report, dict) else None
    if not isinstance(findings, list):
        return None
    fingerprint = result.get("fingerprint")
    identity = result.get("identity")
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if (
            isinstance(fingerprint, str)
            and finding.get("fingerprint") == fingerprint
        ) or (isinstance(identity, str) and finding.get("identity") == identity):
            return finding
    return None


def historical_coverage(
    cases_by_id: dict[str, dict[str, Any]],
    reports: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Build a private, per-finding A/B matrix.

    Aggregate rates can hide a regression when one newly recovered case offsets one lost case.
    Promotion therefore reasons over each pinned identity as well as aggregate throughput.
    """

    rows: list[dict[str, Any]] = []
    for finding_id, case in sorted(cases_by_id.items()):
        expected = str(case.get("expected_outcome", "")).casefold()
        label = case.get("label")
        if label not in {"positive", "negative"}:
            label = (
                "negative"
                if expected in {"false_positive", "not-reproduced", "rejected"}
                else "positive"
            )
        configurations: dict[str, Any] = {}
        for configuration, report in reports.items():
            result = next(
                (
                    value
                    for value in report.get("results", [])
                    if isinstance(value, dict)
                    and value.get("finding_id") == finding_id
                ),
                None,
            )
            if result is None:
                configurations[configuration] = {"missing": True}
                continue
            configurations[configuration] = {
                "missing": False,
                "status": result.get("status"),
                "detected": result.get("detected") is True,
                "exploit_proven": result.get("exploit_proven") is True,
                "fix_attempted": result.get("fix_attempted") is True,
                "fix_proven": result.get("fix_proven") is True,
                "exploit_strategy": result.get("exploit_strategy"),
                "exploit_recipe": result.get("exploit_recipe"),
                "fix_strategy": result.get("fix_strategy"),
                "elapsed_ms": result.get("elapsed_ms", 0),
                "reason": result.get("reason"),
            }
        rows.append(
            {
                "finding_id": finding_id,
                "repository": case.get("repository"),
                "revision": case.get("revision"),
                "class": case.get("class"),
                "file": case.get("file"),
                "label": label,
                "partition": case.get("partition"),
                "configurations": configurations,
            }
        )
    return {"schema_version": 1, "cases": rows}


def coverage_regressions(
    coverage: dict[str, Any], comparison: str | None, baseline: str = "no-recipes"
) -> list[str]:
    if comparison is None:
        return []
    reasons: list[str] = []
    for row in coverage.get("cases", []):
        if not isinstance(row, dict) or row.get("label") == "negative":
            continue
        configurations = row.get("configurations")
        if not isinstance(configurations, dict):
            continue
        baseline_result = configurations.get(baseline)
        candidate = configurations.get(comparison)
        finding_id = row.get("finding_id", "unknown")
        if not isinstance(baseline_result, dict) or not isinstance(candidate, dict):
            continue
        scope = "released-case" if baseline == "released-baseline" else "case"
        if baseline_result.get("missing") is False and candidate.get("missing") is True:
            reasons.append(f"{comparison}:{scope}-missing:{finding_id}")
            continue
        for field, label in (
            ("detected", "detection"),
            ("exploit_proven", "exploit"),
            ("fix_proven", "fix"),
        ):
            if baseline_result.get(field) is True and candidate.get(field) is not True:
                reasons.append(f"{comparison}:{scope}-{label}-regression:{finding_id}")
    return reasons


def coverage_counts(coverage: dict[str, Any]) -> dict[str, Any]:
    configurations: dict[str, dict[str, int]] = {}
    for row in coverage.get("cases", []):
        if not isinstance(row, dict):
            continue
        for name, result in row.get("configurations", {}).items():
            if not isinstance(result, dict):
                continue
            counts = configurations.setdefault(
                name,
                {"cases": 0, "detected": 0, "exploited": 0, "fixed": 0, "missing": 0},
            )
            counts["cases"] += 1
            counts["missing"] += int(result.get("missing") is True)
            counts["detected"] += int(result.get("detected") is True)
            counts["exploited"] += int(result.get("exploit_proven") is True)
            counts["fixed"] += int(result.get("fix_proven") is True)
    return configurations


def acceptance(
    results: dict[str, Any], coverage: dict[str, Any] | None = None
) -> dict[str, Any]:
    baseline = results.get("no-recipes", {}).get("metrics", {})
    comparison_name = next(
        (
            name
            for name in ("detection", "both", "fix", "exploit")
            if results.get(name, {}).get("metrics")
        ),
        None,
    )
    comparison = (
        results.get(comparison_name, {}).get("metrics", {})
        if comparison_name is not None
        else {}
    )
    reasons: list[str] = []
    yield_lift = False
    for name, result in results.items():
        metrics = result.get("metrics", {})
        if metrics and metrics.get("total", 0) == 0:
            reasons.append(f"{name}:no-cases")
        if metrics.get("total", 0) and metrics.get("operational_failure_rate", 0) >= 1.0:
            reasons.append(f"{name}:all-cases-failed-operationally")
        if metrics.get("false_positive_publications", 0):
            reasons.append(f"{name}:false-positive-publication")
        if metrics.get("incorrect_published_fixes", 0):
            reasons.append(f"{name}:incorrect-published-fix")
        if metrics.get("benign_control_regressions", 0):
            reasons.append(f"{name}:benign-control-regression")
        if metrics.get("negative_fixture_failures", 0):
            reasons.append(f"{name}:negative-fixture-regression")
    if baseline and comparison and comparison_name is not None:
        if comparison.get("detected", 0) < baseline.get("detected", 0):
            reasons.append(f"{comparison_name}:static-recall-regressed")
        exploit_lift = comparison.get(
            "deterministic_exploits", 0
        ) > baseline.get("deterministic_exploits", 0)
        fix_lift = comparison.get("fix_proven", 0) > baseline.get("fix_proven", 0)
        if comparison_name == "fix":
            yield_lift = fix_lift
        elif comparison_name == "exploit":
            yield_lift = exploit_lift
        else:
            yield_lift = exploit_lift or fix_lift
        if not yield_lift:
            reasons.append(
                f"{comparison_name}:no-deterministic-yield-lift-observed"
            )
    else:
        reasons.append("matrix-incomplete")
    if coverage is not None:
        reasons.extend(coverage_regressions(coverage, comparison_name))
        if "released-baseline" in results:
            reasons.extend(
                coverage_regressions(coverage, comparison_name, "released-baseline")
            )
    hard_failures = [
        reason
        for reason in reasons
        if not reason.endswith("no-deterministic-yield-lift-observed")
    ]
    return {
        "passed_safety_and_recall": not hard_failures,
        "yield_lift_observed": yield_lift,
        "comparison": comparison_name,
        "reasons": reasons,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench", type=Path, required=True)
    parser.add_argument("--targets", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--hydration-cache",
        type=Path,
        help=(
            "shared private cache of pinned Satori snapshots and checkouts; defaults to "
            "<out>/cache/hydration so every A/B arm uses identical inputs"
        ),
    )
    parser.add_argument("--workers", type=int, default=12)
    parser.add_argument(
        "--limit",
        type=int,
        help="run at most this many pinned cases per configuration (useful for a smoke A/B)",
    )
    parser.add_argument("--fix-timeout", type=int, default=1200)
    parser.add_argument(
        "--finding-id",
        action="append",
        help="restrict the private matrix to this pinned finding ID (repeatable)",
    )
    parser.add_argument("--seed", default="jsspector-recipe-v2")
    parser.add_argument(
        "--partition",
        choices=("all", "train", "holdout"),
        default="all",
        help="restrict the matrix to the repository-level partition already assigned by the manifest",
    )
    parser.add_argument(
        "--configuration", action="append", choices=tuple(CONFIGURATIONS)
    )
    parser.add_argument("--resume", action="store_true")
    parser.add_argument(
        "--released-baseline-audit",
        type=Path,
        help=(
            "private self-heal audit produced by the currently released scanner; every "
            "historical capability it proves becomes a non-regression requirement"
        ),
    )
    parser.add_argument(
        "--released-scanner",
        type=Path,
        help=(
            "immutable released scanner binary to audit against the same pinned cases; "
            "its version and SHA-256 are recorded in the private result"
        ),
    )
    parser.add_argument(
        "--governance-reviews",
        type=Path,
        help="private directory of <kind>/<recipe-id>.json SHA-bound governance reviews",
    )
    parser.add_argument(
        "--apply-governance",
        action="store_true",
        help="atomically apply eligible aggregate maturity updates and quarantines to the corpus",
    )
    parser.add_argument(
        "--peer-evidence",
        type=Path,
        help="private online evidence: peer reviewers' rejections of recipe-backed fixes",
    )
    parser.add_argument(
        "--origins",
        type=Path,
        help="private JSON of each recipe id and the repositories it was learned on",
    )
    args = parser.parse_args()
    if args.released_baseline_audit is not None and args.released_scanner is not None:
        parser.error(
            "--released-baseline-audit and --released-scanner are mutually exclusive"
        )
    if args.workers < 1:
        parser.error("--workers must be positive")
    if args.limit is not None and args.limit < 1:
        parser.error("--limit must be positive")
    if args.fix_timeout < 60:
        parser.error("--fix-timeout must be at least 60 seconds")
    root = Path(__file__).resolve().parents[2]
    preflight = environment_for("no-recipes")
    for program in ("cargo", "satori-v2"):
        if shutil.which(program, path=preflight["PATH"]) is None:
            parser.error(
                f"{program} is required for pinned backtest hydration; "
                "install it or add it to PATH"
            )
    selected = args.configuration or configuration_order(args.seed)
    args.out.mkdir(parents=True, exist_ok=True)
    args.out.chmod(0o700)
    cache_root = args.out / "cache"
    cache_root.mkdir(parents=True, exist_ok=True)
    cache_root.chmod(0o700)
    hydration_cache = (
        args.hydration_cache.resolve()
        if args.hydration_cache is not None
        else (cache_root / "hydration").resolve()
    )
    hydration_cache.mkdir(parents=True, exist_ok=True)
    hydration_cache.chmod(0o700)
    bench = args.bench.resolve()
    if args.finding_id or args.limit is not None or args.partition != "all":
        value = json.loads(bench.read_text(encoding="utf-8"))
        if args.finding_id:
            wanted = set(args.finding_id)
            value = {
                **value,
                "cases": [
                    case
                    for case in value.get("cases", [])
                    if isinstance(case, dict) and case.get("finding_id") in wanted
                ],
            }
            found = {
                case.get("finding_id")
                for case in value["cases"]
                if isinstance(case, dict)
            }
            missing = sorted(wanted - found)
            if missing:
                parser.error(
                    "finding IDs are absent from the benchmark: " + ", ".join(missing)
                )
        if args.limit is not None:
            selected_cases = balanced_cases(value, args.limit, args.seed, args.partition)
        elif args.partition != "all":
            selected_cases = [
                case
                for case in value.get("cases", [])
                if isinstance(case, dict)
                and str(case.get("partition", "")).casefold() == args.partition
            ]
        else:
            selected_cases = list(value.get("cases", []))
        bench = args.out / "selected-bench.json"
        private_json(bench, {**value, "cases": selected_cases})
    selected_bench = json.loads(bench.read_text(encoding="utf-8"))
    cases_by_id = {
        case["finding_id"]: case
        for case in selected_bench.get("cases", [])
        if isinstance(case, dict) and isinstance(case.get("finding_id"), str)
    }
    results: dict[str, Any] = {}
    reports: dict[str, dict[str, Any]] = {}
    evidence: list[dict[str, Any]] = []
    if args.peer_evidence is not None and args.peer_evidence.is_file():
        peer_value = json.loads(args.peer_evidence.read_text(encoding="utf-8"))
        peer_events = peer_value.get("events") if isinstance(peer_value, dict) else peer_value
        if not isinstance(peer_events, list):
            parser.error("--peer-evidence must contain a list of events")
        evidence.extend(event for event in peer_events if isinstance(event, dict))
    if args.released_baseline_audit is not None:
        released_path = args.released_baseline_audit.resolve()
        released = json.loads(released_path.read_text(encoding="utf-8"))
        if not isinstance(released, dict):
            parser.error("--released-baseline-audit must contain a JSON object")
        reports["released-baseline"] = released
        results["released-baseline"] = {
            "returncode": None,
            "reference": True,
            "report": str(released_path),
            "metrics": summarize(released),
        }
    elif args.released_scanner is not None:
        released_scanner = args.released_scanner.resolve()
        if not released_scanner.is_file():
            parser.error(f"--released-scanner does not exist: {released_scanner}")
        released_path = args.out / "released-baseline.json"
        released_log = args.out / "released-baseline.log"
        if args.resume and released_path.is_file():
            released = json.loads(released_path.read_text(encoding="utf-8"))
            released_returncode = None
            released_wall_ms = None
            released_resumed = True
        else:
            command = [
                "cargo",
                "run",
                "--quiet",
                "-p",
                "xtask",
                "--",
                "self-heal",
                "--bench",
                str(bench),
                "--targets",
                str(args.targets.resolve()),
                "--cache",
                str((cache_root / "released-baseline").resolve()),
                "--hydration-cache",
                str(hydration_cache),
                "--all-cases",
                "--include-negative-cases",
                "--no-repair",
                "--scanner",
                str(released_scanner),
                "--jobs",
                str(args.workers),
                "--fix-attempts",
                "1",
                "--fix-timeout",
                str(args.fix_timeout),
                "--audit-output",
                str(released_path.resolve()),
            ]
            started = time.monotonic()
            released_log.touch(mode=0o600, exist_ok=True)
            released_log.chmod(0o600)
            with released_log.open("w") as output:
                completed = subprocess.run(
                    command,
                    cwd=root,
                    env=isolated_environment(
                        "both", cache_root / "released-baseline" / "recipe-stores"
                    ),
                    stdout=output,
                    stderr=subprocess.STDOUT,
                    check=False,
                )
            released_log.chmod(0o600)
            released_returncode = completed.returncode
            released_wall_ms = round((time.monotonic() - started) * 1000)
            released_resumed = False
            released = (
                json.loads(released_path.read_text(encoding="utf-8"))
                if released_path.is_file()
                else {}
            )
        reports["released-baseline"] = released
        results["released-baseline"] = {
            "returncode": released_returncode,
            "reference": True,
            "resumed": released_resumed,
            "wall_ms": released_wall_ms,
            "report": str(released_path),
            "log": str(released_log),
            "metrics": summarize(released),
        }

    def persist_matrix() -> dict[str, Any]:
        coverage = historical_coverage(cases_by_id, reports)
        private_json(args.out / "coverage.json", coverage)
        private_json(
            args.out / "recipe-evidence.json",
            {"schema_version": 1, "events": evidence},
        )
        private_json(
            args.out / "summary.json",
            {
                "schema_version": 1,
                "seed": args.seed,
                "workers": args.workers,
                "limit": args.limit,
                "partition": args.partition,
                "order": selected,
                "configurations": CONFIGURATIONS,
                "private_stores_isolated": True,
                "released_baseline": (
                    str(args.released_baseline_audit.resolve())
                    if args.released_baseline_audit is not None
                    else str((args.out / "released-baseline.json").resolve())
                    if args.released_scanner is not None
                    else None
                ),
                "results": results,
                "coverage_report": str((args.out / "coverage.json").resolve()),
                "coverage": coverage_counts(coverage),
                "comparisons": comparison_matrix(results),
                "acceptance": acceptance(results, coverage),
            },
        )
        return coverage

    for ordinal, configuration in enumerate(selected):
        audit = args.out / f"{ordinal:02}-{configuration}.json"
        log = args.out / f"{ordinal:02}-{configuration}.log"
        if args.resume and audit.is_file():
            report = json.loads(audit.read_text())
            reports[configuration] = report
            results[configuration] = {
                "returncode": None,
                "resumed": True,
                "report": str(audit),
                "metrics": summarize(report),
            }
            evidence.extend(recipe_evidence(report, cases_by_id, configuration))
            continue
        cache = cache_root / configuration
        command = [
            "cargo",
            "run",
            "--quiet",
            "-p",
            "xtask",
            "--",
            "self-heal",
            "--bench",
            str(bench),
            "--targets",
            str(args.targets.resolve()),
            "--cache",
            str(cache.resolve()),
            "--hydration-cache",
            str(hydration_cache),
            "--all-cases",
            "--include-negative-cases",
            "--no-repair",
            "--jobs",
            str(args.workers),
            "--fix-attempts",
            "1",
            "--fix-timeout",
            str(args.fix_timeout),
            "--audit-output",
            str(audit.resolve()),
        ]
        started = time.monotonic()
        log.touch(mode=0o600, exist_ok=True)
        log.chmod(0o600)
        with log.open("w") as output:
            completed = subprocess.run(
                command,
                cwd=root,
                env=isolated_environment(
                    configuration, cache / "recipe-stores"
                ),
                stdout=output,
                stderr=subprocess.STDOUT,
                check=False,
            )
        log.chmod(0o600)
        report = json.loads(audit.read_text()) if audit.is_file() else {}
        reports[configuration] = report
        results[configuration] = {
            "returncode": completed.returncode,
            "resumed": False,
            "wall_ms": round((time.monotonic() - started) * 1000),
            "report": str(audit),
            "log": str(log),
            "metrics": summarize(report),
        }
        evidence.extend(recipe_evidence(report, cases_by_id, configuration))
        persist_matrix()
    # A fully resumed run still needs to recompute the decision.  Otherwise a corrected
    # evaluator keeps serving the stale summary written by the original run.
    coverage = persist_matrix()
    governance_report = (args.out / "governance.json").resolve()

    def govern(*, apply: bool, quarantine_only: bool = False) -> subprocess.CompletedProcess:
        command = [
            sys.executable,
            str(root / "scripts/evolution/apply-recipe-governance.py"),
            "--root",
            str(root),
            "--evidence",
            str((args.out / "recipe-evidence.json").resolve()),
            "--output",
            str(governance_report),
        ]
        if args.governance_reviews is not None:
            command.extend(("--reviews", str(args.governance_reviews.resolve())))
        if args.origins is not None and args.origins.is_file():
            command.extend(("--origins", str(args.origins.resolve())))
        if apply:
            command.append("--apply")
        if quarantine_only:
            command.append("--quarantine-only")
        return subprocess.run(command, cwd=root, check=False)

    # First calculate the complete decision without touching the public corpus. Promotion is a
    # transaction gated by the matrix; a failed/held run may only persist a quarantine kill switch.
    governed = govern(apply=False)
    summary_value = json.loads(
        (args.out / "summary.json").read_text(encoding="utf-8")
    )
    governance_value = json.loads(governance_report.read_text(encoding="utf-8"))
    complete = all(value.get("report") for value in results.values())
    decision = acceptance(results, coverage)
    accepted = (
        decision["passed_safety_and_recall"]
        and decision["yield_lift_observed"]
        and governance_value.get("quarantined_count", 0) == 0
    )
    applied = False
    if args.apply_governance and governance_value.get("quarantined_count", 0):
        governed = govern(apply=True, quarantine_only=True)
        governance_value = json.loads(governance_report.read_text(encoding="utf-8"))
        applied = True
    elif args.apply_governance and complete and accepted:
        governed = govern(apply=True)
        governance_value = json.loads(governance_report.read_text(encoding="utf-8"))
        applied = True
    summary_value["governance"] = {
        "returncode": governed.returncode,
        "report": str(governance_report),
        "applied": applied,
        "requested": args.apply_governance,
        "quarantine_only": governance_value.get("quarantine_only", False),
        "evaluated_count": governance_value.get("evaluated_count", 0),
        "changed_count": governance_value.get("changed_count", 0),
        "quarantined_count": governance_value.get("quarantined_count", 0),
    }
    private_json(args.out / "summary.json", summary_value)
    return 0 if complete and accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
