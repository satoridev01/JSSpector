#!/usr/bin/env python3
"""Build the pinned private JSSpector exploitability regression corpus.

The Satori advisory is the durable index.  Local jsspector-monitor artifacts add the exact scanner
revision, fingerprint and structured PoC when they are available.  Older monitor runs did not retain
that context, so their repository revision is resolved to the default-branch commit that GitHub
reported at the advisory timestamp. Optionally, peer-reviewed `verified_research` reports contribute
their already-pinned current-engine evidence without converting private PoCs into public recipes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PRUNE = {
    ".cargo-target",
    ".git",
    ".venv",
    "__pycache__",
    "checkout",
    "node_modules",
    "scanner-generations",
    "target-evidence",
}


def repository_partition(repository: str, seed: str, holdout_percent: int) -> str:
    """Partition by repository so findings from one project can never leak across the split."""
    if not 1 <= holdout_percent <= 99:
        raise ValueError("holdout_percent must be between 1 and 99")
    digest = hashlib.sha256(f"{seed}\0{repository.casefold()}".encode()).digest()
    return "holdout" if int.from_bytes(digest[:8], "big") % 100 < holdout_percent else "train"


def labelled_case(case: dict[str, Any], seed: str, holdout_percent: int) -> dict[str, Any]:
    result = dict(case)
    outcome = str(result.get("expected_outcome", "unknown")).casefold()
    result["label"] = "positive" if outcome == "verified" else (
        "negative" if outcome in {"false_positive", "not-reproduced", "rejected"} else "unknown"
    )
    result["partition"] = repository_partition(
        str(result["repository"]), seed, holdout_percent
    )
    return result


def external_negative_cases(path: Path | None) -> list[dict[str, Any]]:
    """Load reviewed near-misses/false positives without copying them into public recipes."""
    if path is None:
        return []
    value = json.loads(path.read_text(encoding="utf-8"))
    cases = value.get("cases") if isinstance(value, dict) else value
    if not isinstance(cases, list):
        raise ValueError("negative case input must be a list or an object containing cases")
    accepted: list[dict[str, Any]] = []
    for number, raw in enumerate(cases, 1):
        if not isinstance(raw, dict):
            raise ValueError(f"negative case {number} must be an object")
        case = dict(raw)
        if not all(isinstance(case.get(key), str) and case[key] for key in ("repository", "revision")):
            raise ValueError(f"negative case {number} requires repository and revision")
        if not isinstance(case.get("finding_id") or case.get("scanner_fingerprint"), str):
            raise ValueError(f"negative case {number} requires finding_id or scanner_fingerprint")
        outcome = str(case.get("expected_outcome", "false_positive")).casefold()
        if outcome not in {"false_positive", "not-reproduced", "rejected"}:
            raise ValueError(f"negative case {number} has positive/unknown outcome {outcome}")
        case["expected_outcome"] = outcome
        case.setdefault("expected_exploitability", "not-exploitable")
        case.setdefault("expected_fix", False)
        case.setdefault("revision_source", "reviewed-negative-fixture")
        accepted.append(case)
    return accepted


EMPTY_ISSUE_LISTING = "No issues found"


def command_json(argv: list[str], *, env: dict[str, str] | None = None) -> Any:
    completed = subprocess.run(
        argv,
        check=True,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        env=env,
    )
    if completed.stdout.strip() == EMPTY_ISSUE_LISTING:
        # Satori CLIs older than the --json listing fix print this text for an execution without
        # issues even under --json. It is an empty page, not a failure.
        return {"total": 0, "items": []}
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"{' '.join(argv[:4])} printed non-JSON output: {completed.stdout[:200]!r}"
        ) from error


def paged_items(
    command: list[str], *, env: dict[str, str] | None = None, quantity: int = 200
) -> list[dict[str, Any]]:
    """Read an entire Satori collection without trusting the first-page default."""
    page = 1
    collected: list[dict[str, Any]] = []
    while True:
        response = command_json(
            [
                "satori-v2",
                "--json",
                *command,
                "--page",
                str(page),
                "--quantity",
                str(quantity),
            ],
            env=env,
        )
        items = response.get("items") if isinstance(response, dict) else None
        if not isinstance(items, list):
            raise RuntimeError(f"Satori {' '.join(command)} returned no items array")
        current = [item for item in items if isinstance(item, dict)]
        collected.extend(current)
        total = response.get("total")
        if not current or (isinstance(total, int) and len(collected) >= total):
            return collected
        if len(current) < quantity:
            return collected
        page += 1


def monitor_contexts(root: Path) -> dict[str, list[dict[str, Any]]]:
    contexts: dict[str, list[dict[str, Any]]] = {}
    if not root.is_dir():
        return contexts
    for base, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in PRUNE]
        if "context.json" not in files or "selfcheck" not in Path(base).parts:
            continue
        directory = Path(base)
        try:
            context = json.loads((directory / "context.json").read_text())
        except (OSError, json.JSONDecodeError):
            continue
        finding_id = context.get("finding_id")
        if not finding_id or not context.get("revision"):
            continue
        record: dict[str, Any] = {"context": context, "directory": str(directory)}
        for name in ("evidence", "finding", "result"):
            try:
                record[name] = json.loads((directory / f"{name}.json").read_text())
            except (OSError, json.JSONDecodeError):
                pass
        contexts.setdefault(finding_id, []).append(record)
    return contexts


def best_context(records: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not records:
        return None
    return max(
        records,
        key=lambda record: (
            (record.get("result") or {}).get("outcome") == "verified",
            (record.get("evidence") or {}).get("verification", {}).get("outcome") == "verified",
            record["directory"],
        ),
    )


def github_environment() -> dict[str, str]:
    """`gh`'s environment: its own login when it has one, else the first token the online run was
    given (`GITHUB_TOKENS`), which is all the online environment provides."""

    environment = os.environ.copy()
    if not environment.get("GH_TOKEN"):
        tokens = [
            token
            for token in re.split(r"[\s,]+", environment.get("GITHUB_TOKENS", ""))
            if token
        ]
        if tokens:
            environment["GH_TOKEN"] = tokens[0]
    return environment


def historical_head(repository: str, timestamp: str) -> str:
    until = timestamp.replace("+00:00", "Z")
    output = subprocess.run(
        [
            "gh",
            "api",
            "-X",
            "GET",
            f"repos/{repository}/commits",
            "-f",
            f"until={until}",
            "-f",
            "per_page=1",
            "--jq",
            ".[0].sha",
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        env=github_environment(),
    ).stdout.strip()
    if len(output) != 40:
        raise RuntimeError(f"GitHub returned no historical commit for {repository} at {timestamp}")
    return output


def finding_from(record: dict[str, Any] | None) -> dict[str, Any] | None:
    if not record:
        return None
    evidence = record.get("evidence") or {}
    finding = evidence.get("finding")
    if isinstance(finding, dict):
        return finding
    result = record.get("result") or {}
    current = result.get("current_finding")
    return current if isinstance(current, dict) else None


def advisory_file(description: str) -> str | None:
    match = re.search(r"File:\s+`?([^\n`(]+)", description)
    return match.group(1).strip() if match else None


def advisory_class(title: str) -> str | None:
    text = title.lower()
    if "server-side request forgery" in text or "ssrf" in text:
        return "ssrf"
    if "nosql" in text or "operator injection" in text or "array-valued email" in text:
        return "nosql-injection"
    if "sql injection" in text:
        return "sql-injection"
    if "prototype pollution" in text:
        return "prototype-pollution"
    if "cross-site scripting" in text or "xss" in text:
        return "xss"
    if "command injection" in text:
        return "command-injection"
    if "code injection" in text or "javascript execution" in text:
        return "code-injection"
    if "path traversal" in text or "arbitrary file" in text or "out-of-root" in text:
        return "path-traversal"
    return None


def advisory_poc(description: str) -> dict[str, str] | None:
    match = re.search(r"POC:.*?```[^\n]*\n(.*?)```", description, re.IGNORECASE | re.DOTALL)
    if not match:
        return None
    transcript = match.group(1).strip()
    evidence = re.search(r"^Evidence:\s*(.+)$", description, re.IGNORECASE | re.MULTILINE)
    result = {"transcript": transcript}
    if evidence:
        result["evidence"] = evidence.group(1).strip()
    return result


def has_proven_fix(snapshot: Any) -> bool:
    if not isinstance(snapshot, dict):
        return False
    fix = snapshot.get("fix")
    return (
        isinstance(fix, dict)
        and fix.get("outcome") == "proven"
        and isinstance(fix.get("diff"), str)
        and bool(fix["diff"].strip())
    )


def fixed_twin(case: dict[str, Any], snapshot: Any) -> dict[str, Any] | None:
    """The negative twin of a verified case whose fix was dynamically proven: the same pinned
    revision with that exact fix applied, which must no longer verify. It catches exploit and
    detection knowledge that "verifies" an app already fixed. The diff stays in this private
    manifest; nothing derived from it is ever published."""

    if not has_proven_fix(snapshot):
        return None
    return {
        **case,
        "finding_id": f"{case['finding_id']}:fixed",
        "revision_source": f"{case['revision_source']}+proven-fix",
        "expected_exploitability": "not-exploitable",
        "expected_outcome": "not-reproduced",
        "expected_fix": False,
        "apply_patch": snapshot["fix"]["diff"],
        "fixed_twin_of": case["finding_id"],
    }


def verified_research_cases(*, env: dict[str, str]) -> list[dict[str, Any]]:
    """Import only current, peer-reviewed, dynamically verified online findings.

    These records remain private regression evidence. They are never converted directly into a
    public recipe: `jsspector evolve` must reproduce the pinned finding with the current verifier
    before any engine knowledge can advance.
    """
    reports = paged_items(
        ["reports", "search", "--tag", "campaign:verified_research"], env=env
    )
    reports.sort(key=lambda report: str(report.get("created_at") or ""), reverse=True)
    cases_by_finding: dict[str, dict[str, Any]] = {}
    for report in reports:
        report_id = report.get("id")
        job = report.get("job")
        tags = job.get("tags") if isinstance(job, dict) else None
        repository = report.get("repository")
        revision = tags.get("revision") if isinstance(tags, dict) else None
        if (
            not isinstance(report_id, str)
            or not isinstance(repository, str)
            or not isinstance(revision, str)
            or len(revision) not in {40, 64}
            or not all(character in "0123456789abcdefABCDEF" for character in revision)
            or not isinstance(tags, dict)
            or tags.get("peer_review_policy") != "jsspector-peer-review"
        ):
            continue
        for issue in paged_items(["issues", report_id], env=env):
            snapshot = issue.get("snapshot")
            verification = snapshot.get("verification") if isinstance(snapshot, dict) else None
            poc = verification.get("poc") if isinstance(verification, dict) else None
            identity = issue.get("identity")
            rule = snapshot.get("ruleId") if isinstance(snapshot, dict) else None
            file = snapshot.get("filePath") if isinstance(snapshot, dict) else None
            finding_id = issue.get("id")
            if (
                issue.get("status") != "TP"
                or issue.get("exploitability") != "EXPLOITABLE"
                or not isinstance(finding_id, str)
                or not isinstance(snapshot, dict)
                or not isinstance(verification, dict)
                or verification.get("outcome") != "verified"
                or verification.get("verifier") != "jsspector"
                or not isinstance(poc, dict)
                or not isinstance(rule, str)
                or not isinstance(file, str)
            ):
                continue
            # A finding can remain present in more than one retained report. Satori finding IDs
            # are globally stable, so replay it once and retain the newest report instead of
            # inflating the corpus and verification cost.
            if finding_id in cases_by_finding:
                continue
            case = cases_by_finding.setdefault(
                finding_id,
                {
                    "repository": repository,
                    "revision": revision,
                    "revision_source": "verified-research-report",
                    "finding_id": finding_id,
                    "source_report_id": report_id,
                    "expected_exploitability": "exploitable",
                    "title": str(issue.get("title") or snapshot.get("title") or rule),
                    "file": file,
                    "class": rule,
                    # Satori's 64-character issue fingerprint is not JSSpector's short scanner
                    # fingerprint. The replay matcher intentionally migrates these cases from
                    # snapshot rule/file/line/source evidence instead of conflating the two.
                    "scanner_fingerprint": None,
                    "scanner_identity": None,
                    "satori_fingerprint": issue.get("fingerprint"),
                    "expected_outcome": "verified",
                    "expected_fix": has_proven_fix(snapshot),
                    "poc": poc,
                    "identity": identity if isinstance(identity, dict) else None,
                },
            )
            twin = fixed_twin(case, snapshot)
            if twin is not None:
                cases_by_finding.setdefault(twin["finding_id"], twin)
    return list(cases_by_finding.values())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--organization",
        default=os.environ.get("SATORI_ORGANIZATION") or None,
        help="Satori organization [default: SATORI_ORGANIZATION, else the Satori CLI's own]",
    )
    parser.add_argument(
        "--monitor-runs",
        type=Path,
        default=Path.home() / "repos/jsspector-monitor/runs",
    )
    parser.add_argument(
        "--repos", type=Path, default=Path("corpus/regressions/repositories.txt")
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("target/self-heal/exploitability-regressions.json"),
    )
    parser.add_argument(
        "--targets-output",
        type=Path,
        default=Path("corpus/regressions/exploitability-targets.txt"),
    )
    parser.add_argument(
        "--index-output",
        type=Path,
        default=Path("corpus/regressions/exploitability-targets.json"),
    )
    parser.add_argument(
        "--include-verified-research",
        action="store_true",
        help=(
            "also import pinned, peer-reviewed jsspector online findings as private replay "
            "cases; they are reverified and never become recipes directly"
        ),
    )
    parser.add_argument(
        "--negative-cases",
        type=Path,
        help="reviewed false positives and near-misses kept as private negative fixtures",
    )
    parser.add_argument("--partition-seed", default="jsspector-recipe-v2")
    parser.add_argument("--holdout-percent", type=int, default=25)
    args = parser.parse_args()

    if not shutil.which("satori-v2"):
        parser.error("satori-v2 is required")
    if not shutil.which("gh"):
        parser.error("gh is required to pin revisions missing from monitor artifacts")

    repositories = {
        line.strip()
        for line in args.repos.read_text().splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    env = os.environ.copy()
    if args.organization:
        env["SATORI_ORGANIZATION"] = str(args.organization)
    response = command_json(["satori-v2", "advisories", "--json", "-l", "200"], env=env)
    advisories = [
        advisory
        for advisory in response.get("items", [])
        if advisory.get("repository") in repositories
    ]
    contexts = monitor_contexts(args.monitor_runs)
    revision_cache: dict[tuple[str, str], str] = {}
    cases: list[dict[str, Any]] = []

    for advisory in advisories:
        finding_id = advisory["finding_id"]
        record = best_context(contexts.get(finding_id, []))
        finding = finding_from(record)
        context = (record or {}).get("context") or {}
        revision = context.get("revision")
        revision_source = "monitor-context"
        if not revision:
            key = (advisory["repository"], advisory["created_at"])
            revision = revision_cache.get(key)
            if not revision:
                revision = historical_head(*key)
                revision_cache[key] = revision
            revision_source = "github-head-at-advisory-time"

        description = advisory.get("description") or ""
        poc = (finding or {}).get("poc") or advisory_poc(description)
        case = {
            "repository": advisory["repository"],
            "revision": revision,
            "revision_source": revision_source,
            "finding_id": finding_id,
            "advisory_id": advisory["id"],
            "expected_exploitability": advisory.get("exploitability", "UNKNOWN").lower(),
            "title": advisory["title"],
            "file": (finding or {}).get("file") or advisory_file(description),
            "class": (finding or {}).get("class") or advisory_class(advisory["title"]),
            "scanner_fingerprint": (finding or {}).get("fingerprint"),
            "scanner_identity": (finding or {}).get("identity"),
            "satori_fingerprint": ((record or {}).get("finding") or {}).get("fingerprint"),
            "scanner_version": context.get("scanner_version"),
            "scanner_sha256": context.get("scanner_sha256"),
            "expected_outcome": "verified"
            if advisory.get("exploitability") == "EXPLOITABLE"
            else "unknown",
            "expected_fix": has_proven_fix(finding),
            "poc": poc,
        }
        cases.append(case)

    if args.include_verified_research:
        online_cases = verified_research_cases(env=env)
        existing = {case["finding_id"] for case in cases}
        cases.extend(
            case for case in online_cases if case["finding_id"] not in existing
        )

    negatives = external_negative_cases(args.negative_cases)
    existing_identities = {
        (case["repository"].casefold(), str(case.get("finding_id") or case.get("scanner_fingerprint")))
        for case in cases
    }
    cases.extend(
        case
        for case in negatives
        if (
            case["repository"].casefold(),
            str(case.get("finding_id") or case.get("scanner_fingerprint")),
        )
        not in existing_identities
    )

    cases = [
        labelled_case(case, args.partition_seed, args.holdout_percent) for case in cases
    ]

    cases.sort(
        key=lambda case: (
            case["repository"].lower(),
            str(case.get("finding_id") or case.get("scanner_fingerprint") or ""),
        )
    )
    manifest = {
        "schema_version": 2,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_organization": str(args.organization) if args.organization else None,
        "includes_verified_research": args.include_verified_research,
        "partition_seed": args.partition_seed,
        "holdout_percent": args.holdout_percent,
        "repositories": len({case["repository"] for case in cases}),
        "positive_repositories": len(
            {
                case["repository"]
                for case in cases
                if case["expected_outcome"] == "verified"
            }
        ),
        "negative_repositories": len(
            {case["repository"] for case in cases if case["label"] == "negative"}
        ),
        "cases": cases,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    grouped: dict[tuple[str, str], set[str]] = {}
    for case in cases:
        # Keep the legacy self-heal target list positive-only: that runner expects every named
        # fingerprint to verify. Negative cases remain in the private manifest for the A/B and
        # promotion harness, where their expected rejection is explicit.
        if case.get("label") != "positive":
            continue
        key = (case["repository"], case["revision"])
        grouped.setdefault(key, set())
        if case.get("scanner_fingerprint"):
            grouped[key].add(case["scanner_fingerprint"])
    replayable = {
        key: fingerprints for key, fingerprints in grouped.items() if fingerprints
    }
    targets = sorted(
        {
            f"{repository}@{revision}"
            for repository, revision in replayable
        },
        key=str.lower,
    )
    args.targets_output.write_text("\n".join(targets) + "\n")
    index = {
        "schema_version": 2,
        "targets": [
            {
                "repository": repository,
                "revision": revision,
                "fingerprints": sorted(fingerprints),
                "identities": sorted(
                    {
                        case["scanner_identity"]
                        for case in cases
                        if case["repository"] == repository
                        and case["revision"] == revision
                        and case.get("scanner_fingerprint") in fingerprints
                        and case.get("scanner_identity")
                    }
                ),
                "cases": [
                    {
                        "finding_id": case["finding_id"],
                        "fingerprint": case["scanner_fingerprint"],
                        "identity": case.get("scanner_identity"),
                        "file": case.get("file"),
                        "class": case.get("class"),
                        "title": case.get("title"),
                        "label": case.get("label"),
                        "partition": case.get("partition"),
                    }
                    for case in cases
                    if case["repository"] == repository
                    and case["revision"] == revision
                    and case.get("scanner_fingerprint") in fingerprints
                ],
            }
            for (repository, revision), fingerprints in sorted(
                replayable.items(), key=lambda item: (item[0][0].lower(), item[0][1])
            )
        ],
    }
    args.index_output.write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")
    print(
        f"wrote {len(cases)} cases across {manifest['repositories']} repositories "
        f"({manifest['positive_repositories']} positive, {manifest['negative_repositories']} "
        f"negative; {len(targets)} replayable targets; "
        f"{len(grouped) - len(replayable)} missing fingerprints) "
        f"to {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
