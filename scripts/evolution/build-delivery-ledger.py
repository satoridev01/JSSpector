#!/usr/bin/env python3
"""Build a private delivery ledger from Satori issues and local proof reports.

The ledger deliberately distinguishes a fix that is already attached to the Satori issue from a
fix that JSSpector has proven locally but still needs peer review/import.  It contains repository
and issue identifiers, so it is an operational artifact and must never be copied into the public
recipe corpus.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Iterable


def load_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return value


def normalize_repository(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    repository = value.strip().removesuffix(".git")
    for prefix in ("https://github.com/", "http://github.com/", "git@github.com:"):
        if repository.startswith(prefix):
            repository = repository[len(prefix) :]
            break
    return repository.strip("/").casefold() or None


def proof_findings(reports: Iterable[tuple[Path, dict[str, Any]]]) -> list[dict[str, Any]]:
    proofs: list[dict[str, Any]] = []
    for path, report in reports:
        git = report.get("git") if isinstance(report.get("git"), dict) else {}
        repository = normalize_repository(git.get("repository"))
        revision = git.get("revision") if isinstance(git.get("revision"), str) else None
        findings = report.get("findings")
        if not isinstance(findings, list):
            continue
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            exploitation = (
                finding.get("exploitation")
                if isinstance(finding.get("exploitation"), dict)
                else {}
            )
            fix = finding.get("fix") if isinstance(finding.get("fix"), dict) else {}
            if exploitation.get("outcome") != "verified" or fix.get("outcome") != "proven":
                continue
            proofs.append(
                {
                    "report": str(path.resolve()),
                    "repository": repository,
                    "revision": revision,
                    "class": finding.get("class"),
                    "file": finding.get("file"),
                    "title": finding.get("title"),
                    "fingerprint": finding.get("fingerprint"),
                    "exploit_strategy": exploitation.get("strategy"),
                    "fix_strategy": fix.get("strategy"),
                    "fix_file": fix.get("file"),
                    "fix_attempts": fix.get("attempts"),
                    "benign_status": fix.get("benign_status"),
                }
            )
    return proofs


def issue_key(issue: dict[str, Any]) -> tuple[Any, ...]:
    snapshot = issue.get("snapshot") if isinstance(issue.get("snapshot"), dict) else {}
    identity = issue.get("identity") if isinstance(issue.get("identity"), dict) else {}
    return (
        normalize_repository(issue.get("repository")),
        snapshot.get("revision"),
        identity.get("check_id") or snapshot.get("ruleId"),
        identity.get("path") or snapshot.get("filePath"),
        issue.get("title") or snapshot.get("title"),
    )


def proof_key(proof: dict[str, Any]) -> tuple[Any, ...]:
    return (
        normalize_repository(proof.get("repository")),
        proof.get("revision"),
        proof.get("class"),
        proof.get("file"),
        proof.get("title"),
    )


def build_ledger(
    issues_document: dict[str, Any], proofs: list[dict[str, Any]]
) -> dict[str, Any]:
    issues = issues_document.get("items")
    if not isinstance(issues, list):
        raise ValueError("issues input must contain an items array")
    proof_index = {proof_key(proof): proof for proof in proofs}
    entries: list[dict[str, Any]] = []
    for raw in issues:
        if not isinstance(raw, dict):
            continue
        snapshot = raw.get("snapshot") if isinstance(raw.get("snapshot"), dict) else {}
        verification = (
            snapshot.get("verification")
            if isinstance(snapshot.get("verification"), dict)
            else {}
        )
        attached_fix = snapshot.get("fix") if isinstance(snapshot.get("fix"), dict) else {}
        local_proof = proof_index.get(issue_key(raw))
        exploit_proven = verification.get("outcome") == "verified"
        attached_fix_proven = attached_fix.get("outcome") == "proven"
        local_fix_proven = local_proof is not None
        if exploit_proven and attached_fix_proven:
            state = "customer-ready"
        elif exploit_proven and local_fix_proven:
            state = "ready-for-peer-review-and-import"
        elif exploit_proven:
            state = "pending-fix"
        else:
            state = "pending-exploit-proof"
        identity = raw.get("identity") if isinstance(raw.get("identity"), dict) else {}
        entries.append(
            {
                "issue_id": raw.get("id"),
                "report_id": raw.get("execution_id"),
                "repository": raw.get("repository"),
                "revision": snapshot.get("revision"),
                "class": identity.get("check_id") or snapshot.get("ruleId"),
                "file": identity.get("path") or snapshot.get("filePath"),
                "title": raw.get("title") or snapshot.get("title"),
                "severity": snapshot.get("severity") or raw.get("severity"),
                "status": raw.get("status"),
                "exploitability": raw.get("exploitability"),
                "exploit_proven": exploit_proven,
                "attached_fix_proven": attached_fix_proven,
                "local_fix_proven": local_fix_proven,
                "delivery_state": state,
                "local_proof": local_proof,
            }
        )
    entries.sort(
        key=lambda entry: (
            entry["delivery_state"],
            str(entry.get("repository") or "").casefold(),
            str(entry.get("title") or "").casefold(),
            str(entry.get("issue_id") or ""),
        )
    )
    states: dict[str, int] = {}
    for entry in entries:
        state = str(entry["delivery_state"])
        states[state] = states.get(state, 0) + 1
    return {
        "schema_version": 1,
        "private": True,
        "summary": {
            "issues": len(entries),
            "exploit_proven": sum(entry["exploit_proven"] for entry in entries),
            "attached_fix_proven": sum(
                entry["attached_fix_proven"] for entry in entries
            ),
            "local_fix_proven": sum(entry["local_fix_proven"] for entry in entries),
            "states": states,
        },
        "issues": entries,
    }


def private_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.chmod(0o600)
    temporary.replace(path)
    path.chmod(0o600)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--issues", type=Path, required=True)
    parser.add_argument("--proof-report", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    reports = [(path, load_object(path)) for path in args.proof_report]
    ledger = build_ledger(load_object(args.issues), proof_findings(reports))
    private_json(args.output, ledger)
    print(json.dumps(ledger["summary"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
