#!/usr/bin/env python3
"""Apply the production Opus peer-review gate to one pinned audit finding.

The Rust audit owns exploitation and fix proof.  This small adapter deliberately reuses the exact
online peer-review policy instead of growing a second, weaker reviewer for historical backfills.
It writes the normal immutable verdict/receipt bundle and prints one JSON summary for xtask.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


ONLINE = Path(__file__).resolve().parents[1] / "online"
sys.path.insert(0, str(ONLINE))
import peer_review  # noqa: E402


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def stage_for(directory: Path | None, fingerprint: str) -> tuple[dict[str, Any] | None, str | None]:
    if directory is None or not directory.is_dir():
        return None, None
    matches: list[tuple[Path, dict[str, Any]]] = []
    for path in sorted(directory.glob("*.stage.json")):
        try:
            value = read_json(path)
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(value, dict) and value.get("source_fingerprint") == fingerprint:
            matches.append((path, value))
    if len(matches) != 1:
        return None, None
    path, value = matches[0]
    return value, hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--fingerprint", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--fix-stages", type=Path)
    parser.add_argument("--exploit-stages", type=Path)
    parser.add_argument("--claude-cli", default="claude")
    parser.add_argument("--model", default="claude-opus-5-5")
    parser.add_argument("--effort", default="medium")
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args()

    report = read_json(args.report)
    findings = report.get("findings") if isinstance(report, dict) else None
    selected = [
        finding
        for finding in findings or []
        if isinstance(finding, dict) and finding.get("fingerprint") == args.fingerprint
    ]
    if len(selected) != 1:
        parser.error(
            f"expected one finding with fingerprint {args.fingerprint}; found {len(selected)}"
        )
    fix_stage, fix_sha = stage_for(args.fix_stages, args.fingerprint)
    exploit_stage, exploit_sha = stage_for(args.exploit_stages, args.fingerprint)
    config = peer_review.PeerReviewConfig(
        claude_cli=args.claude_cli,
        model=args.model,
        reasoning_effort=args.effort,
        timeout_s=args.timeout,
    )
    bundle = peer_review.prepare_review_bundle(
        args.output,
        subject=args.checkout,
        repository=args.repository,
        revision=args.revision,
        report=report,
        finding=selected[0],
        recipe_stage=fix_stage,
        recipe_stage_sha256=fix_sha,
        exploit_recipe_stage=exploit_stage,
        exploit_recipe_stage_sha256=exploit_sha,
        config=config,
    )
    run = peer_review.run_peer_review(bundle, config)
    summary = {
        "returncode": run.returncode,
        "elapsed_s": run.elapsed_s,
        "error": run.error,
        "timed_out": run.timed_out,
        "decision": run.verdict.decision if run.verdict else None,
        "fix_status": run.verdict.fix_status if run.verdict else None,
        "exploit_verdict": run.verdict.exploit_verdict if run.verdict else None,
        "publishable": run.verdict.publishable if run.verdict else False,
        "promote_fix_recipe": run.verdict.promotes_recipe if run.verdict else False,
        "promote_exploit_recipe": (
            run.verdict.promotes_exploit_recipe if run.verdict else False
        ),
        "verdict": str(bundle.verdict) if bundle.verdict.is_file() else None,
        "receipt": str(bundle.receipt) if bundle.receipt.is_file() else None,
    }
    print(json.dumps(summary, sort_keys=True))
    return 0 if run.verdict is not None else run.returncode or 1


if __name__ == "__main__":
    raise SystemExit(main())
