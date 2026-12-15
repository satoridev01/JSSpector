#!/usr/bin/env python3
"""Close the recipe-learning gate before a public evolution release.

The online controller records peer-reviewed anonymous stages as inert guidance. This coordinator
builds (or consumes) a private pinned benchmark, runs the deterministic A/B matrix with guidance
enabled only inside that harness, applies aggregate governance, and emits a small private decision.
It never commits, tags or pushes: the controller may publish only a ``promote`` or ``quarantine``
decision after reading the durable result.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any


def private_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.chmod(0o600)
    temporary.replace(path)


def load_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected an object in {path}")
    return value


def run(command: list[str], *, root: Path, log: Path) -> int:
    log.parent.mkdir(parents=True, exist_ok=True)
    log.parent.chmod(0o700)
    with log.open("w", encoding="utf-8") as output:
        completed = subprocess.run(
            command,
            cwd=root,
            env=os.environ.copy(),
            stdout=output,
            stderr=subprocess.STDOUT,
            check=False,
        )
    log.chmod(0o600)
    return completed.returncode


def decision(summary: dict[str, Any]) -> dict[str, Any]:
    acceptance = summary.get("acceptance")
    governance = summary.get("governance")
    if not isinstance(acceptance, dict) or not isinstance(governance, dict):
        return {
            "outcome": "failed",
            "publish": False,
            "reason": "backtest summary has no acceptance/governance decision",
        }
    quarantined = int(governance.get("quarantined_count", 0) or 0)
    changed = int(governance.get("changed_count", 0) or 0)
    safety = acceptance.get("passed_safety_and_recall") is True
    lift = acceptance.get("yield_lift_observed") is True
    if quarantined:
        return {
            "outcome": "quarantine",
            "publish": changed > 0,
            "reason": "a negative fixture or regression quarantined recipe knowledge",
            "changed_count": changed,
            "quarantined_count": quarantined,
        }
    if not safety:
        return {
            "outcome": "failed",
            "publish": False,
            "reason": "safety, recall, or operational acceptance failed",
            "changed_count": changed,
            "quarantined_count": 0,
        }
    if not lift or changed == 0:
        return {
            "outcome": "held",
            "publish": False,
            "reason": (
                "no deterministic holdout lift was measured"
                if not lift
                else "no reviewed recipe earned a maturity change"
            ),
            "changed_count": changed,
            "quarantined_count": 0,
        }
    return {
        "outcome": "promote",
        "publish": True,
        "reason": "safety passed and deterministic yield improved",
        "changed_count": changed,
        "quarantined_count": 0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--reviews", type=Path, required=True)
    parser.add_argument("--bench", type=Path)
    parser.add_argument("--targets", type=Path)
    parser.add_argument("--negative-cases", type=Path)
    parser.add_argument(
        "--hydration-cache",
        type=Path,
        help="existing private pinned snapshot/checkout cache for an offline or resumed evaluation",
    )
    parser.add_argument(
        "--released-scanner",
        type=Path,
        help="immutable released scanner binary used as a per-finding non-regression baseline",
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
    parser.add_argument("--workers", type=int, default=12)
    parser.add_argument("--limit", type=int, default=12)
    parser.add_argument("--fix-timeout", type=int, default=1200)
    parser.add_argument(
        "--resume",
        action="store_true",
        help="reuse completed A/B arms in the output directory and recompute all decisions",
    )
    args = parser.parse_args(argv)
    if args.workers < 1 or args.limit < 1:
        parser.error("workers and limit must be positive")
    if args.fix_timeout < 60:
        parser.error("fix timeout must be at least 60 seconds")
    if (args.bench is None) != (args.targets is None):
        parser.error("bench and targets must be supplied together")

    root = args.root.resolve()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    out.chmod(0o700)
    result_path = out / "decision.json"
    if args.bench is None:
        bench = out / "regressions.json"
        targets = out / "targets.json"
        command = [
            sys.executable,
            str(root / "scripts/evolution/build-regression-manifest.py"),
            "--repos",
            str(root / "corpus/regressions/repositories.txt"),
            "--output",
            str(bench),
            "--targets-output",
            str(out / "repositories.txt"),
            "--index-output",
            str(targets),
            "--include-verified-research",
        ]
        if args.negative_cases is not None and args.negative_cases.is_file():
            command.extend(("--negative-cases", str(args.negative_cases.resolve())))
        if run(command, root=root, log=out / "manifest.log") != 0:
            private_json(
                result_path,
                {"schema_version": 1, "outcome": "failed", "publish": False,
                 "reason": "building the pinned regression manifest failed"},
            )
            return 1
    else:
        bench = args.bench.resolve()
        targets = args.targets.resolve()

    matrix = out / "matrix"
    command = [
        sys.executable,
        str(root / "scripts/evolution/run-recipe-backtest.py"),
        "--bench",
        str(bench),
        "--targets",
        str(targets),
        "--out",
        str(matrix),
        "--workers",
        str(args.workers),
        "--limit",
        str(args.limit),
        "--fix-timeout",
        str(args.fix_timeout),
        "--governance-reviews",
        str(args.reviews.resolve()),
        "--apply-governance",
    ]
    if args.hydration_cache is not None:
        command.extend(("--hydration-cache", str(args.hydration_cache.resolve())))
    if args.released_scanner is not None:
        command.extend(("--released-scanner", str(args.released_scanner.resolve())))
    if args.resume:
        command.append("--resume")
    if args.peer_evidence is not None and args.peer_evidence.is_file():
        command.extend(("--peer-evidence", str(args.peer_evidence.resolve())))
    if args.origins is not None and args.origins.is_file():
        command.extend(("--origins", str(args.origins.resolve())))
    returncode = run(command, root=root, log=out / "backtest.log")
    summary_path = matrix / "summary.json"
    if not summary_path.is_file():
        private_json(
            result_path,
            {"schema_version": 1, "outcome": "failed", "publish": False,
             "reason": f"backtest exited {returncode} without a summary"},
        )
        return 1
    result = {"schema_version": 1, **decision(load_object(summary_path))}
    result["summary"] = str(summary_path)
    result["backtest_returncode"] = returncode
    private_json(result_path, result)
    return {"promote": 0, "held": 2, "quarantine": 3}.get(result["outcome"], 1)


if __name__ == "__main__":
    raise SystemExit(main())
