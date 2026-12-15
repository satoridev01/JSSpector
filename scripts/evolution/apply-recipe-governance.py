#!/usr/bin/env python3
"""Apply private backtest evidence to public recipe maturity without leaking provenance.

The input evidence and peer-review receipts stay private.  Only aggregate counters, gates and the
calculated maturity are written into schema-v2 public recipes.  Recipes with no correlated evidence
are untouched; guidance is never promoted without a SHA-bound governance review, positive train
proof, and a negative-fixture pass.  A regression may quarantine a recipe immediately.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
from typing import Any, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "jsspector_recipe_governance", Path(__file__).with_name("recipe_governance.py")
)
if SPEC is None or SPEC.loader is None:  # pragma: no cover - installation corruption
    raise RuntimeError("cannot load recipe governance module")
governance = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(governance)

CORPORA = {
    "detection": Path("corpus/detection-recipes/recipes"),
    "exploit": Path("corpus/exploit-recipes/recipes"),
    "fix": Path("corpus/fix-recipes/recipes"),
}


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def atomic_json(path: Path, value: Any, *, private: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if private:
        path.parent.chmod(0o700)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    if private:
        temporary.chmod(0o600)
    temporary.replace(path)


def review_for(directory: Path | None, kind: str, recipe_id: str) -> Mapping[str, Any] | None:
    if directory is None:
        return None
    for path in (directory / kind / f"{recipe_id}.json", directory / f"{recipe_id}.json"):
        if path.is_file():
            value = read_json(path)
            return value if isinstance(value, Mapping) else None
    return None


def read_origins(path: Path) -> dict[str, list[str]]:
    value = read_json(path)
    if not isinstance(value, Mapping):
        raise ValueError("recipe origins must be an object of recipe id to repositories")
    return {
        str(recipe_id): [str(item) for item in repositories if isinstance(item, str)]
        for recipe_id, repositories in value.items()
        if isinstance(repositories, list)
    }


def apply_governance(
    *,
    root: Path,
    evidence_path: Path,
    reviews: Path | None,
    apply: bool,
    quarantine_only: bool = False,
    origins: Mapping[str, Sequence[str]] | None = None,
) -> dict[str, Any]:
    evidence_value = read_json(evidence_path)
    evidence = (
        evidence_value.get("events", [])
        if isinstance(evidence_value, Mapping)
        else evidence_value
    )
    if not isinstance(evidence, list):
        raise ValueError("recipe evidence must be a list or an object containing events")
    by_id: dict[str, list[Mapping[str, Any]]] = {}
    for event in evidence:
        if isinstance(event, Mapping) and isinstance(event.get("recipe_id"), str):
            by_id.setdefault(str(event["recipe_id"]), []).append(event)

    evaluated: list[dict[str, Any]] = []
    changed = 0
    quarantined = 0
    for expected_kind, relative in CORPORA.items():
        directory = root / relative
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("**/*.json")):
            recipe = read_json(path)
            if not isinstance(recipe, Mapping) or recipe.get("schema_version") != 2:
                continue
            if recipe.get("kind") != expected_kind:
                raise ValueError(f"recipe kind/path mismatch: {path}")
            recipe_id = recipe.get("id")
            if not isinstance(recipe_id, str) or recipe_id not in by_id:
                continue
            review = review_for(reviews, expected_kind, recipe_id)
            result = governance.evaluate_promotion(
                recipe, evidence, review, origins=(origins or {}).get(recipe_id, ())
            )
            promoted = governance.promoted_recipe(recipe, evidence, result)
            errors = governance.validate_recipe(promoted)
            if errors:
                raise ValueError(f"governance produced invalid recipe {recipe_id}: {errors}")
            summary = result.get("evidence") if isinstance(result.get("evidence"), Mapping) else {}
            maturity = str(result.get("maturity", "guidance"))
            eligible = bool(result.get("quarantined")) or (
                bool(result.get("peer_review_bound"))
                and maturity in {"candidate", "stable"}
                and int(summary.get("positive_passes", 0)) > 0
                and int(summary.get("negative_passes", 0)) > 0
            )
            applied = False
            if (
                apply
                and eligible
                and (not quarantine_only or bool(result.get("quarantined")))
                and promoted != recipe
            ):
                atomic_json(path, promoted, private=False)
                changed += 1
                applied = True
            if result.get("quarantined"):
                quarantined += 1
            evaluated.append(
                {
                    "id": recipe_id,
                    "kind": expected_kind,
                    "maturity": maturity,
                    "eligible": eligible,
                    "applied": applied,
                    "reasons": result.get("reasons", []),
                    "peer_review_bound": bool(result.get("peer_review_bound")),
                    "evidence": dict(summary),
                }
            )
    return {
        "schema_version": 1,
        "applied": apply,
        "quarantine_only": quarantine_only,
        "evaluated": evaluated,
        "evaluated_count": len(evaluated),
        "changed_count": changed,
        "quarantined_count": quarantined,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--reviews", type=Path)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument(
        "--origins",
        type=Path,
        help="private JSON of each recipe id and the repositories it was learned on",
    )
    parser.add_argument(
        "--quarantine-only",
        action="store_true",
        help="with --apply, persist kill switches only and never promote a recipe",
    )
    args = parser.parse_args()
    if args.quarantine_only and not args.apply:
        parser.error("--quarantine-only requires --apply")
    result = apply_governance(
        root=args.root.resolve(),
        evidence_path=args.evidence.resolve(),
        reviews=args.reviews.resolve() if args.reviews else None,
        apply=args.apply,
        quarantine_only=args.quarantine_only,
        origins=read_origins(args.origins) if args.origins else None,
    )
    atomic_json(args.output.resolve(), result, private=True)
    return 2 if result["quarantined_count"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
