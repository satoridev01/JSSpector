#!/usr/bin/env python3
"""Prove that removing exact public v1 fixes does not discard their semantic knowledge.

The legacy directory is private input: its source snippets may identify repositories.  This audit
classifies each entry in memory into a closed semantic family and emits only aggregate counters.
The current public corpus passes only when every observed family has either anonymous guidance or
an allowlisted typed operator and no current recipe contains a before/after snippet.
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Mapping


# Every target is a fixed public identifier.  The legacy bytes influence only which row receives a
# counter; they can never become output text.
PROFILE_TARGETS: dict[str, dict[str, frozenset[str]]] = {
    "code/remove-evaluation": {
        "ids": frozenset({"guidance-remove-code-evaluation"}),
        "operators": frozenset({"replace-eval-with-existing-fallback"}),
    },
    "command/argument-vector": {
        "ids": frozenset({"guidance-argument-vector"}),
        "operators": frozenset({"replace-shell-template-with-exec-file"}),
    },
    "command/executable-contract": {
        "ids": frozenset({"guidance-argument-vector"}),
        "operators": frozenset({"replace-shell-template-with-exec-file"}),
    },
    "nosql/filter-sanitization": {
        "ids": frozenset({"guidance-filter-sanitization"}),
        "operators": frozenset(),
    },
    "nosql/scalar-rejection": {
        "ids": frozenset({"guidance-scalar-filter-contract"}),
        "operators": frozenset({"reject-query-object-for-scalar-contract"}),
    },
    "nosql/scalar-contract": {
        "ids": frozenset({"guidance-scalar-filter-contract"}),
        "operators": frozenset(
            {
                "coerce-nosql-filter-leaf-to-string",
                "reject-query-object-for-scalar-contract",
            }
        ),
    },
    "path/leaf": {
        "ids": frozenset({"guidance-path-contract"}),
        "operators": frozenset({"use-path-basename-for-leaf-only-contract"}),
    },
    "path/url-below-root": {
        "ids": frozenset({"guidance-url-path-below-root"}),
        "operators": frozenset({"normalize-url-path-below-root"}),
    },
    "path/canonical-root": {
        "ids": frozenset({"guidance-path-contract"}),
        "operators": frozenset(
            {
                "constrain-path-to-canonical-root",
                "constrain-archive-entry-to-canonical-root",
            }
        ),
    },
    "sql/parameterized-query": {
        "ids": frozenset({"guidance-parameterized-query"}),
        "operators": frozenset({"parameterize-sequelize-query-template"}),
    },
    "ssrf/platform-public-request": {
        "ids": frozenset({"guidance-bound-public-request"}),
        "operators": frozenset({"enable-cloudflare-strict-public-fetch"}),
    },
    "ssrf/object-storage-request": {
        "ids": frozenset({"guidance-object-storage-request"}),
        "operators": frozenset(),
    },
    "ssrf/finite-upstream-request": {
        "ids": frozenset({"guidance-bound-public-request"}),
        "operators": frozenset({"enforce-exact-host-allowlist"}),
    },
    "ssrf/public-network-request": {
        "ids": frozenset({"guidance-bound-public-request"}),
        "operators": frozenset({"pin-ssrf-socket-lookup"}),
    },
    "xss/contextual-output": {
        "ids": frozenset({"guidance-contextual-output-encoding"}),
        "operators": frozenset({"escape-html-text-expression"}),
    },
}


def json_files(directory: Path) -> Iterable[Path]:
    return sorted(path for path in directory.rglob("*.json") if path.is_file())


def read_objects(directory: Path) -> list[dict[str, Any]]:
    values: list[dict[str, Any]] = []
    for path in json_files(directory):
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError(f"recipe is not an object: {path}")
        values.append(value)
    return values


def semantic_profile(recipe: Mapping[str, Any]) -> str:
    class_name = str(recipe.get("class", "")).casefold()
    traits = " ".join(
        (
            str(recipe.get("sink", "")),
            str(recipe.get("note", "")),
            " ".join(str(item) for item in recipe.get("introduces", [])),
            str(recipe.get("before", "")),
            str(recipe.get("after", "")),
        )
    ).casefold()
    if class_name == "code-injection":
        return "code/remove-evaluation"
    if class_name == "command-injection":
        return (
            "command/argument-vector"
            if "execfile" in traits or "argument vector" in traits
            else "command/executable-contract"
        )
    if class_name == "nosql-injection":
        if "sanitizefilter" in traits:
            return "nosql/filter-sanitization"
        if "reject request values" in traits or (
            "typeof" in traits and "string(" not in traits
        ):
            return "nosql/scalar-rejection"
        return "nosql/scalar-contract"
    if class_name == "path-traversal":
        if "basename" in traits:
            return "path/leaf"
        if "normalize" in traits and "posix" in traits:
            return "path/url-below-root"
        return "path/canonical-root"
    if class_name == "sql-injection":
        return "sql/parameterized-query"
    if class_name == "ssrf":
        if "wrangler" in traits or "strictly_public" in traits:
            return "ssrf/platform-public-request"
        if "amazonaws" in traits or "object storage" in traits or "s3" in traits:
            return "ssrf/object-storage-request"
        if "allowlist" in traits or "allowedhost" in traits:
            return "ssrf/finite-upstream-request"
        return "ssrf/public-network-request"
    if class_name == "xss":
        return "xss/contextual-output"
    raise ValueError(f"no closed migration profile for class {class_name!r}")


def audit_migration(legacy: Path, current: Path) -> dict[str, Any]:
    old = read_objects(legacy)
    new = read_objects(current)
    current_ids = {str(recipe.get("id", "")) for recipe in new}
    current_operators = {
        str(recipe.get("operator"))
        for recipe in new
        if isinstance(recipe.get("operator"), str)
    }
    public_snippet_violations = sum(
        1
        for recipe in new
        if recipe.get("before") not in (None, "")
        or recipe.get("after") not in (None, "")
    )

    def class_counters(recipes: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
        values: dict[str, dict[str, int]] = defaultdict(
            lambda: {"proven": 0, "offered": 0, "first_try": 0}
        )
        for recipe in recipes:
            counters = values[str(recipe.get("class", ""))]
            for field in counters:
                value = recipe.get(field, 0)
                counters[field] += (
                    value
                    if isinstance(value, int) and not isinstance(value, bool)
                    else 0
                )
        return dict(values)

    legacy_counters = class_counters(old)
    current_counters = class_counters(new)
    counter_regressions: list[str] = []
    for class_name, expected in sorted(legacy_counters.items()):
        observed = current_counters.get(class_name, {})
        for field, minimum in expected.items():
            if int(observed.get(field, 0)) < minimum:
                counter_regressions.append(f"{class_name}:{field}")

    aggregates: dict[str, dict[str, int]] = defaultdict(
        lambda: {"recipes": 0, "proven": 0, "offered": 0, "first_try": 0}
    )
    for recipe in old:
        profile = semantic_profile(recipe)
        counters = aggregates[profile]
        counters["recipes"] += 1
        for field in ("proven", "offered", "first_try"):
            value = recipe.get(field, 0)
            counters[field] += (
                value if isinstance(value, int) and not isinstance(value, bool) else 0
            )

    profiles: dict[str, Any] = {}
    missing: list[str] = []
    for profile, counters in sorted(aggregates.items()):
        target = PROFILE_TARGETS[profile]
        matched_ids = sorted(current_ids & target["ids"])
        matched_operators = sorted(current_operators & target["operators"])
        covered = bool(matched_ids or matched_operators)
        if not covered:
            missing.append(profile)
        profiles[profile] = {
            **counters,
            "covered": covered,
            "guidance": matched_ids,
            "operators": matched_operators,
        }

    return {
        "schema_version": 1,
        "valid": (
            not missing
            and not counter_regressions
            and public_snippet_violations == 0
        ),
        "legacy_recipes": len(old),
        "current_recipes": len(new),
        "covered_recipes": sum(
            value["recipes"] for value in profiles.values() if value["covered"]
        ),
        "missing_profiles": missing,
        "counter_regressions": counter_regressions,
        "legacy_counters": legacy_counters,
        "current_counters": current_counters,
        "public_snippet_violations": public_snippet_violations,
        "profiles": profiles,
    }


def write_json(path: Path | None, value: Any) -> None:
    text = json.dumps(value, indent=2, sort_keys=True) + "\n"
    if path is None:
        print(text, end="")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--legacy", type=Path, required=True)
    parser.add_argument("--current", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = audit_migration(args.legacy, args.current)
    write_json(args.output, result)
    return 0 if result["valid"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
