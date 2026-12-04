#!/usr/bin/env python3
"""Run reviewed fail-closed operator fixtures and emit private promotion evidence.

Dynamic exploit/fix proofs establish that a recipe can help.  Promotion also needs a reviewed
near-miss proving that the compiled operator declines an unsafe or ambiguous shape.  This command
binds each semantic recipe ID to an exact Rust test; changing recipe semantics changes its ID and
therefore requires an explicit fixture-registry update instead of silently reusing stale evidence.

The emitted file is private evidence.  Public recipes receive only aggregate counters through
``apply-recipe-governance.py``.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "jsspector_recipe_governance", Path(__file__).with_name("recipe_governance.py")
)
if SPEC is None or SPEC.loader is None:  # pragma: no cover - installation corruption
    raise RuntimeError("cannot load recipe governance module")
governance = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(governance)


@dataclass(frozen=True)
class Fixture:
    recipe: str
    test: str
    shape: str


# The ID is intentional.  A semantic recipe edit rotates the canonical ID and must add a reviewed
# near-miss here before the new semantics can become executable.
FIXTURES = (
    Fixture(
        recipe="80522f4d7c673af6",
        test=(
            "verify::recipe_runtime::tests::"
            "html_text_operator_declines_non_html_and_ambiguous_contexts"
        ),
        shape="html-non-text-or-ambiguous-context",
    ),
    Fixture(
        recipe="80522f4d7c673af6",
        test=(
            "verify::recipe_runtime::tests::"
            "html_text_operator_declines_multiline_contexts_and_generic_bare_values"
        ),
        shape="html-multiline-or-generic-bare-response-context",
    ),
    Fixture(
        recipe="80522f4d7c673af6",
        test=(
            "verify::recipe_runtime::tests::"
            "html_text_operator_declines_nested_templates_and_expression_markup_tokens"
        ),
        shape="nested-template-or-expression-markup-context",
    ),
    Fixture(
        recipe="80522f4d7c673af6",
        test=(
            "verify::recipe_runtime::tests::"
            "html_text_operator_tracks_quotes_and_declines_html_sink_non_text_contexts"
        ),
        shape="html-sink-quoted-attribute-srcdoc-or-dynamic-prefix-context",
    ),
    Fixture(
        recipe="80522f4d7c673af6",
        test=(
            "verify::recipe_runtime::tests::"
            "html_text_operator_declines_traced_helpers_sanitizers_and_markup_fallbacks"
        ),
        shape="traced-helper-sanitizer-or-trusted-markup-expression",
    ),
    Fixture(
        recipe="e0218f576c90ee27",
        test=(
            "verify::recipe_runtime::tests::"
            "leaf_path_operator_never_wraps_a_request_collection_or_destructuring_rhs"
        ),
        shape="request-collection-or-destructuring-rhs",
    ),
    Fixture(
        recipe="bc298f332567e161",
        test=(
            "verify::recipe_runtime::tests::"
            "root_confinement_captures_root_and_rejects_non_read_sinks"
        ),
        shape="non-read-path-sink-or-synchronous-denial-channel",
    ),
    Fixture(
        recipe="bc298f332567e161",
        test=(
            "verify::recipe_runtime::tests::"
            "root_confinement_declines_untrusted_or_unlinked_shapes"
        ),
        shape="untrusted-shadowable-ambiguous-or-unlinked-path",
    ),
)


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def atomic_private_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.parent.chmod(0o700)
    temporary = path.with_suffix(path.suffix + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")
    temporary.chmod(0o600)
    temporary.replace(path)


def recipe_path(root: Path, recipe_id: str) -> Path:
    matches = sorted((root / "corpus/fix-recipes/recipes").glob(f"**/{recipe_id}.json"))
    if len(matches) != 1:
        raise ValueError(f"expected exactly one public fix recipe {recipe_id}; found {len(matches)}")
    return matches[0]


def implementation_sha256(root: Path) -> str:
    path = root / "crates/jsspector/src/verify/recipe_runtime.rs"
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_fixture(root: Path, fixture: Fixture) -> dict[str, Any]:
    path = recipe_path(root, fixture.recipe)
    recipe = read_json(path)
    errors = governance.validate_recipe(recipe) if isinstance(recipe, dict) else ["not an object"]
    if errors:
        raise ValueError(f"invalid public recipe {fixture.recipe}: {errors}")
    if recipe.get("id") != fixture.recipe or recipe.get("kind") != "fix":
        raise ValueError(f"fixture {fixture.recipe} is not bound to a fix recipe")

    command = [
        "cargo",
        "test",
        "-p",
        "jsspector",
        "--locked",
        fixture.test,
        "--",
        "--exact",
        "--nocapture",
    ]
    started = time.monotonic()
    completed = subprocess.run(
        command,
        cwd=root,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    duration_ms = round((time.monotonic() - started) * 1000)
    success_line = f"test {fixture.test} ... ok"
    if completed.returncode != 0 or success_line not in completed.stdout:
        excerpt = completed.stdout[-4000:]
        raise RuntimeError(
            f"negative fixture failed or did not execute exactly once: {fixture.test}\n{excerpt}"
        )

    source_sha = implementation_sha256(root)
    fingerprint = hashlib.sha256(
        f"{fixture.recipe}\0{fixture.test}\0{source_sha}".encode()
    ).hexdigest()
    return {
        "recipe_id": fixture.recipe,
        "recipe_kind": "fix",
        "recipe_sha256": governance.canonical_sha256(recipe),
        "recipe_event": "attempted",
        "label": "negative",
        "partition": "train",
        "shape": fixture.shape,
        "fingerprint": f"fixture-{fingerprint[:24]}",
        "attempted": True,
        "outcome": "no-match",
        "duration_ms": duration_ms,
        "fixture": {
            "test": fixture.test,
            "implementation_sha256": source_sha,
        },
    }


def record(root: Path, selected: Sequence[str]) -> dict[str, Any]:
    known: dict[str, list[Fixture]] = {}
    for fixture in FIXTURES:
        known.setdefault(fixture.recipe, []).append(fixture)
    unknown = sorted(set(selected) - set(known))
    if unknown:
        raise ValueError(f"recipes have no reviewed negative fixture: {', '.join(unknown)}")
    wanted = list(dict.fromkeys(selected)) if selected else list(known)
    events = [
        run_fixture(root, fixture)
        for recipe_id in wanted
        for fixture in known[recipe_id]
    ]
    return {
        "schema_version": 1,
        "policy": "jsspector-compiled-negative-fixtures",
        "events": events,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--recipe-id", action="append", default=[])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = record(args.root.resolve(), args.recipe_id)
    atomic_private_json(args.output.resolve(), result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
