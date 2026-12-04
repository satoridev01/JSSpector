#!/usr/bin/env python3
"""Assemble private recipe evidence while assigning repository-level train/holdout intent.

Backtest evidence intentionally does not guess whether a repository derived a recipe.  This
command makes that decision explicit: inputs passed with ``--train`` or ``--holdout`` receive that
partition, while compiled negative fixtures retain their own labels.  It never rewrites public
recipe files.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any, Iterable


def read_events(path: Path) -> list[dict[str, Any]]:
    value = json.loads(path.read_text(encoding="utf-8"))
    items = value.get("events") if isinstance(value, dict) else value
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise ValueError(f"{path} is not recipe evidence")
    return [dict(item) for item in items]


def partitioned(paths: Iterable[Path], partition: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for path in paths:
        for event in read_events(path):
            current = event.get("partition")
            if current not in (None, "", partition):
                raise ValueError(
                    f"{path} contains {current!r} evidence but was assigned to {partition!r}"
                )
            event["partition"] = partition
            events.append(event)
    return events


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


def assemble(
    train: Iterable[Path], holdout: Iterable[Path], fixtures: Iterable[Path]
) -> dict[str, Any]:
    events = [
        *partitioned(train, "train"),
        *partitioned(holdout, "holdout"),
    ]
    for path in fixtures:
        for event in read_events(path):
            if event.get("label") != "negative":
                raise ValueError(f"fixture evidence must be negative: {path}")
            events.append(event)
    return {
        "schema_version": 1,
        "policy": "jsspector-recipe-promotion-evidence",
        "events": events,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path, action="append", default=[])
    parser.add_argument("--holdout", type=Path, action="append", default=[])
    parser.add_argument("--fixtures", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = assemble(args.train, args.holdout, args.fixtures)
    atomic_private_json(args.output.resolve(), result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
