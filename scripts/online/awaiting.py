"""Proven findings that wait for the model.

A proof costs a build and an attack, its fix and review cost a model that may not be there: a login
that ran out, a limit, no network, a pass by rules only. Every proven finding is therefore written
down here before anyone asks, with the report that proves it, and struck only when a review has
decided on it. The state folder keeps it, so it outlasts the pass and the process.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

FOLDER = "waiting-proofs"
# What an earlier version called it: taken over whole.
OLD_FOLDER = "awaiting-model"
# A proof that nothing could decide for this long is given up.
MAX_WAIT_S = 30 * 86400
# A review that failed while the model answered other questions: tried again later, less and less
# often, and never given up.
BACKOFF_S = 15 * 60
BACKOFF_MAX_S = 24 * 3600


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(value, handle, sort_keys=True)
    os.replace(temporary, path)


class Waiting:
    """One entry per repository, in `waiting-proofs/index.json` with a folder for its report and checkout."""

    def __init__(self, out: Path) -> None:
        self.root = out / FOLDER
        if not self.root.exists() and (out / OLD_FOLDER).is_dir():
            os.replace(out / OLD_FOLDER, self.root)
        self.index = self.root / "index.json"
        self.lock = threading.RLock()
        self.error = ""
        try:
            self.entries: dict[str, dict[str, Any]] = json.loads(self.index.read_text(encoding="utf-8"))
        except FileNotFoundError:
            self.entries = {}
        except (OSError, ValueError) as error:
            # Kept aside, not written over: it names what nobody else remembers.
            self.entries, self.error = {}, str(error)
            os.replace(self.index, self.index.with_name(f"index.unreadable-{int(time.time())}.json"))

    def __len__(self) -> int:
        with self.lock:
            return len(self.entries)

    def __contains__(self, repository: object) -> bool:
        with self.lock:
            return repository in self.entries

    def get(self, repository: str) -> dict[str, Any] | None:
        with self.lock:
            entry = self.entries.get(repository)
            return dict(entry) if entry else None

    def folder(self, repository: str) -> Path:
        return self.root / repository.replace("/", "__")

    def keep(self, repository: str, *, report: dict[str, Any], since: str | None = None, **fields: Any) -> None:
        """Write down, or renew, what waits for `repository`; it keeps the day since which it waits."""
        with self.lock:
            before = self.entries.get(repository, {})
            _write(self.folder(repository) / "report.json", report)
            self.entries[repository] = {
                "attempts": 0,
                "not_before": 0.0,
                **before,
                **fields,
                "repository": repository,
                "since": before.get("since") or since or datetime.now(UTC).isoformat(),
            }
            _write(self.index, self.entries)

    def report(self, repository: str) -> dict[str, Any] | None:
        try:
            return json.loads((self.folder(repository) / "report.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def note(self, repository: str, **fields: Any) -> None:
        with self.lock:
            if repository in self.entries:
                self.entries[repository].update(fields)
                _write(self.index, self.entries)

    def failed(self, repository: str) -> None:
        """One more try that the model's absence does not explain."""
        with self.lock:
            attempts = int(self.entries.get(repository, {}).get("attempts", 0)) + 1
            pause = min(BACKOFF_S * 2 ** min(attempts - 1, 20), BACKOFF_MAX_S)
            self.note(repository, attempts=attempts, not_before=time.time() + pause)

    def park(self, repository: str, checkout: Path) -> None:
        """Take the checkout along, so that the next try need not fetch it again."""
        with self.lock:
            if repository not in self.entries or not checkout.is_dir():
                return
            place = self.folder(repository) / "checkout"
            shutil.rmtree(place, ignore_errors=True)
            shutil.move(str(checkout), str(place))

    def unpark(self, repository: str, place: Path) -> bool:
        """Put the parked checkout at `place`; false when there is none."""
        parked = self.folder(repository) / "checkout"
        if not parked.is_dir():
            return False
        place.parent.mkdir(parents=True, exist_ok=True)
        shutil.rmtree(place, ignore_errors=True)
        shutil.move(str(parked), str(place))
        return True

    def waited_min(self, repository: str) -> int:
        """How many whole minutes `repository` has waited."""
        with self.lock:
            since = str(self.entries.get(repository, {}).get("since") or "")
        try:
            return max(0, int((datetime.now(UTC) - datetime.fromisoformat(since)).total_seconds() // 60))
        except (ValueError, TypeError):
            return 0

    def because(self, repository: str, reason: str) -> bool:
        """Note why `repository` waits; whether that is news."""
        with self.lock:
            entry = self.entries.get(repository)
            if entry is None or entry.get("reason") == reason:
                return False
            self.note(repository, reason=reason)
            return True

    def expired(self) -> list[str]:
        """Who has waited longer than a proof is kept."""
        with self.lock:
            names = list(self.entries)
        return [name for name in names if self.waited_min(name) * 60 > MAX_WAIT_S]

    def settle(self, repository: str) -> bool:
        """A review has decided: nothing of `repository` waits any more."""
        with self.lock:
            if self.entries.pop(repository, None) is None:
                return False
            _write(self.index, self.entries)
            shutil.rmtree(self.folder(repository), ignore_errors=True)
            return True

    def due(self) -> list[str]:
        """Who may be tried now, the longest waiting first."""
        now = time.time()
        with self.lock:
            return sorted(
                (name for name, entry in self.entries.items() if entry.get("not_before", 0) <= now),
                key=lambda name: str(self.entries[name].get("since")),
            )

    def summary(self) -> dict[str, Any]:
        """How many wait and since when, without a name."""
        with self.lock:
            return {
                "waiting": len(self.entries),
                "since": min((str(entry.get("since")) for entry in self.entries.values()), default=None),
                "findings": sum(int(entry.get("findings", 0)) for entry in self.entries.values()),
            }


def recoverable(out: Path, state: dict[str, Any]) -> list[tuple[str, dict[str, Any], Path, str]]:
    """What earlier passes proved and then recorded as done, although no review was ever made: a
    pass by rules only, and a review that got no answer. Their reports are still in the runs."""
    found = []
    # Filed, or reviewed and in the queue for it: asked again, it could be filed a second time.
    synced = {entry.get("repository") for part in ("synced", "pending_sync")
              for entry in state.get(part, {}).values() if isinstance(entry, dict)}
    for repository, entry in state.get("processed", {}).items():
        if not isinstance(entry, dict) or repository in synced or not entry.get("revision"):
            continue
        unreviewed = entry.get("peer_review") == "disabled" and entry.get("verified")
        if not unreviewed and entry.get("status") != "peer-review-failed":
            continue
        slug = repository.replace("/", "__")
        for path in sorted((out / "runs").glob(f"*/reports/{slug}.*.verified.json"), reverse=True):
            lane = path.name[len(slug) + 1:-len(".verified.json")]
            if "." not in lane:             # `o/name` is not `o/name.js`
                found.append((repository, entry, path, lane))
    return found
