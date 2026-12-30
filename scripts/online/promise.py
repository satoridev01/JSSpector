"""Who gets the next free place: what a scanned repository promises, and the queue in which those
wait that have something to attack.

A build is the scarce step of a pass, and the kinds of a repository's findings are known before it.
`promise.json` says for each kind how many repositories with such a finding were built and in how
many of them one was proven. `Table.promise` makes one number of that, and `BuildQueue` gives a free
place to the highest one, every tenth to the one that has waited longest. This decides who comes
first and nothing else: what counts as proven is not known here.

The text is the same in JSSpector (`scripts/online/`) and in the CodeQL adapter (`rsonline/`), like
that of its tests: a change belongs in both. The table is each engine's own. The one beside this file
changes only with a version of the engine; `SPECTOR_PROMISE` names another one, which can be made again
from the latest passes while an engine works, and is read again when it changes:

    python3 promise.py learn jsspector promise.json --old STATE... --campaign STATE...
    python3 promise.py learn jsspector learned.json --onto promise.json --campaign STATE...

A STATE is a folder that holds `runs/`. Counts are printed and written, never a name.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import threading
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

#: A kind's own rate counts as much as that of the kinds around it once this many were built.
PRIOR_BUILDS = 12
#: The kinds that make the promise of a repository: its best ones.
BEST_KINDS = 4
#: Every tenth place goes to the one that has waited longest: nobody waits for ever, and the table
#: goes on learning about the kinds that stand low.
OLDEST_EVERY = 10
# Of two that promise the same, the one whose packages are here already is built in a third of the time. What a
# list of these says holds for as long as its writer lives.
NOT_STOCKED = 0.3
STOCK_LIST_S = 30 * 60.0
#: A build that lacks packages fetches them through a line that all builds share, and holds its place for as long: with
#: eighteen places, seven to twenty minutes each. The writer of the list fetches the same without a place. While it
#: lives, a build therefore begins when its packages are here, and so many at a time of those that it cannot help: nine
#: of ten that wait have no lock file. Where builds ask a store themselves (`JSS_VERIFY_STOCK`) such a one takes 2 MB of
#: the line for 110 MB of packages, and `SPECTOR_FETCH_THEMSELVES` lets more of them go.
FETCH_THEMSELVES = max(1, int(os.environ.get("SPECTOR_FETCH_THEMSELVES", "").strip() or 3))
#: Who promises less gets no place while a better one waits, also for its packages, and makes room when the queue is
#: full: of 49 such repositories none was proven, and each takes the line, the disk and a place of the others.
LEAST_PROMISE = 0.002
#: The same for who promises less than this for each megabyte that its build takes of the line: BUILD_MB, about, and the
#: packages that nobody had before. To look at a new repository takes 3 MB, half of them have something to attack, and
#: many of those lack little: what the line brings that way is more than twice as much.
LEAST_PER_MB = 0.001
BUILD_MB = 10.0
#: The places ahead for which a checkout is made ready.
READY_AHEAD = 3
#: One that has waited longer than this falls out.
MAX_WAIT_S = 14 * 86400.0
#: One that was being built this often when its pass was killed is not built again: it may be the reason.
MAX_LOST = 3
#: How long the next try waits after a checkout or a second scan failed, for the first time and for the
#: second; the third time it is given up. After a restart hardly anyone has a checkout, so when the
#: line is away for an hour everyone's fails, and nobody may fall out for that.
RETRY_S = (600.0, 3600.0)
#: What the campaign's present engines did counts this much more than what older ones did.
CAMPAIGN_WEIGHT = 4
#: What a table that is learned further said before counts less than what was seen since.
ONTO_WEIGHT = 0.25

# -- kinds -----------------------------------------------------------------------------------------

_ENTRIES = frozenset(("GET POST PUT PATCH DELETE HEAD OPTIONS ANY ALL USE HTTP REQUEST MCP LLM-TOOL SOCKET RAW IPC PAGE "
                      "COMPONENT ARCHIVE BROWSER EXPOSURE CREDENTIAL DEFAULT-PASSWORD UNKNOWN").split())


def _word(value: Any) -> str:
    text = str(value or "-").lower()
    return text if re.fullmatch(r"-|[a-z][a-z0-9#+-]{0,39}", text) else "other"


def _entry(value: Any) -> str:
    if isinstance(value, Mapping):
        what = str(value.get("kind") or "http")
        value = value.get("method") or value.get("path") if what == "http" else what
    word = str(value or "").split(" ", 1)[0].upper()
    return word if word in _ENTRIES else "OTHER" if word else "-"


def kind_of(finding: Mapping[str, Any], second: Any) -> str:
    """The kind of a finding, `class/second/ENTRY`: fixed words of the engine, nothing of the
    repository. `second` is what tells the findings of a class apart in this engine: the sign-in that
    one needs (JSSpector) or the language (the CodeQL adapter). What a model found is of a kind of
    its own, which begins with the average."""
    kind = "%s/%s/%s" % (_word(finding.get("class")), _word(second), _entry(finding.get("entry")))
    return "model/" + kind if finding.get("origin") == "model" else kind


def _steps(kind: str) -> List[str]:
    """`a`, `a/b` and `a/b/c` for `a/b/c`: the wider kinds first."""
    parts = kind.split("/")
    return ["/".join(parts[:count]) for count in range(1, len(parts) + 1)]


# -- the table -------------------------------------------------------------------------------------


class Table:
    """For each kind, and each wider one, how many repositories with such a finding were built and in
    how many one was proven. The empty kind stands for all of them."""

    def __init__(self, kinds: Optional[Mapping[str, Sequence[float]]] = None) -> None:
        self.kinds = {str(kind): (float(built), float(proven)) for kind, (built, proven) in (kinds or {}).items()}

    @classmethod
    def load(cls, path: Optional[Path] = None) -> Table:
        """The table that `SPECTOR_PROMISE` names, or the one beside this file. Without one nobody
        promises anything, and those that wait get their places in the order in which they came."""
        told = os.environ.get("SPECTOR_PROMISE", "").strip()
        for each in [path] if path else [*([Path(told)] if told else []), Path(__file__).with_name("promise.json")]:
            try:
                table = cls(json.loads(each.read_text(encoding="utf-8"))["kinds"])
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                continue
            if table.kinds:
                return table
        return cls()

    @staticmethod
    def stamp() -> Tuple[int, int]:
        """What changes when the table that `SPECTOR_PROMISE` names is made again."""
        try:
            now = os.stat(os.environ.get("SPECTOR_PROMISE", "").strip() or os.devnull)
        except OSError:
            return (0, 0)
        return (now.st_mtime_ns, now.st_size)

    def rate(self, kind: str) -> float:
        """How often a finding of `kind` is proven. Each step is pulled to the wider one before it, so
        that three builds do not outweigh what three hundred say."""
        built, proven = self.kinds.get("", (0.0, 0.0))
        rate = proven / built if built else 0.0
        for step in _steps(kind):
            built, proven = self.kinds.get(step, (0.0, 0.0))
            rate = (proven + PRIOR_BUILDS * rate) / (built + PRIOR_BUILDS)
        return rate

    def best(self, kinds: Iterable[str]) -> List[str]:
        """The kinds that make the promise, the best first."""
        return sorted(dict.fromkeys(kinds), key=lambda kind: (-self.rate(kind), kind))[:BEST_KINDS]

    def promise(self, kinds: Iterable[str]) -> float:
        """The chance that one of the best kinds is proven. A kind counts once, however many findings
        a repository has of it: the table counts repositories."""
        none = 1.0
        for kind in self.best(kinds):
            none *= 1.0 - self.rate(kind)
        return 1.0 - none


# -- the queue -------------------------------------------------------------------------------------


@dataclass(eq=False)
class Waiting:
    """A repository that waits for a build, as the file keeps it."""

    repository: str
    kinds: List[str] = field(default_factory=list)
    revision: str = ""
    version: str = ""                                       # of the engine that scanned it
    since: float = 0.0
    promise: float = 0.0
    about: Dict[str, Any] = field(default_factory=dict)     # what the controller needs to look at it again
    taken_at: float = 0.0                                   # when it got a place; 0 while it waits
    lost: int = 0                                           # passes that were killed while they built it
    failed: int = 0                                         # checkouts and second scans that failed
    again_at: float = 0.0                                   # when the next one may be tried
    fetches: bool = False                                   # it has a place, and its build fetches for itself


def _key(repository: str) -> str:
    return repository.casefold()


class Stock:
    """Whose packages lie in the common store: the list that a program beside the pass writes while it fetches
    them (`SPECTOR_STOCKED`: a file, {"at": seconds, "ready": {"owner/name": revision}, "alone": the same for those
    that it cannot help, "mb": {"owner/name": the megabytes that the others lack}}). Without a list, or with an old one,
    nobody is said to be ready and the order is that of the promises."""

    def __init__(self, path: Optional[Path], clock: Callable[[], float] = time.time) -> None:
        self.path = path
        self.clock = clock
        self._read_at: Tuple[int, int] = (0, 0)
        self._at = 0.0
        self._ready: Dict[str, str] = {}
        self._alone: Optional[Dict[str, str]] = None
        self._lack: Dict[str, float] = {}

    @classmethod
    def from_environment(cls) -> "Stock":
        told = os.environ.get("SPECTOR_STOCKED", "").strip()
        return cls(Path(told) if told else None)

    def ready(self) -> Optional[Dict[str, str]]:
        """The revisions of those that are ready, by repository; None when nobody can say."""
        if self.path is None:
            return None
        try:
            now = os.stat(self.path)
            if (now.st_mtime_ns, now.st_size) != self._read_at:
                told = json.loads(self.path.read_text(encoding="utf-8"))
                self._at = float(told["at"])
                self._ready = {_key(str(name)): str(revision) for name, revision in told["ready"].items()}
                self._alone = {_key(str(name)): str(revision) for name, revision in told["alone"].items()} if "alone" in told else None
                self._lack = {_key(str(name)): float(size) for name, size in told.get("mb", {}).items()}
                self._read_at = (now.st_mtime_ns, now.st_size)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return None
        return self._ready if self.clock() - self._at < STOCK_LIST_S else None

    def alone(self) -> Optional[Dict[str, str]]:
        """The same for those whose build has to fetch for itself; None when the list does not tell them."""
        return None if self.ready() is None else self._alone

    def lack(self, repository: str) -> Optional[float]:
        """How many megabytes of packages one still lacks; None when the list does not tell."""
        return None if self.ready() is None else self._lack.get(_key(repository))


def anyone(_entry: Waiting) -> bool:
    """What fits a place that takes everybody."""
    return True


class BuildQueue:
    """The repositories that wait for a build, in one file that is replaced with every change: after a
    crash it holds what was true before a change or after it. One that got a place stays in it until
    its work is over, so a pass that ends loses nothing, and the next one begins with it.

    A checkout belongs to the pass that made it. Which of those that wait have one (`hold`) is
    therefore not written down, and only those can get a place. The next pass takes over what lies on
    the disk (`left_here`).

    `places` are the kinds of places that there are, each as what fits it: for each kind the next few
    have their checkouts ready, or places of one kind would stay free while those that head the queue
    wait for the other."""

    def __init__(self, path: Path, table: Optional[Table] = None, clock: Callable[[], float] = time.time,
                 places: Sequence[Callable[[Waiting], bool]] = (anyone,), stock: Optional[Stock] = None) -> None:
        self.path = path
        self.stock = stock or Stock(None)
        self.places = places
        self._stamp = Table.stamp() if table is None else None   # a table that was given stays
        self.table = Table.load() if table is None else table
        self.clock = clock
        self.error = ""                                     # why the last change is not in the file
        self._lock = threading.RLock()
        self._entries: Dict[str, Waiting] = {}
        self._since_oldest = 0                              # places since the one that had waited longest got one
        self._held: Dict[str, int] = {}                     # bytes of the checkouts of those that wait
        self._making: Set[str] = set()                      # those whose checkout is being made or looked at
        self._left_here: Set[str] = set()                   # those whose checkout the pass before left on the disk

    # -- the file --------------------------------------------------------------------------------
    def load(self, finished: Callable[[Waiting], bool]) -> List[Tuple[Waiting, str]]:
        """Begin with what the pass before left. `finished` says whether the state of the engine has a
        result that is newer than an entry: its pass was killed between the two files. Returns those
        that fall out, each with the reason: `expired` or `lost`."""
        with self._lock:
            try:
                kept = json.loads(self.path.read_text(encoding="utf-8"))
                self._since_oldest = int(kept["since_oldest"])
                rows = [row for row in kept["waiting"] if isinstance(row, dict) and row.get("repository")]
            except FileNotFoundError:
                return []
            except (OSError, ValueError, KeyError, TypeError) as error:
                self.error = type(error).__name__           # kept aside: a damaged file ends no pass
                try:
                    os.replace(self.path, self.path.with_name(self.path.name + ".damaged"))
                except OSError:
                    pass
                return []
            known = {one.name for one in fields(Waiting)}
            fallen = []
            for row in rows:
                entry = Waiting(**{name: value for name, value in row.items() if name in known})
                if finished(entry):
                    continue
                if entry.taken_at:
                    entry.taken_at, entry.lost = 0.0, entry.lost + 1
                    if entry.lost >= MAX_LOST:
                        fallen.append((entry, "lost"))
                        continue
                entry.promise = self.table.promise(entry.kinds)     # the table may be another one now
                self._entries[_key(entry.repository)] = entry
            fallen += [(entry, "expired") for entry in self._expire()]
            self._write()
            return fallen

    def _write(self) -> None:
        text = json.dumps({"schema": 1, "since_oldest": self._since_oldest,
                           "waiting": [asdict(entry) for entry in self._entries.values()]})
        temporary = self.path.with_name(self.path.name + ".tmp")
        try:
            with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as stream:
                stream.write(text + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            self.error = ""
        except OSError as error:
            self.error = type(error).__name__               # this pass still knows, and the next change is written again

    # -- who waits -------------------------------------------------------------------------------
    def __contains__(self, repository: object) -> bool:
        with self._lock:
            return _key(str(repository)) in self._entries

    def __len__(self) -> int:
        """How many wait: without those that have a place."""
        with self._lock:
            return len(self._waiting())

    def names(self) -> List[str]:
        """The repositories that wait."""
        with self._lock:
            return [entry.repository for entry in self._waiting()]

    def _waiting(self) -> List[Waiting]:
        return [entry for entry in self._entries.values() if not entry.taken_at]

    def entry(self, repository: str) -> Optional[Waiting]:
        """What is known of one that waits or has a place."""
        with self._lock:
            return self._entries.get(_key(repository))

    def told(self, entry: Waiting) -> Dict[str, Any]:
        """What the events say of one that waits: numbers and fixed words."""
        told = {"promise": round(entry.promise, 3), "kinds": self.table.best(entry.kinds), "waiting": len(self)}
        ready, lack = self.stock.ready(), self.stock.lack(entry.repository)
        if ready is not None:
            told["stocked"] = self._stocked(entry, ready)
        return told if lack is None else {**told, "lack_mb": lack}

    def add(self, repository: str, kinds: Iterable[str], *, revision: str = "", version: str = "",
            about: Optional[Dict[str, Any]] = None) -> Waiting:
        """Let `repository` wait. One that waited already and was scanned again keeps its turn. The
        caller says next what became of its checkout: `hold` or `let_go`."""
        with self._lock:
            before = self._entries.get(_key(repository))
            kinds = list(dict.fromkeys(kinds))
            entry = Waiting(repository=repository, kinds=kinds, revision=revision, version=version, promise=self.table.promise(kinds),
                            about=about or {}, since=before.since if before else self.clock(), lost=before.lost if before else 0)
            self._entries[_key(repository)] = entry
            self._making.add(_key(repository))
            self._write()
            return entry

    @staticmethod
    def _stocked(entry: Waiting, ready: Mapping[str, str]) -> bool:
        return ready.get(_key(entry.repository)) == entry.revision

    def learned(self) -> bool:
        """Takes the table again when it was made again, and promises anew. Whether it was."""
        with self._lock:
            if self._stamp is None or self._stamp == Table.stamp():
                return False
            self._stamp, self.table = Table.stamp(), Table.load()
            for entry in self._entries.values():
                entry.promise = self.table.promise(entry.kinds)
            self._write()
            return True

    def _next(self, waiting: Sequence[Waiting], since_oldest: int) -> Tuple[Waiting, str]:
        if since_oldest + 1 >= OLDEST_EVERY:
            return min(waiting, key=lambda entry: (entry.since, entry.repository)), "oldest"
        ready = self.stock.ready()

        def worth(entry: Waiting) -> float:
            return entry.promise if ready is None or self._stocked(entry, ready) else entry.promise * NOT_STOCKED

        return min(waiting, key=lambda entry: (-worth(entry), entry.since, entry.repository)), "best"

    def soon(self, count: int, fits: Callable[[Waiting], bool] = anyone) -> List[Waiting]:
        """Whose turn the next `count` places are, when nobody comes in between."""
        with self._lock:
            left, since_oldest, found = [entry for entry in self._waiting() if fits(entry)], self._since_oldest, []
            while left and len(found) < count:
                entry, why = self._next(left, since_oldest)
                since_oldest = 0 if why == "oldest" else since_oldest + 1
                left.remove(entry)
                found.append(entry)
            return found

    def _may_begin(self, entry: Waiting) -> bool:
        """Whether a build would not have to fetch, or is one of the few that may (`FETCH_THEMSELVES`)."""
        ready, alone = self.stock.ready(), self.stock.alone()
        if ready is None or alone is None or self._stocked(entry, ready):
            return True
        fetching = sum(1 for one in self._entries.values() if one.taken_at and one.fetches)
        return self._stocked(entry, alone) and fetching < FETCH_THEMSELVES

    def take(self, fits: Callable[[Waiting], bool] = anyone) -> Optional[Tuple[Waiting, str]]:
        """Who gets a place that is free, and why (`best` or `oldest`); None when none of those whose
        checkout and packages are here fits it. While the oldest has none yet the best one goes ahead,
        and the next place is the oldest's again."""
        with self._lock:
            waiting = self._waiting()
            if any(entry.promise >= LEAST_PROMISE and fits(entry) for entry in waiting):
                waiting = [entry for entry in waiting if entry.promise >= LEAST_PROMISE]
            ready = [entry for entry in waiting if _key(entry.repository) in self._held and fits(entry) and self._may_begin(entry)]
            if not ready:
                return None
            entry, why = self._next(waiting, self._since_oldest)
            if entry not in ready:
                entry, why = self._next(ready, 0)
            self._since_oldest = 0 if why == "oldest" else self._since_oldest + 1
            del self._held[_key(entry.repository)]
            entry.taken_at = self.clock()
            stocked = self.stock.ready()
            entry.fetches = stocked is not None and not self._stocked(entry, stocked)
            self._write()
            return entry, why

    def fetched(self, repository: str) -> None:
        """The build of `repository` is over. What follows takes nothing of the line, and may take hours:
        three that waited for the model once kept all others from theirs."""
        with self._lock:
            entry = self._entries.get(_key(repository))
            if entry is not None and entry.fetches:
                entry.fetches = False
                self._write()

    def put_back(self, repository: str) -> None:
        """One that had a place waits again, because its pass was told to stop."""
        with self._lock:
            entry = self._entries.get(_key(repository))
            if entry is not None and entry.taken_at:
                entry.taken_at = 0.0
                self._write()

    def leave(self, repository: str) -> Optional[Waiting]:
        """The work on `repository` is over, or there is nothing to attack in it any more."""
        with self._lock:
            self.let_go(repository)
            entry = self._entries.pop(_key(repository), None)
            if entry is not None:
                self._write()
            return entry

    def expired(self) -> List[Waiting]:
        """Those that waited too long. They are no longer in the queue."""
        with self._lock:
            gone = self._expire()
            if gone:
                self._write()
            return gone

    def _expire(self) -> List[Waiting]:
        before = self.clock() - MAX_WAIT_S
        gone = [entry for entry in self._waiting() if entry.since < before and _key(entry.repository) not in self._making]
        for entry in gone:
            del self._entries[_key(entry.repository)]
            self._held.pop(_key(entry.repository), None)
        return gone

    def outdone(self, most: int) -> List[Waiting]:
        """Those that make room in a queue that takes `most`: they promise next to nothing, or little for what their
        packages take of the line, and the others that wait are nearly as many as there is room for. They are no longer in
        the queue."""
        def poor(entry: Waiting) -> bool:
            lack = self.stock.lack(entry.repository)
            return entry.promise < LEAST_PROMISE or lack is not None and entry.promise < LEAST_PER_MB * (BUILD_MB + lack)

        with self._lock:
            waiting = self._waiting()
            if len(waiting) < most - READY_AHEAD:
                return []
            gone = [entry for entry in waiting if poor(entry) and _key(entry.repository) not in self._making]
            for entry in gone:
                del self._entries[_key(entry.repository)]
                self._held.pop(_key(entry.repository), None)
            if gone:
                self._write()
            return gone

    def too_many(self, most: int, fits: Callable[[Waiting], bool]) -> List[Waiting]:
        """Of those that `fits`, the least promising that wait behind `most` others. They are no longer
        in the queue: what one lane takes in a day is not worth a week in it."""
        with self._lock:
            of_them = [entry for entry in self._waiting() if fits(entry) and _key(entry.repository) not in self._making]
            gone = sorted(of_them, key=lambda one: (-one.promise, one.since))[most:]
            for entry in gone:
                del self._entries[_key(entry.repository)]
                self._held.pop(_key(entry.repository), None)
            if gone:
                self._write()
            return gone

    # -- their checkouts -------------------------------------------------------------------------
    def hold(self, repository: str, size: int) -> None:
        """The checkout of one that waits is here and takes `size` bytes."""
        with self._lock:
            self._making.discard(_key(repository))
            self._held[_key(repository)] = size

    def let_go(self, repository: str) -> None:
        """Its checkout is no longer here, or it did not come."""
        with self._lock:
            self._making.discard(_key(repository))
            self._held.pop(_key(repository), None)

    def held_gb(self, fits: Callable[[Waiting], bool] = anyone) -> float:
        with self._lock:
            entries = [entry for entry in self._waiting() if fits(entry)]
            return sum(self._held.get(_key(entry.repository), 0) for entry in entries) / 1024.0 ** 3

    def room(self, scanning: int, most: int, most_gb: float, fits: Callable[[Waiting], bool] = anyone) -> bool:
        """Whether one more repository may be scanned, while `scanning` are: all of them may have
        something to attack and then wait too. Of those that wait only the ones count that a place
        `fits`, and only their checkouts: while the model is away, those that need it would fill the
        queue, and nobody would come for the places that are free."""
        with self._lock:
            new = max(0, scanning - len(self._making))      # the others wait already
            return sum(map(fits, self._waiting())) + new < most and self.held_gb(fits) < most_gb

    def _turn_is_near(self, fits: Callable[[Waiting], bool] = anyone) -> List[Waiting]:
        """Those that get the next places of each kind, without those that are tried again later and
        those that no place is of use to now."""
        now = self.clock()
        return [entry for place in self.places
                for entry in self.soon(READY_AHEAD, lambda one: one.again_at <= now and place(one) and fits(one))]

    def left_here(self, repositories: Iterable[str]) -> None:
        """The pass before left the checkouts of `repositories`. They need a scan and no download, so they are made
        ready at once: what this version finds in them says who is built first."""
        with self._lock:
            self._left_here.update(_key(repository) for repository in repositories)

    def make(self, most_gb: float = 0.0, fits: Callable[[Waiting], bool] = anyone) -> Optional[Waiting]:
        """The next one whose checkout must be made, because its turn comes soon, or because it costs next
        to nothing: it waited over the end of a pass, or gave its checkout back. While somebody fetches
        packages, all that wait get theirs, as long as they take less than most of `most_gb`: what one
        needs is read from the lock files. One that no place `fits` now has no use for a checkout. The
        caller makes it, and calls `add`, `failure`, `let_go` or `leave`."""
        with self._lock:
            waiting = [entry for entry in self._waiting() if fits(entry)]
            here = [entry for entry in waiting if _key(entry.repository) in self._left_here] if self._left_here else []
            rest: List[Waiting] = []
            if self.stock.ready() is not None and self.held_gb() < 0.8 * most_gb:
                now = self.clock()
                rest = sorted((entry for entry in waiting if entry.again_at <= now), key=lambda one: (-one.promise, one.since))
            for entry in self._turn_is_near(fits) + here + rest:
                key = _key(entry.repository)
                if key not in self._held and key not in self._making:
                    self._left_here.discard(key)
                    self._making.add(key)
                    return entry
            return None

    def failure(self, repository: str) -> bool:
        """Its checkout or its second scan failed. Whether it is tried again, `RETRY_S` later; the
        places go to the others meanwhile."""
        with self._lock:
            self.let_go(repository)
            entry = self._entries.get(_key(repository))
            if entry is None:
                return False
            entry.failed += 1
            entry.again_at = self.clock() + RETRY_S[min(entry.failed, len(RETRY_S)) - 1]
            self._write()
            return entry.failed <= len(RETRY_S)

    def making(self, repository: str) -> bool:
        """Whether the checkout that `make` asked for has neither come nor failed yet."""
        with self._lock:
            return _key(repository) in self._making

    def give_back(self, fits: Callable[[Waiting], bool] = anyone) -> Optional[Waiting]:
        """Who gives its checkout back when the space is needed: one that no place `fits` now, else the
        one with the least promise, but none whose turn comes soon. It waits on; the caller removes the
        checkout."""
        with self._lock:
            near = self._turn_is_near(fits)
            held = [entry for entry in self._waiting() if _key(entry.repository) in self._held and entry not in near]
            entry = min(held, key=lambda one: (fits(one), one.promise, -one.since), default=None)
            if entry is not None:
                del self._held[_key(entry.repository)]
            return entry


def folder_bytes(folder: Path) -> int:
    """What a checkout takes on the disk."""
    total = 0
    for place, _folders, files in os.walk(folder):
        for name in files:
            try:
                found = os.lstat(os.path.join(place, name))
            except OSError:
                continue
            total += getattr(found, "st_blocks", 0) * 512 or found.st_size
    return total


# -- how the table is made -------------------------------------------------------------------------


class Build(NamedTuple):
    """One repository that was built."""

    slug: str                                               # `owner__repo`; never printed or written
    kinds: Dict[str, bool]                                  # those that were attacked, and whether one was proven
    seen: List[str]                                         # those that the scan knew of
    weight: float

    def half(self) -> int:
        """Which half of the owners it belongs to."""
        return hashlib.sha256(self.slug.split("__", 1)[0].casefold().encode("utf-8")).digest()[-1] % 2


def _json(path: Path) -> Dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _events(path: Path, *wanted: str) -> Iterator[Dict[str, Any]]:
    try:
        with open(path, encoding="utf-8", errors="replace") as lines:
            for line in lines:
                if any('"%s"' % kind in line for kind in wanted):
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(event, dict) and event.get("type") in wanted:
                        yield event
    except OSError:
        return


def _tried(finding: Mapping[str, Any]) -> Optional[bool]:
    """Whether a finding was proven; None when its turn did not come. One that had its turn was built for, whatever
    stopped it: an app that did not start, a sign-in, an input that nobody could write. While those did not count, a
    kind that is seldom attacked and then mostly proven promised the most, and had the line and the places first."""
    result = finding.get("exploitation")
    outcome = result.get("outcome") if isinstance(result, Mapping) else None
    if outcome in ("verified", "not-reproduced"):
        return outcome == "verified"
    reason = str(result.get("reason") or "").lower() if isinstance(result, Mapping) else ""
    return False if outcome == "skipped" and reason and not reason.startswith("not attempted") else None


def _build(slug: str, found: Iterable[Tuple[str, Optional[bool]]], weight: float) -> Iterator[Build]:
    kinds: Dict[str, bool] = {}
    seen = []
    for kind, proven in found:
        seen.append(kind)
        if proven is not None:
            kinds[kind] = kinds.get(kind, False) or proven
    if kinds:
        yield Build(slug, kinds, seen, weight)


def once(builds: Iterable[Build]) -> List[Build]:
    """Each repository once, however often it was built: what any of its builds proved, and what the
    last scan knew. A few that were built a hundred times would otherwise make the table."""
    found: Dict[str, Build] = {}
    for build in builds:
        before = found.get(build.slug.casefold())
        kinds = dict(before.kinds) if before else {}
        for kind, proven in build.kinds.items():
            kinds[kind] = kinds.get(kind, False) or proven
        found[build.slug.casefold()] = build._replace(kinds=kinds)
    return list(found.values())


def _findings(report: Mapping[str, Any]) -> List[Dict[str, Any]]:
    return [finding for finding in report.get("findings") or [] if isinstance(finding, dict)]


def jsspector_builds(state: Path, weight: float) -> Iterator[Build]:
    """The builds in a state folder of JSSpector. The lanes and the second try of a repository are one
    build. The watchdog leaves no report: then the first findings of the scan were attacked."""
    severity = {"critical": 0, "high": 1, "medium": 2}
    for run in sorted((state / "runs").glob("*")):
        found: Dict[str, List[Tuple[str, Optional[bool]]]] = {}
        for path in (run / "reports").glob("*.verified.json"):
            slug = re.sub(r"\.[a-z0-9-]+\.verified\.json$", "", path.name)
            found.setdefault(slug, []).extend((kind_of(finding, finding.get("auth")), _tried(finding))
                                              for finding in _findings(_json(path)) if not finding.get("undrivable"))
        for event in _events(run / "events.jsonl", "verification_finished"):
            slug = str(event.get("repository")).replace("/", "__")
            if event.get("outcome") != "failed" or found.get(slug) or not re.match(
                    r"verify-(startup|repository|candidate)", str(event.get("message") or "")):
                continue
            scanned = [finding for finding in _findings(_json(run / "reports" / (slug + ".static.json")))
                       if finding.get("severity") in severity and finding.get("entry") and not finding.get("undrivable")]
            scanned.sort(key=lambda finding: (severity[finding["severity"]], str(finding.get("fingerprint"))))
            found[slug] = [(kind_of(finding, finding.get("auth")), False) for finding in scanned[:5]]
        for slug, tried in found.items():
            yield from _build(slug, tried, weight)


def codeql_builds(state: Path, weight: float) -> Iterator[Build]:
    """The builds in a state folder of the CodeQL adapter. The kind of a finding is what the scan said
    of it, the end what the attack did."""
    searched: Dict[str, str] = {}
    written: Dict[Tuple[str, str], str] = {}
    for event in _events(state / "events.jsonl", "run_started", "repo_queued"):
        if event["type"] == "run_started":
            options = event.get("options") if isinstance(event.get("options"), dict) else {}
            only = str(options.get("language") or "Rust")
            searched[str(event.get("run"))] = only if "," not in only else ""
        else:                                               # the first passes looked for one language and did not name it
            slug = str(event.get("repository")).replace("/", "__")
            written[str(event.get("run")), slug] = str(event.get("language") or searched.get(str(event.get("run"))) or "")
    for path in sorted((state / "runs").glob("*/reports/*.verified.json")):
        slug, run = path.name[: -len(".verified.json")], path.parent.parent.name
        candidates = _json(path.with_name(slug + ".candidates.json")).get("candidates") or []
        scanned = {str(item.get("fingerprint")): item for item in candidates if isinstance(item, dict)}
        pairs = [(scanned.get(str(finding.get("fingerprint"))), _tried(finding)) for finding in _findings(_json(path))]
        yield from _build(slug, [(kind_of(item, written.get((run, slug))), proven) for item, proven in pairs
                                 if item is not None and not item.get("undrivable")], weight)


READERS: Dict[str, Callable[[Path, float], Iterator[Build]]] = {"codeql": codeql_builds, "jsspector": jsspector_builds}


def learn(builds: Iterable[Build]) -> Table:
    """The table that `builds` make. Each counts once for each kind it has."""
    kinds: Dict[str, List[float]] = {}
    for build in builds:
        steps = {"": any(build.kinds.values())}
        for kind, proven in build.kinds.items():
            for step in _steps(kind):
                steps[step] = steps.get(step, False) or proven
        for step, proven in steps.items():
            cell = kinds.setdefault(step, [0.0, 0.0])
            cell[0] += build.weight
            cell[1] += build.weight * proven
    return Table(kinds)


def worth(builds: Sequence[Build]) -> List[str]:
    """What a table learned on one half of the owners says of the builds of the other half, from what
    the scan knew of them."""
    ranked = []
    for half in (0, 1):
        table = learn(build for build in builds if build.half() == half)
        ranked += [(table.promise(build.seen), any(build.kinds.values())) for build in builds if build.half() != half]
    ranked.sort(key=lambda one: -one[0])
    total = sum(proven for _promise, proven in ranked)
    lines = ["learned on one half of the owners, asked of the other:"]
    for share in (10, 20, 30, 40, 70, 100):
        part = [proven for _promise, proven in ranked[:len(ranked) * share // 100]]
        lines.append("best %3d %%: %5.1f %% of these proven, %3.0f %% of all proven"
                     % (share, 100.0 * sum(part) / max(1, len(part)), 100.0 * sum(part) / max(1, total)))
    return lines


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="promise.py", description="Make the table of an engine from the records of its passes.")
    parser.add_argument("action", choices=("learn",))
    parser.add_argument("engine", choices=sorted(READERS))
    parser.add_argument("table", type=Path, help="the file to write, promise.json beside this one")
    parser.add_argument("--old", nargs="*", type=Path, default=[], metavar="STATE", help="state folders of older engines")
    parser.add_argument("--campaign", nargs="*", type=Path, default=[], metavar="STATE",
                        help="state folders of the campaign: they count %d times" % CAMPAIGN_WEIGHT)
    parser.add_argument("--onto", type=Path, metavar="TABLE", help="also what this table says, with a weight of %g" % ONTO_WEIGHT)
    args = parser.parse_args(argv)
    parts = [("old", args.old, 1), ("campaign", args.campaign, CAMPAIGN_WEIGHT)]
    builds: List[Build] = []
    for name, states, weight in parts:
        part = once(build for state in states for build in READERS[args.engine](state, weight))
        print("%s: %d repositories built, %d proven" % (name, len(part), sum(any(build.kinds.values()) for build in part)))
        builds += part
    print("\n".join(worth(builds)))
    table = learn(builds)
    if args.onto:
        for kind, (built, proven) in Table.load(args.onto).kinds.items():
            cell = table.kinds.get(kind, (0.0, 0.0))
            table.kinds[kind] = (cell[0] + ONTO_WEIGHT * built, cell[1] + ONTO_WEIGHT * proven)
    rows = ",\n".join('  %s: [%g, %g]' % (json.dumps(kind), built, proven) for kind, (built, proven) in sorted(table.kinds.items()))
    part = args.table.with_name(args.table.name + ".part")      # a pass may read it now
    part.write_text('{"engine": "%s", "made": "%s", "kinds": {\n%s\n}}\n'
                    % (args.engine, time.strftime("%Y-%m-%d", time.gmtime()), rows), encoding="utf-8")
    os.replace(part, args.table)
    return 0


if __name__ == "__main__":
    sys.exit(main())
