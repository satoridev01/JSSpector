#!/usr/bin/env python3
"""Controller for JSSpector's autonomous, verified-only online research mode.

Discovery, static analysis and Docker verification happen before synchronization. A private
Satori report is created only after JSSpector returns
``exploitation.outcome == \"verified\"``, and it contains only those verified findings.
"""

from __future__ import annotations

import argparse
import fcntl
import functools
import hashlib
import json
import os
import re
import shlex
import signal
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import CancelledError, Future, ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from collections.abc import Mapping
from typing import Any, Callable

EVOLUTION_DIR = Path(__file__).resolve().parents[1] / "evolution"
if str(EVOLUTION_DIR) not in sys.path:
    sys.path.insert(0, str(EVOLUTION_DIR))

import discover
import experiment
import github
import peer_review
import preflight
import recipe_governance
import resources
from claude_limits import UsageGate, usage_limit_message


ROOT = Path(__file__).resolve().parent
DEFAULT_OUT = ROOT / "runs" / "jsspector-online"
DEFAULT_SINCE_SECONDS = 24 * 60 * 60
DEFAULT_SCANNER = Path(
    os.environ.get("JSSPECTOR_BINARY")
    or ROOT.parents[1] / "target" / "release" / "jsspector"
)
# Medium covers the classes whose impact CVSS rates 4.0-6.9 (open redirect, a plain unsafe
# reflection); it is verified after every critical and high candidate of the repository.
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2}
RETRYABLE_STATUSES = {
    "clone-timeout",
    "static-timeout",
    "verify-timeout",
    "verify-startup-timeout",
    "verify-candidate-idle-timeout",
    "verify-candidate-hard-timeout",
    "verify-repository-timeout",
    "fix-timeout",
    "peer-review-timeout",
    "peer-review-failed",
    "peer-review-inconclusive",
    "peer-review-shadow",
}
# A retryable failure is tried again on a later pass, but only this many times in all. Most startup
# and repository timeouts repeat on the same code (8 of 10 startup timeouts in one pass repeated the
# previous pass's), and each one holds a slot for the whole startup budget.
MAX_RETRYABLE_ATTEMPTS = 2
# A repository skipped for having no contact channel comes back only this long after the skip. Its
# findings cannot change without a push and an owner seldom publishes an email or a LinkedIn
# account within hours, yet rechecked on every pass nine in ten contact skips repeated an earlier
# pass's, each paying a clone, a scan and five calls of the token's hourly GitHub API budget. A
# skip for unknown contactability (a failed lookup) is still rechecked on the next pass.
CONTACT_RECHECK_S = 24 * 3600
VERIFY_RUN_LABEL_KEY = "ci.satori.jsspector.verify-run"
GIB = 1024**3
DOCKER_QUERY_TIMEOUT_S = 30
DOCKER_CLEANUP_TIMEOUT_S = 180
DISK_WATCHDOG_INTERVAL_S = 60
DOCKER_CLEANUP_LOCK = threading.Lock()
RECIPE_PROMOTION_LOCK = threading.Lock()
EVENT_LOCK = threading.Lock()
LOG_LOCK = threading.Lock()
EVENT_PREFIX = "@@JSSPECTOR_ONLINE@@"
VERIFY_PROGRESS_PREFIX = "@@JSSPECTOR_VERIFY@@"
LOG_PATH: Path | None = None
EVENT_RECORDER: experiment.EventRecorder | None = None
SHUTDOWN = threading.Event()
ADMISSION_CLOSED = threading.Event()
EXPERIMENT_DEADLINE_REACHED = threading.Event()
RUN_DEADLINE_REACHED = threading.Event()
ACTIVE_PROCESSES: dict[int, subprocess.Popen[str]] = {}
ACTIVE_PROCESSES_LOCK = threading.Lock()
CLAUDE_USAGE_GATE = UsageGate()
CONTACT_EMAIL_RE = re.compile(
    r"(?<![A-Z0-9._%+-])([A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63})(?![A-Z0-9._%+-])",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ResearchResult:
    """One repository's terminal local result."""

    repository: str
    revision: str | None = None
    security_advisories: str = "unknown"
    security_policy_url: str | None = None
    contact_emails: tuple[tuple[str, str, str], ...] = ()
    contact_socials: tuple[tuple[str, str, str], ...] = ()
    report: dict[str, Any] | None = None
    findings: tuple[dict[str, Any], ...] = ()
    failed: bool = False
    failure_reason: str | None = None
    fix_attempted: bool = False
    fix_proven: bool = False
    docker_cleanup_failures: int = 0
    cancelled: bool = False
    elapsed_s: float = 0.0
    # Improvement metrics: Docker slot time, its split by verifier phase, and whether a candidate
    # was actually driven ("not-reproduced") or none could be ("skipped", with the first reason).
    slot_s: float = 0.0
    phases: dict[str, float] = field(default_factory=dict)
    driven: str = ""
    skip_reason: str | None = None
    fix_stages: tuple[Path, ...] = ()
    exploit_stages: tuple[Path, ...] = ()
    positive_evidence: bool = False
    exploit_strategy: str = "deterministic"
    ai_plan_attempted: bool = False
    rescue_attempted: bool = False


@dataclass(frozen=True)
class RecipePromotion:
    """One exact staged recipe and the peer attestation that may promote it."""

    fingerprint: str
    stage: Path
    attestation: Path
    kind: str = "fix"
    governance_review: Path | None = None
    # The repository the recipe was learned on, kept privately so it is never measured there.
    repository: str | None = None


@dataclass(frozen=True)
class ReviewedResult:
    """One locally verified result after the independent Opus publication gate."""

    result: ResearchResult
    runs: tuple[peer_review.PeerReviewRun, ...] = ()
    approved: tuple[dict[str, Any], ...] = ()
    false_positive: int = 0
    inconclusive: int = 0
    failed: int = 0
    promotions: tuple[RecipePromotion, ...] = ()
    held_recipe_stages: int = 0
    cancelled: bool = False


@dataclass(frozen=True)
class StaticResult:
    """One repository after the cheap deterministic scan."""

    repository: str
    revision: str | None = None
    security_advisories: str = "unknown"
    security_policy_url: str | None = None
    contact_emails: tuple[tuple[str, str, str], ...] = ()
    contact_socials: tuple[tuple[str, str, str], ...] = ()
    report: dict[str, Any] | None = None
    candidates: tuple[dict[str, Any], ...] = ()
    checkout: Path | None = None
    failed: bool = False
    failure_reason: str | None = None
    skip_reason: str | None = None
    cancelled: bool = False
    elapsed_s: float = 0.0


@dataclass
class VerificationBudgetState:
    """Adaptive deadlines for one repository's dynamic verification."""

    started: float
    startup_s: int
    candidate_soft_s: int
    candidate_hard_s: int
    normal_s: int
    extended_s: int
    fix_s: int
    phase: str = "repository"
    phase_started: float | None = None
    candidate_activity: bool = False
    candidate_positive: bool = False
    repository_positive: bool = False
    ai_plan_attempted: bool = False
    ai_plan_verified: bool = False
    finishing_deadline: float | None = None
    phase_clock: float | None = None
    phase_totals: dict[str, float] = field(default_factory=dict)

    def _account(self, now: float) -> None:
        """Charge the time since the last phase change to the phase that just ended."""
        clock = self.started if self.phase_clock is None else self.phase_clock
        self.phase_totals[self.phase] = self.phase_totals.get(self.phase, 0.0) + max(
            0.0, now - clock
        )
        self.phase_clock = now

    def close(self, now: float) -> dict[str, float]:
        """Seconds spent per phase once the verifier has exited."""
        self._account(now)
        return {phase: round(value, 1) for phase, value in self.phase_totals.items()}

    def observe(self, payload: dict[str, Any], now: float) -> None:
        event = payload.get("event")
        if event in {
            "candidate_started",
            "app_ready",
            "ai_plan_started",
            "ai_plan_finished",
            "fix_started",
            "fix_finished",
            "candidate_finished",
            "build_queued",
            "build_admitted",
        }:
            self._account(now)
        if event == "build_queued" and self.phase == "startup":
            # Waiting for a build slot is not the launch's time: the startup deadline restarts
            # once the build is admitted (the repository budget still runs).
            self.phase = "build-queue"
            self.phase_started = now
        elif event == "build_admitted" and self.phase == "build-queue":
            self.phase = "startup"
            self.phase_started = now
        if event == "candidate_started":
            self.phase = "startup"
            self.phase_started = now
            self.candidate_activity = False
            self.candidate_positive = False
        elif event == "app_ready":
            self.phase = "candidate"
            self.phase_started = now
        elif event == "request_activity":
            self.candidate_activity = True
        elif event == "ai_plan_started":
            self.phase = "ai-plan"
            self.ai_plan_attempted = True
        elif event == "ai_plan_finished":
            self.ai_plan_verified = payload.get("evidence") == "verified"
            self.phase = "candidate"
        elif event == "positive_evidence":
            self.candidate_activity = True
            # `route_reachable` only says the app answered (any 2xx/3xx): activity that keeps the
            # candidate's idle deadline away, not evidence. Reaching the sink or seeing part of
            # the canary earns the extended budget; every verified exploit showed one first.
            if payload.get("evidence") != "route_reachable":
                self.candidate_positive = True
                self.repository_positive = True
        elif event == "fix_started":
            self.phase = "fix"
            self.phase_started = now
        elif event == "fix_finished":
            self.phase = "finishing"
            self.phase_started = now
            self.finishing_deadline = now + 60
        elif event == "candidate_finished":
            if self.phase != "finishing":
                self.phase = "repository"
                self.phase_started = None
                self.candidate_activity = False
                self.candidate_positive = False

    def timed_out(self, now: float) -> str | None:
        if self.phase == "fix" and self.phase_started is not None:
            return "fix-timeout" if now >= self.phase_started + self.fix_s else None
        if self.phase == "finishing":
            return (
                "fix-timeout"
                if self.finishing_deadline is not None and now >= self.finishing_deadline
                else None
            )
        if self.phase == "startup" and self.phase_started is not None:
            if now >= self.phase_started + self.startup_s:
                return "verify-startup-timeout"
        if self.phase in {"candidate", "ai-plan"} and self.phase_started is not None:
            if not self.candidate_positive:
                if not self.candidate_activity and now >= self.phase_started + self.candidate_soft_s:
                    return "verify-candidate-idle-timeout"
                if now >= self.phase_started + self.candidate_hard_s:
                    return "verify-candidate-hard-timeout"
        repository_budget = self.extended_s if self.repository_positive else self.normal_s
        if now >= self.started + repository_budget:
            return "verify-repository-timeout"
        return None


def build_slots() -> int:
    """Image builds a run lets run at once across its verifications: half the CPUs, between 2 and
    16. More only slow each other past their startup budgets."""
    return max(2, min(16, (os.cpu_count() or 4) // 2))


def startup_budget_s(startup_s: int) -> int:
    """Seconds the verifier lets one candidate's app take to answer: under the watchdog's startup
    deadline by enough margin for the launch to stop and its candidate to report the skip before the
    watchdog fires and takes every candidate still queued with it."""
    return max(30, startup_s - 30)


def probe_budget_s(candidate_hard_s: int) -> int:
    """Seconds the verifier lets one candidate probe without a sink signal: under the watchdog's
    hard deadline by enough margin for the candidate to wind down before the watchdog fires. The
    first sink signal restarts the verifier's clock with twice this, once."""
    return max(30, candidate_hard_s - 30)


@dataclass(frozen=True)
class DockerInventory:
    """Docker objects that existed before this online run started."""

    images: frozenset[str]
    volumes: frozenset[str]


def log(message: str) -> None:
    """Timestamped progress that remains readable when two workers interleave."""
    stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    line = f"[{stamp}] {message}"
    with LOG_LOCK:
        print(line, flush=True)
        if LOG_PATH is not None:
            try:
                with LOG_PATH.open("a", encoding="utf-8") as stream:
                    stream.write(line + "\n")
            except OSError as error:
                print(f"jsspector: cannot append {LOG_PATH}: {error}", file=sys.stderr)


def emit_event(kind: str, **fields: Any) -> None:
    """Publish one machine-readable TUI event without making logs the API."""
    # Repeated embedded invocations (notably the unit suite) may remove the previous run's
    # temporary directory while the module remains imported.  A stale recorder must not break
    # later controller work.
    if EVENT_RECORDER is not None and EVENT_RECORDER.path.parent.is_dir():
        EVENT_RECORDER.record(kind, **fields)
    if os.environ.get("JSSPECTOR_ONLINE_EVENTS") != "1":
        return
    payload = {"schema": 1, "type": kind, **fields}
    with EVENT_LOCK:
        print(EVENT_PREFIX + json.dumps(payload, sort_keys=True), flush=True)


def _owned_process_groups(root_pid: int) -> set[int]:
    """Process groups below one owned command, including nested tool sessions."""
    if os.name != "posix":
        return {root_pid}
    try:
        output = subprocess.run(
            ["ps", "-axo", "pid=,ppid=,pgid="],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return {root_pid}
    rows: dict[int, tuple[int, int]] = {}
    for line in output.splitlines():
        try:
            pid, parent, group = (int(value) for value in line.split())
        except (TypeError, ValueError):
            continue
        rows[pid] = (parent, group)
    descendants = {root_pid}
    changed = True
    while changed:
        changed = False
        for pid, (parent, _group) in rows.items():
            if parent in descendants and pid not in descendants:
                descendants.add(pid)
                changed = True
    groups = {rows[pid][1] for pid in descendants if pid in rows}
    groups.add(root_pid)
    groups.discard(os.getpgrp())
    return groups


def terminate_process_tree(process: subprocess.Popen[str]) -> None:
    """Stop only subprocesses owned by this controller."""
    if os.name != "posix":
        try:
            process.kill()
        except ProcessLookupError:
            pass
        return
    for group in _owned_process_groups(process.pid):
        try:
            os.killpg(group, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def register_process(process: subprocess.Popen[str]) -> None:
    """Register a child without leaving a shutdown race that can orphan it."""
    with ACTIVE_PROCESSES_LOCK:
        ACTIVE_PROCESSES[process.pid] = process
        stopping = SHUTDOWN.is_set()
    # request_shutdown() may have taken its process snapshot just before this child was
    # registered.  Observing SHUTDOWN after registration closes that race: either the snapshot
    # includes the child, or this path terminates it itself.
    if stopping:
        terminate_process_tree(process)


def request_shutdown(
    _signum: int | None = None,
    _frame: Any = None,
    *,
    message: str = "operator requested a safe stop",
) -> None:
    """Make TUI cancellation bounded and leave no scanner or Claude children behind."""
    if SHUTDOWN.is_set():
        return
    SHUTDOWN.set()
    emit_event("run_stopping", message=message)
    with ACTIVE_PROCESSES_LOCK:
        processes = list(ACTIVE_PROCESSES.values())
    for process in processes:
        terminate_process_tree(process)


def run(
    command: list[str],
    *,
    capture: bool = False,
    timeout: int | None = None,
    log_path: Path | None = None,
    input_text: str | None = None,
    environment: dict[str, str] | None = None,
    echo_capture: bool = True,
    timeout_label: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a command with an optional whole-process-group deadline and artifact log."""
    if capture and log_path is not None:
        raise ValueError("capture and log_path are mutually exclusive")
    if SHUTDOWN.is_set():
        return subprocess.CompletedProcess(command, 130, "", "interrupted")
    log("RUN " + " ".join(command))
    handle = None
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handle = log_path.open("w", encoding="utf-8")
    try:
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            text=True,
            stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else handle,
            stderr=subprocess.PIPE if capture else (subprocess.STDOUT if handle else None),
            start_new_session=True,
            env=environment,
        )
        register_process(process)
        timed_out = False
        try:
            stdout, stderr = process.communicate(input=input_text, timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            detail = f" label={timeout_label}" if timeout_label else ""
            log(f"TIMEOUT after={timeout}s command={command[0]}{detail}")
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                stdout, stderr = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                stdout, stderr = process.communicate()
        finally:
            with ACTIVE_PROCESSES_LOCK:
                ACTIVE_PROCESSES.pop(process.pid, None)
        result = subprocess.CompletedProcess(
            command,
            124 if timed_out else process.returncode,
            stdout,
            stderr,
        )
    finally:
        if handle is not None:
            handle.close()
    if capture and echo_capture:
        if result.stdout:
            print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
        if result.stderr:
            print(
                result.stderr,
                end="" if result.stderr.endswith("\n") else "\n",
                file=sys.stderr,
            )
    return result


def run_verification(
    command: list[str],
    *,
    log_path: Path,
    environment: dict[str, str],
    budgets: VerificationBudgetState,
    repository: str,
) -> subprocess.CompletedProcess[str]:
    """Run the verifier under phase-aware, evidence-sensitive deadlines."""
    if SHUTDOWN.is_set():
        return subprocess.CompletedProcess(command, 130, "", "interrupted")
    log("RUN " + " ".join(command))
    log_path.parent.mkdir(parents=True, exist_ok=True)
    timeout_reason: str | None = None
    with log_path.open("w", encoding="utf-8") as handle:
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            text=True,
            stdin=subprocess.DEVNULL,
            stdout=handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env=environment,
        )
        register_process(process)
        try:
            with log_path.open("r", encoding="utf-8", errors="replace") as stream:
                while process.poll() is None:
                    while line := stream.readline():
                        marker = line.find(VERIFY_PROGRESS_PREFIX)
                        if marker < 0:
                            continue
                        try:
                            payload = json.loads(
                                line[marker + len(VERIFY_PROGRESS_PREFIX):]
                            )
                        except json.JSONDecodeError:
                            continue
                        if isinstance(payload, dict):
                            budgets.observe(payload, time.monotonic())
                            if payload.get("event") == "recipe_progress":
                                allowed = {
                                    key: value
                                    for key, value in payload.items()
                                    if key
                                    in {
                                        "fingerprint",
                                        "duration_ms",
                                        "elapsed_ms",
                                        "outcome",
                                        "recipe_kind",
                                        "recipe_id",
                                        "recipe_event",
                                    }
                                    and isinstance(value, (str, int, float, bool))
                                }
                                emit_event(
                                    "recipe_progress",
                                    repository=repository,
                                    **allowed,
                                )
                            elif payload.get("event") in {
                                "candidate_finished",
                                "fix_finished",
                                "exploit_recipe_finished",
                            }:
                                allowed = {
                                    key: value
                                    for key, value in payload.items()
                                    if key
                                    in {
                                        "fingerprint",
                                        "evidence",
                                        "duration_ms",
                                        "elapsed_ms",
                                        "outcome",
                                        "strategy",
                                        "attempts",
                                        "exploit_strategy",
                                        "exploit_recipe",
                                    }
                                    and isinstance(value, (str, int, float, bool))
                                }
                                emit_event(
                                    "verifier_progress",
                                    repository=repository,
                                    verifier_event=payload.get("event"),
                                    **allowed,
                                )
                    if process.poll() is not None:
                        break
                    if SHUTDOWN.is_set():
                        terminate_process_tree(process)
                        process.wait()
                        break
                    timeout_reason = budgets.timed_out(time.monotonic())
                    if timeout_reason is not None:
                        log(
                            f"TIMEOUT reason={timeout_reason} repository={repository} "
                            f"positive={str(budgets.repository_positive).lower()}"
                        )
                        try:
                            os.killpg(process.pid, signal.SIGTERM)
                        except ProcessLookupError:
                            pass
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            try:
                                os.killpg(process.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            process.wait()
                        break
                    time.sleep(0.25)
        finally:
            with ACTIVE_PROCESSES_LOCK:
                ACTIVE_PROCESSES.pop(process.pid, None)
    return subprocess.CompletedProcess(
        command,
        124 if timeout_reason is not None else process.returncode,
        None,
        timeout_reason,
    )


def read_json(path: Path) -> dict[str, Any]:
    """Read an object report with a useful failure."""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(f"cannot read {path}: {error}") from error
    if not isinstance(value, dict):
        raise RuntimeError(f"expected an object in {path}")
    return value


def write_json(path: Path, value: dict[str, Any]) -> None:
    """Atomically publish state so an interrupted online run can safely restart."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    temporary.replace(path)


def read_state(path: Path) -> dict[str, Any]:
    """Global deduplication across bounded 24-hour runs."""
    if not path.exists():
        return {
            "schema_version": 2,
            "processed": {},
            "synced": {},
            "pending_sync": {},
            "reviews": {},
            "recipe_promotions": {},
        }
    state = read_json(path)
    if not isinstance(state.get("processed"), dict) or not isinstance(
        state.get("synced"), dict
    ):
        raise RuntimeError(f"invalid online state: {path}")
    reviews = state.setdefault("reviews", {})
    if not isinstance(reviews, dict):
        raise RuntimeError(f"invalid online review state: {path}")
    promotions = state.setdefault("recipe_promotions", {})
    if not isinstance(promotions, dict):
        raise RuntimeError(f"invalid online recipe promotion state: {path}")
    pending_sync = state.setdefault("pending_sync", {})
    if not isinstance(pending_sync, dict):
        raise RuntimeError(f"invalid online pending sync state: {path}")
    state["schema_version"] = max(2, int(state.get("schema_version", 1)))
    return state


def hold_unrecoverable_recipe_promotions(
    state: dict[str, Any], *, held_at: str | None = None
) -> tuple[tuple[str, str], ...]:
    """Retire resumable entries that cannot satisfy the current release boundary.

    Early recipe-promotion state did not persist the derived governance receipt.  Retrying those
    entries first recorded their stage into the corpus and then failed the aggregate A/B gate,
    forever leaving the same work pending.  Preserve every path and attestation for audit, but mark
    the entry terminally held before any corpus mutation.  Missing stage artifacts are handled the
    same way: an interrupted release without its immutable inputs is not safely resumable.
    """

    entries = state.get("recipe_promotions", {})
    if not isinstance(entries, dict):
        return ()
    timestamp = held_at or datetime.now(UTC).isoformat()
    held: list[tuple[str, str]] = []
    for key, entry in entries.items():
        if (
            not isinstance(key, str)
            or not isinstance(entry, dict)
            or entry.get("status") not in {"awaiting-sync", "pending", "recorded"}
        ):
            continue
        reason: str | None = None
        for field in ("stage", "attestation", "governance_review"):
            value = entry.get(field)
            if not isinstance(value, str) or not value:
                reason = f"missing-{field.replace('_', '-')}"
                break
            if not Path(value).is_file():
                reason = f"unavailable-{field.replace('_', '-')}"
                break
        if reason is None:
            continue
        entry["status"] = "held"
        entry["hold_reason"] = reason
        entry["held_at"] = timestamp
        held.append((key, reason))
    return tuple(held)


def with_attempts(
    state: dict[str, Any], repository: str, entry: dict[str, Any]
) -> dict[str, Any]:
    """`entry` with the number of consecutive retryable failures it makes for `repository`."""
    if entry.get("status") in RETRYABLE_STATUSES:
        previous = state["processed"].get(repository)
        prior = (
            int(previous.get("attempts", 1))
            if isinstance(previous, dict) and previous.get("status") in RETRYABLE_STATUSES
            else 0
        )
        entry["attempts"] = prior + 1
    return entry


def completed_repositories(
    state: dict[str, Any], now: datetime | None = None
) -> frozenset[str]:
    """Repositories the next pass should not take up again: every result but a retryable failure
    that has not yet used up its attempts, and contact skips younger than CONTACT_RECHECK_S."""
    now = now or datetime.now(UTC)
    completed = {
        repository
        for repository, value in state["processed"].items()
        if not (
            isinstance(value, dict)
            and value.get("status") in RETRYABLE_STATUSES
            and int(value.get("attempts", 1)) < MAX_RETRYABLE_ATTEMPTS
        )
    }
    for repository, value in state.get("contact_skips", {}).items():
        if not isinstance(value, dict) or value.get("status") != "no-contact-channel":
            continue
        try:
            skipped_at = datetime.fromisoformat(str(value.get("processed_at")))
        except ValueError:
            continue
        if skipped_at.tzinfo is None:
            skipped_at = skipped_at.replace(tzinfo=UTC)
        if (now - skipped_at).total_seconds() < CONTACT_RECHECK_S:
            completed.add(repository)
    return frozenset(completed)


def _satori_paged_items(
    satori_cli: str, command: list[str], *, quantity: int = 200
) -> list[dict[str, Any]]:
    """Read every item from one account-level Satori collection."""
    page = 1
    collected: list[dict[str, Any]] = []
    while True:
        payload = _satori_json(
            [
                satori_cli,
                "--json",
                *command,
                "--page",
                str(page),
                "--quantity",
                str(quantity),
            ]
        )
        items = payload.get("items")
        if not isinstance(items, list):
            raise RuntimeError(f"Satori {' '.join(command)} returned no items array")
        page_items = [item for item in items if isinstance(item, dict)]
        collected.extend(page_items)
        total = payload.get("total")
        if not page_items or (isinstance(total, int) and len(collected) >= total):
            return collected
        if len(page_items) < quantity:
            return collected
        page += 1


def satori_repository_blacklist(satori_cli: str) -> dict[str, list[str]]:
    """Repositories already represented by an account Issue or external report."""
    issues = _satori_paged_items(satori_cli, ["issues"])
    advisories = _satori_paged_items(satori_cli, ["advisories"])

    def repositories(items: list[dict[str, Any]]) -> list[str]:
        return sorted(
            {
                repository.strip()
                for item in items
                if isinstance((repository := item.get("repository")), str)
                and repository.strip()
            },
            key=str.casefold,
        )

    return {"issues": repositories(issues), "advisories": repositories(advisories)}


def acquire_run_lock(out: Path):
    """Give one controller exclusive ownership of an output state directory."""
    out.mkdir(parents=True, exist_ok=True)
    handle = (out / "online.lock").open("a+", encoding="utf-8")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        handle.close()
        raise RuntimeError(
            f"another jsspector online process owns {out}; use its TUI or another --out"
        ) from error
    handle.seek(0)
    handle.truncate()
    handle.write(f"pid={os.getpid()}\n")
    handle.flush()
    return handle


# Sources the verifier drives without an HTTP route (browser, socket, MCP, archive and queue
# planners); an `http` or `stored` source needs the entry point the static inventory resolved.
ROUTED_SOURCES = frozenset({"http", "stored"})


def drivable(finding: dict[str, Any]) -> bool:
    """Whether strict verification can plausibly send this candidate anything.

    The verifier skips an HTTP-sourced candidate without an entry point ("no entry point maps to
    this sink") after spending a Docker slot on it, so such candidates go last: with several
    candidates in a repository, they must not crowd out ones that can actually be driven.
    """
    if finding.get("entry"):
        return True
    source = finding.get("source")
    kind = source.get("kind") if isinstance(source, dict) else None
    if kind == "stored":
        stored_by = finding.get("stored_by")
        return isinstance(stored_by, dict) and bool(stored_by.get("entry"))
    return kind not in ROUTED_SOURCES


def unverified_kind(
    report: dict[str, Any], candidates: tuple[dict[str, Any], ...]
) -> tuple[str, str | None]:
    """("not-reproduced" | "skipped", first skip reason) for the selected candidates.

    A candidate that was driven and did not reproduce costs probing time; one that was skipped
    (the app never launched, no route matched) points at launch or routing support to improve.
    """
    selected = {
        candidate.get("fingerprint")
        for candidate in candidates
        if isinstance(candidate, dict)
    }
    outcomes: list[tuple[str, str | None]] = []
    for finding in report.get("findings", []):
        if not isinstance(finding, dict) or finding.get("fingerprint") not in selected:
            continue
        exploitation = finding.get("exploitation")
        if isinstance(exploitation, dict) and isinstance(exploitation.get("outcome"), str):
            reason = exploitation.get("reason")
            outcomes.append(
                (exploitation["outcome"], reason if isinstance(reason, str) else None)
            )
    if any(outcome == "not-reproduced" for outcome, _reason in outcomes):
        return "not-reproduced", None
    skipped = [reason for outcome, reason in outcomes if outcome == "skipped"]
    if skipped:
        return "skipped", next((reason for reason in skipped if reason), None)
    return "not-reproduced", None


# How the verifier words a launch it stopped at the startup budget (see `verify/startup.rs`).
STARTUP_BUDGET_SKIP = "did not start within its"


def ran_out_of_startup_budget(
    report: dict[str, Any], candidates: tuple[dict[str, Any], ...]
) -> bool:
    """Whether a selected candidate was skipped only because its app ran out of startup budget."""

    selected = {candidate.get("fingerprint") for candidate in candidates if isinstance(candidate, dict)}
    for finding in report.get("findings", []):
        if not isinstance(finding, dict) or finding.get("fingerprint") not in selected:
            continue
        exploitation = finding.get("exploitation")
        reason = exploitation.get("reason") if isinstance(exploitation, dict) else None
        if (
            exploitation.get("outcome") == "skipped"
            and isinstance(reason, str)
            and STARTUP_BUDGET_SKIP in reason
        ):
            return True
    return False


def verified_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    """The only findings allowed through the Satori boundary.

    Reaching an attacker-selected file is useful verifier evidence, but a file-existence oracle
    alone does not demonstrate enough confidentiality, integrity, or availability impact to enter
    the public-repository reporting inbox.
    """
    return [
        finding
        for finding in report.get("findings", [])
        if isinstance(finding, dict)
        and isinstance(finding.get("exploitation"), dict)
        and finding["exploitation"].get("outcome") == "verified"
        and finding["exploitation"].get("impact") != "file-existence-only"
        and isinstance(finding.get("fingerprint"), str)
    ]


def filtered_report(report: dict[str, Any]) -> dict[str, Any]:
    """Return a detached report containing no unverified candidate findings."""
    filtered = dict(report)
    filtered["findings"] = verified_findings(report)
    return filtered


def sync_key(
    repository: str, revision: str, findings: tuple[dict[str, Any], ...]
) -> str:
    """Stable idempotency key for exactly this verified evidence."""
    evidence = []
    for finding in sorted(findings, key=lambda item: item["fingerprint"]):
        review = finding.get("peer_review")
        fix = finding.get("fix")
        evidence.append(
            {
                "fingerprint": finding["fingerprint"],
                "artifact_sha256": review.get("artifact_sha256")
                if isinstance(review, dict)
                else None,
                "decision": review.get("decision") if isinstance(review, dict) else None,
                "policy": (review.get("controller_receipt") or {}).get(
                    "policy"
                )
                if isinstance(review, dict)
                and isinstance(review.get("controller_receipt"), dict)
                else None,
                "diff_sha256": (review.get("fix") or {}).get("diff_sha256")
                if isinstance(review, dict) and isinstance(review.get("fix"), dict)
                else (
                    hashlib.sha256(str(fix.get("diff")).encode()).hexdigest()
                    if isinstance(fix, dict) and isinstance(fix.get("diff"), str)
                    else None
                ),
            }
        )
    value = json.dumps(
        {
            "repository": repository.casefold(),
            "revision": revision,
            "findings": evidence,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(value.encode()).hexdigest()


def github_token_file() -> Path:
    """Local file of extra GitHub tokens (one per line, `#` comments); never inside a checkout."""
    override = os.environ.get("JSSPECTOR_GITHUB_TOKENS_FILE")
    if override:
        return Path(override).expanduser()
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "jsspector" / "github-tokens"


# Tokens the preflight saw GitHub reject (revoked, suspended account); left out of the pool.
REJECTED_GITHUB_TOKENS: set[str] = set()


def _split_tokens(text: str) -> list[str]:
    return [
        token
        for line in text.splitlines()
        if not line.lstrip().startswith("#")
        for token in line.replace(",", " ").split()
    ]


def github_tokens() -> list[str]:
    """Every GitHub token this host offers, in order and without repeats.

    `GITHUB_TOKENS` (or `GITHUB_TOKEN`), then the local token file, then the authenticated `gh`
    CLI. Each token is its own rate-limit budget, and the pool spreads calls across all of them:
    one account's 5,000 core calls an hour do not cover the private-vulnerability-reporting check of
    a full 24-hour discovery window.
    """
    tokens = _split_tokens(os.environ.get("GITHUB_TOKENS") or os.environ.get("GITHUB_TOKEN") or "")
    path = github_token_file()
    try:
        if path.is_file():
            if path.stat().st_mode & 0o077:
                log(f"GITHUB_TOKENS_FILE_PERMISSIONS {path} is readable by others; chmod 600 it")
            tokens += _split_tokens(path.read_text(encoding="utf-8"))
    except OSError as error:
        log(f"GITHUB_TOKENS_FILE_UNREADABLE {path}: {error}")
    try:
        completed = subprocess.run(
            ["gh", "auth", "token"],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
            timeout=DOCKER_QUERY_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired):
        completed = None
    if completed is not None and not completed.returncode:
        tokens += _split_tokens(completed.stdout)
    return [token for token in dict.fromkeys(tokens) if token not in REJECTED_GITHUB_TOKENS]


def github_pool(on_status: Callable[[str], None] = lambda _message: None) -> github.TokenPool:
    """A token pool over every available GitHub token (see github_tokens)."""
    tokens = github_tokens()
    if not tokens:
        raise SystemExit(
            "no GitHub token: set GITHUB_TOKENS, add tokens to "
            f"{github_token_file()}, or authenticate gh"
        )
    log(f"GITHUB_TOKENS count={len(tokens)}")
    return github.TokenPool(tokens, should_stop=SHUTDOWN.is_set, on_status=on_status)


def _docker_ids(arguments: list[str]) -> tuple[str, ...]:
    try:
        completed = subprocess.run(
            ["docker", *arguments],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
            timeout=DOCKER_QUERY_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired):
        log(f"DOCKER_OWNERSHIP_QUERY_FAILED {' '.join(arguments)}")
        return ()
    if completed.returncode:
        log(f"DOCKER_OWNERSHIP_QUERY_FAILED {' '.join(arguments)}")
        return ()
    return tuple(sorted(set(completed.stdout.split())))


def _docker_lines(arguments: list[str]) -> tuple[str, ...]:
    """Return distinct Docker output records without splitting formatted rows."""
    try:
        completed = subprocess.run(
            ["docker", *arguments],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
            timeout=DOCKER_QUERY_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired):
        log(f"DOCKER_OWNERSHIP_QUERY_FAILED {' '.join(arguments)}")
        return ()
    if completed.returncode:
        log(f"DOCKER_OWNERSHIP_QUERY_FAILED {' '.join(arguments)}")
        return ()
    return tuple(sorted({line.strip() for line in completed.stdout.splitlines() if line.strip()}))


def capture_docker_inventory() -> DockerInventory | None:
    """Snapshot user Docker objects so online GC never deletes pre-existing data."""
    commands = (
        (["docker", "image", "ls", "-aq"], "images"),
        (["docker", "volume", "ls", "-q"], "volumes"),
    )
    captured: dict[str, frozenset[str]] = {}
    for command, name in commands:
        try:
            completed = subprocess.run(
                command,
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
                timeout=DOCKER_QUERY_TIMEOUT_S,
            )
        except (OSError, subprocess.TimeoutExpired):
            log(f"DOCKER_INVENTORY_FAILED resource={name}")
            return None
        if completed.returncode:
            log(f"DOCKER_INVENTORY_FAILED resource={name}")
            return None
        captured[name] = frozenset(completed.stdout.split())
    return DockerInventory(images=captured["images"], volumes=captured["volumes"])


@functools.lru_cache(maxsize=1)
def buildx_prune_flags() -> frozenset[str]:
    """Long options this host's `docker buildx prune` accepts.

    The flags moved between buildx releases (`--timeout` is recent; `--max-used-space` replaced
    `--keep-storage`), and one unknown flag fails the whole prune.
    """
    try:
        completed = subprocess.run(
            ["docker", "buildx", "prune", "--help"],
            text=True,
            capture_output=True,
            check=False,
            timeout=DOCKER_QUERY_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired):
        return frozenset()
    return frozenset(re.findall(r"--[a-z][a-z-]+", completed.stdout + completed.stderr))


def buildx_prune_command(cache_gb: int, min_free_gb: int) -> list[str]:
    """Bound BuildKit's cache with the options this buildx supports."""
    flags = buildx_prune_flags()
    prune = ["docker", "buildx", "prune", "--force"]
    if "--max-used-space" in flags or "--keep-storage" not in flags:
        prune.extend(("--max-used-space", f"{cache_gb}GB"))
    else:
        prune.extend(("--keep-storage", f"{cache_gb}GB"))
    # Without buildx's own deadline the subprocess timeout still bounds the call.
    if "--timeout" in flags:
        prune.extend(("--timeout", "2m"))
    if min_free_gb and "--min-free-space" in flags:
        prune.extend(("--min-free-space", f"{min_free_gb}GB"))
    return prune


# Per-verification images, removed with their verification's label; anything else named (node,
# mongo, postgres, the content-addressed XSS browser) is reusable by the next verification.
SESSION_IMAGE_REPOSITORIES = frozenset({"jsspector-verify", "jsspector-verify-browser"})


def reusable_images() -> frozenset[str]:
    """Short IDs of named images a later verification will build on or run again.

    Deleting a pulled base image every few verifications forces the next build to download it
    again, on the same link every clone and npm install shares.
    """
    try:
        completed = subprocess.run(
            ["docker", "image", "ls", "-a", "--format", "{{.ID}}\t{{.Repository}}"],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
            timeout=DOCKER_QUERY_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired):
        return frozenset()
    if completed.returncode:
        return frozenset()
    keep = set()
    for line in completed.stdout.splitlines():
        image, _, repository = line.partition("\t")
        repository = repository.strip()
        if repository and repository != "<none>" and repository not in SESSION_IMAGE_REPOSITORIES:
            keep.add(image.strip())
    return frozenset(keep)


# Every repository a verifier session tags, the content-addressed XSS browser excepted.
STALE_SESSION_IMAGE_REPOSITORIES = SESSION_IMAGE_REPOSITORIES | {"jsspector-verify-cache"}
# Longer than any verification can hold its image, so another verifier's fresh images stay.
STALE_SESSION_IMAGE_S = 3600


def stale_session_images(
    images: frozenset[str],
    *,
    min_age_s: int,
    now: datetime | None = None,
) -> tuple[str, ...]:
    """References, among `images`, of verifier session images that have gone stale.

    Two kinds pile up where the run delta does not reach them. A pass that stops mid-verification
    (disk pressure, a restart) leaves the images its workers held in the next pass's baseline:
    184 of them, from two days of passes, kept the disk under the 40 GB budget and stopped two
    passes. Within a pass, the periodic GC keeps every content-addressed cache image as
    reusable, though only the same repository's fix, retry or rescue minutes later reuses it:
    135 of them took 50 GB in an hour. Removal is by reference, because one image can be tagged
    in two session repositories and `docker image rm <id>` then refuses; without --force, an
    image a container uses stays.
    """
    reference = now or datetime.now(UTC)
    try:
        completed = subprocess.run(
            [
                "docker",
                "image",
                "ls",
                "--format",
                "{{.ID}}\t{{.Repository}}:{{.Tag}}\t{{.CreatedAt}}",
            ],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
            timeout=DOCKER_QUERY_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ()
    if completed.returncode:
        return ()
    stale = set()
    for line in completed.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) != 3:
            continue
        image, name, created_raw = (field.strip() for field in fields)
        repository, _, tag = name.rpartition(":")
        if (
            image not in images
            or repository not in STALE_SESSION_IMAGE_REPOSITORIES
            or not tag
            or tag == "<none>"
        ):
            continue
        try:
            created = datetime.strptime(created_raw[:25], "%Y-%m-%d %H:%M:%S %z")
        except ValueError:
            continue
        if (reference - created).total_seconds() >= min_age_s:
            stale.add(name)
    return tuple(sorted(stale))


def _docker_cleanup_command(command: list[str]) -> dict[str, Any] | None:
    """Run one bounded GC command and return a compact failure, if any."""
    try:
        completed = subprocess.run(
            command,
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
            timeout=DOCKER_CLEANUP_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"command": command, "stderr": str(error)}
    if completed.returncode:
        return {"command": command, "stderr": completed.stderr[-2000:]}
    return None


def cleanup_online_docker_storage(
    baseline: DockerInventory | None,
    *,
    cache_gb: int,
    min_free_gb: int,
    artifact: Path | None = None,
    keep_reusable_images: bool = False,
) -> dict[str, Any]:
    """Bound BuildKit and remove only images/volumes created after this run began.

    Base images and anonymous volumes cannot inherit the verifier label. Taking a baseline lets the
    controller reclaim those objects without touching Docker data that belonged to the operator
    before `jsspector online` started. Objects still used by an active worker are left for the next
    GC cycle. A periodic cycle with disk to spare keeps named, reusable images (pulled base images,
    the XSS browser) so later builds do not download them again; disk pressure and the final
    cleanup remove them too.
    """
    removed_candidates = {"images": 0, "volumes": 0, "kept_images": 0, "stale_images": 0}
    failures: list[dict[str, Any]] = []
    with DOCKER_CLEANUP_LOCK:
        if baseline is not None:
            kept: frozenset[str] = frozenset()
            current = capture_docker_inventory()
            if current is None:
                failures.append(
                    {"command": ["docker", "inventory"], "stderr": "inventory failed"}
                )
            else:
                new_images = sorted(current.images - baseline.images)
                new_volumes = sorted(current.volumes - baseline.volumes)
                if keep_reusable_images:
                    kept = reusable_images() & frozenset(new_images)
                    new_images = [image for image in new_images if image not in kept]
                removed_candidates = {
                    "images": len(new_images),
                    "volumes": len(new_volumes),
                    "kept_images": len(kept),
                }
                # No --force: Docker keeps anything an active verification still references.
                for resource, identifiers in (
                    ("image", new_images),
                    ("volume", new_volumes),
                ):
                    for start in range(0, len(identifiers), 100):
                        command = ["docker", resource, "rm", *identifiers[start : start + 100]]
                        failure = _docker_cleanup_command(command)
                        if failure is not None:
                            # A busy object is expected while another lane is active. It remains in
                            # the run delta and will be retried by the next cycle/final cleanup.
                            log(
                                f"DOCKER_GC_DEFERRED resource={resource} "
                                f"count={len(identifiers[start : start + 100])}"
                            )
            stale = stale_session_images(
                baseline.images | kept, min_age_s=STALE_SESSION_IMAGE_S
            )
            removed_candidates["stale_images"] = len(stale)
            for start in range(0, len(stale), 100):
                batch = stale[start : start + 100]
                if _docker_cleanup_command(["docker", "image", "rm", *batch]) is not None:
                    log(f"DOCKER_GC_DEFERRED resource=stale-image count={len(batch)}")
        prune = buildx_prune_command(cache_gb, min_free_gb)
        failure = _docker_cleanup_command(prune)
        if failure is not None:
            failures.append(failure)
    result = {**removed_candidates, "cache_limit_gb": cache_gb, "failures": failures}
    if artifact is not None:
        write_json(artifact, result)
    log(
        f"DOCKER_STORAGE_GC images={removed_candidates['images']} "
        f"kept_images={removed_candidates['kept_images']} "
        f"stale_images={removed_candidates['stale_images']} "
        f"volumes={removed_candidates['volumes']} cache_limit_gb={cache_gb} "
        f"failures={len(failures)}"
    )
    return result


# Free disk this far above the hard floor starts shedding Docker slots, so the pass slows down while
# the storage GC catches up instead of running full until the floor stops it.
DISK_SOFT_MARGIN_GB = 10

# The Docker ownership labels each repository's verifications used in this pass, so the dependency
# and app images they cached can go as soon as nothing will reuse them.
REPOSITORY_DOCKER_LABELS: dict[str, set[str]] = {}
REPOSITORY_DOCKER_LABELS_LOCK = threading.Lock()


def note_repository_docker_label(repository: str, label: str) -> None:
    with REPOSITORY_DOCKER_LABELS_LOCK:
        REPOSITORY_DOCKER_LABELS.setdefault(repository, set()).add(label)


def remove_repository_cache_images(repository: str) -> int:
    """Remove the cached images a finished repository's verifications built.

    Only the same repository's rescue, fix retry or peer-review retry reuses them, and all of
    those have run by the time the repository is finished. Waiting for the periodic GC instead let
    them take tens of gigabytes an hour. Removal is by reference and without --force, so an image
    another verification still runs stays.
    """
    with REPOSITORY_DOCKER_LABELS_LOCK:
        labels = REPOSITORY_DOCKER_LABELS.pop(repository, set())
    references: set[str] = set()
    for label in sorted(labels):
        for row in _docker_lines(
            [
                "image",
                "ls",
                "--filter",
                f"label={VERIFY_RUN_LABEL_KEY}={label}",
                "--format",
                "{{.Repository}}:{{.Tag}}",
            ]
        ):
            if row.startswith("jsspector-verify-cache:"):
                references.add(row)
    if not references:
        return 0
    with DOCKER_CLEANUP_LOCK:
        failure = _docker_cleanup_command(["docker", "image", "rm", *sorted(references)])
    if failure is None:
        log(f"DOCKER_REPOSITORY_CACHE_REMOVED repository={repository} images={len(references)}")
    return len(references) if failure is None else 0


def free_disk_gb(path: Path) -> float:
    """Host filesystem headroom at the run directory."""
    return shutil.disk_usage(path).free / GIB


def reclaim_docker_storage(
    baseline: DockerInventory | None,
    *,
    cache_gb: int,
    min_free_gb: int,
    keep_reusable_images: bool,
    free_before: float,
    free_gb: Callable[[], float],
    cleanup: Callable[..., dict[str, Any]] | None = None,
) -> list[tuple[dict[str, Any], float, float]]:
    """GC cycles as (result, free before, free after). A periodic cycle keeps the reusable images;
    when the disk falls under the minimum anyway (other tenants write while it runs), one more cycle
    removes them too, so the pass stops only if even that is not enough. Without it, a pass with
    nearly 80 GiB of its own reclaimable cache images once stopped at 39.4 GiB free."""
    cleanup = cleanup or cleanup_online_docker_storage
    cycles: list[tuple[dict[str, Any], float, float]] = []
    keep = keep_reusable_images
    while True:
        result = cleanup(
            baseline,
            cache_gb=cache_gb,
            min_free_gb=min_free_gb,
            keep_reusable_images=keep,
        )
        free_after = free_gb()
        cycles.append((result, free_before, free_after))
        if not (keep and min_free_gb and free_after < min_free_gb):
            return cycles
        keep = False
        free_before = free_after


def _owned_docker_resources(run_label: str) -> dict[str, tuple[str, ...]]:
    """Resources carrying this exact verifier ownership label."""
    label = f"label={VERIFY_RUN_LABEL_KEY}={run_label}"
    image_rows = _docker_lines(
        [
            "image",
            "ls",
            "--filter",
            label,
            "--format",
            "{{.ID}} {{.Repository}}:{{.Tag}}",
        ]
    )
    image_tags: dict[str, set[str]] = {}
    for row in image_rows:
        image_id, separator, tag = row.partition(" ")
        if separator:
            image_tags.setdefault(image_id, set()).add(tag)
    disposable_images = tuple(
        sorted(
            image_id
            for image_id, tags in image_tags.items()
            if not any(
                tag.startswith("jsspector-verify-cache:")
                or tag.startswith("jsspector-verify-xss-browser:")
                for tag in tags
            )
        )
    )
    return {
        "containers": _docker_ids(
            ["ps", "-a", "--filter", label, "--format", "{{.Names}}"]
        ),
        "networks": _docker_ids(["network", "ls", "--filter", label, "--quiet"]),
        # Use IDs so a failed teardown cannot hide its image behind <none>:<none>. Dependency and
        # browser-base cache images deliberately survive because rebuilding them would dominate
        # throughput.
        "images": disposable_images,
    }


def cleanup_owned_docker_resources(
    run_label: str, *, artifact: Path
) -> dict[str, Any]:
    """Remove only Docker resources carrying this exact verifier ownership label."""
    with DOCKER_CLEANUP_LOCK:
        resources = _owned_docker_resources(run_label)
        containers = resources["containers"]
        networks = resources["networks"]
        images = resources["images"]
        commands = []
        if containers:
            commands.append(["docker", "rm", "--force", "--volumes", *containers])
        if networks:
            commands.append(["docker", "network", "rm", *networks])
        if images:
            commands.append(["docker", "image", "rm", "--force", *images])
        failures = []
        for command in commands:
            failure = _docker_cleanup_command(command)
            if failure is not None:
                failures.append(failure)
    result = {
        "containers": containers,
        "networks": networks,
        "images": images,
        "failures": failures,
    }
    write_json(artifact, result)
    log(
        f"DOCKER_CLEANUP containers={len(containers)} networks={len(networks)} "
        f"images={len(images)} failures={len(failures)}"
    )
    return result


def verification_run_label(
    run_label: str, repository: str, revision: str, lane: str
) -> str:
    """One valid Docker ownership value per repository verification."""
    digest = hashlib.sha256(
        "\0".join((repository.lower(), revision, lane)).encode()
    ).hexdigest()[:12]
    suffix = f"_{digest}"
    return f"{run_label[: 64 - len(suffix)]}{suffix}"


def cleanup_stale_jsspector_containers(
    run_label: str,
    *,
    min_age_s: int,
    now: datetime | None = None,
) -> tuple[str, ...]:
    """Remove timed-out containers from this run without touching active work.

    A valid verification cannot own a container older than its process deadline. Exact ownership
    labels prevent one concurrent online run from touching another run's resources.
    """
    reference = now or datetime.now(UTC)
    with DOCKER_CLEANUP_LOCK:
        candidates = list(_owned_docker_resources(run_label)["containers"])
        if not candidates:
            return ()
        inspected = subprocess.run(
            ["docker", "container", "inspect", *candidates],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        if inspected.returncode:
            log("DOCKER_STALE_INSPECT_FAILED")
            return ()
        try:
            containers = json.loads(inspected.stdout)
        except json.JSONDecodeError:
            log("DOCKER_STALE_INSPECT_INVALID_JSON")
            return ()
        stale = []
        for container in containers:
            if not isinstance(container, dict):
                continue
            name = str(container.get("Name") or "").lstrip("/")
            created_raw = container.get("Created")
            if name not in candidates or not isinstance(created_raw, str):
                continue
            try:
                created = datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
            except ValueError:
                continue
            if (reference - created).total_seconds() >= min_age_s:
                stale.append(name)
        if not stale:
            return ()
        removed = subprocess.run(
            ["docker", "rm", "--force", "--volumes", *stale],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        if removed.returncode:
            log(f"DOCKER_STALE_CLEANUP_FAILED containers={len(stale)}")
            return ()
        log(f"DOCKER_STALE_CLEANUP containers={len(stale)}")
        return tuple(stale)


def checkout_directory(run_dir: Path, repository: str) -> Path:
    """A collision-resistant, run-owned checkout reused by every research stage."""
    slug = repository.replace("/", "__")
    digest = hashlib.sha256(repository.lower().encode()).hexdigest()[:12]
    return run_dir / "checkouts" / f"{slug}-{digest}"


def remove_checkout(checkout: Path, run_dir: Path) -> None:
    """Remove only a checkout owned by this run."""
    root = (run_dir / "checkouts").resolve()
    resolved = checkout.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as error:
        raise RuntimeError(f"refusing to remove non-run checkout: {checkout}") from error
    shutil.rmtree(resolved, ignore_errors=True)


def clone_repository(
    repository: str,
    *,
    revision: str | None = None,
    args: argparse.Namespace,
    run_dir: Path,
) -> tuple[Path | None, str | None]:
    """Create one shallow checkout for static analysis, proof, and fixing.

    A normal shallow clone is intentional. The old partial clone lazily fetched blobs during
    checkout, and every stage repeated it; all observed research timeouts were stuck there.
    """
    checkout = checkout_directory(run_dir, repository)
    checkout.parent.mkdir(parents=True, exist_ok=True)
    if checkout.exists():
        remove_checkout(checkout, run_dir)
    git = shutil.which("git")
    if git is None:
        return None, "clone-failed"
    slug = repository.replace("/", "__")
    completed = run(
        [
            git,
            "-c",
            "advice.detachedHead=false",
            "clone",
            "--depth",
            "1",
            "--single-branch",
            "--no-tags",
            f"https://github.com/{repository}.git",
            str(checkout),
        ],
        timeout=args.clone_timeout,
        log_path=run_dir / "logs" / f"{slug}.clone.log",
        environment={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        timeout_label=f"clone:{repository}",
    )
    if completed.returncode:
        remove_checkout(checkout, run_dir)
        if completed.returncode == 130 or SHUTDOWN.is_set():
            return None, "cancelled"
        return None, "clone-timeout" if completed.returncode == 124 else "clone-failed"
    if revision is not None:
        if not (
            40 <= len(revision) <= 64
            and all(character in "0123456789abcdef" for character in revision.lower())
        ):
            remove_checkout(checkout, run_dir)
            return None, "invalid-pinned-revision"
        fetched = run(
            [git, "-C", str(checkout), "fetch", "--depth", "1", "--no-tags", "origin", revision],
            timeout=args.clone_timeout,
            log_path=run_dir / "logs" / f"{slug}.clone.log",
            environment={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
            timeout_label=f"fetch-pinned:{repository}",
        )
        if fetched.returncode:
            remove_checkout(checkout, run_dir)
            if fetched.returncode == 130 or SHUTDOWN.is_set():
                return None, "cancelled"
            return None, "clone-timeout" if fetched.returncode == 124 else "clone-failed"
        checked_out = run(
            [git, "-C", str(checkout), "checkout", "--detach", revision],
            timeout=args.clone_timeout,
            log_path=run_dir / "logs" / f"{slug}.clone.log",
            environment={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
            timeout_label=f"checkout-pinned:{repository}",
        )
        if checked_out.returncode:
            remove_checkout(checkout, run_dir)
            return None, "clone-failed"
    return checkout, None


def _usable_contact_email(email: str) -> bool:
    folded = email.casefold()
    local_part = folded.rsplit("@", 1)[0]
    normalized_local_part = re.sub(r"[^a-z0-9]", "", local_part)
    return not (
        folded.endswith("@users.noreply.github.com")
        or folded.endswith("@example.com")
        or folded.endswith("@example.org")
        or folded.endswith("@example.net")
        or folded.endswith("@localhost")
        or ".invalid" in folded
        or "placeholder" in folded
        or normalized_local_part.startswith("noreply")
        or normalized_local_part.startswith("donotreply")
        or normalized_local_part.startswith("youremail")
    )


def _emails_in(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return tuple(
            match.group(1)
            for match in CONTACT_EMAIL_RE.finditer(value)
            if _usable_contact_email(match.group(1))
        )
    if isinstance(value, dict):
        return tuple(email for item in value.values() for email in _emails_in(item))
    if isinstance(value, list):
        return tuple(email for item in value for email in _emails_in(item))
    return ()


def _merge_contact_emails(
    contacts: list[tuple[str, str, str]],
) -> tuple[tuple[str, str, str], ...]:
    """Deduplicate contacts, retain provenance and let an explicit security source win."""
    merged: dict[str, tuple[str, list[str], str]] = {}
    for email, source, confidence in contacts:
        key = email.casefold()
        existing = merged.get(key)
        if existing is None:
            merged[key] = (email, [source], confidence)
            continue
        display, sources, old_confidence = existing
        if source not in sources:
            sources.append(source)
        merged[key] = (
            display,
            sources,
            "security" if "security" in {old_confidence, confidence} else "general",
        )
    ranked = sorted(
        merged.values(),
        key=lambda item: (item[2] != "security", item[0].casefold()),
    )
    return tuple(
        (email, ", ".join(sources)[:80], confidence)
        for email, sources, confidence in ranked[:20]
    )


def _stored_contact_emails(value: Any) -> tuple[tuple[str, str, str], ...]:
    if not isinstance(value, list):
        return ()
    contacts: list[tuple[str, str, str]] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        email = item.get("email")
        source = item.get("source")
        confidence = item.get("confidence")
        if (
            isinstance(email, str)
            and _emails_in(email) == (email,)
            and isinstance(source, str)
            and source
            and confidence in {"security", "general"}
        ):
            contacts.append((email, source[:80], confidence))
    return _merge_contact_emails(contacts)


def _merge_contact_socials(
    contacts: list[tuple[str, str, str]],
) -> tuple[tuple[str, str, str], ...]:
    """Keep explicit, canonical social contacts with bounded provenance."""
    merged: dict[tuple[str, str], tuple[str, str, str]] = {}
    for provider, url, source in contacts:
        provider = provider.casefold().strip()
        normalized = github.public_linkedin_url(url) if provider == "linkedin" else None
        if normalized is None or not isinstance(source, str) or not source:
            continue
        key = (provider, normalized.casefold())
        merged.setdefault(key, (provider, normalized, source[:80]))
    return tuple(merged[key] for key in sorted(merged)[:4])


def _stored_contact_socials(value: Any) -> tuple[tuple[str, str, str], ...]:
    if not isinstance(value, list):
        return ()
    contacts: list[tuple[str, str, str]] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        provider = item.get("provider")
        url = item.get("url")
        source = item.get("source")
        if isinstance(provider, str) and isinstance(url, str) and isinstance(source, str):
            contacts.append((provider, url, source))
    return _merge_contact_socials(contacts)


def contact_skip_reason(
    security_advisories: str,
    contact_emails: tuple[tuple[str, str, str], ...],
    contact_socials: tuple[tuple[str, str, str], ...] = (),
    *,
    metadata_complete: bool,
) -> str | None:
    if security_advisories == "enabled" or contact_emails or contact_socials:
        return None
    if security_advisories == "unknown" or not metadata_complete:
        return "contactability-unknown"
    return "no-contact-channel"


def _package_matches_repository(package: dict[str, Any], repository: str) -> bool:
    declared = package.get("repository")
    if isinstance(declared, dict):
        declared = declared.get("url")
    if not isinstance(declared, str):
        return False
    normalized = declared.casefold().replace("git+", "").rstrip("/")
    if normalized.endswith(".git"):
        normalized = normalized[:-4]
    return normalized.endswith(f"github.com/{repository.casefold()}")


VENDORED_CONTACT_DIRECTORIES = frozenset(
    {
        "node_modules",
        "bower_components",
        "jspm_packages",
        ".yarn",
        "vendor",
        "vendors",
        "third_party",
        "third-party",
        "deps",
        "dist",
        "build",
        "out",
        ".next",
    }
)


def _is_vendored_contact_path(path: Path) -> bool:
    """Reject dependency/build metadata that identifies someone other than the repository owner."""
    return any(part.casefold() in VENDORED_CONTACT_DIRECTORIES for part in path.parts[:-1])


def contact_emails_from_checkout(
    checkout: Path, repository: str
) -> tuple[tuple[str, str, str], ...]:
    """Extract declared repository contacts from tracked, bounded text metadata only."""
    try:
        listed = subprocess.run(
            ["git", "-C", str(checkout), "ls-files", "-z"],
            cwd=ROOT,
            capture_output=True,
            check=False,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ()
    if listed.returncode:
        return ()
    raw_listing = listed.stdout or b""
    if isinstance(raw_listing, str):
        raw_listing = raw_listing.encode("utf-8", errors="surrogateescape")
    paths = [
        Path(raw.decode("utf-8", errors="surrogateescape"))
        for raw in raw_listing.split(b"\0")
        if raw
    ]
    paths = [path for path in paths if not _is_vendored_contact_path(path)]
    contacts: list[tuple[str, str, str]] = []

    security_paths = sorted(
        (
            path
            for path in paths
            if path.name.casefold() in {"security.md", "security.txt"}
        ),
        key=lambda path: (
            path.name.casefold() != "security.txt",
            len(path.parts),
            str(path).casefold(),
        ),
    )
    for relative in security_paths[:20]:
        path = checkout / relative
        try:
            if path.stat().st_size > 256 * 1024:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for email in _emails_in(text):
            contacts.append((email, str(relative), "security"))

    package_paths = sorted(
        (path for path in paths if path.name == "package.json" and len(path.parts) <= 4),
        key=lambda path: (len(path.parts), str(path).casefold()),
    )
    for relative in package_paths[:50]:
        try:
            package = json.loads((checkout / relative).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(package, dict):
            continue
        if len(relative.parts) > 1 and not _package_matches_repository(package, repository):
            continue
        bugs = package.get("bugs")
        if isinstance(bugs, dict):
            for email in _emails_in(bugs.get("email")):
                contacts.append((email, f"{relative}: bugs.email", "security"))
        for field in ("maintainers", "author", "contributors"):
            for email in _emails_in(package.get(field)):
                contacts.append((email, f"{relative}: {field}", "general"))

    explicit_names = {"contact", "contact.md", "maintainers", "maintainers.md", "authors"}
    for relative in sorted(paths, key=lambda path: (len(path.parts), str(path).casefold())):
        if len(relative.parts) > 3 or relative.name.casefold() not in explicit_names:
            continue
        try:
            path = checkout / relative
            if path.stat().st_size > 128 * 1024:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for email in _emails_in(text):
            contacts.append((email, str(relative), "general"))

    documentation_paths = sorted(
        (
            path
            for path in paths
            # Nested READMEs commonly belong to embedded frameworks, examples, or
            # generated applications. Their contact sections identify that
            # component's maintainers, not necessarily the repository owner. Root
            # documentation is the only unambiguous repository-level source; nested
            # projects can still declare an explicit CONTACT/MAINTAINERS file or
            # matching package metadata.
            if len(path.parts) == 1
            and (
                path.name.casefold().startswith("readme")
                or path.name.casefold().startswith("contributing")
            )
        ),
        key=lambda path: (len(path.parts), str(path).casefold()),
    )
    security_words = ("security", "vulnerability", "vulnerabilities", "disclosure")
    general_words = ("contact", "maintainer", "maintainers", "email")
    for relative in documentation_paths[:10]:
        try:
            path = checkout / relative
            if path.stat().st_size > 256 * 1024:
                continue
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        heading = ""
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("#"):
                heading = stripped.lstrip("#").strip()
            emails = _emails_in(line)
            if not emails:
                continue
            context = f"{heading} {line}".casefold()
            if any(word in context for word in security_words):
                confidence = "security"
            elif any(word in context for word in general_words):
                confidence = "general"
            else:
                continue
            source = f"{relative}: {heading or 'contact line'}"
            contacts.extend((email, source, confidence) for email in emails)
    return _merge_contact_emails(contacts)


def contact_emails_from_owner_profile(content: str) -> tuple[tuple[str, str, str], ...]:
    """Extract explicitly presented contacts from a GitHub profile README."""
    contacts: list[tuple[str, str, str]] = []
    heading = ""
    contact_words = (
        "connect",
        "contact",
        "email",
        "maintainer",
        "maintainers",
        "reach",
        "security",
    )
    security_words = ("security", "vulnerability", "vulnerabilities", "disclosure")
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            heading = stripped.lstrip("#").strip()
        emails = _emails_in(line)
        if not emails:
            continue
        context = f"{heading} {line}".casefold()
        if not any(word in context for word in contact_words):
            continue
        confidence = (
            "security" if any(word in context for word in security_words) else "general"
        )
        contacts.extend(
            (email, "GitHub owner profile README", confidence) for email in emails
        )
    return _merge_contact_emails(contacts)


# What verifying each vulnerability class has yielded: [driven, verified]. Within a severity,
# candidates of the classes that verify more often go first, so a repository's budget and its
# until-first stop reach them before the classes that seldom reproduce. Persisted in the state.
CLASS_YIELD: dict[str, list[int]] = {}
CLASS_YIELD_LOCK = threading.Lock()
# One verified in ten driven: a class not driven yet ranks above every class seen to reproduce less,
# so it still gets tried, and drops to its observed rate as evidence accumulates.
CLASS_YIELD_PRIOR = (1, 10)
# Past runs read to seed the yield the first time a state has none.
CLASS_YIELD_SEED_RUNS = 20


def finding_class(finding: Mapping[str, Any]) -> str:
    value = finding.get("class") or finding.get("ruleId") or ""
    return value if isinstance(value, str) else ""


def record_class_outcomes(report: Mapping[str, Any]) -> None:
    """Count each driven finding of a verification report towards its class's yield. A skipped
    finding was not driven and counts for nothing."""

    findings = report.get("findings")
    with CLASS_YIELD_LOCK:
        for finding in findings if isinstance(findings, list) else ():
            if not isinstance(finding, dict):
                continue
            exploitation = finding.get("exploitation")
            outcome = exploitation.get("outcome") if isinstance(exploitation, dict) else None
            name = finding_class(finding)
            if not name or outcome not in {"verified", "not-reproduced"}:
                continue
            counts = CLASS_YIELD.setdefault(name, [0, 0])
            counts[0] += 1
            counts[1] += outcome == "verified"


def class_yield(name: str) -> float:
    verified_prior, driven_prior = CLASS_YIELD_PRIOR
    with CLASS_YIELD_LOCK:
        driven, verified = CLASS_YIELD.get(name, (0, 0))
    return (verified + verified_prior) / (driven + driven_prior)


def load_class_yield(state: dict[str, Any], runs_root: Path, current: Path) -> None:
    """Take the class yield from the state, or, the first time, from recent runs' reports."""

    stored = state.get("class_yield")
    with CLASS_YIELD_LOCK:
        CLASS_YIELD.clear()
        if isinstance(stored, dict):
            for name, counts in stored.items():
                if (
                    isinstance(name, str)
                    and isinstance(counts, list)
                    and len(counts) == 2
                    and all(isinstance(count, int) and count >= 0 for count in counts)
                ):
                    CLASS_YIELD[name] = list(counts)
    if isinstance(stored, dict):
        return
    runs = sorted(
        (path for path in runs_root.glob("*/reports") if path.parent != current),
        reverse=True,
    )[:CLASS_YIELD_SEED_RUNS]
    for reports in runs:
        for path in sorted(reports.glob("*.verified.json")):
            try:
                report = read_json(path)
            except (OSError, ValueError):
                continue
            if isinstance(report, dict):
                record_class_outcomes(report)
    store_class_yield(state)


def store_class_yield(state: dict[str, Any]) -> None:
    with CLASS_YIELD_LOCK:
        state["class_yield"] = {name: list(counts) for name, counts in sorted(CLASS_YIELD.items())}


def static_repository(
    candidate: discover.Candidate,
    *,
    args: argparse.Namespace,
    scanner: Path,
    run_dir: Path,
    contact_pool: github.TokenPool | None = None,
) -> StaticResult:
    """Find high-signal candidates without invoking Docker or Claude."""
    started = time.monotonic()
    repository = candidate.repo
    security_advisories = candidate.security_advisories
    security_policy_url = candidate.security_policy_url
    slug = repository.replace("/", "__")
    static_path = run_dir / "reports" / f"{slug}.static.json"
    static_path.parent.mkdir(parents=True, exist_ok=True)

    checkout, clone_failure = clone_repository(
        repository,
        revision=candidate.revision,
        args=args,
        run_dir=run_dir,
    )
    if clone_failure is not None:
        if clone_failure == "cancelled":
            return StaticResult(
                repository=repository,
                security_advisories=security_advisories,
                security_policy_url=security_policy_url,
                cancelled=True,
                elapsed_s=round(time.monotonic() - started, 1),
            )
        log(f"CLONE_FAILED {repository} reason={clone_failure}")
        return StaticResult(
            repository=repository,
            security_advisories=security_advisories,
            security_policy_url=security_policy_url,
            failed=True,
            failure_reason=clone_failure,
            elapsed_s=round(time.monotonic() - started, 1),
        )
    assert checkout is not None
    resolved = subprocess.run(
        ["git", "-C", str(checkout), "rev-parse", "HEAD"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )
    checkout_revision = resolved.stdout.strip() if resolved.returncode == 0 else ""
    if not checkout_revision:
        remove_checkout(checkout, run_dir)
        return StaticResult(
            repository=repository,
            security_advisories=security_advisories,
            security_policy_url=security_policy_url,
            failed=True,
            failure_reason="missing-revision",
            elapsed_s=round(time.monotonic() - started, 1),
        )

    contact_emails = _merge_contact_emails(
        [*candidate.contact_emails, *contact_emails_from_checkout(checkout, repository)]
    )
    contact_socials = _merge_contact_socials(list(candidate.contact_socials))

    result = run(
        [
            str(scanner),
            "scan",
            str(checkout),
            "--format",
            "json",
            "--output",
            str(static_path),
            "--min-severity",
            "medium",
            "--allow-incomplete",
            "--no-config",
            "--no-inline-ignores",
            "--threads",
            str(args.scan_threads),
        ],
        timeout=args.static_timeout,
        log_path=run_dir / "logs" / f"{slug}.static.log",
        timeout_label=f"static:{repository}",
    )
    if result.returncode:
        remove_checkout(checkout, run_dir)
        if result.returncode == 130 or SHUTDOWN.is_set():
            return StaticResult(
                repository=repository,
                security_advisories=security_advisories,
                security_policy_url=security_policy_url,
                cancelled=True,
                elapsed_s=round(time.monotonic() - started, 1),
            )
        log(f"STATIC_FAILED {repository} exit={result.returncode}")
        reason = "static-timeout" if result.returncode == 124 else "static-failed"
        return StaticResult(
            repository=repository,
            revision=checkout_revision,
            security_advisories=security_advisories,
            security_policy_url=security_policy_url,
            contact_emails=contact_emails,
            contact_socials=contact_socials,
            failed=True,
            failure_reason=reason,
            elapsed_s=round(time.monotonic() - started, 1),
        )

    static = read_json(static_path)
    revision = (static.get("git") or {}).get("revision")
    if revision != checkout_revision:
        log(
            f"REVISION_MISMATCH {repository} checkout={checkout_revision} report={revision}"
        )
        remove_checkout(checkout, run_dir)
        return StaticResult(
            repository=repository,
            revision=checkout_revision,
            security_advisories=security_advisories,
            security_policy_url=security_policy_url,
            failed=True,
            failure_reason="revision-mismatch",
            elapsed_s=round(time.monotonic() - started, 1),
        )
    if candidate.revision is not None and revision != candidate.revision:
        log(
            f"REVISION_MISMATCH {repository} expected={candidate.revision} actual={revision}"
        )
        remove_checkout(checkout, run_dir)
        return StaticResult(
            repository=repository,
            security_advisories=security_advisories,
            security_policy_url=security_policy_url,
            failed=True,
            failure_reason="revision-mismatch",
            elapsed_s=round(time.monotonic() - started, 1),
        )
    candidates = [
        finding
        for finding in static.get("findings", [])
        if isinstance(finding, dict)
        and finding.get("severity") in SEVERITY_ORDER
        and isinstance(finding.get("fingerprint"), str)
    ]
    candidates.sort(
        key=lambda finding: (
            not drivable(finding),
            SEVERITY_ORDER[finding["severity"]],
            -class_yield(finding_class(finding)),
            finding["fingerprint"],
        )
    )
    if not candidates:
        log(f"NO_HIGH_FINDINGS {repository}")
        remove_checkout(checkout, run_dir)
        return StaticResult(
            repository=repository,
            revision=revision,
            security_advisories=security_advisories,
            security_policy_url=security_policy_url,
            report=static,
            elapsed_s=round(time.monotonic() - started, 1),
        )
    if not isinstance(revision, str) or not revision:
        log(f"NO_REVISION {repository}; refusing an unpinned verification")
        remove_checkout(checkout, run_dir)
        return StaticResult(
            repository=repository,
            security_advisories=security_advisories,
            security_policy_url=security_policy_url,
            failed=True,
            failure_reason="missing-revision",
            elapsed_s=round(time.monotonic() - started, 1),
        )

    # The owner and policy lookups cost GitHub API calls, the scan does not (p90 2 s): asked only
    # for repositories with candidates, one token's hourly budget no longer stalls discovery. Before
    # this order, three in four repositories were looked up and then skipped for having no channel,
    # and the pass sat idle for most of each hour waiting for the budget to reset.
    # One GraphQL call answers what five to seven REST calls did. When every token's budget is
    # spent for a while, a repository whose checkout already names a channel passes the gate
    # without the remote lookup, and any other is deferred with its contactability unknown (it is
    # rechecked on the next pass), rather than holding a static worker until the budget resets.
    contacts = (
        contact_pool.owner_contacts(repository)
        if contact_pool is not None and hasattr(contact_pool, "owner_contacts")
        else None
    )
    if not isinstance(contacts, dict):
        contacts = None
    budget_spent = (
        contact_pool is not None
        and contacts is None
        and getattr(contact_pool, "graphql_available", lambda: True)() is False
    )
    if budget_spent and not (contact_emails or contact_socials):
        remove_checkout(checkout, run_dir)
        log(f"CONTACT_DEFERRED {repository} reason=github-budget")
        return StaticResult(
            repository=repository,
            revision=checkout_revision,
            security_advisories=security_advisories,
            security_policy_url=security_policy_url,
            contact_emails=contact_emails,
            contact_socials=contact_socials,
            skip_reason="contactability-unknown",
            elapsed_s=round(time.monotonic() - started, 1),
        )
    if contact_pool is not None and not budget_spent:
        if contacts is not None:
            policy_url, policy_content, policy_complete = contacts["policy"]
        else:
            policy_url, policy_content, policy_complete = contact_pool.security_policy(
                repository
            )
        if policy_url is not None:
            security_policy_url = policy_url
        remote_contacts = list(contact_emails)
        if policy_content:
            remote_contacts.extend(
                (email, "effective SECURITY.md", "security")
                for email in _emails_in(policy_content)
            )
        public_email, owner_complete = (
            contacts["email"]
            if contacts is not None
            else contact_pool.public_owner_email(repository)
        )
        if public_email:
            remote_contacts.append((public_email, "GitHub owner/org public email", "general"))
        owner_socials, socials_complete = (
            contacts["socials"]
            if contacts is not None
            else contact_pool.public_owner_social_accounts(repository)
        )
        contact_socials = _merge_contact_socials(
            [
                *contact_socials,
                *(
                    (provider, url, "GitHub owner social account")
                    for provider, url in owner_socials
                ),
            ]
        )
        profile_lookup = (
            contacts["profile"]
            if contacts is not None
            else contact_pool.owner_profile_readme(repository)
        )
        if isinstance(profile_lookup, tuple) and len(profile_lookup) == 3:
            _profile_url, profile_content, profile_complete = profile_lookup
            if isinstance(profile_content, str):
                remote_contacts.extend(contact_emails_from_owner_profile(profile_content))
            owner_complete = owner_complete and bool(profile_complete)
        owner_complete = owner_complete and bool(socials_complete)
        contact_emails = _merge_contact_emails(remote_contacts)
        if security_advisories == "unknown":
            pvr = contact_pool.has_pvr(repository)
            security_advisories = (
                "enabled" if pvr is True else "disabled" if pvr is False else "unknown"
            )
        reason = contact_skip_reason(
            security_advisories,
            contact_emails,
            contact_socials,
            metadata_complete=policy_complete and owner_complete,
        )
        if reason is not None:
            remove_checkout(checkout, run_dir)
            log(f"CONTACT_SKIPPED {repository} reason={reason}")
            return StaticResult(
                repository=repository,
                revision=checkout_revision,
                security_advisories=security_advisories,
                security_policy_url=security_policy_url,
                contact_emails=contact_emails,
                contact_socials=contact_socials,
                skip_reason=reason,
                elapsed_s=round(time.monotonic() - started, 1),
            )

    log(f"STATIC_CANDIDATES {repository}@{revision} count={len(candidates)}")
    return StaticResult(
        repository=repository,
        revision=revision,
        security_advisories=security_advisories,
        security_policy_url=security_policy_url,
        contact_emails=contact_emails,
        contact_socials=contact_socials,
        report=static,
        candidates=tuple(candidates),
        checkout=checkout,
        elapsed_s=round(time.monotonic() - started, 1),
    )


def _candidate_summary(finding: dict[str, Any]) -> dict[str, Any]:
    """Bounded evidence sent to Claude for ordering, never for a verdict."""
    return {
        key: finding.get(key)
        for key in (
            "fingerprint",
            "severity",
            "title",
            "description",
            "file",
            "line",
            "source",
            "sink",
            "route",
        )
        if finding.get(key) is not None
    }


def _candidate_source_context(
    finding: dict[str, Any], checkout: Path | None, *, radius: int = 35
) -> str | None:
    """Return a bounded, line-numbered excerpt for request-shape planning."""

    if checkout is None:
        return None
    file = finding.get("file")
    line = finding.get("line")
    if not isinstance(line, int):
        sink = finding.get("sink")
        if isinstance(sink, dict):
            line = sink.get("line")
    if not isinstance(file, str) or not file or not isinstance(line, int):
        return None
    path = (checkout / file).resolve()
    try:
        path.relative_to(checkout.resolve())
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, ValueError):
        return None
    start = max(0, line - radius - 1)
    end = min(len(lines), line + radius)
    excerpt = "\n".join(f"{index + 1}: {lines[index]}" for index in range(start, end))
    return excerpt[:16_000]


def _validated_exploit_hints(
    payload: Any, candidates: list[dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """Reduce untrusted model advice to the verifier's narrow request-shape schema."""

    if not isinstance(payload, dict) or not isinstance(payload.get("plans"), list):
        return {}
    allowed = {item["fingerprint"] for item in candidates}
    hints: dict[str, dict[str, Any]] = {}
    for proposed in payload["plans"][: len(candidates)]:
        if not isinstance(proposed, dict):
            continue
        fingerprint = proposed.get("fingerprint")
        if fingerprint not in allowed or fingerprint in hints:
            continue
        hint: dict[str, Any] = {}
        method = proposed.get("method")
        if isinstance(method, str) and method.upper() in {
            "GET",
            "POST",
            "PUT",
            "PATCH",
            "DELETE",
            "ANY",
            "USE",
        }:
            hint["method"] = method.upper()
        path = proposed.get("path")
        if isinstance(path, str) and path.startswith("/") and len(path) <= 512:
            hint["path"] = path
        entry = proposed.get("entry")
        if isinstance(entry, dict) and entry.get("kind") in {
            "query",
            "body",
            "path",
            "header",
            "url",
        }:
            clean_entry: dict[str, Any] = {"kind": entry["kind"]}
            name = entry.get("name")
            if isinstance(name, str) and 0 < len(name) <= 128:
                clean_entry["name"] = name
            elif entry["kind"] not in {"body", "url"}:
                continue
            hint["entry"] = clean_entry
        siblings = proposed.get("siblings")
        if isinstance(siblings, dict):
            hint["siblings"] = {
                str(name): str(value)
                for name, value in list(siblings.items())[:16]
                if isinstance(name, str)
                and 0 < len(name) <= 128
                and isinstance(value, (str, int, float, bool))
                and len(str(value)) <= 256
            }
        if hint:
            hints[fingerprint] = hint
    return hints


def _first_json(value: str) -> Any:
    """Decode the first JSON value while tolerating CLI notices or model epilogues."""
    decoder = json.JSONDecoder()
    stripped = value.strip()
    try:
        decoded, _end = decoder.raw_decode(stripped)
        return decoded
    except json.JSONDecodeError as initial_error:
        for index, character in enumerate(stripped):
            if character not in "[{":
                continue
            try:
                decoded, _end = decoder.raw_decode(stripped, index)
                return decoded
            except json.JSONDecodeError:
                continue
        raise initial_error


def _decode_claude(stdout: str) -> Any:
    envelope = _first_json(stdout)
    payload = envelope.get("result", envelope) if isinstance(envelope, dict) else envelope
    if isinstance(payload, str):
        value = payload.strip()
        if value.startswith("```json") and value.endswith("```"):
            value = value[7:-3].strip()
        payload = _first_json(value)
    return payload


def claude_environment() -> dict[str, str]:
    """Prefer the operator's authenticated Claude account over injected API billing."""
    environment = os.environ.copy()
    environment.pop("ANTHROPIC_API_KEY", None)
    environment.pop("ANTHROPIC_AUTH_TOKEN", None)
    return environment


def claude_rank(
    result: StaticResult,
    *,
    args: argparse.Namespace,
    run_dir: Path,
    model: str | None = None,
    phase: str = "sonnet",
    prior: ResearchResult | None = None,
) -> tuple[dict[str, Any], ...]:
    """Use Sonnet to prioritize findings and suggest bounded alternative request shapes."""
    candidates = list(result.candidates[: args.ai_candidates])
    if not candidates or args.ai_attempts < 1:
        return tuple(candidates[: args.max_candidates])
    summaries = []
    for item in candidates:
        summary = _candidate_summary(item)
        context = _candidate_source_context(item, result.checkout)
        if context:
            summary["source_context"] = context
        summaries.append(summary)
    guidance = exploit_recipe_guidance(candidates)
    prompt = {
        "repository": result.repository,
        "revision": result.revision,
        "task": (
            "Rank these static JavaScript taint findings by likelihood that an anonymous "
            "or low-privilege attacker can reproduce meaningful impact against a locally "
            "started disposable copy. For each finding, you may also propose one alternative "
            "HTTP request shape using only method, route path, attacker-controlled entry "
            "(kind query/body/path/header/url plus an optional name), and required scalar "
            "siblings. The verifier always tries its deterministic plan first and treats your "
            "shape only as an untrusted fallback under the same sink marker and negative "
            "controls. Never provide shell commands, payloads, credentials, an oracle, or a "
            "security verdict. Return JSON only as {\"fingerprints\":[\"...\"],"
            "\"plans\":[{\"fingerprint\":\"...\",\"method\":\"GET\","
            "\"path\":\"/route\",\"entry\":{\"kind\":\"query\","
            "\"name\":\"url\"},\"siblings\":{\"mode\":\"raw\"}}]}."
        ),
        "candidates": summaries,
    }
    if guidance:
        prompt["verified_request_shape_recipes"] = guidance
    if prior is not None:
        prompt["prior_attempt"] = {
            "positive_evidence": prior.positive_evidence,
            "failure_reason": prior.failure_reason,
            "driven": prior.driven,
            "skip_reason": prior.skip_reason,
            "phases": prior.phases,
        }
        prompt["task"] = (
            "This is a rescue plan after the deterministic and Sonnet-shaped attempts produced "
            "positive runtime evidence but no verified impact. Re-rank the findings and propose "
            "one materially different, bounded HTTP request shape for the most promising near "
            "miss. Use only method, route path, entry kind/name and scalar siblings. The engine "
            "will generate payloads and require its own sink marker, CIA oracle and negative "
            "controls. Never claim verification. Return the same JSON shape requested below: "
            "{\"fingerprints\":[\"...\"],\"plans\":[{\"fingerprint\":\"...\","
            "\"method\":\"GET\",\"path\":\"/route\",\"entry\":{"
            "\"kind\":\"query\",\"name\":\"url\"},\"siblings\":{}}]}."
        )
    command = [
        "claude",
        "-p",
        "--model",
        model or args.ai_model,
        "--output-format",
        "json",
        "--tools",
        "",
        "--allowedTools",
        "",
        "--permission-mode",
        "dontAsk",
        "--setting-sources",
        "",
        "--strict-mcp-config",
        "--disable-slash-commands",
        "--no-session-persistence",
    ]
    log(
        f"CLAUDE_PLAN phase={phase} model={model or args.ai_model} "
        f"{result.repository} candidates={len(candidates)}"
    )
    try:
        while True:
            if not CLAUDE_USAGE_GATE.wait(SHUTDOWN):
                raise RuntimeError("online run interrupted")
            completed = run(
                command,
                input_text=json.dumps(prompt),
                capture=True,
                timeout=args.ai_timeout,
                environment=claude_environment(),
            )
            if not completed.returncode:
                break
            limited = usage_limit_message(completed.stdout, completed.stderr)
            if not limited:
                if completed.returncode == 124:
                    raise RuntimeError(f"Claude did not answer within {args.ai_timeout}s")
                raise RuntimeError(
                    completed.stderr.strip() or "Claude exited unsuccessfully"
                )
            deadline, changed = CLAUDE_USAGE_GATE.pause(limited)
            if changed:
                log(f"CLAUDE_PAUSED until={deadline.isoformat(timespec='minutes')}")
                emit_event(
                    "ai_paused",
                    repository=result.repository,
                    message=f"Claude capacity resumes at {deadline.isoformat(timespec='minutes')}",
                )
        payload = _decode_claude(completed.stdout)
        fingerprints = payload.get("fingerprints") if isinstance(payload, dict) else None
        if not isinstance(fingerprints, list):
            raise ValueError("Claude returned no fingerprint list")
        by_fingerprint = {item["fingerprint"]: item for item in candidates}
        ordered = []
        seen = set()
        for fingerprint in fingerprints:
            if fingerprint in by_fingerprint and fingerprint not in seen:
                ordered.append(by_fingerprint[fingerprint])
                seen.add(fingerprint)
        ordered.extend(
            item for item in candidates if item["fingerprint"] not in seen
        )
        hints = _validated_exploit_hints(payload, candidates)
        suffix = "" if phase == "sonnet" else f".{phase}"
        artifact = (
            run_dir
            / "claude"
            / f"{result.repository.replace('/', '__')}{suffix}.json"
        )
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "ranking": [item["fingerprint"] for item in ordered],
                    "findings": hints,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        return tuple(ordered[: args.max_candidates])
    except (
        OSError,
        subprocess.TimeoutExpired,
        RuntimeError,
        ValueError,
        json.JSONDecodeError,
    ) as error:
        log(
            f"CLAUDE_PLAN_FAILED phase={phase} {result.repository}: "
            f"{error}; deterministic fallback"
        )
        return tuple(candidates[: args.max_candidates])


def exploit_recipe_guidance(
    candidates: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Load bounded anonymous request-shape and proof-family knowledge for the model planner.

    The public corpus deliberately contains no repositories, routes, payloads, values, responses,
    credentials or canaries. Invalid/unpublished bytes are ignored here; Rust independently gates
    the executable deterministic subset.
    """
    configured = os.environ.get("JSSPECTOR_EXPLOIT_RECIPES")
    if not configured:
        return []
    root = Path(configured) / "recipes"
    wanted: set[tuple[str, str, str]] = set()
    for candidate in candidates:
        sink = candidate.get("sink")
        source = candidate.get("source")
        wanted.add(
            (
                str(candidate.get("class") or ""),
                str(sink.get("api") if isinstance(sink, dict) else ""),
                str(source.get("kind") if isinstance(source, dict) else ""),
            )
        )
    guidance: list[dict[str, Any]] = []
    for path in sorted(root.glob("*/*.json"))[:5000]:
        try:
            if path.stat().st_size > 1_048_576:
                continue
            recipe = read_json(path)
        except (OSError, ValueError, json.JSONDecodeError):
            continue
        if not isinstance(recipe, dict) or recipe.get("schema_version") != 1:
            continue
        key = (
            str(recipe.get("class") or ""),
            str(recipe.get("sink") or ""),
            str(recipe.get("source_kind") or ""),
        )
        if not any(
            key[0] == item[0]
            and key[2] == item[2]
            and (not key[1] or key[1] == item[1] or key[1].split(".")[-1] == item[1].split(".")[-1])
            for item in wanted
        ):
            continue
        public = {
            name: recipe[name]
            for name in (
                "id",
                "class",
                "sink",
                "source_kind",
                "method",
                "entry",
                "route_guidance",
                "sibling_names",
                "oracle_profile",
                "deterministic",
                "proven",
            )
            if name in recipe
        }
        guidance.append(public)
    guidance.sort(
        key=lambda item: (
            not bool(item.get("deterministic")),
            -int(item.get("proven") or 0),
            str(item.get("id") or ""),
        )
    )
    return guidance[:12]


def fix_learning_flag() -> str:
    """Publish anonymous recipes when a source checkout can evolve itself."""
    return (
        "--publish-fixes"
        if os.environ.get("JSSPECTOR_PUBLISH_FIXES")
        else "--learn-fixes"
    )


def reviewable_stages_by_fingerprint(
    paths: tuple[Path, ...], *, kind: str
) -> tuple[dict[str, Path], dict[str, str]]:
    """Index private review stages and identify those that cannot be publicly promoted.

    The scanner deliberately retains schema-v1 guidance for private analysis when a proven change
    has no allowlisted compiled operator.  That evidence is useful to ``jsspector evolve``, but it
    cannot cross the public recipe boundary.  Keep it in the private peer-review bundle so an
    approved real finding can become a targeted scanner-evolution candidate, while marking it held
    before any public corpus mutation.
    """

    indexed: dict[str, Path] = {}
    held: dict[str, str] = {}
    seen: set[str] = set()
    for path in paths:
        try:
            staged = read_json(path)
        except RuntimeError:
            continue
        if not isinstance(staged, dict) or staged.get("schema_version") != 1:
            continue
        fingerprint = staged.get("source_fingerprint")
        recipe = staged.get("recipe")
        if (
            not isinstance(fingerprint, str)
            or not fingerprint
            or not isinstance(recipe, dict)
        ):
            continue
        if fingerprint in seen:
            # Ambiguous stages are deliberately not offered for promotion.  The verified fix can
            # still be reviewed and published without evolving the shared corpus.
            indexed.pop(fingerprint, None)
            held[fingerprint] = "ambiguous-stages"
            continue
        seen.add(fingerprint)
        if recipe.get("kind") != kind:
            held[fingerprint] = "recipe-kind-mismatch"
            continue
        indexed[fingerprint] = path
        if recipe.get("schema_version") != recipe_governance.SCHEMA_VERSION:
            held[fingerprint] = "requires-compiled-operator"
            continue
        if recipe_governance.validate_recipe(recipe):
            held[fingerprint] = "invalid-governance-schema"
            continue
    return indexed, held


def write_governance_review(
    directory: Path,
    *,
    stage: dict[str, Any],
    verdict: peer_review.PeerReviewVerdict,
    kind: str,
) -> Path:
    """Bind the trusted peer-review decision to public recipe semantics for later holdouts.

    The original verdict remains bound to the exact private stage.  This derived receipt contains
    no repository identity or evidence: it binds the same observed reviewer to the anonymous
    content-derived recipe SHA consumed by ``recipe_governance``.
    """

    recipe = stage.get("recipe")
    if not isinstance(recipe, dict) or recipe.get("kind") != kind:
        raise ValueError(f"{kind} stage contains no matching schema-v2 recipe")
    errors = recipe_governance.validate_recipe(recipe)
    if errors:
        raise ValueError(f"invalid anonymous {kind} recipe stage: {errors}")
    reviewer = verdict.raw.get("reviewer")
    if not isinstance(reviewer, dict):
        raise ValueError("peer-review verdict has no controller-bound reviewer")
    if kind == "fix":
        proof_gates = (
            verdict.decision == "publish_fixed"
            and verdict.fix_status == "verified"
            and verdict.exploit_blocked
            and verdict.legitimate_behavior_preserved
            and verdict.recipe_anonymous
            and verdict.recipe_safe_to_publish
        )
    else:
        proof_gates = (
            verdict.publishable
            and verdict.exploit_reproduced
            and verdict.sink_observed
            and verdict.exploit_recipe_anonymous
            and verdict.exploit_recipe_safe_to_publish
        )
    if not proof_gates:
        raise ValueError(f"peer review did not approve {kind} recipe proof gates")
    receipt = {
        "schema_version": 1,
        "policy": "jsspector-recipe-governance",
        "approved": True,
        "recipe_sha256": recipe_governance.canonical_sha256(recipe),
        "reviewer": {
            "model": reviewer.get("model"),
            "reasoning_effort": reviewer.get("reasoning_effort"),
            "duration_ms": reviewer.get("duration_ms"),
        },
        "checks": {
            "privacy": True,
            "abstraction": True,
            "applicability": True,
            "proof_gates": True,
        },
    }
    review_errors = recipe_governance.peer_review_errors(
        receipt, receipt["recipe_sha256"]
    )
    if review_errors:
        raise ValueError(f"invalid derived governance review: {review_errors}")
    path = directory / kind / f"{recipe['id']}.json"
    write_json(path, receipt)
    path.chmod(0o600)
    return path


def file_sha256(path: Path) -> str:
    """Hash the exact bytes bound by the Rust promotion command."""

    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_repository(
    static: StaticResult,
    *,
    candidates: tuple[dict[str, Any], ...],
    args: argparse.Namespace,
    scanner: Path,
    run_dir: Path,
    lane: str,
    docker_slots: resources.AdjustableSlots | threading.Semaphore,
    run_label: str,
    exploit_plan: Path | None = None,
    emit_started: bool = True,
    extra_environment: Mapping[str, str] | None = None,
) -> ResearchResult:
    """Require strict Docker proof for the selected candidate ordering."""
    started = time.monotonic()
    repository = static.repository
    revision = static.revision
    if not candidates or not revision:
        return ResearchResult(
            repository=repository,
            revision=revision,
            security_advisories=static.security_advisories,
            security_policy_url=static.security_policy_url,
            elapsed_s=round(time.monotonic() - started, 1),
        )
    if static.checkout is None or not static.checkout.is_dir():
        return ResearchResult(
            repository=repository,
            revision=revision,
            security_advisories=static.security_advisories,
            security_policy_url=static.security_policy_url,
            failed=True,
            failure_reason="checkout-missing",
            elapsed_s=round(time.monotonic() - started, 1),
        )
    slug = repository.replace("/", "__")
    startup_timeout = getattr(args, "verify_startup_timeout", 180)
    candidate_soft_timeout = getattr(args, "verify_candidate_soft_timeout", 180)
    candidate_hard_timeout = getattr(args, "verify_candidate_hard_timeout", 180)
    extended_timeout = getattr(args, "verify_extended_timeout", 1800)
    verified_path = run_dir / "reports" / f"{slug}.{lane}.verified.json"
    fix_stage_dir = run_dir / "fix-stages" / f"{slug}.{lane}"
    exploit_stage_dir = run_dir / "exploit-stages" / f"{slug}.{lane}"
    if emit_started:
        emit_event(
            "verification_started",
            repository=repository,
            lane=lane,
            candidates=len(candidates),
        )

    pinned = f"{repository}@{revision}"
    command = [
        str(scanner),
        "scan",
        str(static.checkout),
        "--verify=strict",
        "--verify-until-first",
        "--format",
        "json",
        "--output",
        str(verified_path),
        "--min-severity",
        "medium",
        "--allow-incomplete",
        "--no-config",
        "--no-inline-ignores",
        "--threads",
        str(args.verify_threads),
    ]
    fix_attempts = getattr(args, "fix_attempts", 0)
    if fix_attempts > 0:
        command.extend(
            (
                "--fix-attempts",
                str(fix_attempts),
                "--fix-timeout",
                str(args.fix_timeout),
                "--fix-orchestrated-timeout",
                str(args.fix_orchestrated_timeout),
                "--fix-model",
                args.fix_model,
            )
        )
        if getattr(args, "peer_review", False):
            # Peer review sees a repository-neutral stage but the shared corpus remains immutable
            # until Satori synchronization and an attested promotion both succeed.
            command.extend(("--stage-fixes", str(fix_stage_dir)))
        elif args.learn_fixes:
            command.append(fix_learning_flag())
    else:
        command.append("--no-fix")
    if getattr(args, "peer_review", False):
        command.extend(("--stage-exploits", str(exploit_stage_dir)))
    for finding in candidates:
        command.extend(("--verify-fingerprint", finding["fingerprint"]))
    docker_label = verification_run_label(run_label, repository, revision, lane)
    note_repository_docker_label(repository, docker_label)
    cleanup_artifact = run_dir / "logs" / f"{slug}.{lane}.docker-cleanup.json"
    log(
        f"VERIFY lane={lane} {pinned} candidates={len(candidates)} "
        f"startup_budget={startup_timeout}s "
        f"candidate_soft_budget={candidate_soft_timeout}s "
        f"candidate_hard_budget={candidate_hard_timeout}s "
        f"exploit_budget={args.verify_timeout}s "
        f"extended_budget={extended_timeout}s fix_budget="
        f"{(args.fix_timeout + args.fix_orchestrated_timeout) if fix_attempts > 0 else 0}s "
        f"(base={args.fix_timeout}s orchestrated={args.fix_orchestrated_timeout}s)"
    )
    budgets = VerificationBudgetState(
        started=time.monotonic(),
        startup_s=startup_timeout,
        candidate_soft_s=candidate_soft_timeout,
        candidate_hard_s=candidate_hard_timeout,
        normal_s=args.verify_timeout,
        extended_s=extended_timeout,
        fix_s=args.fix_timeout + args.fix_orchestrated_timeout,
    )
    with docker_slots:
        slot_started = time.monotonic()
        budgets.started = slot_started
        try:
            result = run_verification(
                command,
                log_path=run_dir / "logs" / f"{slug}.{lane}.verify.log",
                environment={
                    **os.environ,
                    "JSS_VERIFY_RUN_LABEL": docker_label,
                    "JSS_VERIFY_PROGRESS": "1",
                    # A repository verification may prove several findings from the same clean,
                    # pinned checkout. Build its dependency/application image once, then reuse it
                    # across fresh per-finding containers. The run label lets the existing cleanup
                    # remove the cached image when this repository verification finishes.
                    "JSS_VERIFY_IMAGE_CACHE": "1",
                    # The watchdog's candidate deadline can only kill the whole verification, and
                    # every candidate queued behind the slow one with it. The verifier stops that
                    # candidate's probing a little earlier on its own and moves on to the next.
                    # A sink signal lifts the watchdog's candidate deadline; the verifier still
                    # stops two budgets after the first one, so a sink the app runs on every
                    # request cannot spend the repository's whole budget on one candidate.
                    "JSS_VERIFY_PROBE_BUDGET_S": str(probe_budget_s(candidate_hard_timeout)),
                    # The same for a launch: the verifier bounds the image build, every wait for
                    # the app to listen and every relaunch by what is left of this, and reports the
                    # candidate skipped when it runs out, instead of the watchdog killing the whole
                    # verification. A launch that failed is not tried again for later candidates.
                    "JSS_VERIFY_STARTUP_BUDGET_S": str(startup_budget_s(startup_timeout)),
                    # Builds share a limited number of slots across every verification of the run.
                    "JSS_VERIFY_BUILD_SLOTS": str(build_slots()),
                    "JSS_VERIFY_BUILD_LOCK_DIR": str(run_dir / "build-slots"),
                    **(
                        {"JSS_EXPLOIT_PLAN": str(exploit_plan)}
                        if exploit_plan is not None and exploit_plan.is_file()
                        else {}
                    ),
                    **(extra_environment or {}),
                },
                budgets=budgets,
                repository=repository,
            )
        finally:
            phases = budgets.close(time.monotonic())
            docker_cleanup = cleanup_owned_docker_resources(
                docker_label,
                artifact=cleanup_artifact,
            )
    slot_s = round(time.monotonic() - slot_started, 1)
    docker_cleanup_failures = len(docker_cleanup["failures"])
    if result.returncode:
        if result.returncode == 130 or SHUTDOWN.is_set():
            return ResearchResult(
                repository=repository,
                revision=revision,
                security_advisories=static.security_advisories,
                security_policy_url=static.security_policy_url,
                docker_cleanup_failures=docker_cleanup_failures,
                cancelled=True,
                elapsed_s=round(time.monotonic() - started, 1),
                slot_s=slot_s,
                phases=phases,
            )
        log(f"VERIFY_FAILED {pinned} exit={result.returncode}")
        reason = (
            result.stderr
            if result.returncode == 124 and isinstance(result.stderr, str)
            else "verify-failed"
        )
        return ResearchResult(
            repository=repository,
            revision=revision,
            security_advisories=static.security_advisories,
            security_policy_url=static.security_policy_url,
            failed=True,
            failure_reason=reason,
            docker_cleanup_failures=docker_cleanup_failures,
            elapsed_s=round(time.monotonic() - started, 1),
            slot_s=slot_s,
            phases=phases,
            positive_evidence=budgets.repository_positive,
            ai_plan_attempted=budgets.ai_plan_attempted,
        )

    report = read_json(verified_path)
    if isinstance(report, dict):
        record_class_outcomes(report)
    verified = verified_findings(report)
    if not verified:
        driven, skip_reason = unverified_kind(report, candidates)
        if driven == "skipped" and ran_out_of_startup_budget(report, candidates):
            # The verifier stopped a launch at its budget, as the watchdog used to: the same
            # retryable failure, so the repository is tried again on a later pass (a slow build on
            # a congested link may well fit then) instead of being settled as skipped.
            log(f"TIMEOUT reason=verify-startup-timeout repository={repository} positive=false")
            return ResearchResult(
                repository=repository,
                revision=revision,
                security_advisories=static.security_advisories,
                security_policy_url=static.security_policy_url,
                failed=True,
                failure_reason="verify-startup-timeout",
                docker_cleanup_failures=docker_cleanup_failures,
                elapsed_s=round(time.monotonic() - started, 1),
                slot_s=slot_s,
                phases=phases,
                positive_evidence=budgets.repository_positive,
                ai_plan_attempted=budgets.ai_plan_attempted,
            )
        log(f"NO_VERIFIED_EXPLOIT {pinned} driven={driven}")
        return ResearchResult(
            repository=repository,
            revision=revision,
            security_advisories=static.security_advisories,
            security_policy_url=static.security_policy_url,
            docker_cleanup_failures=docker_cleanup_failures,
            elapsed_s=round(time.monotonic() - started, 1),
            slot_s=slot_s,
            phases=phases,
            driven=driven,
            skip_reason=skip_reason,
            positive_evidence=budgets.repository_positive,
            ai_plan_attempted=budgets.ai_plan_attempted,
        )
    log(f"VERIFIED_EXPLOIT {pinned} count={len(verified)}")
    fix_attempted = fix_attempts > 0
    fix_proven = any(
        isinstance(finding.get("fix"), dict)
        and finding["fix"].get("outcome") == "proven"
        for finding in verified
    )
    if fix_attempted:
        log(f"FIX_ATTEMPTED {pinned} proven={str(fix_proven).lower()} single_pass=true")
    fix_stages = (
        tuple(sorted(fix_stage_dir.glob("*.stage.json")))
        if fix_stage_dir.is_dir()
        else ()
    )
    exploit_stages = (
        tuple(sorted(exploit_stage_dir.glob("*.stage.json")))
        if exploit_stage_dir.is_dir()
        else ()
    )
    report_strategy = next(
        (
            finding.get("exploitation", {}).get("strategy")
            for finding in verified
            if isinstance(finding.get("exploitation"), dict)
            and isinstance(finding["exploitation"].get("strategy"), str)
        ),
        "sonnet" if budgets.ai_plan_verified else "deterministic",
    )
    verified_strategy = (
        ("opus-rescue" if lane == "rescue" else "sonnet")
        if report_strategy == "ai"
        else report_strategy
    )
    return ResearchResult(
        repository=repository,
        revision=revision,
        security_advisories=static.security_advisories,
        security_policy_url=static.security_policy_url,
        contact_emails=static.contact_emails,
        contact_socials=static.contact_socials,
        report=report,
        findings=tuple(verified),
        fix_attempted=fix_attempted,
        fix_proven=fix_proven,
        docker_cleanup_failures=docker_cleanup_failures,
        elapsed_s=round(time.monotonic() - started, 1),
        slot_s=slot_s,
        phases=phases,
        fix_stages=fix_stages,
        exploit_stages=exploit_stages,
        positive_evidence=budgets.repository_positive,
        exploit_strategy=verified_strategy,
        ai_plan_attempted=budgets.ai_plan_attempted,
    )


def preflight_needs(args: argparse.Namespace) -> preflight.Needs:
    """The accounts and tools this pass will use, so each is proven before discovery starts."""
    claude_models: list[str] = []
    if args.ai_lane and args.ai_attempts > 0:
        claude_models.append(args.ai_model)
    if args.fix_attempts > 0 and args.fix_model not in claude_models:
        claude_models.append(args.fix_model)
    if args.peer_review and args.peer_review_model not in claude_models:
        claude_models.append(args.peer_review_model)
    publishing = os.environ.get("JSSPECTOR_PUBLISH_FIXES") == "1"
    evolve_root = os.environ.get("JSSPECTOR_EVOLVE_ROOT")
    if evolve_root is None and os.environ.get("JSSPECTOR_FIX_RECIPES"):
        evolve_root = str(Path(os.environ["JSSPECTOR_FIX_RECIPES"]).parents[1])
    unavailable = None
    if args.learn_fixes and not publishing:
        unavailable = os.environ.get("JSSPECTOR_EVOLVE_UNAVAILABLE") or (
            "the controller was not started by a jsspector binary that can publish fixes"
        )
    return preflight.Needs(
        github_tokens=tuple(github_tokens()),
        claude_models=tuple(claude_models),
        claude_environment=claude_environment(),
        satori_cli=args.satori_cli,
        satori_profile=(
            args.satori_profile if args.satori_blacklist or args.satori_sync else None
        ),
        satori_writes=args.satori_sync,
        evolve=args.learn_fixes,
        evolve_root=Path(evolve_root) if evolve_root else None,
        evolve_unavailable=unavailable,
        scanner=args.scanner.expanduser().resolve(),
    )


def environment_preflight(args: argparse.Namespace) -> preflight.Report:
    """Prove every account this pass needs; rejected GitHub tokens leave the pool."""
    report = preflight.run(preflight_needs(args))
    REJECTED_GITHUB_TOKENS.update(report.rejected_tokens)
    for check in report.checks:
        log(f"PREFLIGHT {check.name.lower()}={check.status} {check.detail}")
    emit_event(
        "preflight",
        ready=report.ready,
        lines=preflight.render(report).splitlines(),
    )
    return report


def peer_review_config(args: argparse.Namespace) -> peer_review.PeerReviewConfig:
    """The fully explicit Claude Opus policy recorded with every review artifact."""

    return peer_review.PeerReviewConfig(
        claude_cli=args.claude_cli,
        model=args.peer_review_model,
        reasoning_effort=args.peer_review_reasoning,
        timeout_s=args.peer_review_timeout,
    )


# How many times reviewers' objections send a rejected fix back to the verifier before the confirmed
# exploit is published without a fix. Each round costs one verification of one finding.
MAX_PEER_FIX_RETRIES = 3
PEER_FIX_FEEDBACK_LIMIT = 24_000
REJECTED_DIFF_LIMIT = 6_000


def accumulated_fix_feedback(rounds: list[str], limit: int = PEER_FIX_FEEDBACK_LIMIT) -> str:
    """Every review round's objections, oldest first, so a retry addresses all of them at once
    instead of only the latest. Each round keeps an equal share of the limit."""

    share = max(1, limit // max(1, len(rounds)))
    return "\n\n".join(round_text[:share] for round_text in rounds)[:limit]


def precedents_for(
    state: Mapping[str, Any], repository: str, fingerprint: str, *, limit: int = 3
) -> list[dict[str, Any]]:
    """Earlier stored verdicts on the same finding of the same repository, newest first."""

    reviews = state.get("reviews")
    found = [
        review
        for review in (reviews.values() if isinstance(reviews, dict) else ())
        if isinstance(review, dict)
        and review.get("repository") == repository
        and review.get("fingerprint") == fingerprint
        and isinstance(review.get("verdict"), dict)
    ]
    found.sort(key=lambda review: str(review.get("reviewed_at") or ""), reverse=True)
    return found[:limit]


def peer_fix_feedback(
    verdict: Mapping[str, Any],
    limit: int = PEER_FIX_FEEDBACK_LIMIT,
    *,
    rejected_diff: str | None = None,
) -> str | None:
    """The reviewers' objections to a rejected fix, as fix-retry feedback for the verifier, with
    the rejected change itself so the next candidate does not propose it again."""

    parts: list[str] = []
    agents = verdict.get("agents")
    for agent in agents if isinstance(agents, list) else ():
        conclusion = agent.get("conclusion") if isinstance(agent, dict) else None
        if isinstance(conclusion, str) and conclusion.strip():
            parts.append(f"Reviewer conclusion: {conclusion.strip()}")
    dissent = verdict.get("dissent")
    for concern in dissent if isinstance(dissent, list) else ():
        if isinstance(concern, str) and concern.strip():
            parts.append(f"Reviewer concern: {concern.strip()}")
    fix = verdict.get("fix")
    if isinstance(fix, dict) and isinstance(fix.get("status"), str):
        parts.append(f"Rejected fix status: {fix['status']}")
    if not any(part.strip() for part in parts):
        return None
    if isinstance(rejected_diff, str) and rejected_diff.strip():
        parts.append(f"Rejected change:\n{rejected_diff[:REJECTED_DIFF_LIMIT]}")
    feedback = "\n".join(parts)[:limit]
    return feedback if feedback.strip() else None


# How many peer-review rejections of recipe-backed fixes the state keeps as governance evidence.
MAX_RECIPE_PEER_EVIDENCE = 1_000


def fix_recipe_ids(fix: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """(recipes that wrote the fix themselves, guidance recipes offered to the model) of a fix."""

    strategy = fix.get("strategy")
    applied = (
        [strategy.split(":", 1)[1]]
        if isinstance(strategy, str) and strategy.startswith("deterministic-recipe:")
        else []
    )
    offered = fix.get("recipes")
    guided = [
        recipe
        for recipe in (offered if isinstance(offered, list) else [])
        if isinstance(recipe, str) and recipe and recipe not in applied
    ]
    return applied, guided


def record_peer_fix_rejection(
    state: dict[str, Any],
    *,
    repository: str,
    fingerprint: str,
    fix: Mapping[str, Any],
) -> int:
    """Count a reviewer's rejection of a proven fix against the recipes behind it: a recipe that
    wrote the fix produced an incorrect one, which quarantines it; a guidance recipe the model was
    shown counts as one rejection, and quarantines it only when it repeats on another repository.
    The state is private, so the repository can be kept to tell repositories apart."""

    applied, guided = fix_recipe_ids(fix)
    events = state.setdefault("recipe_peer_evidence", [])
    stamp = datetime.now(UTC).isoformat()
    for recipe_id in applied:
        events.append(
            {
                "recipe_id": recipe_id,
                "recipe_kind": "fix",
                "repository": repository,
                "fingerprint": fingerprint,
                "incorrect_fix": True,
                "observed_at": stamp,
            }
        )
    for recipe_id in guided:
        events.append(
            {
                "recipe_id": recipe_id,
                "recipe_kind": "fix",
                "repository": repository,
                "fingerprint": fingerprint,
                "peer_rejected": True,
                "observed_at": stamp,
            }
        )
    del events[: max(0, len(events) - MAX_RECIPE_PEER_EVIDENCE)]
    return len(applied) + len(guided)


def recipe_origins(state: Mapping[str, Any]) -> dict[str, list[str]]:
    """Each promoted recipe's id and the repositories it was learned on."""

    origins: dict[str, set[str]] = {}
    promotions = state.get("recipe_promotions")
    for entry in promotions.values() if isinstance(promotions, dict) else ():
        if not isinstance(entry, dict) or not isinstance(entry.get("repository"), str):
            continue
        try:
            stage = read_json(Path(str(entry.get("stage"))))
        except (OSError, RuntimeError, ValueError):
            continue
        recipe = stage.get("recipe") if isinstance(stage, dict) else None
        recipe_id = recipe.get("id") if isinstance(recipe, dict) else None
        if isinstance(recipe_id, str) and recipe_id:
            origins.setdefault(recipe_id, set()).add(entry["repository"])
    return {recipe_id: sorted(repositories) for recipe_id, repositories in sorted(origins.items())}


def review_repository(
    result: ResearchResult,
    *,
    checkout: Path,
    args: argparse.Namespace,
    run_dir: Path,
    lane: str,
    state: dict[str, Any],
    state_path: Path,
    state_lock: threading.Lock,
    retry_fix: Callable[[dict[str, Any], str, int], ResearchResult | None] | None = None,
) -> ReviewedResult:
    """Run or resume one independent, schema-bound review per verified finding.

    Each review sees the earlier verdicts on the same finding, and a verdict the controller rejects
    as invalid is reviewed once more with the reason. When the reviewers confirm the exploit but
    reject its fix, `retry_fix` (if given) verifies that finding again with every round's objections
    as fix feedback, up to `MAX_PEER_FIX_RETRIES` times; a new fix replaces the rejected one only if
    a fresh review publishes it as fixed. A confirmed exploit whose fix the reviewers still want
    redone after that is published without a fix.
    """

    if result.report is None or result.revision is None or not result.findings:
        return ReviewedResult(result=result)
    config = peer_review_config(args)
    slug = result.repository.replace("/", "__")
    approved: list[dict[str, Any]] = []
    runs: list[peer_review.PeerReviewRun] = []
    promotions: list[RecipePromotion] = []
    false_positive = 0
    inconclusive = 0
    failed = 0
    held_recipe_stages = 0
    cancelled = False
    fix_stages, held_fix_stages = reviewable_stages_by_fingerprint(
        result.fix_stages, kind="fix"
    )
    exploit_stages, held_exploit_stages = reviewable_stages_by_fingerprint(
        result.exploit_stages, kind="exploit"
    )
    for index, finding in enumerate(result.findings):
        fingerprint = finding["fingerprint"]
        fix_stage = fix_stages.get(fingerprint)
        fix_stage_sha256 = file_sha256(fix_stage) if fix_stage is not None else None
        fix_stage_value = read_json(fix_stage) if fix_stage is not None else None
        exploit_stage = exploit_stages.get(fingerprint)
        exploit_stage_sha256 = (
            file_sha256(exploit_stage) if exploit_stage is not None else None
        )
        exploit_stage_value = (
            read_json(exploit_stage) if exploit_stage is not None else None
        )
        review_root = (
            run_dir
            / "peer-reviews"
            / f"{slug}.{lane}.{index + 1}-{fingerprint[:16]}"
        )
        with state_lock:
            precedents = precedents_for(state, result.repository, fingerprint)
        bundle = peer_review.prepare_review_bundle(
            review_root,
            subject=checkout,
            repository=result.repository,
            revision=result.revision,
            report=result.report,
            finding=finding,
            recipe_stage=fix_stage_value,
            recipe_stage_sha256=fix_stage_sha256,
            exploit_recipe_stage=exploit_stage_value,
            exploit_recipe_stage_sha256=exploit_stage_sha256,
            config=config,
            precedents=precedents,
        )
        emit_event(
            "peer_review_started",
            repository=result.repository,
            fingerprint=fingerprint,
            lane=lane,
            model=config.model,
            reasoning=config.reasoning_effort,
            artifact_sha256=bundle.artifact_sha256,
        )
        with state_lock:
            cached = state["reviews"].get(bundle.artifact_sha256)
        review_run: peer_review.PeerReviewRun
        if (
            isinstance(cached, dict)
            and cached.get("policy") == peer_review.POLICY
            and isinstance(cached.get("verdict"), dict)
        ):
            try:
                cached_receipt = peer_review.validate_collaboration_receipt(
                    cached.get("collaboration_receipt"), config, bundle
                )
                verdict = peer_review.validate_verdict(
                    cached["verdict"], bundle, config
                )
            except ValueError:
                verdict = None
            if verdict is not None:
                write_json(bundle.receipt, cached_receipt)
                bundle.receipt.chmod(0o400)
                review_run = peer_review.PeerReviewRun(
                    bundle=bundle,
                    elapsed_s=0.0,
                    returncode=0,
                    verdict=verdict,
                    collaboration_receipt=cached_receipt,
                )
                log(
                    f"PEER_REVIEW_CACHE {result.repository}@{result.revision} "
                    f"fingerprint={fingerprint} decision={verdict.decision}"
                )
            else:
                review_run = peer_review.run_peer_review(
                    bundle, config, cancel_event=SHUTDOWN
                )
        else:
            review_run = peer_review.run_peer_review(
                bundle, config, cancel_event=SHUTDOWN
            )
        if review_run.verdict is not None:
            try:
                peer_review.validate_collaboration_receipt(
                    review_run.collaboration_receipt, config, bundle
                )
            except ValueError as error:
                review_run = replace(
                    review_run,
                    returncode=65,
                    verdict=None,
                    error=f"peer-review-invalid-collaboration-receipt: {error}",
                )
        if (
            review_run.verdict is None
            and not SHUTDOWN.is_set()
            and (review_run.error or "").startswith("peer-review-invalid-verdict:")
        ):
            # A verdict that breaks the rules (a deletion without a refutation, a publication
            # without its proof) is not the reviewer's last word: ask once more, with the reason.
            runs.append(review_run)
            log(
                f"PEER_REVIEW_REREVIEW {result.repository}@{result.revision} "
                f"fingerprint={fingerprint} reason={review_run.error}"
            )
            bundle = peer_review.prepare_review_bundle(
                review_root.with_name(f"{review_root.name}-rereview"),
                subject=checkout,
                repository=result.repository,
                revision=result.revision,
                report=result.report,
                finding=finding,
                recipe_stage=fix_stage_value,
                recipe_stage_sha256=fix_stage_sha256,
                exploit_recipe_stage=exploit_stage_value,
                exploit_recipe_stage_sha256=exploit_stage_sha256,
                config=config,
                precedents=precedents,
                prior_errors=(review_run.error or "",),
            )
            review_run = peer_review.run_peer_review(bundle, config, cancel_event=SHUTDOWN)
            if review_run.verdict is not None:
                try:
                    peer_review.validate_collaboration_receipt(
                        review_run.collaboration_receipt, config, bundle
                    )
                except ValueError as error:
                    review_run = replace(
                        review_run,
                        returncode=65,
                        verdict=None,
                        error=f"peer-review-invalid-collaboration-receipt: {error}",
                    )
        runs.append(review_run)
        if review_run.verdict is None:
            if SHUTDOWN.is_set():
                cancelled = True
                emit_event(
                    "peer_review_cancelled",
                    repository=result.repository,
                    fingerprint=fingerprint,
                    lane=lane,
                    elapsed_s=review_run.elapsed_s,
                )
                break
            failed += 1
            reason = review_run.error or "peer-review-failed"
            log(
                f"PEER_REVIEW_FAILED {result.repository}@{result.revision} "
                f"fingerprint={fingerprint} reason={reason}"
            )
            emit_event(
                "peer_review_finished",
                repository=result.repository,
                fingerprint=fingerprint,
                lane=lane,
                outcome="timeout" if review_run.timed_out else "failed",
                elapsed_s=review_run.elapsed_s,
                message=reason,
            )
            continue

        verdict = review_run.verdict
        if not bundle.verdict.exists():
            # A resumed verdict is still materialized inside this immutable run bundle because the
            # Rust promotion boundary accepts a file, never mutable controller state.
            write_json(bundle.verdict, verdict.raw)
        with state_lock:
            state["reviews"][bundle.artifact_sha256] = {
                "repository": result.repository,
                "revision": result.revision,
                "fingerprint": fingerprint,
                "class": finding.get("ruleId") or finding.get("class"),
                "file": finding.get("filePath") or finding.get("file"),
                "scanner_identity": (
                    finding.get("identity")
                    if isinstance(finding.get("identity"), dict)
                    else None
                ),
                "policy": peer_review.POLICY,
                "reviewed_at": datetime.now(UTC).isoformat(),
                "elapsed_s": review_run.elapsed_s,
                "verdict": verdict.raw,
                "collaboration_receipt": review_run.collaboration_receipt,
            }
            write_json(state_path, state)
        emit_event(
            "peer_review_finished",
            repository=result.repository,
            fingerprint=fingerprint,
            lane=lane,
            outcome=verdict.decision,
            elapsed_s=review_run.elapsed_s,
            exploit=verdict.exploit_verdict,
            fix=verdict.fix_status,
            dissent=len(verdict.dissent),
            agents_verified=len(
                (review_run.collaboration_receipt or {}).get("agents", [])
            ),
        )

        if (
            verdict.fix_status == "rejected"
            and isinstance(finding.get("fix"), dict)
            and finding["fix"].get("outcome") == "proven"
        ):
            with state_lock:
                if record_peer_fix_rejection(
                    state,
                    repository=result.repository,
                    fingerprint=fingerprint,
                    fix=finding["fix"],
                ):
                    write_json(state_path, state)
        objections: list[str] = []
        fix_retries = 0
        while (
            retry_fix is not None
            and not SHUTDOWN.is_set()
            and fix_retries < MAX_PEER_FIX_RETRIES
            and verdict.decision in {"publish_unfixed", "hold_inconclusive", "retry_fix"}
            and verdict.exploit_reproduced
            and isinstance(finding.get("fix"), dict)
            and (finding["fix"].get("outcome") == "proven" or verdict.decision == "retry_fix")
            and (
                feedback := peer_fix_feedback(
                    verdict.raw, rejected_diff=finding["fix"].get("diff")
                )
            )
        ):
            fix_retries += 1
            objections.append(f"Review round {fix_retries}:\n{feedback}")
            log(
                f"PEER_REVIEW_FIX_RETRY {result.repository}@{result.revision} "
                f"fingerprint={fingerprint} decision={verdict.decision} round={fix_retries}"
            )
            emit_event(
                "peer_review_fix_retry",
                repository=result.repository,
                fingerprint=fingerprint,
                lane=lane,
                decision=verdict.decision,
                round=fix_retries,
            )
            retried = retry_fix(finding, accumulated_fix_feedback(objections), fix_retries)
            retry_finding = next(
                (
                    candidate
                    for candidate in (retried.findings if retried is not None else ())
                    if candidate.get("fingerprint") == fingerprint
                ),
                None,
            )
            if not (
                retried is not None
                and retried.report is not None
                and retry_finding is not None
                and isinstance(retry_finding.get("fix"), dict)
                and retry_finding["fix"].get("outcome") == "proven"
            ):
                # No new fix to review: the next round would send the same objections again.
                break
            retry_stages, retry_held = reviewable_stages_by_fingerprint(
                retried.fix_stages, kind="fix"
            )
            retry_stage = retry_stages.get(fingerprint)
            retry_stage_sha256 = (
                file_sha256(retry_stage) if retry_stage is not None else None
            )
            retry_stage_value = read_json(retry_stage) if retry_stage is not None else None
            suffix = "-retry" if fix_retries == 1 else f"-retry{fix_retries}"
            retry_bundle = peer_review.prepare_review_bundle(
                review_root.with_name(f"{review_root.name}{suffix}"),
                subject=checkout,
                repository=result.repository,
                revision=result.revision,
                report=retried.report,
                finding=retry_finding,
                recipe_stage=retry_stage_value,
                recipe_stage_sha256=retry_stage_sha256,
                exploit_recipe_stage=exploit_stage_value,
                exploit_recipe_stage_sha256=exploit_stage_sha256,
                config=config,
                precedents=precedents_for(state, result.repository, fingerprint),
            )
            retry_run = peer_review.run_peer_review(
                retry_bundle, config, cancel_event=SHUTDOWN
            )
            runs.append(retry_run)
            retry_verdict = retry_run.verdict
            emit_event(
                "peer_review_finished",
                repository=result.repository,
                fingerprint=fingerprint,
                lane=f"{lane}-review-retry",
                outcome=(
                    retry_verdict.decision if retry_verdict is not None else "failed"
                ),
                elapsed_s=retry_run.elapsed_s,
                fix=retry_verdict.fix_status if retry_verdict is not None else None,
            )
            if retry_verdict is not None and retry_verdict.fix_status == "rejected":
                with state_lock:
                    if record_peer_fix_rejection(
                        state,
                        repository=result.repository,
                        fingerprint=fingerprint,
                        fix=retry_finding["fix"],
                    ):
                        write_json(state_path, state)
            # Only a review that still confirms the exploit replaces the one before it; a
            # different view of the exploit itself is no answer to a fix retry.
            if retry_verdict is None or retry_verdict.decision not in {
                "publish_fixed",
                "publish_unfixed",
                "retry_fix",
            }:
                break
            if not retry_bundle.verdict.exists():
                write_json(retry_bundle.verdict, retry_verdict.raw)
            with state_lock:
                state["reviews"][retry_bundle.artifact_sha256] = {
                    "repository": result.repository,
                    "revision": result.revision,
                    "fingerprint": fingerprint,
                    "policy": peer_review.POLICY,
                    "reviewed_at": datetime.now(UTC).isoformat(),
                    "elapsed_s": retry_run.elapsed_s,
                    "verdict": retry_verdict.raw,
                    "collaboration_receipt": retry_run.collaboration_receipt,
                    "retry_of": bundle.artifact_sha256,
                }
                write_json(state_path, state)
            finding = retry_finding
            verdict = retry_verdict
            bundle = retry_bundle
            fix_stage = retry_stage
            fix_stage_sha256 = retry_stage_sha256
            fix_stage_value = retry_stage_value
            held_fix_stages = {**held_fix_stages, **retry_held}
            if verdict.decision == "publish_fixed":
                break

        if verdict.decision == "delete_false_positive":
            false_positive += 1
            continue
        if verdict.decision == "hold_inconclusive":
            inconclusive += 1
            continue
        # The reviewers confirmed the exploit and asked for another fix, and the retries are spent
        # (or none could run): the exploit is published on its own, saying why it has no fix.
        fix_exhausted = verdict.decision == "retry_fix"
        if verdict.decision in {"publish_fixed", "publish_unfixed"} or fix_exhausted:
            reviewed_finding = dict(finding)
            reviewed_finding["peer_review"] = verdict.raw
            if fix_exhausted:
                reviewed_finding["peer_review"] = {
                    **verdict.raw,
                    "decision": "publish_unfixed",
                    "controller_decision": {
                        "reviewer_decision": "retry_fix",
                        "fix_retries": fix_retries,
                        "reason": "fix retries exhausted; the confirmed exploit is published "
                        "without a fix",
                    },
                }
            if verdict.decision != "publish_fixed":
                # Never send a rejected diff to Satori.  Preserve only the reason that the issue
                # is intentionally being published without a fix.
                reviewed_finding["fix"] = {
                    "outcome": "unproven",
                    "reason": (
                        f"peer review asked for another fix; {fix_retries} more attempt(s) "
                        "produced none it accepted, so the independently confirmed exploit is "
                        "reported without one"
                        if fix_exhausted
                        else "peer review rejected or could not verify the proposed fix; "
                        "the independently confirmed exploit remains reportable"
                    ),
                    "attempts": finding.get("fix", {}).get("attempts", 0)
                    if isinstance(finding.get("fix"), dict)
                    else 0,
                    "rejected": [],
                }
            approved.append(reviewed_finding)
            if (
                verdict.decision == "publish_fixed"
                and verdict.recipe_action == "promote"
                and fix_stage is not None
            ):
                hold_reason = held_fix_stages.get(fingerprint)
                if hold_reason is not None:
                    held_recipe_stages += 1
                    log(
                        f"RECIPE_STAGE_HELD fingerprint={fingerprint} kind=fix "
                        f"reason={hold_reason}"
                    )
                    emit_event(
                        "recipe_stage_held",
                        repository=result.repository,
                        fingerprint=fingerprint,
                        recipe_kind="fix",
                        reason=hold_reason,
                    )
                else:
                    try:
                        if not isinstance(fix_stage_value, dict):
                            raise ValueError("fix stage is not an object")
                        governance_review = write_governance_review(
                            run_dir / "recipe-governance-reviews",
                            stage=fix_stage_value,
                            verdict=verdict,
                            kind="fix",
                        )
                    except (OSError, RuntimeError, ValueError) as error:
                        log(
                            f"RECIPE_GOVERNANCE_REVIEW_REJECTED "
                            f"fingerprint={fingerprint} kind=fix reason={error}"
                        )
                        emit_event(
                            "recipe_governance_review_finished",
                            fingerprint=fingerprint,
                            recipe_kind="fix",
                            success=False,
                            message=str(error),
                        )
                    else:
                        promotions.append(
                            RecipePromotion(
                                fingerprint=fingerprint,
                                stage=fix_stage,
                                attestation=bundle.verdict,
                                kind="fix",
                                governance_review=governance_review,
                                repository=result.repository,
                            )
                        )
                        emit_event(
                            "recipe_governance_review_finished",
                            fingerprint=fingerprint,
                            recipe_kind="fix",
                            success=True,
                            recipe_sha256=read_json(governance_review)["recipe_sha256"],
                        )
            if verdict.promotes_exploit_recipe and exploit_stage is not None:
                hold_reason = held_exploit_stages.get(fingerprint)
                if hold_reason is not None:
                    held_recipe_stages += 1
                    log(
                        f"RECIPE_STAGE_HELD fingerprint={fingerprint} kind=exploit "
                        f"reason={hold_reason}"
                    )
                    emit_event(
                        "recipe_stage_held",
                        repository=result.repository,
                        fingerprint=fingerprint,
                        recipe_kind="exploit",
                        reason=hold_reason,
                    )
                else:
                    try:
                        if not isinstance(exploit_stage_value, dict):
                            raise ValueError("exploit stage is not an object")
                        governance_review = write_governance_review(
                            run_dir / "recipe-governance-reviews",
                            stage=exploit_stage_value,
                            verdict=verdict,
                            kind="exploit",
                        )
                    except (OSError, RuntimeError, ValueError) as error:
                        log(
                            f"RECIPE_GOVERNANCE_REVIEW_REJECTED "
                            f"fingerprint={fingerprint} kind=exploit reason={error}"
                        )
                        emit_event(
                            "recipe_governance_review_finished",
                            fingerprint=fingerprint,
                            recipe_kind="exploit",
                            success=False,
                            message=str(error),
                        )
                    else:
                        promotions.append(
                            RecipePromotion(
                                fingerprint=fingerprint,
                                stage=exploit_stage,
                                attestation=bundle.verdict,
                                kind="exploit",
                                governance_review=governance_review,
                                repository=result.repository,
                            )
                        )
                        emit_event(
                            "recipe_governance_review_finished",
                            fingerprint=fingerprint,
                            recipe_kind="exploit",
                            success=True,
                            recipe_sha256=read_json(governance_review)["recipe_sha256"],
                        )

    reviewed_report = dict(result.report)
    reviewed_report["findings"] = approved
    reviewed_result = replace(
        result,
        report=reviewed_report,
        findings=tuple(approved),
        fix_proven=any(
            isinstance(finding.get("fix"), dict)
            and finding["fix"].get("outcome") == "proven"
            for finding in approved
        ),
    )
    return ReviewedResult(
        result=reviewed_result,
        runs=tuple(runs),
        approved=tuple(approved),
        false_positive=false_positive,
        inconclusive=inconclusive,
        failed=failed,
        promotions=tuple(promotions),
        held_recipe_stages=held_recipe_stages,
        cancelled=cancelled,
    )


def promote_reviewed_recipes(
    promotions: tuple[RecipePromotion, ...],
    *,
    scanner: Path,
    publish: bool,
) -> bool:
    """Promote only SHA-bound peer-approved recipe stages, serializing the shared store."""

    if not promotions:
        return True
    with RECIPE_PROMOTION_LOCK:
        for promotion in promotions:
            command = [
                str(scanner),
                (
                    "promote-exploit-stage"
                    if promotion.kind == "exploit"
                    else "promote-fix-stage"
                ),
                "--stage",
                str(promotion.stage),
                "--attestation",
                str(promotion.attestation),
            ]
            if publish:
                command.append("--publish")
            started = time.monotonic()
            promoted = run(
                command,
                capture=True,
                timeout=600,
                echo_capture=False,
                timeout_label="recipe-promotion",
            )
            elapsed_s = round(time.monotonic() - started, 1)
            emit_event(
                "recipe_promotion_finished",
                fingerprint=promotion.fingerprint,
                recipe_kind=promotion.kind,
                success=promoted.returncode == 0,
                published=publish,
                elapsed_s=elapsed_s,
            )
            if promoted.returncode:
                detail = (promoted.stderr or promoted.stdout or "promotion failed").strip()
                log(
                    f"RECIPE_PROMOTION_FAILED fingerprint={promotion.fingerprint} "
                    f"kind={promotion.kind} exit={promoted.returncode} detail={detail[:500]}"
                )
                return False
            log(
                f"RECIPE_PROMOTED fingerprint={promotion.fingerprint} "
                f"kind={promotion.kind} published={str(publish).lower()} elapsed={elapsed_s}s"
            )
    return True


def promote_reviewed_recipe_batch(
    promotions: tuple[RecipePromotion, ...],
    *,
    scanner: Path,
    evolution_gate: Callable[[tuple[RecipePromotion, ...]], str] | None = None,
) -> str:
    """Record reviewed guidance, evaluate it, then release only promotion or quarantine.

    A missing gate is deliberately fail-closed. Callers may record anonymous guidance without
    publishing it, but no release can make changed recipe maturity available before the A/B
    evaluator has produced a durable decision.
    """

    if not promotions:
        return "nothing"
    if any(
        promotion.governance_review is None
        or not promotion.governance_review.is_file()
        for promotion in promotions
    ):
        log("RECIPE_EVOLUTION_HELD reason=missing-governance-review")
        return "held"
    if not promote_reviewed_recipes(promotions, scanner=scanner, publish=False):
        return "failed"
    if evolution_gate is None:
        return "held"
    outcome = evolution_gate(promotions)
    if outcome == "held":
        return outcome
    if outcome not in {"promote", "quarantine"}:
        return "failed"
    # Replaying the last idempotent stage with --publish releases every corpus change recorded
    # above plus the aggregate maturity/quarantine changes made by the gate. This avoids one slow
    # version bump/PyPI workflow per finding.
    return (
        outcome
        if promote_reviewed_recipes((promotions[-1],), scanner=scanner, publish=True)
        else "failed"
    )


def reviewed_negative_cases(state: dict[str, Any]) -> list[dict[str, Any]]:
    """Materialize private, peer-reviewed false positives as repository-pinned near misses."""

    cases: list[dict[str, Any]] = []
    reviews = state.get("reviews", {})
    if not isinstance(reviews, dict):
        return cases
    for review in reviews.values():
        if not isinstance(review, dict):
            continue
        verdict = review.get("verdict")
        if not isinstance(verdict, dict) or verdict.get("decision") != "delete_false_positive":
            continue
        repository = review.get("repository")
        revision = review.get("revision")
        fingerprint = review.get("fingerprint")
        if not all(
            isinstance(value, str) and value
            for value in (repository, revision, fingerprint)
        ):
            continue
        case: dict[str, Any] = {
            "repository": repository,
            "revision": revision,
            "finding_id": fingerprint,
            "scanner_fingerprint": fingerprint,
            "expected_outcome": "false_positive",
            "expected_exploitability": "not-exploitable",
            "expected_fix": False,
        }
        for key in ("class", "file", "scanner_identity"):
            value = review.get(key)
            if isinstance(value, (str, dict)) and value:
                case[key] = value
        cases.append(case)
    cases.sort(key=lambda case: (case["repository"].casefold(), case["finding_id"]))
    return cases


def stage_governance_reviews(
    promotions: tuple[RecipePromotion, ...], directory: Path
) -> None:
    """Collect receipts from current and resumed runs into one private evaluator input."""

    for promotion in promotions:
        receipt_path = promotion.governance_review
        if receipt_path is None or not receipt_path.is_file():
            raise RuntimeError(
                f"{promotion.kind} recipe promotion has no governance review"
            )
        stage = read_json(promotion.stage)
        recipe = stage.get("recipe")
        if not isinstance(recipe, dict) or not isinstance(recipe.get("id"), str):
            raise RuntimeError(f"invalid recipe stage {promotion.stage}")
        receipt = read_json(receipt_path)
        target = directory / promotion.kind / f"{recipe['id']}.json"
        if target.is_file() and read_json(target) != receipt:
            raise RuntimeError(f"conflicting governance reviews for {recipe['id']}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.parent.chmod(0o700)
        write_json(target, receipt)
        target.chmod(0o600)
    directory.chmod(0o700)


def run_recipe_evolution_gate(
    promotions: tuple[RecipePromotion, ...],
    *,
    run_dir: Path,
    state: dict[str, Any],
    args: argparse.Namespace,
) -> str:
    """Run the complete private A/B gate and return its closed release decision."""

    root_value = os.environ.get("JSSPECTOR_EVOLVE_ROOT")
    if not root_value:
        log("RECIPE_EVOLUTION_FAILED reason=missing-evolve-root")
        return "failed"
    root = Path(root_value).resolve()
    output = run_dir / "recipe-evolution"
    reviews = output / "governance-reviews"
    try:
        stage_governance_reviews(promotions, reviews)
    except RuntimeError as error:
        log(f"RECIPE_EVOLUTION_FAILED reason={error}")
        return "failed"
    negatives = reviewed_negative_cases(state)
    negative_path = output / "negative-cases.json"
    if negatives:
        write_json(negative_path, {"schema_version": 1, "cases": negatives})
        negative_path.chmod(0o600)
    workers = max(1, int(args.parallel_docker or 1))
    limit = max(1, int(os.environ.get("JSSPECTOR_RECIPE_BACKTEST_LIMIT", "12")))
    command = [
        sys.executable,
        str(root / "scripts/evolution/evaluate-recipe-evolution.py"),
        "--root",
        str(root),
        "--out",
        str(output),
        "--reviews",
        str(reviews),
        "--workers",
        str(workers),
        "--limit",
        str(limit),
        "--fix-timeout",
        str(args.fix_timeout),
    ]
    if negatives:
        command.extend(("--negative-cases", str(negative_path)))
    # Private governance inputs: reviewers' rejections of recipe-backed fixes, and the repository
    # each recipe was learned on, which must never count towards that recipe.
    peer_evidence = list(state.get("recipe_peer_evidence") or [])
    if peer_evidence:
        peer_path = output / "peer-evidence.json"
        write_json(peer_path, {"schema_version": 1, "events": peer_evidence})
        peer_path.chmod(0o600)
        command.extend(("--peer-evidence", str(peer_path)))
    origins = recipe_origins(state)
    if origins:
        origins_path = output / "recipe-origins.json"
        write_json(origins_path, origins)
        origins_path.chmod(0o600)
        command.extend(("--origins", str(origins_path)))
    environment = os.environ.copy()
    environment["SATORI_PROFILE"] = args.satori_profile
    completed = run(
        command,
        log_path=output / "coordinator.log",
        environment=environment,
        timeout_label="recipe-evolution",
    )
    decision_path = output / "decision.json"
    if not decision_path.is_file():
        log(
            f"RECIPE_EVOLUTION_FAILED exit={completed.returncode} "
            "reason=missing-decision"
        )
        return "failed"
    decision = read_json(decision_path)
    outcome = decision.get("outcome")
    publish = decision.get("publish")
    if outcome not in {"promote", "held", "quarantine", "failed"}:
        return "failed"
    if publish is not (outcome in {"promote", "quarantine"}):
        return "failed"
    emit_event(
        "recipe_evolution_finished",
        outcome=outcome,
        publish=publish,
        changed=decision.get("changed_count", 0),
        quarantined=decision.get("quarantined_count", 0),
        message=decision.get("reason"),
    )
    log(
        f"RECIPE_EVOLUTION outcome={outcome} publish={str(bool(publish)).lower()} "
        f"exit={completed.returncode}"
    )
    return str(outcome)


def queue_recipe_promotions(
    promotions: tuple[RecipePromotion, ...],
    *,
    state: dict[str, Any],
    state_path: Path,
    state_lock: threading.Lock,
    publish: bool,
    status: str = "pending",
    sync_key_value: str | None = None,
) -> tuple[str, ...]:
    """Persist promotions before executing them so release failures are resumable."""

    if status not in {"awaiting-sync", "pending"}:
        raise ValueError(f"invalid recipe promotion status: {status}")
    if status == "awaiting-sync" and not sync_key_value:
        raise ValueError("awaiting-sync recipe promotions require a sync key")
    if publish and any(
        promotion.governance_review is None
        or not promotion.governance_review.is_file()
        for promotion in promotions
    ):
        raise ValueError("published recipe promotions require a governance review")

    keys: list[str] = []
    with state_lock:
        pending = state.setdefault("recipe_promotions", {})
        for promotion in promotions:
            key = file_sha256(promotion.stage)
            keys.append(key)
            pending[key] = {
                "fingerprint": promotion.fingerprint,
                "repository": promotion.repository,
                "kind": promotion.kind,
                "stage": str(promotion.stage.resolve()),
                "attestation": str(promotion.attestation.resolve()),
                "governance_review": (
                    str(promotion.governance_review.resolve())
                    if promotion.governance_review is not None
                    else None
                ),
                "publish": publish,
                "status": status,
                "sync_key": sync_key_value,
                "queued_at": datetime.now(UTC).isoformat(),
            }
        write_json(state_path, state)
    return tuple(keys)


def activate_recipe_promotions(
    keys: tuple[str, ...],
    *,
    state: dict[str, Any],
    state_path: Path,
    state_lock: threading.Lock,
) -> None:
    """Make pre-recorded promotions runnable only after their Satori sync is durable."""

    with state_lock:
        entries = state.setdefault("recipe_promotions", {})
        synced = state.setdefault("synced", {})
        for key in keys:
            entry = entries.get(key)
            if not isinstance(entry, dict) or entry.get("status") != "awaiting-sync":
                continue
            sync_identity = entry.get("sync_key")
            confirmation = synced.get(sync_identity) if isinstance(sync_identity, str) else None
            if not isinstance(confirmation, dict) or confirmation.get("confirmed_status") != "TP":
                raise RuntimeError(
                    "recipe promotion cannot activate before Satori confirms the matching sync"
                )
            entry["status"] = "pending"
            entry["activated_at"] = datetime.now(UTC).isoformat()
        write_json(state_path, state)


def activate_confirmed_recipe_promotions(
    *,
    state: dict[str, Any],
    state_path: Path,
    state_lock: threading.Lock,
) -> tuple[str, ...]:
    """Recover a crash between Satori confirmation and recipe activation."""

    entries = state.get("recipe_promotions", {})
    synced = state.get("synced", {})
    keys = tuple(
        key
        for key, entry in entries.items()
        if isinstance(key, str)
        and isinstance(entry, dict)
        and entry.get("status") == "awaiting-sync"
        and isinstance(entry.get("sync_key"), str)
        and isinstance(synced.get(entry["sync_key"]), dict)
        and synced[entry["sync_key"]].get("confirmed_status") == "TP"
    ) if isinstance(entries, dict) and isinstance(synced, dict) else ()
    if keys:
        activate_recipe_promotions(
            keys,
            state=state,
            state_path=state_path,
            state_lock=state_lock,
        )
    return keys


def finish_recipe_promotions(
    keys: tuple[str, ...],
    *,
    state: dict[str, Any],
    state_path: Path,
    state_lock: threading.Lock,
    success: bool,
) -> None:
    """Record terminal success while retaining failed work as pending."""

    with state_lock:
        pending = state.setdefault("recipe_promotions", {})
        for key in keys:
            entry = pending.get(key)
            if not isinstance(entry, dict):
                continue
            entry["status"] = "promoted" if success else "pending"
            entry["last_attempt_at"] = datetime.now(UTC).isoformat()
        write_json(state_path, state)


def mark_recipe_promotions_recorded(
    keys: tuple[str, ...],
    *,
    state: dict[str, Any],
    state_path: Path,
    state_lock: threading.Lock,
) -> None:
    """Keep successfully merged recipes pending until one batched release pushes them."""

    with state_lock:
        pending = state.setdefault("recipe_promotions", {})
        for key in keys:
            entry = pending.get(key)
            if isinstance(entry, dict):
                entry["status"] = "recorded"
                entry["last_attempt_at"] = datetime.now(UTC).isoformat()
        write_json(state_path, state)


# The recipe corpora a promotion writes into the source checkout.
RECIPE_CORPORA = (
    "corpus/detection-recipes",
    "corpus/exploit-recipes",
    "corpus/fix-recipes",
)


def restore_recipe_corpus(root_value: str | None) -> bool:
    """Put the source checkout's recipe corpora back as committed, leaving everything else.

    Only unreleased promotions change these directories between passes, and each one is recovered
    from its retained stage by the next pass, so nothing is lost."""

    if not root_value:
        return False
    root = Path(root_value)
    if not (root / ".git").exists():
        return False
    # A pathspec git does not know fails the whole command, so only the corpora present are named.
    corpora = [corpus for corpus in RECIPE_CORPORA if (root / corpus).exists()]
    if not corpora:
        return False
    changed = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain", "--", *corpora],
        capture_output=True,
        text=True,
        check=False,
    )
    if changed.returncode or not changed.stdout.strip():
        return False
    for command in (
        ["git", "-C", str(root), "checkout", "--", *corpora],
        ["git", "-C", str(root), "clean", "-fdq", "--", *corpora],
    ):
        subprocess.run(command, capture_output=True, text=True, check=False)
    log(f"RECIPE_CORPUS_RESTORED root={root} reason=stopped-before-release")
    return True


def pending_recipe_promotions(state: dict[str, Any]) -> tuple[RecipePromotion, ...]:
    """Recover bounded, still-present stages from earlier interrupted releases."""

    recovered: list[RecipePromotion] = []
    values = state.get("recipe_promotions", {})
    if not isinstance(values, dict):
        return ()
    for entry in values.values():
        if not isinstance(entry, dict) or entry.get("status") not in {
            "pending",
            "recorded",
        }:
            continue
        fingerprint = entry.get("fingerprint")
        stage = entry.get("stage")
        attestation = entry.get("attestation")
        governance_review = entry.get("governance_review")
        if not all(
            isinstance(value, str) and value
            for value in (fingerprint, stage, attestation, governance_review)
        ):
            continue
        promotion = RecipePromotion(
            fingerprint=fingerprint,
            stage=Path(stage),
            attestation=Path(attestation),
            kind=(
                entry["kind"]
                if entry.get("kind") in {"fix", "exploit"}
                else (
                    "exploit"
                    if "exploit-stages" in Path(stage).parts
                    else "fix"
                )
            ),
            governance_review=Path(governance_review),
        )
        if (
            promotion.stage.is_file()
            and promotion.attestation.is_file()
            and promotion.governance_review.is_file()
        ):
            recovered.append(promotion)
    return tuple(recovered)


def queue_pending_synchronization(
    result: ResearchResult,
    *,
    run_dir: Path,
    state: dict[str, Any],
    state_path: Path,
    state_lock: threading.Lock,
    promotions: tuple[RecipePromotion, ...] = (),
    publish_recipes: bool = False,
) -> tuple[str, tuple[str, ...]]:
    """Persist the exact reviewed report before starting any external Satori mutation."""

    if result.report is None or result.revision is None or not result.findings:
        raise ValueError("cannot queue an incomplete Satori synchronization")
    if publish_recipes and any(
        promotion.governance_review is None
        or not promotion.governance_review.is_file()
        for promotion in promotions
    ):
        raise ValueError("published recipe promotions require a governance review")
    key = sync_key(result.repository, result.revision, result.findings)
    path = run_dir / "sync-pending" / f"{key}.json"
    write_json(path, result.report)
    promotion_keys: list[str] = []
    with state_lock:
        state.setdefault("pending_sync", {})[key] = {
            "repository": result.repository,
            "revision": result.revision,
            "security_advisories": result.security_advisories,
            "security_policy_url": result.security_policy_url,
            "contact_emails": [
                {"email": email, "source": source, "confidence": confidence}
                for email, source, confidence in result.contact_emails
            ],
            "contact_socials": [
                {"provider": provider, "url": url, "source": source}
                for provider, url, source in result.contact_socials
            ],
            "report": str(path.resolve()),
            "fix_attempted": result.fix_attempted,
            "fix_proven": result.fix_proven,
            "elapsed_s": result.elapsed_s,
            "queued_at": datetime.now(UTC).isoformat(),
        }
        recipe_entries = state.setdefault("recipe_promotions", {})
        for promotion in promotions:
            promotion_key = file_sha256(promotion.stage)
            promotion_keys.append(promotion_key)
            recipe_entries[promotion_key] = {
                "fingerprint": promotion.fingerprint,
                "kind": promotion.kind,
                "stage": str(promotion.stage.resolve()),
                "attestation": str(promotion.attestation.resolve()),
                "governance_review": (
                    str(promotion.governance_review.resolve())
                    if promotion.governance_review is not None
                    else None
                ),
                "publish": publish_recipes,
                "status": "awaiting-sync",
                "sync_key": key,
                "queued_at": datetime.now(UTC).isoformat(),
            }
        write_json(state_path, state)
    return key, tuple(promotion_keys)


def pending_synchronizations(
    state: dict[str, Any],
) -> tuple[tuple[str, ResearchResult], ...]:
    """Recover reviewed Satori work even when discovery now blacklists its repository."""

    recovered: list[tuple[str, ResearchResult]] = []
    entries = state.get("pending_sync", {})
    if not isinstance(entries, dict):
        return ()
    for key, entry in entries.items():
        if not isinstance(key, str) or not isinstance(entry, dict):
            continue
        report_path = entry.get("report")
        if not isinstance(report_path, str) or not Path(report_path).is_file():
            continue
        try:
            report = read_json(Path(report_path))
        except RuntimeError:
            continue
        findings = tuple(verified_findings(report))
        repository = entry.get("repository")
        revision = entry.get("revision")
        if (
            not isinstance(repository, str)
            or not repository
            or not isinstance(revision, str)
            or not revision
            or not findings
            or sync_key(repository, revision, findings) != key
        ):
            continue
        recovered.append(
            (
                key,
                ResearchResult(
                    repository=repository,
                    revision=revision,
                    security_advisories=str(entry.get("security_advisories", "unknown")),
                    security_policy_url=(
                        str(entry["security_policy_url"])
                        if entry.get("security_policy_url")
                        else None
                    ),
                    contact_emails=_stored_contact_emails(entry.get("contact_emails")),
                    contact_socials=_stored_contact_socials(entry.get("contact_socials")),
                    report=report,
                    findings=findings,
                    fix_attempted=bool(entry.get("fix_attempted", False)),
                    fix_proven=bool(entry.get("fix_proven", False)),
                    elapsed_s=float(entry.get("elapsed_s", 0.0)),
                ),
            )
        )
    return tuple(recovered)


def finish_pending_synchronization(
    key: str,
    *,
    state: dict[str, Any],
    state_path: Path,
    state_lock: threading.Lock,
) -> None:
    """Drop only a Satori queue entry whose TP confirmation is already durable."""

    with state_lock:
        confirmation = state.get("synced", {}).get(key)
        if not isinstance(confirmation, dict) or confirmation.get("confirmed_status") != "TP":
            raise RuntimeError("cannot finish an unconfirmed Satori synchronization")
        state.setdefault("pending_sync", {}).pop(key, None)
        write_json(state_path, state)


# The scanner build this pass verifies with (`1.1.4+5a863f0`), named on every Satori execution.
SCANNER_BUILD: str | None = None


def scanner_build(scanner: Path) -> str | None:
    """The scanner's version, with the source revision its installer records beside it."""

    try:
        completed = subprocess.run(
            [str(scanner), "--version"],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    words = completed.stdout.split()
    version = words[-1] if completed.returncode == 0 and words else None
    if version is None:
        return None
    try:
        revision = scanner.with_name(scanner.name + ".rev").read_text(encoding="utf-8").strip()
    except OSError:
        revision = ""
    if revision and all(character in "0123456789abcdef" for character in revision):
        return f"{version}+{revision[:12]}"
    return version


# Class -> (VC, VI, VA, SC, SI, SA, UI, the impact in words): the CVSS 4.0 impact of each class on
# the application and on what it reaches, and whether a victim has to act (follow a link).
CVSS_IMPACT: dict[str, tuple[str, str, str, str, str, str, str, str]] = {
    "command-injection": ("H", "H", "H", "N", "N", "N", "N", "attacker-chosen commands run on the server"),
    "code-injection": ("H", "H", "H", "N", "N", "N", "N", "attacker-supplied code runs on the server"),
    "template-injection": ("H", "H", "H", "N", "N", "N", "N", "the template engine runs attacker-supplied code"),
    "sql-injection": ("H", "L", "N", "N", "N", "N", "N", "attacker-controlled SQL reads the application's database"),
    "nosql-injection": ("H", "L", "N", "N", "N", "N", "N", "an attacker-chosen query operator reads the application's records"),
    "path-traversal": ("H", "N", "N", "N", "N", "N", "N", "the server reads attacker-chosen files"),
    "xxe": ("H", "N", "N", "N", "N", "N", "N", "the XML parser discloses attacker-chosen files"),
    "ssrf": ("N", "N", "N", "L", "L", "N", "N", "the server sends attacker-chosen requests to internal services"),
    "open-redirect": ("N", "N", "N", "L", "L", "N", "A", "the application sends its users to an attacker's site"),
    "xss": ("N", "N", "N", "L", "L", "N", "A", "attacker script runs in the victim's browser session"),
    "redos": ("N", "N", "H", "N", "N", "N", "N", "one request keeps the application busy for seconds"),
    "jwt-forgery": ("H", "H", "N", "N", "N", "N", "N", "a client signs its own token and chooses who it is"),
    "cross-origin-access": ("H", "L", "N", "N", "N", "N", "A", "any site the user visits reads the application's responses with the user's cookies"),
    "unrestricted-upload": ("N", "N", "N", "L", "L", "N", "A", "an uploaded page runs attacker script on the application's origin"),
    "mass-assignment": ("N", "H", "N", "N", "N", "N", "N", "a client sets fields of the application's records it was never meant to set"),
}
CVSS_OTHER = ("L", "L", "N", "N", "N", "N", "N", "the attacker controls a security-sensitive operation")
CVSS_PRIVILEGES = {"none-detected": ("N", "without signing in"), "user": ("L", "by a signed-in user"), "admin": ("H", "by an administrator")}


def cvss_rating(finding: Mapping[str, Any]) -> dict[str, Any] | None:
    """A CVSS 4.0 Base vector for a verified finding, from its class and the access its proof
    needed, with the score and severity CVSS derives from it when the scoring library is present."""

    exploitation = finding.get("exploitation")
    if not isinstance(exploitation, dict) or exploitation.get("outcome") != "verified":
        return None
    vc, vi, va, sc, si, sa, ui, impact = CVSS_IMPACT.get(finding_class(finding), CVSS_OTHER)
    pr, access = CVSS_PRIVILEGES.get(str(finding.get("auth") or ""), CVSS_PRIVILEGES["none-detected"])
    vector = (
        f"CVSS:4.0/AV:N/AC:L/AT:N/PR:{pr}/UI:{ui}/VC:{vc}/VI:{vi}/VA:{va}/SC:{sc}/SI:{si}/SA:{sa}"
    )
    rationale = f"reached over HTTP {access}"
    if ui == "A":
        rationale += ", once the victim follows the attacker's link"
    rating: dict[str, Any] = {"version": "4.0", "vector": vector, "rationale": f"{rationale}; {impact}"}
    try:
        from cvss import CVSS4  # type: ignore[import-not-found]

        scored = CVSS4(vector)
        rating["score"] = float(scored.base_score)
        rating["severity"] = str(scored.severity)
    except Exception:  # noqa: BLE001 - scoring is optional; the vector stands on its own
        pass
    return rating


def rated_finding(finding: Mapping[str, Any]) -> dict[str, Any]:
    """A copy of `finding` carrying its CVSS 4.0 rating, also as one line of its description."""

    rated = dict(finding)
    rating = cvss_rating(finding)
    if rating is None:
        return rated
    rated["cvss"] = rating
    if "score" in rating:
        line = (
            f"**Severity:** {rating['score']:.1f} {rating['severity']} "
            f"(CVSS 4.0 `{rating['vector']}`): {rating['rationale']}."
        )
    else:
        line = f"**CVSS 4.0:** `{rating['vector']}`: {rating['rationale']}."
    description = rated.get("description")
    rated["description"] = f"{description}\n\n{line}" if isinstance(description, str) and description else line
    return rated


def synchronize(
    result: ResearchResult,
    *,
    satori_cli: str,
    state: dict[str, Any],
    state_path: Path,
    state_lock: threading.Lock,
    require_peer_review: bool = False,
) -> bool:
    """Create one private Satori execution and expose its verified issues for reporting."""
    if result.report is None or result.revision is None or not result.findings:
        return True
    if require_peer_review:
        for finding in result.findings:
            review = finding.get("peer_review")
            if not isinstance(review, dict) or review.get("decision") not in {
                "publish_fixed",
                "publish_unfixed",
            }:
                raise RuntimeError(
                    "Satori synchronization refused a finding without approved peer review"
                )
            if review.get("finding_fingerprint") != finding.get("fingerprint"):
                raise RuntimeError("Satori synchronization peer-review identity mismatch")
    key = sync_key(result.repository, result.revision, result.findings)
    with state_lock:
        synced_state = state["synced"].get(key)
        if (
            isinstance(synced_state, dict)
            and synced_state.get("confirmed_status") == "TP"
        ):
            log(f"ALREADY_SYNCED {result.repository}@{result.revision}")
            emit_event(
                "sync_finished",
                repository=result.repository,
                success=True,
                duplicate=True,
                findings=len(result.findings),
            )
            return True

    report = filtered_report(result.report)
    report["findings"] = [rated_finding(finding) for finding in report["findings"]]
    report["security_advisories"] = result.security_advisories
    report["security_policy_url"] = result.security_policy_url
    contact_emails = [
        {"email": email, "source": source, "confidence": confidence}
        for email, source, confidence in result.contact_emails
    ]
    contact_socials = [
        {"provider": provider, "url": url, "source": source}
        for provider, url, source in result.contact_socials
    ]
    report["repository_contact_emails"] = contact_emails
    report["repository_contact_socials"] = contact_socials
    if not report["findings"]:
        raise RuntimeError(
            "verified-only synchronization received no verified findings"
        )
    try:
        existing = satori_reports_for_key(satori_cli, key)
    except RuntimeError as error:
        log(f"SYNC_LOOKUP_FAILED {result.repository}@{result.revision}: {error}")
        emit_event("sync_finished", repository=result.repository, success=False)
        return False

    if not existing:
        with tempfile.TemporaryDirectory(prefix="jsspector-verified-sync-") as temporary:
            stage = Path(temporary)
            # Satori keys structured-output parsing to the command that produced the bytes. Replay
            # the already-proven report through a tiny command named ``jsspector`` rather than
            # ``cat`` directly, so it is ingested exactly like ``jsspector scan --format json``
            # without re-running or weakening verification.
            replay = stage / "jsspector"
            replay.write_text(
                "#!/bin/sh\n"
                f"exec cat -- {shlex.quote(str(stage / 'report.json'))}\n",
                encoding="utf-8",
            )
            replay.chmod(0o700)
            replay_command = f"{shlex.quote(str(replay))} scan --format json ."
            build_name = f" ({SCANNER_BUILD})" if SCANNER_BUILD else ""
            (stage / ".satori.yml").write_text(
                "settings:\n"
                f"  name: JSSpector verified exploit{build_name}\n"
                "  video: https://youtu.be/FOX1lDDR_ro\n"
                "test:\n"
                "  run:\n"
                f"    - {json.dumps(replay_command)}\n",
                encoding="utf-8",
            )
            (stage / "report.json").write_text(
                json.dumps(report, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            command = [
                satori_cli,
                "--json",
                "local",
                str(stage),
                "--repo",
                result.repository,
                "--visibility",
                "private",
                "--tag",
                "campaign",
                "verified_research",
                "--tag",
                "repo",
                result.repository,
                "--tag",
                "revision",
                result.revision,
                "--tag",
                "security_advisories",
                result.security_advisories,
                "--tag",
                "sync_key",
                key,
                "--tag",
                "peer_review_policy",
                peer_review.POLICY if require_peer_review else "disabled",
                "--sync",
            ]
            if SCANNER_BUILD:
                command[-1:-1] = ["--tag", "scanner_build", SCANNER_BUILD]
            if result.security_policy_url:
                command[-1:-1] = [
                    "--tag",
                    "security_policy_url",
                    result.security_policy_url,
                ]
            if contact_emails:
                command[-1:-1] = [
                    "--tag",
                    "repository_contact_emails",
                    json.dumps(contact_emails, separators=(",", ":")),
                ]
            if contact_socials:
                command[-1:-1] = [
                    "--tag",
                    "repository_contact_socials",
                    json.dumps(contact_socials, separators=(",", ":")),
                ]
            synced = run(command, capture=True)
        if synced.returncode:
            status, message = preflight.satori_error(synced.stdout or "", synced.stderr or "")
            log(
                f"SYNC_FAILED {result.repository}@{result.revision} "
                f"exit={synced.returncode}: {message or 'no error text'}"
            )
            emit_event(
                "sync_finished", repository=result.repository, success=False, error=message
            )
            if status in preflight.SATORI_ACCOUNT_STATUSES:
                # The account itself is refused (login, plan, permission): every later sync would
                # fail the same way after hours of verification. Stop with the findings kept in
                # sync-pending so they can be published once the account is fixed.
                request_shutdown(
                    message=f"Satori refused the account for every sync ({message}); "
                    "fix the account and run again"
                )
            return False
    else:
        log(f"SYNC_RESUME {result.repository}@{result.revision}")

    materialized = wait_for_satori_issues(
        satori_cli,
        key,
        repository=result.repository,
        expected=len(result.findings),
    )
    if materialized is None:
        log(f"SYNC_ISSUES_TIMEOUT {result.repository}@{result.revision}")
        emit_event("sync_finished", repository=result.repository, success=False)
        return False
    execution_id, issues = materialized

    try:
        confirmed = confirm_satori_issues_true_positive(
            satori_cli,
            execution_id,
            issues,
            repository=result.repository,
        )
    except RuntimeError as error:
        log(f"SYNC_CONFIRM_FAILED {result.repository}@{result.revision}: {error}")
        emit_event("sync_finished", repository=result.repository, success=False)
        return False
    if not confirmed:
        log(f"SYNC_CONFIRM_TIMEOUT {result.repository}@{result.revision}")
        emit_event("sync_finished", repository=result.repository, success=False)
        return False

    with state_lock:
        state["synced"][key] = {
            "repository": result.repository,
            "revision": result.revision,
            "fingerprints": sorted(
                finding["fingerprint"] for finding in result.findings
            ),
            "execution_id": execution_id,
            "synced_at": datetime.now(UTC).isoformat(),
            "confirmed_status": "TP",
            "confirmed_at": datetime.now(UTC).isoformat(),
        }
        write_json(state_path, state)
    log(
        f"SYNCED_PRIVATE {result.repository}@{result.revision} "
        f"verified={len(result.findings)}"
    )
    emit_event(
        "sync_finished",
        repository=result.repository,
        success=True,
        findings=len(result.findings),
    )
    return True


def _satori_json(command: list[str]) -> dict[str, Any]:
    """Run one read-only Satori query and decode its JSON envelope."""
    completed = run(command, capture=True, echo_capture=False)
    if completed.returncode:
        raise RuntimeError(f"Satori query exited {completed.returncode}")
    if preflight.satori_empty_listing(completed.stdout or ""):
        return {"total": 0, "items": []}
    try:
        payload = _first_json(completed.stdout or "")
    except (json.JSONDecodeError, ValueError) as error:
        raise RuntimeError("Satori query returned no JSON") from error
    if not isinstance(payload, dict):
        raise RuntimeError("Satori query returned a non-object JSON value")
    return payload


def satori_reports_for_key(satori_cli: str, key: str) -> list[dict[str, Any]]:
    """Find the external idempotency marker before creating another execution."""
    payload = _satori_json(
        [
            satori_cli,
            "--json",
            "reports",
            "search",
            "--tag",
            f"sync_key:{key}",
            "--quantity",
            "10",
        ]
    )
    items = payload.get("items")
    if not isinstance(items, list):
        raise RuntimeError("Satori report search returned no items array")
    return [item for item in items if isinstance(item, dict)]


def satori_issues(satori_cli: str, execution_id: str) -> list[dict[str, Any]]:
    """Read the findings materialized for one synchronized execution."""
    payload = _satori_json(
        [
            satori_cli,
            "--json",
            "issues",
            execution_id,
            "--quantity",
            "100",
        ]
    )
    items = payload.get("items")
    if not isinstance(items, list):
        raise RuntimeError("Satori issues query returned no items array")
    return [item for item in items if isinstance(item, dict)]


def wait_for_satori_issues(
    satori_cli: str,
    key: str,
    *,
    repository: str,
    expected: int,
    timeout_s: int = 120,
) -> tuple[str, list[dict[str, Any]]] | None:
    """Wait until Satori has materialized every verified finding as exploitable."""
    deadline = time.monotonic() + timeout_s
    while not SHUTDOWN.is_set() and time.monotonic() < deadline:
        try:
            reports = satori_reports_for_key(satori_cli, key)
            for report in reports:
                execution_id = report.get("id")
                if not isinstance(execution_id, str):
                    continue
                issues = satori_issues(satori_cli, execution_id)
                if len(issues) != expected:
                    continue
                if all(
                    issue.get("source") == "TOOL"
                    and issue.get("exploitability") == "EXPLOITABLE"
                    and issue.get("repository") == repository
                    for issue in issues
                ):
                    return execution_id, issues
        except RuntimeError as error:
            log(f"SYNC_ISSUES_PENDING {repository}: {error}")
        SHUTDOWN.wait(2)
    return None


def confirm_satori_issues_true_positive(
    satori_cli: str,
    execution_id: str,
    issues: list[dict[str, Any]],
    *,
    repository: str,
    timeout_s: int = 30,
) -> bool:
    """Promote verified online findings to TP and confirm they are reportable.

    The dashboard's ``/issues`` inbox intentionally defaults to true positives.
    Online verification already proved exploitation, so leaving these findings in
    the ingestion default ``OPEN`` state makes a successfully synchronized issue
    invisible.  The mutation is idempotent and is confirmed with a fresh read
    before the synchronization is recorded as complete.
    """
    finding_ids: set[str] = set()
    for issue in issues:
        finding_id = issue.get("id")
        if not isinstance(finding_id, str) or not finding_id:
            raise RuntimeError("materialized Satori issue has no finding id")
        if (
            issue.get("source") != "TOOL"
            or issue.get("exploitability") != "EXPLOITABLE"
            or issue.get("repository") != repository
        ):
            raise RuntimeError("materialized Satori issue failed the verified gate")
        finding_ids.add(finding_id)
        if issue.get("status") == "TP":
            continue
        promoted = run(
            [
                satori_cli,
                "issue",
                finding_id,
                "status",
                "TP",
            ],
            capture=True,
            echo_capture=False,
        )
        if promoted.returncode:
            raise RuntimeError(
                f"Satori status update for {finding_id} exited {promoted.returncode}"
            )

    deadline = time.monotonic() + timeout_s
    while not SHUTDOWN.is_set() and time.monotonic() < deadline:
        current = satori_issues(satori_cli, execution_id)
        confirmed_ids = {
            issue.get("id")
            for issue in current
            if issue.get("status") == "TP"
            and issue.get("source") == "TOOL"
            and issue.get("exploitability") == "EXPLOITABLE"
            and issue.get("repository") == repository
        }
        if confirmed_ids == finding_ids:
            return True
        SHUTDOWN.wait(1)
    return False


def parse_duration(value: str) -> int:
    """Parse a compact discovery lookback such as 45m, 24h or 7d."""
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    normalized = value.strip().lower()
    unit = normalized[-1:] if normalized[-1:] in units else "s"
    number = normalized[:-1] if normalized[-1:] in units else normalized
    try:
        seconds = int(number) * units[unit]
    except ValueError as error:
        raise argparse.ArgumentTypeError(
            f"bad duration {value!r}; use e.g. 24h"
        ) from error
    if seconds <= 0:
        raise argparse.ArgumentTypeError("duration must be positive")
    return seconds


def positive(value: str) -> int:
    """Argparse type for bounded worker and attempt counts."""
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected a positive integer") from error
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def utilization(value: str) -> float:
    """Argparse type for a whole-host utilization target."""
    try:
        number = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected a fraction such as 0.8") from error
    if not 0.1 <= number <= 0.95:
        raise argparse.ArgumentTypeError("expected a fraction between 0.1 and 0.95")
    return number


def non_negative(value: str) -> int:
    """Argparse type for optional attempts where zero disables the step."""
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected a non-negative integer") from error
    if number < 0:
        raise argparse.ArgumentTypeError("expected a non-negative integer")
    return number


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Verified-only online controller command line."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--since", type=parse_duration, default=DEFAULT_SINCE_SECONDS)
    parser.add_argument(
        "--min-forks",
        type=int,
        default=0,
        help="minimum fork count; 0 includes repositories with no forks (default: 0)",
    )
    parser.add_argument(
        "--limit", type=int, default=0, help="0 scans every discovered repo"
    )
    parser.add_argument(
        "--max-repo-size-mb",
        type=positive,
        default=100,
        help="skip repositories larger than this GitHub size (default: 100 MiB)",
    )
    parser.add_argument("--language", default="JavaScript")
    parser.add_argument("--pvr", choices=discover.PVR_MODES, default="off")
    parser.add_argument(
        "--all-candidates",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="include every zero-star repository, for both users and organizations",
    )
    parser.add_argument(
        "--repos-file",
        type=Path,
        help="use this deterministic owner/repo inventory instead of GitHub Search",
    )
    parser.add_argument("--pvr-parallel", type=positive, default=8)
    parser.add_argument(
        "--static-parallel",
        type=positive,
        default=None,
        help="concurrent one-thread static scans (default: auto, at least 12)",
    )
    parser.add_argument(
        "--max-checkouts",
        type=positive,
        default=None,
        help=(
            "maximum run-owned repository checkouts retained across static analysis "
            "and verification (default: auto, at least 24)"
        ),
    )
    parser.add_argument(
        "--parallel-no-ai",
        type=positive,
        default=None,
        help="deterministic verification workers (default: auto, Docker slots minus the AI lane)",
    )
    parser.add_argument("--parallel-ai", type=positive, default=2)
    parser.add_argument(
        "--parallel-docker",
        type=positive,
        default=None,
        help=(
            "global Docker verification cap shared by both lanes (default: auto, sized "
            "from this host's free CPU and memory)"
        ),
    )
    parser.add_argument(
        "--target-utilization",
        type=utilization,
        default=resources.DEFAULT_TARGET,
        help="whole-host CPU and memory share auto-sizing aims for (default: 0.8)",
    )
    parser.add_argument(
        "--no-governor",
        action="store_true",
        help="keep auto-sized worker counts fixed instead of adjusting them to the target",
    )
    parser.add_argument(
        "--estimate",
        action="store_true",
        help="print the concurrency this host supports and exit without running a pass",
    )
    parser.add_argument(
        "--calibrate",
        action="store_true",
        help=(
            "measure verification cost on this host with a local, fix-free, deterministic "
            "pass and save the host profile"
        ),
    )
    parser.add_argument(
        "--calibrate-minutes",
        type=positive,
        default=30,
        help="measured calibration window after the first verification starts (default: 30)",
    )
    parser.add_argument(
        "--profile",
        type=Path,
        default=None,
        help="host profile written by --calibrate (default: ~/.config/jsspector/online-profile.json)",
    )
    parser.add_argument(
        "--min-free-gb",
        type=non_negative,
        default=100,
        help="stop safely if Docker GC cannot preserve this much host disk (default: 100)",
    )
    parser.add_argument(
        "--docker-cache-gb",
        type=positive,
        default=20,
        help="maximum BuildKit cache retained by online GC (default: 20)",
    )
    parser.add_argument(
        "--docker-gc-every",
        type=positive,
        default=8,
        help="run Docker storage GC after this many verifications (default: 8)",
    )
    parser.add_argument("--scan-threads", type=positive, default=1)
    parser.add_argument("--verify-threads", type=positive, default=2)
    parser.add_argument(
        "--clone-timeout",
        type=positive,
        default=120,
        help="deadline for the one reusable shallow checkout per repository (default: 120s)",
    )
    parser.add_argument("--static-timeout", type=positive, default=600)
    parser.add_argument(
        "--verify-startup-timeout",
        type=positive,
        default=180,
        help="build/start ceiling for one selected candidate (default: 180s)",
    )
    parser.add_argument(
        "--verify-candidate-soft-timeout",
        type=positive,
        default=180,
        help="idle candidate decision point (default: 180s)",
    )
    parser.add_argument(
        "--verify-candidate-hard-timeout",
        type=positive,
        default=180,
        help=(
            "ceiling for a candidate whose requests never reached its sink (default: 180s; "
            "every verified exploit showed its first sink hit within about a minute)"
        ),
    )
    parser.add_argument(
        "--verify-timeout",
        type=positive,
        default=900,
        help="normal wall-clock exploitation budget per repository (default: 900s)",
    )
    parser.add_argument(
        "--verify-extended-timeout",
        type=positive,
        default=1800,
        help="repository budget after positive evidence (default: 1800s)",
    )
    parser.add_argument("--max-candidates", type=positive, default=5)
    parser.add_argument("--ai-candidates", type=positive, default=20)
    parser.add_argument(
        "--ai-attempts",
        type=positive,
        default=1,
        help="bounded Claude ranking attempts per AI-lane repository (default: 1)",
    )
    parser.add_argument("--ai-model", default="claude-sonnet-5-5")
    parser.add_argument("--ai-timeout", type=positive, default=60)
    parser.add_argument(
        "--fix-attempts",
        type=non_negative,
        default=0,
        help="best-effort Sonnet fix attempts after proof; 0 disables fixing",
    )
    parser.add_argument(
        "--fix-timeout",
        type=positive,
        default=1200,
        help="LLM fix budget after verified exploitation (default: 1200s)",
    )
    parser.add_argument(
        "--fix-orchestrated-timeout",
        type=non_negative,
        default=600,
        help=(
            "additional orchestrated recovery budget after ordinary fixing fails "
            "(default: 600s)"
        ),
    )
    parser.add_argument("--fix-model", default="claude-sonnet-5-5")
    parser.add_argument(
        "--learn-fixes",
        action="store_true",
        help=(
            "record peer-reviewed exploit recipes and dynamically proven fix recipes in "
            "JSSpector's local corpora"
        ),
    )
    parser.add_argument(
        "--peer-review",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "require an adversarial Opus review before Satori synchronization and recipe "
            "promotion (default: enabled)"
        ),
    )
    parser.add_argument(
        "--peer-review-mode",
        choices=("enforce", "shadow"),
        default="enforce",
        help=(
            "enforce blocks publication on the verdict; shadow records verdicts without "
            "publishing or evolving (default: enforce)"
        ),
    )
    parser.add_argument(
        "--peer-review-timeout",
        type=positive,
        default=600,
        help="hard wall-clock peer-review ceiling per verified finding (default: 600s)",
    )
    parser.add_argument(
        "--peer-review-fix-retry",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "when reviewers confirm an exploit but reject its proven fix, verify it once more "
            "with their objections as fix feedback and review the new fix (default: enabled)"
        ),
    )
    parser.add_argument(
        "--parallel-peer-review",
        type=positive,
        default=1,
        help="concurrent Opus peer-review coordinators (default: 1)",
    )
    parser.add_argument("--peer-review-model", default="claude-opus-5-5")
    parser.add_argument(
        "--peer-review-reasoning",
        choices=("low", "medium", "high", "xhigh", "max"),
        default="medium",
    )
    parser.add_argument("--claude-cli", default="claude", help=argparse.SUPPRESS)
    parser.add_argument(
        "--run-minutes",
        type=positive,
        help=(
            "bound a production run to this many minutes while retaining Satori sync and "
            "recipe evolution"
        ),
    )
    parser.add_argument(
        "--run-drain-minutes",
        type=positive,
        default=15,
        help="minutes reserved to drain in-flight work before a production deadline (default: 15)",
    )
    parser.add_argument(
        "--experiment-minutes",
        type=positive,
        help=(
            "run a bounded shadow experiment for this many minutes; new work stops before "
            "the final drain window"
        ),
    )
    parser.add_argument(
        "--experiment-drain-minutes",
        type=positive,
        default=30,
        help="minutes reserved to drain in-flight work in an experiment (default: 30)",
    )
    parser.add_argument(
        "--experiment-id",
        help="stable label included in experiment artifacts and metrics",
    )
    parser.add_argument(
        "--preflight",
        action="store_true",
        help=(
            "check every account and tool this pass would use (GitHub, Docker, Claude, "
            "Satori, git push for evolve), say whether the environment is ready, and exit"
        ),
    )
    parser.add_argument("--scanner", type=Path, default=DEFAULT_SCANNER)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--satori-cli", default="satori-v2")
    parser.add_argument(
        "--satori-profile",
        default=None,
        help="Satori credential profile (default: $SATORI_PROFILE, else the `default` profile)",
    )
    parser.add_argument(
        "--satori-sync",
        action="store_true",
        help="create private Satori reports for verified exploits only",
    )
    args = parser.parse_args(argv)
    # Same selection as satori-v2 itself, so the account is configured locally, never in code.
    args.satori_profile = (
        args.satori_profile or os.environ.get("SATORI_PROFILE") or "default"
    )
    if args.min_forks < 0:
        parser.error("--min-forks must be non-negative")
    if args.limit < 0:
        parser.error("--limit must be non-negative")
    if args.verify_candidate_hard_timeout < args.verify_candidate_soft_timeout:
        parser.error("--verify-candidate-hard-timeout must be at least the soft timeout")
    if args.verify_extended_timeout < args.verify_timeout:
        parser.error("--verify-extended-timeout must be at least --verify-timeout")
    if args.estimate and args.calibrate:
        parser.error("--estimate and --calibrate are mutually exclusive")
    if args.preflight and (args.estimate or args.calibrate):
        parser.error("--preflight cannot be combined with --estimate or --calibrate")
    if args.run_minutes is not None and args.experiment_minutes is not None:
        parser.error("--run-minutes and --experiment-minutes are mutually exclusive")
    if args.run_minutes is not None and args.run_drain_minutes >= args.run_minutes:
        parser.error("--run-drain-minutes must be smaller than --run-minutes")
    if (
        args.experiment_minutes is not None
        and args.experiment_drain_minutes >= args.experiment_minutes
    ):
        parser.error("--experiment-drain-minutes must be smaller than --experiment-minutes")
    # A calibration measures hardware: it never publishes, fixes or spends Sonnet usage.
    args.ai_lane = not args.calibrate
    if args.calibrate:
        args.satori_sync = False
        args.fix_attempts = 0
        args.learn_fixes = False
        args.peer_review = False
    if args.experiment_minutes is not None:
        # An experiment measures the complete local pipeline without creating account state or
        # publishing recipes.  The same artifacts are replayed in a later enforce-mode epoch.
        args.peer_review = True
        args.peer_review_mode = "shadow"
        args.satori_sync = False
        args.learn_fixes = False
    # Shadow experiments still exclude repositories already present in the Satori account.  This
    # is read-only and keeps repeated epochs focused on genuinely unseen targets.
    args.satori_blacklist = args.satori_sync or args.experiment_minutes is not None
    if not args.peer_review and (args.satori_sync or args.learn_fixes):
        parser.error(
            "--no-peer-review is local diagnostics only and cannot synchronize or evolve"
        )
    if args.learn_fixes and not args.satori_sync:
        parser.error("--learn-fixes requires --satori-sync")
    return args


def candidates_from_file(
    path: Path,
    *,
    args: argparse.Namespace,
    state: dict[str, Any],
    remote_blacklist: frozenset[str],
    run_dir: Path,
    on_found: Callable[[discover.Candidate], None] | None = None,
) -> tuple[list[discover.Candidate], dict[str, Any]]:
    """Load a stable inventory and apply the requested PVR policy once."""
    inventory = path.expanduser().resolve()
    if not inventory.is_file():
        raise SystemExit(f"repository inventory not found: {inventory}")
    lines = [
        line.strip()
        for line in inventory.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    json_lines = [line.startswith("{") for line in lines]
    if any(json_lines) and not all(json_lines):
        raise SystemExit("repository inventory cannot mix names and pinned JSON records")
    if lines and all(json_lines):
        wanted: list[discover.Candidate] = []
        seen: set[str] = set()
        oversized: list[str] = []
        for line in lines:
            try:
                item = json.loads(line)
            except json.JSONDecodeError as error:
                raise SystemExit(f"invalid pinned inventory JSON: {error}") from error
            repository = item.get("repository") if isinstance(item, dict) else None
            revision = item.get("revision") if isinstance(item, dict) else None
            if not isinstance(repository, str) or not repository or not isinstance(revision, str):
                raise SystemExit("pinned inventory records need repository and revision")
            key = repository.casefold()
            if key in seen:
                continue
            seen.add(key)
            size_kb = int(item.get("size_kb") or 0)
            if size_kb > args.max_repo_size_mb * 1024:
                oversized.append(repository)
                continue
            candidate = discover.Candidate(
                repo=repository,
                stars=int(item.get("stars") or 0),
                forks=int(item.get("forks") or 0),
                size_kb=size_kb,
                security_advisories=str(item.get("security_advisories") or "unknown"),
                security_policy_url=(
                    str(item["security_policy_url"])
                    if item.get("security_policy_url")
                    else None
                ),
                contact_emails=_stored_contact_emails(item.get("contact_emails")),
                contact_socials=_stored_contact_socials(item.get("contact_socials")),
                revision=revision,
            )
            wanted.append(candidate)
            if on_found is not None:
                on_found(candidate)
            emit_event(
                "discovery_progress",
                repository=repository,
                found=len(wanted),
                checked=len(wanted) + len(oversized),
                pinned=True,
            )
            if args.limit and len(wanted) >= args.limit:
                break
        (run_dir / "repos.txt").write_text(
            "".join(f"{candidate.repo}\n" for candidate in wanted), encoding="utf-8"
        )
        (run_dir / "checked.txt").write_text("", encoding="utf-8")
        (run_dir / "pvr-errors.txt").write_text("", encoding="utf-8")
        (run_dir / "oversized.txt").write_text(
            "".join(f"{repository}\n" for repository in oversized), encoding="utf-8"
        )
        return (
            wanted,
            {
                "source": str(inventory),
                "source_total": len(lines),
                "inventory": len(wanted) + len(oversized),
                "found": len(wanted),
                "pvr_filtered": 0,
                "pvr_errors": 0,
                "oversized": len(oversized),
                "pinned": True,
            },
        )
    repositories = []
    seen = set()
    completed = {
        repository.casefold()
        for repository in completed_repositories(state) | remote_blacklist
    }
    for repository in lines:
        if repository in seen:
            continue
        seen.add(repository)
        if repository.casefold() not in completed:
            repositories.append(repository)
    pool = github_pool(on_status=lambda message: log(f"DISCOVERY {message}"))
    wanted: list[discover.Candidate] = []
    rejected = []
    pvr_errors = []
    pvr_workers = min(args.pvr_parallel, pool.recommended_parallelism)
    batch_size = max(64, pvr_workers * 8)
    pvr_executor = ThreadPoolExecutor(max_workers=pvr_workers)
    oversized = []
    try:
        for offset in range(0, len(repositories), batch_size):
            if ADMISSION_CLOSED.is_set() or SHUTDOWN.is_set():
                break
            if args.limit and len(wanted) >= args.limit:
                break
            log(
                f"REPOS_FILE checking {min(offset + batch_size, len(repositories))}/"
                f"{len(repositories)} (metadata and private vulnerability reporting)"
            )
            batch = repositories[offset:offset + batch_size]
            metadata = list(pvr_executor.map(pool.repository, batch))
            statuses = (
                [None] * len(batch)
                if args.pvr == "any"
                else list(pvr_executor.map(pool.has_pvr, batch))
            )
            for repository, info, enabled in zip(batch, metadata, statuses, strict=True):
                if ADMISSION_CLOSED.is_set() or SHUTDOWN.is_set():
                    break
                if args.limit and len(wanted) >= args.limit:
                    break
                if info is None:
                    pvr_errors.append(repository)
                    continue
                size_kb = int(info.get("size") or 0)
                if size_kb > args.max_repo_size_mb * 1024:
                    oversized.append(repository)
                    continue
                if args.pvr == "any":
                    keep = True
                    advisory_state = "unknown"
                elif enabled is None:
                    pvr_errors.append(repository)
                    continue
                else:
                    keep = enabled if args.pvr == "on" else not enabled
                    advisory_state = "enabled" if enabled else "disabled"
                if keep:
                    candidate = discover.Candidate(
                        repo=repository,
                        stars=int(info.get("stargazers_count") or 0),
                        forks=int(info.get("forks_count") or 0),
                        size_kb=size_kb,
                        security_advisories=advisory_state,
                    )
                    wanted.append(candidate)
                    if on_found is not None:
                        on_found(candidate)
                else:
                    rejected.append(repository)
                emit_event(
                    "discovery_progress",
                    repository=repository,
                    found=len(wanted),
                    checked=len(wanted) + len(rejected) + len(pvr_errors),
                )
    finally:
        pvr_executor.shutdown()
    (run_dir / "repos.txt").write_text(
        "".join(f"{candidate.repo}\n" for candidate in wanted), encoding="utf-8"
    )
    (run_dir / "checked.txt").write_text(
        "".join(f"{repository}\n" for repository in rejected), encoding="utf-8"
    )
    (run_dir / "pvr-errors.txt").write_text(
        "".join(f"{repository}\n" for repository in pvr_errors), encoding="utf-8"
    )
    (run_dir / "oversized.txt").write_text(
        "".join(f"{repository}\n" for repository in oversized), encoding="utf-8"
    )
    return (
        wanted,
        {
            "source": str(inventory),
            "source_total": len(repositories),
            "inventory": len(wanted) + len(rejected) + len(pvr_errors),
            "found": len(wanted),
            "pvr_filtered": len(rejected),
            "pvr_errors": len(pvr_errors),
            "oversized": len(oversized),
        },
    )


def discover_candidates(
    *,
    args: argparse.Namespace,
    state: dict[str, Any],
    remote_blacklist: frozenset[str],
    run_dir: Path,
    on_found: Callable[[discover.Candidate], None] | None = None,
) -> tuple[list[discover.Candidate], dict[str, Any]]:
    """Use the existing exhaustive, time-windowed GitHub discovery engine."""
    def progress(message: str) -> None:
        log(f"DISCOVERY {message}")
        emit_event("discovery_status", message=message)

    pool = github_pool(on_status=progress)
    cfg = discover.Config(
        language=args.language,
        limit=args.limit,
        min_forks=args.min_forks,
        max_repo_size_kb=args.max_repo_size_mb * 1024,
        since_seconds=args.since,
        all_candidates=args.all_candidates,
        pvr_mode=args.pvr,
        pvr_parallel=args.pvr_parallel,
        out=run_dir,
        exclude=completed_repositories(state) | remote_blacklist,
        should_stop=lambda: SHUTDOWN.is_set() or ADMISSION_CLOSED.is_set(),
        on_progress=progress,
    )
    discovery = discover.Discovery(pool, cfg)
    candidates: list[discover.Candidate] = []

    def found(candidate: discover.Candidate) -> None:
        candidates.append(candidate)
        if on_found is not None:
            on_found(candidate)
        emit_event(
            "discovery_progress",
            repository=candidate.repo,
            found=len(candidates),
        )

    metrics = discovery.run(on_found=found)
    return candidates, metrics


# The Sonnet lane ranks each repository before verifying it and has few workers. When this many
# repositories per worker already wait for it, new ones go to the deterministic lane instead: a
# lane that falls behind would otherwise hold the whole checkout budget and starve the rest.
AI_OVERFLOW_PER_WORKER = 2


def lane_with_overflow(
    index: int, args: argparse.Namespace, ai_queued: int
) -> tuple[str, bool]:
    """(lane, overflowed): the stable assignment, unless the Sonnet lane is behind."""
    lane = choose_lane(index, args)
    if lane == "ai" and ai_queued >= AI_OVERFLOW_PER_WORKER * args.parallel_ai:
        return "no-ai", True
    return lane, False


def choose_lane(index: int, args: argparse.Namespace) -> str:
    """Stable weighted assignment independent of completion timing."""
    if not getattr(args, "ai_lane", True):
        return "no-ai"
    workers = args.parallel_no_ai + args.parallel_ai
    return "no-ai" if index % workers < args.parallel_no_ai else "ai"


@dataclass(frozen=True)
class Capacity:
    """How this pass was sized, and how it adapts while it runs."""

    host: resources.Host
    costs: resources.Costs
    plan: resources.Plan
    governed: bool
    calibration: resources.Calibration | None
    profile_path: Path
    notes: tuple[str, ...]


def plan_capacity(args: argparse.Namespace, out: Path) -> Capacity:
    """Resolve every auto-sized worker count in place from the resources free right now.

    Costs come from this host's calibration profile when one matches the hardware, else from the
    built-in model. Explicit counts are kept; the governor only runs when the Docker and
    deterministic counts are both automatic, so an operator's fixed numbers stay fixed.
    """
    host = resources.probe_host(out)
    profile_path = (args.profile or resources.default_profile_path()).expanduser()
    costs, note = resources.load_profile(profile_path, host)
    notes = (note,) if note else ()
    costs = costs or resources.Costs()
    plan = resources.estimate(
        host,
        costs,
        target=args.target_utilization,
        parallel_ai=args.parallel_ai,
        ai_lane=args.ai_lane,
        static_parallel=args.static_parallel,
        max_checkouts=args.max_checkouts,
        parallel_no_ai=args.parallel_no_ai,
        parallel_docker=args.parallel_docker,
        max_repo_size_mb=args.max_repo_size_mb,
    )
    calibration = None
    if args.calibrate:
        high = plan.parallel_docker
        low = max(1, round(high / 2))
        high = max(high, low + resources.MIN_FIT_SPREAD)
        calibration = resources.Calibration(
            low=low, high=high, window_s=args.calibrate_minutes * 60.0
        )
        # Size the pools for the high level; the monitor starts the slots at the low one.
        plan = replace(
            plan,
            parallel_docker=high,
            parallel_no_ai=high,
            docker_ceiling=max(plan.docker_ceiling, high),
            max_checkouts=max(
                plan.max_checkouts,
                plan.static_parallel + resources.QUEUE_PER_SLOT * high,
            ),
        )
    governed = bool(
        not args.no_governor
        and calibration is None
        and args.parallel_docker is None
        and args.parallel_no_ai is None
    )
    args.static_parallel = plan.static_parallel
    args.max_checkouts = plan.max_checkouts
    args.parallel_no_ai = plan.parallel_no_ai
    args.parallel_ai = plan.parallel_ai
    args.parallel_docker = plan.parallel_docker
    args.ai_lane = args.ai_lane and plan.parallel_ai > 0
    return Capacity(
        host=host,
        costs=costs,
        plan=plan,
        governed=governed,
        calibration=calibration,
        profile_path=profile_path,
        notes=notes,
    )


def main(argv: list[str] | None = None) -> int:
    """Discover, scan, and run separate deterministic and Claude-ranked lanes."""
    global EVENT_RECORDER, LOG_PATH, SCANNER_BUILD
    SHUTDOWN.clear()
    ADMISSION_CLOSED.clear()
    EXPERIMENT_DEADLINE_REACHED.clear()
    RUN_DEADLINE_REACHED.clear()
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, request_shutdown)
        signal.signal(signal.SIGTERM, request_shutdown)
    args = parse_args(argv)
    os.environ["SATORI_PROFILE"] = args.satori_profile
    scanner = args.scanner.expanduser().resolve()
    if not scanner.is_file():
        raise SystemExit(
            f"scanner not found: {scanner}; build JSSpector or set JSSPECTOR_BINARY"
        )
    SCANNER_BUILD = scanner_build(scanner)
    capacity = plan_capacity(args, args.out.expanduser().resolve())
    if args.estimate:
        for note in capacity.notes:
            print(f"jsspector: {note}", file=sys.stderr)
        print(
            resources.render_plan(
                capacity.host,
                capacity.costs,
                capacity.plan,
                target=args.target_utilization,
                governed=capacity.governed,
                ai_lane=args.ai_lane,
            ),
            flush=True,
        )
        return 0
    # Every account the pass will use is proven before it discovers anything: a pass that would
    # only find out hours later that Claude, Satori or git push is unavailable never starts.
    report = environment_preflight(args)
    if args.preflight:
        print(preflight.render(report), flush=True)
        return 0 if report.ready else 1
    if not report.ready:
        raise SystemExit(preflight.render(report))
    if args.satori_blacklist:
        satori_cli = shutil.which(args.satori_cli)
        if satori_cli is None:
            raise SystemExit(f"Satori CLI not found: {args.satori_cli}")
        auth = subprocess.run(
            [satori_cli, "whoami"],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if auth.returncode:
            raise SystemExit("Satori CLI is not authenticated")
    else:
        satori_cli = args.satori_cli

    out = args.out.expanduser().resolve()
    _run_lock = acquire_run_lock(out)
    if sys.platform == "darwin":
        # The online tree contains hundreds of short-lived dependency checkouts. Indexing them can
        # consume more CPU than verification and provides no value to Spotlight searches.
        (out / ".metadata_never_index").touch(exist_ok=True)
    state_path = out / "state.json"
    state = read_state(state_path)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    run_label = f"online_{stamp}_{os.getpid()}"
    run_dir = out / "runs" / stamp
    run_dir.mkdir(parents=True, exist_ok=False)
    if args.calibrate or args.experiment_minutes is not None:
        # Calibration and shadow epochs are isolated treatments. They may read the remote Satori
        # blacklist, but they neither mark production repositories complete nor reuse prior review
        # cache entries; a later epoch can therefore replay the same frozen inventory.
        state_path = run_dir / "state.json"
        state = read_state(state_path)
    held_legacy_promotions = hold_unrecoverable_recipe_promotions(state)
    load_class_yield(state, out / "runs", run_dir)
    write_json(state_path, state)
    LOG_PATH = run_dir / "online.log"
    EVENT_RECORDER = experiment.EventRecorder(
        run_dir / "events.jsonl",
        experiment_id=args.experiment_id or stamp,
        policy_version=peer_review.POLICY,
    )
    if held_legacy_promotions:
        reasons: dict[str, int] = {}
        for _key, reason in held_legacy_promotions:
            reasons[reason] = reasons.get(reason, 0) + 1
        log(
            f"RECIPE_LEGACY_HELD count={len(held_legacy_promotions)} "
            f"reasons={json.dumps(reasons, sort_keys=True, separators=(',', ':'))}"
        )
        emit_event(
            "recipe_legacy_held",
            count=len(held_legacy_promotions),
            reasons=reasons,
        )
    snapshot_configuration = dict(vars(args))
    # Epoch identity belongs in the snapshot metadata, not in the configuration hash: two runs
    # with different names but identical policy must compare as the same experiment treatment.
    snapshot_configuration.pop("experiment_id", None)
    snapshot_configuration["runtime_fingerprints"] = {
        "scanner_sha256": file_sha256(scanner),
        "controller_sha256": file_sha256(Path(__file__).resolve()),
        "peer_review_sha256": file_sha256(Path(peer_review.__file__).resolve()),
        "experiment_sha256": file_sha256(Path(experiment.__file__).resolve()),
    }
    for note in capacity.notes:
        log(f"CAPACITY_NOTE {note}")
    plan = capacity.plan
    log(
        f"CAPACITY host={capacity.host.cpu_model!r} cpus={capacity.host.logical_cpus} "
        f"capacity={capacity.host.capacity_cpus:g} busy={capacity.host.busy_cpus:g} "
        f"memory_gib={capacity.host.mem_total_gib:g} "
        f"available_gib={capacity.host.mem_available_gib:g} docker={capacity.host.docker} "
        f"costs={capacity.costs.source!r} target={args.target_utilization:g} "
        f"docker_slots={plan.parallel_docker} floor={plan.docker_floor} "
        f"ceiling={plan.docker_ceiling} limited_by={plan.limited_by} "
        f"governed={capacity.governed} calibrate={args.calibrate}"
    )
    write_json(
        run_dir / "capacity.json",
        {
            "host": asdict(capacity.host),
            "costs": asdict(capacity.costs),
            "plan": asdict(plan),
            "target": args.target_utilization,
            "governed": capacity.governed,
            "calibration": (
                {
                    "low": capacity.calibration.low,
                    "high": capacity.calibration.high,
                    "minutes": args.calibrate_minutes,
                }
                if capacity.calibration
                else None
            ),
        },
    )
    remote_blacklist: frozenset[str] = frozenset()
    if args.satori_blacklist:
        try:
            inventory = satori_repository_blacklist(satori_cli)
        except RuntimeError as error:
            _run_lock.close()
            LOG_PATH = None
            raise SystemExit(
                f"cannot build the mandatory Satori repository blacklist: {error}"
            ) from error
        remote_blacklist = frozenset(
            repository
            for repositories in inventory.values()
            for repository in repositories
        )
        write_json(
            run_dir / "satori-repository-blacklist.json",
            {
                **inventory,
                "repositories": sorted(remote_blacklist, key=str.casefold),
                "profile": args.satori_profile,
            },
        )
        log(
            f"SATORI_BLACKLIST profile={args.satori_profile} "
            f"issues={len(inventory['issues'])} "
            f"advisories={len(inventory['advisories'])} "
            f"unique={len(remote_blacklist)}"
        )
    repos_file = args.repos_file.expanduser().resolve() if args.repos_file else None
    snapshot_configuration["input_fingerprints"] = {
        "repos_file_sha256": (
            file_sha256(repos_file) if repos_file is not None and repos_file.is_file() else None
        ),
        "satori_blacklist_sha256": hashlib.sha256(
            json.dumps(
                sorted(remote_blacklist, key=str.casefold),
                separators=(",", ":"),
            ).encode()
        ).hexdigest(),
    }
    snapshot_configuration["resolved_capacity"] = {
        "host": asdict(capacity.host),
        "costs": asdict(capacity.costs),
        "plan": asdict(plan),
        "governed": capacity.governed,
    }
    experiment.write_configuration_snapshot(
        run_dir / "experiment-configuration.json",
        snapshot_configuration,
        experiment_id=args.experiment_id or stamp,
        policy_version=peer_review.POLICY,
    )
    started = time.monotonic()
    docker_baseline = capture_docker_inventory()
    initial_gc = cleanup_online_docker_storage(
        docker_baseline,
        cache_gb=args.docker_cache_gb,
        min_free_gb=args.min_free_gb,
        artifact=run_dir / "docker-storage-initial.json",
    )
    initial_free_gb = free_disk_gb(out)
    emit_event(
        "storage_gc",
        phase="initial",
        free_gib=initial_free_gb,
        failures=len(initial_gc["failures"]),
    )
    log(
        f"DISK_PREFLIGHT free_gb={initial_free_gb:.1f} "
        f"required_gb={args.min_free_gb}"
    )
    if args.min_free_gb and initial_free_gb < args.min_free_gb:
        _run_lock.close()
        LOG_PATH = None
        raise SystemExit(
            f"only {initial_free_gb:.1f} GiB free after Docker GC; "
            f"jsspector online requires {args.min_free_gb} GiB"
        )
    emit_event(
        "run_started",
        run_id=stamp,
        output=str(run_dir),
        total=0,
    )
    emit_event("discovery_started", output=str(run_dir))

    counters = {
        "static_completed": 0,
        "static_failed": 0,
        "static_timeout": 0,
        "clone_failed": 0,
        "clone_timeout": 0,
        "no_high_findings": 0,
        "skipped_no_contact": 0,
        "contactability_unknown": 0,
        "no_ai_submitted": 0,
        "ai_submitted": 0,
        "verified_repositories": 0,
        "verified_findings": 0,
        "verification_failed": 0,
        "verification_timeout": 0,
        "positive_near_misses": 0,
        "sonnet_plan_attempted": 0,
        "verified_deterministic": 0,
        "verified_exploit_recipe": 0,
        "verified_sonnet": 0,
        "opus_rescue_attempted": 0,
        "verified_opus_rescue": 0,
        "fix_attempted": 0,
        "fix_proven": 0,
        "peer_review_queued": 0,
        "peer_review_completed": 0,
        "peer_review_approved": 0,
        "peer_review_false_positive": 0,
        "peer_review_inconclusive": 0,
        "peer_review_failed": 0,
        "recipe_staged": 0,
        "recipe_promoted": 0,
        "recipe_held": len(held_legacy_promotions),
        "recipe_quarantined": 0,
        "recipe_promotion_failed": 0,
        "exploit_recipe_staged": 0,
        "fix_recipe_staged": 0,
        "sync_failed": 0,
        "docker_cleanup_failed": 0,
        "docker_storage_gc_failed": len(initial_gc["failures"]),
        "docker_storage_gc_cycles": 1,
        "experiment_censored": 0,
        "experiment_not_admitted": 0,
    }
    experiment_inventory_lock = threading.Lock()
    admitted_candidates: dict[str, discover.Candidate] = {}
    pinned_inventory: dict[str, dict[str, Any]] = {}
    docker_slots = resources.AdjustableSlots(args.parallel_docker, wake=SHUTDOWN)
    no_ai_gate = resources.AdjustableSlots(args.parallel_no_ai, wake=SHUTDOWN)
    if capacity.calibration is not None:
        docker_slots.set_limit(capacity.calibration.low)
        no_ai_gate.set_limit(capacity.calibration.low)
    ai_workers = args.parallel_ai if args.ai_lane else 0
    static_running = 0
    static_running_lock = threading.Lock()
    # Verifications submitted to a lane's pool but not yet picked up by one of its threads: the
    # backlog a pool's own queue hides from the slot gates.
    verification_backlog = 0
    ai_backlog = 0
    backlog_lock = threading.Lock()

    def backlog_started(lane: str = "no-ai") -> None:
        nonlocal verification_backlog, ai_backlog
        with backlog_lock:
            verification_backlog -= 1
            if lane == "ai":
                ai_backlog -= 1
    monitor = resources.Monitor(
        host=capacity.host,
        plan=plan,
        target=args.target_utilization,
        docker_slots=docker_slots,
        no_ai_gate=no_ai_gate,
        ai_workers=ai_workers,
        governed=capacity.governed,
        calibration=capacity.calibration,
        static_active=lambda: static_running,
        emit=emit_event,
        log=log,
        on_calibrated=lambda message: request_shutdown(message=message),
        record_path=run_dir / "resources.jsonl",
        checkouts=lambda: (checkout_slots.held, checkout_slots.capacity),
        backlog=lambda: verification_backlog,
        control_path=run_dir / "control.json",
        network_ceiling=capacity.costs.network_ceiling_mbps,
        ensure_checkouts=lambda limit: checkout_slots.grow_to(
            args.static_parallel + resources.QUEUE_PER_SLOT * limit
        ),
        disk_free=lambda: free_disk_gb(out),
        disk_soft_floor_gb=(
            args.min_free_gb + DISK_SOFT_MARGIN_GB if args.min_free_gb else 0.0
        ),
    )
    checkout_slots = resources.CountedSemaphore(args.max_checkouts)
    state_lock = threading.Lock()
    failures_lock = threading.Lock()
    storage_gc_lock = threading.Lock()
    if args.satori_sync:
        for pending_key, pending_result in pending_synchronizations(state):
            resumed = synchronize(
                pending_result,
                satori_cli=satori_cli,
                state=state,
                state_path=state_path,
                state_lock=state_lock,
                require_peer_review=True,
            )
            if resumed:
                finish_pending_synchronization(
                    pending_key,
                    state=state,
                    state_path=state_path,
                    state_lock=state_lock,
                )
            else:
                counters["sync_failed"] += 1
    if (
        args.learn_fixes
        and args.peer_review_mode == "enforce"
        and os.environ.get("JSSPECTOR_PUBLISH_FIXES") == "1"
    ):
        activate_confirmed_recipe_promotions(
            state=state,
            state_path=state_path,
            state_lock=state_lock,
        )
        resumed_promotions = pending_recipe_promotions(state)
        if resumed_promotions:
            resumed_keys = tuple(file_sha256(item.stage) for item in resumed_promotions)
            resumed_outcome = promote_reviewed_recipe_batch(
                resumed_promotions,
                scanner=scanner,
                evolution_gate=lambda promotions: run_recipe_evolution_gate(
                    promotions,
                    run_dir=run_dir,
                    state=state,
                    args=args,
                ),
            )
            finish_recipe_promotions(
                resumed_keys,
                state=state,
                state_path=state_path,
                state_lock=state_lock,
                success=resumed_outcome in {"promote", "quarantine"},
            )
            if resumed_outcome == "promote":
                counters["recipe_promoted"] += len(resumed_promotions)
            elif resumed_outcome == "quarantine":
                counters["recipe_quarantined"] += len(resumed_promotions)
            elif resumed_outcome == "held":
                counters["recipe_held"] += len(resumed_promotions)
            else:
                counters["recipe_promotion_failed"] += 1
    verification_completions = 0
    timeout_repositories: set[str] = set()
    failures: list[dict[str, Any]] = []

    def maintain_docker_storage(
        *, force: bool = False, completed_verification: bool = True
    ) -> None:
        """Run periodic GC and stop before Docker can consume the host filesystem."""
        nonlocal verification_completions
        with storage_gc_lock:
            if completed_verification:
                verification_completions += 1
            free_before = free_disk_gb(out)
            due = bool(
                completed_verification
                and verification_completions % args.docker_gc_every == 0
            )
            under_budget = bool(args.min_free_gb and free_before < args.min_free_gb)
            if not (force or due or under_budget):
                return
            for result, cycle_before, free_after in reclaim_docker_storage(
                docker_baseline,
                cache_gb=args.docker_cache_gb,
                min_free_gb=args.min_free_gb,
                keep_reusable_images=not (force or under_budget),
                free_before=free_before,
                free_gb=lambda: free_disk_gb(out),
            ):
                with state_lock:
                    counters["docker_storage_gc_cycles"] += 1
                    counters["docker_storage_gc_failed"] += len(result["failures"])
                log(
                    f"DISK_BUDGET free_before_gb={cycle_before:.1f} "
                    f"free_after_gb={free_after:.1f} required_gb={args.min_free_gb}"
                )
                emit_event(
                    "storage_gc",
                    free_gb=round(free_after, 1),
                    minimum_gb=args.min_free_gb,
                    images=result["images"],
                    volumes=result["volumes"],
                )
            if args.min_free_gb and free_after < args.min_free_gb:
                log(
                    f"DISK_PRESSURE_STOP free_gb={free_after:.1f} "
                    f"required_gb={args.min_free_gb}"
                )
                emit_event(
                    "operational_failure",
                    repository="",
                    message=(
                        f"disk safety stop: {free_after:.1f} GiB free, "
                        f"{args.min_free_gb} GiB required"
                    ),
                )
                request_shutdown()

    def record_failure(
        *,
        stage: str,
        repository: str,
        reason: str,
        elapsed_s: float | None = None,
        lane: str | None = None,
        artifact: str | None = None,
    ) -> None:
        """Retain a compact, per-run failure inventory for tuning and replay."""
        failure: dict[str, Any] = {
            "stage": stage,
            "repository": repository,
            "reason": reason,
            "retryable": reason in RETRYABLE_STATUSES,
        }
        if elapsed_s is not None:
            failure["elapsed_s"] = elapsed_s
        if lane is not None:
            failure["lane"] = lane
        if artifact is not None:
            failure["artifact"] = artifact
        with failures_lock:
            failures.append(failure)

    def maybe_rescue(
        static: StaticResult,
        selected: tuple[dict[str, Any], ...],
        primary: ResearchResult,
    ) -> ResearchResult:
        """Spend the second half of the exploit budget only on evidence-backed near misses."""

        if (
            primary.findings
            or not primary.positive_evidence
            or primary.cancelled
            or SHUTDOWN.is_set()
        ):
            return primary
        remaining = max(0, args.verify_extended_timeout - args.verify_timeout)
        if remaining < 60:
            return primary
        rescue_selected = claude_rank(
            static,
            args=args,
            run_dir=run_dir,
            model=args.peer_review_model,
            phase="rescue",
            prior=primary,
        )
        if not rescue_selected:
            return primary
        rescue_plan = (
            run_dir
            / "claude"
            / f"{static.repository.replace('/', '__')}.rescue.json"
        )
        rescue_args = argparse.Namespace(**vars(args))
        rescue_args.verify_timeout = remaining
        rescue_args.verify_extended_timeout = remaining
        log(
            f"OPUS_RESCUE {static.repository}@{static.revision} "
            f"budget={remaining}s candidates={len(rescue_selected)}"
        )
        rescued = verify_repository(
            static,
            candidates=rescue_selected,
            args=rescue_args,
            scanner=scanner,
            run_dir=run_dir,
            lane="rescue",
            docker_slots=docker_slots,
            run_label=run_label,
            exploit_plan=rescue_plan,
            # Rescue is the continuation of the primary verification, not a second
            # independently scheduled job.  The outer future emits the single terminal
            # event for both phases, so a second started event would leave the TUI with
            # one permanently active verification per rescue attempt.
            emit_started=False,
        )
        phases = dict(primary.phases)
        for phase, seconds in rescued.phases.items():
            phases[phase] = round(phases.get(phase, 0.0) + seconds, 1)
        return replace(
            rescued,
            elapsed_s=round(primary.elapsed_s + rescued.elapsed_s, 1),
            slot_s=round(primary.slot_s + rescued.slot_s, 1),
            phases=phases,
            positive_evidence=True,
            exploit_strategy=(
                "opus-rescue" if rescued.findings else primary.exploit_strategy
            ),
            ai_plan_attempted=primary.ai_plan_attempted,
            rescue_attempted=True,
            docker_cleanup_failures=(
                primary.docker_cleanup_failures + rescued.docker_cleanup_failures
            ),
        )

    def review_fix_retry(
        result: ResearchResult, checkout: Path, lane: str
    ) -> Callable[[dict[str, Any], str, int], ResearchResult | None] | None:
        """One more verification of a finding whose fix the reviewers rejected."""

        if not getattr(args, "peer_review_fix_retry", True) or getattr(args, "fix_attempts", 0) <= 0:
            return None

        def retry(
            finding: dict[str, Any], feedback: str, attempt: int = 1
        ) -> ResearchResult | None:
            if SHUTDOWN.is_set() or not checkout.is_dir():
                return None
            static = StaticResult(
                repository=result.repository,
                revision=result.revision,
                security_advisories=result.security_advisories,
                security_policy_url=result.security_policy_url,
                contact_emails=result.contact_emails,
                contact_socials=result.contact_socials,
                checkout=checkout,
            )
            retry_args = argparse.Namespace(**vars(args))
            retry_args.verify_extended_timeout = args.verify_timeout
            return verify_repository(
                static,
                candidates=(finding,),
                args=retry_args,
                scanner=scanner,
                run_dir=run_dir,
                # Each round stages its fixes and writes its report apart from the rounds before.
                lane=f"{lane}-review-retry" + ("" if attempt == 1 else str(attempt)),
                docker_slots=docker_slots,
                run_label=run_label,
                emit_started=False,
                extra_environment={"JSSPECTOR_FIX_REVIEW_FEEDBACK": feedback},
            )

        return retry

    def no_ai_job(static: StaticResult) -> ResearchResult:
        backlog_started()
        selected = tuple(static.candidates[: args.max_candidates])
        normal_args = argparse.Namespace(**vars(args))
        normal_args.verify_extended_timeout = args.verify_timeout
        # The gate is what the governor widens and narrows; with fixed counts the pool size
        # equals the gate and it never blocks.
        no_ai_gate.acquire()
        try:
            primary = verify_repository(
                static,
                candidates=selected,
                args=normal_args,
                scanner=scanner,
                run_dir=run_dir,
                lane="no-ai",
                docker_slots=docker_slots,
                run_label=run_label,
            )
            return maybe_rescue(static, selected, primary)
        finally:
            no_ai_gate.release()

    def ai_job(static: StaticResult) -> ResearchResult:
        backlog_started("ai")
        selected = claude_rank(static, args=args, run_dir=run_dir)
        normal_args = argparse.Namespace(**vars(args))
        normal_args.verify_extended_timeout = args.verify_timeout
        plan = run_dir / "claude" / f"{static.repository.replace('/', '__')}.json"
        primary = verify_repository(
            static,
            candidates=selected,
            args=normal_args,
            scanner=scanner,
            run_dir=run_dir,
            lane="ai",
            docker_slots=docker_slots,
            run_label=run_label,
            exploit_plan=plan,
        )
        return maybe_rescue(static, selected, primary)

    def publish_and_record(
        result: ResearchResult,
        *,
        lane: str,
        peer_status: str | None = None,
        queued_sync_key: str | None = None,
    ) -> bool:
        """Synchronize an approved result and persist its terminal repository state."""

        if args.satori_sync and result.findings:
            pending_sync_key = queued_sync_key
            if pending_sync_key is None:
                pending_sync_key, _promotion_keys = queue_pending_synchronization(
                    result,
                    run_dir=run_dir,
                    state=state,
                    state_path=state_path,
                    state_lock=state_lock,
                )
            elif result.revision is None or pending_sync_key != sync_key(
                result.repository, result.revision, result.findings
            ):
                raise RuntimeError("queued Satori synchronization identity mismatch")
            if not synchronize(
                result,
                satori_cli=satori_cli,
                state=state,
                state_path=state_path,
                state_lock=state_lock,
                require_peer_review=args.peer_review,
            ):
                record_failure(
                    stage="sync",
                    repository=result.repository,
                    reason="sync-failed",
                    elapsed_s=result.elapsed_s,
                    lane=lane,
                    artifact="online.log",
                )
                with state_lock:
                    counters["sync_failed"] += 1
                return False
            finish_pending_synchronization(
                pending_sync_key,
                state=state,
                state_path=state_path,
                state_lock=state_lock,
            )
        with state_lock:
            state["processed"][result.repository] = with_attempts(
                state,
                result.repository,
                {
                    "revision": result.revision,
                    "verified": len(result.findings),
                    "fix_attempted": result.fix_attempted,
                    "fix_proven": result.fix_proven,
                    "peer_review": peer_status,
                    "lane": lane,
                    "exploit_strategy": result.exploit_strategy,
                    "positive_evidence": result.positive_evidence,
                    "sonnet_plan_attempted": result.ai_plan_attempted,
                    "opus_rescue_attempted": result.rescue_attempted,
                    "elapsed_s": result.elapsed_s,
                    "processed_at": datetime.now(UTC).isoformat(),
                },
            )
            write_json(state_path, state)
        return True

    def finish_verification(
        future: Future[ResearchResult], *, lane: str, repository: str
    ) -> ResearchResult | None:
        """Persist a terminal verification immediately, while discovery still runs."""
        try:
            result = future.result()
        except CancelledError:
            with state_lock:
                counters["experiment_censored"] += 1
            emit_event(
                "verification_censored",
                repository=repository,
                lane=lane,
                reason="experiment-deadline" if EXPERIMENT_DEADLINE_REACHED.is_set() else "shutdown",
            )
            return
        except Exception as error:
            if SHUTDOWN.is_set():
                return
            finished_at = monitor.now()
            monitor.record(
                resources.VerificationRecord(
                    lane=lane,
                    outcome="error",
                    started=finished_at,
                    finished=finished_at,
                    slot_s=0.0,
                )
            )
            record_failure(
                stage="verification",
                repository=repository,
                reason="verification-exception",
                lane=lane,
                artifact="online.log",
            )
            with state_lock:
                counters["verification_failed"] += 1
                state["processed"][repository] = with_attempts(
                    state,
                    repository,
                    {
                        "status": "verification-exception",
                        "lane": lane,
                        "error": str(error),
                        "processed_at": datetime.now(UTC).isoformat(),
                    },
                )
                write_json(state_path, state)
            log(f"RESEARCH_FAILED lane={lane} repository={repository} error={error}")
            emit_event(
                "verification_finished",
                repository=repository,
                lane=lane,
                outcome="failed",
                findings=0,
                message=str(error),
            )
            return
        with state_lock:
            # Saved with the next state write this verification makes.
            store_class_yield(state)
        if result.docker_cleanup_failures:
            slug = result.repository.replace("/", "__")
            with state_lock:
                counters["docker_cleanup_failed"] += result.docker_cleanup_failures
            record_failure(
                stage="docker-cleanup",
                repository=result.repository,
                reason="docker-cleanup-failed",
                elapsed_s=result.elapsed_s,
                lane=lane,
                artifact=f"logs/{slug}.{lane}.docker-cleanup.json",
            )
            emit_event(
                "operational_failure",
                repository=result.repository,
                message="Docker garbage collection failed",
            )
        for phase, elapsed_s in result.phases.items():
            emit_event(
                "stage_finished",
                stage=f"verification.{phase}",
                repository=result.repository,
                lane=lane,
                duration_ms=round(elapsed_s * 1000, 3),
            )
        outcome = resources.outcome_kind(
            cancelled=result.cancelled,
            failed=result.failed,
            failure_reason=result.failure_reason,
            findings=len(result.findings),
            driven=result.driven,
        )
        if outcome is not None:
            finished_at = monitor.now()
            monitor.record(
                resources.VerificationRecord(
                    lane=lane,
                    outcome=outcome,
                    started=finished_at - result.slot_s,
                    finished=finished_at,
                    slot_s=result.slot_s,
                    phases=dict(result.phases),
                    findings=len(result.findings),
                    skip_reason=result.skip_reason,
                )
            )
        if result.cancelled:
            with state_lock:
                counters["experiment_censored"] += 1
            emit_event(
                "verification_censored",
                repository=result.repository,
                lane=lane,
                reason="experiment-deadline" if EXPERIMENT_DEADLINE_REACHED.is_set() else "shutdown",
            )
            return
        if result.failed:
            slug = result.repository.replace("/", "__")
            record_failure(
                stage="verification",
                repository=result.repository,
                reason=result.failure_reason or "verify-failed",
                elapsed_s=result.elapsed_s,
                lane=lane,
                artifact=f"logs/{slug}.{lane}.verify.log",
            )
            with state_lock:
                counters["verification_failed"] += 1
                if result.failure_reason in RETRYABLE_STATUSES and result.failure_reason not in {
                    "clone-timeout",
                    "static-timeout",
                }:
                    counters["verification_timeout"] += 1
                    timeout_repositories.add(result.repository)
                state["processed"][result.repository] = with_attempts(
                    state,
                    result.repository,
                    {
                        "revision": result.revision,
                        "status": result.failure_reason or "verify-failed",
                        "lane": lane,
                        "elapsed_s": result.elapsed_s,
                        "processed_at": datetime.now(UTC).isoformat(),
                    },
                )
                write_json(state_path, state)
            emit_event(
                "verification_finished",
                repository=result.repository,
                lane=lane,
                outcome="failed",
                findings=0,
                message=result.failure_reason,
                elapsed_s=result.elapsed_s,
            )
            return
        with state_lock:
            if result.positive_evidence and not result.findings:
                counters["positive_near_misses"] += 1
            if result.ai_plan_attempted:
                counters["sonnet_plan_attempted"] += 1
            if result.rescue_attempted:
                counters["opus_rescue_attempted"] += 1
            if result.findings:
                counters["verified_repositories"] += 1
                counters["verified_findings"] += len(result.findings)
                if result.exploit_strategy == "sonnet":
                    counters["verified_sonnet"] += 1
                elif result.exploit_strategy == "opus-rescue":
                    counters["verified_opus_rescue"] += 1
                elif result.exploit_strategy == "recipe":
                    counters["verified_exploit_recipe"] += 1
                else:
                    counters["verified_deterministic"] += 1
            if result.fix_attempted:
                counters["fix_attempted"] += 1
            if result.fix_proven:
                counters["fix_proven"] += 1
        emit_event(
            "verification_finished",
            repository=result.repository,
            lane=lane,
            outcome="verified" if result.findings else "not-verified",
            findings=len(result.findings),
            fix_attempted=result.fix_attempted,
            fix_proven=result.fix_proven,
            exploit_strategy=result.exploit_strategy,
            positive_evidence=result.positive_evidence,
            ai_plan_attempted=result.ai_plan_attempted,
            rescue_attempted=result.rescue_attempted,
            elapsed_s=result.elapsed_s,
        )
        if args.peer_review and result.findings:
            with state_lock:
                counters["peer_review_queued"] += len(result.findings)
            emit_event(
                "peer_review_queued",
                repository=result.repository,
                lane=lane,
                findings=len(result.findings),
            )
            return result
        publish_and_record(result, lane=lane, peer_status="disabled")
        return None

    def finish_peer_review(
        future: Future[ReviewedResult], *, lane: str, repository: str
    ) -> None:
        """Apply the peer verdict as the sole publication and evolution gate."""

        try:
            reviewed = future.result()
        except CancelledError:
            with state_lock:
                counters["experiment_censored"] += 1
            emit_event(
                "peer_review_censored",
                repository=repository,
                lane=lane,
                reason="experiment-deadline" if EXPERIMENT_DEADLINE_REACHED.is_set() else "shutdown",
            )
            return
        except Exception as error:
            if SHUTDOWN.is_set():
                return
            record_failure(
                stage="peer-review",
                repository=repository,
                reason="peer-review-failed",
                lane=lane,
                artifact="online.log",
            )
            with state_lock:
                counters["peer_review_failed"] += 1
                state["processed"][repository] = with_attempts(
                    state,
                    repository,
                    {
                        "status": "peer-review-failed",
                        "lane": lane,
                        "error": str(error),
                        "processed_at": datetime.now(UTC).isoformat(),
                    },
                )
                write_json(state_path, state)
            log(f"PEER_REVIEW_EXCEPTION {repository}: {error}")
            return

        if reviewed.cancelled:
            with state_lock:
                counters["experiment_censored"] += 1
            emit_event(
                "peer_review_censored",
                repository=repository,
                lane=lane,
                reason="experiment-deadline" if EXPERIMENT_DEADLINE_REACHED.is_set() else "shutdown",
            )
            return

        with state_lock:
            counters["peer_review_completed"] += len(reviewed.runs)
            counters["peer_review_approved"] += len(reviewed.approved)
            counters["peer_review_false_positive"] += reviewed.false_positive
            counters["peer_review_inconclusive"] += reviewed.inconclusive
            counters["peer_review_failed"] += reviewed.failed
            counters["recipe_held"] += reviewed.held_recipe_stages

        if args.peer_review_mode == "shadow":
            with state_lock:
                state["processed"][repository] = with_attempts(
                    state,
                    repository,
                    {
                        "revision": reviewed.result.revision,
                        "status": "peer-review-shadow",
                        "approved": len(reviewed.approved),
                        "false_positive": reviewed.false_positive,
                        "inconclusive": reviewed.inconclusive,
                        "failed": reviewed.failed,
                        "lane": lane,
                        "processed_at": datetime.now(UTC).isoformat(),
                    },
                )
                write_json(state_path, state)
            return

        if reviewed.failed or reviewed.inconclusive:
            status = (
                "peer-review-failed"
                if reviewed.failed
                else "peer-review-inconclusive"
            )
            record_failure(
                stage="peer-review",
                repository=repository,
                reason=status,
                lane=lane,
                artifact="peer-reviews",
            )
            with state_lock:
                state["processed"][repository] = with_attempts(
                    state,
                    repository,
                    {
                        "revision": reviewed.result.revision,
                        "status": status,
                        "lane": lane,
                        "processed_at": datetime.now(UTC).isoformat(),
                    },
                )
                write_json(state_path, state)
            return

        if reviewed.approved:
            promotion_keys: tuple[str, ...] = ()
            publish_recipes = os.environ.get("JSSPECTOR_PUBLISH_FIXES") == "1"
            queued_sync_key: str | None = None
            if args.satori_sync:
                queued_sync_key, promotion_keys = queue_pending_synchronization(
                    reviewed.result,
                    run_dir=run_dir,
                    state=state,
                    state_path=state_path,
                    state_lock=state_lock,
                    promotions=(reviewed.promotions if args.learn_fixes else ()),
                    publish_recipes=publish_recipes,
                )
            published = publish_and_record(
                reviewed.result,
                lane=lane,
                peer_status="approved",
                queued_sync_key=queued_sync_key,
            )
            if not published:
                return
            if promotion_keys:
                activate_recipe_promotions(
                    promotion_keys,
                    state=state,
                    state_path=state_path,
                    state_lock=state_lock,
                )
            if args.learn_fixes and reviewed.promotions:
                promotion_ok = promote_reviewed_recipes(
                    reviewed.promotions,
                    scanner=scanner,
                    publish=False,
                )
                if promotion_ok and publish_recipes:
                    # The anonymous recipes are already part of the local corpus.  Keep their
                    # durable entries non-terminal until the run drains and creates one release
                    # for the whole batch instead of blocking this finding on tag/PyPI latency.
                    mark_recipe_promotions_recorded(
                        promotion_keys,
                        state=state,
                        state_path=state_path,
                        state_lock=state_lock,
                    )
                else:
                    finish_recipe_promotions(
                        promotion_keys,
                        state=state,
                        state_path=state_path,
                        state_lock=state_lock,
                        success=promotion_ok,
                    )
                with state_lock:
                    if promotion_ok:
                        counters["recipe_staged"] += len(reviewed.promotions)
                        counters["exploit_recipe_staged"] += sum(
                            promotion.kind == "exploit"
                            for promotion in reviewed.promotions
                        )
                        counters["fix_recipe_staged"] += sum(
                            promotion.kind == "fix"
                            for promotion in reviewed.promotions
                        )
                        if publish_recipes:
                            state["processed"][repository]["recipe_promotion"] = (
                                "recorded"
                            )
                        else:
                            counters["recipe_promoted"] += len(reviewed.promotions)
                            state["processed"][repository]["recipes_promoted"] = len(
                                reviewed.promotions
                            )
                    else:
                        counters["recipe_promotion_failed"] += 1
                        state["processed"][repository]["recipe_promotion"] = "failed"
                    write_json(state_path, state)
            return

        # Every locally verified finding was independently refuted.  Future runs skip the exact
        # terminal repository state, while the retained review artifact remains reversible.
        with state_lock:
            state["processed"][repository] = with_attempts(
                state,
                repository,
                {
                    "revision": reviewed.result.revision,
                    "status": "peer-review-false-positive",
                    "false_positive": reviewed.false_positive,
                    "lane": lane,
                    "processed_at": datetime.now(UTC).isoformat(),
                },
            )
            write_json(state_path, state)

    def finish_verification_with_cleanup(
        future: Future[ResearchResult],
        *,
        lane: str,
        repository: str,
        checkout: Path | None,
    ) -> None:
        deferred = False
        try:
            result = finish_verification(future, lane=lane, repository=repository)
            if result is not None and checkout is not None:
                submitted = peer_review_executor.submit(
                    review_repository,
                    result,
                    checkout=checkout,
                    args=args,
                    run_dir=run_dir,
                    lane=lane,
                    state=state,
                    state_path=state_path,
                    state_lock=state_lock,
                    retry_fix=review_fix_retry(result, checkout, lane),
                )
                deferred = True
                submitted.add_done_callback(
                    lambda done, selected_lane=lane, selected_repository=repository, selected_checkout=checkout: (
                        finish_peer_review_with_cleanup(
                            done,
                            lane=selected_lane,
                            repository=selected_repository,
                            checkout=selected_checkout,
                        )
                    )
                )
        finally:
            if not deferred:
                if checkout is not None and checkout.exists():
                    remove_checkout(checkout, run_dir)
                checkout_slots.release()
                remove_repository_cache_images(repository)
                maintain_docker_storage()

    def finish_peer_review_with_cleanup(
        future: Future[ReviewedResult],
        *,
        lane: str,
        repository: str,
        checkout: Path,
    ) -> None:
        try:
            finish_peer_review(future, lane=lane, repository=repository)
        finally:
            if checkout.exists():
                remove_checkout(checkout, run_dir)
            checkout_slots.release()
            remove_repository_cache_images(repository)
            maintain_docker_storage()

    def static_job(candidate: discover.Candidate) -> StaticResult:
        """Bound retained checkouts while allowing discovery itself to continue streaming."""
        nonlocal static_running
        with static_running_lock:
            static_running += 1
        emit_event("static_started", repository=candidate.repo)
        try:
            result = static_repository(
                candidate,
                args=args,
                scanner=scanner,
                run_dir=run_dir,
                contact_pool=contact_pool,
            )
        except Exception:
            checkout_slots.release()
            raise
        finally:
            with static_running_lock:
                static_running -= 1
        if result.checkout is None:
            checkout_slots.release()
        return result

    def finish_static(
        future: Future[StaticResult], *, index: int, repository: str
    ) -> None:
        """Advance one discovered repository without waiting for discovery to finish."""
        try:
            static = future.result()
        except CancelledError:
            with state_lock:
                counters["experiment_censored"] += 1
            emit_event(
                "static_censored",
                repository=repository,
                reason="experiment-deadline" if EXPERIMENT_DEADLINE_REACHED.is_set() else "shutdown",
            )
            return
        except Exception as error:
            if SHUTDOWN.is_set():
                return
            record_failure(
                stage="static",
                repository=repository,
                reason="static-exception",
                artifact="online.log",
            )
            with state_lock:
                counters["static_failed"] += 1
            log(f"STATIC_FAILED repository={repository} unhandled={error}")
            emit_event(
                "static_finished",
                repository=repository,
                outcome="failed",
                message=str(error),
            )
            return

        if static.revision is not None:
            with experiment_inventory_lock:
                candidate = admitted_candidates.get(static.repository)
                pinned_inventory[static.repository] = {
                    "repository": static.repository,
                    "revision": static.revision,
                    "stars": candidate.stars if candidate is not None else 0,
                    "forks": candidate.forks if candidate is not None else 0,
                    "size_kb": candidate.size_kb if candidate is not None else 0,
                    "security_advisories": static.security_advisories,
                    "security_policy_url": static.security_policy_url,
                    "contact_emails": [
                        {"email": email, "source": source, "confidence": confidence}
                        for email, source, confidence in static.contact_emails
                    ],
                    "contact_socials": [
                        {"provider": provider, "url": url, "source": source}
                        for provider, url, source in static.contact_socials
                    ],
                }

        if static.cancelled:
            with state_lock:
                counters["experiment_censored"] += 1
            emit_event(
                "static_censored",
                repository=static.repository,
                reason="experiment-deadline" if EXPERIMENT_DEADLINE_REACHED.is_set() else "shutdown",
            )
            return
        with state_lock:
            counters["static_completed"] += 1
        if static.failed:
            slug = static.repository.replace("/", "__")
            reason = static.failure_reason or "static-failed"
            stage = "clone" if reason.startswith("clone-") else "static"
            suffix = "clone" if stage == "clone" else "static"
            record_failure(
                stage=stage,
                repository=static.repository,
                reason=reason,
                elapsed_s=static.elapsed_s,
                artifact=f"logs/{slug}.{suffix}.log",
            )
            with state_lock:
                counters["static_failed"] += 1
                if static.failure_reason == "static-timeout":
                    counters["static_timeout"] += 1
                    timeout_repositories.add(static.repository)
                if static.failure_reason in {"clone-failed", "clone-timeout"}:
                    counters["clone_failed"] += 1
                if static.failure_reason == "clone-timeout":
                    counters["clone_timeout"] += 1
                    timeout_repositories.add(static.repository)
                state["processed"][static.repository] = with_attempts(
                    state,
                    static.repository,
                    {
                        "status": static.failure_reason or "static-failed",
                        "elapsed_s": static.elapsed_s,
                        "processed_at": datetime.now(UTC).isoformat(),
                    },
                )
                write_json(state_path, state)
            emit_event(
                "static_finished",
                repository=static.repository,
                outcome="failed",
                message=static.failure_reason,
                elapsed_s=static.elapsed_s,
            )
            return
        if static.skip_reason is not None:
            counter = (
                "contactability_unknown"
                if static.skip_reason == "contactability-unknown"
                else "skipped_no_contact"
            )
            with state_lock:
                counters[counter] += 1
                # Contactability can change without a new commit. Keep the audit trail outside
                # `processed`, so a later pass rechecks this repository (after CONTACT_RECHECK_S
                # for a missing channel) instead of blacklisting it forever.
                state.setdefault("contact_skips", {})[static.repository] = {
                    "revision": static.revision,
                    "status": static.skip_reason,
                    "elapsed_s": static.elapsed_s,
                    "processed_at": datetime.now(UTC).isoformat(),
                }
                write_json(state_path, state)
            emit_event(
                "static_finished",
                repository=static.repository,
                outcome="skipped",
                message=static.skip_reason,
                elapsed_s=static.elapsed_s,
            )
            return
        if not static.candidates:
            with state_lock:
                counters["no_high_findings"] += 1
                state["processed"][static.repository] = with_attempts(
                    state,
                    static.repository,
                    {
                        "revision": static.revision,
                        "verified": 0,
                        "elapsed_s": static.elapsed_s,
                        "processed_at": datetime.now(UTC).isoformat(),
                    },
                )
                write_json(state_path, state)
            emit_event(
                "static_finished",
                repository=static.repository,
                outcome="clean",
                elapsed_s=static.elapsed_s,
            )
            return

        emit_event(
            "static_finished",
            repository=static.repository,
            outcome="candidates",
            findings=len(static.candidates),
            elapsed_s=static.elapsed_s,
        )
        if SHUTDOWN.is_set():
            if static.checkout is not None and static.checkout.exists():
                remove_checkout(static.checkout, run_dir)
            checkout_slots.release()
            return
        nonlocal verification_backlog, ai_backlog
        with backlog_lock:
            lane, overflowed = lane_with_overflow(index, args, ai_backlog)
        if overflowed:
            with state_lock:
                counters["ai_overflow"] = counters.get("ai_overflow", 0) + 1
            log(
                f"AI_OVERFLOW {static.repository} -> deterministic (Sonnet lane has "
                f"{ai_backlog} waiting)"
            )
        # Publish queueing before submit: a fast deterministic worker can otherwise emit
        # verification_started first and leave the TUI with a phantom queued item.
        emit_event(
            "verification_queued", repository=static.repository, lane=lane
        )
        with backlog_lock:
            verification_backlog += 1
            if lane == "ai":
                ai_backlog += 1
        try:
            if lane == "ai":
                submitted = ai_executor.submit(ai_job, static)
                with state_lock:
                    counters["ai_submitted"] += 1
            else:
                submitted = no_ai_executor.submit(no_ai_job, static)
                with state_lock:
                    counters["no_ai_submitted"] += 1
        except RuntimeError:
            with backlog_lock:
                verification_backlog -= 1
                if lane == "ai":
                    ai_backlog -= 1
            if static.checkout is not None and static.checkout.exists():
                remove_checkout(static.checkout, run_dir)
            checkout_slots.release()
            if not SHUTDOWN.is_set():
                raise
            return
        submitted.add_done_callback(
            lambda done, selected_lane=lane, selected_repository=static.repository, checkout=static.checkout: (
                finish_verification_with_cleanup(
                    done,
                    lane=selected_lane,
                    repository=selected_repository,
                    checkout=checkout,
                )
            )
        )

    log(
        f"ONLINE_START since={args.since}s min_forks={args.min_forks} pvr={args.pvr} "
        f"max_repo_size_mb={args.max_repo_size_mb} "
        f"static_parallel={args.static_parallel} "
        f"max_checkouts={args.max_checkouts} "
        f"parallel_no_ai={args.parallel_no_ai} parallel_ai={args.parallel_ai} "
        f"parallel_docker={args.parallel_docker} ai_attempts={args.ai_attempts} "
        f"ai_lane={args.ai_lane} governor={capacity.governed} "
        f"target={args.target_utilization:g} "
        f"min_free_gb={args.min_free_gb} docker_cache_gb={args.docker_cache_gb} "
        f"docker_gc_every={args.docker_gc_every} "
        f"verify_startup={args.verify_startup_timeout}s "
        f"verify_candidate={args.verify_candidate_soft_timeout}/"
        f"{args.verify_candidate_hard_timeout}s "
        f"verify_repository={args.verify_timeout}/{args.verify_extended_timeout}s "
        f"ai_model={args.ai_model} fix_attempts={args.fix_attempts} "
        f"learn_fixes={args.learn_fixes} "
        f"satori_sync={args.satori_sync} satori_blacklist={len(remote_blacklist)}"
    )
    contact_pool = github_pool(on_status=lambda message: log(f"CONTACT {message}"))
    static_executor = ThreadPoolExecutor(max_workers=args.static_parallel)
    # The gate, not the pool, bounds deterministic verifications: the governor or the operator
    # (`control.json`, the TUI's +/-) may widen it while the pass runs. Pool threads start only as
    # repositories arrive and then wait at the gate in order.
    no_ai_workers = max(args.parallel_no_ai, resources.MAX_DOCKER_SLOTS - ai_workers)
    no_ai_executor = ThreadPoolExecutor(max_workers=no_ai_workers)
    # Auto-sizing may suspend the optional AI lane entirely on an already-loaded host.  Keep one
    # inert executor worker so lifecycle/shutdown remains uniform; choose_lane never targets it.
    ai_executor = ThreadPoolExecutor(max_workers=max(1, args.parallel_ai))
    peer_review_executor = ThreadPoolExecutor(
        max_workers=args.parallel_peer_review,
        thread_name_prefix="jsspector-peer-review",
    )
    storage_monitor_stop = threading.Event()

    def monitor_disk_budget() -> None:
        """Catch one runaway build before it can exhaust the disk between GC cycles."""
        while not storage_monitor_stop.wait(DISK_WATCHDOG_INTERVAL_S):
            if SHUTDOWN.is_set():
                return
            if args.min_free_gb and free_disk_gb(out) < args.min_free_gb:
                maintain_docker_storage(force=True, completed_verification=False)

    storage_monitor = threading.Thread(
        target=monitor_disk_budget,
        name="jsspector-online-disk-guard",
        daemon=True,
    )
    storage_monitor.start()
    monitor.start()
    log(
        f"CONTROL write {{\"docker_slots\": N}} or {{\"docker_slots\": \"auto\"}} to "
        f"{run_dir / 'control.json'} to change the Docker slots while the pass runs"
    )
    emit_event(
        "resources",
        slots=docker_slots.limit,
        active=0,
        waiting=0,
        message=(
            f"capacity: docker {docker_slots.limit} of {plan.docker_ceiling} max, "
            f"static {args.static_parallel}, checkouts {args.max_checkouts}"
            + (
                f", governor holds {args.target_utilization:.0%}"
                if capacity.governed
                else ""
            )
            + (
                f", calibrating {capacity.calibration.low}→{capacity.calibration.high} slots"
                if capacity.calibration
                else ""
            )
        ),
    )
    scheduled = 0

    def schedule(candidate: discover.Candidate) -> None:
        """Feed discovery directly into the static stage without a global barrier."""
        nonlocal scheduled
        if ADMISSION_CLOSED.is_set() or SHUTDOWN.is_set():
            with state_lock:
                counters["experiment_not_admitted"] += 1
            emit_event(
                "work_not_admitted",
                repository=candidate.repo,
                stage="admission",
                reason="experiment-drain" if ADMISSION_CLOSED.is_set() else "shutdown",
            )
            return
        while not ADMISSION_CLOSED.is_set() and not SHUTDOWN.is_set():
            if checkout_slots.acquire(timeout=0.5):
                break
        else:
            with state_lock:
                counters["experiment_not_admitted"] += 1
            emit_event(
                "work_not_admitted",
                repository=candidate.repo,
                stage="admission",
                reason="experiment-drain" if ADMISSION_CLOSED.is_set() else "shutdown",
            )
            return
        index = scheduled
        scheduled += 1
        with experiment_inventory_lock:
            admitted_candidates[candidate.repo] = candidate
        emit_event("static_queued", repository=candidate.repo)
        try:
            submitted = static_executor.submit(
                static_job,
                candidate,
            )
        except RuntimeError:
            checkout_slots.release()
            if not SHUTDOWN.is_set():
                raise
            return
        submitted.add_done_callback(
            lambda done, selected_index=index, repository=candidate.repo: (
                finish_static(
                    done,
                    index=selected_index,
                    repository=repository,
                )
            )
        )

    deadline_clock_stop = threading.Event()
    deadline_clock: threading.Thread | None = None
    bounded_minutes = args.experiment_minutes or args.run_minutes
    if bounded_minutes is not None:
        is_experiment = args.experiment_minutes is not None
        drain_minutes = (
            args.experiment_drain_minutes if is_experiment else args.run_drain_minutes
        )
        total_s = bounded_minutes * 60
        drain_s = drain_minutes * 60
        admission_s = total_s - drain_s
        window_kind = "experiment" if is_experiment else "run"

        def run_deadline_clock() -> None:
            started_at = time.monotonic()
            checkpoint_s = total_s / 2
            for milestone_s, milestone in sorted(
                ((checkpoint_s, "checkpoint"), (admission_s, "drain"), (total_s, "deadline"))
            ):
                remaining = max(0.0, milestone_s - (time.monotonic() - started_at))
                if deadline_clock_stop.wait(remaining):
                    return
                if milestone == "checkpoint":
                    with ACTIVE_PROCESSES_LOCK:
                        active_children = len(ACTIVE_PROCESSES)
                    emit_event(
                        "run_checkpoint",
                        mode=window_kind,
                        elapsed_s=round(time.monotonic() - started_at, 1),
                        remaining_s=round(total_s - (time.monotonic() - started_at), 1),
                        active_children=active_children,
                    )
                    continue
                if milestone == "deadline":
                    if is_experiment:
                        EXPERIMENT_DEADLINE_REACHED.set()
                    else:
                        RUN_DEADLINE_REACHED.set()
                    request_shutdown(message=f"{window_kind} hard deadline reached")
                    return
                # Stop admitting repositories early enough for already-started exploitation,
                # fixing, peer review and Satori synchronization to finish before the deadline.
                if ADMISSION_CLOSED.is_set():
                    continue
                ADMISSION_CLOSED.set()
                log(
                    f"{window_kind.upper()}_DRAIN id={args.experiment_id or stamp} "
                    f"remaining_s={drain_s}"
                )
                emit_event(
                    "run_draining",
                    mode=window_kind,
                    experiment_id=args.experiment_id if is_experiment else None,
                    remaining_s=drain_s,
                )
                if is_experiment:
                    emit_event(
                        "experiment_draining",
                        experiment_id=args.experiment_id or stamp,
                        remaining_s=drain_s,
                    )

        deadline_clock = threading.Thread(
            target=run_deadline_clock,
            name="jsspector-online-deadline-clock",
            daemon=True,
        )
        deadline_clock.start()
        emit_event(
            "bounded_run_started",
            mode=window_kind,
            experiment_id=(args.experiment_id or stamp) if is_experiment else None,
            total_s=total_s,
            drain_s=drain_s,
        )
        if is_experiment:
            emit_event(
                "experiment_started",
                experiment_id=args.experiment_id or stamp,
                total_s=total_s,
                drain_s=drain_s,
            )

    try:
        if args.repos_file:
            candidates, discovery_metrics = candidates_from_file(
                args.repos_file,
                args=args,
                state=state,
                remote_blacklist=remote_blacklist,
                run_dir=run_dir,
                on_found=schedule,
            )
        else:
            candidates, discovery_metrics = discover_candidates(
                args=args,
                state=state,
                remote_blacklist=remote_blacklist,
                run_dir=run_dir,
                on_found=schedule,
            )
        emit_event(
            "discovery_completed",
            found=discovery_metrics.get("found", len(candidates)),
            total=len(candidates),
        )
    finally:
        # Static callbacks are the only producers for the verification pools. Closing this pool
        # first guarantees no late submission can race either verification shutdown.
        static_executor.shutdown(wait=True, cancel_futures=SHUTDOWN.is_set())
        no_ai_executor.shutdown(wait=True, cancel_futures=SHUTDOWN.is_set())
        ai_executor.shutdown(wait=True, cancel_futures=SHUTDOWN.is_set())
        # Verification callbacks are the only review producers, so closing reviews after both
        # verification lanes guarantees no late submission can race this shutdown.
        peer_review_executor.shutdown(wait=True, cancel_futures=SHUTDOWN.is_set())
        if (
            args.learn_fixes
            and SHUTDOWN.is_set()
            and pending_recipe_promotions(state)
        ):
            # A stopped pass releases nothing, but its recorded recipes already sit, uncommitted,
            # in the source checkout, and the next pass's preflight refuses a dirty checkout.
            # Their stages are kept, so the next pass recovers and promotes them again from those.
            restore_recipe_corpus(os.environ.get("JSSPECTOR_EVOLVE_ROOT"))
        if (
            args.learn_fixes
            and args.peer_review_mode == "enforce"
            and os.environ.get("JSSPECTOR_PUBLISH_FIXES") == "1"
            and not SHUTDOWN.is_set()
        ):
            batched_promotions = pending_recipe_promotions(state)
            if batched_promotions:
                batched_keys = tuple(
                    file_sha256(item.stage) for item in batched_promotions
                )
                batch_outcome = promote_reviewed_recipe_batch(
                    batched_promotions,
                    scanner=scanner,
                    evolution_gate=lambda promotions: run_recipe_evolution_gate(
                        promotions,
                        run_dir=run_dir,
                        state=state,
                        args=args,
                    ),
                )
                finish_recipe_promotions(
                    batched_keys,
                    state=state,
                    state_path=state_path,
                    state_lock=state_lock,
                    success=batch_outcome in {"promote", "quarantine"},
                )
                if batch_outcome == "promote":
                    counters["recipe_promoted"] += len(batched_promotions)
                elif batch_outcome == "quarantine":
                    counters["recipe_quarantined"] += len(batched_promotions)
                elif batch_outcome == "held":
                    counters["recipe_held"] += len(batched_promotions)
                else:
                    counters["recipe_promotion_failed"] += 1
        deadline_clock_stop.set()
        if deadline_clock is not None:
            deadline_clock.join(timeout=5)
        storage_monitor_stop.set()
        storage_monitor.join(timeout=10)
        monitor.stop()
        monitor.join(timeout=10)

    with experiment_inventory_lock:
        pinned_records = [
            pinned_inventory[repository]
            for repository in sorted(pinned_inventory, key=str.casefold)
        ]
    (run_dir / "experiment-inventory.jsonl").write_text(
        "".join(json.dumps(record, sort_keys=True) + "\n" for record in pinned_records),
        encoding="utf-8",
    )

    checkouts_root = run_dir / "checkouts"
    if checkouts_root.exists():
        for checkout in checkouts_root.iterdir():
            if checkout.is_dir():
                remove_checkout(checkout, run_dir)
        try:
            checkouts_root.rmdir()
        except OSError:
            pass

    cleanup = cleanup_owned_docker_resources(
        run_label, artifact=run_dir / "docker-cleanup.json"
    )
    counters["docker_cleanup_failed"] += len(cleanup["failures"])
    emit_event(
        "docker_cleanup_finished",
        phase="final",
        failures=len(cleanup["failures"]),
    )
    final_storage_gc = cleanup_online_docker_storage(
        docker_baseline,
        cache_gb=args.docker_cache_gb,
        min_free_gb=args.min_free_gb,
        artifact=run_dir / "docker-storage-final.json",
    )
    counters["docker_storage_gc_cycles"] += 1
    counters["docker_storage_gc_failed"] += len(final_storage_gc["failures"])
    emit_event(
        "storage_gc",
        phase="final",
        free_gib=free_disk_gb(out),
        failures=len(final_storage_gc["failures"]),
    )

    # Repositories rejected by the PVR filter are not queried again on every bounded run unless
    # the operator explicitly clears state.json.
    checked = run_dir / "checked.txt"
    if checked.exists():
        for repository in checked.read_text(encoding="utf-8").split():
            state["processed"].setdefault(
                repository,
                {
                    "status": "pvr-filtered",
                    "processed_at": datetime.now(UTC).isoformat(),
                },
            )
        write_json(state_path, state)

    timeout_retries = sorted(timeout_repositories)
    (run_dir / "retry-timeouts.txt").write_text(
        "".join(f"{repository}\n" for repository in timeout_retries),
        encoding="utf-8",
    )
    counters["timeout_retries"] = len(timeout_retries)
    with failures_lock:
        ordered_failures = sorted(
            failures,
            key=lambda failure: (
                failure["stage"],
                failure["repository"],
                failure["reason"],
            ),
        )
    write_json(run_dir / "failures.json", {"failures": ordered_failures})

    performance = resources.performance_summary(
        monitor.performance.snapshot(),
        list(monitor.samples),
        static_parallel=args.static_parallel,
    )
    for line in resources.performance_lines(performance, performance, window="whole pass"):
        log(f"PERFORMANCE {line}")
    repository_failures = counters["static_failed"] + counters["verification_failed"]
    fatal_failures = (
        counters["sync_failed"]
        + counters["docker_cleanup_failed"]
        + counters["docker_storage_gc_failed"]
        + counters["recipe_promotion_failed"]
    )
    expected_experiment_deadline = bool(
        args.experiment_minutes is not None and EXPERIMENT_DEADLINE_REACHED.is_set()
    )
    expected_run_deadline = bool(
        args.run_minutes is not None and RUN_DEADLINE_REACHED.is_set()
    )
    expected_deadline = expected_experiment_deadline or expected_run_deadline
    if args.experiment_minutes is not None:
        emit_event(
            "experiment_finished",
            experiment_id=args.experiment_id or stamp,
            outcome=("deadline" if expected_experiment_deadline else "inventory-exhausted"),
            censored=counters["experiment_censored"],
            not_admitted=counters["experiment_not_admitted"],
        )
    if SHUTDOWN.is_set() and not expected_deadline:
        emit_event("run_interrupted", output=str(run_dir))
    else:
        emit_event(
            "run_finished",
            output=str(run_dir),
            verified_findings=counters["verified_findings"],
            failures=repository_failures + fatal_failures,
            expected_deadline=expected_deadline,
        )
    run_metrics = {
        "discovery": discovery_metrics,
        **counters,
        "performance": performance,
        "elapsed_s": round(time.monotonic() - started, 1),
        "configuration": {
            "pvr_parallel": args.pvr_parallel,
            "max_repo_size_mb": args.max_repo_size_mb,
            "satori_profile": args.satori_profile,
            "satori_blacklist_enabled": args.satori_blacklist,
            "satori_blacklist": len(remote_blacklist),
            "static_parallel": args.static_parallel,
            "max_checkouts": args.max_checkouts,
            "parallel_no_ai": args.parallel_no_ai,
            "parallel_ai": args.parallel_ai,
            "parallel_docker": args.parallel_docker,
            "docker_slots_final": docker_slots.limit,
            "docker_ceiling": plan.docker_ceiling,
            "target_utilization": args.target_utilization,
            "governed": capacity.governed,
            "capacity_limited_by": plan.limited_by,
            "costs": capacity.costs.source,
            "calibrate": args.calibrate,
            "experiment_id": args.experiment_id,
            "experiment_minutes": args.experiment_minutes,
            "experiment_drain_minutes": args.experiment_drain_minutes,
            "run_minutes": args.run_minutes,
            "run_drain_minutes": args.run_drain_minutes,
            "min_free_gb": args.min_free_gb,
            "docker_cache_gb": args.docker_cache_gb,
            "docker_gc_every": args.docker_gc_every,
            "verify_run_label": run_label,
            "scan_threads": args.scan_threads,
            "verify_threads": args.verify_threads,
            "max_candidates": args.max_candidates,
            "ai_candidates": args.ai_candidates,
            "ai_attempts": args.ai_attempts,
            "ai_timeout": args.ai_timeout,
            "ai_model": args.ai_model,
            "fix_attempts": args.fix_attempts,
            "fix_timeout": args.fix_timeout,
            "fix_orchestrated_timeout": args.fix_orchestrated_timeout,
            "fix_model": args.fix_model,
            "learn_fixes": args.learn_fixes,
            "peer_review": args.peer_review,
            "peer_review_mode": args.peer_review_mode,
            "peer_review_timeout": args.peer_review_timeout,
            "parallel_peer_review": args.parallel_peer_review,
            "peer_review_model": args.peer_review_model,
            "peer_review_reasoning": args.peer_review_reasoning,
            "clone_timeout": args.clone_timeout,
            "static_timeout": args.static_timeout,
            "verify_timeout": args.verify_timeout,
            "verify_extended_timeout": args.verify_extended_timeout,
            "verify_startup_timeout": args.verify_startup_timeout,
            "verify_candidate_soft_timeout": args.verify_candidate_soft_timeout,
            "verify_candidate_hard_timeout": args.verify_candidate_hard_timeout,
        },
    }
    write_json(run_dir / "online.json", run_metrics)
    verdict_paths = sorted((run_dir / "peer-reviews").glob("**/verdict.json"))
    experiment_summary = experiment.summarize_files(
        [run_dir / "events.jsonl"],
        verdict_paths,
        resource_paths=[run_dir / "resources.jsonl"],
    )
    experiment.write_summary(run_dir, experiment_summary)
    log(
        f"ONLINE_DONE discovered={discovery_metrics['found']} "
        f"static={counters['static_completed']} "
        f"verified_repositories={counters['verified_repositories']} "
        f"repository_failures={repository_failures} fatal_failures={fatal_failures}"
    )
    if capacity.calibration is not None:
        calibration = capacity.calibration
        result = resources.analyze_calibration(
            monitor.samples,
            calibration,
            records=monitor.performance.snapshot(),
            host=capacity.host,
            target=args.target_utilization,
            parallel_ai=args.parallel_ai,
            static_parallel=args.static_parallel,
            max_repo_size_mb=args.max_repo_size_mb,
        )
        saved: Path | None = None
        if "error" not in result:
            resources.save_profile(
                capacity.profile_path,
                resources.calibration_profile(
                    result, host=capacity.host, target=args.target_utilization
                ),
            )
            saved = capacity.profile_path
        write_json(run_dir / "calibration.json", result)
        report = resources.render_calibration(
            result, target=args.target_utilization, profile=saved
        )
        log(f"CALIBRATION_RESULT saved={saved is not None} artifact=calibration.json")
        print(report, flush=True)
        emit_event(
            "calibration_finished",
            output=str(run_dir),
            success=saved is not None,
            report=report,
        )
        completed_window = calibration.phase == "done"
        _run_lock.close()
        LOG_PATH = None
        if saved is not None:
            return 0
        return 130 if SHUTDOWN.is_set() and not completed_window else 1
    if SHUTDOWN.is_set() and not expected_deadline:
        _run_lock.close()
        LOG_PATH = None
        return 130
    exit_code = 1 if fatal_failures else 0
    _run_lock.close()
    LOG_PATH = None
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
