"""Environment preflight for `jsspector online`.

A pass depends on several tools and accounts: git to clone, the scanner binary, GitHub for
discovery, Docker for verification, Claude for ranking, fixes and peer review, Satori for
the repository blacklist and issues, and cargo plus git push access when it evolves the scanner.
Any of them failing hours into a pass wastes the pass, so
every run verifies the ones it will use before it discovers a single repository, and
`--preflight` reports the same verdict without starting anything.

Each check makes the smallest real call that proves access (a one-word answer from every Claude
model, a Satori read, a dry-run push); nothing here creates account state.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping

from resources import MODEL_QUESTION_S, MODEL_REASONS, ModelPause, model_reason

OK = "ok"
WARN = "warn"
FAIL = "fail"
SKIP = "skip"
SYMBOLS = {OK: "✓", WARN: "!", FAIL: "✗", SKIP: "–"}
PROMPT = "Reply with exactly the word OK and nothing else."
SATORI_CREDENTIALS = Path.home() / ".satori_credentials.yml"
# satori prints this text instead of an empty JSON listing, even with --json, when an account
# has nothing in a collection yet (a new account's issues).
_SATORI_EMPTY = re.compile(r"^No [A-Za-z ]+ found\.?$")


def satori_empty_listing(stdout: str) -> bool:
    """Whether a `satori --json` listing printed its plain-text "nothing here" answer."""
    return bool(_SATORI_EMPTY.match((stdout or "").strip()))


# HTTP statuses that mean the account itself may not do this (login, plan, permission), so every
# later attempt would fail the same way.
SATORI_ACCOUNT_STATUSES = frozenset({401, 402, 403})


def satori_error(stdout: str, stderr: str = "") -> tuple[int | None, str]:
    """The HTTP status and message satori reported, or (None, last line) when it gave none.

    The CLI prints its JSON error on either stream depending on the command, so both are read.
    """
    for text in (stdout or "", stderr or ""):
        start = text.find("{")
        if start < 0:
            continue
        try:
            payload, _end = json.JSONDecoder().raw_decode(text.strip(), text.strip().find("{"))
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and ("detail" in payload or "status_code" in payload):
            status = payload.get("status_code")
            detail = str(payload.get("detail") or "").strip()
            return (
                status if isinstance(status, int) else None,
                f"HTTP {status}: {detail}" if status and detail else detail or f"HTTP {status}",
            )
    return None, _last_line(stderr, stdout)


def satori_listing_problem(stdout: str) -> str | None:
    """Why a `satori --json` listing is unusable, or None when it parses as one."""
    if satori_empty_listing(stdout):
        return None
    text = (stdout or "").strip()
    start = text.find("{")
    try:
        payload, _end = json.JSONDecoder().raw_decode(text, start) if start >= 0 else (None, 0)
    except json.JSONDecodeError:
        payload = None
    if not isinstance(payload, dict):
        return f"no JSON listing in its answer ({_last_line(text) or 'empty'})"
    if not isinstance(payload.get("items"), list):
        return "its JSON listing has no items array"
    return None


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str
    fix: str = ""


@dataclass(frozen=True)
class Needs:
    """What this pass will use, derived from its arguments."""

    github_tokens: tuple[str, ...] = ()
    claude_models: tuple[str, ...] = ()
    claude_environment: Mapping[str, str] | None = None
    satori_cli: str = "satori"
    satori_profile: str | None = None
    satori_writes: bool = False
    # A pass of the last day read the issues: that this account can is known, and asking takes minutes.
    satori_was_listed: bool = False
    evolve: bool = False
    evolve_root: Path | None = None
    evolve_unavailable: str | None = None
    scanner: Path | None = None
    # The pause that the scanners of this computer share: while it holds, nothing is asked.
    model_pause: ModelPause | None = None


@dataclass
class Report:
    checks: list[Check]
    rejected_tokens: set[str] = field(default_factory=set)

    @property
    def ready(self) -> bool:
        return all(check.status != FAIL for check in self.checks)


Runner = Callable[..., subprocess.CompletedProcess]
Fetch = Callable[[str], tuple[int, str]]


def run_command(
    command: list[str],
    *,
    input_text: str | None = None,
    timeout: int = 60,
    env: Mapping[str, str] | None = None,
    cwd: str | Path | None = None,
) -> subprocess.CompletedProcess:
    """Run one probe; a missing binary or a timeout is a result, not an exception."""
    try:
        return subprocess.run(
            command,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=dict(env) if env is not None else None,
            cwd=cwd,
            check=False,
            start_new_session=True,
            stdin=None if input_text is not None else subprocess.DEVNULL,
        )
    except FileNotFoundError:
        return subprocess.CompletedProcess(command, 127, "", f"{command[0]}: not found")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(command, 124, "", f"no answer within {timeout}s")


def fetch_github_user(token: str) -> tuple[int, str]:
    request = urllib.request.Request(
        "https://api.github.com/user",
        headers={
            "Authorization": f"token {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "jsspector-online-preflight",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as error:
        return 0, str(error)


def _last_line(*texts: str) -> str:
    for text in texts:
        lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
        if lines:
            return lines[-1][:300]
    return ""


def check_docker(runner: Runner) -> Check:
    completed = runner(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=30)
    version = completed.stdout.strip()
    if completed.returncode == 0 and version:
        return Check("Docker", OK, f"engine {version}")
    return Check(
        "Docker",
        FAIL,
        _last_line(completed.stderr, completed.stdout) or f"exit {completed.returncode}",
        "start Docker and make its socket accessible to this user",
    )


def _version(completed: subprocess.CompletedProcess) -> str | None:
    if completed.returncode:
        return None
    found = re.search(r"\d+\.\d+(?:\.\d+)?", f"{completed.stdout} {completed.stderr}")
    return found.group(0) if found else "present"


def check_tools(needs: Needs, runner: Runner) -> Check:
    """The host programs every pass runs; account checks cover Claude and Satori."""
    tools: list[tuple[str, list[str], bool, str, Path | None]] = [
        ("git", ["git", "--version"], True, "install git", None),
    ]
    if needs.scanner is not None:
        tools.append(
            (
                "jsspector",
                [str(needs.scanner), "--version"],
                True,
                "build JSSpector or set JSSPECTOR_BINARY",
                None,
            )
        )
    if needs.evolve:
        tools.append(
            (
                "cargo",
                ["cargo", "--version"],
                True,
                "install Rust with rustup and put ~/.cargo/bin on PATH, or pass --no-evolve",
                # Evolution runs cargo inside the checkout, whose rust-toolchain.toml picks the
                # toolchain; outside it rustup may have no default and fail.
                needs.evolve_root,
            )
        )
    tools.append(
        (
            "gh",
            ["gh", "--version"],
            False,
            "install gh to add its login to the GitHub token pool",
            None,
        )
    )
    found: list[str] = []
    missing: list[str] = []
    optional: list[str] = []
    fixes: list[str] = []
    for name, command, required, fix, cwd in tools:
        version = _version(runner(command, timeout=30, cwd=cwd))
        if version is not None:
            found.append(f"{name} {version}")
            continue
        (missing if required else optional).append(name)
        fixes.append(fix)
    detail = ", ".join(found) or "none found"
    if missing:
        return Check(
            "Tools",
            FAIL,
            f"{', '.join(missing)} not available (found: {detail})",
            "; ".join(fixes),
        )
    if optional:
        return Check(
            "Tools", WARN, f"{detail}; {', '.join(optional)} not installed", "; ".join(fixes)
        )
    return Check("Tools", OK, detail)


def check_github(tokens: tuple[str, ...], fetch: Fetch) -> tuple[Check, set[str]]:
    if not tokens:
        return (
            Check(
                "GitHub",
                FAIL,
                "no token: discovery would be limited to 60 anonymous calls an hour",
                "run `gh auth login` or list tokens in ~/.config/jsspector/github-tokens",
            ),
            set(),
        )
    valid: list[str] = []
    rejected: dict[str, str] = {}
    for token in tokens:
        status, body = fetch(token)
        try:
            payload = json.loads(body) if body else {}
        except json.JSONDecodeError:
            payload = {}
        if status == 200 and isinstance(payload, dict) and payload.get("login"):
            valid.append(str(payload["login"]))
            continue
        message = payload.get("message") if isinstance(payload, dict) else None
        rejected[token] = f"HTTP {status}: {message}" if message else f"HTTP {status}"
    reasons = sorted(set(rejected.values()))
    if not valid:
        return (
            Check(
                "GitHub",
                FAIL,
                f"no token works ({'; '.join(reasons)})",
                "replace the rejected tokens (suspended or revoked accounts fail here)",
            ),
            set(rejected),
        )
    detail = f"{len(valid)} token{'s' if len(valid) != 1 else ''} valid: {', '.join(valid)}"
    if rejected:
        return (
            Check(
                "GitHub",
                WARN,
                f"{detail}; {len(rejected)} rejected and left out of this pass "
                f"({'; '.join(reasons)})",
                "remove the rejected tokens from GITHUB_TOKENS, the token file or gh",
            ),
            set(rejected),
        )
    return Check("GitHub", OK, detail), set()


def claude_command(model: str) -> list[str]:
    return [
        "claude",
        "-p",
        "--model",
        model,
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


def ask_tiny(model: str, environment, runner: Runner) -> str:
    """One word from `model`, without tools: "" when it answered, else what the call printed, so that
    `resources.model_reason` can read why."""
    completed = runner(claude_command(model), input_text=PROMPT, timeout=MODEL_QUESTION_S, env=environment)
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        payload = {}
    payload = payload if isinstance(payload, dict) else {}
    if completed.returncode == 0 and not payload.get("is_error") and str(payload.get("result") or "").strip():
        return ""
    said = str(payload.get("result") or _last_line(completed.stderr, completed.stdout)
               or f"exit {completed.returncode}")[:300]
    if status := payload.get("api_error_status"):
        said = f"API Error: {status} {said}"
    if completed.returncode in (126, 127) or completed.returncode < 0 and not completed.stdout.strip():
        said = f"claude could not be run (exit {completed.returncode}): {said}"
    return said


def _utc(when: float | None) -> str:
    return time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime(when))


def check_claude(models: tuple[str, ...], environment, runner: Runner, pause: ModelPause | None = None) -> Check:
    """`model: answers`, `model: <why it cannot be asked> since <UTC>` or `model: off`. It warns and
    never stops a pass: what needs no model goes on, and what needs one waits."""
    if not models:
        return Check("Claude", SKIP, "model: off")
    record = pause.record() if pause else {}
    if record and record["until"] > time.time():
        reason = record["reason"] if record["reason"] in MODEL_REASONS else "limit"
        return Check("Claude", WARN, f"model: {reason} since {_utc(record['since'])} (paused, not asked)")
    for model in models:
        if said := ask_tiny(model, environment, runner):
            return Check(
                "Claude",
                WARN,
                f"model: {model_reason(said) or 'unanswered'} since {_utc(None)} ({model}: {said})",
                "run `claude`, then /login with the account this pass should use "
                "(API keys in the environment are ignored)",
            )
    return Check("Claude", OK, "model: answers")


# Seconds a Satori listing may take before the preflight calls the service unreachable.
SATORI_LISTING_TIMEOUT_S = 420


def check_satori(needs: Needs, runner: Runner, credentials: Path) -> Check:
    profile = needs.satori_profile
    if profile is None:
        return Check("Satori", SKIP, "not needed: this pass neither reads nor writes Satori")
    cli = shutil.which(needs.satori_cli)
    if cli is None:
        return Check(
            "Satori",
            FAIL,
            f"{needs.satori_cli} is not installed",
            "install satori-ci>=2.0.6 from PyPI",
        )
    if profile != "default":
        try:
            text = credentials.read_text(encoding="utf-8")
        except OSError:
            text = ""
        if not re.search(rf"^{re.escape(profile)}:\s*$", text, re.MULTILINE):
            return Check(
                "Satori",
                FAIL,
                f"profile {profile} is not in {credentials}; satori would silently use the "
                "default account instead",
                f"add `{profile}:` with its `token:` to {credentials}, or pass --satori-profile",
            )
    environment = {**os.environ, "SATORI_PROFILE": profile}
    import_fix = runner(
        [cli, "issue", "import-fix", "--help"], timeout=15, env=environment
    )
    if import_fix.returncode:
        return Check(
            "Satori",
            FAIL,
            f"{needs.satori_cli} does not support issue import-fix",
            "upgrade satori-ci to 2.0.6 or newer from PyPI",
        )
    # A line that is full for a moment says nothing about the account, and a pass waits for this.
    for _ in range(3):
        whoami = runner([cli, "whoami"], timeout=45, env=environment)
        name = re.search(r"^Name:\s*(.+)$", whoami.stdout, re.MULTILINE)
        if not re.search(r"timed? ?out", whoami.stdout + whoami.stderr, re.IGNORECASE):
            break
    if whoami.returncode or name is None:
        return Check(
            "Satori",
            FAIL,
            f"profile {profile} is not authenticated: "
            f"{_last_line(whoami.stderr, whoami.stdout) or f'exit {whoami.returncode}'}",
            f"put a valid CLI token (sat_…) under `{profile}:` in {credentials}",
        )
    account = name.group(1).strip()
    # The same listings the repository blacklist reads, parsed the way the controller parses them.
    # The issue listing of a large organization has taken over 80s to answer on its own, so a slow
    # answer is given time; only an error or no answer at all fails the check.
    slow = ""
    for collection in ("advisories",) if needs.satori_was_listed else ("issues", "advisories"):
        listing = runner(
            [cli, "--json", "--page", "1", "--quantity", "1", collection],
            timeout=SATORI_LISTING_TIMEOUT_S,
            env=environment,
        )
        problem = (
            _last_line(listing.stderr, listing.stdout) or f"exit {listing.returncode}"
            if listing.returncode
            else satori_listing_problem(listing.stdout)
        )
        # The account could read them less than a day ago, and the pass reads them beside its work.
        if problem and needs.satori_was_listed and re.search(r"time(?:d ?out|out)", problem, re.IGNORECASE):
            slow = f"; the list of {collection} did not come in time now"
            continue
        if problem:
            return Check(
                "Satori",
                FAIL,
                f"profile {profile} ({account}) cannot list {collection}: {problem}",
                "check the account's access in the Satori dashboard and the satori version",
            )
    detail = f"profile {profile} as {account}; issues and advisories readable{slow}"
    if needs.satori_writes:
        failure = _satori_write_probe(cli, profile, account, runner, environment)
        if failure is not None:
            return failure
        detail += "; can create and delete reports"
    return Check("Satori", OK, detail)


def _satori_write_probe(
    cli: str, profile: str, account: str, runner: Runner, environment: Mapping[str, str]
) -> Check | None:
    """Create the smallest private report the pass would create, then delete it.

    Reads passing proves nothing about writes: an account can read everything and still be refused
    (a plan without report creation answers HTTP 403 "PRO plan or better is required"). The probe
    goes through the same `local` command the synchronization uses and leaves nothing behind.
    """
    with tempfile.TemporaryDirectory(prefix="jsspector-preflight-satori-") as directory:
        (Path(directory) / ".satori.yml").write_text(
            "settings:\n  name: JSSpector preflight probe\ntest:\n  run:\n    - echo preflight\n",
            encoding="utf-8",
        )
        created = runner(
            [
                cli,
                "local",
                directory,
                "--visibility",
                "private",
                "--tag",
                "jsspector_preflight",
                "probe",
            ],
            timeout=180,
            env=environment,
        )
    if created.returncode:
        _status, message = satori_error(created.stdout, created.stderr)
        return Check(
            "Satori",
            FAIL,
            f"profile {profile} ({account}) cannot create reports: "
            f"{message or f'exit {created.returncode}'}",
            f"change the plan of that Satori account, or pass --satori-profile for one that "
            f"can create reports",
        )
    answer = f"{created.stdout}\n{created.stderr}"
    found = re.search(r"Report ID\s+(\S+)", answer) or re.search(r'"id"\s*:\s*"([^"]+)"', answer)
    if found is None:
        return Check(
            "Satori",
            WARN,
            f"profile {profile} created a probe report but its id could not be read; delete "
            "the report named 'JSSpector preflight probe' by hand",
        )
    delete_error = ""
    for attempt in range(5):
        deleted = runner([cli, "report", found.group(1), "delete"], timeout=60, env=environment)
        if deleted.returncode == 0:
            return None
        status, message = satori_error(deleted.stdout, deleted.stderr)
        delete_error = message or f"exit {deleted.returncode}"
        # A freshly uploaded LOCAL execution is briefly absent from the delete path even though it
        # is already returned by listings. Authentication and plan errors will not improve.
        if status in (401, 403) or status is None or attempt == 4:
            break
        time.sleep(2)
    return Check(
        "Satori",
        WARN,
        f"profile {profile} created probe report {found.group(1)} but could not delete it: "
        f"{delete_error}",
        f"satori report {found.group(1)} delete",
    )


def check_git(needs: Needs, runner: Runner) -> Check:
    if not needs.evolve:
        return Check("Git", SKIP, "not needed: this pass does not evolve the scanner")
    if needs.evolve_unavailable:
        reason = needs.evolve_unavailable
        if "uncommitted" in reason:
            fix = "commit and push or discard those changes, or pass --no-evolve"
        elif "unpublished" in reason:
            fix = "push those commits, or pass --no-evolve"
        elif "jsspector binary" in reason:
            fix = "start the pass with `jsspector online`, or pass --no-evolve"
        else:
            fix = "point JSSPECTOR_SOURCE_ROOT at a JSSpector checkout, or pass --no-evolve"
        return Check("Git", FAIL, f"evolution cannot publish: {reason}", fix)
    root = needs.evolve_root
    if root is None:
        return Check(
            "Git",
            FAIL,
            "evolution needs the JSSpector source checkout and none was given",
            "run through the jsspector binary built from that checkout, or pass --no-evolve",
        )
    upstream = runner(
        ["git", "-C", str(root), "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}"],
        timeout=15,
    )
    remote, _, branch = upstream.stdout.strip().partition("/")
    if upstream.returncode or not remote or not branch:
        return Check(
            "Git", FAIL, f"{root} has no upstream branch", "git branch --set-upstream-to origin/main"
        )
    push = runner(
        ["git", "-C", str(root), "push", "--dry-run", "--porcelain", remote, f"HEAD:refs/heads/{branch}"],
        timeout=60,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
    )
    if push.returncode:
        return Check(
            "Git",
            FAIL,
            f"cannot push to {remote}/{branch}: "
            f"{_last_line(push.stderr, push.stdout) or f'exit {push.returncode}'}",
            "authenticate git with an account that can write to that repository "
            "(`gh auth login` and `gh auth setup-git`)",
        )
    return Check("Git", OK, f"push to {remote}/{branch} accepted (dry run) from {root}")


def run(
    needs: Needs,
    *,
    runner: Runner = run_command,
    fetch: Fetch = fetch_github_user,
    credentials: Path = SATORI_CREDENTIALS,
) -> Report:
    """Run every check concurrently; the slowest (a model answer) bounds the wait."""
    with ThreadPoolExecutor(max_workers=6) as pool:
        tools = pool.submit(check_tools, needs, runner)
        docker = pool.submit(check_docker, runner)
        github = pool.submit(check_github, needs.github_tokens, fetch)
        claude = pool.submit(check_claude, needs.claude_models, needs.claude_environment, runner,
                             needs.model_pause)
        satori = pool.submit(check_satori, needs, runner, credentials)
        git = pool.submit(check_git, needs, runner)
        github_check, rejected = github.result()
        checks = [
            tools.result(),
            docker.result(),
            github_check,
            claude.result(),
            satori.result(),
            git.result(),
        ]
    return Report(checks=checks, rejected_tokens=rejected)


def render(report: Report) -> str:
    failures = sum(check.status == FAIL for check in report.checks)
    verdict = (
        "READY to start"
        if report.ready
        else f"NOT READY: {failures} problem{'s' if failures != 1 else ''} to fix first"
    )
    lines = [f"jsspector online preflight — {verdict}"]
    width = max((len(check.name) for check in report.checks), default=0)
    for check in report.checks:
        lines.append(f"  {SYMBOLS[check.status]} {check.name:<{width}}  {check.detail}")
        if check.fix and check.status in {FAIL, WARN}:
            lines.append(f"    {'':<{width}}  fix: {check.fix}")
    return "\n".join(lines)
