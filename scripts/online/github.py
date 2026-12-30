"""GitHub client: repository search, reporting capabilities and metadata (REST, and one GraphQL
query for the contact gate).

Stdlib only, so it runs inside the Satori job. Each token has its own rate-limit windows
(``core`` for PVR checks, ``search`` for repository search), so a pool of N tokens gives
about N times the throughput. The pool hands each call to the next token in turn; every
token paces itself under GitHub's limits and waits out its own window when it runs dry.
"""
import base64
import gzip
import itertools
import json
import logging
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.client import HTTPException
from pathlib import Path

API = "https://api.github.com"
GRAPHQL = f"{API}/graphql"
# Everything the pre-verification contact gate needs, in one call: the repository's security
# policy (its link and text, also an organization's default in its `.github` repository), and the
# owner's public email, LinkedIn accounts and profile README. Each REST equivalent is a call of its
# own, five to seven per repository, which ran the core budget dry and stalled the static workers.
CONTACT_QUERY = """
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    securityPolicyUrl
    isSecurityPolicyEnabled
    rootPolicy: object(expression: "HEAD:SECURITY.md") { ... on Blob { text } }
    githubPolicy: object(expression: "HEAD:.github/SECURITY.md") { ... on Blob { text } }
    docsPolicy: object(expression: "HEAD:docs/SECURITY.md") { ... on Blob { text } }
  }
  repositoryOwner(login: $owner) {
    __typename
    ... on User {
      email
      socialAccounts(first: 20) { nodes { provider url } }
      profile: repository(name: $owner) {
        url
        readme: object(expression: "HEAD:README.md") { ... on Blob { text } }
        lowerReadme: object(expression: "HEAD:readme.md") { ... on Blob { text } }
      }
    }
    ... on Organization {
      email
      defaults: repository(name: ".github") {
        policy: object(expression: "HEAD:SECURITY.md") { ... on Blob { text } }
      }
    }
  }
}
"""
# A wait longer than this for any token's GraphQL budget defers the lookup instead.
CONTACT_DEFER_S = 60
USER_AGENT = "jsspector-online"
CORE_RESERVE = 50  # calls left in each core window (tokens here are dedicated to discovery)
SEARCH_RESERVE = 1  # one search call left per window
CORE_INTERVAL = 0.1  # seconds between a token's core calls: under the secondary limit
SEARCH_INTERVAL = 2.1  # seconds between a token's search calls: 30 per minute
RETRIES = 5
REQUEST_TIMEOUT = 10  # bounds operator cancellation while urllib owns the thread
SEARCH_PAGE = 100  # results per search page (GitHub's maximum)
SEARCH_MAX = 1000  # results GitHub returns for one query, however many match

log = logging.getLogger("github")


def only_optional(errors):
    """Whether GitHub only says that the owner has no profile page (`owner/owner`) or no defaults
    (`owner/.github`): most have none, and the rest of the answer is whole. Taken for a failure, that
    hid the security policy of every such repository."""
    return all(
        isinstance(error, dict) and error.get("type") == "NOT_FOUND"
        and list(error.get("path") or [])[:2] in (["repositoryOwner", "profile"], ["repositoryOwner", "defaults"])
        for error in errors or ()
    )


def _public_email(value):
    if not isinstance(value, str):
        return None
    email = value.strip()
    local, separator, domain = email.rpartition("@")
    if (
        len(email) > 254
        or not separator
        or not local
        or "." not in domain
        or any(character.isspace() for character in email)
        or email.casefold().endswith("@users.noreply.github.com")
    ):
        return None
    return email


def public_linkedin_url(value):
    """Canonicalize one explicitly published LinkedIn profile URL."""
    if not isinstance(value, str) or not value or len(value) > 2048:
        return None
    try:
        parsed = urllib.parse.urlsplit(value.strip())
        port = parsed.port
    except (TypeError, ValueError):
        return None
    if (
        parsed.scheme != "https"
        or (parsed.hostname or "").casefold() not in {"linkedin.com", "www.linkedin.com"}
        or parsed.username is not None
        or parsed.password is not None
        or port is not None
    ):
        return None
    segments = [segment for segment in parsed.path.split("/") if segment]
    decoded_segments = [urllib.parse.unquote(segment) for segment in segments]
    if (
        len(segments) < 2
        or segments[0].casefold() not in {"in", "company", "school", "showcase"}
        or any(
            not segment
            or segment in {".", ".."}
            or "/" in segment
            or "\\" in segment
            or any(
                character.isspace()
                or ord(character) < 32
                or ord(character) == 127
                for character in segment
            )
            for segment in decoded_segments
        )
    ):
        return None
    path = "/" + "/".join(segments)
    return urllib.parse.urlunsplit(("https", "www.linkedin.com", path, "", ""))


class Budget:
    """Paces one GitHub rate-limit window for one token.

    Calls go out at most every ``interval`` seconds; once the window is down to ``reserve``
    calls every caller sleeps until it resets.
    """

    def __init__(self, interval, reserve, *, label, on_wait=lambda _label, _seconds: None):
        self.interval = interval
        self.reserve = reserve
        self.label = label
        self.on_wait = on_wait
        self._lock = threading.Lock()
        self._next = 0.0
        self.remaining = None
        self.reset = 0.0
        self.waited = 0.0

    def available_by(self):
        """When this window can serve its next call (now, unless exhausted or deferred)."""
        with self._lock:
            ready = self._next
            if self.remaining is not None and self.remaining <= self.reserve:
                ready = max(ready, self.reset + 1)
            return ready

    def acquire(self, should_stop=lambda: False):
        """Block until this token may make the next call, unless the run is stopping."""
        with self._lock:
            now = time.time()
            start = max(now, self._next)
            if self.remaining is not None and self.remaining <= self.reserve \
                    and self.reset > start:
                self.waited += self.reset + 1 - start
                start = self.reset + 1
                self.remaining = None
            elif self.remaining is not None:
                self.remaining -= 1
            self._next = start + self.interval
        delay = max(0.0, start - now)
        if delay >= 1.0:
            self.on_wait(self.label, delay)
        deadline = time.monotonic() + delay
        while True:
            if should_stop():
                return False
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(0.2, remaining))
        return not should_stop()

    def defer(self, seconds):
        """Share a secondary-limit cooldown across every worker using this token."""
        with self._lock:
            now = time.time()
            deferred = max(self._next, now + seconds)
            self.waited += max(0.0, deferred - max(now, self._next))
            self._next = deferred

    def update(self, headers):
        """Record the window state GitHub reports on every response."""
        try:
            remaining = int(headers["X-RateLimit-Remaining"])
            reset = float(headers["X-RateLimit-Reset"])
        except (KeyError, TypeError, ValueError):
            return
        with self._lock:
            self.remaining, self.reset = remaining, reset


def rate_limit_pause(err):
    """Seconds to wait before retrying if err is a GitHub rate limit, else None."""
    if err.code not in (403, 429):
        return None
    retry_after = err.headers.get("Retry-After")
    if retry_after and retry_after.isdigit():
        return int(retry_after)
    if err.headers.get("X-RateLimit-Remaining") == "0":
        return 0  # the window's Budget sleeps until the reset it just recorded
    if b"rate limit" in err.read().lower():
        return 60  # secondary rate limit without headers
    return None


class Session:
    """One token: its auth header and its core and search rate-limit windows."""

    def __init__(self, token, should_stop=lambda: False, on_status=lambda _message: None):
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": "2022-11-28",
            "Accept-Encoding": "gzip",             # a tenth of the bytes
        }
        self.on_status = on_status
        self._status_lock = threading.Lock()
        self._next_status = 0.0
        self.core = Budget(
            CORE_INTERVAL, CORE_RESERVE, label="core", on_wait=self.notice_wait
        )
        self.search = Budget(
            SEARCH_INTERVAL, SEARCH_RESERVE, label="search", on_wait=self.notice_wait
        )
        self.graphql = Budget(
            CORE_INTERVAL, CORE_RESERVE, label="graphql", on_wait=self.notice_wait
        )
        self.should_stop = should_stop

    def notice_wait(self, label, seconds):
        """Publish a bounded wait notice without flooding concurrent workers."""
        now = time.monotonic()
        with self._status_lock:
            if now < self._next_status:
                return
            self._next_status = now + 5.0
        self.on_status(f"GitHub {label} budget waiting about {int(seconds + 0.999)}s")

    def wait(self, seconds):
        """Sleep in cancellable slices rather than hiding a stopped run in backoff."""
        deadline = time.monotonic() + seconds
        while True:
            if self.should_stop():
                return False
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(0.2, remaining))
        return not self.should_stop()

    def post(self, url, body, budget):
        """POST a JSON body -> (HTTP status, payload), with the retries of `call`."""
        return self.call(url, budget, body=body)

    def call(self, url, budget, body=None):
        """GET url (POST `body` as JSON when given) -> (HTTP status, payload); status 0 if every
        retry failed."""
        for attempt in range(RETRIES):
            if not budget.acquire(self.should_stop):
                return 0, None
            if body is None:
                request = urllib.request.Request(url, headers=self.headers)
            else:
                request = urllib.request.Request(
                    url,
                    data=json.dumps(body).encode("utf-8"),
                    headers={**self.headers, "Content-Type": "application/json"},
                    method="POST",
                )
            try:
                with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT) as response:
                    budget.update(response.headers)
                    return response.status, json.loads(_unpacked(response))
            except urllib.error.HTTPError as err:
                budget.update(err.headers)
                pause = rate_limit_pause(err)
                if pause is None and err.code < 500:
                    return err.code, None
                if pause is not None:
                    if pause > 0:
                        budget.defer(pause)
                    continue
                if not self.wait(2 ** attempt):
                    return 0, None
            except (OSError, ValueError, HTTPException):  # network, cut connection, bad body
                if not self.wait(2 ** attempt):
                    return 0, None
        return 0, None


def _unpacked(response):
    """The body of an answer, whether it came compressed or not."""
    body = response.read()
    return gzip.decompress(body) if body[:2] == b"\x1f\x8b" else body


def _blob_text(value):
    text = value.get("text") if isinstance(value, dict) else None
    return text if isinstance(text, str) and len(text.encode("utf-8")) <= 256 * 1024 else None


class TokenPool:
    """A pool of tokens that spreads calls across them, round-robin among those with budget."""

    def __init__(
        self, tokens, should_stop=lambda: False, on_status=lambda _message: None
    ):
        if not tokens:
            raise ValueError("TokenPool needs at least one token")
        self.sessions = [Session(token, should_stop, on_status) for token in tokens]
        self._turn = itertools.cycle(self.sessions)
        self._lock = threading.Lock()

    def _next(self, kind="core"):
        """The next token in turn whose `kind` window can serve now; when every token is
        exhausted or deferred, the one that frees up first. A blind turn would park one call in
        three behind an exhausted account and stall every batch until its window resets."""
        with self._lock:
            now = time.time()
            for _ in range(len(self.sessions)):
                session = next(self._turn)
                if getattr(session, kind).available_by() <= now + 1:
                    return session
            return min(self.sessions, key=lambda item: getattr(item, kind).available_by())

    @property
    def waited(self):
        """Total seconds every token spent waiting out an exhausted window."""
        return sum(s.core.waited + s.search.waited for s in self.sessions)

    @property
    def recommended_parallelism(self):
        """Enough overlap for HTTP latency without overwhelming one credential."""
        return max(1, len(self.sessions) * 2)

    def has_pvr(self, repo):
        """Whether repo has private vulnerability reporting on; None if GitHub did not
        answer. 403/404/451 (no access, gone, legal) count as no PVR."""
        session = self._next()
        status, payload = session.call(
            f"{API}/repos/{repo}/private-vulnerability-reporting", session.core)
        if status == 200:
            return bool((payload or {}).get("enabled"))
        return False if status in (403, 404, 451) else None

    def security_policy_url(self, repo):
        """Return the repository's effective SECURITY.md URL, when GitHub exposes one.

        The community-profile endpoint resolves policies in every supported location and
        organization-level defaults. Missing, inaccessible and malformed profiles are treated as
        no link: this metadata is informational and must never block repository discovery.
        """
        url, _content, _complete = self.security_policy(repo)
        return url

    def security_policy(self, repo):
        """Return ``(validated_html_url, optional_text, lookup_complete)``."""
        session = self._next()
        status, payload = session.call(f"{API}/repos/{repo}/community/profile", session.core)
        if status != 200 or not isinstance(payload, dict):
            return None, None, False
        files = payload.get("files")
        if not isinstance(files, dict) or "security" not in files:
            return None, None, False                    # GitHub does not say it here any more
        security = files["security"]
        url = security.get("html_url") if isinstance(security, dict) else None
        if security is None:
            return None, None, True
        if not isinstance(url, str):
            return None, None, False
        parsed = urllib.parse.urlparse(url)
        path = [part for part in parsed.path.split("/") if part]
        owner_repo = repo.split("/", 1)
        valid_policy_repositories = {owner_repo[1].casefold(), ".github"} if len(owner_repo) == 2 else set()
        if (
            parsed.scheme != "https"
            or parsed.hostname != "github.com"
            or len(owner_repo) != 2
            or len(path) < 3
            or path[0].casefold() != owner_repo[0].casefold()
            or path[1].casefold() not in valid_policy_repositories
        ):
            return None, None, False
        content = None
        complete = True
        api_url = security.get("url") if isinstance(security, dict) else None
        parsed_api_url = urllib.parse.urlparse(api_url) if isinstance(api_url, str) else None
        api_path = (
            [part for part in parsed_api_url.path.split("/") if part]
            if parsed_api_url is not None
            else []
        )
        valid_api_url = (
            parsed_api_url is not None
            and parsed_api_url.scheme == "https"
            and parsed_api_url.hostname == "api.github.com"
            and len(api_path) >= 4
            and api_path[0] == "repos"
            and api_path[1].casefold() == owner_repo[0].casefold()
            and api_path[2].casefold() in valid_policy_repositories
            and api_path[3] == "contents"
        )
        if valid_api_url:
            content_session = self._next()
            content_status, content_payload = content_session.call(api_url, content_session.core)
            encoded = content_payload.get("content") if isinstance(content_payload, dict) else None
            if content_status == 200 and isinstance(encoded, str):
                try:
                    content = base64.b64decode(encoded, validate=False).decode(
                        "utf-8", errors="replace"
                    )
                except (ValueError, TypeError):
                    complete = False
            else:
                complete = False
        else:
            complete = False
        return url, content, complete

    def public_owner_email(self, repo):
        """Return the repository owner's explicitly public GitHub email, if present."""
        owner = repo.split("/", 1)[0]
        if not owner:
            return None
        quoted = urllib.parse.quote(owner, safe="")
        session = self._next()
        status, payload = session.call(f"{API}/users/{quoted}", session.core)
        if status == 200 and isinstance(payload, dict):
            email = _public_email(payload.get("email"))
            if email:
                return email, True
            if payload.get("type") != "Organization":
                return None, True
        elif status not in (404,):
            return None, False
        organization_session = self._next()
        status, payload = organization_session.call(
            f"{API}/orgs/{quoted}", organization_session.core
        )
        if status == 200 and isinstance(payload, dict):
            return _public_email(payload.get("email")), True
        return (None, True) if status == 404 else (None, False)

    def public_owner_social_accounts(self, repo):
        """Return explicitly published, validated owner social accounts and lookup completeness.

        GitHub classifies profile social links by provider. Only LinkedIn is currently a supported
        disclosure channel; accepting neither names nor search results keeps the association tied
        to what the repository owner chose to publish on GitHub.
        """
        owner = repo.split("/", 1)[0]
        if not owner:
            return (), False
        quoted = urllib.parse.quote(owner, safe="")
        session = self._next()
        status, payload = session.call(
            f"{API}/users/{quoted}/social_accounts?per_page=100", session.core
        )
        if status == 404:
            return (), True
        if status != 200 or not isinstance(payload, list):
            return (), False
        accounts = []
        seen = set()
        for item in payload:
            if not isinstance(item, dict) or item.get("provider") != "linkedin":
                continue
            url = public_linkedin_url(item.get("url"))
            if url is None or url.casefold() in seen:
                continue
            seen.add(url.casefold())
            accounts.append(("linkedin", url))
            if len(accounts) >= 4:
                break
        return tuple(accounts), True

    def owner_profile_readme(self, repo):
        """Return ``(html_url, content, lookup_complete)`` for ``owner/owner`` README."""
        owner = repo.split("/", 1)[0]
        if not owner:
            return None, None, False
        quoted = urllib.parse.quote(owner, safe="")
        session = self._next()
        status, payload = session.call(
            f"{API}/repos/{quoted}/{quoted}/readme", session.core
        )
        if status == 404:
            return None, None, True
        if status != 200 or not isinstance(payload, dict):
            return None, None, False
        encoded = payload.get("content")
        html_url = payload.get("html_url")
        if not isinstance(encoded, str):
            return None, None, False
        try:
            content = base64.b64decode(encoded, validate=False).decode(
                "utf-8", errors="replace"
            )
        except (ValueError, TypeError):
            return None, None, False
        if len(content.encode("utf-8")) > 256 * 1024:
            return None, None, False
        if not isinstance(html_url, str) or not html_url.startswith(
            f"https://github.com/{owner}/{owner}/"
        ):
            html_url = f"https://github.com/{owner}"
        return html_url, content, True

    def graphql_available(self):
        """Whether some token's GraphQL budget can serve a call soon."""
        session = self._next("graphql")
        return session.graphql.available_by() <= time.time() + CONTACT_DEFER_S

    def owner_contacts(self, repo):
        """Every contact the gate reads, from one GraphQL call, in the shapes the REST lookups
        return: ``{"policy": (url, content, complete), "email": (email, complete), "socials":
        (accounts, complete), "profile": (url, content, complete)}``. ``None`` when the call
        failed (the REST lookups then answer instead) or when every token's budget is spent for
        longer than ``CONTACT_DEFER_S`` (the repository is then deferred, not waited for)."""
        owner, _, name = repo.partition("/")
        if not owner or not name or not self.graphql_available():
            return None
        session = self._next("graphql")
        status, payload = session.post(
            GRAPHQL, {"query": CONTACT_QUERY, "variables": {"owner": owner, "name": name}},
            session.graphql,
        )
        if status != 200 or not isinstance(payload, dict) or not only_optional(payload.get("errors")):
            return None
        data = payload.get("data")
        if not isinstance(data, dict):
            return None
        repository = data.get("repository") if isinstance(data.get("repository"), dict) else {}
        account = data.get("repositoryOwner") if isinstance(data.get("repositoryOwner"), dict) else {}

        policy_url = None
        url = repository.get("securityPolicyUrl")
        if repository.get("isSecurityPolicyEnabled") and isinstance(url, str):
            parsed = urllib.parse.urlparse(url)
            path = [part for part in parsed.path.split("/") if part]
            if (
                parsed.scheme == "https"
                and parsed.hostname == "github.com"
                and len(path) >= 3
                and path[0].casefold() == owner.casefold()
                and path[1].casefold() in {name.casefold(), ".github"}
            ):
                policy_url = url
        defaults = account.get("defaults") if isinstance(account.get("defaults"), dict) else {}
        policy_text = next(
            (
                text
                for text in (
                    _blob_text(repository.get("rootPolicy")),
                    _blob_text(repository.get("githubPolicy")),
                    _blob_text(repository.get("docsPolicy")),
                    _blob_text(defaults.get("policy")),
                )
                if text
            ),
            None,
        )
        if policy_url is None:
            policy_text = None

        email = _public_email(account.get("email"))
        accounts = []
        seen = set()
        social = account.get("socialAccounts")
        for node in (social.get("nodes") if isinstance(social, dict) else None) or ():
            if not isinstance(node, dict) or str(node.get("provider", "")).upper() != "LINKEDIN":
                continue
            linkedin = public_linkedin_url(node.get("url"))
            if linkedin is None or linkedin.casefold() in seen:
                continue
            seen.add(linkedin.casefold())
            accounts.append(("linkedin", linkedin))
            if len(accounts) >= 4:
                break
        profile = account.get("profile") if isinstance(account.get("profile"), dict) else {}
        readme = _blob_text(profile.get("readme")) or _blob_text(profile.get("lowerReadme"))
        profile_url = f"https://github.com/{owner}/{owner}/" if readme else None
        return {
            "policy": (policy_url, policy_text, True),
            "email": (email, True),
            "socials": (tuple(accounts), True),
            "profile": (profile_url, readme, True),
        }

    def repository(self, repo):
        """Repository metadata, or None when GitHub cannot provide it."""
        session = self._next()
        status, payload = session.call(f"{API}/repos/{repo}", session.core)
        return payload if status == 200 and isinstance(payload, dict) else None

    def search(self, query, page=1):
        """One page of a repository search -> (items, total_count); (None, 0) on failure."""
        url = (f"{API}/search/repositories?q={urllib.parse.quote(query)}"
               f"&per_page={SEARCH_PAGE}&page={page}&sort=updated&order=desc")
        session = self._next("search")
        status, payload = session.call(url, session.search)
        if status != 200 or payload is None:
            return None, 0
        return payload.get("items", []), payload.get("total_count", 0)


# --- a stranger's repository on this computer ---

# What git is told, so that a clone stays passive: no hooks, no LFS downloads, no credentials.
GIT_SETTINGS = (
    f"core.hooksPath={os.devnull}",
    "core.fsmonitor=false",
    "protocol.file.allow=never",
    "protocol.ext.allow=never",
    "submodule.recurse=false",
    "filter.lfs.required=false",
    "filter.lfs.smudge=",
    "filter.lfs.process=",
    "filter.lfs.clean=",
    "credential.helper=",
    "core.askPass=",
    "advice.detachedHead=false",
)
GIT_NEEDS = ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR")
GIT_PROXIES = ("http_proxy", "https_proxy", "all_proxy", "no_proxy")

# The longest a build waits for the submodules of its repository; those that no build file names
# get a part of it.
SUBMODULE_SECONDS = 240.0
OTHER_SUBMODULE_SECONDS = 60.0
MAX_SUBMODULES = 12
# A submodule's address is the repository's choice, the network of this computer is not.
SUBMODULE_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")
_SUBMODULE_HOST = re.compile(
    r"^(?:(?:https?|git|ssh)://(?:[\w.-]+@)?([\w.-]+)/|[\w.-]+@([\w.-]+):)"
)
_BUILD_FILES = frozenset(
    (
        "package.json",
        "pnpm-workspace.yaml",
        "lerna.json",
        "tsconfig.json",
        "makefile",
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        "go.mod",
        "cargo.toml",
        "pyproject.toml",
        "requirements.txt",
    )
)


def git_environment():
    """The environment of git without the tokens and the git settings of this computer's user."""
    kept = {name: os.environ[name] for name in GIT_NEEDS if name in os.environ}
    for name in GIT_PROXIES:
        kept.update({key: os.environ[key] for key in (name, name.upper()) if key in os.environ})
    return {
        **kept,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_ALLOW_PROTOCOL": "https",
    }


def download_proxy():
    """The proxy that keeps all downloads of this host within one bandwidth budget
    (`SPECTOR_DOWNLOAD_PROXY`, for example the CodeQL adapter's), while it answers. Without it git
    goes out directly."""
    url = os.environ.get("SPECTOR_DOWNLOAD_PROXY", "").strip()
    address = re.match(r"^http://([\w.-]+):(\d{1,5})/?\Z", url)
    if address is None:
        return None
    try:
        with socket.create_connection((address.group(1), int(address.group(2))), timeout=2.0):
            return url
    except (OSError, OverflowError):
        return None


def passive_git(git, *arguments):
    """A git command that runs nothing of the repository it reads."""
    proxy = download_proxy()
    settings = (*GIT_SETTINGS, *([f"http.proxy={proxy}"] if proxy else []))
    return [git, *(part for setting in settings for part in ("-c", setting)), *arguments]


# Half of what clones bring are pictures, films and sounds, and of the rest every eighth byte was in a
# PDF: no rule reads them, and no request gets further by them. The large ones stay behind. A build may look into a picture that a page imports
# (`import logo from './logo.png'`), so a picture of one dot takes its place, and an empty file that
# of the others.
LARGE_FILE = "40k"
_DOTS = {
    "png": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
    "gif": "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7",
    "webp": "UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==",
    "jpg": (
        "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAP" + "/" * 86 + "2wBDAf" + "/" * 86
        + "wAARCAABAAEDASIAAhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAAAAP/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/8QAFAEBAAAAAAAAAAAAAAAA"
        "AAAAAP/EABQRAQAAAAAAAAAAAAAAAAAAAAD/2gAMAwEAAhEDEQA/AKAA/9k="
    ),
}
_IN_PLACE = {ending: base64.b64decode(dot) for ending, dot in _DOTS.items()}
_IN_PLACE["jpeg"] = _IN_PLACE["jpg"]
_IN_PLACE.update(dict.fromkeys((
    "mp4 webm mov m4v avi mkv mpg mpeg wmv flv mp3 wav ogg flac m4a aac aiff "
    "psd ai eps sketch fig xcf icns tif tiff bmp heic avif glb fbx blend stl step "
    "pdf doc docx ppt pptx xls xlsx odt odp apk aab ipa dmg exe msi deb rpm"
).split(), b""))


def _ending(path):
    return path.rpartition(".")[2].lower()


def leave_pictures(checkout, says, commit):
    """Tells git not to check out the pictures that a clone with `LARGE_FILE` left behind, and returns
    their paths. The other large files come with the checkout, all in one request. `says` runs git on
    the checkout and returns what it printed, or None."""
    objects = (says("rev-list", "--objects", "--missing=print", commit) or "").splitlines()
    missing = {line[1:].split(" ", 1)[0] for line in objects if line.startswith("?")}
    listed = (says("ls-tree", "-r", "-z", commit) or "").split("\0") if missing else []
    left = []
    for entry in listed:
        about, _, path = entry.partition("\t")
        if about.rpartition(" ")[2] in missing and _ending(path) in _IN_PLACE and path.isprintable():
            left.append(path)
    if left:
        inside = Path(checkout, ".git")
        (inside / "info").mkdir(exist_ok=True)
        patterns = "".join("!/" + re.sub(r"([\\*?\[\]])", r"\\\1", path) + "\n" for path in left)
        (inside / "info" / "sparse-checkout").write_text("/*\n" + patterns, encoding="utf-8")
        with (inside / "config").open("a", encoding="utf-8") as config:
            # The last line: what stands in their places is no change.
            config.write("[core]\n\tsparseCheckout = true\n\tsparseCheckoutCone = false\n"
                         "[sparse]\n\texpectFilesOutsideOfPatterns = true\n")
    return left


def put_in_place(checkout, paths):
    """Writes the small file for each of the pictures that were left out, never through a link."""
    for path in paths:
        parts = path.split("/")
        if any(part in ("", ".", "..") or part.lower() == ".git" for part in parts):
            continue
        folder = Path(checkout)
        try:
            for part in parts[:-1]:
                folder /= part
                if folder.is_symlink():
                    raise NotADirectoryError
                folder.mkdir(exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            with os.fdopen(os.open(folder / parts[-1], flags, 0o644), "wb") as stream:
                stream.write(_IN_PLACE[_ending(path)])
        except OSError:
            continue


def submodules(checkout):
    """The paths of the submodules worth fetching, and whether a build file of the repository
    names them (`"file:libs/tag"`): those come first."""
    try:
        text = Path(checkout, ".gitmodules").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    sections = []
    for line in text[:200_000].splitlines():
        line = line.strip()
        if line.startswith("["):
            sections.append({})
        elif "=" in line and sections:
            key, _, value = line.partition("=")
            sections[-1][key.strip().lower()] = value.strip().strip('"')
    paths = []
    for section in sections:
        path, url = section.get("path", "").rstrip("/"), section.get("url", "")
        host = _SUBMODULE_HOST.match(url)
        known = url.startswith(("./", "../")) or (
            host and (host.group(1) or host.group(2)).lower() in SUBMODULE_HOSTS
        )
        if known and path and not path.startswith(("/", "-")) and ".." not in path.split("/"):
            paths.append(path)
    if not paths:
        return []
    said = _build_files(Path(checkout))
    named = [
        (path, re.search(rf"(?<![\w.-]){re.escape(path)}(?![\w.-])", said) is not None)
        for path in dict.fromkeys(paths)
    ]
    return sorted(named, key=lambda entry: not entry[1])[:MAX_SUBMODULES]


def _build_files(checkout):
    """The text of the repository's build files, three folders deep."""
    texts = []
    for root, folders, files in os.walk(checkout):
        depth = len(Path(root).relative_to(checkout).parts)
        skipped = (".git", "node_modules", "vendor")
        folders[:] = [] if depth >= 3 else sorted(name for name in folders if name not in skipped)
        for name in sorted(files):
            path = Path(root, name)
            try:
                if name.lower() in _BUILD_FILES and not path.is_symlink():
                    if path.stat().st_size <= 500_000:
                        texts.append(path.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                pass
        if len(texts) >= 200:
            break
    return "\n".join(texts)


def fetch_submodules(checkout, git, run, budget=SUBMODULE_SECONDS):
    """Fetch the submodules that a build may need: one level deep, at the commits the repository
    pins, over HTTPS only. For the build, not for the scan: a flaw in one of them belongs to
    another repository. One at a time: asked for all together, git gives all of them up when a
    single one is gone. Without credentials: a stranger's repository could name a private one of
    the user. They are a help: one that cannot be fetched leaves its folder empty, and past the
    budget the build goes on without the rest. `run(command, environment, seconds)` says whether
    to go on."""
    old = ("git@%s:", "ssh://git@%s/", "git://%s/", "http://%s/")
    https = [
        part
        for host in SUBMODULE_HOSTS
        for address in old
        for part in ("-c", f"url.https://{host}/.insteadOf={address % host}")
    ]
    begun = time.monotonic()
    for path, named in submodules(checkout):
        spent = time.monotonic() - begun
        rest = (budget if named else min(budget, OTHER_SUBMODULE_SECONDS)) - spent
        if rest < 5:
            return
        command = passive_git(
            git,
            *("-c", "protocol.allow=never", "-c", "protocol.https.allow=always"),
            *https,
            *("-C", str(checkout), "submodule", "update", "--init", "--depth", "1", "--", path),
        )
        if not run(command, git_environment(), rest):
            return
