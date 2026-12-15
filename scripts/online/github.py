"""GitHub client: repository search, reporting capabilities and metadata (REST, and one GraphQL
query for the contact gate).

Stdlib only, so it runs inside the Satori job. Each token has its own rate-limit windows
(``core`` for PVR checks, ``search`` for repository search), so a pool of N tokens gives
about N times the throughput. The pool hands each call to the next token in turn; every
token paces itself under GitHub's limits and waits out its own window when it runs dry.
"""
import itertools
import base64
import json
import logging
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.client import HTTPException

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
                    return response.status, json.load(response)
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
        security = files.get("security") if isinstance(files, dict) else None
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
        if status != 200 or not isinstance(payload, dict) or payload.get("errors"):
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
