"""What a program does on purpose is no flaw.

A console that runs the statement it is given, a webhook tester that calls the address it is given,
a file manager that opens the path it is given and a template preview that renders the template it
is given all look like injection to a scanner. Such a finding is marked `by-design`: it is not
proven, not fixed and not filed. Everything here has to hold, or the finding goes on as any other:

1. the value of the request is the whole statement, command, address, path or template, with
   nothing of the program's own around it;
2. the field and the route are named for that purpose;
3. the program's own code, tests or texts say that it is meant to be;
4. the program does not check the value: a check says that not every value is wanted, and passing
   it is a flaw;
5. only the operator reaches it. A route that is open to everybody, or to anybody who signs up,
   gives more than its purpose: it goes on, and its report says first that the feature is intended.
   Where anybody signs up, the owner of a project or a workspace is anybody.

A link is not the operator's wish: what a GET takes from its query and runs or renders stays a flaw.

Two more are set aside before the attack, as the other scanners do:
- a project that says it is vulnerable on purpose (by its name, README or security policy), and code
  that says so (the name of its folder or route, a comment beside the call): `by-design`;
- another site may read the answers (CORS): a flaw only where the program knows its visitor by a
  cookie or by HTTP authentication, which a browser adds by itself, or knows no visitor at all and is
  made for one computer or a closed network: else `no-impact`.

The proof's oracles are not involved: this only ever takes findings out, or adds that sentence.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 4000
SOURCE_SUFFIXES = (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".vue", ".svelte", ".html", ".ejs", ".md")
SKIPPED = {"node_modules", ".git", "dist", "build", "vendor", "coverage", ".next"}


@dataclass(frozen=True)
class Kind:
    name: str
    classes: frozenset[str]
    fields: frozenset[str]          # names of the request's value
    route: re.Pattern[str]          # words of the route, the handler or its file
    told: re.Pattern[str]           # what the program says of the feature
    tried: re.Pattern[str] | None = None    # a whole value that its own test of the route sends


def _words(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


KINDS = (
    Kind(
        "a console that runs what it is given",
        frozenset({"sql-injection", "command-injection", "code-injection"}),
        frozenset({"sql", "query", "statement", "command", "cmd", "code", "script", "expression"}),
        _words(r"(?<![a-z])(console|sql|terminal|shell|repl|exec|execute|run-?query|query-?runner|playground)(?![a-z])"),
        _words(r"\b(sql|query|web|admin|developer|database) (console|terminal|shell|editor|runner|playground)\b"
               r"|\b(run|execute)s? (an |any )?(arbitrary|raw|custom) (sql|quer(y|ies)|commands?|code|statements?)\b"),
        _words(r"""['"`]\s*(select\s+(1\b|\*\s+from)|pragma\s+\w+|show\s+tables)"""),
    ),
    Kind(
        "a webhook that calls the address it is given",
        frozenset({"ssrf"}),
        frozenset({"url", "webhook", "webhookurl", "webhook_url", "callbackurl", "callback_url", "targeturl",
                   "target_url", "endpoint"}),
        _words(r"web-?hooks?"),
        _words(r"\btest (the |your |a |this )?web-?hook\b|\bsend (a )?test (web-?hook|event|payload)\b"
               r"|\bweb-?hook tester\b|\boutgoing web-?hooks?\b"),
    ),
    Kind(
        "a file manager that opens the path it is given",
        frozenset({"path-traversal"}),
        frozenset({"path", "file", "filepath", "file_path", "dir", "directory", "folder"}),
        _words(r"(?<![a-z])(file-?manager|file-?explorer|file-?browser|explorer|fs|filesystem)(?![a-z])"),
        _words(r"\bfile (manager|explorer|browser)\b|\bbrowse (the |any )?(server'?s? |host )?(files?|file ?system|folders?)\b"),
    ),
    Kind(
        "a preview that renders the template it is given",
        frozenset({"template-injection", "code-injection", "xss"}),
        frozenset({"template", "body", "content", "source", "html", "text", "view", "markup"}),
        _words(r"(?=.*preview)(?=.*(template|e-?mail|layout))"),
        _words(r"\b(template|e-?mail) (preview|editor)\b|\bpreview (the |a |your |an )?(e-?mail |mail )?template\b"),
    ),
)

_IDENTIFIER = re.compile(r"^[A-Za-z_$][\w$]*(\??\.[A-Za-z_$][\w$]*)*$")
_REQUEST_FIELD = re.compile(r"\b(?:req|request|ctx(?:\.request)?|event)\??\.(?:body|query|params)\??\.([A-Za-z_$][\w$]*)")
# Steps of a flow that leave the value what it was.
_SAME_VALUE = re.compile(r"^(source:|passed to|assigned to|returned by|through (String|\.toString|\.trim|\.toString)\(\))")


def _guard(who: str) -> re.Pattern[str]:
    """The forms of a refusal to all but `who`. A mere question (`const all = role === 'admin'`) refuses
    nobody."""
    return re.compile(
        rf"\b(require|ensure|check|verify|assert)_?({who})\b"
        rf"|\b({who})(Only|Required|Guard|Middleware|Auth)\b"
        rf"|!\s*(await\s+)?[\w$.]*\bis_?({who})\b"
        rf"|\.(get|post|put|patch|delete|all|use)\(\s*['\"`][^'\"`\n]{{0,200}}['\"`]\s*,[^\n{{]{{0,200}}?\bis_?({who})\b\s*,"
        rf"|\bif\s*\([^\n]*\brole\s*!==?\s*['\"]({who})['\"]|@Roles\(\s*['\"]?(Role\.)?({who})",
        re.IGNORECASE)


_ADMIN = _guard("admin|superuser|superadmin|operator")
_OWNER = _guard("owner")
# What a link can make the operator's browser do to him.
_RUN_OR_RENDERED = frozenset({"sql-injection", "command-injection", "code-injection", "template-injection", "xss"})
_COMMENT = re.compile(r"/\*.*?\*/|(?<![:\\'\"`])//[^\n]*", re.DOTALL)
# A route that makes accounts, or a sign-in that makes one for whoever comes.
_SIGN_UP = re.compile(
    r"\.(post|all|route)\(\s*['\"`][^'\"`]*/(register|signup|sign-up|sign_up)\b|@Post\(\s*['\"](register|signup|sign-up)"
    r"|passport-(google|github|facebook|twitter|discord|apple)|\bauthenticate\(\s*['\"](google|github|facebook|twitter|discord|apple)\b|\bNextAuth\(|@clerk/|\bsignUp\(|\bcreateUserWithEmailAndPassword\b")
_SIGN_UP_FILE = re.compile(r"(^|/)api/([^/]+/)*(register|signup|sign-up)(/(route|index))?\.[jt]s$")
_ROUTE_LINE = re.compile(r"\.(get|post|put|patch|delete|all|use)\(\s*['\"`/\[]|export\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|@(Get|Post|Put|Patch|Delete)\(")


@dataclass(frozen=True)
class Judgement:
    kind: str
    field: str
    # Who reaches it: "operator" makes it by design, anything else only adds the first sentence.
    reach: str

    @property
    def by_design(self) -> bool:
        return self.reach == "operator"

    @property
    def aside(self) -> str:
        return f"the program offers this on purpose, as {self.kind}, and only its operator reaches it"

    @property
    def first_sentence(self) -> str:
        who = "without signing in" if self.reach == "everybody" else "with an account that anybody can make"
        return (f"The program offers this on purpose, as {self.kind}; it is reported because no guard of an "
                f"administrator or owner was found on it, so it is reached {who}.")


def _read(path: Path) -> str:
    try:
        if path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _inside(root: Path, relative: str) -> str:
    path = (root / relative).resolve()
    return _read(path) if path.is_relative_to(root.resolve()) else ""


def _files(root: Path):
    seen = 0
    for folder, names, files in os.walk(root):
        names[:] = sorted(name for name in names if name not in SKIPPED)
        for name in sorted(files):
            if name.lower().endswith(SOURCE_SUFFIXES):
                seen += 1
                if seen > MAX_FILES:
                    return
                yield Path(folder) / name


def _whole_value(finding: Mapping[str, Any], source_line: str) -> str | None:
    """The name of the request's field when the dangerous call is given exactly its value."""
    sink = finding.get("sink") or {}
    argument = str(sink.get("arg") or "").strip()
    if not _IDENTIFIER.match(argument):
        return None
    for line in str(finding.get("flow") or "").splitlines():
        step = line.strip()
        if step.startswith("↳") and not _SAME_VALUE.match(step.lstrip("↳ ")):
            return None
    direct = _REQUEST_FIELD.fullmatch(argument)
    if direct:
        return direct.group(1)
    name = argument.rsplit(".", 1)[-1]
    read = re.escape(name)
    # `const sql = req.body.sql`, `const { sql } = req.body`, `run(req.body.sql)`
    bound = re.search(rf"\b{read}\b\s*=\s*(?:String\()?\s*{_REQUEST_FIELD.pattern}\s*(?:\)|\?\?|\|\||\.trim\(\)|;|,|$)", source_line)
    if bound:
        return bound.group(1)
    if re.search(rf"\{{[^}}]*\b{read}\b[^}}]*\}}\s*=\s*(await\s+)?(?:req|request|ctx(?:\.request)?|event)\??\.(body|query|params|json\(\))", source_line):
        return name
    # Handed on as it is: the first argument of a call. What a line assigns is what the call made of it
    # (`const file = path.join(ROOT, req.query.file)`), and only the form above is the value itself.
    given = re.search(rf"\(\s*(?:String\(\s*)?{_REQUEST_FIELD.pattern}\s*\)*\s*[,)]", source_line)
    if (given and given.group(1) == name and not re.search(r"\+|\$\{", source_line)
            and not re.search(r"(?<![=!<>+*/-])=(?![=>])", source_line[:given.start()])):
        return name
    return None


def _handler(text: str, line: int) -> str:
    """The lines of the route around `line`: from where it is declared to where the next one is."""
    lines = text.splitlines()
    at = max(0, min(line - 1, len(lines) - 1))
    start = next((n for n in range(at, max(-1, at - 60), -1) if _ROUTE_LINE.search(lines[n])), max(0, at - 30))
    end = next((n for n in range(at + 1, min(len(lines), at + 40)) if _ROUTE_LINE.search(lines[n])), min(len(lines), at + 40))
    # The comment above the declaration belongs to it.
    while start and lines[start - 1].lstrip().startswith(("//", "*", "/*")):
        start -= 1
    return "\n".join(lines[start:end])


def _checked(text: str, names: set[str]) -> bool:
    """Whether the program looks at the value before it uses it."""
    for name in names:
        value = rf"\b{re.escape(name)}\b"
        if re.search(rf"\.test\(\s*{value}|{value}[\w$.()]*\.(match|startsWith|endsWith|includes|indexOf|search)\(", text):
            return True
        if re.search(rf"\b(is[A-Z]\w*|validate\w*|sanitize\w*|assert[A-Z]\w*|check[A-Z]\w*|allow\w*)\(\s*[\w$.]*{value}", text):
            return True
        if re.search(rf"\.(includes|has)\(\s*[\w$.]*{value}|new URL\(\s*[\w$.]*{value}", text):
            return True
    return bool(re.search(r"allow_?list|white_?list|block_?list|black_?list|isPrivate|ssrf|path\.relative\(|realpath", text, re.IGNORECASE))


# What a project vulnerable on purpose says of itself, in the words of the other scanners.
_DELIBERATE = _words(
    r"intentionally (?:vulnerable|insecure)|deliberately (?:vulnerable|insecure)|purposely vulnerable|"
    r"vulnerable by design|(?:contains|includes|has) (?:intentional|deliberate) vulnerabilit|"
    r"intentional(?:ly)? (?:security )?(?:flaws|vulnerabilities|bugs)|damn vulnerable|"
    r"vulnerable (?:web )?app(?:lication)? for (?:training|learning|practice|education)|"
    r"for educational purposes only|security training (?:lab|app)|intentionally (?:\w+ ){0,3}insecure|"
    r"\bCTF_FLAG\b|capture the flag challenge|vulnerable (?:demo|example|playground|lab)\b|"
    r"security (?:scanner|sast|tool) (?:test|benchmark) (?:fixture|target|corpus)")
_DELIBERATE_NAME = _words(
    r"(?:^|[-_.])(?:sql[-_]?injection|vuln(?:erable)?|vulnapp|ctf|dvwa|goat|insecure|exploit(?:s|ation)?|"
    r"pentest[-_]?lab|hack[-_]?me)(?:$|[-_.])")
_DELIBERATE_PART = _words(r"^(?:vulnerable|vuln)(?:[-_.]|$)|[-_](?:vuln|vulnerable)(?:\.|$)")
_DELIBERATE_COMMENT = _words(
    r"(?:intentionally|deliberately|purposely) (?:vulnerable|insecure)|vulnerable (?:on purpose|by design)|"
    r"\bvulnerab(?:le|ility)\s*:")

# What a browser adds to another site's request by itself, and what a page has to add itself.
_COOKIE = re.compile(
    r"express-session|cookie-session|cookie-parser|koa-session|@fastify/(?:session|cookie)|iron-session|next-auth|"
    r"better-auth|\blucia\b|@auth/(?:express|core)|@clerk/|@supabase/(?:ssr|auth-helpers)|passport\.session\(|"
    r"getServerSession|\bres\.cookie\(|\bcookies\(\)|\b(?:get|set)(?:Signed)?Cookie\(|\bctx\.cookies\b|"
    r"\breq(?:uest)?\.(?:signedCookies|cookies|session)\b|headers\.cookie\b|['\"]set-cookie['\"]", re.IGNORECASE)
_HTTP_AUTH = re.compile(r"express-basic-auth|['\"]basic-auth['\"]|www-authenticate|passport-http\b|(?:Basic|Digest)Strategy",
                        re.IGNORECASE)
_TOKEN = re.compile(
    r"headers(?:\.authorization|\[['\"]authorization['\"]\])|(?:get|header)\(\s*['\"]authorization['\"]|"
    r"jsonwebtoken|express-jwt|passport-jwt|['\"]Bearer |x-api-key", re.IGNORECASE)
_CLOSED = _words(
    r"home network|local network|your lan\b|intranet|private network|on your (?:own )?(?:machine|computer)|"
    r"desktop app|\bdaemon\b|home ?lab|home server|internal tool|closed network|air-gapped|runs on localhost|"
    r"raspberry pi")


@dataclass(frozen=True)
class Aside:
    """Why a working attack would be no flaw: the outcome and one sentence that says what decided."""

    outcome: str            # "by-design" | "no-impact"
    reason: str


def _manuals(root: Path) -> list[tuple[str, str]]:
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return []
    return [(entry, _read(root / entry)) for entry in entries if entry.lower().startswith(("readme", "security"))]


def vulnerable_project(root: Path, repository: str) -> Aside | None:
    """A project that is vulnerable on purpose, by its name or what its README or security policy say."""
    owner, _, name = repository.rpartition("/")
    if _DELIBERATE_NAME.search(name) or _DELIBERATE_NAME.search(owner):
        return Aside("by-design", "the name of the project presents it as a target that is vulnerable on purpose")
    for entry, text in _manuals(root):
        if said := _DELIBERATE.search(text):
            return Aside("by-design", f"{entry} of the project says {said.group(0)!r}: it is vulnerable on purpose")
    return None


def _comment(line: str) -> str:
    text = line.lstrip()
    return text if text.startswith(("//", "*", "/*")) else " ".join(_COMMENT.findall(line))


def vulnerable_code(finding: Mapping[str, Any], root: Path) -> Aside | None:
    """Code that says it is vulnerable on purpose: the name of its folder or route, or a comment
    beside the dangerous call or the value's source."""
    sink, source = finding.get("sink") or {}, finding.get("source") or {}
    file = str(finding.get("file") or "")
    route = str(finding.get("entry") or "").split(" ", 1)[-1]
    if (any(_DELIBERATE_PART.search(part) for part in file.split("/"))
            or any(part.lower() == "vuln" for part in route.split("/"))):
        return Aside("by-design", "the code is in a part of the program that is named as vulnerable on purpose")
    for path, line in ((sink.get("file") or file, sink.get("line")), (file, source.get("line"))):
        lines = _inside(root, str(path)).splitlines()
        if not isinstance(line, int) or not 0 < line <= len(lines):
            continue
        # The line itself and the comments above it.
        beside, above = [lines[line - 1]], line - 2
        while above >= 0 and lines[above].lstrip().startswith(("//", "*", "/*")):
            beside.append(lines[above])
            above -= 1
        if any(_DELIBERATE_COMMENT.search(_comment(text)) for text in beside):
            return Aside("by-design", "a comment beside the call says that it is vulnerable on purpose")
    return None


def readable_by_other_sites(finding: Mapping[str, Any], root: Path) -> Aside | None:
    """A grant to every origin matters only when another site's page can use it: with a visitor that a
    browser names by itself, or on a program that knows none and only its network keeps others out."""
    if finding.get("class") != "cross-origin-access":
        return None
    token = False
    for path in _files(root):
        if path.suffix.lower() == ".md":
            continue
        text = _read(path)
        if _COOKIE.search(text) or _HTTP_AUTH.search(text):
            return None
        token = token or bool(_TOKEN.search(text))
    if token:
        return Aside("no-impact", "the program knows its visitor by a token that its page puts into a header itself, "
                                  "which another site's request does not carry")
    if any(_CLOSED.search(text) for _entry, text in _manuals(root)):
        return None
    return Aside("no-impact", "the program knows no visitor and nothing says that it is made for one computer or a "
                              "closed network: another site reads what anyone can ask it")


#: What a program says whose whole work is to send a request on to the address that its own path names.
_FORWARDER = _words(r"\b(forward|forwarding|cors|pass-?through)[ -]prox(y|ies)\b"
                    r"|\bforwards?\b[^\n]{0,90}<(full[- ]?)?(target[- ]?)?url>")
#: The computer itself as the address the program listens on when nobody sets one.
_LOOPBACK_DEFAULT = _words(r"""\bhost(?:name)?\b[^\n]{0,60}?(?:\|\||\?\?|[:=,])\s*['"`](?:127\.0\.0\.1|localhost|::1)['"`]""")
_WHOLE_ADDRESS = re.compile(r"(?:req|request|c\.req)\??\.(?:url|originalUrl|path)")
_CATCH_ALL = re.compile(r"/?(?:\*\w*|\{wildcard\}|:\w+\*)?")


def _manifest_of(root: Path, relative: str) -> str:
    """The name and description of the package that holds the file, from its nearest package.json."""
    folder = Path(relative).parent
    while True:
        text = _inside(root, str(folder / "package.json"))
        if text:
            try:
                data = json.loads(text)
                return "%s %s" % (data.get("name", ""), data.get("description", ""))
            except (ValueError, AttributeError):
                return ""
        if folder == folder.parent:
            return ""
        folder = folder.parent


def forwarding_proxy(finding: Mapping[str, Any], root: Path) -> Aside | None:
    """A forwarding proxy that by default serves its own computer: calling the address that the path of its request
    names is what it is for (27 December: one for a web app's calls, `/<full-target-url>`, was filed as request
    forgery). One that listens for others is judged like any other program."""
    sink, source = finding.get("sink") or {}, finding.get("source") or {}
    if finding.get("class") != "ssrf" or not _WHOLE_ADDRESS.fullmatch(str(source.get("expr") or "")):
        return None
    if not _CATCH_ALL.fullmatch(str(finding.get("entry") or "").split(" ", 1)[-1]):
        return None
    path = str(sink.get("file") or finding.get("file") or "")
    code = _inside(root, path)
    if not _LOOPBACK_DEFAULT.search(code) or not (_FORWARDER.search(code) or _FORWARDER.search(_manifest_of(root, path))):
        return None
    return Aside("by-design", "it is a forwarding proxy that serves its own computer by default: calling the address "
                              "in the path of its request is what it is for")


def set_aside(finding: Mapping[str, Any], root: Path, repository: str) -> Aside | None:
    """Why this finding is not attacked, apart from what the program offers its operator (`judge`)."""
    return (vulnerable_project(root, repository) or vulnerable_code(finding, root)
            or readable_by_other_sites(finding, root) or forwarding_proxy(finding, root))


#: An MCP tool that starts whatever command its client names, and the module that starts it.
_COMMAND_TOOL = _words(r"""\bname\s*:\s*['"`](?:(?:execute|run|start|spawn)[-_]?(?:shell[-_]?)?(?:command|process|shell|script|terminal)"""
                       r"""|shell|bash|terminal)['"`]""")
_SPAWNS = re.compile(r"""['"](?:(?:node:)?child_process|node-pty)['"]""")
_TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|e2e|spec|examples?)/|\.(test|spec)\.")


def _runs_commands_for_its_client(root: Path) -> bool:
    """An MCP server that offers its client to run a command: an address or a path that the same client chooses
    gives it nothing that it does not have already (27 December: `wait_for` with a URL, in a server with
    `start_process`, was reported three times as request forgery)."""
    tool = spawns = False
    for path in _files(root):
        if path.suffix.lower() in (".md", ".html", ".vue", ".svelte", ".ejs") or _TEST_PATH.search(path.relative_to(root).as_posix()):
            continue
        text = _read(path)
        tool = tool or bool(_COMMAND_TOOL.search(text))
        spawns = spawns or bool(_SPAWNS.search(text))
        if tool and spawns:
            return True
    return False


def judge(finding: Mapping[str, Any], root: Path) -> Judgement | None:
    """What the program's own code says of this finding; None when it is a flaw like any other."""
    sink, source = finding.get("sink") or {}, finding.get("source") or {}
    if (finding.get("class") in ("ssrf", "path-traversal") and str(finding.get("entry") or "").startswith("MCP")
            and _runs_commands_for_its_client(root)):
        return Judgement("a tool of a server that already runs any command that its client names",
                         str(sink.get("arg") or "value"), "operator")
    if source.get("kind") != "http":
        return None
    source_file = _inside(root, str(finding.get("file") or ""))
    sink_file = _inside(root, str(sink.get("file") or finding.get("file") or ""))
    lines = source_file.splitlines()
    number = int(source.get("line") or 0)
    if not 0 < number <= len(lines):
        return None
    field = _whole_value(finding, lines[number - 1])
    if field is None:
        return None
    entry = str(finding.get("entry") or "")
    if finding.get("class") in _RUN_OR_RENDERED and (
            entry.upper().startswith("GET ") or re.search(r"\b(req|request|ctx)\??\.query\b", lines[number - 1])):
        return None
    route = entry.split(" ", 1)[-1]
    named = " ".join((route, str(finding.get("function") or ""), str(finding.get("file") or "")))
    handler = _handler(source_file, number)
    if sink.get("file") not in (None, finding.get("file")):
        handler += "\n" + _handler(sink_file, int(sink.get("line") or 1))
    argument = str(sink.get("arg") or "").rsplit(".", 1)[-1]
    for kind in KINDS:
        if (finding.get("class") not in kind.classes or field.lower() not in kind.fields
                or not kind.route.search(named) or _checked(handler, {field, argument})):
            continue
        told = bool(kind.told.search(handler))
        # A guard is code: a comment that speaks of one guards nothing.
        code = _COMMENT.sub("", handler)
        administrator, owner = bool(_ADMIN.search(code)), bool(_OWNER.search(code))
        sign_up = False
        # A test, a page or a manual that names this route, or the manual of the program itself.
        tail = "/".join([part for part in route.split("/") if part and not part.startswith(("{", ":"))][-2:])
        for path in _files(root):
            text = _read(path)
            sign_up = (sign_up or bool(_SIGN_UP.search(text))
                       or bool(_SIGN_UP_FILE.search(path.relative_to(root).as_posix())))
            manual = path.suffix.lower() == ".md"
            about = bool(tail) and tail in text
            test = bool(re.search(r"(^|/)(tests?|__tests__|e2e|spec)/|\.(test|spec)\.", path.relative_to(root).as_posix()))
            if not told and ((manual or about) and kind.told.search(text) or about and test and kind.tried and kind.tried.search(text)):
                told = True
        if not told:
            return None
        if sign_up:
            guarded = administrator or (finding.get("auth") == "admin" and not owner)
        else:
            guarded = finding.get("auth") == "admin" or administrator or owner
        if guarded or (finding.get("auth") == "user" and not sign_up):
            return Judgement(kind.name, field, "operator")
        return Judgement(kind.name, field, "account" if finding.get("auth") in ("user", "admin") else "everybody")
    return None
