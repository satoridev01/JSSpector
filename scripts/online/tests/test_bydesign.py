"""Programs that look like injection and are meant to, and flaws that look like those programs.
Six of each for consoles, webhooks, file managers and template previews, all written for this test."""

from __future__ import annotations

import sys
import tempfile
import threading
import time
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import bydesign  # noqa: E402
import controller  # noqa: E402

SIGN_UP = {"routes/auth.js": "router.post('/register', createUser)\n"}


def judge(kind_class: str, entry: str, auth: str, code: str, arg: str, *, files: dict[str, str] | None = None,
          flow: str = "", name: str = "routes/app.js"):
    """The judgement on a finding whose program is `code`; the request is read on the line with `req.`."""
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        for path, text in ({name: code} | (files or {})).items():
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(text, encoding="utf-8")
        lines = code.splitlines()
        read = next(number for number, line in enumerate(lines, 1) if any(f"req.{part}" in line for part in ("body", "query", "params")))
        finding = {
            "class": kind_class, "entry": entry, "auth": auth, "file": name, "function": entry,
            "source": {"kind": "http", "line": read}, "sink": {"file": name, "line": read, "arg": arg},
            "flow": f"{read}: x\n   ↳ source: {name}:{read}\n{flow}",
        }
        return bydesign.judge(finding, root)


def route(path: str, *body: str, guard: str = "requireAdmin", comment: str = "") -> str:
    head = f"// {comment}\n" if comment else ""
    between = f"{guard}, " if guard else ""
    return head + f"router.post('{path}', {between}async (req, res) => {{\n" + "".join(f"  {line}\n" for line in body) + "})\n"


def console(path="/admin/sql", *body, **more):
    body = body or ("const sql = req.body.sql", "res.json(db.prepare(sql).all())")
    return route(path, *body, **more)


def hook(path="/webhooks/test", *body, **more):
    body = body or ("const { url } = req.body", "await fetch(url, { method: 'POST' })", "res.end()")
    return route(path, *body, **more)


def files_(path="/file-manager/read", *body, **more):
    body = body or ("res.sendFile(req.query.path)",)
    return route(path, *body, **more)


def preview(path="/email-templates/preview", *body, **more):
    body = body or ("res.send(ejs.render(req.body.template, sample))",)
    return route(path, *body, **more)


SQL, HOOK, FILES, VIEW = "sql-injection", "ssrf", "path-traversal", "template-injection"

# (class, entry, auth, code, argument of the dangerous call, further files)
ON_PURPOSE = {
    "console": [
        (SQL, "POST /admin/sql", "admin", console(comment="SQL console for the administrator"), "sql", {}),
        (SQL, "POST /admin/sql", "user", console(), "sql",
         {"tests/sql.test.js": "await api.post('/admin/sql', { sql: 'select 1' })\n"}),
        (SQL, "POST /api/console", "user", console("/console", guard="requireOwner"), "sql",
         {"README.md": "The owner has a SQL console over a read-only copy.\n"}),
        ("command-injection", "POST /api/terminal", "admin",
         route("/terminal", "exec(req.body.command, (e, out) => res.send(out))", comment="Web terminal of the server"),
         "req.body.command", {}),
        ("code-injection", "POST /api/repl", "user",
         route("/repl", "if (req.user.role !== 'admin') return res.sendStatus(403)", "const code = req.body.code",
               "res.json(eval(code))", guard="session", comment="Admin console: execute arbitrary code"), "code", {}),
        (SQL, "POST /api/query-runner", "user", console("/query-runner", guard="auth"), "sql",
         {"web/Runner.jsx": "fetch('/api/query-runner')\nconst title = 'Query runner: run raw SQL'\n"}),
    ],
    "webhook": [
        (HOOK, "POST /api/webhooks/test", "admin", hook(comment="Send a test webhook to the address given"), "url", {}),
        (HOOK, "POST /api/webhooks/test", "user", hook(guard="requireOwner", comment="test the webhook"), "url", {}),
        (HOOK, "POST /api/webhooks/test", "user", hook(guard="auth"), "url",
         {"README.md": "Outgoing webhooks: the server posts events to your address.\n"}),
        (HOOK, "POST /api/settings/webhook", "admin",
         route("/settings/webhook", "await axios.post(req.body.webhookUrl, ping)", comment="Test this webhook"),
         "req.body.webhookUrl", {}),
        (HOOK, "POST /api/webhook/ping", "admin",
         hook("/webhook/ping", "const url = String(req.body.url).trim()", "await got(url)"), "url",
         {"docs/hooks.md": "## Webhook tester\n"}),
        (HOOK, "POST /api/webhooks/send", "user",
         hook("/webhooks/send", "if (!isAdmin(req.user)) return res.sendStatus(403)", "const { url } = req.body",
              "await fetch(url)", guard="auth"), "url",
         {"ui/Hooks.vue": "post('/webhooks/send') // send a test event\n"}),
    ],
    "files": [
        (FILES, "POST /api/file-manager/read", "admin", files_(comment="File manager of the server"),
         "req.query.path", {}),
        (FILES, "POST /api/explorer/open", "admin",
         route("/explorer/open", "const dir = req.query.dir", "res.json(fs.readdirSync(dir))"), "dir",
         {"README.md": "A file explorer for the whole host, for its administrator.\n"}),
        (FILES, "POST /api/fs/download", "user", files_("/fs/download", guard="requireOwner",
                                                         comment="Browse the server file system"), "req.query.path", {}),
        (FILES, "POST /api/filebrowser/get", "user", files_("/filebrowser/get", guard="auth"), "req.query.path",
         {"src/Browser.tsx": "get('/filebrowser/get'); const heading = 'File browser'\n"}),
        (FILES, "POST /api/file-manager/delete", "admin",
         route("/file-manager/delete", "const file = req.body.file", "fs.unlinkSync(file)", comment="file manager"),
         "file", {}),
        (FILES, "POST /api/fs/write", "user",
         route("/fs/write", "const { path } = req.body", "fs.writeFileSync(path, '')", guard="adminOnly",
               comment="File manager: save"), "path", {}),
    ],
    "preview": [
        (VIEW, "POST /api/email-templates/preview", "admin", preview(comment="Template preview"), "req.body.template", {}),
        (VIEW, "POST /api/mail/template/preview", "admin",
         preview("/mail/template/preview", "const template = req.body.template", "res.send(render(template))"),
         "template", {"README.md": "Preview a mail template before you save it.\n"}),
        ("code-injection", "POST /api/templates/preview", "user",
         preview("/templates/preview", guard="requireOwner", comment="email template editor"), "req.body.template", {}),
        ("xss", "POST /api/email/preview", "admin",
         route("/email/preview", "res.send(req.body.html)", comment="Preview the e-mail template"), "req.body.html", {}),
        (VIEW, "POST /api/templates/preview", "user", preview("/templates/preview", guard="auth"), "req.body.template",
         {"client/Editor.svelte": "post('/templates/preview'); title = 'Template editor'\n"}),
        (VIEW, "POST /api/layout/preview", "admin",
         preview("/layout/preview", "const { body } = req.body", "res.send(pug.render(body))",
                 comment="email template preview"), "body", {}),
    ],
}

# Flaws that look like them.
FLAWS = {
    "console": [
        # The value is only a part of the statement.
        (SQL, "POST /admin/sql", "admin",
         console("/admin/sql", "db.all(\"SELECT * FROM logs WHERE t='\" + req.body.sql + \"'\")", comment="SQL console"),
         "sql", {}),
        # Nothing says that the statement is meant: a search that passes its text on.
        (SQL, "POST /api/reports/sql", "admin", console("/reports/sql"), "sql", {}),
        # A search, whatever its manual says of a console elsewhere.
        (SQL, "POST /api/users/search", "admin",
         console("/users/search", "db.all(req.body.query)", comment="SQL console"), "req.body.query", {}),
        # A check of the value: only reading is wanted.
        (SQL, "POST /admin/sql", "admin",
         console("/admin/sql", "const sql = req.body.sql", "if (!sql.startsWith('SELECT')) return res.sendStatus(400)",
                 "db.all(sql)", comment="SQL console"), "sql", {}),
        ("command-injection", "POST /api/exec", "admin",
         route("/exec", "const cmd = req.body.cmd", "exec(`ping ${cmd}`)", comment="web terminal"), "`ping ${cmd}`", {}),
        ("command-injection", "POST /api/shell", "admin",
         route("/shell", "const cmd = req.body.cmd", "if (!allowList.includes(cmd)) return res.sendStatus(403)",
               "exec(cmd)", comment="web shell"), "cmd", {}),
    ],
    "webhook": [
        # An address for a picture, not a webhook.
        (HOOK, "POST /api/profile/avatar", "admin",
         route("/profile/avatar", "const { url } = req.body", "await fetch(url)", comment="import the avatar"), "url", {}),
        (HOOK, "POST /api/webhooks/test", "admin",
         hook("/webhooks/test", "const { url } = req.body", "if (isPrivate(url)) return res.sendStatus(400)",
              "await fetch(url)", comment="test webhook"), "url", {}),
        (HOOK, "POST /api/webhooks/test", "admin",
         hook("/webhooks/test", "const { url } = req.body", "if (!url.startsWith('https://')) return res.sendStatus(400)",
              "await fetch(url)", comment="test webhook"), "url", {}),
        (HOOK, "POST /api/webhooks/test", "admin",
         hook("/webhooks/test", "await fetch(`${base}/${req.body.url}`)", comment="test webhook"), "`${base}/${req.body.url}`", {}),
        # The program says nothing of it.
        (HOOK, "POST /api/webhooks/receive", "admin",
         hook("/webhooks/receive", "const { url } = req.body", "await fetch(url)"), "url", {}),
        (HOOK, "POST /api/proxy", "admin",
         route("/proxy", "await fetch(req.body.url)", comment="send a test webhook"), "req.body.url", {}),
    ],
    "files": [
        (FILES, "POST /api/file-manager/read", "admin",
         files_("/file-manager/read", "res.sendFile(path.join(ROOT, req.query.path))", comment="file manager"),
         "path.join(ROOT, req.query.path)", {}),
        (FILES, "POST /api/download", "admin", files_("/download", comment="attachments"), "req.query.path", {}),
        (FILES, "POST /api/file-manager/read", "admin",
         files_("/file-manager/read", "const file = req.query.file", "if (file.includes('..')) return res.sendStatus(400)",
                "res.sendFile(file)", comment="file manager"), "file", {}),
        (FILES, "POST /api/explorer/open", "admin", files_("/explorer/open"), "req.query.path", {}),
        (FILES, "POST /api/explorer/avatar", "admin",
         route("/explorer/avatar", "res.sendFile(req.query.name)", comment="file explorer"), "req.query.name", {}),
        (FILES, "POST /api/fs/read", "admin",
         files_("/fs/read", "const path = req.query.path", "const real = realpath(path)", "res.sendFile(path)",
                comment="file manager"), "path", {}),
    ],
    "preview": [
        (VIEW, "POST /api/greet", "admin", preview("/greet"), "req.body.template", {}),
        (VIEW, "POST /api/email-templates/preview", "admin",
         preview("/email-templates/preview", "res.send(ejs.render('Hello ' + req.body.template))", comment="Template preview"),
         "'Hello ' + req.body.template", {}),
        (VIEW, "POST /api/email-templates/preview", "admin",
         preview("/email-templates/preview", "const template = req.body.template",
                 "res.send(render(sanitize(template)))", comment="Template preview"), "template", {}),
        ("xss", "POST /api/comments/preview", "admin",
         route("/comments/preview", "res.send(req.body.text)"), "req.body.text", {}),
        (VIEW, "POST /api/email-templates/preview", "admin", preview(), "req.body.template", {}),
        (VIEW, "POST /api/invoice/preview", "admin",
         preview("/invoice/preview", "res.send(ejs.render(req.body.name))", comment="template preview"), "req.body.name", {}),
    ],
}

# The feature is meant and anybody gets to it: it goes on, and its report says first what it is.
OPEN_TO_ALL = [
    (SQL, "POST /admin/sql", "none-detected", console(guard="", comment="SQL console"), "sql", {}, "everybody"),
    (SQL, "POST /admin/sql", "user", console(guard="auth", comment="SQL console"), "sql", SIGN_UP, "account"),
    (HOOK, "POST /api/webhooks/test", "none-detected", hook(guard="", comment="test webhook"), "url", {}, "everybody"),
    (FILES, "POST /api/file-manager/read", "user", files_(guard="auth", comment="file manager"), "req.query.path",
     SIGN_UP, "account"),
    (VIEW, "POST /api/email-templates/preview", "none-detected", preview(guard="", comment="template preview"),
     "req.body.template", {}, "everybody"),
]


# Found in review: each was taken for a feature and dropped. (class, entry, auth, code, argument, files)
TAKEN_FOR_FEATURES = [
    # A root is put before the value: not every path is wanted.
    (FILES, "GET /api/explorer/read", "admin",
     route("/explorer/read", "const file = path.join(ROOT, req.query.file)", "res.sendFile(file)",
           comment="file manager"), "file", {}),
    (FILES, "GET /api/explorer/read", "admin",
     route("/explorer/read", "const file = ROOT.concat(req.query.file)", "res.sendFile(file)",
           comment="file manager"), "file", {}),
    (SQL, "POST /admin/sql", "admin",
     console("/admin/sql", "const query = buildQuery(req.body.query)", "db.query(query)", comment="SQL console"),
     "query", {}),
    # A link can send it.
    ("command-injection", "GET /api/terminal", "admin",
     route("/terminal", "exec(req.query.cmd, done)", comment="web terminal"), "req.query.cmd", {}),
    ("xss", "GET /api/email/preview", "admin",
     route("/email/preview", "res.send(req.query.html)", comment="Preview the e-mail template"), "req.query.html", {}),
    # A question about the role refuses nobody.
    (HOOK, "POST /api/webhooks/test", "user",
     hook("/webhooks/test", "const all = req.user.role === 'admin'", "const { url } = req.body", "await fetch(url)",
          guard="auth", comment="test webhook"), "url", SIGN_UP),
]

# Open to whoever signs up: reported, with the first sentence.
OPEN_AFTER_ALL = [
    (HOOK, "POST /api/webhooks/test", "user", hook(guard="auth", comment="test webhook"), "url",
     {"auth.js": "app.get('/in', passport.authenticate('google'))\n"}),
    (HOOK, "POST /api/webhooks/test", "user", hook(guard="auth", comment="test webhook"), "url",
     {"app/api/auth/register/route.ts": "export async function POST() {}\n"}),
    (HOOK, "POST /api/projects/:id/webhooks/test", "admin",
     hook("/projects/:id/webhooks/test", guard="requireOwner", comment="test webhook"), "url", SIGN_UP),
]


class ByDesignTests(unittest.TestCase):
    def test_a_long_line_of_a_scanned_file_is_read_quickly(self) -> None:
        started = time.monotonic()
        bydesign._ADMIN.search(".get('a'," * 40000)
        self.assertLess(time.monotonic() - started, 5)

    def test_what_only_looks_like_the_operators_feature_stays_a_flaw(self) -> None:
        for number, (cls, entry, auth, code, arg, more) in enumerate(TAKEN_FOR_FEATURES):
            with self.subTest(number=number):
                judged = judge(cls, entry, auth, code, arg, files=more)
                self.assertFalse(judged is not None and judged.by_design)

    def test_where_anybody_signs_up_a_user_or_an_owner_is_no_operator(self) -> None:
        for number, (cls, entry, auth, code, arg, more) in enumerate(OPEN_AFTER_ALL):
            with self.subTest(number=number):
                self.assertEqual(judge(cls, entry, auth, code, arg, files=more).reach, "account")

    def test_what_is_meant_and_only_its_operator_reaches_is_by_design(self) -> None:
        for kind, programs in ON_PURPOSE.items():
            self.assertEqual(len(programs), 6)
            for number, (cls, entry, auth, code, arg, more) in enumerate(programs):
                with self.subTest(kind=kind, number=number):
                    judged = judge(cls, entry, auth, code, arg, files=more)
                    self.assertIsNotNone(judged)
                    self.assertTrue(judged.by_design)

    def test_flaws_that_look_like_them_stay_flaws(self) -> None:
        for kind, programs in FLAWS.items():
            self.assertEqual(len(programs), 6)
            for number, (cls, entry, auth, code, arg, more) in enumerate(programs):
                with self.subTest(kind=kind, number=number):
                    self.assertIsNone(judge(cls, entry, auth, code, arg, files=more))

    def test_a_value_that_the_flow_changes_is_not_the_whole_value(self) -> None:
        for step in ("interpolated into a template", "concatenated", "through path.join()"):
            with self.subTest(step=step):
                self.assertIsNone(judge(SQL, "POST /admin/sql", "admin", console(comment="SQL console"), "sql",
                                        flow=f"   ↳ {step}: routes/app.js:2\n"))

    def test_a_guard_that_only_a_comment_speaks_of_is_none(self) -> None:
        code = console(guard="", comment="SQL console. TODO: put requireAdmin before it")
        self.assertEqual(judge(SQL, "POST /admin/sql", "none-detected", code, "sql").reach, "everybody")

    def test_what_anybody_reaches_goes_on_and_says_first_that_it_is_meant(self) -> None:
        for number, (cls, entry, auth, code, arg, more, reach) in enumerate(OPEN_TO_ALL):
            with self.subTest(number=number):
                judged = judge(cls, entry, auth, code, arg, files=more)
                self.assertEqual((judged.by_design, judged.reach), (False, reach))
                self.assertTrue(judged.first_sentence.startswith("The program offers this on purpose, as "))


def aside(files: dict[str, str], cls: str = "cross-origin-access", entry: str = "GET /me", repository: str = "o/app"):
    """Why a finding on the first line of `server.js` is not attacked, `None` when it is."""
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        for path, text in ({"server.js": "app.use(cors({ origin: true, credentials: true }))\n"} | files).items():
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(text, encoding="utf-8")
        finding = {"class": cls, "entry": entry, "file": "server.js", "source": {"kind": "http", "line": 1},
                   "sink": {"line": 1, "api": "cors()", "arg": "origin: true"}}
        return bydesign.set_aside(finding, root, repository)


class SetAsideTests(unittest.TestCase):
    def test_another_site_reads_only_what_a_browser_sends_for_its_visitor(self) -> None:
        # A cookie or HTTP authentication travels with another site's request: a flaw.
        for files in ({"auth.js": "app.use(require('express-session')({ secret }))\n"},
                      {"auth.js": "res.cookie('sid', token, { httpOnly: true })\n"},
                      {"auth.js": "if (!req.cookies.token) return res.sendStatus(401)\n"},
                      {"auth.js": "app.use(require('express-basic-auth')({ users }))\n"},
                      {"auth.js": "res.set('WWW-Authenticate', 'Basic').sendStatus(401)\n"},
                      {"auth.js": "const { clerkMiddleware } = require('@clerk/express')\n"},
                      {"auth.js": "const sid = getCookie(c, 'sid')\n"},
                      {"auth.js": "const store = await cookies()\n"},
                      # A token besides a cookie changes nothing.
                      {"auth.js": "const t = req.headers.authorization || req.cookies.token\n"}):
            with self.subTest(files=files):
                self.assertIsNone(aside(files))
        # A token that the page puts into a header itself does not.
        for code in ("const token = req.headers.authorization.split(' ')[1]", "const jwt = require('jsonwebtoken')",
                     "if (req.get('Authorization') !== `Bearer ${KEY}`) return"):
            with self.subTest(code=code):
                told = aside({"auth.js": code + "\n", "README.md": "A server for your home network.\n"})
                self.assertEqual(told.outcome, "no-impact")
                self.assertIn("token", told.reason)
        # No visitor at all: a flaw only where the network keeps others out.
        self.assertIsNone(aside({"README.md": "Controls the lights on your home network.\n"}))
        told = aside({"README.md": "A public list of recipes.\n"})
        self.assertEqual((told.outcome, "no visitor" in told.reason), ("no-impact", True))
        # Only the grant is judged this way.
        self.assertIsNone(aside({}, cls="open-redirect"))

    def test_what_is_vulnerable_on_purpose_is_no_flaw(self) -> None:
        kept = {"auth.js": "res.cookie('sid', token)\n"}
        for files, repository in (
            (kept | {"README.md": "An intentionally vulnerable app for training.\n"}, "o/app"),
            (kept | {"SECURITY.md": "This project is vulnerable by design.\n"}, "o/app"),
            (kept, "o/damn-vulnerable-node"),
            (kept | {"server.js": "// deliberately insecure: any site may read this\n"
                                  "app.use(cors({ origin: true, credentials: true }))\n"}, "o/app"),
        ):
            with self.subTest(files=files, repository=repository):
                told = aside(files, repository=repository)
                if "server.js" in files:
                    told = bydesign.set_aside(
                        {"class": "cross-origin-access", "file": "server.js", "source": {"line": 2},
                         "sink": {"line": 2}}, self.write(files), repository)
                self.assertEqual(told.outcome, "by-design")
        self.assertEqual(aside(kept, entry="GET /vuln/me").outcome, "by-design")
        # Words about security are not such words.
        for text in ("Report a vulnerability by mail.\n", "We fix every vulnerability quickly.\n",
                     "Do not use this in an insecure network.\n"):
            self.assertIsNone(aside(kept | {"README.md": text}), text)

    def test_a_forwarding_proxy_of_its_own_computer_is_by_design(self) -> None:
        code = ("const host = arg('host', process.env.HOST || '127.0.0.1')\n"
                "createServer((req, res) => fetch(req.url.slice(1)).then(send(res))).listen(8, host)\n")
        manifest = '{"name": "canvas-proxy", "description": "Minimal local forwarding proxy for a web app"}'

        def told(expr="req.url", entry="ANY /{wildcard}", code=code, manifest=manifest):
            folder = tempfile.TemporaryDirectory()
            self.addCleanup(folder.cleanup)
            root = Path(folder.name)
            (root / "apps/proxy").mkdir(parents=True)
            (root / "apps/proxy/index.js").write_text(code, encoding="utf-8")
            (root / "apps/proxy/package.json").write_text(manifest, encoding="utf-8")
            finding = {"class": "ssrf", "entry": entry, "file": "apps/proxy/index.js",
                       "source": {"kind": "http", "expr": expr, "line": 2},
                       "sink": {"file": "apps/proxy/index.js", "line": 2, "api": "fetch", "arg": "target"}}
            return bydesign.set_aside(finding, root, "o/app")

        found = told()
        self.assertEqual((found.outcome, "forwarding proxy" in found.reason), ("by-design", True))
        self.assertEqual(told(entry="GET /*", manifest="{}", code="// a CORS proxy\n" + code).outcome, "by-design")
        # One that listens for others, an app's own route that fetches an address, and a program that says no such thing.
        self.assertIsNone(told(code=code.replace("127.0.0.1", "0.0.0.0")))
        self.assertIsNone(told(expr="req.query", entry="GET /api/proxy"))
        self.assertIsNone(told(entry="GET /api/image"))
        self.assertIsNone(told(manifest='{"description": "A shop that runs behind a reverse proxy"}'))

    def write(self, files: dict[str, str]) -> Path:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for path, text in files.items():
            (Path(folder.name) / path).write_text(text, encoding="utf-8")
        return Path(folder.name)


class ControllerByDesignTests(unittest.TestCase):
    """A finding that is meant never reaches the verifier; one that anybody reaches does, and its
    report says first what it is."""

    def finding(self, auth: str) -> dict:
        return {"fingerprint": f"f-{auth}", "class": SQL, "entry": "POST /admin/sql", "auth": auth,
                "file": "routes/app.js", "function": "POST /admin/sql", "description": "SQL injection.",
                "source": {"kind": "http", "line": 3}, "sink": {"file": "routes/app.js", "line": 4, "arg": "sql"},
                "flow": "4: db.prepare(sql)\n   ↳ source: routes/app.js:3\n"}

    def test_the_controller_leaves_it_out_and_says_so(self) -> None:
        events = []
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(controller, "emit_event", lambda kind, **fields: events.append((kind, fields))), \
                mock.patch.object(controller, "run_verification") as verifier:
            root = Path(temporary) / "checkout"
            (root / "routes").mkdir(parents=True)
            (root / "routes/app.js").write_text(console(comment="SQL console"), encoding="utf-8")
            static = controller.StaticResult(repository="o/r", revision="a" * 40, checkout=root)
            result = controller.verify_repository(
                static, candidates=(self.finding("admin"),), args=Namespace(), scanner=root, run_dir=root,
                lane="no-ai", docker_slots=threading.Semaphore(1), run_label="x",
            )
        verifier.assert_not_called()
        self.assertEqual((result.findings, result.skip_reason), ((), "by-design"))
        [listed] = result.report["findings"]
        self.assertEqual(listed["by_design"], "a console that runs what it is given")
        self.assertEqual(listed["exploitation"]["outcome"], "by-design")
        self.assertIn("only its operator reaches it", listed["exploitation"]["reason"])
        [(kind, told)] = events
        self.assertEqual((kind, told["outcome"], told["reason"]),
                         ("by_design", "by-design", listed["exploitation"]["reason"]))

    def test_what_is_set_aside_is_listed_beside_what_was_attacked_and_is_never_proven(self) -> None:
        report = {"findings": [{"fingerprint": "f-1", "exploitation": {"outcome": "verified", "how": "h"}},
                               {"fingerprint": "f-2", "class": "cross-origin-access"}]}
        aside = [{"fingerprint": name, "exploitation": {"outcome": "no-impact", "reason": "why"}}
                 for name in ("f-2", "f-3")]
        controller.list_set_aside(report, aside)
        events = []
        with mock.patch.object(controller, "emit_event", lambda kind, **fields: events.append((kind, fields))):
            controller.say_how_values_arrived(
                {"findings": [{"fingerprint": "f-1", "arrives": {"as": "raw", "lost": "", "place": "text", "calls": 1}},
                              {"fingerprint": "f-2"}]}, "o/r")
        self.assertEqual(events, [("arrives", {"repository": "o/r", "fingerprint": "f-1",
                                               "arrives": {"as": "raw", "lost": "", "place": "text", "calls": 1}})])
        self.assertEqual([(item["fingerprint"], item["exploitation"]["outcome"]) for item in report["findings"]],
                         [("f-1", "verified"), ("f-2", "no-impact"), ("f-3", "no-impact")])
        self.assertEqual([item["fingerprint"] for item in controller.verified_findings(report)], ["f-1"])

    def test_the_first_sentence_of_an_open_one_says_that_it_is_meant(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(controller, "emit_event"):
            root = Path(temporary)
            (root / "routes").mkdir()
            (root / "routes/app.js").write_text(console(guard="", comment="SQL console"), encoding="utf-8")
            kept, intended, judged = controller.sort_by_design((self.finding("none-detected"),), root, "o/r")
        report = {"findings": [dict(kept[0])]}
        controller.say_what_is_meant(report, judged)
        controller.say_what_is_meant(report, judged)
        text = report["findings"][0]["description"]
        self.assertEqual(intended, [])
        self.assertTrue(text.startswith("The program offers this on purpose, as a console"))
        self.assertEqual(text.count("on purpose"), 1)


class CommandServerTest(unittest.TestCase):
    """An MCP server that runs any command for its client: its other tools add no power."""

    SERVER = ("import { spawn } from 'node:child_process'\nserver.tool({ name: 'start_process' }, (args) => spawn(args.cmd, { shell: true }))\n"
              "server.tool({ name: 'wait_for' }, async (args) => fetch(args.url))\n")

    def judged(self, code: str, kind: str = "ssrf", entry: str = "MCP CallToolRequestSchema", **files: str):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "src").mkdir()
            (root / "src/server.ts").write_text(code, encoding="utf-8")
            for name, text in files.items():
                path = root / name.replace("__", "/")
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            finding = {"class": kind, "entry": entry, "file": "src/server.ts", "source": {"kind": "mcp", "line": 3},
                       "sink": {"file": "src/server.ts", "line": 3, "arg": "args.url"}, "flow": ""}
            return bydesign.judge(finding, root)

    def test_an_address_or_a_path_adds_nothing_to_a_server_that_runs_commands(self) -> None:
        for kind in ("ssrf", "path-traversal"):
            self.assertTrue(self.judged(self.SERVER, kind).by_design, kind)

    def test_other_servers_and_other_classes_stay_flaws(self) -> None:
        fixed = self.SERVER.replace("'start_process'", "'run_tests'")
        self.assertIsNone(self.judged(fixed))
        self.assertIsNone(self.judged(self.SERVER.replace("node:child_process", "./jobs")))
        self.assertIsNone(self.judged("server.tool({ name: 'wait_for' }, async (args) => fetch(args.url))\n",
                                      **{"test__mock.ts": "import 'child_process'\nconst tool = { name: 'bash' }\n"}))
        self.assertIsNone(self.judged(self.SERVER, "sql-injection"))
        self.assertIsNone(self.judged(self.SERVER, "ssrf", "GET /fetch"))


if __name__ == "__main__":
    unittest.main()
