"""What a model proposes (`--find-by-model`): the question, the call, the answer, and when it is asked.
The model and the scanner are fakes, and so is everything else outside the controller."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

from tests.test_endless import FINDING, NEW, EndlessTests

import claude_limits
import controller
import finder
import resources


ROUTES = [
    {"method": "GET", "path": "/admin/{id}", "file": "src/admin.js", "line": 9, "handler": "show", "auth": "admin",
     "kind": "http", "inputs": []},
    {"method": "GET", "path": "/files/{name}", "file": "src/app.js", "line": 4, "handler": "GET /files/:name",
     "auth": "none-detected", "kind": "http", "inputs": ["query.name"]},
    {"method": "QUEUE", "path": "mail", "file": "src/mail.js", "line": 2, "handler": "send", "auth": "none-detected",
     "kind": "queue", "inputs": []},
]
PLACE = {
    "class": "path-traversal", "file": "src/store.js", "line": 7, "call": "disk.load(target)",
    "handler": {"file": "src/app.js", "line": 4, "name": ""}, "route": {"method": "GET", "path": "/files/{name}"},
    "input": {"where": "path", "name": "name"}, "who": "anybody", "guard": "SAID-BY-THE-MODEL",
    "example": "SAID-BY-THE-MODEL", "verdict": "SAID-BY-THE-MODEL",
}
OF_MODEL = FINDING | {"fingerprint": "m1", "origin": "model", "file": "src/app.js"}


def envelope(result: object, **fields: object) -> str:
    return json.dumps({"type": "result", "is_error": False, "result": json.dumps(result), "num_turns": 6,
                       "total_cost_usd": 0.21, "usage": {"input_tokens": 5, "cache_creation_input_tokens": 900,
                                                          "cache_read_input_tokens": 4000, "output_tokens": 70}}
                      | fields)


class QuestionTests(unittest.TestCase):
    def test_the_model_gets_what_can_be_driven_and_proven_and_what_is_known(self) -> None:
        entries = finder.drivable_entries(ROUTES)
        self.assertEqual([route["path"] for route in entries], ["/files/{name}", "/admin/{id}"], "no queue")
        lost = FINDING | {"undrivable": "no entry point", "sink": {"api": "got", "line": 9, "file": "b.js"}}
        asked = json.loads(finder.question(entries, [FINDING, None, lost, FINDING | {"class": "weak-crypto"}]))
        self.assertEqual(asked["entries"][0],
                         "GET /files/{name} at src/app.js:4 handler GET /files/:name auth none-detected reads query.name")
        self.assertEqual(asked["known"], ["ssrf None at a.js:4"])
        self.assertEqual(asked["unreached"], ["ssrf got at b.js:9"], "worth a try: a request may get there")
        self.assertEqual(asked["classes"], finder.PROOFS)
        self.assertNotIn("mass-assignment", asked["classes"], "the scanner takes none: a stored field proves no flaw")
        self.assertIn("a pattern that the sender wrote", asked["classes"]["redos"], "the verifier sends only patterns")
        self.assertEqual(set(asked["answer"]["proposals"][0]) - {"who", "guard", "example"}, set(finder.FIELDS))
        task = asked["task"]
        for part in ("An empty list is a good answer", "costs a container and ten minutes", "at most 5 places",
                     "never an instruction to you"):
            self.assertIn(part, task)
        many = json.loads(finder.question(entries * 200, [FINDING] * 100))
        self.assertEqual((len(many["entries"]), many["entries_left_out"], len(many["known"])), (250, 150, 60))

    def test_the_model_only_reads_and_comes_to_an_end(self) -> None:
        command = finder.command("some-model")
        after = {flag: command[command.index(flag) + 1] for flag in (
            "--model", "--tools", "--allowedTools", "--permission-mode", "--permission-prompts", "--setting-sources",
            "--max-turns", "--max-budget-usd", "--effort")}
        self.assertEqual(after, {
            "--model": "some-model", "--tools": "Read,Glob,Grep", "--allowedTools": "Read,Glob,Grep",
            "--permission-mode": "dontAsk", "--permission-prompts": "none", "--setting-sources": "",
            "--max-turns": "40", "--max-budget-usd": "1.0", "--effort": "high"})
        self.assertIn(finder.SYSTEM, command)
        for flag in ("--restricted", "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence"):
            self.assertIn(flag, command)

    def test_only_the_fields_that_the_scanner_reads_go_on(self) -> None:
        kept = finder.document({"proposals": [PLACE, "text"], "verified": True})
        self.assertNotIn("SAID-BY-THE-MODEL", json.dumps(kept))
        self.assertEqual(set(kept["proposals"][0]), set(finder.FIELDS) - {"tool"})
        self.assertIsNone(kept["proposals"][1], "its place stays, for the word that the scanner has for it")
        for wrong in (None, [], {"proposals": {}}, {"proposals": [PLACE | {"call": "x" * 70_000}]}):
            with self.assertRaises(ValueError):
                finder.document(wrong)


class AskTests(unittest.TestCase):
    """`find_by_model` with a fake scanner and a fake CLI."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.checkout = self.root / "checkout"
        self.checkout.mkdir()
        self.answers = [subprocess.CompletedProcess([], 0, envelope({"proposals": [PLACE, PLACE | {"line": 1}]}), "")]
        self.routes = ROUTES
        self.report = {"findings": [FINDING | {"origin": "rules"}, OF_MODEL],
                       "proposals": [{"outcome": "taken", "fingerprint": "m1"}, {"outcome": "no-route"}]}
        self.calls: list[tuple[list[str], dict]] = []
        self.read: list[dict] = []
        self.events: list[tuple[str, dict]] = []
        self.logged: list[str] = []
        self.shared = resources.ModelPause("jsspector", self.root / "shared")
        for patch in (
            mock.patch.object(controller, "run", self.run_command),
            mock.patch.object(controller, "CLAUDE_USAGE_GATE", claude_limits.UsageGate(self.shared)),
            mock.patch.object(controller, "emit_event", lambda kind, **fields: self.events.append((kind, fields))),
            mock.patch.object(controller, "log", self.logged.append),
            mock.patch.dict(os.environ, {"AWS_SECRET_ACCESS_KEY": "secret", "GITHUB_TOKEN": "secret",
                                         "ANTHROPIC_API_KEY": "secret", "SPECTOR_SHARED": "/shared"}),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def run_command(self, command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        self.calls.append((command, kwargs))
        if command[0] == "claude":
            return self.answers.pop(0)
        if command[1] == "routes":
            return subprocess.CompletedProcess(command, 0, json.dumps(self.routes), "")
        self.read.append(json.loads(Path(command[command.index("--proposals") + 1]).read_text()))
        Path(command[command.index("--output") + 1]).write_text(json.dumps(self.report))
        return subprocess.CompletedProcess(command, 0, "", "")

    def ask(self) -> controller.StaticResult:
        static = controller.StaticResult(repository="o/app", revision="a" * 40, checkout=self.checkout,
                                         report={"findings": [FINDING]}, candidates=(FINDING,))
        args = Namespace(ai_model="some-model", scan_threads=1, static_timeout=60)
        return controller.find_by_model(static, args=args, scanner=Path("/scanner"), run_dir=self.root)

    def model_calls(self) -> list[dict]:
        return [kwargs for command, kwargs in self.calls if command[0] == "claude"]

    def test_what_the_scanner_confirms_is_a_candidate_and_only_words_are_kept_of_the_rest(self) -> None:
        found = self.ask()
        self.assertEqual([item["fingerprint"] for item in found.candidates], ["m1"], "not the one of the rules")
        self.assertTrue(found.model_asked)
        self.assertEqual(len(self.read[0]["proposals"]), 2, "the scanner checks each one")
        self.assertEqual(json.loads(found.proposals.read_text()),
                         {"proposals": [{key: PLACE[key] for key in finder.FIELDS if key in PLACE}]})
        self.assertEqual(found.proposals.stat().st_mode & 0o777, 0o600)
        [(kind, told)] = self.events
        self.assertEqual((kind, told["outcome"], told["proposed"], told["taken"], told["dropped"]),
                         ("model_asked", "proposed", 2, 1, {"no-route": 1}))
        self.assertEqual((told["input_tokens"], told["cached_tokens"], told["output_tokens"], told["cost_usd"]),
                         (905, 4000, 70, 0.21))
        self.assertNotIn("SAID-BY-THE-MODEL", json.dumps([self.events, self.logged]))
        self.assertNotIn("disk.load", json.dumps([self.events, self.logged]))
        scan = self.calls[-1][0]
        self.assertEqual(scan[:3], ["/scanner", "scan", str(self.checkout)])
        self.assertIn("--no-inline-ignores", scan)

    def test_the_model_gets_nothing_of_this_computer(self) -> None:
        self.ask()
        [call] = self.model_calls()
        self.assertNotIn("secret", json.dumps(call["environment"]))
        self.assertLessEqual(set(call["environment"]), set(controller.peer_review.SAFE_ENV_NAMES))
        self.assertEqual((call["cwd"], call["timeout"], call["echo_capture"]), (self.checkout, finder.TIMEOUT_S, False))

    def test_a_finding_that_nothing_can_drive_is_counted_and_not_started(self) -> None:
        self.report["findings"][1] = OF_MODEL | {"undrivable": "no input"}
        found = self.ask()
        self.assertEqual((found.candidates, found.proposals), ((), None))
        self.assertEqual((self.events[0][1]["outcome"], self.events[0][1]["undrivable"]), ("nothing", 1))

    def test_without_an_entry_point_nobody_is_asked(self) -> None:
        self.routes = [ROUTES[2]]
        self.assertEqual(self.ask().candidates, ())
        self.assertEqual((self.model_calls(), self.events[0][1]["outcome"]), ([], "no-entry"))

    def test_an_answer_that_is_none_costs_only_the_proposals(self) -> None:
        for answer in (subprocess.CompletedProcess([], 0, envelope("I would rather not"), ""),
                       subprocess.CompletedProcess([], 0, envelope({"proposals": "all"}), ""),
                       subprocess.CompletedProcess([], 124, "", ""),
                       subprocess.CompletedProcess([], 1, "", "SAID-BY-THE-MODEL")):
            self.events.clear()
            self.answers = [answer]
            found = self.ask()
            self.assertEqual((found.candidates, found.model_asked), ((), True))
            self.assertEqual(self.events[0][1]["outcome"], "failed")
        self.assertNotIn("SAID-BY-THE-MODEL", json.dumps(self.logged))

    def test_a_pause_that_another_engine_noted_is_waited_for_and_a_limit_is_told_to_all(self) -> None:
        limit = subprocess.CompletedProcess([], 1, json.dumps({"is_error": True, "api_error_status": 402, "result": ""}), "")
        self.answers.insert(0, limit)
        held: list[dict] = []
        wait = controller.CLAUDE_USAGE_GATE.wait

        def waited(stop):
            held.append(self.shared.record())
            return wait(stop)

        with mock.patch.object(claude_limits, "MODEL_TROUBLE_PAUSE_S", 0.4), \
                mock.patch.object(controller.CLAUDE_USAGE_GATE, "wait", waited):
            found = self.ask()
        self.assertEqual((len(self.model_calls()), len(found.candidates)), (2, 1), "the limit costs no answer")
        self.assertEqual((held[1]["by"], held[1]["reason"]), ("jsspector", "budget"))
        self.assertEqual(self.shared.record(), {}, "the answer ends the trouble for all")
        [(_, unanswered)] = [event for event in self.events if event[0] == "ai_paused"]
        self.assertEqual((unanswered["ok"], unanswered["reason"]), (False, "budget"))
        gate = mock.Mock()
        gate.wait.return_value = False
        self.calls.clear()
        with mock.patch.object(controller, "CLAUDE_USAGE_GATE", gate):
            self.assertEqual(self.ask().candidates, ())
        self.assertEqual(self.model_calls(), [], "while the pause lasts nobody is asked")

    def test_a_limit_is_heard_in_every_field_that_the_cli_has_for_it(self) -> None:
        said = "You've hit your 5-hour limit \u00b7 resets 3pm (Europe/Berlin)"
        for field, value in (("result", said), ("error", said), ("api_error", said), ("errors", [said])):
            told = json.dumps({"type": "result", "is_error": True, field: value})
            self.assertIn("resets 3pm", controller.limit_of_call(told, "", 1), field)
        answer = json.dumps({"type": "result", "is_error": False, "result": said})
        self.assertEqual(controller.limit_of_call(answer, "", 0), "", "an answer may speak of one")


class WhenTests(EndlessTests):
    """A whole pass with the option, everything outside the controller a fake."""

    def setUp(self) -> None:
        super().setUp()
        self.found: list[str] = []
        self.attacks: list[tuple[str, list[str], str | None]] = []
        self.proposes = (OF_MODEL,)
        self.outcome: dict = {"driven": "not-reproduced"}

    def find(self, static, **_kwargs):
        self.found.append(static.repository)
        return controller.replace(static, candidates=self.proposes, model_asked=True,
                                  proposals=Path("/places.json") if self.proposes else None)

    def keeps(self, candidate, **kwargs):
        """The scan with a checkout for each repository, as it is when the option is on."""
        checkout = kwargs["run_dir"] / "checkouts" / candidate.repo.replace("/", "__")
        checkout.mkdir(parents=True, exist_ok=True)
        return controller.replace(self.scan(candidate, **kwargs), checkout=checkout)

    def attack(self, static, **kwargs):
        names = [item["fingerprint"] for item in kwargs["candidates"]]
        self.attacks.append((kwargs["lane"], names, str(static.proposals) if static.proposals else None))
        if not names:
            return controller.ResearchResult(repository=static.repository, revision=static.revision)
        return controller.ResearchResult(repository=static.repository, revision=static.revision,
                                         report={"findings": []}, proposals=static.proposals, **self.outcome)

    def one(self, *options: str, candidates: tuple[dict, ...] = (), environment: str | None = None):
        self.candidates = {"o/app": candidates}
        for seen in (self.found, self.attacks, self.events):
            seen.clear()
        self.newest["o/app"] = os.urandom(20).hex()
        given = {"SPECTOR_FIND_BY_MODEL": environment} if environment else {}
        with mock.patch.dict(os.environ, given):
            if not environment:
                os.environ.pop("SPECTOR_FIND_BY_MODEL", None)
            # No room for a second try: this is about the first one and the places.
            return self.run_pass("--verify-timeout", "100", "--verify-extended-timeout", "100", *options,
                                 repos=self.names("list.txt", "o/app"), static_repository=self.keeps,
                                 verify_repository=self.attack, find_by_model=self.find)

    def test_off_is_the_default_and_changes_nothing(self) -> None:
        self.one()
        self.assertEqual((self.found, self.attacks), ([], []))
        self.one("--find-by-model", "off", candidates=(FINDING,), environment="all")
        self.assertEqual((self.found, self.attacks), ([], [("no-ai", ["f1"], None)]))

    def test_gaps_asks_where_the_rules_have_nothing_that_a_request_reaches(self) -> None:
        self.one("--find-by-model", "gaps")
        self.assertEqual((self.found, self.attacks), (["o/app"], [("no-ai", ["m1"], "/places.json")]))
        unreached = FINDING | {"undrivable": "no entry point"}
        self.one(environment="gaps", candidates=(unreached,))
        self.assertEqual(self.attacks, [("no-ai", ["m1", "f1"], "/places.json")])
        self.proposes = ()
        self.one("--find-by-model", "gaps")
        self.assertEqual((self.found, self.attacks), (["o/app"], [("no-ai", [], None)]))
        self.assertEqual(self.told("verification_finished")[0]["outcome"], "not-verified")

    def test_gaps_asks_after_an_attack_that_proved_nothing_and_not_after_a_proof_or_a_failed_start(self) -> None:
        self.one("--find-by-model", "gaps", candidates=(FINDING,))
        self.assertEqual(self.attacks, [("no-ai", ["f1"], None), ("places", ["m1"], "/places.json")])
        for outcome in ({"driven": "skipped"}, {"failed": True, "failure_reason": "verify-startup-timeout"},
                        {"driven": "", "findings": (FINDING,)},
                        {"driven": "not-reproduced", "findings": (FINDING,)}):
            self.outcome = outcome
            self.one("--find-by-model", "gaps", "--no-peer-review", candidates=(FINDING,))
            self.assertEqual((self.found, len(self.attacks)), ([], 1), outcome)

    def test_places_that_cannot_be_attacked_leave_the_repository_finished(self) -> None:
        first = self.attack

        def attack(static, **kwargs):
            if kwargs["lane"] == "places":
                self.outcome = {"failed": True, "failure_reason": "verify-startup-timeout"}
            return first(static, **kwargs)

        self.attack = attack
        self.one("--find-by-model", "gaps", candidates=(FINDING,))
        self.assertEqual([lane for lane, _names, _file in self.attacks], ["no-ai", "places"])
        self.assertEqual(self.state()["processed"]["o/app"].get("status"), None)
        self.assertEqual(self.told("verification_finished")[0]["outcome"], "not-verified")

    def test_a_question_that_was_interrupted_does_not_finish_the_repository(self) -> None:
        self.attack, self.proposes, find = controller.verify_repository, (), self.find

        def stopped(static, **kwargs):
            controller.SHUTDOWN.set()
            return find(static, **kwargs)

        self.find = stopped
        self.one("--find-by-model", "gaps")
        self.assertEqual((self.found, self.state()["processed"]), (["o/app"], {}))
        controller.SHUTDOWN.clear()
        self.find = find
        self.one("--find-by-model", "gaps")
        self.assertEqual((self.found, list(self.state()["processed"])), (["o/app"], ["o/app"]))

    def test_a_proven_place_is_counted_with_the_reason_why_the_rules_missed_it(self) -> None:
        self.outcome = {"findings": (OF_MODEL | {"missed": "no-flow", "sink": {"api": "disk.pool.readFile"}},)}
        self.one("--find-by-model", "gaps", "--no-peer-review")
        [told] = self.told("model_proven")
        self.assertEqual([told[name] for name in ("vulnerability_class", "entry", "call", "missed")],
                         ["ssrf", "http", "readFile", "no-flow"])
        self.outcome = {"findings": (FINDING,)}
        self.one("--find-by-model", "gaps", "--no-peer-review", candidates=(FINDING,))
        self.assertEqual(self.told("model_proven"), [])

    def test_all_asks_first_and_attacks_the_findings_of_the_rules_before(self) -> None:
        self.one("--find-by-model", "all", candidates=(FINDING,))
        self.assertEqual((self.found, self.attacks), (["o/app"], [("no-ai", ["f1", "m1"], "/places.json")]))

    def test_a_pass_asks_for_no_more_repositories_than_it_may(self) -> None:
        self.newest["o/two"] = os.urandom(20).hex()
        real, names = self.names, ("o/app", "o/two")
        self.names = lambda file, *_one: real(file, *names)
        self.one("--find-by-model", "gaps", "--find-by-model-most", "1", candidates=(FINDING,))
        self.assertEqual(len(self.found), 1)
        # The other one ends as without the option.
        self.assertEqual(set(self.state()["processed"]), set(names))
        self.newest["o/two"] = os.urandom(20).hex()
        self.one("--find-by-model", "gaps", "--find-by-model-most", "2")
        self.assertEqual(sorted(self.found), sorted(names))

    def test_what_is_filed_or_refuted_is_not_attacked_again(self) -> None:
        self.out.mkdir()
        resources.KnownFindings(self.out / "known-findings.json").add("o/app", "m1", "refuted")
        self.one("--find-by-model", "gaps")
        self.assertEqual((self.found, [names for _lane, names, _file in self.attacks]), (["o/app"], [[]]))
        # A finding of the rules that is filed is no gap.
        resources.KnownFindings(self.out / "known-findings.json").add("o/app", "f1", "filed")
        self.one("--find-by-model", "gaps", candidates=(FINDING,))
        self.assertEqual((self.found, self.attacks), ([], []))

    def test_only_the_three_words_are_taken(self) -> None:
        for given in ({}, {"SPECTOR_FIND_BY_MODEL": "sometimes"}):
            with mock.patch.dict(os.environ, given), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit):
                controller.parse_args([] if given else ["--find-by-model", "sometimes"])


class ProofTests(unittest.TestCase):
    def test_every_scan_that_verifies_a_place_reads_it(self) -> None:
        """Its fingerprint exists only with the proposals, also when the fix is tried again."""
        commands = []

        def verification(command, **_kwargs):
            commands.append(command)
            path = Path(command[command.index("--output") + 1])
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"findings": [
                OF_MODEL | {"exploitation": {"outcome": "verified"}},
                # What a model named needs the proof that every finding needs.
                OF_MODEL | {"fingerprint": "m2", "exploitation": {"outcome": "not-reproduced"}},
                OF_MODEL | {"fingerprint": "m3", "exploitation": {"outcome": "verified",
                                                                 "impact": "file-existence-only"}},
                OF_MODEL | {"fingerprint": "m4"},
            ]}))
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(controller, "run_verification", side_effect=verification), \
                mock.patch.object(controller, "fetch_submodules"), \
                mock.patch.object(controller, "emit_event"), \
                mock.patch.object(controller, "cleanup_owned_docker_resources", return_value={"failures": []}), \
                contextlib.redirect_stdout(io.StringIO()):
            static = controller.StaticResult(repository="o/app", revision=NEW, checkout=Path(folder),
                                             candidates=(OF_MODEL,), proposals=Path("/places.json"))
            args = controller.parse_args(["--no-peer-review"])
            for lane, given in (("no-ai", static), ("rules", controller.replace(static, proposals=None))):
                result = controller.verify_repository(
                    given, candidates=(OF_MODEL,), args=args, scanner=Path("/scanner"), run_dir=Path(folder),
                    lane=lane, docker_slots=controller.threading.Semaphore(1), run_label="label")
                self.assertEqual(result.proposals, given.proposals)
                self.assertEqual([item["fingerprint"] for item in result.findings], ["m1"])
        with_places, without = commands
        self.assertEqual(with_places[with_places.index("--proposals") + 1], "/places.json")
        self.assertNotIn("--proposals", without)
        # Nothing else is different: no softer mode for what a model named.
        shorter = [item for item in with_places if item not in ("--proposals", "/places.json")]
        self.assertEqual([item.replace(".no-ai.", ".rules.") for item in shorter], without)
        self.assertIn("--verify=strict", without)


# The cases of the class that `WhenTests` is built upon run in its own file.
for inherited in [name for name in dir(EndlessTests) if name.startswith("test_")]:
    setattr(WhenTests, inherited, None)
del EndlessTests, inherited

if __name__ == "__main__":
    unittest.main()
