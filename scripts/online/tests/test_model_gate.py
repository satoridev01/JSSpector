"""JSSpector's side of the shared pause: its gate, and what a pass without the model does with it. No model is
asked: every question goes to a stand-in."""
from __future__ import annotations

import json
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ONLINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ONLINE))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import claude_limits  # noqa: E402
import controller  # noqa: E402
import resources  # noqa: E402
from test_shared import SharedCase  # noqa: E402


class GateTests(SharedCase):
    def gate(self, *answers: str) -> tuple[claude_limits.UsageGate, list[str]]:
        left = list(answers)
        gate = claude_limits.UsageGate(resources.ModelPause("jsspector"))
        gate.question = lambda: left.pop(0)
        return gate, left

    def test_the_tiny_question_is_asked_before_anybody_asks_anything_else(self):
        gate, left = self.gate("model: unanswered since now (m: model not found)", "")
        with mock.patch.object(claude_limits, "MODEL_TROUBLE_PAUSE_S", 2.0):
            gate.pause("API Error: 402 budget_exhausted")
            self.assertEqual((gate.reason(), bool(gate.until())), ("budget", True))
            self.assertFalse(gate.answers(), "a pause holds: nothing is asked")
            self.assertEqual(len(left), 2)
            since = gate.shared.record()["since"]
            # The first question after it gets no answer: the pause goes on, since the same time.
            waiter = threading.Thread(target=gate.wait, args=(threading.Event(),))
            waiter.start()
            while len(left) > 1:
                time.sleep(0.05)
            time.sleep(0.1)
            self.assertEqual((gate.reason(), gate.shared.record()["since"]), ("budget", since))
            waiter.join(10)
        self.assertEqual((left, gate.reason(), gate.until(), gate.shared.record()), ([], "", None, {}))

    def test_a_limit_ends_at_its_time_without_a_question(self):
        gate, left = self.gate("never asked")
        gate.shared.set(time.time() + 1, "limit")
        self.assertTrue(gate.wait(threading.Event()))
        self.assertEqual(left, ["never asked"])

    def test_a_halt_ends_the_wait_for_a_trouble_and_not_the_pause(self):
        gate, left = self.gate("never asked")
        gate.halted = lambda: True
        gate.pause("Invalid API key \u00b7 Please run /login")
        self.assertFalse(gate.wait(threading.Event()), "only a person ends it: the pass does not wait")
        self.assertEqual((gate.reason(), left), ("login", ["never asked"]))
        self.assertEqual(controller.unanswered_word(RuntimeError("the model could not be asked (login)")), "login")

    def test_a_halt_does_not_wait_for_the_end_of_a_long_limit(self):
        gate, _ = self.gate("never asked")
        gate.shared.set(time.time() + 3600, "limit")
        told = threading.Event()
        gate.halted = told.is_set
        answers: list[bool] = []
        waiter = threading.Thread(target=lambda: answers.append(gate.wait(threading.Event())), daemon=True)
        with mock.patch.object(claude_limits, "LOOKED_AGAIN_S", 0.05):
            waiter.start()
            time.sleep(0.2)
            self.assertEqual(answers, [], "a pass that goes on waits for it")
            told.set()
            waiter.join(5)
        self.assertEqual((answers, gate.reason()), ([False], "limit"))
        # One that ends in a moment is waited for.
        (self.dir / "shared" / "model-pause.json").unlink()
        gate.shared.set(time.time() + 1, "limit")
        self.assertTrue(gate.wait(threading.Event()))

    def test_each_trouble_is_noted_with_its_word_for_the_other_scanners(self):
        for message, word in (("Invalid API key \u00b7 Please run /login", "login"),
                              ("API Error: 529 Overloaded", "network"),
                              ("claude could not be run (exit 127)", "program"),
                              ("API Error: 402 budget_exhausted", "budget"),
                              ("You've hit your weekly limit", "limit")):
            (self.dir / "shared" / "model-pause.json").unlink(missing_ok=True)
            claude_limits.UsageGate().pause(message)
            told = json.loads((self.dir / "shared" / "model-pause.json").read_text(encoding="utf-8"))
            self.assertEqual((told["reason"], told["by"]), (word, "jsspector"), message)
            minutes = (told["until"] - time.time()) / 60
            self.assertTrue(minutes > 60 if word == "limit" else 9 < minutes <= 10, (word, minutes))

    def test_only_what_the_cli_says_of_the_account_pauses_anybody(self):
        read = controller.limit_of_call
        # The events of a review: what the model read says nothing of the account.
        events = "\n".join([json.dumps({"type": "user", "text": "catch (ECONNREFUSED) // rate limit"}),
                            json.dumps({"type": "result", "is_error": True, "result": "error_max_turns"})])
        self.assertEqual(read(events, "", 1), "")
        # A transcript that was cut before its result holds only what was read and written.
        cut = "\n".join([json.dumps({"type": "user", "text": "not logged in"}),
                         json.dumps({"type": "assistant", "text": "fetch failed: ECONNREFUSED"})])
        self.assertEqual(read(cut, "", 1), "")
        self.assertEqual(read(json.dumps({"type": "user", "text": "not logged in"}), "", 1), "")
        failed = events + "\n" + json.dumps({"type": "result", "is_error": True, "result": "API Error: 401 x"})
        self.assertIn("401", read(failed, "", 1))
        self.assertIn("401", read(failed, "", 0), "an error is one, whatever the exit status")
        self.assertEqual(read("the app says: connection refused", "", 0), "", "an answer")
        self.assertIn("could not be run", read("", "", 127))
        self.assertIn("could not be run", read("", "claude: Text file busy", 126))
        self.assertEqual(read("", "", 1), "")


class StartTests(SharedCase):
    """What the question at the start of a pass learns holds for all, as any other one."""

    def start(self, status: str, detail: str) -> resources.ModelPause:
        report = controller.preflight.Report(checks=[controller.preflight.Check("Claude", status, detail)])
        gate = claude_limits.UsageGate(resources.ModelPause("jsspector"))
        with mock.patch.object(controller, "CLAUDE_USAGE_GATE", gate), \
                mock.patch.object(controller.preflight, "run", return_value=report), \
                mock.patch.object(controller, "preflight_needs"), mock.patch.object(controller, "emit_event"), \
                mock.patch.object(controller, "log"):
            controller.environment_preflight(None)
        return gate.shared

    def test_no_answer_pauses_the_others_and_an_answer_ends_the_trouble(self):
        shared = self.start("warn", "model: login since 2026-12-27T07:00Z (m: Not logged in \u00b7 Please run /login)")
        self.assertEqual(shared.record()["reason"], "login")
        shared.path().write_text(json.dumps({"until": int(time.time() - 1), "reason": "login"}), encoding="utf-8")
        self.assertEqual(self.start("ok", "model: answers").record(), {})
        # A failure of that call only pauses nobody.
        self.assertEqual(self.start("warn", "model: unanswered since now (m: model not found)").record(), {})


if __name__ == "__main__":
    unittest.main()
