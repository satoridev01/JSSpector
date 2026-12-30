"""The model is taken away at each point, the pass ends, and the next one starts again: every proof is
fixed and filed exactly once. Everything outside the controller is a fake; no model is asked."""
from __future__ import annotations

import json
import sys
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ONLINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ONLINE))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import controller  # noqa: E402
from test_awaiting import FIXED, MODEL, PROVEN, WaitingPass  # noqa: E402

# What a review's run prints when the model cannot be asked, and the word for it.
AWAY = {
    "login": "API Error: 401 Invalid API key \u00b7 Please run /login",
    "limit": "You've hit your 5-hour limit \u00b7 resets 3pm (UTC)",
    "network": "API Error: Connection error.",
    "budget": "API Error: 402 budget_exhausted",
    "program": None,                        # the program is not there
}
VERDICT = object()


class ModelTakenAwayTests(WaitingPass):
    broken: str | None = None               # the word of the failure while the model is away
    fix_refused = False

    def verify(self, static, *, args, lane, **_kwargs):
        self.verified.append(f"{static.repository} {lane}")
        if args.fix_attempts and not self.fix_refused:
            finding = FIXED
        elif self.fix_refused:
            controller.CLAUDE_USAGE_GATE.pause(AWAY[self.broken] or "claude could not be run (exit 127)")
            finding = PROVEN | {"fix": {"outcome": "unsupported",
                                        "reason": f"the model could not be asked ({self.broken}): no rule fits"}}
        else:
            finding = PROVEN
        return controller.ResearchResult(
            repository=static.repository, revision=static.revision, report={"findings": [finding]},
            findings=(finding,), fix_proven=finding is FIXED,
        )

    def review(self, result, *, checkout, **_kwargs):
        """The review through the real gate, with a stand-in for the program."""
        folder = self.root / f"review{len(self.reviews)}"
        folder.mkdir()
        bundle = SimpleNamespace(repository=result.repository, events=folder / "events", stderr=folder / "stderr")
        self.reviews.append((result.repository, checkout.is_dir()))

        def program(given, _config, cancel_event):
            if self.broken and not self.fix_refused:
                if AWAY[self.broken] is None:
                    raise FileNotFoundError("claude")
                given.events.write_text(json.dumps({"type": "result", "is_error": True, "result": AWAY[self.broken]}))
                given.stderr.write_text("")
                return controller.peer_review.PeerReviewRun(bundle=given, elapsed_s=1.0, returncode=1, error="exit-1")
            return controller.peer_review.PeerReviewRun(bundle=given, elapsed_s=1.0, returncode=0, verdict=VERDICT)

        with mock.patch.object(controller.peer_review, "run_peer_review", side_effect=program):
            run = controller.run_review(bundle, None)
        if run.returncode == 130:
            return controller.ReviewedResult(result=result, cancelled=True)
        return controller.ReviewedResult(result=result, approved=result.findings)

    def test_what_a_review_used_is_written_down(self) -> None:
        folder = self.root / "used"
        folder.mkdir()
        bundle = SimpleNamespace(repository="o/app", events=folder / "events", stderr=folder / "stderr")

        def program(given, _config, cancel_event):
            given.events.write_text(json.dumps({"type": "result", "num_turns": 2, "total_cost_usd": 0.13, "usage": {"output_tokens": 90}}))
            return controller.peer_review.PeerReviewRun(bundle=given, elapsed_s=1.0, returncode=0, verdict=VERDICT)

        with mock.patch.object(controller.peer_review, "run_peer_review", side_effect=program), \
                mock.patch.object(controller, "emit_event") as told:
            controller.run_review(bundle, None)
        used = [call.kwargs for call in told.call_args_list if call.args == ("model_used",)]
        self.assertEqual([(one["stage"], one["cost_usd"], one["output_tokens"]) for one in used], [("review", 0.13, 90)])

    def pause_file(self) -> Path:
        return self.root / "shared" / "model-pause.json"

    def pass_until_it_waits(self) -> None:
        """A pass that meets the failure and is ended while it waits for the model."""
        def stop_when_noted():
            deadline = time.monotonic() + 30
            while not self.pause_file().exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            time.sleep(0.2)
            controller.SHUTDOWN.set()

        stopper = threading.Thread(target=stop_when_noted)
        stopper.start()
        self.pass_of(*MODEL, repos=self.names("a.txt", "o/1"))
        stopper.join()
        controller.SHUTDOWN.clear()

    def the_model_is_back(self) -> None:
        """The pause's time is over; a trouble then ends with the answer to one tiny question."""
        record = json.loads(self.pause_file().read_text(encoding="utf-8"))
        self.pause_file().write_text(json.dumps(record | {"until": int(time.time() - 1)}), encoding="utf-8")
        self.broken, self.fix_refused, self.model = None, False, True

    def test_the_review_gets_no_answer_in_each_way(self):
        for word in AWAY:
            with self.subTest(word=word):
                self.setUp()
                self.broken = word
                self.pass_until_it_waits()
                self.assertEqual(json.loads(self.pause_file().read_text())["reason"], word)
                self.assertEqual((self.filed, len(self.ledger())), ([], 1))
                self.assertIn(("ai_paused", False, word), [
                    (kind, told.get("ok"), told.get("reason")) for kind, told in self.events])
                self.the_model_is_back()
                for _pass in range(2):
                    self.pass_of(*MODEL, repos=self.names("b.txt", "o/1"))
                self.assertEqual((self.filed, len(self.ledger())), ([("o/1", 1)], 0), "once, with its fix")
                self.assertEqual(self.static, ["o/1"], "what waits is not scanned again")
                self.assertEqual(len([v for v in self.verified]), 1, "a proven fix is not made a second time")
                self.assertFalse(self.pause_file().exists() and word != "limit", "the answer ends the trouble")
                self.doCleanups()

    def test_a_proof_filed_while_its_list_is_read_is_not_scanned_again(self):
        self.broken = "network"
        self.pass_until_it_waits()
        self.the_model_is_back()
        ledger = self.ledger

        class Held(dict):
            """GitHub answers late: the waiting proof is filed and struck before the list is through."""
            def get(self, name, default=None):
                deadline = time.monotonic() + 30
                while ledger().get(name) and time.monotonic() < deadline:
                    time.sleep(0.02)
                return default

        self.pvr = Held()
        self.pass_of(*MODEL, repos=self.names("b.txt", "o/1"))
        self.assertEqual((self.filed, self.static), ([("o/1", 1)], ["o/1"]))
        self.assertEqual(len(self.verified), 1)

    def test_the_fix_and_then_the_review_get_no_answer_in_each_way(self):
        for word in AWAY:
            with self.subTest(word=word):
                self.setUp()
                self.broken, self.fix_refused = word, True
                self.pass_until_it_waits()
                self.assertEqual((self.filed, len(self.ledger())), ([], 1))
                self.assertTrue(self.ledger().get("o/1")["fix_due"])
                self.assertEqual([told["reason"] for told in self.told("proof.waits")], [word])
                self.the_model_is_back()
                for _pass in range(2):
                    self.pass_of(*MODEL, repos=self.names("b.txt", "o/1"))
                self.assertEqual((self.filed, len(self.ledger())), ([("o/1", 1)], 0), "once, with its fix")
                self.assertEqual(len(self.verified), 2, "verified once more, for the fix")
                self.doCleanups()


if __name__ == "__main__":
    unittest.main()
