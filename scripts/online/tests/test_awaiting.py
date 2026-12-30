"""A proven finding whose fix or review cannot be asked: kept, and finished once the model answers.
Everything outside the controller is a fake: no network, no Docker, no model, no Satori."""

from __future__ import annotations

import json
import stat
import sys
import tempfile
import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


ONLINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ONLINE))

import controller  # noqa: E402
import preflight  # noqa: E402
import awaiting  # noqa: E402
from test_endless import FINDING, OLD, PassCase  # noqa: E402

PROVEN = {**FINDING, "exploitation": {"outcome": "verified", "how": "proof"}}
FIXED = {**PROVEN, "fix": {"outcome": "proven", "diff": "d"}}
MODEL = ("--satori-sync", "--satori-profile", "scanner", "--fix-attempts", "1", "--satori-cli", "true")


class WaitingPass(PassCase):
    def setUp(self) -> None:
        super().setUp()
        self.candidates = {"o/1": (FINDING,)}
        self.model = True
        self.verdicts = True
        self.reviews: list[tuple[str, bool]] = []
        self.filed: list[tuple[str, int]] = []
        self.cloned: list[tuple[str, str]] = []

    def verify(self, static, *, args, lane, **_kwargs):
        self.verified.append(f"{static.repository} {lane}")
        finding = PROVEN
        if args.fix_attempts and self.model:
            finding = FIXED
        return controller.ResearchResult(
            repository=static.repository, revision=static.revision, report={"findings": [finding]},
            findings=(finding,), fix_proven=finding is FIXED,
        )

    def review(self, result, *, checkout, **_kwargs):
        self.reviews.append((result.repository, checkout.is_dir()))
        if not self.verdicts:
            return controller.ReviewedResult(result=result, failed=1)
        return controller.ReviewedResult(result=result, approved=result.findings)

    def synchronize(self, result, *, state, **_kwargs):
        state["synced"][controller.sync_key(result.repository, result.revision, result.findings)] = {
            "repository": result.repository, "confirmed_status": "TP",
        }
        self.filed.append((result.repository, sum(item.get("fix", {}).get("outcome") == "proven" for item in result.findings)))
        return True

    def clone(self, repository, *, revision, run_dir, **_kwargs):
        self.cloned.append((repository, revision))
        checkout = controller.checkout_directory(run_dir, repository)
        checkout.mkdir(parents=True)
        return checkout, None

    def pass_of(self, *options: str, repos: Path | None = None, environment: dict | None = None):
        status = lambda *_a: SimpleNamespace(status=preflight.OK if self.model else preflight.FAIL, detail="no login")
        with (mock.patch.dict("os.environ", environment or {}),
              mock.patch.object(controller.preflight, "check_claude", status)):
            return self.run_pass(
                *options, repos=repos or self.names("empty.txt"), review_repository=self.review,
                synchronize=self.synchronize, clone_repository=self.clone, satori_held_findings=lambda *_a: 0,
            )

    def ledger(self) -> waiting.Waiting:
        return awaiting.Waiting(self.out)


class ModelAbsentTests(WaitingPass):
    def test_a_proof_of_a_pass_without_a_model_is_finished_by_a_later_one(self) -> None:
        self.model = False
        self.pass_of(*MODEL, repos=self.names("a.txt", "o/1"), environment={"JSSPECTOR_NO_MODEL": "1"})
        self.assertEqual((self.reviews, self.filed), ([], []))
        entry = self.ledger().get("o/1")
        self.assertEqual((entry["revision"], entry["findings"], entry["fix_due"]), (OLD, 1, True))
        self.assertEqual(self.state()["processed"]["o/1"]["peer_review"], "waiting-for-model")
        self.assertEqual([told["waiting"] for told in self.told("awaiting_model")], [1])
        since = self.told("awaiting_model")[0]["since"]
        [kept] = self.told("proof.waits")
        self.assertEqual((kept["repository"], kept["reason"], kept["waiting"], kept["since"]), ("o/1", "off", 1, since))
        self.assertEqual(stat.S_IMODE((self.out / "waiting-proofs" / "index.json").stat().st_mode), 0o600)

        # The model is still away: nothing is asked, built or given up, and the day stays.
        self.events.clear()
        self.pass_of(*MODEL)
        self.assertEqual((self.verified, self.reviews, len(self.ledger())), (["o/1 no-ai"], [], 1))
        self.assertEqual(self.told("awaiting_model")[-1]["since"], since)
        self.assertEqual(self.ledger().get("o/1")["attempts"], 0, "the model's absence costs no try")

        self.assertEqual([told["reason"] for told in self.told("proof.waits")], ["unanswered"],
                         "said once, when the reason changed")
        self.model = True
        self.events.clear()
        self.pass_of(*MODEL)
        [resumed] = self.told("proof.resumed")
        self.assertEqual((resumed["repository"], resumed["waited_min"]), ("o/1", 0))
        self.assertIsInstance(resumed["waited_min"], int)
        # One verification for the fix that was never written; the proof itself is not sought again.
        self.assertEqual(len(self.verified), 2)
        self.assertRegex(self.verified[1], r"^o/1 no-ai-late\d+-review-retry0$")
        self.assertEqual((self.reviews, self.filed), ([("o/1", True)], [("o/1", 1)]))
        self.assertEqual(self.cloned, [], "the parked checkout was used")
        self.assertEqual(len(self.ledger()), 0)
        self.assertFalse((self.out / "waiting-proofs" / "o__1").exists())
        self.assertEqual(self.state()["processed"]["o/1"]["peer_review"], "approved")

    def test_a_review_that_got_no_answer_is_asked_again_without_a_second_fix(self) -> None:
        self.verdicts = False
        fail = self.review

        def lost(result, **kwargs):
            self.model = False                       # the login runs out under the review
            return fail(result, **kwargs)

        self.review = lost
        self.pass_of(*MODEL, repos=self.names("a.txt", "o/1"))
        self.assertEqual((len(self.reviews), self.filed, len(self.ledger())), (1, [], 1))
        self.assertFalse(self.ledger().get("o/1")["fix_due"], "its fix is proven")

        self.review, self.model, self.verdicts = fail, True, True
        self.pass_of(*MODEL, repos=self.names("b.txt", "o/1"))
        self.assertEqual(self.static, ["o/1"], "what waits is not scanned again")
        self.assertEqual(self.verified, ["o/1 no-ai"])
        self.assertEqual((self.filed, len(self.ledger())), ([("o/1", 1)], 0))

    def test_a_review_that_fails_while_the_model_answers_waits_longer(self) -> None:
        self.verdicts = False
        self.pass_of(*MODEL, repos=self.names("a.txt", "o/1"))
        entry = self.ledger().get("o/1")
        self.assertEqual(entry["attempts"], 1)
        self.assertEqual(self.ledger().due(), [])
        count = len(self.reviews)
        self.pass_of(*MODEL)
        self.assertEqual(len(self.reviews), count, "not before its time")

    def test_every_try_reviews_in_files_of_its_own(self) -> None:
        lanes: list[str] = []

        def review(result, *, lane, **_kwargs):
            lanes.append(lane)
            return controller.ReviewedResult(result=result, failed=1)

        self.review = review
        self.pass_of(*MODEL, repos=self.names("a.txt", "o/1"))
        self.ledger().note("o/1", not_before=0.0)
        time.sleep(0.01)
        self.pass_of(*MODEL)
        self.assertEqual(len(lanes), len(set(lanes)))
        self.assertGreaterEqual(len(lanes), 3)

    def test_a_proof_survives_a_pass_that_ends_under_the_review(self) -> None:
        def ended(result, **_kwargs):
            controller.SHUTDOWN.set()
            return controller.ReviewedResult(result=result, cancelled=True)

        kept = self.review
        self.review = ended
        self.pass_of(*MODEL, repos=self.names("a.txt", "o/1"))
        controller.SHUTDOWN.clear()
        self.assertEqual(len(self.ledger()), 1)
        self.review = kept
        self.pass_of(*MODEL)
        self.assertEqual((self.filed, len(self.ledger())), ([("o/1", 1)], 0))

    def test_what_satori_did_not_take_is_filed_by_the_same_pass(self) -> None:
        answers = [False]
        take = self.synchronize

        def refused_once(result, **kwargs):
            return answers.pop() if answers else take(result, **kwargs)

        self.synchronize = refused_once
        waits = self.root / "none"
        waits.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        waits.chmod(0o755)
        with mock.patch.object(controller, "FILING_RETRY_S", 0), mock.patch.object(controller, "AWAITING_CHECK_S", 0.05):
            thread = threading.Thread(target=self.pass_of, args=(*MODEL, "--repos-next", str(waits)),
                                      kwargs={"repos": self.names("a.txt", "o/1")})
            thread.start()
            self.wait_until(lambda: self.filed)
            (self.out / "halt").touch()
            thread.join(20)
        self.assertFalse(thread.is_alive())
        self.assertEqual((self.filed, self.state()["pending_sync"]), ([("o/1", 1)], {}))

    def test_a_proof_that_waited_thirty_days_is_given_up_and_said(self) -> None:
        self.model = False
        self.pass_of(*MODEL, repos=self.names("a.txt", "o/1"), environment={"JSSPECTOR_NO_MODEL": "1"})
        ledger = self.ledger()
        ledger.note("o/1", since=(datetime.now(UTC) - timedelta(days=31)).isoformat())
        self.events.clear()
        self.model = True
        self.pass_of(*MODEL)
        [expired] = self.told("proof.expired")
        self.assertEqual((expired["repository"], expired["reason"], expired["waited_min"] // (24 * 60)), ("o/1", "off", 31))
        self.assertEqual((len(self.ledger()), self.reviews, self.filed), (0, [], []))

    def test_what_an_earlier_version_recorded_as_done_is_found_again(self) -> None:
        run = self.out / "runs" / "20260101T000000Z" / "reports"
        run.mkdir(parents=True)
        (run / "o__1.no-ai.verified.json").write_text(json.dumps({"findings": [PROVEN]}), encoding="utf-8")
        (run / "o__1.js.no-ai.verified.json").write_text(json.dumps({"findings": []}), encoding="utf-8")
        yesterday = (datetime.now(UTC) - timedelta(days=1)).isoformat()
        self.out.joinpath("state.json").write_text(json.dumps({"synced": {}, "processed": {"o/1": {
            "revision": OLD, "verified": 1, "peer_review": "disabled", "processed_at": yesterday,
        }}}), encoding="utf-8")
        self.pass_of(*MODEL)
        self.assertEqual(self.cloned, [("o/1", OLD)])
        self.assertEqual((self.filed, len(self.ledger())), ([("o/1", 1)], 0))
        self.assertEqual(self.told("awaiting_model")[0]["since"], yesterday)
        self.pass_of(*MODEL)
        self.assertEqual(len(self.filed), 1, "once")


class ExactlyOnceTests(WaitingPass):
    def test_what_waits_keeps_its_images(self) -> None:
        removed: list[str] = []
        self.model = False
        with mock.patch.object(controller, "remove_repository_cache_images", removed.append):
            self.pass_of(*MODEL, repos=self.names("a.txt", "o/1"), environment={"JSSPECTOR_NO_MODEL": "1"})
            self.assertEqual(removed, [])
            self.model = True
            self.pass_of(*MODEL)
        self.assertEqual(removed, ["o/1"])

    def test_a_fix_that_the_model_did_not_give_is_still_due_when_the_review_gets_no_answer(self) -> None:
        self.model = False
        self.pass_of(*MODEL, repos=self.names("a.txt", "o/1"), environment={"JSSPECTOR_NO_MODEL": "1"})
        self.model = True
        verify = self.verify

        def unfixed(static, *, args, **kwargs):
            return verify(static, args=SimpleNamespace(fix_attempts=0), **kwargs)

        def killed(result, **_kwargs):
            controller.SHUTDOWN.set()
            return controller.ReviewedResult(result=result, cancelled=True)

        self.verify, kept, self.review = unfixed, self.review, killed
        self.pass_of(*MODEL)
        controller.SHUTDOWN.clear()
        self.assertTrue(self.ledger().get("o/1")["fix_due"])
        self.verify, self.review = verify, kept
        self.pass_of(*MODEL)
        self.assertEqual(self.filed, [("o/1", 1)], "filed with its fix")

    def test_a_pass_killed_between_the_queue_and_the_ledger_files_once(self) -> None:
        take = self.synchronize
        self.synchronize = lambda *_a, **_k: False
        with mock.patch.object(awaiting.Waiting, "settle", lambda *_a: False):
            self.pass_of(*MODEL, repos=self.names("a.txt", "o/1"))
        self.assertEqual((len(self.ledger()), len(self.state()["pending_sync"])), (1, 1))
        self.synchronize, reviews = take, len(self.reviews)
        self.pass_of(*MODEL)
        self.assertEqual((len(self.reviews), self.filed, len(self.ledger())), (reviews, [("o/1", 1)], 0))

    def test_a_slow_filing_from_the_pass_before_keeps_nobody_from_work(self) -> None:
        take = self.synchronize
        self.synchronize = lambda *_a, **_k: False
        self.pass_of(*MODEL, repos=self.names("a.txt", "o/1"))
        self.assertEqual((len(self.state()["pending_sync"]), self.filed), (1, []))
        go = threading.Event()

        def slow(result, **kwargs):
            if result.repository == "o/1":
                self.assertTrue(go.wait(60))
            return take(result, **kwargs)

        self.synchronize = slow
        self.candidates["o/2"] = self.candidates["o/1"]
        thread = threading.Thread(target=self.pass_of, args=MODEL, kwargs={"repos": self.names("b.txt", "o/2")})
        thread.start()
        self.wait_until(lambda: ("o/2", 1) in self.filed)
        self.assertNotIn(("o/1", 1), self.filed)
        go.set()
        thread.join(30)
        self.assertFalse(thread.is_alive())
        self.assertEqual((sorted(self.filed), self.state()["pending_sync"]), ([("o/1", 1), ("o/2", 1)], {}))

    def test_what_is_judged_meant_when_it_is_taken_up_again_is_taken_up_once(self) -> None:
        run = self.out / "runs" / "20260101T000000Z" / "reports"
        run.mkdir(parents=True)
        (run / "o__1.no-ai.verified.json").write_text(json.dumps({"findings": [PROVEN]}), encoding="utf-8")
        self.out.joinpath("state.json").write_text(json.dumps({"synced": {}, "processed": {"o/1": {
            "revision": OLD, "verified": 1, "peer_review": "disabled"}}}), encoding="utf-8")
        with mock.patch.object(controller, "sort_by_design", lambda *_a: ((), [], {})):
            self.pass_of(*MODEL)
            self.pass_of(*MODEL)
        self.assertEqual((self.cloned, self.reviews, len(self.ledger())), ([("o/1", OLD)], [], 0))
        self.assertEqual(self.state()["processed"]["o/1"]["status"], "by-design")

    def test_a_reviewed_result_in_the_filing_queue_is_not_reviewed_again(self) -> None:
        run = self.out / "runs" / "20260101T000000Z" / "reports"
        run.mkdir(parents=True)
        (run / "o__1.no-ai.verified.json").write_text(json.dumps({"findings": [PROVEN]}), encoding="utf-8")
        state = {"synced": {}, "processed": {"o/1": {"revision": OLD, "verified": 1, "peer_review": "disabled"}},
                 "pending_sync": {"k": {"repository": "o/1"}}}
        self.assertEqual(awaiting.recoverable(self.out, state), [])


class LedgerTests(unittest.TestCase):
    def test_what_waited_in_the_folder_of_an_earlier_version_is_taken_over(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            old = Path(temporary) / "awaiting-model"
            (old / "o__1").mkdir(parents=True)
            (old / "o__1" / "report.json").write_text('{"findings": []}', encoding="utf-8")
            (old / "index.json").write_text(json.dumps({"o/1": {"since": "2026-01-01T00:00:00+00:00"}}))
            ledger = awaiting.Waiting(Path(temporary))
            self.assertEqual((ledger.report("o/1"), len(ledger), old.exists()), ({"findings": []}, 1, False))
            self.assertTrue((Path(temporary) / "waiting-proofs" / "index.json").is_file())

    def test_a_proof_is_kept_thirty_days(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            ledger = awaiting.Waiting(Path(temporary))
            ago = lambda days: (datetime.now(UTC) - timedelta(days=days)).isoformat()
            ledger.keep("o/old", report={}, since=ago(31))
            ledger.keep("o/new", report={}, since=ago(29))
            self.assertEqual(ledger.expired(), ["o/old"])
            self.assertEqual(ledger.waited_min("o/new") // (24 * 60), 29)
            self.assertEqual((ledger.because("o/new", "login"), ledger.because("o/new", "login"),
                              ledger.because("o/new", "limit"), ledger.because("o/gone", "off")),
                             (True, False, True, False))

    def test_what_is_written_down_again_keeps_its_day(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            ledger = awaiting.Waiting(Path(temporary))
            ledger.keep("o/1", report={}, since="2026-01-01T00:00:00+00:00")
            ledger.keep("o/1", report={})
            self.assertEqual(awaiting.Waiting(Path(temporary)).get("o/1")["since"], "2026-01-01T00:00:00+00:00")

    def test_an_unreadable_ledger_is_set_aside(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary) / "waiting-proofs"
            folder.mkdir()
            (folder / "index.json").write_text("{", encoding="utf-8")
            ledger = awaiting.Waiting(Path(temporary))
            self.assertTrue(ledger.error)
            self.assertEqual(len(ledger), 0)
            self.assertEqual([path.read_text() for path in folder.glob("index.unreadable-*.json")], ["{"])


if __name__ == "__main__":
    unittest.main()
