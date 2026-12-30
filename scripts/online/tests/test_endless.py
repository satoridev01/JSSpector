"""A pass without an end (`--repos-next`) and what a campaign of weeks needs: a repository that is named
again, the model's limit, who gets the model, and a disk that runs full. Everything outside the
controller is a fake: no network, no Docker, no model."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import threading
import time
import unittest
from argparse import Namespace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


ONLINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ONLINE))

import claude_limits  # noqa: E402
import controller  # noqa: E402
import resources  # noqa: E402

REFERENCE_HOST = resources.Host(
    platform="linux", cpu_model="reference 10-core", logical_cpus=10, capacity_cpus=8.7, busy_cpus=1.0,
    mem_total_gib=16.0, mem_available_gib=15.0, docker="native", docker_cpus=10, disk_free_gib=600.0,
)
OLD, NEW = "a" * 40, "b" * 40
FINDING = {"fingerprint": "f1", "class": "ssrf", "file": "a.js", "function": "get", "severity": "high",
           "sink": {"line": 4}, "entry": {"path": "/x"}, "source": {"kind": "http"}}


class PassCase(unittest.TestCase):
    """A whole pass of the controller with fakes around it."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.out = self.root / "out"
        self.static: list[str] = []
        self.verified: list[str] = []
        self.events: list[tuple[str, dict]] = []
        self.newest: dict[str, str] = {}
        self.asked: list[str] = []
        self.candidates: dict[str, tuple[dict, ...]] = {}
        self.free = 500.0
        self.pvr: dict[str, bool] = {}
        self.forks: dict[str, int] = {}
        controller.SHUTDOWN.clear()
        self.addCleanup(controller.SHUTDOWN.clear)
        gate = mock.patch.object(controller, "CLAUDE_USAGE_GATE", claude_limits.UsageGate(
            resources.ModelPause("jsspector", self.root / "shared")))
        gate.start()
        self.addCleanup(gate.stop)
        probe = mock.patch.object(resources, "probe_host", return_value=REFERENCE_HOST)
        probe.start()
        self.addCleanup(probe.stop)

    def names(self, name: str, *repositories: str) -> Path:
        path = self.root / name
        path.write_text("".join(f"{item}\n" for item in repositories), encoding="utf-8")
        return path

    def command(self, *lists: object) -> str:
        """A program for --repos-next: each call names the next of `lists`, then no more come."""
        program = self.root / "next"
        steps = "".join(f"{n}) echo '{path}';;\n" for n, path in enumerate(lists))
        program.write_text(
            f"#!/bin/sh\nn=$(cat '{self.root}/n' 2>/dev/null || echo 0)\necho $((n + 1)) > '{self.root}/n'\n"
            f"case $n in\n{steps}*) exit 3;;\nesac\n",
            encoding="utf-8",
        )
        program.chmod(0o755)
        return str(program)

    def scan(self, candidate, **kwargs):
        if controller.SHUTDOWN.is_set():            # as the scan itself does
            return controller.StaticResult(repository=candidate.repo, cancelled=True)
        self.static.append(candidate.repo)
        checkout = None
        if self.candidates.get(candidate.repo):
            checkout = controller.checkout_directory(kwargs["run_dir"], candidate.repo)
            checkout.mkdir(parents=True, exist_ok=True)
        return controller.StaticResult(
            repository=candidate.repo, revision=self.newest.get(candidate.repo, OLD), checkout=checkout,
            candidates=self.candidates.get(candidate.repo, ()),
        )

    def verify(self, static, **_kwargs):
        self.verified.append(static.repository)
        return controller.ResearchResult(
            repository=static.repository, revision=static.revision, report={"findings": []}, driven="not-reproduced"
        )

    def run_pass(self, *options: str, repos: Path | None = None, **patches):
        def ask(name, timeout_s=30.0):
            self.asked.append(name)
            return self.newest.get(name, OLD)

        pool = mock.Mock()
        pool.recommended_parallelism = 2
        pool.repository.side_effect = lambda name: {"size": 1, "forks_count": self.forks.get(name, 0)}
        pool.has_pvr.side_effect = lambda name: self.pvr.get(name, True)
        cleanup = {"containers": (), "networks": (), "images": (), "failures": []}
        fakes = {
            "static_repository": self.scan,
            "verify_repository": self.verify,
            "claude_rank": mock.Mock(side_effect=lambda static, **_kw: static.candidates),
            "discover_candidates": mock.Mock(side_effect=AssertionError("no search in these tests")),
            "github_pool": mock.Mock(return_value=pool),
            "free_disk_gb": lambda _path: self.free,
            "capture_docker_inventory": mock.Mock(return_value=controller.DockerInventory(frozenset())),
            "cleanup_online_docker_storage": mock.Mock(return_value={"images": 0, "failures": []}),
            "cleanup_owned_docker_resources": mock.Mock(return_value=cleanup),
            "environment_preflight": mock.Mock(return_value=SimpleNamespace(ready=True)),
            "emit_event": lambda kind, **fields: self.events.append((kind, fields)),
        } | patches
        self.ranked = fakes["claude_rank"]
        arguments = ["--scanner", controller.__file__, "--out", str(self.out), "--pvr", "on", *options]
        if repos is not None:
            arguments += ["--repos-file", str(repos)]
        with contextlib.ExitStack() as stack:
            for name, fake in fakes.items():
                stack.enter_context(mock.patch.object(controller, name, fake))
            stack.enter_context(mock.patch.object(resources, "newest_commit", ask))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            return controller.main(arguments)

    def wait_until(self, holds, seconds: float = 20.0) -> None:
        deadline = time.monotonic() + seconds
        while not holds():
            self.assertLess(time.monotonic(), deadline, "it never came to that")
            time.sleep(0.02)

    def told(self, kind: str) -> list[dict]:
        return [fields for name, fields in self.events if name == kind]

    def state(self) -> dict:
        return json.loads((self.out / "state.json").read_text(encoding="utf-8"))


class EndlessTests(PassCase):
    # ------------------------------------------------------------------ lists

    def test_the_next_list_follows_without_an_end_between_them(self) -> None:
        second = self.names("second.txt", "o/3", "o/4")
        release = threading.Event()

        def scan(candidate, **kwargs):
            if candidate.repo == "o/2":
                # The last of the first list is in work until one of the second has started.
                self.assertTrue(release.wait(20), "the pass drained before it asked for the next list")
            if candidate.repo == "o/3":
                release.set()
            return self.scan(candidate, **kwargs)

        code = self.run_pass("--repos-next", self.command(second), repos=self.names("first.txt", "o/1", "o/2"),
                             static_repository=scan)
        self.assertEqual((code, sorted(self.static)), (0, ["o/1", "o/2", "o/3", "o/4"]))
        self.assertEqual([told["named"] for told in self.told("list_taken")], [2, 2])
        self.assertFalse((self.out / "open-list.txt").exists())

    def test_the_halt_file_ends_a_pass_that_waits(self) -> None:
        program = self.root / "none"
        program.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        program.chmod(0o755)
        thread = threading.Thread(target=self.run_pass, args=("--repos-next", str(program)))
        thread.start()
        self.wait_until(lambda: self.told("run_started"))
        time.sleep(0.5)
        self.assertTrue(thread.is_alive(), "without a list the pass waits")
        (self.out / "halt").touch()
        thread.join(20)
        self.assertFalse(thread.is_alive())

    def test_what_a_pass_did_not_finish_is_left_to_the_next(self) -> None:
        def scan(candidate, **kwargs):
            if candidate.repo == "o/2":
                controller.SHUTDOWN.set()
                raise RuntimeError("ended")
            return self.scan(candidate, **kwargs)

        self.run_pass("--repos-next", self.command(), "--static-parallel", "1", static_repository=scan,
                      repos=self.names("list.txt", "o/1", "o/2", "o/3"))
        controller.SHUTDOWN.clear()
        self.assertIn("o/3", (self.out / "open-list.txt").read_text(encoding="utf-8"))
        self.static.clear()
        self.events.clear()
        # The loop that starts the passes always has a list of its own: the names left over come first.
        self.run_pass("--repos-next", self.command(), "--static-parallel", "1", repos=self.names("new.txt", "o/4"))
        self.assertEqual(self.static, ["o/2", "o/3", "o/4"], "what was finished has the same commit")
        self.assertEqual([(told["repository"], told["stage"], told["reason"]) for told in self.told("repository_passed_over")],
                         [("o/1", "discovery", "same-commit")])
        self.assertFalse((self.out / "open-list.txt").exists())

    def test_a_name_left_over_and_named_again_is_in_work_once(self) -> None:
        self.out.mkdir()
        (self.out / "open-list.txt").write_text("o/1\no/2\n")
        running: list[str] = []
        together: list[int] = []

        def scan(candidate, **kwargs):
            running.append(candidate.repo)
            self.wait_until(lambda: len(self.told("list_taken")) == 2)
            time.sleep(0.2)                 # the second list is handed over meanwhile
            together.append(running.count(candidate.repo))
            try:
                return self.scan(candidate, **kwargs)
            finally:
                running.remove(candidate.repo)

        self.run_pass("--repos-next", self.command(), "--static-parallel", "4",
                      repos=self.names("list.txt", "o/1", "o/2", "o/3"), static_repository=scan)
        self.assertEqual(sorted(self.static), ["o/1", "o/2", "o/3"])
        self.assertEqual(max(together), 1, "two jobs of one repository share its checkout")

    def test_a_pass_that_is_ended_keeps_the_names_of_its_last_list(self) -> None:
        self.candidates = {}

        def scan(candidate, **kwargs):
            if candidate.repo == "o/2":
                self.wait_until(lambda: "o/3" in self.scheduled())      # every name was handed out
                controller.SHUTDOWN.set()
                raise RuntimeError("ended")
            return self.scan(candidate, **kwargs)

        self.run_pass("--repos-next", self.command(), "--static-parallel", "1",
                      repos=self.names("list.txt", "o/1", "o/2", "o/3"), static_repository=scan)
        self.assertEqual(sorted(self.state()["processed"]), ["o/1"])
        self.assertLessEqual({"o/2", "o/3"}, set((self.out / "open-list.txt").read_text().split()))

    def scheduled(self) -> set[str]:
        return {event["repository"] for event in self.told("static_queued")}

    def test_a_repository_named_again_is_done_again_only_at_another_commit(self) -> None:
        self.pvr["o/closed"] = False
        listed = self.names("list.txt", "o/same", "o/moved", "o/closed")
        self.run_pass(repos=listed)
        self.assertEqual((sorted(self.static), self.asked), (["o/moved", "o/same"], []))
        self.assertEqual(self.state()["processed"]["o/closed"]["status"], "pvr-filtered")
        self.static.clear()
        self.newest["o/moved"] = NEW
        self.pvr["o/closed"] = True
        self.run_pass(repos=listed)
        self.assertEqual(sorted(self.static), ["o/closed", "o/moved"], "its owner takes private reports now")
        self.assertEqual(sorted(set(self.asked)), ["o/moved", "o/same"])

    def test_an_answer_that_closes_a_name_is_written_at_once(self) -> None:
        self.pvr["o/closed"] = False
        seen = []

        def scan(candidate, **kwargs):
            seen.append(self.state()["processed"].get("o/closed") if (self.out / "state.json").exists() else None)
            return self.scan(candidate, **kwargs)

        names = ["o/closed"] + [f"o/{number}" for number in range(64)]
        self.run_pass("--static-parallel", "1", repos=self.names("list.txt", *names), static_repository=scan)
        self.assertIsNotNone(seen[-1], "the pass had not ended when it was written")
        self.assertNotIn("\n ", (self.out / "state.json").read_text(encoding="utf-8"), "no indentation")

    def test_a_new_version_of_the_engine_is_used_from_the_next_repository_on(self) -> None:
        versions = []
        for name in ("one", "two"):
            program = self.root / name
            program.write_text("#!/bin/sh\necho jsspector 1.0\n", encoding="utf-8")
            program.chmod(0o755)
            versions.append(program.resolve())
        link = self.root / "current"
        link.symlink_to(versions[0])
        self.candidates = {"o/1": (FINDING,), "o/2": (FINDING,)}
        used = []

        def scan(candidate, **kwargs):
            used.append((candidate.repo, "scan", kwargs["scanner"].name))
            if candidate.repo == "o/1":             # the new version comes while the first is in work
                link.unlink()
                link.symlink_to(versions[1])
            return self.scan(candidate, **kwargs)

        def verify(static, **kwargs):
            used.append((static.repository, "attack", kwargs["scanner"].name))
            return self.verify(static, **kwargs)

        with mock.patch.dict(controller.os.environ, {"SPECTOR_ENGINE": str(link)}):
            self.run_pass("--static-parallel", "1", "--max-checkouts", "1", "--parallel-ai", "1", "--parallel-no-ai", "1",
                          "--scanner", str(link), repos=self.names("list.txt", "o/1", "o/2"),
                          static_repository=scan, verify_repository=verify,
                          claude_rank=mock.Mock(return_value=None))
        self.assertEqual(used[:2], [("o/1", "scan", "one"), ("o/1", "attack", "one")])
        self.assertEqual({(name, version) for name, _what, version in used}, {("o/1", "one"), ("o/2", "two")})
        self.assertEqual(len(self.told("engine_changed")), 1)
        with mock.patch.dict(controller.os.environ, {"SPECTOR_ENGINE": str(self.root / "gone")}):
            self.assertEqual(controller.linked_program(versions[0]), versions[0])

    # ------------------------------------------------------------------ findings that are known

    def test_a_known_finding_is_left_out_and_a_new_one_is_attacked(self) -> None:
        known = resources.KnownFindings(self.out / "known-findings.json")
        self.out.mkdir()
        known.add("o/filed", "f1", "filed")
        known.add("o/both", "f1", "refuted")
        other = FINDING | {"fingerprint": "f2", "file": "b.js"}
        self.candidates = {"o/filed": (FINDING,), "o/both": (FINDING, other)}
        attacked = {}

        def verify(static, **kwargs):
            attacked[static.repository] = [item["fingerprint"] for item in kwargs["candidates"]]
            return self.verify(static, **kwargs)

        # One checkout at a time: a repository that is left out gives its place back.
        listed = self.names("list.txt", "o/filed", "o/both")
        self.run_pass("--max-checkouts", "1", repos=listed, verify_repository=verify)
        self.assertEqual(attacked, {"o/both": ["f2"]})
        reasons = [(told.get("stage"), told.get("reason")) for told in self.told("static_finished") if "reason" in told]
        self.assertEqual(reasons, [("static", "known-findings")])
        attacked.clear()
        self.newest = {"o/filed": NEW, "o/both": NEW}
        self.run_pass("--analyze-reported", repos=listed, verify_repository=verify)
        self.assertEqual(sorted(attacked), ["o/both", "o/filed"])

    def test_only_a_refuting_review_closes_a_finding(self) -> None:
        for decision, counted, kept in (("inconclusive", "inconclusive", {}),
                                        ("delete_false_positive", "false_positive", {"o/app|f1": "refuted"})):
            with self.subTest(decision=decision):
                self.candidates = {"o/app": (FINDING,)}

                def verify(static, **_kwargs):
                    return controller.ResearchResult(repository=static.repository, revision=static.revision, findings=(FINDING,), report={"findings": [FINDING]})

                def review(result, **_kwargs):
                    run = controller.peer_review.PeerReviewRun(
                        bundle=SimpleNamespace(fingerprint="f1"), elapsed_s=1.0, returncode=0,
                        verdict=SimpleNamespace(decision=decision),
                    )
                    return controller.ReviewedResult(result=result, runs=(run,), **{counted: 1})

                self.newest = {"o/app": "%040x" % len(decision)}
                self.run_pass("--peer-review", repos=self.names("list.txt", "o/app"), verify_repository=verify,
                              review_repository=review)
                known = self.out / "known-findings.json"
                self.assertEqual(json.loads(known.read_text()) if known.exists() else {}, kept)

    # ------------------------------------------------------------------ the model

    def test_the_planner_is_asked_for_the_second_try_and_not_before_the_first(self) -> None:
        # Two repositories, one after the other: each lane has one of them.
        self.candidates = {"o/app": (FINDING,), "o/two": (FINDING,)}
        lanes = []

        def verify(static, **kwargs):
            lanes.append(kwargs["lane"])
            return self.verify(static, **kwargs)

        options = ("--parallel-ai", "1", "--parallel-no-ai", "1", "--max-checkouts", "1", "--verify-timeout", "100",
                   "--verify-extended-timeout", "400")
        self.run_pass(*options, repos=self.names("list.txt", "o/app", "o/two"), verify_repository=verify)
        self.assertEqual([call.kwargs.get("phase") for call in self.ranked.call_args_list], ["rescue"] * 2)
        self.assertEqual(self.verified, ["o/app"] * 2 + ["o/two"] * 2)
        self.assertEqual(sorted(lanes), ["ai", "no-ai", "rescue", "rescue"])

        def skipped(static, **_kwargs):
            return controller.ResearchResult(repository=static.repository, revision=static.revision,
                                             report={"findings": []}, driven="skipped")

        self.newest["o/app"] = NEW
        self.run_pass(*options, repos=self.names("list.txt", "o/app"), verify_repository=skipped)
        self.ranked.assert_not_called()

    def test_the_model_is_asked_only_about_the_classes_that_it_helps(self) -> None:
        file = FINDING | {"class": "path-traversal", "fingerprint": "f2"}
        self.candidates = {"o/both": (file, FINDING), "o/file": (file,)}

        def verify(static, **_kwargs):
            return controller.ResearchResult(repository=static.repository, revision=static.revision, report={"findings": []},
                                             driven="not-reproduced", positive_evidence=True)

        self.run_pass("--parallel-ai", "1", "--parallel-no-ai", "1", "--verify-timeout", "100", "--verify-extended-timeout", "400",
                      repos=self.names("list.txt", *self.candidates), verify_repository=verify)
        asked = [(call.args[0].repository, [item["class"] for item in call.args[0].candidates]) for call in self.ranked.call_args_list]
        self.assertEqual(asked, [("o/both", ["ssrf"])])

    def test_the_code_of_a_repository_with_forks_is_read_for_its_second_try(self) -> None:
        self.candidates = {name: (FINDING,) for name in ("o/deep", "o/far", "o/other")}
        self.forks = {"o/deep": 2, "o/far": 2, "o/other": 1}

        def verify(static, **_kwargs):
            return controller.ResearchResult(repository=static.repository, revision=static.revision, report={"findings": []},
                                             driven="not-reproduced", positive_evidence=static.repository != "o/far")

        self.run_pass("--deep-forks", "2", "--parallel-ai", "1", "--parallel-no-ai", "1", "--verify-timeout", "100",
                      "--verify-extended-timeout", "400", repos=self.names("list.txt", *self.candidates), verify_repository=verify)
        asked = [(call.args[0].repository, call.kwargs["phase"], call.kwargs["reads"]) for call in self.ranked.call_args_list]
        self.assertEqual(sorted(asked), [("o/deep", "rescue", True), ("o/far", "rescue", False), ("o/other", "rescue", False)])

    def test_who_waits_for_the_model_has_no_place_meanwhile(self) -> None:
        # Two lanes with one place each, and three that came close: their second try is the model's.
        near = ("o/1", "o/2", "o/3")
        self.candidates = {name: (FINDING,) for name in (*near, "o/4", "o/5")}
        order = []

        def verify(static, **kwargs):
            order.append((static.repository, kwargs["lane"] == "rescue", bool(controller.CLAUDE_USAGE_GATE.reason())))
            close = static.repository in near
            return controller.ResearchResult(repository=static.repository, revision=static.revision, report={"findings": []},
                                             driven="not-reproduced" if close else "skipped", positive_evidence=close)

        for queue in ((), ("--scan-ahead", "20")):
            with self.subTest(queue=queue):
                order.clear()
                self.newest = {name: "%040x" % (len(queue) + 5) for name in self.candidates}
                controller.CLAUDE_USAGE_GATE.shared.set(time.time() + 3, "limit")
                with mock.patch.object(controller, "MODEL_WAITERS", 2):
                    self.run_pass("--parallel-ai", "1", "--parallel-no-ai", "1", "--verify-timeout", "100",
                                  "--verify-extended-timeout", "400", *queue,
                                  repos=self.names("list.txt", *self.candidates), verify_repository=verify)
                first = [(name, away) for name, again, away in order if not again]
                self.assertEqual(sorted(name for name, _ in first), sorted(self.candidates))
                self.assertTrue(all(away for _, away in first), "all of them had their turn while the model was away")
                again = [(name, away) for name, again, away in order if again]
                self.assertEqual(len(again), 2, "as many wait as may")
                self.assertTrue(all(name in near and not away for name, away in again), order)

    def test_a_pass_that_ends_while_the_model_is_away_leaves_the_second_try_to_the_next(self) -> None:
        self.candidates = {"o/near": (FINDING,)}
        lanes = []

        def verify(static, **kwargs):
            lanes.append(kwargs["lane"])
            return controller.ResearchResult(repository=static.repository, revision=static.revision, report={"findings": []},
                                             driven="not-reproduced", positive_evidence=True)

        options = ("--scan-ahead", "20", "--verify-timeout", "100", "--verify-extended-timeout", "400")
        controller.CLAUDE_USAGE_GATE.shared.set(time.time() + 600, "limit")
        thread = threading.Thread(target=lambda: self.run_pass(*options, repos=self.names("list.txt", "o/near"), verify_repository=verify))
        thread.start()
        self.wait_until(lambda: lanes == ["no-ai"])
        time.sleep(0.3)
        controller.SHUTDOWN.set()
        thread.join(30)
        controller.SHUTDOWN.clear()
        self.assertFalse(thread.is_alive())
        self.assertNotIn("o/near", self.state()["processed"], "no result yet")
        (self.root / "shared" / "model-pause.json").unlink()        # the time of the limit is over
        self.run_pass(*options, repos=self.names("none.txt"), verify_repository=verify)
        self.assertEqual(lanes, ["no-ai", "no-ai", "rescue"])

    def test_the_time_of_a_trouble_is_over_when_somebody_asks(self) -> None:
        # Nobody but a repository that needs the model is there to ask the question that ends the trouble.
        self.candidates = {"o/lib": (FINDING | {"class": "prototype-pollution", "source": {"kind": "dynamic-key"}},)}
        gate, asked = controller.CLAUDE_USAGE_GATE, []

        def answers() -> str:
            asked.append(time.time())
            return ""

        with mock.patch.object(controller, "tiny_question", lambda _model: answers), \
                mock.patch.object(claude_limits, "MODEL_TROUBLE_PAUSE_S", 0.5):
            gate.pause("API Error: Connection error.")
            thread = threading.Thread(target=lambda: self.run_pass(
                "--scan-ahead", "20", "--parallel-ai", "1", repos=self.names("list.txt", "o/lib")))
            thread.start()
            thread.join(30)
        alive = thread.is_alive()
        controller.SHUTDOWN.set()
        thread.join(30)
        controller.SHUTDOWN.clear()
        self.assertEqual((alive, len(asked), self.verified[:1]), (False, 1, ["o/lib"]))

    def test_who_needs_a_plan_waits_for_it_however_many_others_do(self) -> None:
        near = {f"o/near{n}": (FINDING,) for n in range(3)}
        library = {f"o/lib{n}": (FINDING | {"class": "prototype-pollution", "source": {"kind": "dynamic-key"}},) for n in range(3)}
        self.candidates = near | library
        order = []

        def verify(static, **kwargs):
            order.append((static.repository, kwargs["lane"]))
            return controller.ResearchResult(repository=static.repository, revision=static.revision, report={"findings": []},
                                             driven="not-reproduced", positive_evidence=static.repository in near)

        def plan(static, **kwargs):
            time.sleep(0.2)
            order.append((static.repository, f"plan {kwargs.get('phase', 'first')}"))
            return static.candidates

        controller.CLAUDE_USAGE_GATE.shared.set(time.time() + 1.5, "limit")
        with mock.patch.object(controller, "MODEL_WAITERS", 1):
            self.run_pass("--scan-ahead", "20", "--parallel-ai", "1", "--parallel-no-ai", "2", "--verify-timeout", "100",
                          "--verify-extended-timeout", "400", repos=self.names("list.txt", *self.candidates), verify_repository=verify,
                          claude_rank=mock.Mock(side_effect=plan))
        for name in library:
            self.assertLess(order.index((name, "plan first")), order.index((name, "ai")), order)

    def test_another_program_is_asked_while_claude_is_away(self) -> None:
        self.candidates = {"o/near": (FINDING,)}
        controller.CLAUDE_USAGE_GATE.shared.set(time.time() + 600, "limit")

        def verify(static, **_kwargs):
            return controller.ResearchResult(repository=static.repository, revision=static.revision, report={"findings": []},
                                             driven="not-reproduced", positive_evidence=True)

        with mock.patch.object(controller.shutil, "which", lambda name, *_a, **_k: f"/bin/{name}"):
            thread = threading.Thread(target=lambda: self.run_pass(
                "--ai-provider", "codex", "--verify-timeout", "100", "--verify-extended-timeout", "400",
                repos=self.names("list.txt", "o/near"), verify_repository=verify))
            thread.start()
            thread.join(30)
        alive = thread.is_alive()
        controller.SHUTDOWN.set()
        thread.join(30)
        controller.SHUTDOWN.clear()
        self.assertEqual((alive, self.ranked.call_count), (False, 1))

    def test_a_review_waits_for_the_limit_and_spends_nothing(self) -> None:
        bundle = SimpleNamespace(repository="o/app", events=self.root / "events", stderr=self.root / "stderr")
        verdict = object()
        calls = []

        def review(given, _config, cancel_event):
            calls.append(time.monotonic())
            self.assertFalse(given.events.exists(), "each try writes new files")
            if len(calls) == 1:
                given.events.write_text(json.dumps({"is_error": True, "api_error_status": 402, "result": "no"}))
                given.stderr.write_text("")
                return controller.peer_review.PeerReviewRun(bundle=given, elapsed_s=1.0, returncode=1, error="exit-1")
            held.append(json.loads((self.root / "shared" / "model-pause.json").read_text()))
            return controller.peer_review.PeerReviewRun(bundle=given, elapsed_s=1.0, returncode=0, verdict=verdict)

        held: list[dict] = []
        with mock.patch.object(controller.peer_review, "run_peer_review", side_effect=review), \
                mock.patch.object(claude_limits, "MODEL_TROUBLE_PAUSE_S", 0.6), \
                mock.patch.object(controller, "emit_event"), contextlib.redirect_stdout(io.StringIO()):
            done = controller.run_review(bundle, None)
        self.assertIs(done.verdict, verdict)
        self.assertEqual(len(calls), 2)
        self.assertEqual((held[0]["by"], held[0]["reason"]), ("jsspector", "budget"))
        self.assertFalse((self.root / "shared" / "model-pause.json").exists(), "the answer ends the trouble for all")

    def test_a_fix_that_the_limit_prevented_is_written_when_the_model_is_back(self) -> None:
        bare = FINDING | {"fix": {"outcome": "unproven"}}
        fixed = FINDING | {"fix": {"outcome": "proven"}}
        asked = []

        def again(findings):
            def retry(finding, feedback, attempt):
                asked.append((finding["fingerprint"], feedback, attempt))
                self.assertIsNone(controller.CLAUDE_USAGE_GATE.until(), "not before the model is back")
                return controller.ResearchResult(repository="o/app", report={"new": True}, findings=findings)
            return retry

        report = {"old": True}
        self.assertEqual(controller.with_late_fix(bare, report, again((fixed,))), (bare, report), "the model was there")
        for findings, expected in (((fixed,), (fixed, {"new": True})), ((bare,), (bare, report)), ((), (bare, report))):
            controller.CLAUDE_USAGE_GATE.shared.set(time.time() + 2, "limit")
            self.assertEqual(controller.with_late_fix(bare, report, again(findings)), expected)
        controller.CLAUDE_USAGE_GATE.shared.set(time.time() + 5, "limit")
        self.assertEqual(controller.with_late_fix(fixed, report, again((bare,))), (fixed, report))
        self.assertEqual(asked, [("f1", "", 0)] * 3)

        class Asked(Exception):
            pass

        arguments = Namespace(claude_cli="claude", peer_review_model="m", peer_review_reasoning="low", peer_review_timeout=1)
        proven = controller.ResearchResult(repository="o/app", revision=OLD, report=report, findings=(bare,))
        with mock.patch.object(controller, "with_late_fix", side_effect=Asked), self.assertRaises(Asked):
            controller.review_repository(proven, checkout=self.root, args=arguments, run_dir=self.root, lane="ai", state={},
                                         state_path=self.root / "state.json", state_lock=threading.Lock())

    def test_what_a_verdict_says_about_rate_limits_is_no_limit(self) -> None:
        bundle = SimpleNamespace(events=self.root / "events", stderr=self.root / "stderr")
        bundle.stderr.write_text("")
        bundle.events.write_text(json.dumps({"is_error": False, "result": "the login has no rate limit"}))
        for returncode in (0, 65):
            review = controller.peer_review.PeerReviewRun(
                bundle=bundle, elapsed_s=1.0, returncode=returncode, error="peer-review-invalid-verdict: x")
            self.assertEqual(controller.review_limit(review), "")
        bundle.stderr.write_text("You've hit your session limit")
        self.assertIn("session limit", controller.review_limit(review), "the CLI failed and says why")
        done = controller.peer_review.PeerReviewRun(bundle=bundle, elapsed_s=1.0, returncode=0, error="no verdict")
        self.assertEqual(controller.review_limit(done), "", "the CLI answered")
        bundle.stderr.write_text("")
        bundle.events.write_text(json.dumps({"is_error": True, "result": "You've hit your session limit"}))
        self.assertIn("session limit", controller.review_limit(review))

    def test_a_limit_that_another_scanner_met_holds_here(self) -> None:
        resources.ModelPause("codeql", self.root / "shared").set(time.time() + 900, "usage limit")
        until = controller.CLAUDE_USAGE_GATE.until()
        self.assertTrue(timedelta(minutes=14) < until - datetime.now().astimezone() < timedelta(minutes=16))
        stop = threading.Event()
        threading.Timer(0.1, stop.set).start()
        self.assertFalse(controller.CLAUDE_USAGE_GATE.wait(stop))

    # ------------------------------------------------------------------ the disk, words

    def test_a_full_disk_makes_the_pass_wait_and_only_the_second_limit_ends_it(self) -> None:
        self.free = 80.0
        started = threading.Thread(target=self.run_pass, kwargs={"repos": self.names("list.txt", "o/1", "o/2")})
        with mock.patch.object(controller, "DISK_WATCHDOG_INTERVAL_S", 0.05):
            started.start()
            self.wait_until(lambda: self.told("disk_wait"))
            time.sleep(0.5)
            self.assertTrue(started.is_alive())
            self.assertEqual(self.static, [], "nothing new starts below the first limit")
            self.free = 200.0
            started.join(20)
        self.assertFalse(started.is_alive())
        self.assertEqual(sorted(self.static), ["o/1", "o/2"])
        self.assertEqual([told["waiting"] for told in self.told("disk_wait")], [True, False])

    def test_the_wait_for_a_build_place_is_not_the_time_of_the_repository(self) -> None:
        budget = controller.VerificationBudgetState(started=0, startup_s=50, candidate_soft_s=50, candidate_hard_s=60,
                                                    normal_s=100, extended_s=100, fix_s=40)
        for event, now in (("candidate_started", 10), ("build_queued", 20)):
            budget.observe({"event": event}, now)
        self.assertIsNone(budget.timed_out(5000), "it waits for the others")
        budget.observe({"event": "build_admitted"}, 5020)
        self.assertIsNone(budget.timed_out(5060))
        budget.observe({"event": "app_ready"}, 5061)
        self.assertIsNone(budget.timed_out(5099))
        self.assertEqual(budget.timed_out(5105), "verify-repository-timeout", "100 seconds are its own")
        for event, now in (("fix_started", 5070), ("build_queued", 5080), ("build_admitted", 6080)):
            budget.observe({"event": event}, now)
        self.assertIsNone(budget.timed_out(6105))
        self.assertEqual(budget.timed_out(6111), "fix-timeout")

    def test_the_wait_for_a_build_place_has_an_end(self) -> None:
        def budget():
            return controller.VerificationBudgetState(
                started=0, startup_s=50, candidate_soft_s=50, candidate_hard_s=60, normal_s=100, extended_s=100, fix_s=40
            )

        forgotten = budget()
        forgotten.observe({"event": "build_queued"}, 20)
        self.assertIsNone(forgotten.timed_out(20 + controller.QUEUE_MAX_S - 1))
        self.assertEqual(forgotten.timed_out(20 + controller.QUEUE_MAX_S), "verify-startup-timeout")
        # An engine that left the queue with an error tells it only with its next step.
        went_on = budget()
        for event, now in (("build_queued", 20), ("candidate_started", 520)):
            went_on.observe({"event": event}, now)
        self.assertIsNone(went_on.timed_out(530))
        self.assertIsNotNone(went_on.timed_out(720), "its own time counts again")

    def test_a_second_try_that_fails_takes_nothing_from_the_first(self) -> None:
        self.candidates = {"o/app": (FINDING,)}

        def verify(static, **kwargs):
            if kwargs["lane"] == "rescue":
                self.tries.append("second")
                return controller.ResearchResult(
                    repository=static.repository, revision=static.revision, failed=True,
                    failure_reason="verify-repository-timeout",
                )
            return self.verify(static, **kwargs)

        self.tries: list[str] = []
        self.run_pass("--verify-timeout", "100", "--verify-extended-timeout", "400",
                      repos=self.names("list.txt", "o/app"), verify_repository=verify)
        self.assertEqual(self.tries, ["second"])
        entry = self.state()["processed"]["o/app"]
        self.assertEqual((entry.get("status"), entry.get("verified")), (None, 0), "a result, and no failure to repeat")

    def test_a_busy_service_is_no_used_up_limit(self) -> None:
        now = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
        busy = 'API Error: 529 {"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}'
        self.assertEqual(claude_limits.usage_limit_message(busy), busy)
        self.assertEqual(claude_limits.resume_at(busy, now) - now, timedelta(minutes=10))
        self.assertEqual(claude_limits.resume_at("usage limit reached", now) - now, timedelta(hours=5))
        named = claude_limits.resume_at("API Error: 429 rate limit, resets 3pm", now)
        self.assertEqual((named.hour, named.minute), (15, 1), "a time that is named holds")
        spent = "You've hit your 5-hour limit \u00b7 resets 2pm (UTC) \u00b7 out of usage credits"
        self.assertEqual(claude_limits.usage_limit_message(spent), spent)
        self.assertEqual(claude_limits.resume_at(spent, now), datetime(2026, 12, 26, 14, 1, tzinfo=UTC))
        weekly = "You've hit your weekly limit \u00b7 resets Jan 2 at 2:30pm (UTC)"
        self.assertEqual(claude_limits.resume_at(weekly, now), datetime(2027, 1, 2, 14, 31, tzinfo=UTC))

    def test_every_loss_has_a_stage_and_reach_only_counts(self) -> None:
        for reason, stage in (("private-reporting", "discovery"), ("clone-timeout", "clone"), ("static-timeout", "static"),
                              ("verify-startup-timeout", "start"), ("verify-timeout", "attack"),
                              ("peer-review-failed", "review"), ("sync-failed", "sync"), (None, "attack")):
            self.assertEqual(controller.lost_at(reason), stage)
        for said, evidence, lost in (
            ("the app could not be launched: building the app image failed (often a missing step)", False, ("build", "not-buildable")),
            ("the browser phase could not start: building the app image failed", False, ("build", "not-buildable")),
            ("the app could not be launched: it ended with status 1", False, ("start", "not-startable")),
            ("the app could not be launched: it ended with status 1", True, ("attack", "sink-reached")),
            ("not driven yet over a socket", False, ("attack", "skipped")),
            (None, False, ("attack", "skipped")),
        ):
            result = controller.ResearchResult(repository="o/r", driven="skipped", skip_reason=said, positive_evidence=evidence)
            self.assertEqual(controller.unproven_at(result), lost)
        self.assertEqual(controller.unproven_at(controller.ResearchResult(repository="o/r")), ("attack", "not-attacked"))
        report = {"findings": [{"file": "secret.js", "reach": {"outcome": "proven", "needs": "account", "status": 200}},
                               {"reach": {"outcome": "sign-in", "status": 401}}, {"reach": None}, {}]}
        self.assertEqual(controller.reach_of(report), {"reach": {"proven": 1, "sign-in": 1}, "needs": {"account": 1}})
        self.assertEqual(controller.reach_of({"findings": [{}]}), {})
        given = {"word": "setting", "remedies": ["setting:hex:64"], "rounds": 1}
        report = {"findings": [{}, {"start": {"word": "crash", "rounds": 0}}, {"file": "secret.js", "start": given}]}
        self.assertEqual(controller.start_of(report), {"start": given})
        self.assertEqual(controller.start_of({"findings": [{}]}), {})
        self.assertEqual(controller.start_of(None), {})


if __name__ == "__main__":
    unittest.main()
