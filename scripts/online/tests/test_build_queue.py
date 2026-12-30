"""The passes that scan ahead of the builds (`--scan-ahead`): who gets the next place, both limits, a
pass that is killed, halted or stopped while repositories wait, and the pass after it. Everything
outside the controller is a fake: no network, no Docker, no model."""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import threading
import time
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_endless import FINDING, NEW, OLD, PassCase, controller  # noqa: E402

promise = controller.promise
WORTH = {"best": 40, "good": 20, "fair": 10, "poor": 1}
ONE_PLACE = ("--parallel-no-ai", "1", "--parallel-ai", "1", "--parallel-docker", "1", "--static-parallel", "1")


def table(worth: dict[str, int]):
    return promise.Table({"": [10000, 100], **{name: [10000, 100 * rate] for name, rate in worth.items()}})


class BuildQueueTests(PassCase):
    def setUp(self) -> None:
        super().setUp()
        fifth = mock.patch.object(controller.promise, "OLDEST_EVERY", 5)        # short enough for a test
        fifth.start()
        self.addCleanup(fifth.stop)
        self.table = table(WORTH)
        load = mock.patch.object(promise.Table, "load", lambda path=None: self.table)
        load.start()
        self.addCleanup(load.stop)
        self.go = threading.Event()
        self.addCleanup(self.go.set)

    def wants(self, **kinds: str) -> list[str]:
        """Repositories `o/<name>` with one finding of the kind that is given."""
        for name, kind in kinds.items():
            self.candidates[f"o/{name}"] = (FINDING | {"class": kind},) if kind else ()
        return [f"o/{name}" for name in kinds]

    def verify(self, static, **kwargs):
        if kwargs["lane"] == "rescue":                      # the second try of the one before
            return controller.ResearchResult(repository=static.repository, revision=static.revision, driven="skipped")
        return super().verify(static, **kwargs)

    def waits(self) -> dict[str, dict]:
        rows = json.loads((self.out / "build-queue.json").read_text(encoding="utf-8"))["waiting"]
        return {row["repository"]: row for row in rows}

    def checkouts(self) -> list[str]:
        """Whose checkouts are on the disk."""
        return sorted(path.name.rpartition("-")[0] for path in self.out.glob("runs/*/checkouts/*"))

    def held_until(self, count: int):
        """A verification that lasts until `count` repositories were scanned and wait, or did."""

        def verify(static, **kwargs):
            self.wait_until(lambda: len(self.told("queue.add")) >= count or controller.SHUTDOWN.is_set())
            return self.verify(static, **kwargs)

        return verify

    def until_the_end(self, static, **kwargs):
        """A verification that lasts until the pass takes nothing more."""
        self.wait_until(lambda: controller.ADMISSION_CLOSED.is_set())
        return self.verify(static, **kwargs)

    def held(self, static, **kwargs):
        """A verification that lasts until `go`: longer than a busy computer needs for the scans before it."""
        self.assertTrue(self.go.wait(120))
        return self.verify(static, **kwargs)

    def in_background(self, *options: str, **more) -> threading.Thread:
        thread = threading.Thread(target=self.run_pass, args=options, kwargs=more, daemon=True)
        thread.start()
        return thread

    # ------------------------------------------------------------------ the order

    def test_the_best_is_built_first_and_every_fifth_place_is_the_oldests(self) -> None:
        names = self.wants(first="fair", poor="poor", fair="fair", good="good", nothing="", best="best", good2="good")
        code = self.run_pass("--scan-ahead", "60", *ONE_PLACE, repos=self.names("list.txt", *names),
                             verify_repository=self.held_until(6))
        self.assertEqual(code, 0)
        self.assertEqual(self.verified, ["o/first", "o/best", "o/good", "o/good2", "o/poor", "o/fair"])
        taken = self.told("queue.take")
        self.assertEqual([told["why"] for told in taken], ["best"] * 4 + ["oldest", "best"])
        self.assertEqual([told["waiting"] for told in taken][1:], [4, 3, 2, 1, 0])    # the first may have met another
        self.assertEqual({key: taken[1][key] for key in ("repository", "promise", "kinds")},
                         {"repository": "o/best", "promise": round(self.table.promise(["best/-/OTHER"]), 3), "kinds": ["best/-/OTHER"]})
        self.assertGreaterEqual(taken[1]["waited_min"], 0)
        added = self.told("queue.add")
        self.assertEqual([told["repository"] for told in added], [name for name in names if name != "o/nothing"])
        self.assertEqual(self.told("queue.drop"), [])
        # What ends a repository says what it promised; one without a finding never waited.
        ends = {told["repository"]: told["promise"] for told in self.told("verification_finished")}
        self.assertEqual(ends, {told["repository"]: told["promise"] for told in taken})
        self.assertNotIn("promise", next(told for told in self.told("static_finished") if told["repository"] == "o/nothing"))
        self.assertEqual(self.waits(), {})
        self.assertEqual(sorted(self.state()["processed"]), sorted(names))
        counted = json.loads(next(self.out.glob("runs/*/online.json")).read_text(encoding="utf-8"))
        self.assertEqual((counted["build_queue_left"], counted["configuration"]["scan_ahead"]), (0, 60))
        self.assertEqual(counted["ai_submitted"] + counted["no_ai_submitted"], 6)

    # ------------------------------------------------------------------ more of a repository with a proof

    def several(self, name: str, count: int, **more) -> list[dict]:
        """`count` findings in a repository, each in a function and at a call of its own."""
        found = [FINDING | {"class": "best", "fingerprint": f"{name}-{n}", "function": f"f{n}", "file": "a.js",
                            "sink": {"file": "a.js", "line": n, "col": 1}} | more for n in range(count)]
        self.candidates[f"o/{name}"] = tuple(found)
        return found

    def proves(self, *proven: str):
        """A verification that proves these findings: the first one ends it, unless several proofs are asked for."""
        self.visits: list[tuple] = []

        def verify(static, *, candidates, lane, proofs=1, args=None, **kwargs):
            if lane == "rescue":
                return controller.ResearchResult(repository=static.repository, revision=static.revision, driven="skipped")
            self.visits.append((static.repository, lane, [item["fingerprint"] for item in candidates], proofs))
            self.assertTrue(static.checkout.is_dir())
            told, found = [], []
            for item in candidates:
                if len(found) >= proofs:
                    told.append({**item, "exploitation": {"outcome": "skipped", "reason": "not attempted after an earlier selected finding verified"}})
                    continue
                outcome = "verified" if item["fingerprint"] in proven else "not-reproduced"
                told.append({**item, "exploitation": {"outcome": outcome}})
                found += [told[-1]] if outcome == "verified" else []
            return controller.ResearchResult(repository=static.repository, revision=static.revision, report={"findings": told},
                                             findings=tuple(found), driven="not-reproduced")

        return verify

    def pass_with_proofs(self, *options: str, repos: Path, verify) -> int:
        """A pass that proves something: the review approves it, and the filing takes it."""
        self.filed: list[tuple] = []

        def review(result, *, lane, checkout, **_kwargs):
            self.assertTrue(checkout.is_dir())
            self.filed.append((result.repository, lane, [item["fingerprint"] for item in result.findings]))
            return controller.ReviewedResult(result=result, approved=result.findings)

        return self.run_pass("--scan-ahead", "60", *ONE_PLACE, *options, repos=repos, verify_repository=verify, review_repository=review,
                             synchronize=lambda *_a, **_k: True, satori_held_findings=lambda *_a: 0)

    def test_a_repository_with_a_proof_waits_again_with_what_is_left_to_attack(self) -> None:
        self.several("a", 16)
        # The same call as one that is proven, the same place, and one that nothing can be sent to.
        twins = self.several("b", 5)
        twins[1]["sink"] = twins[0]["sink"]
        twins[2] |= {"function": "f0"}
        twins[3]["undrivable"] = "no entry point"
        self.several("c", 9)
        names = ["o/a", "o/b", "o/c"]
        code = self.pass_with_proofs("--more-candidates", "12", repos=self.names("list.txt", *names),
                                     verify=self.proves("a-1", "a-3", "a-7", "a-12", "b-0", "b-4"))
        self.assertEqual(code, 0)
        mine = lambda name: [visit[1:] for visit in self.visits if visit[0] == name]  # noqa: E731
        prints = lambda name, *numbers: [f"{name}-{n}" for n in numbers]  # noqa: E731
        self.assertEqual(mine("o/a"), [
            ("no-ai", prints("a", 0, 1, 2, 3, 4), 1),
            # What came after the first proof is attacked now, and so on while something is proven.
            ("more1", prints("a", 2, 3, 4, 5, 6), 5),
            ("more2", prints("a", 7, 8, 9, 10, 11), 5),
            ("more3", prints("a", 12, 13, 14, 15), 4),
        ])
        self.assertEqual(mine("o/b"), [("no-ai", prints("b", 0, 1, 2, 3, 4), 1), ("more1", prints("b", 4), 2)])
        self.assertEqual([visit[0] for visit in mine("o/c")], ["no-ai"])
        self.assertEqual(sorted(self.filed), sorted([
            ("o/a", "no-ai", ["a-1"]), ("o/a", "more1", ["a-3"]), ("o/a", "more2", ["a-7"]), ("o/a", "more3", ["a-12"]),
            ("o/b", "no-ai", ["b-0"]), ("o/b", "more1", ["b-4"]),
        ]))
        done = self.state()["processed"]
        self.assertEqual({name: done[name]["verified"] for name in names}, {"o/a": 4, "o/b": 2, "o/c": 0})
        self.assertTrue(all("more" not in done[name] for name in names))
        self.assertEqual([(told["repository"], told.get("more")) for told in self.told("queue.add") if told.get("more")][:1], [("o/a", 1)])
        self.assertEqual((self.checkouts(), self.waits()), ([], {}))

    def test_a_repository_with_forks_is_attacked_to_the_end(self) -> None:
        # Nothing is proven in `a` before its third visit; `b` is as large and has fewer forks; the app of `c` does not run;
        # `d` has more than anybody wants to attack.
        for name, count, forks in (("a", 14, 3), ("b", 14, 2), ("c", 14, 9), ("d", 40, 9)):
            self.several(name, count)
            self.forks[f"o/{name}"] = forks
        proves = self.proves("a-11")

        def verify(static, **kwargs):
            result = proves(static, **kwargs)
            return controller.replace(result, driven="skipped") if static.repository == "o/c" else result

        names = [f"o/{name}" for name in "abcd"]
        code = self.pass_with_proofs("--deep-forks", "3", "--deep-candidates", "15", repos=self.names("list.txt", *names), verify=verify)
        self.assertEqual(code, 0)
        visits = {name: [(lane, len(prints)) for who, lane, prints, _ in self.visits if who == name] for name in names}
        self.assertEqual(visits["o/a"], [("no-ai", 5), ("more1", 5), ("more2", 4)])
        self.assertEqual((visits["o/b"], visits["o/c"]), ([("no-ai", 5)], [("no-ai", 5)]))
        self.assertEqual(visits["o/d"], [("no-ai", 5), ("more1", 5), ("more2", 5), ("more3", 5)])
        attacked = [number for who, _, prints, _ in self.visits if who == "o/d" for number in prints]
        self.assertEqual(len(set(attacked)), 20, "none of them twice")
        self.assertEqual(self.filed, [("o/a", "more2", ["a-11"])])
        done = self.state()["processed"]
        self.assertEqual({name: done[name]["verified"] for name in names}, {"o/a": 1, "o/b": 0, "o/c": 0, "o/d": 0})
        self.assertTrue(all("more" not in done[name] for name in names))
        self.assertEqual((self.checkouts(), self.waits()), ([], {}))

    def test_a_further_visit_that_fails_takes_no_proof_back(self) -> None:
        self.several("a", 4)
        prove = self.proves("a-0")

        def verify(static, **kwargs):
            result = prove(static, **kwargs)
            failed = kwargs["lane"] == "more1"
            return controller.replace(result, findings=(), failed=True, failure_reason="verify-failed") if failed else result

        self.pass_with_proofs("--more-candidates", "9", repos=self.names("list.txt", "o/a"), verify=verify)
        self.assertEqual([visit[1] for visit in self.visits], ["no-ai", "more1"])
        entry = self.state()["processed"]["o/a"]
        self.assertEqual((entry["verified"], entry.get("status")), (1, None))
        self.assertEqual(self.checkouts(), [])

    def test_the_first_proof_is_enough_without_the_option(self) -> None:
        self.several("a", 9)
        self.pass_with_proofs(repos=self.names("list.txt", "o/a"), verify=self.proves("a-0"))
        self.assertEqual([visit[1] for visit in self.visits], ["no-ai"])

    def test_without_the_option_nothing_is_different(self) -> None:
        names = self.wants(first="fair", poor="poor", best="best")
        self.run_pass("--parallel-no-ai", "1", "--parallel-ai", "1", "--static-parallel", "1", repos=self.names("list.txt", *names))
        self.assertEqual(sorted(self.verified), sorted(names))
        self.assertFalse((self.out / "build-queue.json").exists())
        self.assertEqual([kind for kind, _fields in self.events if kind.startswith("queue.")], [])
        self.assertTrue(all("promise" not in fields for _kind, fields in self.events))
        queued = [index for index, (kind, _fields) in enumerate(self.events) if kind == "verification_queued"]
        self.assertTrue(all(self.events[index - 1][0] == "static_finished" for index in queued), "queued as soon as it is scanned")
        counted = json.loads(next(self.out.glob("runs/*/online.json")).read_text(encoding="utf-8"))
        self.assertNotIn("build_queue_left", counted)
        self.assertNotIn("scan_ahead", counted["configuration"])

    def test_never_more_verifications_than_places(self) -> None:
        names = self.wants(**{f"r{number}": "good" for number in range(8)})
        lock, now, most, full = threading.Lock(), [], [], threading.Event()

        def verify(static, **kwargs):
            with lock:
                now.append(kwargs["lane"])
                most.append((len(now), now.count("ai")))
                if len(now) == 3:
                    full.set()
            full.wait(20)               # however slow the machine is, until every place is taken
            time.sleep(0.05)            # and long enough for one too many
            with lock:
                now.remove(kwargs["lane"])
            return self.verify(static, **kwargs)

        self.run_pass("--scan-ahead", "60", "--parallel-no-ai", "2", "--parallel-ai", "1", "--parallel-docker", "3",
                      repos=self.names("list.txt", *names), verify_repository=verify)
        self.assertEqual(sorted(self.verified), sorted(names))
        self.assertEqual((max(count for count, _ai in most), max(ai for _count, ai in most)), (3, 1))

    def test_an_input_that_a_model_writes_waits_for_the_lane_that_has_one(self) -> None:
        names = self.wants(probe="best", other="poor", third="poor")
        self.candidates["o/probe"] = (FINDING | {"class": "prototype-pollution", "source": {"kind": "dynamic-key"}},)
        self.table = table({"prototype-pollution": 40, "poor": 1})
        lanes = {}

        def verify(static, **kwargs):
            lanes.setdefault(static.repository, kwargs["lane"])
            if lanes[static.repository] == "ai" and static.repository != "o/probe":
                # The place without a model is free long before the one that has it.
                self.wait_until(lambda: self.told("verification_finished"))
                time.sleep(0.6)
            return self.held_until(3)(static, **kwargs)

        self.run_pass("--scan-ahead", "60", "--parallel-no-ai", "1", "--parallel-ai", "1", "--parallel-docker", "2",
                      repos=self.names("list.txt", "o/other", "o/third", *names[:1]), verify_repository=verify)
        self.assertEqual((sorted(self.verified), lanes["o/probe"]), (sorted(names), "ai"))

    def test_undrivable_findings_promise_nothing(self) -> None:
        bare = {key: value for key, value in FINDING.items() if key != "entry"}
        found = (FINDING | {"class": "best", "undrivable": "a number"}, bare | {"class": "good"}, FINDING | {"class": "poor"})
        self.assertEqual(controller.attack_kinds(found), ["poor/-/OTHER"])

    def test_one_whose_findings_are_never_attacked_does_not_wait(self) -> None:
        self.wants(a="good", b="best", c="good")
        self.candidates["o/bare"] = (FINDING | {"class": "best", "undrivable": "a number"},)
        self.run_pass("--scan-ahead", "2", *ONE_PLACE, repos=self.names("list.txt", "o/a", "o/bare", "o/b", "o/c"),
                      verify_repository=self.held_until(3))
        # Its verification builds nothing and takes seconds: it goes to the lane at once, as ever.
        self.assertEqual(sorted(self.verified), ["o/a", "o/b", "o/bare", "o/c"])
        self.assertLess(self.verified.index("o/bare"), self.verified.index("o/c"))
        self.assertEqual(sorted(told["repository"] for told in self.told("queue.add")), ["o/a", "o/b", "o/c"])
        self.assertEqual({told["repository"]: "promise" in told for told in self.told("verification_finished")},
                         {"o/a": True, "o/bare": False, "o/b": True, "o/c": True})

    # ------------------------------------------------------------------ the limits

    def test_no_more_than_n_wait_and_no_clone_starts_at_the_limit(self) -> None:
        names = self.wants(**{f"r{number}": "good" for number in range(9)})
        for parallel in ("1", "3"):
            with self.subTest(parallel=parallel):
                self.go.clear()
                self.static.clear()
                self.events.clear()
                thread = self.in_background("--scan-ahead", "2", *ONE_PLACE[:-1], parallel, repos=self.names("list.txt", *names),
                                            verify_repository=self.held)
                self.wait_until(lambda: len(self.told("queue.add")) == 3)
                time.sleep(0.6)
                self.assertEqual(len(self.static), 3, "one is built, two wait")
                self.go.set()
                thread.join(30)
                self.assertFalse(thread.is_alive())
                self.assertEqual(sorted(self.static), sorted(names))
                self.assertLessEqual(max(told["waiting"] for told in self.told("queue.add")), 2)
                shutil.rmtree(self.out)

    def test_the_checkouts_of_those_that_wait_have_a_limit_too(self) -> None:
        names = self.wants(**{f"r{number}": "good" for number in range(6)})
        with mock.patch.object(promise, "folder_bytes", return_value=6 * 1024**3):
            thread = self.in_background("--scan-ahead", "60", "--scan-ahead-gb", "10", *ONE_PLACE, repos=self.names("list.txt", *names),
                                        verify_repository=self.held)
            self.wait_until(lambda: len(self.told("queue.add")) == 3)
            time.sleep(0.6)
            self.assertEqual(len(self.static), 3, "one is built, two wait and take 12 GB")
            self.go.set()
            thread.join(30)
        self.assertEqual(sorted(self.verified), sorted(names))
        self.assertEqual(len(self.static), 6, "nobody had to be cloned twice")

    def test_only_as_many_get_a_turn_as_there_are_containers(self) -> None:
        # More lanes than containers: a turn that is given too early goes to one that is not the best any more.
        names = self.wants(**{f"r{number}": "good" for number in range(6)})
        end_one = threading.Semaphore(0)

        def verify(static, **kwargs):
            self.assertTrue(end_one.acquire(timeout=30))
            return controller.replace(self.verify(static, **kwargs), driven=None)       # without a second try

        thread = self.in_background("--scan-ahead", "60", "--parallel-no-ai", "2", "--parallel-ai", "1", "--parallel-docker", "1",
                                    repos=self.names("list.txt", *names), verify_repository=verify)
        self.wait_until(lambda: len(self.told("queue.add")) == 6)
        for turns in range(1, 6):
            self.wait_until(lambda: len(self.told("queue.take")) >= turns)
            time.sleep(0.1)
            self.assertEqual(len(self.told("queue.take")), turns)
            end_one.release()
        end_one.release()
        thread.join(30)
        self.assertEqual(sorted(self.verified), sorted(names))

    def test_when_the_disk_runs_full_the_least_promising_give_their_checkouts_back(self) -> None:
        names = self.wants(first="best", poor="poor", best="best", good="good", fair="fair", poor2="poor", new="best")
        slots, real = [], controller.resources.CountedSemaphore
        made = mock.patch.object(controller.resources, "CountedSemaphore", side_effect=lambda value: slots.append(real(value)) or slots[-1])
        with made, mock.patch.object(controller, "DISK_WATCHDOG_INTERVAL_S", 0.05):
            thread = self.in_background("--scan-ahead", "5", *ONE_PLACE, repos=self.names("list.txt", *names), verify_repository=self.held)
            self.wait_until(lambda: len(self.told("queue.add")) == 6)
            checkouts = next(self.out.glob("runs/*/checkouts"))
            self.assertEqual(len(list(checkouts.iterdir())), 6)
            self.free = 60.0                                # below --min-free-gb, above --stop-free-gb
            self.wait_until(lambda: len(list(checkouts.iterdir())) == 4)
            time.sleep(0.5)
            self.assertEqual(self.checkouts(), ["o__best", "o__fair", "o__first", "o__good"])
            self.assertEqual(len(self.waits()), 6, "they go on waiting")
            self.go.set()
            time.sleep(0.5)
            self.assertEqual((self.verified, len(self.static)), (["o/first"], 6), "nothing starts below the limit")
            self.free = 500.0
            thread.join(30)
        self.assertFalse(thread.is_alive())
        self.assertEqual(sorted(self.verified), sorted(names))
        self.assertEqual({name: self.static.count(name) for name in names},
                         {name: 2 if name in ("o/poor", "o/poor2") else 1 for name in names}, "cloned again at their turn")
        # Every checkout gave its slot back, or after some weeks of this no clone would start any more.
        self.assertEqual([slot._held for slot in slots], [0] * len(slots))
        self.assertTrue(slots)

    def test_the_lane_without_the_model_does_not_wait_for_those_that_need_it(self) -> None:
        self.table = table({"prototype-pollution": 40, "poor": 1})
        names = self.wants(**{f"n{number}": "poor" for number in range(4)})
        for number in range(4):
            self.candidates[f"o/model{number}"] = (FINDING | {"class": "prototype-pollution", "source": {"kind": "dynamic-key"}},)
        self.out.mkdir()
        queue = promise.BuildQueue(self.out / "build-queue.json", self.table)
        for name, found in reversed(self.candidates.items()):       # the pass before left them, those with the model are the best
            queue.add(name, controller.attack_kinds(found), about={"ai_lane": name not in names})

        def verify(static, **kwargs):
            if kwargs["lane"] == "ai":
                self.assertTrue(self.go.wait(30))
            return self.verify(static, **kwargs)

        thread = self.in_background("--scan-ahead", "60", "--parallel-no-ai", "1", "--parallel-ai", "1", "--parallel-docker", "2",
                                    repos=self.names("none.txt"), verify_repository=verify)
        self.wait_until(lambda: sorted(self.verified) == names)
        # The first one that needs the model has no place while it asks: a second one may have been taken meanwhile.
        self.assertIn(sum(row["taken_at"] == 0 for row in self.waits().values()), (2, 3), "the model's lane is at its first ones")
        self.go.set()
        thread.join(30)
        self.assertEqual((sorted(self.verified), len(self.static)), (sorted(self.candidates), 8))

    def test_a_build_that_is_over_fetches_nothing_any_more(self) -> None:
        names = self.wants(one="good", two="good")
        with mock.patch.object(promise.BuildQueue, "fetched", autospec=True) as told:
            self.run_pass("--scan-ahead", "60", *ONE_PLACE, repos=self.names("list.txt", *names))
        self.assertEqual(sorted(call.args[1] for call in told.call_args_list), names)

    def test_those_that_wait_for_the_model_give_their_space_to_the_others(self) -> None:
        """The model was at its limit for 22 hours. Those that needed it kept all the space for checkouts, and for
        21 hours nothing was cloned or built."""
        self.table = table({"prototype-pollution": 40, "poor": 1})
        needy = [f"o/model{number}" for number in range(4)]
        for name in needy:
            self.candidates[name] = (FINDING | {"class": "prototype-pollution", "source": {"kind": "dynamic-key"}},)
        plain = self.wants(n0="poor", n1="poor", n2="poor")
        until = [time.time() + 3600]
        away = mock.patch.object(controller.CLAUDE_USAGE_GATE.shared, "until", side_effect=lambda: until[0])

        def verify(static, **kwargs):
            return controller.replace(self.verify(static, **kwargs), driven=None)       # without a second try, which asks the model

        with away, mock.patch.object(promise, "folder_bytes", return_value=6 * 1024**3):
            thread = self.in_background("--scan-ahead", "60", "--scan-ahead-gb", "10", "--parallel-no-ai", "1", "--parallel-ai", "1",
                                        "--parallel-docker", "2", repos=self.names("list.txt", *needy, *plain), verify_repository=verify)
            self.wait_until(lambda: sorted(self.verified) == plain)
            self.wait_until(lambda: sorted(self.waits()) == needy)
            self.wait_until(lambda: len(self.checkouts()) < 2)
            until[0] = 0.0
            thread.join(60)
        self.assertFalse(thread.is_alive())
        self.assertEqual(sorted(self.verified), sorted(self.candidates))

    # ------------------------------------------------------------------ the end of a pass, and the next one

    def test_the_names_of_a_list_that_was_not_opened_yet_are_left_to_the_next_pass(self) -> None:
        # The queue is full, so what the pass before left over is read for hours, and the new list comes after it.
        left, new = [self.wants(**{f"{letter}{number}": "good" for number in range(5)}) for letter in "ab"]

        def end_by(what: str) -> None:
            (self.out / "halt").touch() if what == "halt" else controller.SHUTDOWN.set()

        for ends, when in (("halt", "in work"), ("stop", "in work"), ("halt", "before it starts")):
            with self.subTest(ends=ends, when=when):
                self.go.clear()
                self.verified.clear()
                self.events.clear()
                self.out.mkdir()
                (self.out / "open-list.txt").write_text("".join(f"{name}\n" for name in left), encoding="utf-8")
                before = self.root / f"before-{ends}-{when}"
                os.link(self.out / "open-list.txt", before)
                if when == "before it starts":
                    end_by(ends)                            # the file of the last halt is still there

                def emit(kind, **fields):
                    if kind == "queue.open":                # from here on the pass works, and may be killed
                        kept = (self.out / "open-list.txt").read_text(encoding="utf-8").split()
                        self.assertEqual(kept, [*left, *new])
                    self.events.append((kind, fields))

                thread = self.in_background("--scan-ahead", "2", *ONE_PLACE, "--repos-next", self.command(), emit_event=emit,
                                            repos=self.names("new.txt", *new), verify_repository=self.held)
                if when == "in work":
                    self.wait_until(lambda: len(self.told("queue.add")) == 3)
                    # A pass that is killed now has written nothing more than this.
                    self.assertEqual((self.out / "open-list.txt").read_text(encoding="utf-8").split(), [*left, *new])
                    end_by(ends)
                    self.wait_until(lambda: controller.ADMISSION_CLOSED.is_set() or controller.SHUTDOWN.is_set())
                self.go.set()
                thread.join(30)
                controller.SHUTDOWN.clear()
                kept = (self.out / "open-list.txt").read_text(encoding="utf-8").split()
                waits = self.waits() if (self.out / "build-queue.json").exists() else {}
                self.assertEqual(sorted({*self.verified, *waits, *kept}), sorted([*left, *new]))
                self.assertLessEqual(set(new), set(kept))
                self.assertTrue(self.told("queue.open"))
                self.assertEqual(before.read_text(encoding="utf-8").split(), left, "replaced: a kill never leaves half a file")
                shutil.rmtree(self.out)

    def test_a_list_that_comes_with_the_halt_is_left_to_the_next_pass(self) -> None:
        names = self.wants(a="good", b="good")
        real = controller.resources.ListFeed.take

        def take(feed, waiting):
            path = real(feed, waiting)
            if path is not None:
                controller.ADMISSION_CLOSED.set()           # the command took its time, and the halt came meanwhile
            return path

        with mock.patch.object(controller.resources.ListFeed, "take", take):
            self.run_pass("--scan-ahead", "60", *ONE_PLACE, "--repos-next", self.command(self.names("next.txt", *names)))
        self.assertEqual((self.static, (self.out / "open-list.txt").read_text(encoding="utf-8").split()), ([], names))

    def test_a_halt_while_sixty_wait_ends_the_pass_at_once(self) -> None:
        names = self.wants(**{f"r{number}": "good" for number in range(70)})
        thread = self.in_background("--scan-ahead", "60", *ONE_PLACE, "--repos-next", self.command(),
                                    repos=self.names("list.txt", *names), verify_repository=self.held)
        self.wait_until(lambda: len(self.told("queue.add")) == 61, 60)
        self.go.set()                                       # what runs is brought to its end
        (self.out / "halt").touch()
        began = time.monotonic()
        thread.join(30)
        self.assertLess(time.monotonic() - began, 10)
        self.assertFalse(thread.is_alive())
        waits = self.waits()
        self.assertGreaterEqual(len(waits), 57)
        self.assertFalse(set(waits) & set(self.verified))
        left = (self.out / "open-list.txt").read_text(encoding="utf-8").split()
        # Every name has a result, waits, or is left in the list: none is lost and none is twice.
        self.assertEqual(sorted([*self.verified, *waits, *left]), sorted(names))
        self.assertEqual([told["reason"] for told in self.told("work_not_admitted")], ["halt"])
        self.assertEqual(self.checkouts(), sorted(name.replace("/", "__") for name in waits), "only those that wait keep theirs")

    def test_the_next_pass_goes_on_with_the_queue_by_its_own_table(self) -> None:
        names = self.wants(first="good", a="best", b="good", c="fair", d="poor", e="poor")
        # Exit status 3 of the command: another version waits. What runs ends, the others wait on.
        self.run_pass("--scan-ahead", "60", *ONE_PLACE, "--repos-next", self.command(), repos=self.names("list.txt", *names),
                      verify_repository=self.until_the_end)
        self.assertEqual(self.verified, ["o/first"])
        waits = self.waits()
        self.assertEqual(sorted(waits), sorted(names[1:]))
        self.assertEqual({key: waits["o/a"][key] for key in ("revision", "kinds", "taken_at", "lost")},
                         {"revision": OLD, "kinds": ["best/-/OTHER"], "taken_at": 0, "lost": 0})
        self.assertEqual(stat.S_IMODE((self.out / "build-queue.json").stat().st_mode), 0o600)
        self.assertEqual((self.out / "open-list.txt").read_text(encoding="utf-8"), "")

        self.table = table({"poor": 40, "fair": 20, "good": 10, "best": 1})
        self.newest["o/d"] = NEW                            # its owner pushed meanwhile
        self.static.clear()
        self.verified.clear()
        self.events.clear()
        self.wants(new="poor")
        self.run_pass("--scan-ahead", "60", *ONE_PLACE, repos=self.names("new.txt", "o/new", "o/a"), verify_repository=self.held_until(4))
        self.assertEqual(self.told("queue.open"), [{"waiting": 5, "checkouts": 5}])
        # The three whose turn is next are scanned again first, and nobody twice.
        self.assertEqual(self.static[:3], ["o/d", "o/e", "o/c"])
        self.assertEqual(sorted(self.static), sorted([*names[1:], "o/new"]))
        self.assertEqual([name for name in self.verified if name not in ("o/a", "o/new")], ["o/d", "o/e", "o/c", "o/b"])
        self.assertEqual(sorted(self.verified), sorted([*names[1:], "o/new"]))
        self.assertEqual(self.state()["processed"]["o/d"]["revision"], NEW)
        # `o/a` is named by the list too: by then it waits, is in work or is built.
        passed = [(told["repository"], told["reason"]) for told in self.told("repository_passed_over")]
        self.assertIn(passed, [[("o/a", reason)] for reason in ("in-queue", "in-work", "same-commit")])
        again = [told["repository"] for told in self.told("queue.add") if told.get("again")]
        self.assertEqual(sorted(again), sorted(names[1:]))
        self.assertEqual(self.waits(), {})

    def test_the_next_pass_takes_the_checkouts_of_those_that_wait(self) -> None:
        names = self.wants(first="good", a="best", b="good", c="fair", d="poor", e="poor", f="poor")
        self.run_pass("--scan-ahead", "60", *ONE_PLACE, "--repos-next", self.command(), repos=self.names("list.txt", *names),
                      verify_repository=self.until_the_end)
        waits = sorted(self.waits())
        self.assertEqual((self.verified, waits), (["o/first"], sorted(names[1:])))
        self.assertEqual(self.checkouts(), [name.replace("/", "__") for name in waits])
        left = next(self.out.glob("runs/*/checkouts"))
        stranger = left / "o__stranger-1"
        stranger.mkdir()
        shutil.rmtree(controller.checkout_directory(left.parent, "o/f"))        # this one is cloned at its turn
        here = {}

        def scan(candidate, **kwargs):
            here[candidate.repo] = controller.checkout_directory(kwargs["run_dir"], candidate.repo).is_dir()
            return self.scan(candidate, **kwargs)

        self.static.clear()
        self.verified.clear()
        self.events.clear()
        thread = self.in_background("--scan-ahead", "60", *ONE_PLACE, repos=self.names("none.txt"), static_repository=scan,
                                    verify_repository=self.held)
        # All of them are scanned at once, not only the three whose turn is near.
        self.wait_until(lambda: len(self.static) == 5)
        self.assertEqual(self.told("queue.open"), [{"waiting": 6, "checkouts": 5}])
        self.assertFalse(left.exists(), "what nobody waits for is removed")
        self.go.set()
        thread.join(30)
        self.assertEqual(here, {name: name != "o/f" for name in names[1:]})
        self.assertEqual((sorted(self.verified), self.checkouts()), (sorted(names[1:]), []))

    def test_one_that_waits_already_and_is_named_again_is_passed_over(self) -> None:
        names = self.wants(a="best", b="best", c="best", d="best", e="poor")
        self.out.mkdir()
        queue = promise.BuildQueue(self.out / "build-queue.json", self.table)
        for name in names:
            queue.add(name, [controller.attack_kinds(self.candidates[name])[0]])
        thread = self.in_background("--scan-ahead", "60", *ONE_PLACE, repos=self.names("list.txt", "o/e"), verify_repository=self.held)
        self.wait_until(lambda: self.told("repository_passed_over"))
        self.assertEqual([(told["repository"], told["reason"]) for told in self.told("repository_passed_over")], [("o/e", "in-queue")])
        self.go.set()
        thread.join(30)
        self.assertEqual((sorted(self.verified), sorted(self.static)), (names, names))

    def test_one_that_is_being_built_and_is_named_again_is_not_scanned_beside_its_build(self) -> None:
        names = self.wants(work="best", b="good")
        second = self.names("second.txt", "o/work", *self.wants(c="good"))
        thread = self.in_background("--scan-ahead", "60", *ONE_PLACE, "--repos-next", self.command(second),
                                    repos=self.names("first.txt", *names), verify_repository=self.held)
        self.wait_until(lambda: self.told("repository_passed_over"))
        self.assertEqual([(told["repository"], told["reason"]) for told in self.told("repository_passed_over")], [("o/work", "in-work")])
        self.go.set()
        thread.join(30)
        self.assertEqual((sorted(self.verified), sorted(self.static)), (sorted([*names, "o/c"]),) * 2)

    def test_a_pass_that_is_stopped_gives_the_one_in_work_its_turn_again(self) -> None:
        names = self.wants(work="best", b="good", c="fair")

        def verify(static, **_kwargs):
            self.wait_until(lambda: len(self.told("queue.add")) == 3)
            controller.SHUTDOWN.set()
            return controller.ResearchResult(repository=static.repository, revision=static.revision, cancelled=True)

        code = self.run_pass("--scan-ahead", "60", *ONE_PLACE, repos=self.names("list.txt", *names), verify_repository=verify)
        self.assertEqual(code, 130)
        self.assertEqual({name: (row["taken_at"], row["lost"]) for name, row in self.waits().items()}, dict.fromkeys(names, (0, 0)))
        self.assertEqual([told["repository"] for told in self.told("verification_censored")], ["o/work"])
        controller.SHUTDOWN.clear()
        self.run_pass("--scan-ahead", "60", *ONE_PLACE, repos=self.names("none.txt"))
        self.assertEqual(sorted(self.verified), sorted(names))

    def test_a_scan_that_ends_with_the_pass_is_not_lost(self) -> None:
        names = self.wants(late="best")

        def scan(candidate, **kwargs):
            result = self.scan(candidate, **kwargs)
            controller.SHUTDOWN.set()
            return result

        self.run_pass("--scan-ahead", "60", *ONE_PLACE, repos=self.names("list.txt", *names), static_repository=scan)
        self.assertEqual((sorted(self.waits()), self.verified), (names, []))
        self.assertEqual(list(self.out.glob("runs/*/checkouts/*")), [])

    def test_a_pass_that_is_killed_at_any_step_loses_no_repository(self) -> None:
        names = self.wants(first="fair", poor="poor", best="best", nothing="")
        listed = self.names("list.txt", *names)
        steps = ("static_finished", "queue.add", "queue.take", "verification_finished")
        left: list[tuple[str, Path]] = []

        def killed_at(step):                                # what the files say when the pass is killed here
            left.append((step, self.root / f"left-{len(left)}"))
            shutil.copytree(self.out, left[-1][1], ignore=shutil.ignore_patterns("*.tmp", "online.lock"))

        def emit(kind, **fields):
            self.events.append((kind, fields))
            if kind in steps:
                killed_at(kind)

        def leave(queue, repository, real=promise.BuildQueue.leave):
            killed_at("result written, still in the queue")
            return real(queue, repository)

        with mock.patch.object(promise.BuildQueue, "leave", leave):
            self.run_pass("--scan-ahead", "60", *ONE_PLACE, repos=listed, emit_event=emit, verify_repository=self.held_until(3))
        self.assertEqual({kind for kind, _path in left}, {*steps, "result written, still in the queue"})
        for kind, path in left:
            with self.subTest(killed_after=kind, step=path.name):
                self.out = path
                before = self.state()["processed"]
                self.static.clear()
                self.verified.clear()
                self.events.clear()
                self.assertEqual(self.run_pass("--scan-ahead", "60", *ONE_PLACE, repos=listed), 0)
                self.assertEqual(sorted(self.state()["processed"]), sorted(names))
                self.assertEqual(self.waits(), {})
                # Nobody is built twice, and only one that was in work is built again.
                self.assertEqual(sorted(self.verified), sorted(name for name in names if name not in before and name != "o/nothing"))
                self.assertEqual(len(list(path.glob("runs/*/checkouts/*"))), 0, "the checkouts of the killed pass are gone")

    def test_one_that_is_gone_closed_or_clean_at_its_turn_leaves_its_place_to_the_next(self) -> None:
        names = self.wants(first="best", gone="best", closed="good", clean="fair", stays="poor", slow="good", never="good", bare="good")
        self.run_pass("--scan-ahead", "60", *ONE_PLACE, "--repos-next", self.command(), repos=self.names("list.txt", *names),
                      verify_repository=self.until_the_end)
        self.assertEqual(len(self.waits()), 7)
        self.verified.clear()
        self.events.clear()
        self.wants(clean="")
        self.candidates["o/bare"] = (FINDING | {"class": "good", "undrivable": "a number"},)
        self.pvr["o/closed"] = False
        tries: list[str] = []

        def scan(candidate, **kwargs):
            tries.append(candidate.repo)
            reason = {"o/gone": "clone-failed", "o/never": "clone-timeout", "o/slow": "clone-timeout"}.get(candidate.repo)
            if reason and (candidate.repo != "o/slow" or tries.count("o/slow") < 3):
                return controller.StaticResult(repository=candidate.repo, failed=True, failure_reason=reason)
            return self.scan(candidate, **kwargs)

        with mock.patch.object(promise, "RETRY_S", (0.3, 0.3)):
            self.run_pass("--scan-ahead", "60", *ONE_PLACE, repos=self.names("none.txt"), static_repository=scan)
        self.assertEqual(sorted(self.verified), ["o/bare", "o/slow", "o/stays"])
        self.assertEqual({told["repository"]: told["why"] for told in self.told("queue.drop")},
                         {"o/gone": "failed", "o/closed": "skipped", "o/clean": "clean", "o/bare": "clean", "o/never": "failed"})
        self.assertEqual({name: tries.count(name) for name in names[1:]},
                         {"o/gone": 3, "o/closed": 0, "o/clean": 1, "o/bare": 1, "o/stays": 1, "o/slow": 3, "o/never": 3})
        self.assertEqual(self.waits(), {})

    def test_what_github_did_not_say_is_asked_again_and_costs_nobody_his_turn(self) -> None:
        names = self.wants(a="good")
        self.out.mkdir()
        promise.BuildQueue(self.out / "build-queue.json", self.table).add("o/a", ["good/-/OTHER"])
        spent = [True]

        def scan(candidate, **kwargs):
            if spent and spent.pop():
                return controller.StaticResult(repository=candidate.repo, revision=OLD, skip_reason="contactability-unknown")
            return self.scan(candidate, **kwargs)

        with mock.patch.object(promise, "RETRY_S", (0.3, 0.3)):
            self.run_pass("--scan-ahead", "60", *ONE_PLACE, repos=self.names("none.txt"), static_repository=scan)
        self.assertEqual((self.verified, self.told("queue.drop")), (names, []))

    def test_one_that_waited_for_two_weeks_falls_out_with_an_event_and_does_not_come_back(self) -> None:
        self.wants(old="best")
        self.out.mkdir()
        queue = promise.BuildQueue(self.out / "build-queue.json", clock=lambda: time.time() - 14 * 86400 - 60)
        queue.add("o/old", ["best/-/OTHER"], revision=OLD)
        self.run_pass("--scan-ahead", "60", repos=self.names("list.txt", "o/old"))      # its list names it still
        self.assertEqual([(told["repository"], told["why"], told["waited_min"] > 20160) for told in self.told("queue.drop")],
                         [("o/old", "expired", True)])
        self.assertEqual((self.verified, self.waits()), ([], {}))

    def test_one_that_was_built_when_three_passes_were_killed_does_not_come_back_with_its_list(self) -> None:
        self.wants(kills="best")
        self.out.mkdir()
        (self.out / "open-list.txt").write_text("o/kills\n", encoding="utf-8")
        queue = promise.BuildQueue(self.out / "build-queue.json", self.table)
        queue.add("o/kills", ["best/-/OTHER"], revision=OLD).lost = promise.MAX_LOST - 1
        queue.hold("o/kills", 1)
        queue.take()
        options = ("--scan-ahead", "60", *ONE_PLACE, "--repos-next", self.command())
        self.run_pass(*options, repos=self.names("none.txt"))
        self.assertEqual(([told["why"] for told in self.told("queue.drop")], self.verified), (["lost"], []))
        self.assertEqual((self.out / "open-list.txt").read_text(encoding="utf-8"), "")
        self.newest["o/kills"] = NEW                        # its owner pushed: it may be another program now
        self.run_pass("--scan-ahead", "60", *ONE_PLACE, repos=self.names("list.txt", "o/kills"))
        self.assertEqual(self.verified, ["o/kills"])

    def test_one_leaves_the_queue_when_its_review_is_over(self) -> None:
        names = self.wants(app="best")
        seen = []

        def verify(static, **_kwargs):
            return controller.ResearchResult(repository=static.repository, revision=static.revision, findings=static.candidates,
                                             report={"findings": list(static.candidates)})

        def review(result, **_kwargs):
            seen.append(self.waits()["o/app"]["taken_at"] > 0)
            return controller.ReviewedResult(result=result, runs=(), inconclusive=1)

        self.run_pass("--scan-ahead", "60", "--peer-review", repos=self.names("list.txt", *names), verify_repository=verify,
                      review_repository=review)
        self.assertEqual((seen, self.waits()), ([True], {}))

    # ------------------------------------------------------------------ lists

    def test_the_next_list_is_asked_for_when_nothing_is_left_to_scan_and_there_is_room(self) -> None:
        for first in (("a", "b", "c"), ("a", "b", "c", "d")):       # two wait and all are scanned, or one is not yet
            with self.subTest(names=len(first)):
                self.go.clear()
                self.events.clear()
                self.verified.clear()
                second = self.names("second.txt", *self.wants(e="good", f="good"))
                listed = self.wants(**dict.fromkeys(first, "good"))
                (self.root / "n").unlink(missing_ok=True)
                thread = self.in_background("--scan-ahead", "2", *ONE_PLACE, "--repos-next", self.command(second),
                                            repos=self.names("first.txt", *listed), verify_repository=self.held)
                self.wait_until(lambda: len(self.told("queue.add")) == 3)
                time.sleep(1.2)
                self.assertEqual(len(self.told("list_taken")), 1)
                self.go.set()
                thread.join(30)
                kinds = [kind for kind, _fields in self.events if kind in ("list_taken", "static_finished")]
                self.assertEqual(kinds[: len(first) + 2], ["list_taken"] + ["static_finished"] * len(first) + ["list_taken"])
                self.assertEqual(sorted(set(self.verified) | set(self.waits())), sorted([*listed, "o/e", "o/f"]))
                shutil.rmtree(self.out)

    def test_a_slow_clone_at_the_end_of_a_list_keeps_nobody_from_the_next(self) -> None:
        def scan(candidate, **kwargs):
            if candidate.repo == "o/slow":
                self.assertTrue(self.go.wait(120))
            return self.scan(candidate, **kwargs)

        listed = self.wants(a="good", slow="good")
        second = self.names("second.txt", *self.wants(b="good", c="good"))
        thread = self.in_background("--scan-ahead", "9", "--static-parallel", "2", "--repos-next", self.command(second),
                                    repos=self.names("first.txt", *listed), static_repository=scan)
        self.wait_until(lambda: {"o/a", "o/b", "o/c"} <= set(self.verified))
        self.assertNotIn("o/slow", self.static)
        self.go.set()
        thread.join(30)
        self.assertFalse(thread.is_alive())
        self.assertEqual(sorted(self.verified), sorted([*listed, "o/b", "o/c"]))

    def test_a_queue_that_breaks_ends_the_pass_and_keeps_those_that_wait(self) -> None:
        names = self.wants(a="good", b="good")

        def take(queue, fits):
            if len(queue):
                raise RuntimeError("broken")

        with mock.patch.object(promise.BuildQueue, "take", take):
            self.run_pass("--scan-ahead", "60", *ONE_PLACE, repos=self.names("list.txt", *names))
        self.assertIn("the queue for a build stopped: RuntimeError", [told["message"] for told in self.told("operational_failure")])
        self.assertEqual((self.verified, set(self.waits()) <= set(names), len(self.waits()) > 0), ([], True, True))

    def test_an_event_that_cannot_be_written_leaves_no_pass_that_stands_still(self) -> None:
        names = self.wants(a="good", b="good")
        for kind, built in (("queue.add", names), ("queue.take", [])):
            with self.subTest(kind=kind):
                full = [kind]
                self.verified.clear()

                def emit(kind, full=full, **fields):
                    if kind in full or not full and kind == "operational_failure" and built == []:
                        full.clear()
                        raise OSError(28, "no space left on the disk")
                    self.events.append((kind, fields))

                thread = self.in_background("--scan-ahead", "60", *ONE_PLACE, "--repos-next", self.command(),
                                            repos=self.names("list.txt", *names), emit_event=emit)
                thread.join(20)
                self.assertFalse(thread.is_alive())
                self.assertEqual(sorted(self.verified), built)
                kept = (self.out / "open-list.txt").read_text(encoding="utf-8").split()
                self.assertEqual(sorted({*self.waits(), *self.verified, *kept}), names, "nobody is lost")
                shutil.rmtree(self.out)

    def test_the_options_come_from_the_command_line_or_the_environment(self) -> None:
        with mock.patch.dict(controller.os.environ, {"SPECTOR_SCAN_AHEAD": "", "SPECTOR_SCAN_AHEAD_GB": ""}):
            args = controller.parse_args([])
            self.assertEqual((args.scan_ahead, args.scan_ahead_gb), (0, 10))
        with mock.patch.dict(controller.os.environ, {"SPECTOR_SCAN_AHEAD": "60", "SPECTOR_SCAN_AHEAD_GB": "7"}):
            args = controller.parse_args([])
            self.assertEqual((args.scan_ahead, args.scan_ahead_gb), (60, 7))
            self.assertEqual(controller.parse_args(["--scan-ahead", "0"]).scan_ahead, 0)
            with mock.patch.object(sys, "stderr"), self.assertRaises(SystemExit):
                controller.parse_args(["--experiment-minutes", "60"])
