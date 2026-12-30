"""What a repository promises, the queue for a build and the script that makes the table.
The text of these tests is the same in JSSpector and in the CodeQL adapter, like that of `promise.py`."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ONLINE = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "promise_under_test", next(path for path in (ONLINE / "promise.py", ONLINE / "rsonline" / "promise.py") if path.is_file()))
promise = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = promise
_SPEC.loader.exec_module(promise)

DAY = 86400.0


def kinds(**rates):
    """A table in which `<class>` is proven in so many of a hundred."""
    return promise.Table({"": [10000, 100], **{name: [10000, 100 * rate] for name, rate in rates.items()}})


class QueueCase(unittest.TestCase):
    def setUp(self):
        fifth = mock.patch.object(promise, "OLDEST_EVERY", 5)       # short enough for a test
        fifth.start()
        self.addCleanup(fifth.stop)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        self.path = self.dir / "queue.json"
        self.now = 1000000.0
        self.table = kinds(high=30, middle=10, low=1)

    def queue(self, table=None, path=None):
        return promise.BuildQueue(path or self.path, table or self.table, clock=lambda: self.now)

    def wait(self, queue, name, kind, hold=True):
        """`name` is scanned and waits; a second later the next one comes."""
        entry = queue.add(name, [kind])
        queue.hold(name, 1) if hold else queue.let_go(name)
        self.now += 1
        return entry

    def order(self, queue):
        found = []
        while True:
            taken = queue.take()
            if taken is None:
                return found
            found.append((taken[0].repository, taken[1]))
            queue.leave(taken[0].repository)


class TableTests(QueueCase):
    def test_a_kind_is_made_of_fixed_words(self):
        said = {"class": "path-traversal", "entry": "GET /files/:name"}
        self.assertEqual(promise.kind_of(said, "none-detected"), "path-traversal/none-detected/GET")
        self.assertEqual(promise.kind_of(dict(said, entry={"kind": "http", "method": "POST", "route": "/x"}), "C#"),
                         "path-traversal/c#/POST")
        self.assertEqual(promise.kind_of(dict(said, entry={"kind": "request"}), None), "path-traversal/-/REQUEST")
        self.assertEqual(promise.kind_of(dict(said, entry=None), "user"), "path-traversal/user/-")
        # Nothing that a repository wrote gets into an event or into the table.
        self.assertEqual(promise.kind_of({"class": "Our Class/x", "entry": "secret-tool of ours"}, "their role!"), "other/other/OTHER")

    def test_what_a_model_found_is_a_kind_of_its_own_and_begins_with_the_average(self):
        kind = promise.kind_of({"class": "high", "entry": "GET /x", "origin": "model"}, "user")
        self.assertEqual(kind, "model/high/user/GET")
        self.assertAlmostEqual(self.table.rate(kind), 0.01)
        self.assertGreater(self.table.rate("high/user/GET"), 0.25)

    def test_a_rate_is_pulled_to_that_of_the_wider_kind(self):
        table = promise.Table({"": [100, 10], "ssrf": [28, 4], "ssrf/user": [3, 3]})
        ssrf = (4 + 12 * 0.1) / (28 + 12)
        self.assertAlmostEqual(table.rate("xss/user/GET"), 0.1)
        self.assertAlmostEqual(table.rate("ssrf/admin/GET"), ssrf)
        self.assertAlmostEqual(table.rate("ssrf/user/GET"), (3 + 12 * ssrf) / (3 + 12))

    def test_the_promise_is_made_of_the_four_best_kinds_each_once(self):
        table = kinds(a=50, b=40, c=30, d=20, e=10)
        some = ["e", "c", "a", "a", "a", "d", "b"]
        self.assertEqual(table.best(some), ["a", "b", "c", "d"])
        none = 1.0
        for kind in "abcd":
            none *= 1.0 - table.rate(kind)
        self.assertAlmostEqual(table.promise(some), 1.0 - none)
        self.assertEqual(table.promise([]), 0.0)

    def test_without_a_table_those_that_wait_keep_their_order(self):
        (self.dir / "bad.json").write_text('{"kinds": [1]}', encoding="utf-8")
        for path in (self.dir / "none.json", self.dir / "bad.json"):
            queue = self.queue(promise.Table.load(path), self.dir / "other.json")
            for name in ("o/3", "o/1", "o/2"):
                self.wait(queue, name, "high")
            self.assertEqual([name for name, _why in self.order(queue)], ["o/3", "o/1", "o/2"])

    def test_the_table_of_this_engine_can_be_read_and_names_nothing(self):
        table = promise.Table.load()
        built, proven = table.kinds[""]
        self.assertTrue(0 < proven < built)
        for kind, (count, won) in table.kinds.items():
            self.assertTrue(0 <= won <= count <= built, kind)
            if kind:
                words = kind.split("/")[1 if kind.startswith("model/") else 0:]
                self.assertTrue(all(promise._word(word) == word for word in words[:2]), kind)
                self.assertLessEqual(set(words[2:]), promise._ENTRIES | {"-", "OTHER"})


class OrderTests(QueueCase):
    def test_the_best_goes_first_and_every_fifth_place_to_the_oldest(self):
        queue = self.queue()
        self.wait(queue, "o/old", "low")
        self.wait(queue, "o/older", "low")
        for number in range(8):
            self.wait(queue, "o/m%d" % number, "middle")
        self.wait(queue, "o/best", "high")
        found = self.order(queue)
        self.assertEqual([why for _name, why in found], ["best"] * 4 + ["oldest"] + ["best"] * 4 + ["oldest", "best"])
        self.assertEqual([name for name, _why in found[:6]], ["o/best", "o/m0", "o/m1", "o/m2", "o/old", "o/m3"])
        self.assertEqual(found[9][0], "o/older")

    def test_the_count_to_the_fifth_place_goes_on_in_the_next_pass(self):
        queue = self.queue()
        self.wait(queue, "o/old", "low")
        for number in range(6):
            self.wait(queue, "o/%d" % number, "high")
        for _ in range(4):
            queue.leave(queue.take()[0].repository)
        after = self.queue()
        after.load(lambda entry: False)
        for name in ("o/old", "o/4", "o/5"):
            after.hold(name, 1)
        self.assertEqual(after.take()[1], "oldest")

    def test_the_turn_of_the_oldest_stays_open_until_its_checkout_is_here(self):
        queue = self.queue()
        self.wait(queue, "o/old", "low", hold=False)
        for number in range(7):
            self.wait(queue, "o/%d" % number, "high")
        whys = [queue.take()[1] for _ in range(6)]
        self.assertEqual(whys, ["best"] * 6, "a free place does not wait for a clone")
        queue.hold("o/old", 1)
        self.assertEqual((queue.take()[0].repository, queue.take()[0].repository), ("o/old", "o/6"))

    def test_only_one_that_fits_the_place_and_has_its_checkout_gets_it(self):
        queue = self.queue()
        self.wait(queue, "o/model", "high")
        self.wait(queue, "o/gone", "high", hold=False)
        self.wait(queue, "o/plain", "low")
        entry, why = queue.take(lambda one: one.repository != "o/model")
        self.assertEqual((entry.repository, why), ("o/plain", "best"))
        self.assertIsNone(queue.take(lambda one: one.repository != "o/model"))
        self.assertEqual(len(queue), 2)

    def test_what_the_events_say(self):
        queue = self.queue()
        entry = queue.add("o/x", ["low", "high", "middle", "low"])
        self.assertIs(queue.entry("O/x"), entry)
        self.assertEqual(queue.told(entry), {"promise": round(entry.promise, 3), "kinds": ["high", "middle", "low"], "waiting": 1})
        self.assertEqual(entry.promise, self.table.promise(["high", "middle", "low"]))


class StockTests(QueueCase):
    """Those whose packages lie in the common store go before others, as far as a program says who they are."""

    def list_of(self, at, **ready):
        path = Path(self.path).with_name("stocked.json")
        path.write_text(json.dumps({"at": at, "ready": {f"O/{name}": revision for name, revision in ready.items()}}), encoding="utf-8")
        return promise.Stock(path, clock=lambda: self.now)

    def order(self, stock):
        queue = promise.BuildQueue(self.path, self.table, clock=lambda: self.now, stock=stock)
        for name, kind in (("a", "good/-/OTHER"), ("b", "fair/-/OTHER"), ("c", "poor/-/OTHER")):
            queue.add(f"o/{name}", [kind], revision="r1")
        names = [entry.repository[2:] for entry in queue.soon(3)]
        said = queue.told(queue.entry("o/b"))
        Path(self.path).unlink()
        return "".join(names), said.get("stocked")

    def test_one_that_is_ready_goes_before_one_that_promises_a_little_more(self):
        rate = {name: self.table.promise([f"{name}/-/OTHER"]) for name in ("good", "fair", "poor")}
        self.assertLess(rate["good"] * promise.NOT_STOCKED, rate["fair"], "the table of this test")
        self.assertEqual(self.order(None), ("abc", None))
        self.assertEqual(self.order(self.list_of(self.now, b="r1")), ("bac", True))
        self.assertEqual(self.order(self.list_of(self.now, a="r1", b="r1", c="r1")), ("abc", True))
        self.assertEqual(self.order(self.list_of(self.now, b="r0")), ("abc", False), "of another revision")

    def test_a_list_that_nobody_keeps_up_changes_nothing(self):
        self.assertEqual(self.order(self.list_of(self.now - promise.STOCK_LIST_S - 1, b="r1")), ("abc", None))
        for text in ("", "{", "[]", '{"at": 1}', '{"at": "x", "ready": {}}', '{"at": 1e12, "ready": []}'):
            stock = self.list_of(self.now)
            stock.path.write_text(text, encoding="utf-8")
            self.assertEqual(self.order(stock), ("abc", None), text)
        self.assertEqual(self.order(promise.Stock(Path(self.path).with_name("none.json"))), ("abc", None))

    def test_a_build_waits_for_its_packages_while_somebody_fetches_them(self):
        """It would fetch them itself, slower and with its place in its hands."""
        stock = self.list_of(self.now)

        def tell(ready, *alone):
            told = {"at": self.now, "ready": dict.fromkeys(ready, "r1"), "alone": dict.fromkeys(alone, "r1")}
            stock.path.write_text(json.dumps(told | {"n": len(ready) * 100 + len(alone)}), encoding="utf-8")

        queue = promise.BuildQueue(self.path, self.table, clock=lambda: self.now, stock=stock)
        names = [f"o/{name}" for name in "abcdefgh"]
        for name in names:
            self.now += 1
            queue.add(name, ["good/-/OTHER"], revision="r1")
            queue.hold(name, 1)

        def taken():
            got = []
            while (one := queue.take()) is not None:
                got.append(one[0].repository)
            return got

        # Nobody has said anything of `h`: it is new, and the list will tell.
        tell(["o/c"], "o/d", "o/e", "o/f", "o/g")
        self.assertEqual(sorted(taken()), ["o/c", "o/d", "o/e", "o/f"], f"one ready, {promise.FETCH_THEMSELVES} that nobody can help")
        tell(["o/c", "o/a"], "o/d", "o/e", "o/f", "o/g")
        self.assertEqual(taken(), ["o/a"])
        queue.leave("o/e")
        self.assertEqual(taken(), ["o/g"])
        # One that is built and waits for the model takes nothing of the line: three of them kept all others waiting.
        tell(["o/c", "o/a"], "o/d", "o/f", "o/g", "o/h")
        self.assertEqual(taken(), [])
        queue.fetched("O/d")
        self.assertEqual(taken(), ["o/h"])
        # Nobody keeps the list up any more: everybody fetches for himself again.
        self.now += promise.STOCK_LIST_S + 1
        self.assertEqual(taken(), ["o/b"])

    def test_who_promises_nothing_gets_no_place_before_others_and_makes_room(self):
        stock = self.list_of(self.now, nothing="r1", old="r1")
        told = json.loads(stock.path.read_text(encoding="utf-8")) | {"alone": {}}
        stock.path.write_text(json.dumps(told), encoding="utf-8")
        queue = promise.BuildQueue(self.path, self.table, clock=lambda: self.now, stock=stock)
        for name in ("old", "nothing", "good"):
            self.now += 1
            queue.add(f"o/{name}", ["good/-/OTHER"], revision="r1")
            queue.hold(f"o/{name}", 1)
        for name in ("old", "nothing"):
            queue.entry(f"o/{name}").promise = promise.LEAST_PROMISE / 2
        # The good one waits for its packages, and the others would take the line and the disk from it.
        self.assertIsNone(queue.take())
        self.assertEqual(queue.outdone(3 + promise.READY_AHEAD + 1), [], "there is room")
        self.assertEqual(sorted(entry.repository for entry in queue.outdone(3 + promise.READY_AHEAD)), ["o/nothing", "o/old"])
        self.assertEqual((queue.names(), "o/old" in queue), (["o/good"], False))
        # Alone they are better than nothing.
        queue.leave("o/good")
        queue.add("o/old", ["good/-/OTHER"], revision="r1").promise = 0.0
        queue.hold("o/old", 1)
        self.assertEqual(queue.take()[0].repository, "o/old")

    def test_who_would_take_much_of_the_line_for_little_makes_room(self):
        stock = self.list_of(self.now)
        told = {"at": self.now, "ready": {}, "alone": {}, "mb": {"O/Large": 400.0, "o/small": 20.0, "o/better": 400.0}}
        stock.path.write_text(json.dumps(told), encoding="utf-8")
        queue = promise.BuildQueue(self.path, self.table, clock=lambda: self.now, stock=stock)
        for name, rate in (("large", 0.05), ("small", 0.05), ("better", 0.5), ("unknown", 0.05)):
            queue.add(f"o/{name}", ["good/-/OTHER"], revision="r1").promise = rate
            queue.hold(f"o/{name}", 1)
        self.assertEqual((queue.told(queue.entry("o/large"))["lack_mb"], "lack_mb" in queue.told(queue.entry("o/unknown"))), (400.0, False))
        self.assertEqual(queue.outdone(5 + promise.READY_AHEAD), [], "there is room")
        self.assertEqual([entry.repository for entry in queue.outdone(4 + promise.READY_AHEAD)], ["o/large"])
        self.now += promise.STOCK_LIST_S + 1
        self.assertIsNone(stock.lack("o/better"), "nobody keeps the list up any more")

    def test_all_get_their_checkout_while_somebody_fetches_packages(self):
        """What a build needs is in the lock files, and those are in the checkout."""
        def made(stock, most_gb):
            queue = promise.BuildQueue(self.path, self.table, clock=lambda: self.now, stock=stock)
            for number in range(9):
                queue.add(f"o/{number}", ["good/-/OTHER"], revision="r1").promise = number / 10
                queue.let_go(f"o/{number}")
            queue.entry("o/7").again_at = self.now + 60
            out = []
            while (entry := queue.make(most_gb)) is not None:
                out.append(entry.repository)
                queue.hold(entry.repository, 1024 ** 3)
            Path(self.path).unlink()
            return out

        near = ["o/8", "o/6", "o/5"]
        self.assertEqual(made(None, 100), near, "nobody reads the others")
        self.assertEqual(made(self.list_of(self.now), 100), [*near, "o/4", "o/3", "o/2", "o/1", "o/0"], "o/7 failed and waits")
        self.assertEqual(made(self.list_of(self.now), 5), [*near, "o/4"], "until most of the space is taken")

    def test_the_oldest_still_gets_every_fifth_place(self):
        queue = promise.BuildQueue(self.path, self.table, clock=lambda: self.now, stock=self.list_of(self.now, **{f"n{k}": "r1" for k in range(9)}))
        queue.add("o/first", ["poor/-/OTHER"], revision="r1")
        for k in range(9):
            self.now += 1
            queue.add(f"o/n{k}", ["good/-/OTHER"], revision="r1")
        self.assertEqual([entry.repository for entry in queue.soon(5)][4], "o/first")


class FileTests(QueueCase):
    def read(self):
        return json.loads(self.path.read_text(encoding="utf-8"))

    def test_every_change_is_in_a_file_that_nobody_else_reads(self):
        queue = self.queue()
        queue.add("o/1", ["high"], revision="a" * 40, version="v1", about={"stars": 3})
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        kept = self.read()["waiting"][0]
        self.assertEqual({name: kept[name] for name in ("repository", "revision", "version", "kinds", "since", "about")},
                         {"repository": "o/1", "revision": "a" * 40, "version": "v1", "kinds": ["high"], "since": self.now, "about": {"stars": 3}})
        queue.hold("o/1", 1)
        queue.take()
        self.assertEqual(self.read()["waiting"][0]["taken_at"], self.now)
        queue.put_back("o/1")
        self.assertEqual(self.read()["waiting"][0]["taken_at"], 0)
        queue.leave("o/1")
        self.assertEqual(self.read()["waiting"], [])
        self.assertEqual([path.name for path in self.dir.iterdir()], ["queue.json"])

    def test_a_pass_that_is_killed_at_any_step_loses_nothing(self):
        # The file is replaced at once, so a kill leaves what stood there before a step or after it.
        steps = [lambda q: q.add("o/1", ["low"]), lambda q: q.hold("o/1", 1), lambda q: q.add("o/2", ["high"]),
                 lambda q: q.hold("o/2", 1), lambda q: q.take(), lambda q: q.leave("o/2"), lambda q: q.take(), lambda q: q.leave("o/1")]
        waits = [[], ["o/1"], ["o/1"], ["o/2", "o/1"], ["o/2", "o/1"], ["o/2", "o/1"], ["o/1"], ["o/1"], []]
        copy = self.dir / "after.json"
        for killed_in_a_write in (False, True):
            copy.unlink() if copy.exists() else None
            queue = self.queue(path=self.dir / ("%s.json" % killed_in_a_write))
            for number, step in enumerate([lambda q: None] + steps):
                step(queue)
                if queue.path.exists():
                    shutil.copyfile(str(queue.path), str(copy))
                if killed_in_a_write:
                    (self.dir / "after.json.tmp").write_text('{"schema": 1, "wait', encoding="utf-8")
                after = self.queue(path=copy)
                self.assertEqual(after.load(lambda entry: False), [])
                self.assertEqual([entry.repository for entry in after.soon(9)], waits[number], "after step %d" % number)
                self.assertEqual(after.error, "")

    def test_a_change_that_cannot_be_written_is_known_to_this_pass_and_written_with_the_next(self):
        queue = self.queue()
        queue.add("o/1", ["low"])
        with mock.patch.object(promise.os, "replace", side_effect=OSError(28, "full")):
            queue.add("o/2", ["high"])
        self.assertEqual((queue.error, len(queue), len(self.read()["waiting"])), ("OSError", 2, 1))
        queue.add("o/3", ["high"])
        self.assertEqual((queue.error, len(self.read()["waiting"])), ("", 3))

    def test_what_was_in_work_waits_again_and_what_was_finished_does_not(self):
        queue = self.queue()
        for name in ("o/work", "o/done", "o/stopped", "o/waits"):
            self.wait(queue, name, "high")
        for name in ("o/work", "o/done", "o/stopped"):
            queue.take(lambda entry, name=name: entry.repository == name)
        queue.put_back("o/stopped")                         # the pass was told to stop
        after = self.queue()
        self.assertEqual(after.load(lambda entry: entry.repository == "o/done"), [])
        self.assertEqual({entry.repository: entry.lost for entry in after.soon(9)}, {"o/work": 1, "o/stopped": 0, "o/waits": 0})
        self.assertNotIn("o/done", after)
        self.assertIn("O/Work", after, "GitHub does not tell names apart by their case")
        self.assertIsNone(after.take(), "a checkout does not outlive its pass")

    def test_one_that_was_built_when_three_passes_were_killed_falls_out(self):
        queue = self.queue()
        self.wait(queue, "o/kills", "high")
        for count in range(1, promise.MAX_LOST + 1):
            queue.hold("o/kills", 1)
            self.assertEqual(queue.take()[0].repository, "o/kills")
            queue = self.queue()
            fallen = queue.load(lambda entry: False)
            self.assertEqual([(entry.repository, why) for entry, why in fallen], [] if count < promise.MAX_LOST else [("o/kills", "lost")])
            # A new scan of it does not make it forgotten.
            if count < promise.MAX_LOST:
                self.assertEqual(queue.add("o/kills", ["high"]).lost, count)
        self.assertEqual(len(queue), 0)

    def test_one_that_waits_for_more_than_two_weeks_falls_out(self):
        queue = self.queue()
        self.wait(queue, "o/old", "low")
        self.now += 10 * DAY
        self.wait(queue, "o/young", "low")
        self.assertEqual(queue.expired(), [])
        self.now += 4 * DAY + 1
        self.assertEqual([entry.repository for entry in queue.expired()], ["o/old"])
        self.assertEqual([entry.repository for entry in queue.soon(9)], ["o/young"])
        self.now += 14 * DAY
        self.assertEqual([(entry.repository, why) for entry, why in self.queue().load(lambda entry: False)], [("o/young", "expired")])

    def test_a_table_that_is_learned_while_the_pass_works_is_taken(self):
        learned = self.dir / "learned.json"

        def write(**rates):
            learned.write_text(json.dumps({"kinds": kinds(**rates).kinds}), encoding="utf-8")

        with mock.patch.dict(os.environ, {"SPECTOR_PROMISE": str(learned)}):
            built_in = promise.Table.load().kinds
            self.assertEqual(built_in, promise.Table.load(Path(promise.__file__).with_name("promise.json")).kinds, "there is none yet")
            write(high=30, low=1)
            queue = promise.BuildQueue(self.path, clock=lambda: self.now)
            for name, kind in (("o/a", "high"), ("o/b", "low")):
                self.wait(queue, name, kind)
            self.assertFalse(queue.learned())
            self.assertEqual([entry.repository for entry in queue.soon(2)], ["o/a", "o/b"])
            write(high=1, low=30, more=2)
            self.assertTrue(queue.learned())
            self.assertFalse(queue.learned(), "once for each table")
            self.assertEqual([entry.repository for entry in queue.soon(2)], ["o/b", "o/a"])
            learned.write_text("{", encoding="utf-8")
            queue.learned()
            self.assertEqual(queue.table.kinds, built_in, "a broken one is as good as none")
            self.assertFalse(self.queue().learned(), "a table that was given stays")

    def test_a_new_version_brings_its_own_table(self):
        queue = self.queue()
        self.wait(queue, "o/1", "low")
        self.wait(queue, "o/2", "high")
        after = self.queue(kinds(high=1, low=30))
        after.load(lambda entry: False)
        self.assertEqual([entry.repository for entry in after.soon(2)], ["o/1", "o/2"])

    def test_a_damaged_file_is_kept_aside_and_ends_no_pass(self):
        for text in ("", "[]", '{"since_oldest": 0}', '{"since_oldest": "x", "waiting": []}'):
            self.path.write_text(text, encoding="utf-8")
            queue = self.queue()
            self.assertEqual((queue.load(lambda entry: False), len(queue)), ([], 0))
            self.assertTrue(queue.error)
            self.assertEqual((self.dir / "queue.json.damaged").read_text(encoding="utf-8"), text)
            queue.add("o/1", ["high"])
            self.assertEqual(queue.error, "")
        kept = self.read()                                  # written by a version that knew more
        kept["waiting"][0]["later"] = 1
        self.path.write_text(json.dumps(kept), encoding="utf-8")
        queue = self.queue()
        queue.load(lambda entry: False)
        self.assertIn("o/1", queue)

    def test_one_that_is_scanned_again_keeps_its_turn(self):
        queue = self.queue()
        first = self.wait(queue, "o/1", "low")
        self.wait(queue, "o/2", "low")
        again = queue.add("O/1", ["high"], revision="b" * 40)
        self.assertEqual((again.since, len(queue)), (first.since, 2))
        self.assertGreater(again.promise, first.promise)


class CheckoutTests(QueueCase):
    def test_both_limits_hold_the_scan_back(self):
        queue = self.queue()
        self.assertTrue(queue.room(0, 3, 10))
        self.assertFalse(queue.room(3, 3, 10), "each that is scanned now may have to wait too")
        queue.add("o/1", ["high"])
        queue.hold("o/1", 6 * 1024 ** 3)
        self.assertTrue(queue.room(1, 3, 10))
        self.assertFalse(queue.room(2, 3, 10))
        queue.add("o/2", ["high"])
        queue.hold("o/2", 4 * 1024 ** 3)
        self.assertEqual(queue.held_gb(), 10.0)
        self.assertFalse(queue.room(0, 3, 10))
        queue.take()
        self.assertTrue(queue.room(0, 3, 10), "what is built counts no longer")
        self.assertFalse(queue.room(0, 1, 10))
        self.assertTrue(queue.room(0, 1, 10, lambda _entry: False), "nor does one that no place is of use to")

    def test_the_checkouts_of_the_next_three_are_made_ready(self):
        queue = self.queue()
        for number in range(5):
            self.wait(queue, "o/low%d" % number, "low", hold=False)
        for number in range(2):
            self.wait(queue, "o/high%d" % number, "high", hold=False)
        made = [queue.make() for _ in range(4)]
        self.assertTrue(queue.making("o/high0"))
        self.assertEqual([entry and entry.repository for entry in made], ["o/high0", "o/high1", "o/low0", None])
        queue.add("o/high1", ["high"])
        self.assertTrue(queue.making("o/high1"), "it was scanned, but nobody said yet where its checkout is")
        self.assertIsNone(queue.make())
        # They are scanned again, and count once.
        self.assertTrue(queue.room(3, 8, 10))
        self.assertFalse(queue.room(3, 7, 10))
        queue.hold("o/high0", 1)
        self.assertFalse(queue.making("o/high0"))
        self.assertEqual(queue.take()[0].repository, "o/high0")
        self.assertEqual(queue.make().repository, "o/low1")

    def test_those_whose_checkout_is_on_the_disk_are_all_made_ready(self):
        queue = self.queue()
        for number in range(6):
            self.wait(queue, "o/%d" % number, "low", hold=False)
        self.assertEqual(queue.names(), ["o/%d" % number for number in range(6)])
        queue.left_here(["O/5", "o/1", "o/gone"])
        made = [queue.make() for _ in range(5)]
        self.assertEqual([entry and entry.repository for entry in made], ["o/0", "o/1", "o/2", "o/5", None])
        # One that gives its checkout back is cloned at its turn again.
        for name in ("o/0", "o/1", "o/2", "o/5"):
            queue.hold(name, 1)
        self.assertEqual((queue.give_back().repository, queue.make()), ("o/5", None))

    def test_the_oldest_is_made_ready_before_its_place_is_free(self):
        queue = self.queue()
        self.wait(queue, "o/old", "low", hold=False)
        for number in range(9):
            self.wait(queue, "o/%d" % number, "high")
        self.assertIsNone(queue.make())
        for _ in range(2):
            queue.take()
        self.assertEqual(queue.make().repository, "o/old", "its place is the third from now")

    def test_a_checkout_that_does_not_come_is_tried_three_times_and_an_outage_of_an_hour_costs_nobody(self):
        queue = self.queue()
        self.wait(queue, "o/1", "high", hold=False)
        tries, began = [], self.now
        for pause in (*promise.RETRY_S, None):
            self.assertEqual(queue.make().repository, "o/1")
            tries.append((queue.failure("o/1"), self.now - began))
            self.assertIsNone(queue.make(), "not at once: the line may be away")
            if pause is not None:
                self.now += pause - 1
                self.assertIsNone(queue.make())
                self.now += 1
        self.assertEqual([again for again, _after in tries], [True, True, False])
        self.assertGreater(tries[-1][1], 3600)
        self.assertFalse(queue.failure("o/unknown"))

    def test_when_the_line_is_away_nobody_falls_out_and_the_next_ones_are_made_ready_meanwhile(self):
        queue = self.queue()
        for number in range(6):
            self.wait(queue, "o/%d" % number, "high", hold=False)
        for number in range(4):
            self.assertEqual(queue.make().repository, "o/%d" % number)
            self.assertTrue(queue.failure("o/%d" % number))
        self.assertEqual([queue.make().repository, queue.make().repository, queue.make(), len(queue)], ["o/4", "o/5", None, 6])
        again = self.queue()
        self.assertEqual((again.load(lambda entry: False), again.make().repository), ([], "o/4"), "the next pass knows it too")
        self.now += promise.RETRY_S[0]
        self.assertEqual(again.make().repository, "o/0")

    def test_the_least_promising_gives_its_checkout_back_and_none_whose_turn_is_near(self):
        queue = self.queue()
        for name, kind in (("o/a", "high"), ("o/b", "high"), ("o/c", "middle"), ("o/d", "middle"), ("o/e", "low")):
            self.wait(queue, name, kind)
        self.assertEqual(queue.give_back().repository, "o/e")
        self.assertEqual(queue.give_back().repository, "o/d")
        self.assertIsNone(queue.give_back())
        self.assertEqual(len(queue), 5, "they go on waiting")
        self.assertEqual([queue.take()[0].repository for _ in range(3)], ["o/a", "o/b", "o/c"])
        self.assertIsNone(queue.take(), "the others are cloned again at their turn")

    def test_each_kind_of_place_has_its_next_ones_ready_and_they_keep_their_checkouts(self):
        plain = lambda entry: not entry.about.get("model")
        queue = promise.BuildQueue(self.path, self.table, clock=lambda: self.now, places=(promise.anyone, plain))
        for number in range(4):
            queue.add("o/model%d" % number, ["high"], about={"model": True})
            queue.let_go("o/model%d" % number)
            self.now += 1
        for number in range(5):
            self.wait(queue, "o/%d" % number, "low", hold=False)
        made = []
        while True:
            entry = queue.make()
            if entry is None:
                break
            made.append(entry.repository)
            queue.hold(entry.repository, 1)
        # The first three need the place with the model: those of the other place do not wait for that.
        self.assertEqual(made, ["o/model0", "o/model1", "o/model2", "o/0", "o/1", "o/2"])
        self.assertIsNone(queue.give_back(), "or it would be cloned again at once")
        self.assertEqual(queue.take(plain)[0].repository, "o/0")
        self.assertEqual(queue.make().repository, "o/3")

    def test_those_that_no_place_is_of_use_to_keep_no_space_from_the_others(self):
        plain = lambda entry: not entry.about.get("model")
        queue = promise.BuildQueue(self.path, self.table, clock=lambda: self.now, places=(promise.anyone, plain))
        for number in range(3):
            queue.add("o/model%d" % number, ["high"], about={"model": True})
            queue.hold("o/model%d" % number, 4 * 1024 ** 3)
            self.now += 1
        self.wait(queue, "o/plain", "low")
        self.assertFalse(queue.room(0, 9, 10), "the space is gone")
        # The model is away: the space of those that need it is for the others.
        self.assertTrue(queue.room(0, 9, 10, plain))
        self.assertEqual((queue.held_gb() > 12, queue.held_gb(plain) < 1), (True, True))
        self.assertEqual(sorted(queue.give_back(plain).repository for _ in range(3)), ["o/model0", "o/model1", "o/model2"])
        self.assertIsNone(queue.give_back(plain), "the turn of the other one is near")
        self.assertIsNone(queue.make(10, plain), "nobody clones for one that cannot go")
        # It is back.
        self.assertEqual(queue.make(10).repository, "o/model0")
        self.assertEqual(len(queue), 4)

    def test_only_the_most_promising_wait_for_a_lane_that_is_behind(self):
        model = lambda entry: bool(entry.about.get("model"))
        queue = self.queue()
        for number, kind in enumerate(("low", "high", "middle", "low")):
            queue.add("o/model%d" % number, [kind], about={"model": True})
            queue.hold("o/model%d" % number, 1)
            self.now += 1
        self.wait(queue, "o/plain", "low")
        self.assertEqual(queue.too_many(4, model), [])
        self.assertEqual([entry.repository for entry in queue.too_many(2, model)], ["o/model0", "o/model3"])
        self.assertEqual(sorted(queue.names()), ["o/model1", "o/model2", "o/plain"])

    def test_what_a_checkout_takes(self):
        (self.dir / "x" / "y").mkdir(parents=True)
        (self.dir / "x" / "y" / "file").write_bytes(b"1" * 50000)
        os.symlink("/", str(self.dir / "x" / "link"))
        self.assertGreaterEqual(promise.folder_bytes(self.dir / "x"), 50000)
        self.assertLess(promise.folder_bytes(self.dir / "x"), 200000, "a link is not followed")


class LearnTests(QueueCase):
    def write(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")

    def learn(self, engine, *arguments):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(promise.main(["learn", engine, str(self.dir / "table.json"), *map(str, arguments)]), 0)
        said = out.getvalue() + (self.dir / "table.json").read_text(encoding="utf-8")
        self.assertNotIn("secret", said, "no name of a repository")
        return promise.Table.load(self.dir / "table.json").kinds, out.getvalue()

    def test_a_repository_counts_once_and_the_campaign_four_times(self):
        builds = [promise.Build("secret__a", {"x/u/GET": False, "x/u/POST": False}, [], 1),
                  promise.Build("Secret__A", {"x/u/GET": True}, ["x/u/GET"], 1), promise.Build("secret__b", {"y/u/GET": False}, [], 1)]
        merged = promise.once(builds)
        self.assertEqual([build.kinds for build in merged], [{"x/u/GET": True, "x/u/POST": False}, {"y/u/GET": False}])
        table = promise.learn(merged + [promise.Build("secret__c", {"x/n/GET": True}, [], promise.CAMPAIGN_WEIGHT)])
        self.assertEqual({kind: table.kinds[kind] for kind in ("", "x", "x/u", "x/u/POST", "y")},
                         {"": (6, 5), "x": (5, 5), "x/u": (1, 1), "x/u/POST": (1, 0), "y": (1, 0)})

    def test_the_records_of_jsspector(self):
        run = self.dir / "js" / "runs" / "one"
        found = {"class": "ssrf", "auth": "none-detected", "entry": "GET /secret", "severity": "high"}
        ends = {"verified": {"outcome": "verified"}, "no": {"outcome": "not-reproduced"}, "left": {"outcome": "skipped", "reason": "no input was supplied"},
                "start": {"outcome": "skipped", "reason": "the app could not be launched: secret"}}
        self.write(run / "reports" / "o__a.secret.no-ai.verified.json", {"findings": [dict(found, exploitation=ends["no"])]})
        self.write(run / "reports" / "o__a.secret.rescue.verified.json", {"findings": [dict(found, exploitation=ends["verified"])]})
        self.write(run / "reports" / "o__b.ai.verified.json", {"findings": [
            dict(found, exploitation=ends["start"]), dict(found, **{"class": "xss"}, exploitation=ends["left"]),
            dict(found, **{"class": "sql"}, exploitation=ends["no"], undrivable="secret"),
            dict(found, **{"class": "redos"}, exploitation={"outcome": "skipped", "reason": "not attempted after an earlier one"})]})
        # The watchdog ended this one: its scan says what was attacked.
        self.write(run / "reports" / "o__c.static.json", {"findings": [dict(found, auth="user")]})
        self.write(run / "events.jsonl", "".join(json.dumps(event) + "\n" for event in (
            {"type": "verification_finished", "repository": "o/c", "outcome": "failed", "message": "verify-startup-timeout"},
            {"type": "verification_finished", "repository": "o/b", "outcome": "failed", "message": "verify-startup-timeout"})) + "{broken\n")
        self.write(run / "reports" / "o__d.ai.verified.json", "{broken")
        table, said = self.learn("jsspector", "--old", self.dir / "js", "--campaign", self.dir / "none")
        self.assertIn("old: 3 repositories built, 1 proven\ncampaign: 0 repositories built, 0 proven\n", said)
        self.assertEqual(table, {"": (3, 1), "ssrf": (3, 1), "ssrf/none-detected": (2, 1), "ssrf/none-detected/GET": (2, 1),
                                 "xss": (1, 0), "xss/none-detected": (1, 0), "xss/none-detected/GET": (1, 0),
                                 "ssrf/user": (1, 0), "ssrf/user/GET": (1, 0)})

    def test_what_was_known_before_counts_a_quarter(self):
        before = self.dir / "before.json"
        self.write(before, {"kinds": {"": [100, 8], "old/-/GET": [40, 4]}})
        run = self.dir / "js" / "runs" / "one"
        self.write(run / "reports" / "o__a.ai.verified.json", {"findings": [
            {"class": "ssrf", "auth": "user", "entry": "GET /secret", "exploitation": {"outcome": "verified"}}]})
        table, _said = self.learn("jsspector", "--campaign", self.dir / "js", "--onto", before)
        self.assertEqual({kind: table[kind] for kind in ("", "ssrf", "old/-/GET")}, {"": (29, 6), "ssrf": (4, 4), "old/-/GET": (10, 1)})
        self.assertFalse((self.dir / "table.json.part").exists())

    def test_the_records_of_the_codeql_adapter(self):
        state = self.dir / "cq"
        events = [{"type": "run_started", "run": "r1", "options": {"language": "Rust"}}, {"type": "repo_queued", "run": "r1", "repository": "o/a"},
                  {"type": "run_started", "run": "r2", "options": {"language": "Go,Java"}},
                  {"type": "repo_queued", "run": "r2", "repository": "o/b", "language": "Go"}]
        self.write(state / "events.jsonl", "".join(json.dumps(event) + "\n" for event in events))
        for run, slug, end in (("r1", "o__a", {"outcome": "verified"}),
                               ("r2", "o__b", {"outcome": "skipped", "reason": "the application could not be built: secret"})):
            reports = state / "runs" / run / "reports"
            self.write(reports / (slug + ".candidates.json"), {"candidates": [
                {"fingerprint": "1", "class": "ssrf", "entry": {"kind": "http", "method": "GET", "route": "/secret"}},
                {"fingerprint": "2", "class": "xss", "entry": {"kind": "request"}, "undrivable": "secret"},
                {"fingerprint": "3", "class": "redos", "entry": {"kind": "request"}}]})
            self.write(reports / (slug + ".verified.json"), {"findings": [
                {"fingerprint": "1", "exploitation": end}, {"fingerprint": "2", "exploitation": {"outcome": "verified"}},
                {"fingerprint": "3", "exploitation": {"outcome": "skipped", "reason": "not attempted"}}]})
        table, said = self.learn("codeql", "--campaign", state)
        self.assertIn("campaign: 2 repositories built, 1 proven\n", said)
        self.assertEqual(table, {"": (8, 4), "ssrf": (8, 4), "ssrf/rust": (4, 4), "ssrf/rust/GET": (4, 4), "ssrf/go": (4, 0), "ssrf/go/GET": (4, 0)})


if __name__ == "__main__":
    unittest.main()
