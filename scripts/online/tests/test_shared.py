"""What JSSpector, PySpector and the CodeQL adapter do alike: the pause of the model, the feed of
lists, the newest commit of a repository and the findings that are known already.
The text of these tests is the same in all three, like the part of `resources.py` they test."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ONLINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ONLINE))

import resources  # noqa: E402


class SharedCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        shared = mock.patch.dict(os.environ, {"SPECTOR_SHARED": str(self.dir / "shared")})
        shared.start()
        self.addCleanup(shared.stop)

    def script(self, name, text):
        path = self.dir / name
        path.write_text("#!/bin/sh\n" + text, encoding="utf-8")
        path.chmod(0o755)
        return path


class ModelPauseTests(SharedCase):
    def test_the_pause_one_scanner_records_holds_for_the_others(self):
        mine, other = resources.ModelPause("jsspector"), resources.ModelPause("codeql")
        self.assertEqual(other.until(), 0.0)
        until = int(time.time()) + 3600
        self.assertEqual(mine.set(until, "usage limit"), until)
        self.assertEqual(other.until(), until)
        written = json.loads((self.dir / "shared" / "model-pause.json").read_text(encoding="utf-8"))
        self.assertLess(abs(written.pop("since") - time.time()), 5)
        self.assertEqual(written, {"until": until, "reason": "usage limit", "by": "jsspector"})
        self.assertEqual([path.name for path in (self.dir / "shared").iterdir()], ["model-pause.json"], "nothing half written")

    def test_a_pause_is_not_shortened_and_ends_by_itself(self):
        pause = resources.ModelPause("x")
        later = int(time.time()) + 7200
        pause.set(later, "usage limit")
        self.assertEqual(pause.set(time.time() + 60, "usage limit"), later)
        self.assertEqual(pause.until(), later)
        with mock.patch.object(resources.time, "time", return_value=later + 1.0):
            self.assertEqual(pause.until(), 0.0)

    def test_a_damaged_file_or_an_absurd_time_is_no_pause(self):
        pause = resources.ModelPause("x")
        (self.dir / "shared").mkdir()
        for text in ("", "[]", '{"until": "soon"}', '{"until": NaN}', '{"until": %d}' % (time.time() + 90 * 86400)):
            pause.path().write_text(text, encoding="utf-8")
            self.assertEqual(pause.until(), 0.0, text)
        self.assertLessEqual(pause.set(time.time() + 90 * 86400, "x"), time.time() + resources.MODEL_PAUSE_MAX_S)
        self.assertGreater(pause.until(), 0.0, "and a real one replaces it")

    def test_without_a_shared_folder_nothing_is_read_or_written(self):
        with mock.patch.dict(os.environ, {"SPECTOR_SHARED": ""}):
            pause = resources.ModelPause("x")
            self.assertGreater(pause.set(time.time() + 60, "usage limit"), time.time())
            self.assertEqual(pause.until(), 0.0)
        self.assertEqual(list(self.dir.iterdir()), [])


class ModelTroubleTests(SharedCase):
    """What the three scanners do alike when the model gives no answer."""

    def test_the_word_for_what_a_failed_call_prints(self):
        for said, code, word in (
            ("API Error: 401 {\"type\":\"error\"}", 1, "login"),
            ("Failed to authenticate. API Error: 403", 1, "login"),
            ("Invalid API key \u00b7 Please run /login", 1, "login"),
            ("OAuth token has expired", 1, "login"),
            ("API Error: 402 budget_exhausted", 1, "budget"),
            ("Your credit balance is too low", 1, "budget"),
            ("API Error: 529 Overloaded", 1, "network"),
            ("API Error: Connection error.", 1, "network"),
            ("", 124, "network"),
            ("claude could not be run (exit 127)", 127, "program"),
            ("", -9, "program"),
            ("API Error: 429 rate_limit_error", 1, "limit"),
            ("You've hit your 5-hour limit \u00b7 resets 3pm", 1, "limit"),
            ("API Error: 404 model not found", 1, ""),
            ("Prompt is too long", 1, ""),
        ):
            self.assertEqual(resources.model_reason(said, code), word, said or code)

    def test_a_trouble_ends_only_with_an_answer_and_one_process_asks_for_all(self):
        mine, other = resources.ModelPause("jsspector"), resources.ModelPause("codeql")
        mine.set(time.time() + 600, "login")
        since = mine.record()["since"]
        self.assertEqual((other.due(), other.claim()), ({}, {}), "its time is not over")
        later = time.time() + 601
        with mock.patch.object(resources.time, "time", return_value=later):
            self.assertEqual(other.until(), 0.0)
            self.assertEqual(other.claim()["reason"], "login")
            self.assertEqual((mine.claim(), mine.until()), ({}, int(later + resources.MODEL_HOLD_S)),
                             "the others wait while it asks")
            other.set(later + 600, "network")
            self.assertEqual((mine.record()["reason"], mine.record()["since"]), ("network", since))
            other.end()
        self.assertEqual(mine.record(), {})

    def test_an_answer_says_nothing_of_a_limit_or_of_a_word_it_does_not_know(self):
        pause = resources.ModelPause("x")
        for word in ("limit", "usage limit", "no funds"):
            pause.path().unlink(missing_ok=True)
            pause.set(time.time() + 600, word)
            pause.end()
            self.assertEqual(pause.record()["reason"], word)
        # A limit met while another asks the tiny question for a trouble stays.
        pause.path().write_text(json.dumps({"until": int(time.time() - 1), "reason": "login"}), encoding="utf-8")
        self.assertEqual(pause.claim()["reason"], "login")
        resources.ModelPause("jsspector").set(time.time() + 16 * 3600, "limit")
        pause.end()
        self.assertEqual(pause.record()["reason"], "limit")

    def test_a_record_from_long_ago_is_forgotten_and_one_without_since_is_read(self):
        pause = resources.ModelPause("x")
        pause.path().parent.mkdir()
        pause.path().write_text(json.dumps({"until": time.time() - 9 * 86400, "reason": "login"}), encoding="utf-8")
        self.assertEqual(pause.record(), {})
        pause.path().write_text(json.dumps({"until": time.time() - 60, "reason": "budget"}), encoding="utf-8")
        self.assertEqual((pause.due()["reason"], pause.due()["since"]), ("budget", None))

    def test_of_many_who_find_a_trouble_due_only_one_asks(self):
        (self.dir / "shared").mkdir()
        (self.dir / "shared" / "model-pause.json").write_text(
            json.dumps({"until": int(time.time() - 1), "reason": "network", "since": 1}), encoding="utf-8")
        claimed = []
        threads = [threading.Thread(target=lambda: claimed.append(resources.ModelPause("x").claim()))
                   for _ in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len([record for record in claimed if record]), 1)


class ListFeedTests(SharedCase):
    def feed(self, text, **changes):
        settings = {"below": 5, "halt": self.dir / "halt", "pause_s": 60.0, **changes}
        return resources.ListFeed(str(self.script("next", 'echo asked >> "%s/asked"\n%s' % (self.dir, text))), **settings)

    def asked(self):
        path = self.dir / "asked"
        return len(path.read_text(encoding="utf-8").split()) if path.exists() else 0

    def test_the_next_list_is_asked_for_when_few_repositories_wait(self):
        listed = self.dir / "list one.txt"
        listed.write_text("o/r\n", encoding="utf-8")
        feed = self.feed('echo "a word before it"\necho "%s"\n' % listed)
        self.assertIsNone(feed.take(5))
        self.assertEqual(self.asked(), 0, "five wait: nothing is asked")
        self.assertEqual(feed.take(4), listed)
        self.assertEqual(feed.take(0), listed, "and again as soon as few wait")
        self.assertEqual((feed.open, feed.error), (True, ""))

    def test_the_command_that_has_none_is_asked_again_after_a_while(self):
        feed = self.feed("true\n")
        with mock.patch.object(resources.time, "monotonic", return_value=1000.0) as clock:
            self.assertIsNone(feed.take(0))
            clock.return_value = 1059.0
            self.assertIsNone(feed.take(0))
            self.assertEqual(self.asked(), 1)
            clock.return_value = 1060.0
            self.assertIsNone(feed.take(0))
        self.assertEqual((self.asked(), feed.open), (2, True), "the pass waits; it does not end")

    def test_the_halt_file_or_the_command_ends_it(self):
        feed = self.feed("true\n")
        (self.dir / "halt").touch()
        self.assertFalse(feed.open)
        self.assertIsNone(feed.take(0))
        self.assertEqual(self.asked(), 0)
        (self.dir / "halt").unlink()
        self.assertTrue(feed.open)
        over = self.feed("exit 3\n")
        self.assertIsNone(over.take(0))
        self.assertFalse(over.open)
        failed = self.feed("exit 1\n")
        self.assertIsNone(failed.take(0))
        self.assertTrue(failed.open, "another failure is no answer: it is asked again")

    def test_what_is_no_list_is_told(self):
        missing = self.feed("echo /nowhere/list.txt\n")
        self.assertIsNone(missing.take(0))
        self.assertIn("does not exist", missing.error)
        (self.dir / "torn.txt").write_bytes(b"o/a\n\xff\xfe\x00")
        torn = self.feed("echo %s\n" % (self.dir / "torn.txt"))
        self.assertIsNone(torn.take(0), "a list that cannot be read must not end the pass")
        self.assertIn("cannot be read", torn.error)
        self.assertTrue(torn.open)
        broken = resources.ListFeed(str(self.dir / "no-such-command"), 5, self.dir / "halt")
        self.assertIsNone(broken.take(0))
        self.assertEqual((broken.error, broken.open), ("FileNotFoundError", True))
        self.assertFalse(resources.ListFeed(None, 5, self.dir / "halt").open, "without a command there is one list")


class NewestCommitTests(SharedCase):
    def ask(self, text, name="o/r"):
        (self.dir / "bin").mkdir(exist_ok=True)
        self.script("bin/git", 'echo "$@" >> "%s/asked"\n%s' % (self.dir, text))
        with mock.patch.dict(os.environ, {"PATH": "%s:/usr/bin:/bin" % (self.dir / "bin"), "GITHUB_TOKEN": "secret"}):
            return resources.newest_commit(name)

    def test_git_names_the_commit_without_a_credential(self):
        commit = "a1" * 20
        self.assertEqual(self.ask('[ -z "$GITHUB_TOKEN" ] && printf "%s\\tHEAD\\n"\n' % commit), commit)
        self.assertEqual((self.dir / "asked").read_text(encoding="utf-8"), "ls-remote https://github.com/o/r.git HEAD\n")

    def test_no_answer_is_no_commit(self):
        for text in ("exit 128\n", "echo not-a-commit\n", "true\n"):
            self.assertEqual(self.ask(text), "", text)

    def test_a_name_that_is_none_is_not_asked(self):
        for name in ("o", "--upload-pack=x/y z", "o/r/x", "https://github.com/o/r"):
            self.assertEqual(self.ask("true\n", name), "")
        self.assertFalse((self.dir / "asked").exists())


class KnownFindingsTests(SharedCase):
    FINDING = {"fingerprint": "f1", "class": "ssrf", "file": "src/a.js", "function": "load", "sink": {"line": 7}}

    def test_a_decision_is_kept_by_fingerprint_and_not_by_repository(self):
        path = self.dir / "known-findings.json"
        known = resources.KnownFindings(path)
        known.add("O/App", "f1", "refuted")
        again = resources.KnownFindings(path)
        self.assertEqual(again.decision("o/app", self.FINDING), "refuted")
        self.assertEqual(again.decision("o/app", dict(self.FINDING, fingerprint="f2")), "", "another finding of it is new")
        self.assertEqual(again.decision("o/other", self.FINDING), "")
        again.add("o/app", "f1", "filed")
        again.add("o/app", "f1", "refuted")
        self.assertEqual(resources.KnownFindings(path).decision("o/app", self.FINDING), "filed", "what is filed stays filed")

    def test_an_issue_is_recognized_by_its_place(self):
        known = resources.KnownFindings(self.dir / "known-findings.json")
        self.assertEqual(known.hold([
            {"repository": "https://github.com/O/App.git",
             "snapshot": {"ruleId": "ssrf", "filePath": "src/a.js", "function": "load", "lineNumber": 3}},
            {"repository": "o/app", "identity": {"check_id": "xss", "path": "src/b.js", "start_line": 9}},
            {"repository": "o/nameless"}]), 2)
        self.assertEqual(known.decision("o/app", self.FINDING), "filed", "the lines above it moved, the function did not")
        self.assertEqual(known.decision("o/app", dict(self.FINDING, function="store")), "")
        self.assertEqual(known.decision("o/app", dict(self.FINDING, **{"class": "xss"})), "")
        self.assertEqual(known.decision("o/app", dict(self.FINDING, file="src/c.js")), "")
        self.assertEqual(known.decision("o/fork", self.FINDING), "")
        beside = {"fingerprint": "f3", "class": "xss", "file": "src/b.js", "function": "page", "sink": {"line": 9}}
        self.assertEqual(known.decision("o/app", beside), "filed", "an issue without a function: by its line")
        self.assertEqual(known.decision("o/app", dict(beside, sink={"line": 10})), "")
        known.hold([])
        self.assertEqual(known.decision("o/app", self.FINDING), "", "a new listing replaces the one before")


if __name__ == "__main__":
    unittest.main()
