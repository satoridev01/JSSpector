import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import controller  # noqa: E402
import preflight  # noqa: E402
import resources  # noqa: E402

def completed(stdout: str = "", returncode: int = 0, stderr: str = ""):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


class FakeRunner:
    """Answers each probe from a table keyed by the program and its first argument."""

    def __init__(self, **overrides):
        self.answers = {
            "docker": completed("29.2.1\n"),
            "claude": completed(json.dumps({"is_error": False, "result": "OK"})),
            "whoami": completed("Profile: scanner\nName: scanner-bot\n"),
            "import-fix": completed("Usage: satori issue import-fix [OPTIONS] REPORT\n"),
            # A new account: satori answers this text instead of JSON.
            "issues": completed("No issues found\n"),
            "advisories": completed('{\n  "total": 0,\n  "items": []\n}\n'),
            "local": completed("Report ID  exec-123\nReport     https://dashboard/exec-123\n"),
            "delete": completed("Report exec-123 deleted\n"),
            "rev-parse": completed("origin/main\n"),
            "push": completed("Done\n"),
            "git --version": completed("git version 2.43.0\n"),
            "gh": completed("gh version 2.83.0 (2026-10-01)\n"),
            "cargo": completed("cargo 1.93.0 (abc 2026-11-01)\n"),
            "jsspector": completed("jsspector 0.1.16\n"),
        }
        self.answers.update(overrides)
        self.calls: list[list[str]] = []
        self.cwds: dict[str, object] = {}

    def __call__(self, command, **kwargs):
        self.calls.append(command)
        program = Path(command[0]).name
        self.cwds[program] = kwargs.get("cwd")
        if program == "git":
            return self.answers["git --version" if command[1:] == ["--version"] else command[3]]
        if program.startswith("satori"):
            if command[1:] == ["issue", "import-fix", "--help"]:
                return self.answers["import-fix"]
            if "local" in command:
                return self.answers["local"]
            if command[-1] == "delete":
                return self.answers["delete"]
            return self.answers[command[-1] if command[-1] in ("issues", "advisories") else "whoami"]
        return self.answers[program]


def github(*logins):
    def fetch(token):
        if token.startswith("bad"):
            return 403, json.dumps({"message": "Sorry. Your account was suspended"})
        return 200, json.dumps({"login": logins[int(token[-1])]})

    return fetch


class PreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        which = mock.patch.object(preflight.shutil, "which", side_effect=lambda name: f"/bin/{name}")
        which.start()
        self.addCleanup(which.stop)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.credentials = Path(directory.name) / "credentials.yml"
        self.credentials.write_text("default:\n  token: x\nscanner:\n  token: y\n")

    def needs(self, **overrides) -> preflight.Needs:
        values = dict(
            github_tokens=("tok0", "tok1"),
            claude_models=("claude-sonnet-5-5", "claude-opus-5-5"),
            satori_profile="scanner",
            satori_writes=True,
            evolve=True,
            evolve_root=Path("/src/JSSpector"),
        )
        values.update(overrides)
        return preflight.Needs(**values)

    def probe(self, needs=None, runner=None, fetch=None) -> preflight.Report:
        return preflight.run(
            needs or self.needs(),
            runner=runner or FakeRunner(),
            fetch=fetch or github("account-a", "account-b"),
            credentials=self.credentials,
        )

    def check(self, report, name):
        return next(check for check in report.checks if check.name == name)

    def statuses(self, report):
        return {check.name: check.status for check in report.checks}

    def test_everything_reachable_is_ready(self) -> None:
        report = self.probe()
        self.assertTrue(report.ready)
        self.assertEqual(set(self.statuses(report).values()), {preflight.OK})
        text = preflight.render(report)
        self.assertIn("READY to start", text)
        self.assertIn("2 tokens valid: account-a, account-b", text)
        self.assertIn("as scanner-bot", text)
        self.assertIn("issues and advisories readable", text)
        self.assertIn("can create and delete reports", text)

    def test_unneeded_accounts_are_skipped_not_probed(self) -> None:
        runner = FakeRunner()
        report = self.probe(
            self.needs(
                claude_models=(),
                satori_profile=None,
                evolve=False,
            ),
            runner=runner,
        )
        self.assertTrue(report.ready)
        self.assertEqual(
            self.statuses(report),
            {
                "Tools": "ok",
                "Docker": "ok",
                "GitHub": "ok",
                "Claude": "skip",
                "Satori": "skip",
                "Git": "skip",
            },
        )
        self.assertEqual(
            sorted(Path(call[0]).name for call in runner.calls), ["docker", "gh", "git"]
        )

    def test_suspended_github_token_is_dropped_and_none_left_blocks(self) -> None:
        report = self.probe(self.needs(github_tokens=("tok0", "bad1")))
        github_check = self.check(report, "GitHub")
        self.assertTrue(report.ready)
        self.assertEqual(github_check.status, preflight.WARN)
        self.assertIn("suspended", github_check.detail)
        self.assertEqual(report.rejected_tokens, {"bad1"})

        report = self.probe(self.needs(github_tokens=("bad0",)))
        self.assertFalse(report.ready)
        report = self.probe(self.needs(github_tokens=()))
        self.assertFalse(report.ready)
        self.assertIn("60 anonymous calls", self.check(report, "GitHub").detail)

    def test_missing_satori_profile_is_caught_before_the_cli_falls_back(self) -> None:
        runner = FakeRunner()
        report = self.probe(self.needs(satori_profile="missing"), runner=runner)
        satori = self.check(report, "Satori")
        self.assertFalse(report.ready)
        self.assertIn("silently use the default account", satori.detail)
        self.assertFalse(any("whoami" in call for call in runner.calls))

    def test_unauthenticated_satori_profile_blocks(self) -> None:
        report = self.probe(runner=FakeRunner(whoami=completed("", 1, "Unauthorized")))
        self.assertFalse(report.ready)
        self.assertIn("not authenticated: Unauthorized", self.check(report, "Satori").detail)

    def test_the_issues_are_not_listed_again_on_the_same_day(self) -> None:
        for listed, collections in ((False, ["issues", "advisories"]), (True, ["advisories"])):
            runner = FakeRunner()
            satori = self.check(self.probe(self.needs(satori_was_listed=listed), runner=runner), "Satori")
            self.assertEqual(satori.status, preflight.OK)
            self.assertEqual([c[-1] for c in runner.calls if c[-1] in ("issues", "advisories")], collections)

    def test_a_slow_list_stops_nobody_whose_account_was_read_on_the_same_day(self) -> None:
        late = completed("ERROR: request to Satori timed out (ReadTimeout)\n", returncode=1)
        refused = completed("ERROR: 403 Forbidden\n", returncode=1)
        for answer, listed, state in ((late, True, preflight.OK), (late, False, preflight.FAIL), (refused, True, preflight.FAIL)):
            usual = FakeRunner()

            def runner(command, **options):
                return answer if command[-1] == "advisories" else usual(command, **options)

            satori = self.check(self.probe(self.needs(satori_was_listed=listed), runner=runner), "Satori")
            self.assertEqual(satori.status, state, satori)
            self.assertEqual("did not come in time" in satori.detail, state == preflight.OK)

    def test_a_line_that_is_full_for_a_moment_is_asked_again(self) -> None:
        for slow, state in ((2, preflight.OK), (3, preflight.FAIL)):
            asked = []
            usual = FakeRunner()

            def runner(command, **options):
                if command[-1] == "whoami":
                    asked.append(command)
                    if len(asked) <= slow:
                        return completed("ERROR: request to Satori timed out (ReadTimeout)\n", returncode=1)
                return usual(command, **options)

            satori = self.check(self.probe(self.needs(), runner=runner), "Satori")
            self.assertEqual((satori.status, len(asked)), (state, 3), satori)

    def test_old_satori_cli_without_import_fix_blocks_online_sync(self) -> None:
        runner = FakeRunner(**{"import-fix": completed("", 2, "No such command")})
        report = self.probe(runner=runner)
        self.assertFalse(report.ready)
        self.assertIn("does not support issue import-fix", self.check(report, "Satori").detail)
        self.assertFalse(any("whoami" in call for call in runner.calls))

    def test_satori_write_is_proven_by_creating_and_deleting_a_probe_report(self) -> None:
        runner = FakeRunner()
        report = self.probe(runner=runner)
        self.assertTrue(report.ready)
        local_call = next(call for call in runner.calls if "local" in call)
        self.assertNotIn("--json", local_call)
        self.assertEqual(
            [call[-3:] for call in runner.calls if "exec-123" in call], [["report", "exec-123", "delete"]]
        )

        # LOCAL uploads can be visible in listings a moment before the delete route sees them.
        base = FakeRunner()
        attempts = 0

        def eventually_deletable(command, **kwargs):
            nonlocal attempts
            if Path(command[0]).name.startswith("satori") and command[-1] == "delete":
                attempts += 1
                if attempts == 1:
                    base.calls.append(command)
                    return completed('{"status_code": 404, "detail": "Not found"}', 1)
            return base(command, **kwargs)

        with mock.patch.object(preflight.time, "sleep") as sleep:
            report = self.probe(runner=eventually_deletable)
        self.assertTrue(report.ready)
        self.assertEqual(attempts, 2)
        sleep.assert_called_once_with(2)

        # Reads pass but the plan refuses writes: exactly what a pass found out hours too late.
        refused = completed(
            '{"status_code": 403, "detail": "PRO plan or better is required"}', 1, "Started on"
        )
        runner = FakeRunner(local=refused)
        report = self.probe(runner=runner)
        satori = self.check(report, "Satori")
        self.assertFalse(report.ready)
        self.assertIn("cannot create reports: HTTP 403: PRO plan or better is required", satori.detail)
        self.assertIn("plan of that Satori account", satori.fix)
        self.assertFalse(any(call[-1] == "delete" for call in runner.calls))

        # A probe report that cannot be removed is reported, not hidden, and does not block.
        report = self.probe(runner=FakeRunner(delete=completed("", 1, "not found")))
        self.assertTrue(report.ready)
        self.assertIn("could not delete it", self.check(report, "Satori").detail)

        # A pass that never writes to Satori does not create anything.
        runner = FakeRunner()
        self.probe(self.needs(satori_writes=False), runner=runner)
        self.assertFalse(any("local" in call for call in runner.calls))

    def test_satori_error_reads_the_status_and_message(self) -> None:
        self.assertEqual(
            preflight.satori_error('Started\n{"status_code": 403, "detail": "PRO plan or better is required"}'),
            (403, "HTTP 403: PRO plan or better is required"),
        )
        self.assertEqual(preflight.satori_error("", "boom\n"), (None, "boom"))
        # The same error arrives on stderr, pretty-printed, for the `local` command.
        self.assertEqual(
            preflight.satori_error(
                "", 'Started\n{\n  "status_code": 403,\n  "detail": "PRO plan or better is required"\n}\n'
            ),
            (403, "HTTP 403: PRO plan or better is required"),
        )

    def test_satori_listing_the_controller_cannot_parse_blocks(self) -> None:
        report = self.probe(runner=FakeRunner(advisories=completed("Internal error\n")))
        self.assertFalse(report.ready)
        self.assertIn("cannot list advisories: no JSON listing", self.check(report, "Satori").detail)
        report = self.probe(runner=FakeRunner(issues=completed('{"total": 0}')))
        self.assertIn("no items array", self.check(report, "Satori").detail)
        self.assertTrue(preflight.satori_empty_listing("No issues found\n"))
        self.assertFalse(preflight.satori_empty_listing('{"items": []}'))

    def test_claude_without_login_warns_and_stops_no_pass(self) -> None:
        answer = completed(json.dumps({"is_error": True, "result": "Not logged in · Please run /login"}), 1)
        report = self.probe(runner=FakeRunner(claude=answer))
        self.assertTrue(report.ready, "rules, attacks and rule fixes go on")
        check = self.check(report, "Claude")
        self.assertEqual(check.status, preflight.WARN)
        self.assertRegex(check.detail, r"^model: login since \d{4}-\d\d-\d\dT\d\d:\d\dZ \(.*Please run /login")
        self.assertIn("/login", check.fix)
        for answer, word in ((completed("", 127, "claude: not found"), "program"),
                             (completed("", 124, "no answer within 120s"), "network"),
                             (completed(json.dumps({"is_error": True, "api_error_status": 402, "result": ""}), 1), "budget"),
                             (completed(json.dumps({"is_error": True, "result": "model not found"}), 1), "unanswered")):
            report = self.probe(runner=FakeRunner(claude=answer))
            self.assertTrue(report.ready)
            self.assertIn(f"model: {word} since ", self.check(report, "Claude").detail)

    def test_nothing_is_asked_while_the_shared_pause_holds(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            pause = resources.ModelPause("codeql", Path(folder))
            pause.set(time.time() + 600, "login")
            runner = FakeRunner()
            report = self.probe(self.needs(model_pause=pause), runner=runner)
            check = self.check(report, "Claude")
            self.assertEqual((check.status, check.detail[:19]), (preflight.WARN, "model: login since "))
            self.assertNotIn("claude", [call[0] for call in runner.calls])
        report = self.probe(self.needs(claude_models=()))
        self.assertEqual(self.check(report, "Claude").detail, "model: off")

    def test_evolve_needs_a_publishable_checkout_and_push_access(self) -> None:
        report = self.probe(self.needs(evolve_unavailable="the checkout has uncommitted changes"))
        self.assertFalse(report.ready)
        self.assertIn("commit and push or discard", self.check(report, "Git").fix)
        self.assertIn("--no-evolve", self.check(report, "Git").fix)
        report = self.probe(self.needs(evolve_unavailable="the checkout has unpublished commits"))
        self.assertIn("push those commits", self.check(report, "Git").fix)

        denied = completed("", 128, "remote: Permission to owner/repo.git denied")
        report = self.probe(runner=FakeRunner(push=denied))
        self.assertFalse(report.ready)
        self.assertIn("Permission to owner/repo.git denied", self.check(report, "Git").detail)

        report = self.probe()
        self.assertIn("push to origin/main accepted (dry run)", self.check(report, "Git").detail)

    def test_host_tools_are_checked_and_a_missing_one_blocks(self) -> None:
        report = self.probe(self.needs(scanner=Path("/opt/jsspector")))
        tools = self.check(report, "Tools")
        self.assertEqual(tools.status, preflight.OK)
        self.assertEqual(tools.detail, "git 2.43.0, jsspector 0.1.16, cargo 1.93.0, gh 2.83.0")

        missing = completed("", 127, "git: not found")
        report = self.probe(runner=FakeRunner(**{"git --version": missing}))
        self.assertFalse(report.ready)
        self.assertIn("git not available", self.check(report, "Tools").detail)
        self.assertIn("install git", self.check(report, "Tools").fix)

        # cargo only matters when the pass evolves the scanner.
        report = self.probe(self.needs(evolve=False), runner=FakeRunner(cargo=missing))
        self.assertEqual(self.check(report, "Tools").status, preflight.OK)
        report = self.probe(runner=FakeRunner(cargo=missing))
        self.assertIn("--no-evolve", self.check(report, "Tools").fix)
        runner = FakeRunner()
        self.probe(runner=runner)
        self.assertEqual(runner.cwds["cargo"], Path("/src/JSSpector"))

        # gh only adds a token to the pool: missing it warns but does not block.
        report = self.probe(runner=FakeRunner(gh=missing))
        self.assertTrue(report.ready)
        self.assertEqual(self.check(report, "Tools").status, preflight.WARN)

    def test_probe_runner_turns_missing_binaries_and_timeouts_into_results(self) -> None:
        missing = preflight.run_command(["jsspector-no-such-binary"])
        self.assertEqual(missing.returncode, 127)
        slow = preflight.run_command([sys.executable, "-c", "import time; time.sleep(5)"], timeout=1)
        self.assertEqual(slow.returncode, 124)


class ControllerPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        tokens = mock.patch.dict(
            os.environ,
            {"JSSPECTOR_GITHUB_TOKENS_FILE": str(Path(tempfile.gettempdir()) / "jss-no-tokens")},
        )
        tokens.start()
        self.addCleanup(tokens.stop)
        self.addCleanup(controller.REJECTED_GITHUB_TOKENS.clear)

    def test_needs_follow_the_pass_mode(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"JSSPECTOR_PUBLISH_FIXES": "1", "JSSPECTOR_EVOLVE_ROOT": "/src/JSSpector"},
        ):
            needs = controller.preflight_needs(
                controller.parse_args(
                    ["--satori-sync", "--learn-fixes", "--fix-attempts", "1", "--peer-review-model", "claude-opus-5-5"]
                )
            )
        self.assertEqual(
            needs.claude_models,
            ("claude-sonnet-5-6", "claude-opus-5-5"),
        )
        self.assertEqual(needs.satori_profile, os.environ.get("SATORI_PROFILE") or "default")
        self.assertTrue(needs.satori_writes and needs.evolve)
        self.assertEqual(needs.evolve_root, Path("/src/JSSpector"))
        self.assertIsNone(needs.evolve_unavailable)

        with mock.patch.dict(os.environ, {"JSSPECTOR_EVOLVE_UNAVAILABLE": "dirty checkout"}):
            os.environ.pop("JSSPECTOR_PUBLISH_FIXES", None)
            needs = controller.preflight_needs(
                controller.parse_args(["--satori-sync", "--learn-fixes"])
            )
        self.assertEqual(needs.evolve_unavailable, "dirty checkout")

        # What is learned into a folder of this computer is never pushed: nothing of that is asked for.
        with mock.patch.dict(os.environ, {"JSSPECTOR_LEARN_LOCALLY": "/learned", "JSSPECTOR_FIX_RECIPES": "/learned/fix-recipes"}):
            os.environ.pop("JSSPECTOR_PUBLISH_FIXES", None)
            needs = controller.preflight_needs(controller.parse_args(["--satori-sync", "--learn-fixes"]))
        self.assertEqual((needs.evolve, needs.evolve_unavailable, needs.satori_writes), (False, None, True))

        experiment = controller.preflight_needs(
            controller.parse_args(["--experiment-minutes", "60", "--satori-profile", "scanner"])
        )
        self.assertEqual(experiment.satori_profile, "scanner")
        self.assertFalse(experiment.satori_writes or experiment.evolve)

        calibration = controller.preflight_needs(controller.parse_args(["--calibrate"]))
        self.assertEqual(calibration.claude_models, ())
        self.assertIsNone(calibration.satori_profile)

        codex = controller.preflight_needs(
            controller.parse_args(["--ai-provider", "codex", "--no-peer-review"])
        )
        self.assertEqual(codex.claude_models, ())

    def test_a_pass_without_a_model_asks_none_and_files_nothing(self) -> None:
        with mock.patch.dict(os.environ, {"JSSPECTOR_NO_MODEL": "1"}):
            args = controller.parse_args(
                ["--satori-sync", "--learn-fixes", "--fix-attempts", "1", "--satori-profile", "scanner"]
            )
            needs = controller.preflight_needs(args)
        self.assertEqual(needs.claude_models, ())
        self.assertFalse(needs.satori_writes or needs.evolve)
        self.assertEqual(
            (args.ai_attempts, args.fix_attempts, args.peer_review, args.satori_sync, args.learn_fixes),
            (0, 0, False, False, False),
        )
        self.assertEqual(controller.parse_args([]).ai_attempts, 1)
        with mock.patch.dict(os.environ, {"JSSPECTOR_NO_MODEL": "1"}):
            self.assertEqual(controller.parse_args(["--find-by-model", "gaps"]).find_by_model, "off")

    def test_a_refused_satori_account_stops_the_pass_with_the_reason(self) -> None:
        verified = {
            "fingerprint": "verified",
            "exploitation": {"outcome": "verified", "how": "proof"},
        }
        result = controller.ResearchResult(
            repository="owner/repo",
            revision="abc123",
            security_advisories="enabled",
            report={"findings": [verified]},
            findings=(verified,),
        )
        refused = completed('{"status_code": 403, "detail": "PRO plan or better is required"}', 1)

        def refuse_after_inspecting_playbook(command, **_kwargs):
            stage = Path(command[command.index("local") + 1])
            self.assertIn(
                "video: https://youtu.be/FOX1lDDR_ro",
                (stage / ".satori.yml").read_text(),
            )
            return refused

        with tempfile.TemporaryDirectory() as temporary:
            with (
                mock.patch.object(controller, "request_shutdown") as stop,
                mock.patch.object(controller, "satori_reports_for_key", return_value=[]),
                mock.patch.object(controller, "run", side_effect=refuse_after_inspecting_playbook),
            ):
                synchronized = controller.synchronize(
                    result,
                    satori_cli="satori",
                    state={"schema_version": 1, "processed": {}, "synced": {}},
                    state_path=Path(temporary) / "state.json",
                    state_lock=controller.threading.Lock(),
                )
        self.assertFalse(synchronized)
        self.assertIn("PRO plan or better is required", stop.call_args.kwargs["message"])

        # Any other failure stays a per-repository failure and does not stop the pass.
        with tempfile.TemporaryDirectory() as temporary:
            with (
                mock.patch.object(controller, "request_shutdown") as stop,
                mock.patch.object(controller, "satori_reports_for_key", return_value=[]),
                mock.patch.object(controller, "run", return_value=completed("", 1, "timeout")),
            ):
                controller.synchronize(
                    result,
                    satori_cli="satori",
                    state={"schema_version": 1, "processed": {}, "synced": {}},
                    state_path=Path(temporary) / "state.json",
                    state_lock=controller.threading.Lock(),
                )
        stop.assert_not_called()

    def test_empty_satori_listing_text_reads_as_no_items(self) -> None:
        # A new account has no issues; satori then prints text even with --json, which used to
        # abort the pass while building the repository blacklist.
        with mock.patch.object(controller, "run", return_value=completed("No issues found\n")):
            self.assertEqual(
                controller._satori_paged_items("satori", ["issues"]), []
            )
        with mock.patch.object(controller, "run", return_value=completed("garbage")):
            with self.assertRaisesRegex(RuntimeError, "no JSON"):
                controller._satori_json(["satori", "--json", "issues"])

    def not_ready(self) -> preflight.Report:
        return preflight.Report(
            checks=[preflight.Check("Satori", preflight.FAIL, "profile x is missing", "add it")],
            rejected_tokens={"stale"},
        )

    def test_preflight_flag_reports_and_exits_without_side_effects(self) -> None:
        output = io.StringIO()
        with (
            mock.patch.object(preflight, "run", return_value=self.not_ready()),
            mock.patch.object(controller, "acquire_run_lock") as lock,
            mock.patch.object(controller, "capture_docker_inventory") as docker,
            contextlib.redirect_stdout(output),
        ):
            exit_code = controller.main(["--scanner", controller.__file__, "--preflight"])
        self.assertEqual(exit_code, 1)
        self.assertIn("NOT READY: 1 problem to fix first", output.getvalue())
        self.assertIn("fix: add it", output.getvalue())
        lock.assert_not_called()
        docker.assert_not_called()

        ready = preflight.Report(checks=[preflight.Check("Docker", preflight.OK, "engine 29")])
        with (
            mock.patch.object(preflight, "run", return_value=ready),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(
                controller.main(["--scanner", controller.__file__, "--preflight"]), 0
            )

    def test_a_pass_refuses_to_start_when_not_ready(self) -> None:
        with (
            mock.patch.object(preflight, "run", return_value=self.not_ready()),
            mock.patch.object(controller, "acquire_run_lock") as lock,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(SystemExit, "NOT READY"):
                controller.main(["--scanner", controller.__file__])
        lock.assert_not_called()
        # Tokens GitHub rejected stay out of the discovery pool.
        self.assertIn("stale", controller.REJECTED_GITHUB_TOKENS)
        with mock.patch.dict(os.environ, {"GITHUB_TOKENS": "stale fresh"}), mock.patch.object(
            controller.subprocess, "run", return_value=completed("", 1)
        ):
            self.assertEqual(controller.github_tokens(), ["fresh"])


if __name__ == "__main__":
    unittest.main()
