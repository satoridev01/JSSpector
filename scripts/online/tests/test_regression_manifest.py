"""Safe Satori-corpus import invariants for exploitability replay."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "build_regression_manifest", ROOT / "scripts/evolution/build-regression-manifest.py"
)
assert SPEC is not None and SPEC.loader is not None
manifest = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(manifest)


class VerifiedResearchImportTests(unittest.TestCase):
    def test_repository_partition_is_stable_and_case_labels_include_negatives(self) -> None:
        positive = manifest.labelled_case(
            {
                "repository": "Owner/Repo",
                "revision": "a" * 40,
                "finding_id": "positive",
                "expected_outcome": "verified",
            },
            "fixed",
            25,
        )
        negative = manifest.labelled_case(
            {
                "repository": "owner/repo",
                "revision": "b" * 40,
                "finding_id": "negative",
                "expected_outcome": "false_positive",
            },
            "fixed",
            25,
        )
        self.assertEqual(positive["partition"], negative["partition"])
        self.assertEqual(positive["label"], "positive")
        self.assertEqual(negative["label"], "negative")

    def test_reviewed_negative_fixture_input_is_strict(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "negative.json"
            path.write_text(
                json.dumps(
                    {
                        "cases": [
                            {
                                "repository": "owner/repo",
                                "revision": "a" * 40,
                                "finding_id": "fp-1",
                                "expected_outcome": "false_positive",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            cases = manifest.external_negative_cases(path)
            self.assertEqual(cases[0]["revision_source"], "reviewed-negative-fixture")
            self.assertFalse(cases[0]["expected_fix"])
            path.write_text(
                json.dumps(
                    {
                        "cases": [
                            {
                                "repository": "owner/repo",
                                "revision": "a" * 40,
                                "finding_id": "bad",
                                "expected_outcome": "verified",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "positive/unknown"):
                manifest.external_negative_cases(path)

    def test_pagination_reaches_every_page_with_subcommand_local_options(self) -> None:
        responses = [
            {"total": 3, "items": [{"id": "one"}, {"id": "two"}]},
            {"total": 3, "items": [{"id": "three"}]},
        ]
        with mock.patch.object(manifest, "command_json", side_effect=responses) as query:
            items = manifest.paged_items(
                ["reports", "search", "--tag", "campaign:verified_research"],
                env={},
                quantity=2,
            )
        self.assertEqual([item["id"] for item in items], ["one", "two", "three"])
        first = query.call_args_list[0].args[0]
        self.assertEqual(first[2:6], ["reports", "search", "--tag", "campaign:verified_research"])
        self.assertGreater(first.index("--page"), first.index("search"))

    def test_text_only_empty_issue_listing_is_an_empty_page(self) -> None:
        completed = mock.Mock(stdout="No issues found\n")
        with mock.patch.object(manifest.subprocess, "run", return_value=completed):
            items = manifest.paged_items(["issues", "report-without-issues"], env={})
        self.assertEqual(items, [])

    def test_other_non_json_output_still_fails_loudly(self) -> None:
        completed = mock.Mock(stdout="Unexpected banner\n")
        with mock.patch.object(manifest.subprocess, "run", return_value=completed):
            with self.assertRaisesRegex(RuntimeError, "non-JSON output"):
                manifest.paged_items(["issues", "report"], env={})

    def test_only_peer_reviewed_current_dynamic_proofs_become_private_cases(self) -> None:
        report = {
            "id": "report-1",
            "repository": "owner/repo",
            "job": {
                "tags": {
                    "revision": "a" * 40,
                    "peer_review_policy": "jsspector-peer-review",
                }
            },
        }
        issue = {
            "id": "finding-1",
            "status": "TP",
            "exploitability": "EXPLOITABLE",
            "fingerprint": "b" * 64,
            "title": "Server-side request forgery",
            "identity": {"path": "server.js", "check_id": "ssrf"},
            "snapshot": {
                "ruleId": "ssrf",
                "filePath": "server.js",
                "verification": {
                    "outcome": "verified",
                    "verifier": "jsspector",
                    "poc": {"command": "curl http://TARGET/callback"},
                },
            },
        }

        def pages(command, **_kwargs):
            return [report] if command[0] == "reports" else [issue]

        with mock.patch.object(manifest, "paged_items", side_effect=pages):
            cases = manifest.verified_research_cases(env={})

        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0]["revision"], "a" * 40)
        self.assertEqual(cases[0]["class"], "ssrf")
        self.assertIsNone(cases[0]["scanner_fingerprint"])
        self.assertEqual(cases[0]["poc"]["command"], "curl http://TARGET/callback")

    def test_unreviewed_report_is_not_hydrated_or_imported(self) -> None:
        report = {
            "id": "report-1",
            "repository": "owner/repo",
            "job": {"tags": {"revision": "a" * 40}},
        }
        with mock.patch.object(manifest, "paged_items", return_value=[report]) as pages:
            self.assertEqual(manifest.verified_research_cases(env={}), [])
        pages.assert_called_once()

    def test_same_finding_in_retained_reports_is_replayed_once(self) -> None:
        reports = [
            {
                "id": report_id,
                "created_at": created_at,
                "repository": "owner/repo",
                "job": {
                    "tags": {
                        "revision": revision * 40,
                        "peer_review_policy": "jsspector-peer-review",
                    }
                },
            }
            for report_id, revision, created_at in (
                ("old-report", "b", "2026-11-01T00:00:00"),
                ("new-report", "a", "2026-12-01T00:00:00"),
            )
        ]
        issue = {
            "id": "stable-finding-id",
            "status": "TP",
            "exploitability": "EXPLOITABLE",
            "title": "Server-side request forgery",
            "snapshot": {
                "ruleId": "ssrf",
                "filePath": "server.js",
                "verification": {
                    "outcome": "verified",
                    "verifier": "jsspector",
                    "poc": {"command": "curl http://TARGET/callback"},
                },
            },
        }

        def pages(command, **_kwargs):
            return reports if command[0] == "reports" else [issue]

        with mock.patch.object(manifest, "paged_items", side_effect=pages):
            cases = manifest.verified_research_cases(env={})

        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0]["source_report_id"], "new-report")
        self.assertEqual(cases[0]["revision"], "a" * 40)

    def test_gh_uses_the_online_runs_token_when_it_has_no_login(self) -> None:
        with mock.patch.dict(manifest.os.environ, {"GITHUB_TOKENS": "first, second"}, clear=True):
            self.assertEqual(manifest.github_environment()["GH_TOKEN"], "first")
        with mock.patch.dict(
            manifest.os.environ, {"GITHUB_TOKENS": "first", "GH_TOKEN": "own"}, clear=True
        ):
            self.assertEqual(manifest.github_environment()["GH_TOKEN"], "own")
        with mock.patch.dict(manifest.os.environ, {}, clear=True):
            self.assertNotIn("GH_TOKEN", manifest.github_environment())

    def test_a_proven_fix_adds_its_fixed_twin_as_a_negative(self) -> None:
        report = {
            "id": "report-1",
            "repository": "owner/repo",
            "job": {
                "tags": {
                    "revision": "a" * 40,
                    "peer_review_policy": "jsspector-peer-review",
                }
            },
        }
        diff = "--- a/server.js\n+++ b/server.js\n@@ -1 +1 @@\n-fetch(url)\n+fetch(allowed(url))\n"
        issue = {
            "id": "finding-1",
            "status": "TP",
            "exploitability": "EXPLOITABLE",
            "title": "Server-side request forgery",
            "snapshot": {
                "ruleId": "ssrf",
                "filePath": "server.js",
                "verification": {
                    "outcome": "verified",
                    "verifier": "jsspector",
                    "poc": {"command": "curl http://TARGET/callback"},
                },
                "fix": {"outcome": "proven", "diff": diff},
            },
        }

        def pages(command, **_kwargs):
            return [report] if command[0] == "reports" else [issue]

        with mock.patch.object(manifest, "paged_items", side_effect=pages):
            cases = manifest.verified_research_cases(env={})

        self.assertEqual([case["finding_id"] for case in cases], ["finding-1", "finding-1:fixed"])
        positive, twin = cases
        self.assertTrue(positive["expected_fix"])
        self.assertNotIn("apply_patch", positive)
        self.assertEqual(twin["apply_patch"], diff)
        self.assertEqual(twin["fixed_twin_of"], "finding-1")
        self.assertEqual(twin["revision"], positive["revision"])
        self.assertEqual(manifest.labelled_case(twin, "seed", 20)["label"], "negative")


if __name__ == "__main__":
    unittest.main()
