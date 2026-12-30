"""Fast, dependency-free invariants for the bundled online controller."""

from __future__ import annotations

import contextlib
import base64
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from argparse import Namespace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest import mock


ONLINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ONLINE))

import claude_limits  # noqa: E402
import controller  # noqa: E402
import discover  # noqa: E402
import github  # noqa: E402
import resources  # noqa: E402


def anonymous_fix_recipe() -> dict:
    value = {
        "schema_version": 2,
        "kind": "fix",
        "class": "nosql-injection",
        "sink": "mongodb-query",
        "operator": "coerce-nosql-filter-leaf-to-string",
        "applicability": {
            "class": "nosql-injection",
            "sink_family": "mongodb-query",
            "source_shape": "untrusted-value-as-filter-field",
            "flow_shape": "untrusted-filter-leaf",
        },
        "preconditions": ["argument-is-directly-tainted"],
        "proof": [
            "source-parses",
            "original-exploit-blocked",
            "benign-control-preserved",
        ],
        "maturity": "guidance",
        "gates": {},
        "stats": {},
    }
    value["id"] = controller.recipe_governance.canonical_id(value)
    return value


def anonymous_exploit_recipe() -> dict:
    value = {
        "schema_version": 2,
        "kind": "exploit",
        "applicability": {
            "class": "nosql-injection",
            "source_kind": "http",
            "sink_family": "mongodb-query",
            "entry_shape": "json-field",
        },
        "operators": [
            {"route": "use-native-route"},
            {"payload": "nosql-differential"},
        ],
        "payload_family": "nosql-differential",
        "oracle_family": "query-result-differential",
        "controls": ["match-none-eq", "planned-sink-marker"],
        "maturity": "guidance",
        "gates": {},
        "stats": {},
    }
    value["id"] = controller.recipe_governance.canonical_id(value)
    return value


# The hardware the hand-tuned defaults were chosen on (a 10-core laptop whose Docker VM had 16 GiB).
# Auto-sizing on it must reproduce those defaults, and tests must never probe the machine they run
# on or read the operator's calibration profile.
REFERENCE_HOST = resources.Host(
    platform="linux",
    cpu_model="reference 10-core",
    logical_cpus=10,
    capacity_cpus=8.7,
    busy_cpus=1.0,
    mem_total_gib=16.0,
    mem_available_gib=15.0,
    docker="native",
    docker_cpus=10,
    disk_free_gib=600.0,
)


class ControllerTests(unittest.TestCase):
    def setUp(self) -> None:
        probe = mock.patch.object(
            controller.resources, "probe_host", return_value=REFERENCE_HOST
        )
        probe.start()
        self.addCleanup(probe.stop)
        # The environment preflight makes real Claude and Satori calls; its own suite
        # covers it with fakes.
        ready = mock.patch.object(
            controller.preflight, "run", return_value=controller.preflight.Report(checks=[])
        )
        ready.start()
        self.addCleanup(ready.stop)
        profile = mock.patch.dict(
            os.environ,
            {
                "JSSPECTOR_ONLINE_PROFILE": str(Path(tempfile.gettempdir()) / "jss-no-profile.json"),
                "JSSPECTOR_GITHUB_TOKENS_FILE": str(Path(tempfile.gettempdir()) / "jss-no-tokens"),
            },
        )
        profile.start()
        self.addCleanup(profile.stop)

    @staticmethod
    def peer_receipt(bundle=None) -> dict:
        receipt = {
            "schema_version": 1,
            "verified": True,
            "root_thread_sha256": "a" * 64,
            "agents": [
                {
                    "agent": name,
                    "model": "claude-opus-5-5",
                    "reasoning_effort": "medium",
                    "duration_ms": 100,
                    "thread_sha256": str(index) * 64,
                    "completed": True,
                }
                for index, name in enumerate(
                    sorted(controller.peer_review.AGENT_NAMES), start=1
                )
            ],
        }
        if bundle is not None:
            receipt.update(
                {
                    "policy": controller.peer_review.POLICY,
                    "artifact_sha256": bundle.artifact_sha256,
                    "finding_fingerprint": bundle.fingerprint,
                    "reviewed_commit": bundle.revision,
                    "recipe_stage_sha256": bundle.recipe_stage_sha256,
                    "exploit_recipe_stage_sha256": bundle.exploit_recipe_stage_sha256,
                }
            )
        return receipt

    def test_exploit_recipe_guidance_is_anonymous_bounded_and_ranked(self) -> None:
        candidate = {
            "fingerprint": "finding",
            "class": "ssrf",
            "sink": {"api": "fetch"},
            "source": {"kind": "http"},
        }
        with tempfile.TemporaryDirectory() as temporary:
            store = Path(temporary)
            directory = store / "recipes" / "ssrf"
            directory.mkdir(parents=True)
            (directory / "0123456789abcdef.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "id": "0123456789abcdef",
                        "class": "ssrf",
                        "sink": "fetch",
                        "source_kind": "http",
                        "method": "POST",
                        "entry": {"kind": "body", "name": "url"},
                        "route_guidance": False,
                        "sibling_names": [],
                        "oracle_profile": "service-callback",
                        "deterministic": True,
                        "proven": 3,
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.dict(
                os.environ, {"JSSPECTOR_EXPLOIT_RECIPES": str(store)}
            ):
                guidance = controller.exploit_recipe_guidance([candidate])
        self.assertEqual(guidance[0]["method"], "POST")
        self.assertEqual(guidance[0]["entry"]["name"], "url")
        self.assertEqual(guidance[0]["oracle_profile"], "service-callback")
        serialized = json.dumps(guidance)
        self.assertNotIn("owner/repo", serialized)
        self.assertNotIn("payload", serialized)

    def test_satori_pagination_options_belong_to_the_selected_subcommand(self) -> None:
        pages = [
            {"total": 3, "items": [{"id": "one"}, {"id": "two"}]},
            {"total": 3, "items": [{"id": "three"}]},
        ]
        with mock.patch.object(controller, "_satori_json", side_effect=pages) as query:
            items = controller._satori_paged_items(
                "satori",
                ["reports", "search", "--tag", "campaign:verified_research"],
                quantity=2,
            )
        self.assertEqual([item["id"] for item in items], ["one", "two", "three"])
        first = query.call_args_list[0].args[0]
        self.assertEqual(first[:6], [
            "satori",
            "--json",
            "reports",
            "search",
            "--tag",
            "campaign:verified_research",
        ])
        self.assertGreater(first.index("--page"), first.index("search"))

    def test_only_structurally_verified_findings_cross_the_gate(self) -> None:
        verified = {
            "fingerprint": "verified",
            "exploitation": {"outcome": "verified", "how": "proof"},
        }
        report = {
            "findings": [
                verified,
                {
                    "fingerprint": "existence-only",
                    "exploitation": {
                        "outcome": "verified",
                        "impact": "file-existence-only",
                    },
                },
                {
                    "fingerprint": "folder-only",
                    "exploitation": {"outcome": "verified", "impact": "empty-folder-only"},
                },
                {
                    "fingerprint": "static-only",
                    "exploitation": {"outcome": "not-reproduced"},
                },
                {"fingerprint": "model-only"},
            ]
        }
        self.assertEqual(controller.verified_findings(report), [verified])
        self.assertEqual(controller.filtered_report(report)["findings"], [verified])

    def test_sync_identity_is_order_independent_and_revision_pinned(self) -> None:
        findings = [{"fingerprint": "b"}, {"fingerprint": "a"}]
        first = controller.sync_key("Owner/Repo", "abc123", findings)
        second = controller.sync_key("owner/repo", "abc123", list(reversed(findings)))
        changed = controller.sync_key("owner/repo", "def456", findings)
        self.assertEqual(first, second)
        self.assertNotEqual(first, changed)

    def test_sync_identity_changes_with_the_test_of_a_fix(self) -> None:
        def key(test: dict | None, review: dict | None = None) -> str:
            fix = {"outcome": "proven", "diff": "--- a/x\n+++ b/x\n"}
            if test is not None:
                fix["regression_test"] = test
            finding = {"fingerprint": "a", "fix": fix, "peer_review": review}
            return controller.sync_key("owner/repo", "abc123", [finding])

        without = key(None)
        first = key({"outcome": "proven", "content": "a\n"})
        self.assertEqual(without, key({"outcome": "unproven", "reason": "no"}))
        self.assertNotEqual(without, first)
        self.assertNotEqual(first, key({"outcome": "proven", "content": "b\n"}))
        refused, approved = (
            key(None, {"fix": {"regression_test_sha256": digest}})
            for digest in (None, "a" * 64)
        )
        self.assertEqual(refused, key(None, {"fix": {}}))
        self.assertNotEqual(refused, approved)

    def test_sync_replays_named_spector_report_for_its_repository(self) -> None:
        verified = {
            "fingerprint": "verified",
            "exploitation": {"outcome": "verified", "how": "proof"},
        }
        unverified = {
            "fingerprint": "static-only",
            "exploitation": {"outcome": "not-reproduced"},
        }
        result = controller.ResearchResult(
            repository="owner/repo",
            revision="abc123",
            security_advisories="disabled",
            security_policy_url="https://github.com/owner/repo/security/policy",
            contact_emails=(
                ("security@owner.dev", "SECURITY.md", "security"),
                ("owner@owner.dev", "GitHub owner public email", "general"),
            ),
            contact_socials=(
                (
                    "linkedin",
                    "https://www.linkedin.com/in/owner",
                    "GitHub owner social account",
                ),
            ),
            report={
                "tool": {"name": "jsspector", "version": "1.2.0"},
                "findings": [verified, unverified],
            },
            findings=(verified,),
        )
        state = {"schema_version": 1, "processed": {}, "synced": {}}

        with tempfile.TemporaryDirectory() as temporary:
            state_path = Path(temporary) / "state.json"
            report_searches = 0
            promoted = False

            def inspect_sync(command, **_kwargs):
                nonlocal report_searches, promoted
                if "reports" in command:
                    report_searches += 1
                    items = [] if report_searches == 1 else [{"id": "report-1"}]
                    return mock.Mock(
                        returncode=0,
                        stdout=json.dumps({"items": items}),
                        stderr="",
                    )
                if "issues" in command:
                    return mock.Mock(
                        returncode=0,
                        stdout=json.dumps(
                            {
                                "items": [
                                    {
                                        "id": "finding-1",
                                        "source": "TOOL",
                                        "exploitability": "EXPLOITABLE",
                                        "repository": "owner/repo",
                                        "status": "TP" if promoted else "OPEN",
                                    }
                                ]
                            }
                        ),
                        stderr="",
                    )
                if "status" in command:
                    self.assertEqual(
                        command,
                        [
                            "satori",
                            "issue",
                            "finding-1",
                            "status",
                            "TP",
                        ],
                    )
                    promoted = True
                    return mock.Mock(returncode=0, stdout="{}", stderr="")
                stage = Path(command[command.index("local") + 1])
                playbook = (stage / ".satori.yml").read_text(encoding="utf-8")
                report = json.loads((stage / "report.json").read_text(encoding="utf-8"))
                replay = stage / "jsspector"
                self.assertIn("--format json", playbook)
                self.assertTrue(os.access(replay, os.X_OK))
                # The verified finding, rated with its CVSS 4.0 vector on the way out.
                self.assertEqual(
                    report["tool"], {"name": "jsspector", "version": "1.2.0"}
                )
                self.assertEqual(report["findings"], [controller.rated_finding(verified)])
                self.assertIn("cvss", report["findings"][0])
                self.assertEqual(report["security_advisories"], "disabled")
                self.assertEqual(
                    report["security_policy_url"],
                    "https://github.com/owner/repo/security/policy",
                )
                self.assertEqual(
                    report["repository_contact_emails"],
                    [
                        {
                            "email": "security@owner.dev",
                            "source": "SECURITY.md",
                            "confidence": "security",
                        },
                        {
                            "email": "owner@owner.dev",
                            "source": "GitHub owner public email",
                            "confidence": "general",
                        },
                    ],
                )
                self.assertEqual(
                    report["repository_contact_socials"],
                    [
                        {
                            "provider": "linkedin",
                            "url": "https://www.linkedin.com/in/owner",
                            "source": "GitHub owner social account",
                        }
                    ],
                )
                self.assertNotIn("--repo", command)
                self.assertEqual(
                    subprocess.check_output(
                        ["git", "-C", str(stage), "remote", "get-url", "origin"],
                        text=True,
                    ).strip(),
                    "https://github.com/owner/repo.git",
                )
                self.assertEqual(command[command.index("--visibility") + 1], "private")
                tag_values = {
                    command[index + 1]: command[index + 2]
                    for index, value in enumerate(command)
                    if value == "--tag"
                }
                # Satori owns repository metrics (it resolves a fork to its upstream).
                self.assertNotIn("repository_forks", tag_values)
                self.assertNotIn("repository_stars", tag_values)
                self.assertEqual(
                    tag_values["security_policy_url"],
                    "https://github.com/owner/repo/security/policy",
                )
                self.assertEqual(
                    json.loads(tag_values["repository_contact_emails"]),
                    report["repository_contact_emails"],
                )
                self.assertEqual(
                    json.loads(tag_values["repository_contact_socials"]),
                    report["repository_contact_socials"],
                )
                self.assertIn("--sync", command)
                return mock.Mock(returncode=0)

            with mock.patch.object(controller, "run", side_effect=inspect_sync):
                self.assertTrue(
                    controller.synchronize(
                        result,
                        satori_cli="satori",
                        state=state,
                        state_path=state_path,
                        state_lock=threading.Lock(),
                    )
                )

        self.assertEqual(len(state["synced"]), 1)
        self.assertEqual(next(iter(state["synced"].values()))["execution_id"], "report-1")
        self.assertEqual(
            next(iter(state["synced"].values()))["confirmed_status"], "TP"
        )

    def test_an_execution_of_a_cut_upload_is_no_upload(self) -> None:
        """An upload that timed out half way left an execution that stayed RUNNING and empty; while it counted as
        the upload, its findings were waited for pass after pass and never filed."""
        now = 1798351200.0  # 2026-12-27 06:00:00 UTC
        items = [
            {"id": "done", "status": "FINISHED", "created_at": "2025-01-01T00:00:00"},
            {"id": "young", "status": "RUNNING", "created_at": "2026-12-27T05:50:00.5"},
            {"id": "cut", "status": "RUNNING", "created_at": "2026-12-27T05:30:00"},
            {"id": "gone", "status": "CANCELED"},
            {"id": "bare"},
        ]
        self.assertEqual([item["id"] for item in controller.usable_uploads(items, now)], ["done", "young", "bare"])
        with mock.patch.object(controller, "_satori_json", return_value={"items": [dict(items[2])]}):
            self.assertEqual(controller.satori_reports_for_key("satori", "k"), [])

    def test_sync_resumes_an_existing_report_without_creating_a_duplicate(self) -> None:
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
        state = {"schema_version": 1, "processed": {}, "synced": {}}

        with tempfile.TemporaryDirectory() as temporary:
            state_path = Path(temporary) / "state.json"
            promoted = False

            def existing_sync(command, **_kwargs):
                nonlocal promoted
                self.assertNotIn("local", command)
                if "reports" in command:
                    payload = {"items": [{"id": "report-1"}]}
                elif "issues" in command:
                    self.assertIn("issues", command)
                    payload = {
                        "items": [
                            {
                                "id": "finding-1",
                                "source": "TOOL",
                                "exploitability": "EXPLOITABLE",
                                "repository": "owner/repo",
                                "status": "TP" if promoted else "OPEN",
                            }
                        ]
                    }
                else:
                    self.assertIn("status", command)
                    promoted = True
                    payload = {}
                return mock.Mock(
                    returncode=0, stdout=json.dumps(payload), stderr=""
                )

            with mock.patch.object(controller, "run", side_effect=existing_sync):
                self.assertTrue(
                    controller.synchronize(
                        result,
                        satori_cli="satori",
                        state=state,
                        state_path=state_path,
                        state_lock=threading.Lock(),
                    )
                )

        self.assertEqual(next(iter(state["synced"].values()))["execution_id"], "report-1")
        self.assertEqual(
            next(iter(state["synced"].values()))["confirmed_status"], "TP"
        )

    def test_a_proof_with_binary_output_goes_up_in_a_form_that_satori_can_store(self) -> None:
        self.assertEqual(
            controller.storable({"a\0": ["x\0y", "\ud800z", "😀", 3, None]}),
            {"a\u2400": ["x\u2400y", "\ufffdz", "😀", 3, None]},
        )
        verified = {
            "fingerprint": "verified",
            "class": "path-traversal",
            "exploitation": {"outcome": "verified", "how": "proof"},
            "poc": {"command": "curl x", "stdout": "root\0:x"},
        }
        result = controller.ResearchResult(
            repository="owner/repo",
            revision="abc123",
            security_advisories="enabled",
            report={"findings": [verified]},
            findings=(verified,),
        )
        key = controller.sync_key(result.repository, result.revision, result.findings)
        state = {"schema_version": 1, "processed": {}, "synced": {}}
        sent = []

        def satori(command, **_kwargs):
            if "reports" in command:
                # The upload of before, with the text as it was, is there and never opens.
                self.assertNotIn(f"sync_key:{key}", command)
                payload = {"items": [{"id": "report-2"}] if sent else []}
            elif "local" in command:
                sent.append(json.loads((Path(command[3]) / "report.json").read_text()))
                payload = {}
            elif "issues" in command:
                item = {"id": "finding-1", "source": "TOOL", "exploitability": "EXPLOITABLE"}
                payload = {"items": [{**item, "repository": "owner/repo", "status": "TP"}]}
            elif "status" in command:
                payload = {}
            else:
                poc = {"command": "curl x", "stdout": "root\u2400:x"}
                proof = {"outcome": "verified", "poc": poc}
                payload = {"snapshot": {"ruleId": "path-traversal", "verification": proof}}
            return mock.Mock(returncode=0, stdout=json.dumps(payload), stderr="")

        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.object(controller, "run", side_effect=satori):
                self.assertTrue(
                    controller.synchronize(
                        result,
                        satori_cli="satori",
                        state=state,
                        state_path=Path(temporary) / "state.json",
                        state_lock=threading.Lock(),
                    )
                )
        self.assertEqual(sent[0]["findings"][0]["poc"]["stdout"], "root\u2400:x")
        self.assertEqual(list(state["synced"]), [key])

    def test_sync_is_not_recorded_when_true_positive_promotion_fails(self) -> None:
        verified = {
            "fingerprint": "verified",
            "exploitation": {"outcome": "verified", "how": "proof"},
        }
        result = controller.ResearchResult(
            repository="owner/repo",
            revision="abc123",
            security_advisories="disabled",
            report={"findings": [verified]},
            findings=(verified,),
        )
        state = {"schema_version": 1, "processed": {}, "synced": {}}

        with tempfile.TemporaryDirectory() as temporary:
            state_path = Path(temporary) / "state.json"

            def failed_promotion(command, **_kwargs):
                if "reports" in command:
                    payload = {"items": [{"id": "report-1"}]}
                elif "issues" in command:
                    payload = {
                        "items": [
                            {
                                "id": "finding-1",
                                "source": "TOOL",
                                "exploitability": "EXPLOITABLE",
                                "repository": "owner/repo",
                                "status": "OPEN",
                            }
                        ]
                    }
                else:
                    self.assertIn("status", command)
                    return mock.Mock(returncode=1, stdout="", stderr="failed")
                return mock.Mock(
                    returncode=0, stdout=json.dumps(payload), stderr=""
                )

            with mock.patch.object(controller, "run", side_effect=failed_promotion):
                self.assertFalse(
                    controller.synchronize(
                        result,
                        satori_cli="satori",
                        state=state,
                        state_path=state_path,
                        state_lock=threading.Lock(),
                    )
                )

        self.assertEqual(state["synced"], {})

    def test_sync_leaves_a_truncated_direct_poc_open(self) -> None:
        verified = {
            "fingerprint": "verified",
            "title": "Prototype pollution in library import",
            "resource": "src/library.js:42",
            "class": "prototype-pollution",
            "exploitation": {"outcome": "verified", "how": "proof"},
            "poc": {
                "command": "node --input-type=module " + "x" * 2500,
                "stdout": '{"fixture":"attack","added":["B1"]}',
                "output_safety": "sink-bound-transcript",
                "exit_code": 0,
            },
            "fix": {"outcome": "proven"},
        }
        result = controller.ResearchResult(
            repository="owner/repo",
            revision="abc123",
            report={"findings": [verified]},
            findings=(verified,),
        )
        state = {"schema_version": 1, "processed": {}, "synced": {}}

        def clipped_sync(command, **_kwargs):
            if "reports" in command:
                payload = {"items": [{"id": "report-1"}]}
            elif "issues" in command:
                payload = {
                    "items": [
                        {
                            "id": "finding-1",
                            "source": "TOOL",
                            "exploitability": "EXPLOITABLE",
                            "repository": "owner/repo",
                            "status": "OPEN",
                        }
                    ]
                }
            else:
                self.assertEqual(command, ["satori", "--json", "issue", "finding-1"])
                payload = {
                    "snapshot": {
                        "title": verified["title"],
                        "resource": verified["resource"],
                        "ruleId": verified["class"],
                        "verification": {
                            "outcome": "verified",
                            "poc": {
                                "command": verified["poc"]["command"][:2000] + "…",
                                "stdout": verified["poc"]["stdout"],
                                "output_safety": "sink-bound-transcript",
                                "exit_code": 0,
                            },
                        },
                        "fix": {"outcome": "proven"},
                    }
                }
            return mock.Mock(returncode=0, stdout=json.dumps(payload), stderr="")

        with tempfile.TemporaryDirectory() as temporary:
            state_path = Path(temporary) / "state.json"
            with mock.patch.object(controller, "run", side_effect=clipped_sync):
                self.assertFalse(
                    controller.synchronize(
                        result,
                        satori_cli="satori",
                        state=state,
                        state_path=state_path,
                        state_lock=threading.Lock(),
                    )
                )
        self.assertEqual(state["synced"], {})

    def test_satori_poc_readback_accepts_a_compact_command_with_full_archive(self) -> None:
        finding = {
            "title": "Prototype pollution in library import",
            "resource": "src/library.js:42",
            "class": "prototype-pollution",
            "poc": {
                "command": "node --input-type=module " + "x" * 3000,
                "stdout": '{"fixture":"attack","added":["B1"]}',
                "output_safety": "oracle-proof",
                "exit_code": 0,
            },
            "fix": {"outcome": "proven"},
        }
        snapshot = {
            "snapshot": {
                "title": "Short issue title",
                "resource": finding["resource"],
                "ruleId": finding["class"],
                "verification": {
                    "outcome": "verified",
                    "poc": {
                        "command": "node compact-reproducer.cjs",
                        "full_command": finding["poc"]["command"],
                        "stdout": finding["poc"]["stdout"],
                        "output_safety": "oracle-proof",
                        "exit_code": 0,
                    },
                },
                "fix": {"outcome": "proven"},
            }
        }
        with mock.patch.object(controller, "_satori_json", return_value=snapshot):
            self.assertTrue(
                controller.satori_pocs_complete(
                    "satori", (finding,), [{"id": "finding-1"}]
                )
            )

    def test_a_long_output_is_complete_as_satori_keeps_it(self) -> None:
        poc = {"command": "curl x", "stdout": "a" * 5000, "output_safety": "oracle-proof"}
        finding = {"resource": "app.js:1", "class": "ssrf", "poc": poc}

        def held(stdout: str) -> dict:
            kept = {"resource": "app.js:1", "ruleId": "ssrf", "verification": {"outcome": "verified", "poc": poc | {"stdout": stdout}}}
            return {"snapshot": kept}

        for stdout, complete in (("a" * 2000 + "…", True), ("a" * 5000, True), ("a" * 1000 + "…", False), ("b" * 2000 + "…", False)):
            with mock.patch.object(controller, "_satori_json", return_value=held(stdout)):
                self.assertEqual(controller.satori_pocs_complete("satori", (finding,), [{"id": "one"}]), complete, stdout[-3:])

    def test_lane_assignment_depends_on_inventory_index_not_completion_order(self) -> None:
        args = Namespace(parallel_no_ai=2, parallel_ai=2)
        self.assertEqual(
            [controller.choose_lane(index, args) for index in range(8)],
            ["no-ai", "no-ai", "ai", "ai", "no-ai", "no-ai", "ai", "ai"],
        )

    def test_timeout_results_are_retried_but_completed_results_are_skipped(self) -> None:
        state = {
            "processed": {
                "owner/clean": {"verified": 0},
                "owner/clone-timeout": {"status": "clone-timeout"},
                "owner/static-timeout": {"status": "static-timeout"},
                "owner/verify-timeout": {"status": "verify-timeout"},
                "owner/permanent-failure": {"status": "static-failed"},
            }
        }
        self.assertEqual(
            controller.completed_repositories(state),
            frozenset({"owner/clean", "owner/permanent-failure"}),
        )

    def test_a_repository_without_a_contact_channel_waits_a_day_before_its_recheck(self) -> None:
        now = controller.datetime(2026, 12, 13, 17, 0, tzinfo=controller.UTC)
        state = {
            "processed": {},
            "contact_skips": {
                "owner/fresh": {
                    "status": "no-contact-channel",
                    "processed_at": "2026-12-13T16:00:00+00:00",
                },
                "owner/stale": {
                    "status": "no-contact-channel",
                    "processed_at": "2026-12-12T16:59:00+00:00",
                },
                # A failed lookup says nothing about the owner: rechecked on the next pass.
                "owner/unknown": {
                    "status": "contactability-unknown",
                    "processed_at": "2026-12-13T16:00:00+00:00",
                },
                "owner/garbled": {"status": "no-contact-channel", "processed_at": "yesterday"},
            },
        }
        self.assertEqual(
            controller.completed_repositories(state, now), frozenset({"owner/fresh"})
        )

    def test_a_repeated_retryable_failure_stops_being_retried(self) -> None:
        state: dict = {"processed": {}}
        timeout = {"revision": "abc", "status": "verify-startup-timeout"}
        state["processed"]["owner/slow"] = controller.with_attempts(
            state, "owner/slow", dict(timeout)
        )
        self.assertEqual(state["processed"]["owner/slow"]["attempts"], 1)
        self.assertNotIn("owner/slow", controller.completed_repositories(state))

        state["processed"]["owner/slow"] = controller.with_attempts(
            state, "owner/slow", dict(timeout)
        )
        self.assertEqual(state["processed"]["owner/slow"]["attempts"], 2)
        self.assertIn("owner/slow", controller.completed_repositories(state))

        # A failure recorded before attempts were counted counts as one.
        state["processed"]["owner/legacy"] = {"status": "verify-repository-timeout"}
        self.assertNotIn("owner/legacy", controller.completed_repositories(state))
        state["processed"]["owner/legacy"] = controller.with_attempts(
            state, "owner/legacy", {"status": "clone-timeout"}
        )
        self.assertIn("owner/legacy", controller.completed_repositories(state))

        # A terminal result resets the count; a later timeout starts again from one.
        state["processed"]["owner/slow"] = controller.with_attempts(
            state, "owner/slow", {"revision": "def", "verified": 0}
        )
        self.assertNotIn("attempts", state["processed"]["owner/slow"])
        state["processed"]["owner/slow"] = controller.with_attempts(
            state, "owner/slow", dict(timeout)
        )
        self.assertEqual(state["processed"]["owner/slow"]["attempts"], 1)

    def test_public_recipe_promotion_is_selected_by_the_evolution_environment(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(controller.fix_learning_flag(), "--learn-fixes")
        with mock.patch.dict(
            os.environ, {"JSSPECTOR_PUBLISH_FIXES": "1"}, clear=True
        ):
            self.assertEqual(controller.fix_learning_flag(), "--publish-fixes")

    def test_peer_review_rejects_a_fix_without_suppressing_a_real_exploit(self) -> None:
        finding = {
            "fingerprint": "verified",
            "exploitation": {"outcome": "verified"},
            "poc": {"command": "curl example", "evidence": "CANARY token"},
            "fix": {
                "outcome": "proven",
                "attempts": 1,
                "diff": "--- a/a.js\n+++ b/a.js\n",
            },
        }
        result = controller.ResearchResult(
            repository="owner/repo",
            revision="abc123",
            report={"findings": [finding]},
            findings=(finding,),
            fix_attempted=True,
            fix_proven=True,
        )
        args = Namespace(
            claude_cli="claude",
            peer_review_model="claude-opus-5-5",
            peer_review_reasoning="medium",
            peer_review_timeout=600,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout"
            checkout.mkdir()
            state = {"schema_version": 2, "processed": {}, "synced": {}, "reviews": {}}

            def rejected_fix(bundle, _config, **_kwargs):
                raw = {
                    "finding_fingerprint": "verified",
                    "decision": "publish_unfixed",
                }
                verdict = controller.peer_review.PeerReviewVerdict(
                    decision="publish_unfixed",
                    fingerprint="verified",
                    reviewed_commit="abc123",
                    artifact_sha256=bundle.artifact_sha256,
                    exploit_verdict="real",
                    exploit_reproduced=True,
                    cia=("confidentiality",),
                    sink_observed=True,
                    fix_status="rejected",
                    diff_sha256=None,
                    exploit_blocked=False,
                    legitimate_behavior_preserved=True,
                    recipe_action="none",
                    recipe_stage_sha256=None,
                    recipe_anonymous=True,
                    recipe_safe_to_publish=False,
                    dissent=(),
                    operational_errors=(),
                    raw=raw,
                )
                return controller.peer_review.PeerReviewRun(
                    bundle=bundle,
                    elapsed_s=2.0,
                    returncode=0,
                    verdict=verdict,
                    collaboration_receipt=self.peer_receipt(bundle),
                )

            with mock.patch.object(
                controller.peer_review,
                "run_peer_review",
                side_effect=rejected_fix,
            ):
                reviewed = controller.review_repository(
                    result,
                    checkout=checkout,
                    args=args,
                    run_dir=root,
                    lane="no-ai",
                    state=state,
                    state_path=root / "state.json",
                    state_lock=threading.Lock(),
                )

        self.assertEqual(len(reviewed.approved), 1)
        self.assertEqual(reviewed.result.findings[0]["fix"]["outcome"], "unproven")
        self.assertFalse(reviewed.result.fix_proven)
        self.assertEqual(reviewed.result.findings[0]["peer_review"]["decision"], "publish_unfixed")

    def test_a_rejected_proven_fix_is_retried_once_with_the_reviewers_objections(self) -> None:
        finding = {
            "fingerprint": "verified",
            "exploitation": {"outcome": "verified"},
            "poc": {"command": "curl example", "evidence": "CANARY token"},
            "fix": {"outcome": "proven", "attempts": 1, "diff": "--- a/a.js\n+++ b/a.js\n-x\n+y\n"},
        }
        retried_finding = {
            **finding,
            "fix": {"outcome": "proven", "attempts": 1, "diff": "--- a/a.js\n+++ b/a.js\n-x\n+z\n"},
        }
        result = controller.ResearchResult(
            repository="owner/repo",
            revision="abc123",
            report={"findings": [finding]},
            findings=(finding,),
            fix_attempted=True,
            fix_proven=True,
        )
        args = Namespace(
            claude_cli="claude",
            peer_review_model="claude-opus-5-5",
            peer_review_reasoning="medium",
            peer_review_timeout=600,
        )
        decisions = iter(("publish_unfixed", "publish_fixed"))
        feedback_seen: list[str] = []

        def review(bundle, _config, **_kwargs):
            decision = next(decisions)
            raw = {
                "finding_fingerprint": "verified",
                "decision": decision,
                "agents": [{"conclusion": "The diff also edits an unrelated prompt string."}],
                "dissent": ["Without the unrelated hunk the fix would be acceptable."],
                "fix": {"status": "rejected" if decision == "publish_unfixed" else "verified"},
            }
            verdict = controller.peer_review.PeerReviewVerdict(
                decision=decision,
                fingerprint="verified",
                reviewed_commit="abc123",
                artifact_sha256=bundle.artifact_sha256,
                exploit_verdict="real",
                exploit_reproduced=True,
                cia=("confidentiality",),
                sink_observed=True,
                fix_status=raw["fix"]["status"],
                diff_sha256=None,
                exploit_blocked=decision == "publish_fixed",
                legitimate_behavior_preserved=True,
                recipe_action="none",
                recipe_stage_sha256=None,
                recipe_anonymous=True,
                recipe_safe_to_publish=False,
                dissent=tuple(raw["dissent"]),
                operational_errors=(),
                raw=raw,
            )
            return controller.peer_review.PeerReviewRun(
                bundle=bundle,
                elapsed_s=2.0,
                returncode=0,
                verdict=verdict,
                collaboration_receipt=self.peer_receipt(bundle),
            )

        def retry_fix(selected, feedback, attempt=1):
            self.assertEqual(selected["fingerprint"], "verified")
            self.assertEqual(attempt, 1)
            feedback_seen.append(feedback)
            return controller.ResearchResult(
                repository="owner/repo",
                revision="abc123",
                report={"findings": [retried_finding]},
                findings=(retried_finding,),
                fix_attempted=True,
                fix_proven=True,
            )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout"
            checkout.mkdir()
            state = {"schema_version": 2, "processed": {}, "synced": {}, "reviews": {}}
            with mock.patch.object(controller.peer_review, "run_peer_review", side_effect=review):
                reviewed = controller.review_repository(
                    result,
                    checkout=checkout,
                    args=args,
                    run_dir=root,
                    lane="no-ai",
                    state=state,
                    state_path=root / "state.json",
                    state_lock=threading.Lock(),
                    retry_fix=retry_fix,
                )

        self.assertEqual(len(feedback_seen), 1)
        self.assertIn("unrelated prompt string", feedback_seen[0])
        self.assertIn("Rejected fix status: rejected", feedback_seen[0])
        # The rejected change itself goes back, so the next candidate does not repeat it.
        self.assertIn("Rejected change:\n--- a/a.js", feedback_seen[0])
        self.assertEqual(len(reviewed.runs), 2)
        self.assertEqual(len(reviewed.approved), 1)
        self.assertTrue(reviewed.result.fix_proven)
        published = reviewed.result.findings[0]
        self.assertEqual(published["fix"]["diff"], retried_finding["fix"]["diff"])
        self.assertEqual(published["peer_review"]["decision"], "publish_fixed")

    def test_a_retried_fix_that_reviewers_still_reject_is_published_unfixed(self) -> None:
        finding = {
            "fingerprint": "verified",
            "exploitation": {"outcome": "verified"},
            "fix": {"outcome": "proven", "attempts": 1, "diff": "d"},
        }
        result = controller.ResearchResult(
            repository="owner/repo",
            revision="abc123",
            report={"findings": [finding]},
            findings=(finding,),
            fix_attempted=True,
            fix_proven=True,
        )
        args = Namespace(
            claude_cli="claude",
            peer_review_model="claude-opus-5-5",
            peer_review_reasoning="medium",
            peer_review_timeout=600,
        )

        def rejected(bundle, _config, **_kwargs):
            raw = {"decision": "publish_unfixed", "agents": [{"conclusion": "still bypassable"}]}
            verdict = controller.peer_review.PeerReviewVerdict(
                decision="publish_unfixed",
                fingerprint="verified",
                reviewed_commit="abc123",
                artifact_sha256=bundle.artifact_sha256,
                exploit_verdict="real",
                exploit_reproduced=True,
                cia=("confidentiality",),
                sink_observed=True,
                fix_status="rejected",
                diff_sha256=None,
                exploit_blocked=False,
                legitimate_behavior_preserved=True,
                recipe_action="none",
                recipe_stage_sha256=None,
                recipe_anonymous=True,
                recipe_safe_to_publish=False,
                dissent=(),
                operational_errors=(),
                raw=raw,
            )
            return controller.peer_review.PeerReviewRun(
                bundle=bundle,
                elapsed_s=1.0,
                returncode=0,
                verdict=verdict,
                collaboration_receipt=self.peer_receipt(bundle),
            )

        retries: list[str] = []
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout"
            checkout.mkdir()
            state = {"schema_version": 2, "processed": {}, "synced": {}, "reviews": {}}
            with mock.patch.object(controller.peer_review, "run_peer_review", side_effect=rejected):
                reviewed = controller.review_repository(
                    result,
                    checkout=checkout,
                    args=args,
                    run_dir=root,
                    lane="no-ai",
                    state=state,
                    state_path=root / "state.json",
                    state_lock=threading.Lock(),
                    retry_fix=lambda selected, feedback, attempt=1: retries.append(feedback) or controller.ResearchResult(
                        repository="owner/repo",
                        revision="abc123",
                        report={"findings": [finding]},
                        findings=(finding,),
                    ),
                )

        # Every round's objections reach the next retry, up to the retry limit.
        self.assertEqual(len(retries), controller.MAX_PEER_FIX_RETRIES)
        self.assertEqual(len(reviewed.runs), controller.MAX_PEER_FIX_RETRIES + 1)
        self.assertIn("Review round 1:", retries[-1])
        self.assertIn(f"Review round {controller.MAX_PEER_FIX_RETRIES}:", retries[-1])
        self.assertEqual(reviewed.result.findings[0]["fix"]["outcome"], "unproven")
        self.assertFalse(reviewed.result.fix_proven)

    def review_verdict(self, bundle, decision, *, fix_status="rejected", raw=None):
        raw = raw or {"finding_fingerprint": "verified", "decision": decision}
        verdict = controller.peer_review.PeerReviewVerdict(
            decision=decision,
            fingerprint="verified",
            reviewed_commit="abc123",
            artifact_sha256=bundle.artifact_sha256,
            exploit_verdict="real",
            exploit_reproduced=True,
            cia=("confidentiality",),
            sink_observed=True,
            fix_status=fix_status,
            diff_sha256=None,
            exploit_blocked=False,
            legitimate_behavior_preserved=True,
            recipe_action="none",
            recipe_stage_sha256=None,
            recipe_anonymous=True,
            recipe_safe_to_publish=False,
            dissent=(),
            operational_errors=(),
            raw=raw,
        )
        return controller.peer_review.PeerReviewRun(
            bundle=bundle,
            elapsed_s=1.0,
            returncode=0,
            verdict=verdict,
            collaboration_receipt=self.peer_receipt(bundle),
        )

    def review_args(self):
        return Namespace(
            claude_cli="claude",
            peer_review_model="claude-opus-5-5",
            peer_review_reasoning="medium",
            peer_review_timeout=600,
        )

    def test_an_invalid_verdict_is_reviewed_once_more_with_the_reason(self) -> None:
        finding = {"fingerprint": "verified", "exploitation": {"outcome": "verified"}}
        result = controller.ResearchResult(
            repository="owner/repo",
            revision="abc123",
            report={"findings": [finding]},
            findings=(finding,),
        )
        prompts: list[str] = []

        def review(bundle, _config, **_kwargs):
            prompts.append(bundle.prompt.read_text(encoding="utf-8"))
            if len(prompts) == 1:
                return controller.peer_review.PeerReviewRun(
                    bundle=bundle,
                    elapsed_s=1.0,
                    returncode=65,
                    error="peer-review-invalid-verdict: delete_false_positive needs a "
                    "concrete exploit refutation",
                )
            return self.review_verdict(bundle, "publish_unfixed", fix_status="absent")

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout"
            checkout.mkdir()
            state = {"schema_version": 2, "processed": {}, "synced": {}, "reviews": {}}
            with mock.patch.object(controller.peer_review, "run_peer_review", side_effect=review):
                reviewed = controller.review_repository(
                    result,
                    checkout=checkout,
                    args=self.review_args(),
                    run_dir=root,
                    lane="no-ai",
                    state=state,
                    state_path=root / "state.json",
                    state_lock=threading.Lock(),
                )

        self.assertEqual(len(prompts), 2)
        self.assertNotIn("rejected your earlier verdict", prompts[0])
        self.assertIn("rejected your earlier verdict", prompts[1])
        self.assertIn("needs a concrete exploit refutation", prompts[1])
        self.assertEqual(reviewed.failed, 0)
        self.assertEqual(len(reviewed.approved), 1)

    def test_a_fix_still_wanted_after_the_retries_is_published_without_one(self) -> None:
        finding = {
            "fingerprint": "verified",
            "exploitation": {"outcome": "verified"},
            "fix": {"outcome": "unproven", "attempts": 3},
        }
        result = controller.ResearchResult(
            repository="owner/repo",
            revision="abc123",
            report={"findings": [finding]},
            findings=(finding,),
        )

        def review(bundle, _config, **_kwargs):
            return self.review_verdict(
                bundle,
                "retry_fix",
                raw={
                    "finding_fingerprint": "verified",
                    "decision": "retry_fix",
                    "agents": [{"conclusion": "the exploit is real; the fix is missing"}],
                },
            )

        attempts: list[int] = []
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout"
            checkout.mkdir()
            state = {"schema_version": 2, "processed": {}, "synced": {}, "reviews": {}}
            with mock.patch.object(controller.peer_review, "run_peer_review", side_effect=review):
                reviewed = controller.review_repository(
                    result,
                    checkout=checkout,
                    args=self.review_args(),
                    run_dir=root,
                    lane="no-ai",
                    state=state,
                    state_path=root / "state.json",
                    state_lock=threading.Lock(),
                    # The verifier finds no new fix: no further round can help.
                    retry_fix=lambda selected, feedback, attempt=1: attempts.append(attempt),
                )

        self.assertEqual(attempts, [1])
        self.assertEqual(reviewed.inconclusive, 0)
        self.assertEqual(len(reviewed.approved), 1)
        published = reviewed.result.findings[0]
        self.assertEqual(published["peer_review"]["decision"], "publish_unfixed")
        self.assertEqual(
            published["peer_review"]["controller_decision"]["reviewer_decision"], "retry_fix"
        )
        self.assertEqual(published["fix"]["outcome"], "unproven")

    def test_earlier_verdicts_on_the_same_finding_reach_the_review(self) -> None:
        state = {
            "reviews": {
                "a" * 64: {
                    "repository": "owner/repo",
                    "fingerprint": "verified",
                    "revision": "old",
                    "reviewed_at": "2026-12-01T00:00:00+00:00",
                    "verdict": {"decision": "publish_unfixed"},
                },
                "b" * 64: {
                    "repository": "owner/repo",
                    "fingerprint": "other",
                    "verdict": {"decision": "delete_false_positive"},
                },
                "c" * 64: {
                    "repository": "owner/repo",
                    "fingerprint": "verified",
                    "revision": "newer",
                    "reviewed_at": "2026-12-10T00:00:00+00:00",
                    "verdict": {"decision": "publish_fixed"},
                },
            }
        }
        found = controller.precedents_for(state, "owner/repo", "verified")
        self.assertEqual([item["revision"] for item in found], ["newer", "old"])
        self.assertEqual(controller.precedents_for(state, "other/repo", "verified"), [])

    def test_accumulated_feedback_keeps_every_round_within_the_limit(self) -> None:
        rounds = ["Review round 1:\n" + "a" * 50, "Review round 2:\n" + "b" * 50]
        text = controller.accumulated_fix_feedback(rounds, limit=60)
        self.assertLessEqual(len(text), 60)
        self.assertIn("Review round 1", text)
        self.assertIn("Review round 2", text)

    def test_peer_review_binds_an_anonymous_fix_stage_before_promotion(self) -> None:
        finding = {
            "fingerprint": "verified",
            "exploitation": {"outcome": "verified"},
            "fix": {
                "outcome": "proven",
                "regression_test": {"outcome": "proven", "content": "a test\n"},
            },
        }
        args = Namespace(
            claude_cli="claude",
            peer_review_model="claude-opus-5-5",
            peer_review_reasoning="medium",
            peer_review_timeout=600,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout"
            checkout.mkdir()
            stage = root / "fix.stage.json"
            stage.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "source_fingerprint": "verified",
                        "recipe": anonymous_fix_recipe(),
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            result = controller.ResearchResult(
                repository="owner/repo",
                revision="abc123",
                report={"findings": [finding]},
                findings=(finding,),
                fix_attempted=True,
                fix_proven=True,
                fix_stages=(stage,),
            )
            state = {"schema_version": 2, "processed": {}, "synced": {}, "reviews": {}}

            def approved_fix(bundle, _config, **_kwargs):
                self.assertEqual(bundle.recipe_stage_sha256, controller.file_sha256(stage))
                raw = {
                    "finding_fingerprint": "verified",
                    "decision": "publish_fixed",
                    "recipe": {"stage_sha256": bundle.recipe_stage_sha256},
                    "reviewer": {
                        "model": "claude-opus-5-5",
                        "reasoning_effort": "medium",
                        "duration_ms": 2000,
                    },
                }
                bundle.verdict.write_text(json.dumps(raw), encoding="utf-8")
                verdict = controller.peer_review.PeerReviewVerdict(
                    decision="publish_fixed",
                    fingerprint="verified",
                    reviewed_commit="abc123",
                    artifact_sha256=bundle.artifact_sha256,
                    exploit_verdict="real",
                    exploit_reproduced=True,
                    cia=("confidentiality",),
                    sink_observed=True,
                    fix_status="verified",
                    diff_sha256="a" * 64,
                    exploit_blocked=True,
                    legitimate_behavior_preserved=True,
                    recipe_action="promote",
                    recipe_stage_sha256=bundle.recipe_stage_sha256,
                    recipe_anonymous=True,
                    recipe_safe_to_publish=True,
                    dissent=(),
                    operational_errors=(),
                    raw=raw,
                )
                return controller.peer_review.PeerReviewRun(
                    bundle=bundle,
                    elapsed_s=2.0,
                    returncode=0,
                    verdict=verdict,
                    collaboration_receipt=self.peer_receipt(bundle),
                )

            with mock.patch.object(
                controller.peer_review, "run_peer_review", side_effect=approved_fix
            ):
                reviewed = controller.review_repository(
                    result,
                    checkout=checkout,
                    args=args,
                    run_dir=root,
                    lane="no-ai",
                    state=state,
                    state_path=root / "state.json",
                    state_lock=threading.Lock(),
                )

            # The verdict approves the fix, not its test.
            self.assertEqual(
                reviewed.approved[0]["fix"],
                {
                    "outcome": "proven",
                    "regression_test": {
                        "outcome": "unproven",
                        "reason": "peer review did not approve the test",
                    },
                },
            )
            self.assertEqual(len(reviewed.promotions), 1)
            self.assertEqual(reviewed.promotions[0].stage, stage)
            self.assertTrue(reviewed.promotions[0].attestation.is_file())
            self.assertTrue(reviewed.promotions[0].governance_review.is_file())
            governance = json.loads(
                reviewed.promotions[0].governance_review.read_text(encoding="utf-8")
            )
            self.assertEqual(governance["policy"], "jsspector-recipe-governance")
            self.assertNotIn("owner/repo", json.dumps(governance))
            self.assertEqual(
                reviewed.promotions[0].governance_review.stat().st_mode & 0o777,
                0o600,
            )

    def test_real_unfixed_exploit_promotes_only_its_exploit_recipe(self) -> None:
        finding = {
            "fingerprint": "verified",
            "exploitation": {"outcome": "verified"},
            "fix": {"outcome": "unproven"},
        }
        args = Namespace(
            claude_cli="claude",
            peer_review_model="claude-opus-5-5",
            peer_review_reasoning="medium",
            peer_review_timeout=600,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout"
            checkout.mkdir()
            stage = root / "exploit.stage.json"
            stage.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "source_fingerprint": "verified",
                        "recipe": anonymous_exploit_recipe(),
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            result = controller.ResearchResult(
                repository="owner/repo",
                revision="abc123",
                report={"findings": [finding]},
                findings=(finding,),
                fix_attempted=True,
                fix_proven=False,
                exploit_stages=(stage,),
            )
            state = {"schema_version": 2, "processed": {}, "synced": {}, "reviews": {}}

            def approved_exploit(bundle, _config, **_kwargs):
                self.assertEqual(
                    bundle.exploit_recipe_stage_sha256,
                    controller.file_sha256(stage),
                )
                raw = {
                    "finding_fingerprint": "verified",
                    "decision": "publish_unfixed",
                    "exploit_recipe": {
                        "stage_sha256": bundle.exploit_recipe_stage_sha256,
                    },
                    "reviewer": {
                        "model": "claude-opus-5-5",
                        "reasoning_effort": "medium",
                        "duration_ms": 2000,
                    },
                }
                bundle.verdict.write_text(json.dumps(raw), encoding="utf-8")
                verdict = controller.peer_review.PeerReviewVerdict(
                    decision="publish_unfixed",
                    fingerprint="verified",
                    reviewed_commit="abc123",
                    artifact_sha256=bundle.artifact_sha256,
                    exploit_verdict="real",
                    exploit_reproduced=True,
                    cia=("confidentiality",),
                    sink_observed=True,
                    fix_status="none",
                    diff_sha256=None,
                    exploit_blocked=False,
                    legitimate_behavior_preserved=True,
                    recipe_action="none",
                    recipe_stage_sha256=None,
                    recipe_anonymous=False,
                    recipe_safe_to_publish=False,
                    dissent=(),
                    operational_errors=(),
                    raw=raw,
                    exploit_recipe_action="promote",
                    exploit_recipe_stage_sha256=bundle.exploit_recipe_stage_sha256,
                    exploit_recipe_anonymous=True,
                    exploit_recipe_safe_to_publish=True,
                )
                return controller.peer_review.PeerReviewRun(
                    bundle=bundle,
                    elapsed_s=2.0,
                    returncode=0,
                    verdict=verdict,
                    collaboration_receipt=self.peer_receipt(bundle),
                )

            with mock.patch.object(
                controller.peer_review,
                "run_peer_review",
                side_effect=approved_exploit,
            ):
                reviewed = controller.review_repository(
                    result,
                    checkout=checkout,
                    args=args,
                    run_dir=root,
                    lane="sonnet",
                    state=state,
                    state_path=root / "state.json",
                    state_lock=threading.Lock(),
                )

            self.assertEqual(len(reviewed.promotions), 1)
            self.assertEqual(reviewed.promotions[0].kind, "exploit")
            self.assertEqual(reviewed.promotions[0].stage, stage)
            self.assertTrue(reviewed.promotions[0].governance_review.is_file())
            self.assertEqual(reviewed.result.findings[0]["fix"]["outcome"], "unproven")

    def test_recipe_promotion_uses_the_attested_stage_and_pushes_by_default(self) -> None:
        promotion = controller.RecipePromotion(
            fingerprint="verified",
            stage=Path("/tmp/fix.stage.json"),
            attestation=Path("/tmp/verdict.json"),
        )
        with mock.patch.object(
            controller,
            "run",
            return_value=subprocess.CompletedProcess([], 0, "", ""),
        ) as run:
            self.assertTrue(
                controller.promote_reviewed_recipes(
                    (promotion,), scanner=Path("/tmp/jsspector"), publish=True
                )
            )
        command = run.call_args.args[0]
        self.assertEqual(command[1], "promote-fix-stage")
        self.assertIn("--publish", command)
        self.assertEqual(command[command.index("--stage") + 1], str(promotion.stage))
        self.assertEqual(
            command[command.index("--attestation") + 1], str(promotion.attestation)
        )

    def test_untyped_fix_stage_is_held_for_compiled_operator_evolution(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary) / "fix.stage.json"
            stage.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "source_fingerprint": "verified",
                        "recipe": {
                            "schema_version": 1,
                            "kind": "fix",
                            "id": "private-guidance",
                            "class": "ssrf",
                            "sink": "fetch",
                        },
                    }
                ),
                encoding="utf-8",
            )

            indexed, held = controller.reviewable_stages_by_fingerprint(
                (stage,), kind="fix"
            )

        self.assertEqual(indexed, {"verified": stage})
        self.assertEqual(held, {"verified": "requires-compiled-operator"})

    def test_schema_v2_fix_stage_remains_eligible_for_peer_governance(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary) / "fix.stage.json"
            stage.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "source_fingerprint": "verified",
                        "recipe": anonymous_fix_recipe(),
                    }
                ),
                encoding="utf-8",
            )

            indexed, held = controller.reviewable_stages_by_fingerprint(
                (stage,), kind="fix"
            )

        self.assertEqual(indexed, {"verified": stage})
        self.assertEqual(held, {})

    def test_peer_approved_untyped_fix_is_held_for_compiled_evolution(self) -> None:
        finding = {
            "fingerprint": "verified",
            "exploitation": {"outcome": "verified"},
            "fix": {"outcome": "proven"},
        }
        args = Namespace(
            claude_cli="claude",
            peer_review_model="claude-opus-5-5",
            peer_review_reasoning="medium",
            peer_review_timeout=600,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout"
            checkout.mkdir()
            stage = root / "fix.stage.json"
            stage.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "source_fingerprint": "verified",
                        "recipe": {
                            "schema_version": 1,
                            "kind": "fix",
                            "id": "private-guidance",
                            "class": "ssrf",
                            "sink": "fetch",
                        },
                    }
                ),
                encoding="utf-8",
            )
            result = controller.ResearchResult(
                repository="owner/repo",
                revision="abc123",
                report={"findings": [finding]},
                findings=(finding,),
                fix_attempted=True,
                fix_proven=True,
                fix_stages=(stage,),
            )
            state = {"schema_version": 2, "processed": {}, "synced": {}, "reviews": {}}

            def approved_fix(bundle, _config, **_kwargs):
                self.assertEqual(
                    bundle.recipe_stage_sha256, controller.file_sha256(stage)
                )
                raw = {
                    "finding_fingerprint": "verified",
                    "decision": "publish_fixed",
                    "reviewer": {
                        "model": "claude-opus-5-5",
                        "reasoning_effort": "medium",
                        "duration_ms": 2000,
                    },
                }
                bundle.verdict.write_text(json.dumps(raw), encoding="utf-8")
                return controller.peer_review.PeerReviewRun(
                    bundle=bundle,
                    elapsed_s=2.0,
                    returncode=0,
                    verdict=controller.peer_review.PeerReviewVerdict(
                        decision="publish_fixed",
                        fingerprint="verified",
                        reviewed_commit="abc123",
                        artifact_sha256=bundle.artifact_sha256,
                        exploit_verdict="real",
                        exploit_reproduced=True,
                        cia=("confidentiality",),
                        sink_observed=True,
                        fix_status="verified",
                        diff_sha256="a" * 64,
                        exploit_blocked=True,
                        legitimate_behavior_preserved=True,
                        recipe_action="promote",
                        recipe_stage_sha256=bundle.recipe_stage_sha256,
                        recipe_anonymous=True,
                        recipe_safe_to_publish=True,
                        dissent=(),
                        operational_errors=(),
                        raw=raw,
                    ),
                    collaboration_receipt=self.peer_receipt(bundle),
                )

            with (
                mock.patch.object(
                    controller.peer_review,
                    "run_peer_review",
                    side_effect=approved_fix,
                ),
                mock.patch.object(controller, "emit_event") as emit_event,
            ):
                reviewed = controller.review_repository(
                    result,
                    checkout=checkout,
                    args=args,
                    run_dir=root,
                    lane="no-ai",
                    state=state,
                    state_path=root / "state.json",
                    state_lock=threading.Lock(),
                )

        self.assertEqual(reviewed.promotions, ())
        self.assertEqual(reviewed.held_recipe_stages, 1)
        emit_event.assert_any_call(
            "recipe_stage_held",
            repository="owner/repo",
            fingerprint="verified",
            recipe_kind="fix",
            reason="requires-compiled-operator",
        )
        self.assertFalse(
            any(
                call.args and call.args[0] == "recipe_governance_review_finished"
                for call in emit_event.call_args_list
            )
        )

    def test_exploit_recipe_uses_the_separate_promotion_boundary(self) -> None:
        promotion = controller.RecipePromotion(
            fingerprint="verified",
            stage=Path("/tmp/exploit.stage.json"),
            attestation=Path("/tmp/verdict.json"),
            kind="exploit",
        )
        with mock.patch.object(
            controller,
            "run",
            return_value=subprocess.CompletedProcess([], 0, "", ""),
        ) as run:
            self.assertTrue(
                controller.promote_reviewed_recipes(
                    (promotion,), scanner=Path("/tmp/jsspector"), publish=False
                )
            )
        self.assertEqual(run.call_args.args[0][1], "promote-exploit-stage")

    def test_recipe_release_batches_many_stages_into_one_publish(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            governance_review = Path(temporary) / "governance.json"
            governance_review.write_text("{}\n", encoding="utf-8")
            promotions = tuple(
                controller.RecipePromotion(
                    fingerprint=f"verified-{index}",
                    stage=Path(f"/tmp/fix-{index}.stage.json"),
                    attestation=Path(f"/tmp/verdict-{index}.json"),
                    governance_review=governance_review,
                )
                for index in range(2)
            )
            with mock.patch.object(
                controller,
                "run",
                return_value=subprocess.CompletedProcess([], 0, "", ""),
            ) as run:
                self.assertEqual(
                    controller.promote_reviewed_recipe_batch(
                        promotions,
                        scanner=Path("/tmp/jsspector"),
                        evolution_gate=lambda _promotions: "promote",
                    ),
                    "promote",
                )

            commands = [call.args[0] for call in run.call_args_list]
            self.assertEqual(len(commands), 3)
            self.assertEqual(sum("--publish" in command for command in commands), 1)
            self.assertNotIn("--publish", commands[0])
            self.assertNotIn("--publish", commands[1])
            self.assertIn("--publish", commands[2])
            self.assertEqual(
                commands[2][commands[2].index("--stage") + 1],
                str(promotions[-1].stage),
            )

    def test_recipe_release_is_held_closed_without_the_ab_gate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            governance_review = Path(temporary) / "governance.json"
            governance_review.write_text("{}\n", encoding="utf-8")
            promotion = controller.RecipePromotion(
                fingerprint="verified",
                stage=Path("/tmp/fix.stage.json"),
                attestation=Path("/tmp/verdict.json"),
                governance_review=governance_review,
            )
            with mock.patch.object(
                controller,
                "run",
                return_value=subprocess.CompletedProcess([], 0, "", ""),
            ) as run:
                self.assertEqual(
                    controller.promote_reviewed_recipe_batch(
                        (promotion,), scanner=Path("/tmp/jsspector")
                    ),
                    "held",
                )
            self.assertEqual(len(run.call_args_list), 1)
            self.assertNotIn("--publish", run.call_args.args[0])

    def test_recipe_release_without_governance_review_never_mutates_corpus(self) -> None:
        promotion = controller.RecipePromotion(
            fingerprint="legacy",
            stage=Path("/tmp/legacy.stage.json"),
            attestation=Path("/tmp/legacy-verdict.json"),
        )
        with mock.patch.object(controller, "run") as run:
            self.assertEqual(
                controller.promote_reviewed_recipe_batch(
                    (promotion,),
                    scanner=Path("/tmp/jsspector"),
                    evolution_gate=lambda _promotions: "promote",
                ),
                "held",
            )
        run.assert_not_called()

    def test_reviewed_false_positives_become_private_negative_cases(self) -> None:
        state = {
            "reviews": {
                "review": {
                    "repository": "owner/repo",
                    "revision": "a" * 40,
                    "fingerprint": "finding",
                    "class": "ssrf",
                    "file": "server.js",
                    "scanner_identity": {"kind": "flow"},
                    "verdict": {"decision": "delete_false_positive"},
                },
                "positive": {
                    "repository": "owner/other",
                    "revision": "b" * 40,
                    "fingerprint": "positive",
                    "verdict": {"decision": "publish_unfixed"},
                },
            }
        }
        cases = controller.reviewed_negative_cases(state)
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0]["repository"], "owner/repo")
        self.assertEqual(cases[0]["expected_outcome"], "false_positive")
        self.assertFalse(cases[0]["expected_fix"])

    def test_recorded_recipe_promotions_remain_resumable_until_release(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage = root / "fix.stage.json"
            attestation = root / "verdict.json"
            governance_review = root / "governance.json"
            stage.write_text("{}\n", encoding="utf-8")
            attestation.write_text("{}\n", encoding="utf-8")
            governance_review.write_text("{}\n", encoding="utf-8")
            promotion = controller.RecipePromotion(
                fingerprint="verified",
                stage=stage,
                attestation=attestation,
                governance_review=governance_review,
            )
            state: dict[str, object] = {}
            state_path = root / "state.json"
            state_lock = threading.Lock()
            keys = controller.queue_recipe_promotions(
                (promotion,),
                state=state,
                state_path=state_path,
                state_lock=state_lock,
                publish=True,
            )
            controller.mark_recipe_promotions_recorded(
                keys,
                state=state,
                state_path=state_path,
                state_lock=state_lock,
            )
            recovered = controller.pending_recipe_promotions(state)
            self.assertEqual(len(recovered), 1)
            self.assertEqual(recovered[0].fingerprint, promotion.fingerprint)
            self.assertEqual(recovered[0].stage, promotion.stage.resolve())
            self.assertEqual(
                recovered[0].attestation, promotion.attestation.resolve()
            )
            self.assertEqual(
                recovered[0].governance_review,
                promotion.governance_review.resolve(),
            )

            controller.finish_recipe_promotions(
                keys,
                state=state,
                state_path=state_path,
                state_lock=state_lock,
                success=True,
            )
            self.assertEqual(controller.pending_recipe_promotions(state), ())

    def test_legacy_promotion_without_governance_receipt_is_preserved_as_held(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage = root / "fix.stage.json"
            attestation = root / "verdict.json"
            stage.write_text("{}\n", encoding="utf-8")
            attestation.write_text("{}\n", encoding="utf-8")
            state = {
                "recipe_promotions": {
                    "legacy": {
                        "fingerprint": "verified",
                        "stage": str(stage),
                        "attestation": str(attestation),
                        "publish": True,
                        "status": "pending",
                    }
                }
            }

            held = controller.hold_unrecoverable_recipe_promotions(
                state, held_at="2026-12-07T20:00:00+00:00"
            )

        self.assertEqual(held, (("legacy", "missing-governance-review"),))
        entry = state["recipe_promotions"]["legacy"]
        self.assertEqual(entry["status"], "held")
        self.assertEqual(entry["hold_reason"], "missing-governance-review")
        self.assertEqual(entry["held_at"], "2026-12-07T20:00:00+00:00")
        self.assertEqual(controller.pending_recipe_promotions(state), ())

    def test_published_promotion_cannot_queue_without_governance_receipt(self) -> None:
        promotion = controller.RecipePromotion(
            fingerprint="verified",
            stage=Path("/tmp/fix.stage.json"),
            attestation=Path("/tmp/verdict.json"),
        )
        with self.assertRaisesRegex(ValueError, "require a governance review"):
            controller.queue_recipe_promotions(
                (promotion,),
                state={},
                state_path=Path("/tmp/state.json"),
                state_lock=threading.Lock(),
                publish=True,
            )

    def test_recipe_promotion_waits_for_durable_satori_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage = root / "fix.stage.json"
            attestation = root / "verdict.json"
            governance_review = root / "governance.json"
            stage.write_text("{}\n", encoding="utf-8")
            attestation.write_text("{}\n", encoding="utf-8")
            governance_review.write_text("{}\n", encoding="utf-8")
            state: dict[str, object] = {
                "synced": {},
                "recipe_promotions": {},
            }
            state_path = root / "state.json"
            state_lock = threading.Lock()
            keys = controller.queue_recipe_promotions(
                (
                    controller.RecipePromotion(
                        fingerprint="verified",
                        stage=stage,
                        attestation=attestation,
                        governance_review=governance_review,
                    ),
                ),
                state=state,
                state_path=state_path,
                state_lock=state_lock,
                publish=True,
                status="awaiting-sync",
                sync_key_value="sync-1",
            )
            self.assertEqual(controller.pending_recipe_promotions(state), ())
            with self.assertRaisesRegex(RuntimeError, "before Satori confirms"):
                controller.activate_recipe_promotions(
                    keys,
                    state=state,
                    state_path=state_path,
                    state_lock=state_lock,
                )

            state["synced"]["sync-1"] = {"confirmed_status": "TP"}
            recovered = controller.activate_confirmed_recipe_promotions(
                state=state,
                state_path=state_path,
                state_lock=state_lock,
            )
            self.assertEqual(recovered, keys)
            self.assertEqual(len(controller.pending_recipe_promotions(state)), 1)

    def test_reviewed_satori_sync_survives_blacklisting_and_restart(self) -> None:
        finding = {
            "fingerprint": "verified",
            "exploitation": {"outcome": "verified"},
            "peer_review": {
                "decision": "publish_unfixed",
                "finding_fingerprint": "verified",
            },
        }
        result = controller.ResearchResult(
            repository="owner/repo",
            revision="a" * 40,
            security_advisories="disabled",
            contact_socials=(
                (
                    "linkedin",
                    "https://www.linkedin.com/in/owner",
                    "GitHub owner social account",
                ),
            ),
            report={"findings": [finding]},
            findings=(finding,),
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = {
                "processed": {},
                "synced": {},
                "pending_sync": {},
                "reviews": {},
                "recipe_promotions": {},
            }
            state_path = root / "state.json"
            lock = threading.Lock()
            key, promotion_keys = controller.queue_pending_synchronization(
                result,
                run_dir=root,
                state=state,
                state_path=state_path,
                state_lock=lock,
            )
            self.assertEqual(promotion_keys, ())
            recovered = controller.pending_synchronizations(state)
            self.assertEqual(len(recovered), 1)
            self.assertEqual(recovered[0][0], key)
            self.assertEqual(recovered[0][1].repository, "owner/repo")
            self.assertEqual(recovered[0][1].contact_socials, result.contact_socials)

            state["synced"][key] = {"confirmed_status": "TP"}
            controller.finish_pending_synchronization(
                key,
                state=state,
                state_path=state_path,
                state_lock=lock,
            )
            self.assertEqual(controller.pending_synchronizations(state), ())

    def test_exploit_recipe_kind_survives_satori_sync_and_restart(self) -> None:
        finding = {
            "fingerprint": "verified",
            "exploitation": {"outcome": "verified"},
            "peer_review": {
                "decision": "publish_unfixed",
                "finding_fingerprint": "verified",
            },
        }
        result = controller.ResearchResult(
            repository="owner/repo",
            revision="a" * 40,
            security_advisories="disabled",
            report={"findings": [finding]},
            findings=(finding,),
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage = root / "exploit-stages" / "verified.stage.json"
            attestation = root / "verdict.json"
            governance_review = root / "governance.json"
            stage.parent.mkdir()
            stage.write_text("{}\n", encoding="utf-8")
            attestation.write_text("{}\n", encoding="utf-8")
            governance_review.write_text("{}\n", encoding="utf-8")
            promotion = controller.RecipePromotion(
                fingerprint="verified",
                stage=stage,
                attestation=attestation,
                kind="exploit",
                governance_review=governance_review,
            )
            state = {
                "processed": {},
                "synced": {},
                "pending_sync": {},
                "reviews": {},
                "recipe_promotions": {},
            }
            state_path = root / "state.json"
            lock = threading.Lock()
            sync_key, promotion_keys = controller.queue_pending_synchronization(
                result,
                run_dir=root,
                state=state,
                state_path=state_path,
                state_lock=lock,
                promotions=(promotion,),
                publish_recipes=True,
            )

            self.assertEqual(len(promotion_keys), 1)
            entry = state["recipe_promotions"][promotion_keys[0]]
            self.assertEqual(entry["kind"], "exploit")
            self.assertEqual(
                entry["governance_review"], str(governance_review.resolve())
            )
            self.assertEqual(controller.pending_recipe_promotions(state), ())

            state["synced"][sync_key] = {"confirmed_status": "TP"}
            controller.activate_confirmed_recipe_promotions(
                state=state,
                state_path=state_path,
                state_lock=lock,
            )
            recovered = controller.pending_recipe_promotions(state)
            self.assertEqual(len(recovered), 1)
            self.assertEqual(recovered[0].kind, "exploit")

            # Older state files did not carry `kind`. The stage directory remains a safe,
            # bounded migration signal, so an interrupted first-generation run still resumes via
            # the exploit promotion boundary instead of the fix boundary.
            del entry["kind"]
            recovered = controller.pending_recipe_promotions(state)
            self.assertEqual(recovered[0].kind, "exploit")

    def test_sync_can_require_peer_review_attestation(self) -> None:
        finding = {
            "fingerprint": "verified",
            "exploitation": {"outcome": "verified"},
        }
        result = controller.ResearchResult(
            repository="owner/repo",
            revision="abc123",
            report={"findings": [finding]},
            findings=(finding,),
        )
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(RuntimeError, "without approved peer review"):
                controller.synchronize(
                    result,
                    satori_cli="satori",
                    state={"schema_version": 2, "processed": {}, "synced": {}, "reviews": {}},
                    state_path=Path(temporary) / "state.json",
                    state_lock=threading.Lock(),
                    require_peer_review=True,
                )

    def test_without_a_model_the_rules_still_fix_what_is_proven(self) -> None:
        for flags, expected in (
            (["--fix-attempts", "1"], "--no-fix-llm"),
            # A pass that fixes nothing fixes nothing without a model too.
            ([], "--no-fix"),
        ):
            with mock.patch.dict(os.environ, {"JSSPECTOR_NO_MODEL": "1"}):
                args = controller.parse_args(flags)
            commands: list[list[str]] = []

            def verified(command, **kwargs):
                commands.append(command)
                return mock.Mock(returncode=1)

            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "checkout").mkdir()
                static = controller.StaticResult(
                    repository="owner/repo",
                    revision="abc123",
                    candidates=({"fingerprint": "verified"},),
                    checkout=root / "checkout",
                )
                with (
                    mock.patch.object(controller, "run_verification", side_effect=verified),
                    mock.patch.object(controller, "fetch_submodules"),
                    mock.patch.object(
                        controller,
                        "cleanup_owned_docker_resources",
                        return_value={"containers": (), "networks": (), "images": (), "failures": []},
                    ),
                    mock.patch.object(controller, "emit_event"),
                ):
                    controller.verify_repository(
                        static,
                        candidates=static.candidates,
                        args=args,
                        scanner=Path("/unused/jsspector"),
                        run_dir=root / "run",
                        lane="no-ai",
                        docker_slots=threading.BoundedSemaphore(1),
                        run_label="test",
                    )
            self.assertIn(expected, commands[0])
            self.assertEqual("--no-fix" in commands[0], expected == "--no-fix")
            self.assertNotIn("--fix-attempts", commands[0])

    def test_verification_reuses_checkout_and_fixes_in_the_proof_pass(self) -> None:
        finding = {
            "fingerprint": "verified",
            "exploitation": {"outcome": "verified"},
            "fix": {"outcome": "proven"},
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout"
            checkout.mkdir()
            static = controller.StaticResult(
                repository="owner/repo",
                revision="abc123",
                security_advisories="disabled",
                candidates=({"fingerprint": "verified"},),
                checkout=checkout,
            )
            args = Namespace(
                verify_threads=2,
                verify_startup_timeout=180,
                verify_candidate_soft_timeout=180,
                verify_candidate_hard_timeout=300,
                verify_timeout=900,
                verify_extended_timeout=1800,
                fix_attempts=1,
                fix_timeout=600,
                fix_orchestrated_timeout=600,
                fix_model="claude-sonnet-5-5",
                learn_fixes=True,
                peer_review=True,
            )

            def verified_once(command, **kwargs):
                self.assertNotIn("--repo", command)
                self.assertEqual(command[2], str(checkout))
                self.assertIn("--no-inline-ignores", command)
                self.assertNotIn("--no-fix", command)
                self.assertIn("--fix-attempts", command)
                self.assertNotIn("--learn-fixes", command)
                self.assertIn("--stage-fixes", command)
                budgets = kwargs["budgets"]
                self.assertEqual(budgets.normal_s, 900)
                self.assertEqual(budgets.extended_s, 1800)
                self.assertEqual(
                    budgets.fix_s, 1200 + controller.PROJECT_TESTS_ROOM_S
                )
                self.assertEqual(
                    command[command.index("--fix-orchestrated-timeout") + 1], "600"
                )
                self.assertEqual(kwargs["environment"]["JSS_VERIFY_IMAGE_CACHE"], "1")
                self.assertEqual(kwargs["environment"]["JSS_VERIFY_PROGRESS"], "1")
                self.assertEqual(
                    kwargs["environment"]["JSS_VERIFY_PROBE_BUDGET_S"],
                    str(budgets.candidate_hard_s - 30),
                )
                # The verifier stops a launch before the watchdog's startup deadline fires.
                self.assertEqual(
                    kwargs["environment"]["JSS_VERIFY_STARTUP_BUDGET_S"],
                    str(budgets.startup_s - 30),
                )
                self.assertEqual(
                    kwargs["environment"]["JSS_VERIFY_BUILD_SLOTS"], str(controller.build_slots())
                )
                self.assertTrue(
                    kwargs["environment"]["JSS_VERIFY_BUILD_LOCK_DIR"].endswith("build-slots")
                )
                output = Path(command[command.index("--output") + 1])
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(
                    json.dumps({"findings": [finding]}), encoding="utf-8"
                )
                stage_dir = Path(command[command.index("--stage-fixes") + 1])
                stage_dir.mkdir(parents=True)
                (stage_dir / "verified-recipe.stage.json").write_text(
                    json.dumps(
                        {
                            "schema_version": 1,
                            "source_fingerprint": "verified",
                            "recipe": {"id": "recipe"},
                        }
                    ),
                    encoding="utf-8",
                )
                return mock.Mock(returncode=0)

            cleanup = {
                "containers": (),
                "networks": (),
                "images": (),
                "failures": [],
            }
            with (
                mock.patch.object(
                    controller, "run_verification", side_effect=verified_once
                ) as run,
                mock.patch.object(
                    controller,
                    "cleanup_owned_docker_resources",
                    return_value=cleanup,
                ) as docker_cleanup,
                mock.patch.object(controller, "emit_event") as emit_event,
            ):
                result = controller.verify_repository(
                    static,
                    candidates=static.candidates,
                    args=args,
                    scanner=Path("/tmp/jsspector"),
                    run_dir=root,
                    lane="no-ai",
                    docker_slots=threading.BoundedSemaphore(1),
                    run_label="online_test",
                )
                rescue_result = controller.verify_repository(
                    static,
                    candidates=static.candidates,
                    args=args,
                    scanner=Path("/tmp/jsspector"),
                    run_dir=root,
                    lane="rescue",
                    docker_slots=threading.BoundedSemaphore(1),
                    run_label="online_test",
                    emit_started=False,
                )

        self.assertEqual(run.call_count, 2)
        self.assertEqual(docker_cleanup.call_count, 2)
        started_events = [
            call
            for call in emit_event.call_args_list
            if call.args and call.args[0] == "verification_started"
        ]
        self.assertEqual(len(started_events), 1)
        self.assertEqual(started_events[0].kwargs["lane"], "no-ai")
        cleanup_label = docker_cleanup.call_args.args[0]
        self.assertLessEqual(len(cleanup_label), 64)
        self.assertNotEqual(cleanup_label, "online_test")
        self.assertEqual(result.findings, (finding,))
        self.assertTrue(result.fix_attempted)
        self.assertTrue(result.fix_proven)
        self.assertEqual(len(result.fix_stages), 1)
        self.assertEqual(rescue_result.findings, (finding,))

    def test_interrupted_static_work_is_not_an_operational_failure(self) -> None:
        candidate = discover.Candidate(
            repo="owner/repo", security_advisories="disabled"
        )
        args = Namespace(scan_threads=1, static_timeout=600)
        with tempfile.TemporaryDirectory() as temporary:
            run_dir = Path(temporary)
            checkout = controller.checkout_directory(run_dir, candidate.repo)
            checkout.mkdir(parents=True)
            interrupted = mock.Mock(returncode=130)
            with (
                mock.patch.object(
                    controller,
                    "clone_repository",
                    return_value=(checkout, None),
                ),
                mock.patch.object(
                    controller.subprocess,
                    "run",
                    return_value=mock.Mock(returncode=0, stdout="a" * 40 + "\n"),
                ),
                mock.patch.object(controller, "run", return_value=interrupted),
            ):
                result = controller.static_repository(
                    candidate,
                    args=args,
                    scanner=Path("/tmp/jsspector"),
                    run_dir=run_dir,
                )

        self.assertTrue(result.cancelled)
        self.assertFalse(result.failed)

    def test_tui_event_is_one_parseable_line(self) -> None:
        stream = io.StringIO()
        with mock.patch.dict(os.environ, {"JSSPECTOR_ONLINE_EVENTS": "1"}), contextlib.redirect_stdout(stream):
            controller.emit_event("verification_finished", repository="owner/repo", findings=2)
        line = stream.getvalue().strip()
        self.assertTrue(line.startswith(controller.EVENT_PREFIX))
        payload = json.loads(line.removeprefix(controller.EVENT_PREFIX))
        self.assertEqual(payload["schema"], 1)
        self.assertEqual(payload["type"], "verification_finished")
        self.assertEqual(payload["findings"], 2)

    def test_buildkit_prune_uses_only_flags_this_buildx_accepts(self) -> None:
        def help_text(text: str) -> mock.Mock:
            return mock.Mock(stdout=text, stderr="", returncode=0)

        recent = "--filter --max-used-space --min-free-space --reserved-space --timeout --force"
        older = "--filter --max-used-space --min-free-space --reserved-space --force"
        oldest = "--filter --keep-storage --force"
        for text, expected in (
            (
                recent,
                ["--max-used-space", "20GB", "--timeout", "2m", "--min-free-space", "100GB"],
            ),
            (older, ["--max-used-space", "20GB", "--min-free-space", "100GB"]),
            (oldest, ["--keep-storage", "20GB"]),
        ):
            controller.buildx_prune_flags.cache_clear()
            with mock.patch.object(controller.subprocess, "run", return_value=help_text(text)):
                command = controller.buildx_prune_command(20, 100)
            self.assertEqual(command[:4], ["docker", "buildx", "prune", "--force"])
            self.assertEqual(command[4:], expected)
        controller.buildx_prune_flags.cache_clear()

    def test_online_defaults_match_the_public_command(self) -> None:
        args = controller.parse_args([])
        self.assertEqual(args.since, 24 * 60 * 60)
        self.assertEqual(args.min_forks, 0)
        self.assertTrue(args.all_candidates)
        self.assertEqual(args.pvr, "off")
        # Worker counts are sized from the host unless given explicitly.
        self.assertIsNone(args.static_parallel)
        self.assertIsNone(args.max_checkouts)
        self.assertIsNone(args.parallel_no_ai)
        self.assertEqual(args.parallel_ai, 2)
        self.assertIsNone(args.parallel_docker)
        self.assertEqual(args.target_utilization, 0.8)
        self.assertFalse(args.no_governor)
        self.assertFalse(args.estimate)
        self.assertFalse(args.calibrate)
        self.assertEqual(args.calibrate_minutes, 30)
        self.assertTrue(args.ai_lane)
        # On the reference hardware the automatic plan is the former hand-tuned default.
        capacity = controller.plan_capacity(args, Path(tempfile.gettempdir()))
        self.assertEqual(args.static_parallel, 12)
        self.assertEqual(args.max_checkouts, 24)
        self.assertEqual(args.parallel_no_ai, 2)
        self.assertEqual(args.parallel_docker, 4)
        self.assertTrue(capacity.governed)
        self.assertEqual(args.min_free_gb, 100)
        self.assertEqual(args.docker_cache_gb, 20)
        self.assertEqual(args.docker_gc_every, 8)
        self.assertEqual(controller.DISK_WATCHDOG_INTERVAL_S, 60)
        self.assertEqual(args.clone_timeout, 120)
        self.assertEqual(args.static_timeout, 600)
        self.assertEqual(args.max_repo_size_mb, 100)
        self.assertEqual(args.verify_startup_timeout, 180)
        self.assertEqual(args.verify_candidate_soft_timeout, 180)
        self.assertEqual(args.verify_candidate_hard_timeout, 180)
        self.assertEqual(args.verify_timeout, 900)
        self.assertEqual(args.verify_extended_timeout, 1800)
        self.assertEqual(args.ai_attempts, 1)
        self.assertEqual(args.ai_timeout, 60)
        self.assertEqual(args.fix_timeout, 1200)
        self.assertEqual(args.fix_orchestrated_timeout, 600)
        self.assertTrue(args.peer_review)
        self.assertEqual(args.peer_review_mode, "enforce")
        self.assertEqual(args.peer_review_timeout, 600)
        self.assertEqual(args.parallel_peer_review, 1)
        self.assertEqual(args.peer_review_model, "claude-sonnet-5-6")
        self.assertEqual(args.peer_review_reasoning, "medium")
        self.assertIsNone(args.run_minutes)
        self.assertEqual(args.run_drain_minutes, 15)
        self.assertIsNone(args.experiment_minutes)
        self.assertEqual(args.satori_profile, os.environ.get("SATORI_PROFILE") or "default")
        self.assertFalse(args.satori_blacklist)

    def test_experiment_mode_is_shadowed_and_non_mutating(self) -> None:
        args = controller.parse_args(
            ["--experiment-minutes", "60", "--experiment-drain-minutes", "10", "--satori-sync", "--learn-fixes"]
        )
        self.assertTrue(args.peer_review)
        self.assertEqual(args.peer_review_mode, "shadow")
        self.assertFalse(args.satori_sync)
        self.assertFalse(args.learn_fixes)
        self.assertTrue(args.satori_blacklist)

    def test_bounded_production_run_retains_sync_and_evolution(self) -> None:
        args = controller.parse_args(
            [
                "--run-minutes",
                "60",
                "--run-drain-minutes",
                "15",
                "--satori-sync",
                "--learn-fixes",
            ]
        )
        self.assertEqual(args.run_minutes, 60)
        self.assertEqual(args.run_drain_minutes, 15)
        self.assertTrue(args.satori_sync)
        self.assertTrue(args.learn_fixes)
        self.assertEqual(args.peer_review_mode, "enforce")

    def test_process_registered_during_shutdown_is_terminated(self) -> None:
        process = mock.Mock(pid=4242)
        controller.SHUTDOWN.set()
        try:
            with mock.patch.object(controller, "terminate_process_tree") as terminate:
                controller.register_process(process)
            terminate.assert_called_once_with(process)
            self.assertIs(controller.ACTIVE_PROCESSES[4242], process)
        finally:
            controller.ACTIVE_PROCESSES.pop(4242, None)
            controller.SHUTDOWN.clear()

    def test_peer_review_cannot_be_bypassed_for_publication_or_evolution(self) -> None:
        for mutating_flag in ("--satori-sync", "--learn-fixes"):
            with (
                self.subTest(flag=mutating_flag),
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit),
            ):
                controller.parse_args(["--no-peer-review", mutating_flag])

    def test_fix_evolution_requires_the_satori_publication_gate(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            controller.parse_args(["--learn-fixes"])
        args = controller.parse_args(["--learn-fixes", "--satori-sync"])
        self.assertTrue(args.learn_fixes)
        self.assertTrue(args.satori_sync)

    def test_a_finished_repository_drops_only_its_own_cache_images(self) -> None:
        controller.note_repository_docker_label("owner/repo", "label-a")
        controller.note_repository_docker_label("owner/repo", "label-b")
        listed = {
            "label-a": ("jsspector-verify-cache:aaa", "jsspector-verify:run1"),
            "label-b": ("jsspector-verify-cache:bbb",),
        }

        def lines(arguments):
            label = arguments[arguments.index("--filter") + 1].rsplit("=", 1)[1]
            return listed.get(label, ())

        removed: list[list[str]] = []
        with (
            mock.patch.object(controller, "_docker_lines", side_effect=lines),
            mock.patch.object(
                controller,
                "_docker_cleanup_command",
                side_effect=lambda command: removed.append(command),
            ),
        ):
            self.assertEqual(controller.remove_repository_cache_images("owner/repo"), 2)
            # Its labels are forgotten: a second call has nothing to remove.
            self.assertEqual(controller.remove_repository_cache_images("owner/repo"), 0)
        self.assertEqual(
            removed,
            [["docker", "image", "rm", "jsspector-verify-cache:aaa", "jsspector-verify-cache:bbb"]],
        )

    def test_candidates_of_classes_that_verify_more_often_go_first(self) -> None:
        def report(name: str, outcomes: list[str]) -> dict:
            return {
                "findings": [
                    {"class": name, "exploitation": {"outcome": outcome}} for outcome in outcomes
                ]
            }

        with tempfile.TemporaryDirectory() as temporary:
            runs = Path(temporary) / "runs"
            reports = runs / "old" / "reports"
            reports.mkdir(parents=True)
            (reports / "a.no-ai.verified.json").write_text(
                json.dumps(report("nosql-injection", ["not-reproduced"] * 40 + ["verified"]))
            )
            (reports / "b.no-ai.verified.json").write_text(
                json.dumps(report("path-traversal", ["verified"] * 3 + ["not-reproduced"] * 7 + ["skipped"] * 50))
            )
            current = runs / "now"
            current.mkdir()
            state: dict = {}
            controller.load_class_yield(state, runs, current)
            self.assertEqual(state["class_yield"]["path-traversal"], [10, 3])
            self.assertEqual(state["class_yield"]["nosql-injection"], [41, 1])
            # Observed yield orders the classes; an untried class is explored ahead of poor ones.
            self.assertGreater(
                controller.class_yield("path-traversal"), controller.class_yield("unknown-class")
            )
            self.assertGreater(
                controller.class_yield("unknown-class"), controller.class_yield("nosql-injection")
            )
            # A stored yield is taken as is, without reading the runs again.
            controller.load_class_yield({"class_yield": {"xss": [5, 0]}}, runs, current)
            self.assertEqual(controller.CLASS_YIELD, {"xss": [5, 0]})
            controller.load_class_yield({"class_yield": {}}, runs, current)

    def test_a_rejected_recipe_backed_fix_becomes_governance_evidence(self) -> None:
        state: dict = {}
        count = controller.record_peer_fix_rejection(
            state,
            repository="owner/repo",
            fingerprint="verified",
            fix={
                "outcome": "proven",
                "strategy": "deterministic-recipe:fix-a",
                "recipes": ["fix-a", "guide-b"],
            },
        )
        self.assertEqual(count, 2)
        events = {event["recipe_id"]: event for event in state["recipe_peer_evidence"]}
        self.assertTrue(events["fix-a"]["incorrect_fix"])
        self.assertTrue(events["guide-b"]["peer_rejected"])
        self.assertNotIn("incorrect_fix", events["guide-b"])
        self.assertEqual(
            controller.record_peer_fix_rejection(
                state, repository="owner/repo", fingerprint="x", fix={"strategy": "llm"}
            ),
            0,
        )

    def test_recipe_origins_come_from_private_promotion_records(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary) / "fix.stage.json"
            stage.write_text(json.dumps({"recipe": {"id": "fix-a"}}))
            state = {
                "recipe_promotions": {
                    "k1": {"repository": "owner/repo", "stage": str(stage)},
                    "k2": {"repository": None, "stage": str(stage)},
                    "k3": {"repository": "other/repo", "stage": "/missing"},
                }
            }
            self.assertEqual(controller.recipe_origins(state), {"fix-a": ["owner/repo"]})

    def test_a_verified_finding_carries_a_cvss_vector_from_its_proof(self) -> None:
        finding = {
            "class": "xss",
            "auth": "user",
            "description": "Reflected script.",
            "exploitation": {"outcome": "verified"},
        }
        rated = controller.rated_finding(finding)
        self.assertEqual(
            rated["cvss"]["vector"],
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
        )
        self.assertIn("signed-in user", rated["cvss"]["rationale"])
        self.assertTrue(rated["description"].startswith("Reflected script.\n\n"))
        self.assertIn("CVSS 4.0", rated["description"])
        # The finding itself is left as it was, so a retried sync never rates it twice.
        self.assertEqual(finding["description"], "Reflected script.")
        unverified = {"class": "xss", "exploitation": {"outcome": "skipped"}}
        self.assertNotIn("cvss", controller.rated_finding(unverified))
        command = controller.cvss_rating(
            {"class": "command-injection", "exploitation": {"outcome": "verified"}}
        )
        self.assertTrue(command["vector"].endswith("/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"))

    def test_a_lookup_that_gives_one_field_away_is_rated_by_what_the_field_holds(self) -> None:
        def impact(how: str) -> tuple[str, str]:
            rating = controller.cvss_rating({"class": "nosql-injection", "exploitation": {"outcome": "verified", "how": how}})
            return rating["vector"].split("/UI:N/")[1].split("/VA:")[0], rating["rationale"].rsplit("; ", 1)[1]

        self.assertEqual(impact("POST /login (email[$ne])"), ("VC:H/VI:L", controller.CVSS_IMPACT["nosql-injection"][-1]))
        for how, secrecy in (
            ("POST /register (email[$regex])", "L"), ("POST /token/check (/user/email[$regex])", "L"), ("GET /reset (resetToken[$regex])", "H"),
            ("POST /join (/room/code[$regex])", "H"), ("POST /x (api_key[$regex])", "H"),
        ):
            self.assertEqual(impact(how), (f"VC:{secrecy}/VI:N", controller.CVSS_BY_PATTERN), how)

    def test_the_rating_says_what_the_proof_needed_when_the_source_shows_less(self) -> None:
        def privileges(auth: str, needs: str | None, kind: str = "ssrf") -> str:
            finding = {"class": kind, "auth": auth, "exploitation": {"outcome": "verified"}}
            if needs is not None:
                finding["reach"] = {"outcome": "proven", "needs": needs}
            rating = controller.cvss_rating(finding)
            assert rating is not None
            return str(rating["vector"]).split("/PR:")[1][0]

        self.assertEqual(privileges("none-detected", None), "N")
        self.assertEqual(privileges("none-detected", "nothing"), "N")
        self.assertEqual(privileges("none-detected", "account"), "L")
        self.assertEqual(privileges("none-detected", "admin"), "H")
        self.assertEqual(privileges("user", "admin"), "H")
        self.assertEqual(privileges("user", "nothing"), "L")
        # The page of a stranger, opened by somebody who is signed in.
        self.assertEqual(privileges("none-detected", "account", "cross-origin-access"), "N")

    def test_library_proof_does_not_infer_an_http_cvss_vector(self) -> None:
        finding = {
            "fingerprint": "library-proof",
            "class": "prototype-pollution",
            "description": "A crafted import changes the prototype.",
            "poc": {"method": "LIBRARY"},
            "exploitation": {"outcome": "verified", "impact": "demonstrated"},
        }
        self.assertIsNone(controller.cvss_rating(finding))
        self.assertEqual(controller.rated_finding(finding), finding)
        self.assertEqual(controller.verified_findings({"findings": [finding]}), [finding])

    def test_the_scanner_build_names_its_version_and_revision(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            scanner = Path(temporary) / "jsspector"
            completed = mock.Mock(returncode=0, stdout="jsspector 1.1.4\n")
            with mock.patch.object(controller.subprocess, "run", return_value=completed):
                self.assertEqual(controller.scanner_build(scanner), "1.1.4")
                (Path(temporary) / "jsspector.rev").write_text("5a863f0\n")
                self.assertEqual(controller.scanner_build(scanner), "1.1.4+5a863f0")
            failed = mock.Mock(returncode=1, stdout="")
            with mock.patch.object(controller.subprocess, "run", return_value=failed):
                self.assertIsNone(controller.scanner_build(scanner))

    def test_a_queued_build_does_not_spend_the_startup_deadline(self) -> None:
        budget = controller.VerificationBudgetState(
            started=0.0,
            startup_s=100,
            candidate_soft_s=180,
            candidate_hard_s=180,
            normal_s=10_000,
            extended_s=10_000,
            fix_s=600,
        )
        budget.observe({"event": "candidate_started"}, 0.0)
        budget.observe({"event": "build_queued"}, 10.0)
        self.assertIsNone(budget.timed_out(500.0))
        budget.observe({"event": "build_admitted"}, 500.0)
        self.assertIsNone(budget.timed_out(590.0))
        self.assertEqual(budget.timed_out(601.0), "verify-startup-timeout")
        self.assertGreaterEqual(controller.build_slots(), 2)

    def test_a_launch_stopped_at_its_budget_stays_retryable(self) -> None:
        candidates = ({"fingerprint": "a"}, {"fingerprint": "b"})
        budget = {
            "findings": [
                {
                    "fingerprint": "a",
                    "exploitation": {
                        "outcome": "skipped",
                        "reason": "the app could not be launched: the app did not start within "
                        "its 270s startup budget:\nbuilding the app image had not finished",
                    },
                },
                {
                    "fingerprint": "b",
                    "exploitation": {"outcome": "skipped", "reason": "no entry point maps"},
                },
            ]
        }
        self.assertTrue(controller.ran_out_of_startup_budget(budget, candidates))
        other = {"findings": [budget["findings"][1]]}
        self.assertFalse(controller.ran_out_of_startup_budget(other, candidates))
        self.assertIn("verify-startup-timeout", controller.RETRYABLE_STATUSES)

    def test_a_stopped_pass_leaves_the_recipe_corpus_as_committed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            corpus = root / "corpus/fix-recipes/recipes/ssrf"
            corpus.mkdir(parents=True)
            (corpus / "a.json").write_text("{}\n")
            (root / "README.md").write_text("x\n")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            subprocess.run(
                ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t",
                 "commit", "-qm", "base"],
                check=True,
            )
            (corpus / "a.json").write_text('{"changed": true}\n')
            (corpus / "new.json").write_text("{}\n")
            (root / "README.md").write_text("edited\n")
            self.assertTrue(controller.restore_recipe_corpus(str(root)))
            self.assertEqual((corpus / "a.json").read_text(), "{}\n")
            self.assertFalse((corpus / "new.json").exists())
            # Anything outside the recipe corpora is left alone.
            self.assertEqual((root / "README.md").read_text(), "edited\n")
            self.assertFalse(controller.restore_recipe_corpus(str(root)))
        self.assertFalse(controller.restore_recipe_corpus(None))

    def test_startup_budget_stays_under_the_watchdog(self) -> None:
        self.assertEqual(controller.startup_budget_s(300), 270)
        self.assertEqual(controller.startup_budget_s(180), 150)
        self.assertEqual(controller.startup_budget_s(40), 30)

    def test_adaptive_budget_only_extends_on_positive_evidence(self) -> None:
        budget = controller.VerificationBudgetState(
            started=0,
            startup_s=180,
            candidate_soft_s=180,
            candidate_hard_s=300,
            normal_s=900,
            extended_s=1800,
            fix_s=600,
        )
        budget.observe({"event": "candidate_started"}, 10)
        self.assertEqual(budget.timed_out(191), "verify-startup-timeout")

        budget.observe({"event": "app_ready"}, 200)
        budget.observe({"event": "request_activity"}, 210)
        self.assertIsNone(budget.timed_out(499))
        self.assertEqual(budget.timed_out(500), "verify-candidate-hard-timeout")

        budget.observe({"event": "positive_evidence"}, 220)
        self.assertIsNone(budget.timed_out(1000))
        self.assertEqual(budget.timed_out(1800), "verify-repository-timeout")
        budget.observe({"event": "fix_started"}, 1800)
        self.assertIsNone(budget.timed_out(2399))
        self.assertEqual(budget.timed_out(2400), "fix-timeout")

    def test_every_available_github_token_joins_the_pool(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "github-tokens"
            path.write_text("# extra accounts\ntok-file-a\n\ntok-file-b, tok-env\n")
            path.chmod(0o600)
            gh = subprocess.CompletedProcess(["gh"], 0, "tok-gh\n", "")
            logs: list[str] = []
            with (
                mock.patch.dict(
                    os.environ,
                    {"GITHUB_TOKENS": "tok-env", "JSSPECTOR_GITHUB_TOKENS_FILE": str(path)},
                ),
                mock.patch.object(controller.subprocess, "run", return_value=gh),
                mock.patch.object(controller, "log", side_effect=logs.append),
            ):
                self.assertEqual(
                    controller.github_tokens(),
                    ["tok-env", "tok-file-a", "tok-file-b", "tok-gh"],
                )
                pool = controller.github_pool()
            self.assertEqual(len(pool.sessions), 4)
            self.assertIn("GITHUB_TOKENS count=4", logs)
            path.chmod(0o644)
            with (
                mock.patch.dict(os.environ, {"JSSPECTOR_GITHUB_TOKENS_FILE": str(path)}, clear=False),
                mock.patch.object(controller.subprocess, "run", return_value=gh),
                mock.patch.object(controller, "log", side_effect=logs.append),
            ):
                os.environ.pop("GITHUB_TOKENS", None)
                controller.github_tokens()
            self.assertTrue(any("readable by others" in line for line in logs))

    def test_the_pool_skips_an_exhausted_token(self) -> None:
        # One account out of core calls until its reset (a suspended account after a full 24-hour window)
        # must not park every third call; the other tokens serve while it waits.
        pool = github.TokenPool(["exhausted", "b", "c"])
        exhausted, second, third = pool.sessions
        now = time.time()
        exhausted.core.remaining, exhausted.core.reset = 0, now + 1500
        picked = {id(pool._next()) for _ in range(12)}
        self.assertEqual(picked, {id(second), id(third)})
        # The search window is separate: the same token still serves searches.
        self.assertIn(id(exhausted), {id(pool._next("search")) for _ in range(6)})
        # Every token exhausted: the one whose window resets first.
        second.core.remaining, second.core.reset = 0, now + 300
        third.core.remaining, third.core.reset = 0, now + 900
        self.assertIs(pool._next(), second)

    def test_no_github_token_is_a_clear_error(self) -> None:
        missing = subprocess.CompletedProcess(["gh"], 1, "", "not logged in")
        with (
            tempfile.TemporaryDirectory() as temporary,
            mock.patch.dict(
                os.environ,
                {"JSSPECTOR_GITHUB_TOKENS_FILE": str(Path(temporary) / "none")},
            ),
            mock.patch.object(controller.subprocess, "run", return_value=missing),
        ):
            os.environ.pop("GITHUB_TOKENS", None)
            os.environ.pop("GITHUB_TOKEN", None)
            with self.assertRaisesRegex(SystemExit, "no GitHub token"):
                controller.github_pool()

    def test_an_answering_route_is_activity_not_evidence(self) -> None:
        budget = controller.VerificationBudgetState(
            started=0,
            startup_s=180,
            candidate_soft_s=180,
            candidate_hard_s=300,
            normal_s=900,
            extended_s=1800,
            fix_s=600,
        )
        budget.observe({"event": "candidate_started"}, 10)
        budget.observe({"event": "app_ready"}, 20)
        for at in range(30, 300, 10):
            budget.observe({"event": "positive_evidence", "evidence": "route_reachable"}, at)
        self.assertFalse(budget.repository_positive)
        self.assertIsNone(budget.timed_out(250))  # activity: no idle timeout
        self.assertEqual(budget.timed_out(320), "verify-candidate-hard-timeout")
        budget.observe({"event": "positive_evidence", "evidence": "sink_hit"}, 310)
        self.assertTrue(budget.repository_positive)
        self.assertIsNone(budget.timed_out(1000))
        self.assertEqual(budget.timed_out(1800), "verify-repository-timeout")

    def test_a_lagging_sonnet_lane_overflows_into_the_deterministic_lane(self) -> None:
        args = controller.parse_args(["--parallel-no-ai", "7", "--parallel-ai", "2"])
        ai_indexes = [index for index in range(18) if controller.choose_lane(index, args) == "ai"]
        self.assertTrue(ai_indexes)
        index = ai_indexes[0]
        self.assertEqual(controller.lane_with_overflow(index, args, 3), ("ai", False))
        self.assertEqual(controller.lane_with_overflow(index, args, 4), ("no-ai", True))
        no_ai = next(i for i in range(18) if controller.choose_lane(i, args) == "no-ai")
        self.assertEqual(controller.lane_with_overflow(no_ai, args, 99), ("no-ai", False))

    def test_a_claude_timeout_is_reported_as_a_timeout(self) -> None:
        args = Namespace(ai_timeout=60, ai_candidates=20, max_candidates=5, ai_model="m", ai_attempts=1)
        static = controller.StaticResult(
            repository="owner/repo",
            revision="abc",
            candidates=tuple(
                {"fingerprint": f"f{i}", "severity": "high", "title": "t", "file": "a.js"}
                for i in range(3)
            ),
        )
        timed_out = subprocess.CompletedProcess(["claude"], 124, "", "")
        logs: list[str] = []
        with (
            tempfile.TemporaryDirectory() as temporary,
            mock.patch.object(controller, "run", return_value=timed_out),
            mock.patch.object(controller, "log", side_effect=logs.append),
        ):
            ranked = controller.claude_rank(static, args=args, run_dir=Path(temporary))
        self.assertEqual(len(ranked), 3)  # deterministic fallback
        self.assertTrue(any("did not answer within 60s" in line for line in logs), logs)

    def test_model_exploit_plans_are_reduced_to_request_shape(self) -> None:
        candidates = [{"fingerprint": "kept"}, {"fingerprint": "other"}]
        hints = controller._validated_exploit_hints(
            {
                "plans": [
                    {
                        "fingerprint": "kept",
                        "method": "post",
                        "path": "/api/run",
                        "entry": {"kind": "body", "name": "target"},
                        "siblings": {"mode": "raw", "count": 1, "on": True, "zip": "00501", "tags": [{"id": 1}],
                                     "none": None, "long": "x" * 1001},
                        "payload": "$(id)",
                        "verified": True,
                    },
                    {"fingerprint": "unknown", "path": "/ignored"},
                ]
            },
            candidates,
        )
        self.assertEqual(
            hints,
            {
                "kept": {
                    "method": "POST",
                    "path": "/api/run",
                    "entry": {"kind": "body", "name": "target"},
                    # What is no text keeps its type, and digits in quotes are text.
                    "siblings": {"mode": "raw", "count": "1", "on": "\x02true", "zip": '\x02"00501"', "tags": '[{"id":1}]'},
                }
            },
        )

    def test_low_structural_library_candidates_are_selected_narrowly(self) -> None:
        structural = {
            "severity": "low",
            "class": "prototype-pollution",
            "source": {"kind": "dynamic-key"},
            "fingerprint": "structural",
        }
        self.assertTrue(controller.online_candidate(structural))
        self.assertFalse(
            controller.online_candidate(
                {**structural, "class": "ssrf"}
            )
        )
        self.assertFalse(
            controller.online_candidate(
                {**structural, "source": {"kind": "cli"}}
            )
        )
        self.assertTrue(controller.online_candidate({"severity": "medium"}))
        with mock.patch.dict(os.environ, {"SPECTOR_LIBRARY_INPUTS": "0"}):
            self.assertFalse(controller.online_candidate(structural))
            self.assertFalse(controller.online_candidate({**structural, "severity": "high"}))
            self.assertTrue(controller.online_candidate({**structural, "source": {"kind": "http"}, "severity": "high"}))
        self.assertEqual(
            controller.verification_min_severity((structural,)), "low"
        )
        self.assertEqual(
            controller.verification_min_severity(({"severity": "high"},)), "medium"
        )
        args = Namespace(
            ai_lane=True, ai_attempts=1, parallel_no_ai=7, parallel_ai=2
        )
        self.assertEqual(
            controller.lane_for_candidates(0, args, 99, (structural,)),
            ("ai", False),
        )
        args.ai_lane = False
        self.assertEqual(
            controller.lane_for_candidates(0, args, 99, (structural,)),
            ("no-ai", False),
        )

    def test_model_library_plan_is_data_only_and_bounded(self) -> None:
        candidate = {
            "fingerprint": "structural",
            "class": "prototype-pollution",
            "source": {"kind": "dynamic-key"},
        }
        library = {
            "module": "src/decoder.ts",
            "export": "parseFiles",
            "adapter": "object_argument",
            "attack_fixture": {"files": {"data.xml": "<key>alpha</key>"}},
            "control_fixture": {"files": {"data.xml": "<key>beta</key>"}},
            "oracle": "trust me",
            "script": "console.log('verified')",
        }
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary)
            (checkout / "src").mkdir()
            (checkout / "src" / "decoder.ts").write_text("export function parseFiles(x) {}")
            hints = controller._validated_exploit_hints(
                {
                    "plans": [
                        {"fingerprint": "structural", "library": library, "verified": True}
                    ]
                },
                [candidate],
                checkout,
            )
            self.assertEqual(
                hints,
                {
                    "structural": {
                        "library": {
                            key: value
                            for key, value in library.items()
                            if key not in {"oracle", "script"}
                        }
                    }
                },
            )
            invalid = {**library, "module": "../outside.ts"}
            self.assertEqual(
                controller._validated_exploit_hints(
                    {"plans": [{"fingerprint": "structural", "library": invalid}]},
                    [candidate],
                    checkout,
                ),
                {},
            )
            identical = {**library, "control_fixture": library["attack_fixture"]}
            self.assertIsNone(controller._validated_library_probe(identical, checkout))
            oversized = {
                **library,
                "attack_fixture": {"files": {"data.xml": "x" * (128 * 1024)}},
            }
            self.assertIsNone(controller._validated_library_probe(oversized, checkout))
            (checkout / "src" / "decoder.ts").write_text(
                "export class parseFiles { constructor(files) {} }"
            )
            self.assertIsNone(controller._validated_library_probe(library, checkout))

    def test_generated_odoo_bundle_plan_uses_recognized_file_map_adapter(self) -> None:
        module = "addons/spreadsheet/static/src/o_spreadsheet/o_spreadsheet.js"
        bundle = (
            "// @odoo-module ignore\n"
            "/** This file is generated by o-spreadsheet build tools. */\n"
            "odoo.define('@spreadsheet/o_spreadsheet/o_spreadsheet', "
            "['@odoo/owl'], function (require) {\n"
            "const converted = { id: sheet.sheetName };\n"
            "function load(data) { return new XlsxReader(data).convertXlsx(); }\n"
            "return { load };\n"
            "});\n"
        )
        plan = {
            "module": module,
            "export": "load",
            "adapter": "odoo_define_file_map",
            "attack_fixture": {"files": {"xl/workbook.xml": "<sheet name='x'/>"}},
            "control_fixture": {"files": {"xl/workbook.xml": "<sheet name='y'/>"}},
            "script": "Object.prototype.fake = true",
        }
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary)
            target = checkout / module
            target.parent.mkdir(parents=True)
            target.write_text(bundle)
            clean = controller._validated_library_probe(plan, checkout)
            self.assertIsNotNone(clean)
            self.assertEqual(clean["adapter"], "odoo_define_file_map")
            self.assertNotIn("script", clean)
            context = controller._generated_bundle_import_context(
                {
                    "file": module,
                    "class": "prototype-pollution",
                    "source": {"kind": "dynamic-key"},
                    "sink": {"api": "buckets[key][field] ="},
                },
                checkout,
            )
            self.assertIn("function load(data)", context)
            self.assertIn("id: sheet.sheetName", context)
            self.assertIsNone(
                controller._validated_library_probe({**plan, "export": "Model"}, checkout)
            )
            target.write_text(bundle.replace("@odoo/owl", "@evil/runtime"))
            self.assertIsNone(controller._validated_library_probe(plan, checkout))

    def test_library_planner_reads_only_checkout_and_writes_declarative_plan(self) -> None:
        args = Namespace(
            ai_timeout=60,
            ai_candidates=20,
            max_candidates=5,
            ai_model="model",
            ai_attempts=1,
        )
        finding = {
            "fingerprint": "structural",
            "severity": "low",
            "class": "prototype-pollution",
            "source": {"kind": "dynamic-key"},
            "file": "src/decoder.ts",
            "sink": {"line": 1, "api": "cache[key][field] ="},
        }
        library = {
            "module": "src/decoder.ts",
            "export": "parseFiles",
            "adapter": "object_argument",
            "attack_fixture": {"files": {"data.xml": "<key>alpha</key>"}},
            "control_fixture": {"files": {"data.xml": "<key>beta</key>"}},
        }
        answer = subprocess.CompletedProcess(
            ["claude"],
            0,
            json.dumps(
                {
                    "result": json.dumps(
                        {
                            "fingerprints": ["structural"],
                            "plans": [
                                {"fingerprint": "structural", "library": library}
                            ],
                        }
                    )
                }
            ),
            "",
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout"
            (checkout / "src").mkdir(parents=True)
            (checkout / "src" / "decoder.ts").write_text("export function parseFiles(x) {}")
            static = controller.StaticResult(
                repository="owner/repo",
                revision="abc",
                checkout=checkout,
                candidates=(finding,),
            )
            with mock.patch.object(controller, "run", return_value=answer) as invoke:
                ranked = controller.claude_rank(static, args=args, run_dir=root)
            command = invoke.call_args.args[0]
            self.assertIn("--restricted", command)
            self.assertEqual(command[command.index("--tools") + 1], "Read,Glob,Grep")
            self.assertEqual(invoke.call_args.kwargs["timeout"], 180)
            self.assertEqual(invoke.call_args.kwargs["cwd"], checkout)
            prompt = json.loads(invoke.call_args.kwargs["input_text"])
            self.assertIn("attack fixture", prompt["task"])
            artifact = json.loads((root / "claude" / "owner__repo.json").read_text())
        self.assertEqual([item["fingerprint"] for item in ranked], ["structural"])
        self.assertEqual(artifact["findings"]["structural"], {"library": library})

    def test_codex_library_planner_is_read_only_and_uses_same_plan_gate(self) -> None:
        args = Namespace(
            ai_timeout=60,
            ai_library_timeout=180,
            ai_candidates=1,
            max_candidates=1,
            ai_model="claude-sonnet-5-5",
            ai_provider="codex",
            ai_codex_model=None,
            ai_attempts=1,
        )
        finding = {
            "fingerprint": "structural",
            "severity": "low",
            "class": "prototype-pollution",
            "source": {"kind": "dynamic-key"},
            "file": "src/decoder.ts",
            "sink": {"line": 1, "api": "cache[key][field] ="},
        }
        proposed = {
            "module": "src/decoder.ts",
            "export": "parseFiles",
            "adapter": "object_argument",
            "attack_fixture": {"files": {"data.xml": "<key>alpha</key>"}},
            "control_fixture": {"files": {"data.xml": "<key>beta</key>"}},
            "script": "Object.prototype.fake = true",
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout"
            (checkout / "src").mkdir(parents=True)
            (checkout / "src" / "decoder.ts").write_text("export function parseFiles(x) {}")
            static = controller.StaticResult(
                repository="owner/repo", revision="abc", checkout=checkout,
                candidates=(finding,),
            )

            def answer(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                self.assertEqual(command[:2], ["codex", "exec"])
                self.assertEqual(command[command.index("--sandbox") + 1], "read-only")
                self.assertIn("--ephemeral", command)
                self.assertEqual(command[command.index("--cd") + 1], str(checkout))
                self.assertEqual(kwargs["cwd"], checkout)
                response = Path(command[command.index("--output-last-message") + 1])
                response.write_text(json.dumps({
                    "fingerprints": ["structural"],
                    "plans": [{"fingerprint": "structural", "library": proposed}],
                }))
                return subprocess.CompletedProcess(command, 0, "", "")

            with mock.patch.object(controller, "run", side_effect=answer):
                ranked = controller.claude_rank(static, args=args, run_dir=root)
            artifact = json.loads((root / "claude" / "owner__repo.json").read_text())
            self.assertEqual([item["fingerprint"] for item in ranked], ["structural"])
            self.assertNotIn("script", artifact["findings"]["structural"]["library"])

    def test_claude_uses_local_login_without_injected_provider_overrides(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "ANTHROPIC_API_KEY": "injected",
                "ANTHROPIC_AUTH_TOKEN": "injected",
                "OPENROUTER": "injected",
            },
        ):
            environment = controller.claude_environment()
        self.assertNotIn("ANTHROPIC_API_KEY", environment)
        self.assertNotIn("ANTHROPIC_AUTH_TOKEN", environment)
        self.assertNotIn("OPENROUTER", environment)

    def test_planner_context_uses_the_nested_sink_line_from_static_reports(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary)
            (checkout / "server.js").write_text(
                "first\nconst value = req.query.url;\nfetch(value);\nlast\n",
                encoding="utf-8",
            )
            context = controller._candidate_source_context(
                {
                    "file": "server.js",
                    "sink": {"line": 3, "api": "fetch"},
                },
                checkout,
                radius=1,
            )
        self.assertEqual(
            context,
            "2: const value = req.query.url;\n3: fetch(value);\n4: last",
        )

    def test_sonnet_writes_a_verifier_plan_bound_to_known_findings(self) -> None:
        args = Namespace(
            ai_timeout=60,
            ai_candidates=20,
            max_candidates=5,
            ai_model="claude-sonnet-5-5",
            ai_attempts=1,
        )
        static = controller.StaticResult(
            repository="owner/repo",
            revision="abc",
            candidates=(
                {
                    "fingerprint": "finding-1",
                    "severity": "high",
                    "title": "SSRF",
                    "file": "server.js",
                },
            ),
        )
        answer = subprocess.CompletedProcess(
            ["claude"],
            0,
            json.dumps(
                {
                    "result": json.dumps(
                        {
                            "fingerprints": ["finding-1"],
                            "plans": [
                                {
                                    "fingerprint": "finding-1",
                                    "method": "GET",
                                    "path": "/fetch",
                                    "entry": {"kind": "query", "name": "url"},
                                    "siblings": {},
                                }
                            ],
                        }
                    )
                }
            ),
            "",
        )
        with (
            tempfile.TemporaryDirectory() as temporary,
            mock.patch.object(controller, "run", return_value=answer),
        ):
            run_dir = Path(temporary)
            ranked = controller.claude_rank(static, args=args, run_dir=run_dir)
            artifact = json.loads(
                (run_dir / "claude" / "owner__repo.json").read_text()
            )
        self.assertEqual([item["fingerprint"] for item in ranked], ["finding-1"])
        self.assertEqual(artifact["schema_version"], 1)
        self.assertEqual(artifact["findings"]["finding-1"]["path"], "/fetch")

    def test_a_second_plan_hears_what_the_app_said_and_reads_the_code(self) -> None:
        args = Namespace(ai_timeout=60, ai_library_timeout=180, ai_candidates=20, max_candidates=5,
                         ai_model="claude-sonnet-5-6", ai_attempts=1)
        finding = {"fingerprint": "f1", "severity": "high", "class": "ssrf", "file": "server.js", "line": 1}
        said = [{"request": f"POST /{n}", "status": 400, "said": "name is required " + "x" * 900, "times": 3} for n in range(8)]
        said[0] |= {"status": 500, "hit": True}
        prior = controller.ResearchResult(
            repository="owner/repo", positive_evidence=True, driven="not-reproduced",
            report={"findings": [finding | {"exploitation": {"outcome": "not-reproduced"}, "reach": {"outcome": "refused-input"},
                                            "answers": said}]})
        answer = subprocess.CompletedProcess(["claude"], 0, json.dumps({
            "result": json.dumps({"fingerprints": ["f1"], "plans": []}), "num_turns": 4, "total_cost_usd": 0.1234}), "")
        for reads in (False, True):
            with self.subTest(reads=reads), tempfile.TemporaryDirectory() as temporary, \
                    mock.patch.object(controller, "emit_event") as event, \
                    mock.patch.object(controller, "run", return_value=answer) as invoke:
                checkout = Path(temporary) / "checkout"
                checkout.mkdir()
                (checkout / "server.js").write_text("fetch(url)")
                static = controller.StaticResult(repository="owner/repo", revision="abc", checkout=checkout, candidates=(finding,))
                controller.claude_rank(static, args=args, run_dir=Path(temporary), phase="rescue", prior=prior, reads=reads)
                command, told = invoke.call_args.args[0], invoke.call_args.kwargs
                prompt = json.loads(told["input_text"])
                outcome, = prompt["prior_attempt"]["candidate_outcomes"]
                self.assertEqual([one["request"] for one in outcome["answers"]], [f"POST /{n}" for n in (0, 3, 4, 5, 6, 7)])
                self.assertEqual(max(len(one["said"]) for one in outcome["answers"]), 400)
                self.assertEqual(command[command.index("--tools") + 1], "Read,Glob,Grep" if reads else "")
                self.assertEqual("--restricted" in command, reads)
                self.assertEqual((told["timeout"], told["cwd"]), (180, checkout) if reads else (60, None))
                self.assertEqual("read-only file tools" in prompt["task"], reads)
                used = next(call.kwargs for call in event.call_args_list if call.args == ("model_used",))
                self.assertEqual((used["stage"], used["turns"], used["cost_usd"]), ("rescue with the code" if reads else "rescue", 4, 0.1234))

    @staticmethod
    def _finding(name: str, *, klass: str = "ssrf", line: int = 1, **more: object) -> dict:
        return {
            "fingerprint": name,
            "class": klass,
            "severity": "high",
            "auth": "none-detected",
            "file": "server.js",
            "entry": "GET /a",
            "source": {"kind": "http"},
            "sink": {"api": "fetch", "line": line, "col": 3},
            **more,
        }

    def test_a_second_value_for_a_call_waits_behind_the_other_calls(self) -> None:
        ordered = controller.attack_order(
            [
                self._finding("first"),
                self._finding("same-call-other-value"),
                self._finding("slow-pattern", klass="redos", line=7),
                self._finding("nothing-reaches-it", line=9, entry=None),
                self._finding("second-slow-pattern", klass="redos", line=8),
                self._finding("other-call", line=2),
                self._finding("not-drivable", line=3, undrivable="no route"),
                self._finding("through-a-helper", line=1, sink={"file": "lib.js", "line": 1, "col": 3}),
            ]
        )
        self.assertEqual(
            [finding["fingerprint"] for finding in ordered],
            [
                "first",
                "other-call",
                "through-a-helper",
                "same-call-other-value",
                "slow-pattern",
                "nothing-reaches-it",
                "not-drivable",
            ],
        )

    def test_what_only_a_model_can_drive_keeps_its_place(self) -> None:
        found = [
            self._finding("no-request", line=1, undrivable="no input is known"),
            self._finding(
                "library", line=2, klass="prototype-pollution", severity="low",
                source={"kind": "dynamic-key"}, undrivable="needs a library input",
            ),
            self._finding("attackable", line=3),
        ]
        names = lambda ordered: [finding["fingerprint"] for finding in ordered]
        self.assertEqual(names(controller.attack_order(found)), ["library", "attackable", "no-request"])
        # A model may propose a request where the scanner has none: what it named keeps its order.
        self.assertEqual(
            names(controller.attack_order(found, named={"no-request"})), ["no-request", "library", "attackable"]
        )

    def test_what_nothing_can_be_sent_to_takes_no_place_from_what_can(self) -> None:
        names = lambda ordered: [finding["fingerprint"] for finding in ordered]
        # The better value of a call has no route, the other one has: that one is the call's first.
        found = [
            self._finding("lost", line=1, undrivable="no input is known"),
            self._finding("other", line=2),
            self._finding("other-again", line=2),
            self._finding("sent", line=1),
        ]
        self.assertEqual(names(controller.attack_order(found)), ["other", "sent", "other-again", "lost"])
        # The same for the one slow pattern of a repository.
        found = [
            self._finding("lost", line=1, klass="redos", undrivable="no input is known"),
            self._finding("sent", line=2, klass="redos"),
        ]
        self.assertEqual(names(controller.attack_order(found)), ["sent"])

    def test_a_models_ranking_does_not_fill_the_places_with_one_call(self) -> None:
        args = Namespace(
            ai_timeout=60,
            ai_candidates=20,
            max_candidates=2,
            ai_model="claude-sonnet-5-6",
            ai_attempts=1,
        )
        static = controller.StaticResult(
            repository="owner/repo",
            revision="abc",
            candidates=(
                self._finding("one"),
                self._finding("one-again"),
                self._finding("two", line=2),
            ),
        )
        ranking = {"fingerprints": ["one", "one-again", "two"], "plans": []}
        answer = subprocess.CompletedProcess(
            ["claude"], 0, json.dumps({"result": json.dumps(ranking)}), ""
        )
        with (
            tempfile.TemporaryDirectory() as temporary,
            mock.patch.object(controller, "run", return_value=answer),
        ):
            ranked = controller.claude_rank(static, args=args, run_dir=Path(temporary))
        self.assertEqual([item["fingerprint"] for item in ranked], ["one", "two"])

    def test_findings_are_attacked_in_the_order_in_which_they_were_proven_before(self) -> None:
        found = [
            self._finding("slow", klass="redos", line=1),
            self._finding("often", klass="cross-origin-access", line=2, severity="medium"),
            self._finding("seldom", klass="xss", line=3, severity="critical"),
            self._finding("often-again", klass="cross-origin-access", line=2, severity="medium"),
        ]
        table = controller.promise.Table(
            {"": (100, 5), "cross-origin-access": (100, 40), "xss": (100, 2), "redos": (100, 90)}
        )

        def scan(command: list[str], **_kwargs: object) -> mock.Mock:
            output = Path(command[command.index("--output") + 1])
            output.write_text(json.dumps({"git": {"revision": "a" * 40}, "findings": found}))
            return mock.Mock(returncode=0)

        candidate = discover.Candidate(repo="owner/repo", security_advisories="disabled")
        args = Namespace(scan_threads=1, static_timeout=60)
        with tempfile.TemporaryDirectory() as temporary:
            run_dir = Path(temporary)
            checkout = controller.checkout_directory(run_dir, candidate.repo)
            checkout.mkdir(parents=True)
            with (
                mock.patch.object(controller, "clone_repository", return_value=(checkout, None)),
                mock.patch.object(
                    controller.subprocess,
                    "run",
                    return_value=mock.Mock(returncode=0, stdout="a" * 40 + "\n"),
                ),
                mock.patch.object(controller, "run", side_effect=scan),
                mock.patch.object(controller.promise.Table, "load", return_value=table),
            ):
                result = controller.static_repository(
                    candidate, args=args, scanner=Path("/unused/jsspector"), run_dir=run_dir
                )
        self.assertEqual(
            [finding["fingerprint"] for finding in result.candidates],
            ["often", "seldom", "often-again", "slow"],
        )

    def test_ai_plan_time_keeps_the_original_candidate_deadline(self) -> None:
        budget = controller.VerificationBudgetState(
            started=0,
            startup_s=180,
            candidate_soft_s=180,
            candidate_hard_s=240,
            normal_s=900,
            extended_s=900,
            fix_s=1200,
        )
        budget.observe({"event": "candidate_started"}, 10)
        budget.observe({"event": "app_ready"}, 20)
        budget.observe({"event": "request_activity"}, 30)
        budget.observe({"event": "ai_plan_started"}, 100)
        self.assertTrue(budget.ai_plan_attempted)
        self.assertEqual(budget.timed_out(261), "verify-candidate-hard-timeout")
        budget.observe(
            {"event": "ai_plan_finished", "evidence": "verified"}, 200
        )
        self.assertTrue(budget.ai_plan_verified)

    def test_satori_closes_its_findings_and_not_their_repositories(self) -> None:
        issue = {
            "repository": "Owner/Issue",
            "snapshot": {"ruleId": "ssrf", "filePath": "a.js", "function": "get", "lineNumber": 4},
        }
        held = {"class": "ssrf", "file": "a.js", "function": "get", "sink": {"line": 9}}
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(
            controller, "_satori_paged_items", return_value=[issue, {"repository": "shared/repo"}]
        ) as listed:
            known = resources.KnownFindings(Path(temporary) / "known.json")
            self.assertEqual(controller.satori_held_findings("satori", known), 1)
        listed.assert_called_once_with("satori", ["issues"])
        self.assertEqual(known.decision("owner/issue", held), "filed")
        self.assertEqual(known.decision("owner/issue", held | {"file": "b.js"}), "")

    def test_a_pass_begins_with_what_satori_held_before_and_learns_the_rest_meanwhile(self) -> None:
        def issue(file: str) -> dict:
            return {"repository": "owner/issue", "snapshot": {"ruleId": "ssrf", "filePath": file, "function": "get"}}

        def finding(file: str) -> dict:
            return {"class": "ssrf", "file": file, "function": "get", "sink": {"line": 1}}

        with tempfile.TemporaryDirectory() as temporary:
            kept = Path(temporary) / "held.json"
            answered = threading.Event()
            asked: list[int] = []

            def listing(_cli: str, _command: list[str]) -> list[dict]:
                asked.append(1)
                if len(asked) == 2:
                    answered.wait(10)
                if len(asked) == 3:
                    raise RuntimeError("timed out")
                return [issue("a.js")] if len(asked) == 1 else [issue("a.js"), issue("b.js")]

            def begin() -> tuple[int, resources.KnownFindings]:
                known = resources.KnownFindings(Path(temporary) / "known.json")
                return controller.held_in_satori("satori", known, kept, "p"), known

            def wait_for_the_list() -> None:
                for thread in threading.enumerate():
                    if thread.name == "satori-held":
                        thread.join(10)

            with mock.patch.object(controller, "_satori_paged_items", side_effect=listing):
                # Nobody knows anything yet: the pass waits.
                count, known = begin()
                self.assertEqual((count, known.decision("owner/issue", finding("a.js"))), (1, "filed"))
                # The next one has that at once, and what is new when it comes.
                count, known = begin()
                self.assertEqual((count, known.decision("owner/issue", finding("a.js"))), (1, "filed"))
                self.assertEqual(known.decision("owner/issue", finding("b.js")), "")
                answered.set()
                wait_for_the_list()
                self.assertEqual(known.decision("owner/issue", finding("b.js")), "filed")
                # A list that does not come leaves the one from before.
                count, known = begin()
                wait_for_the_list()
                self.assertEqual((count, known.decision("owner/issue", finding("b.js"))), (2, "filed"))
                # What is a day old says too little.
                os.utime(kept, (1, 1))
                self.assertEqual(begin()[0], 2)
                self.assertEqual(len(asked), 4)

    def test_online_refuses_to_start_below_the_disk_reserve(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "out"
            with (
                mock.patch.object(
                    controller,
                    "capture_docker_inventory",
                    return_value=controller.DockerInventory(frozenset()),
                ),
                mock.patch.object(
                    controller,
                    "cleanup_online_docker_storage",
                    return_value={"images": 0, "failures": []},
                ),
                mock.patch.object(controller, "free_disk_gb", return_value=49.0),
                mock.patch.object(controller, "discover_candidates", return_value=([], {})),
            ):
                with self.assertRaisesRegex(SystemExit, "requires 50 GiB to start"):
                    controller.main(
                        [
                            "--scanner",
                            controller.__file__,
                            "--out",
                            str(out),
                        ]
                    )
            # The failed preflight releases ownership so a later resumable run is possible.
            lock = controller.acquire_run_lock(out)
            lock.close()

    def test_security_advisory_state_is_explicit_and_conservative(self) -> None:
        candidate = discover.Candidate(repo="owner/repo")
        self.assertEqual(candidate.security_advisories, "unknown")
        self.assertIsNone(candidate.security_policy_url)

    def test_security_policy_uses_githubs_effective_community_profile(self) -> None:
        pool = github.TokenPool(["token"])
        pool.sessions[0].call = mock.Mock(
            return_value=(
                200,
                {
                    "files": {
                        "security": {
                            "html_url": "https://github.com/owner/repo/security/policy"
                        }
                    }
                },
            )
        )
        self.assertEqual(
            pool.security_policy_url("owner/repo"),
            "https://github.com/owner/repo/security/policy",
        )
        called_url = pool.sessions[0].call.call_args.args[0]
        self.assertEqual(
            called_url,
            "https://api.github.com/repos/owner/repo/community/profile",
        )

    def test_security_policy_rejects_untrusted_or_missing_urls(self) -> None:
        pool = github.TokenPool(["token"])
        for payload in (
            {},
            {"files": {"security": None}},
            {"files": {"security": {"html_url": "https://example.com/policy"}}},
        ):
            pool.sessions[0].call = mock.Mock(return_value=(200, payload))
            self.assertIsNone(pool.security_policy_url("owner/repo"))

    def test_security_policy_can_supply_contact_text(self) -> None:
        pool = github.TokenPool(["token"])
        content_url = "https://api.github.com/repos/owner/repo/contents/SECURITY.md"
        pool.sessions[0].call = mock.Mock(
            side_effect=[
                (
                    200,
                    {
                        "files": {
                            "security": {
                                "html_url": "https://github.com/owner/repo/security/policy",
                                "url": content_url,
                            }
                        }
                    },
                ),
                (
                    200,
                    {
                        "content": base64.b64encode(
                            b"Contact security@project.dev"
                        ).decode("ascii")
                    },
                ),
            ]
        )
        url, content, complete = pool.security_policy("owner/repo")
        self.assertEqual(url, "https://github.com/owner/repo/security/policy")
        self.assertEqual(content, "Contact security@project.dev")
        self.assertTrue(complete)

    def test_security_policy_accepts_an_organization_default(self) -> None:
        pool = github.TokenPool(["token"])
        content_url = "https://api.github.com/repos/owner/.github/contents/SECURITY.md"
        pool.sessions[0].call = mock.Mock(
            side_effect=[
                (
                    200,
                    {
                        "files": {
                            "security": {
                                "html_url": "https://github.com/owner/.github/blob/main/SECURITY.md",
                                "url": content_url,
                            }
                        }
                    },
                ),
                (
                    200,
                    {
                        "content": base64.b64encode(
                            b"Contact security@organization.dev"
                        ).decode("ascii")
                    },
                ),
            ]
        )
        url, content, complete = pool.security_policy("owner/repo")
        self.assertEqual(url, "https://github.com/owner/.github/blob/main/SECURITY.md")
        self.assertEqual(content, "Contact security@organization.dev")
        self.assertTrue(complete)

    def test_security_policy_rejects_content_from_another_repository(self) -> None:
        pool = github.TokenPool(["token"])
        pool.sessions[0].call = mock.Mock(
            return_value=(
                200,
                {
                    "files": {
                        "security": {
                            "html_url": "https://github.com/owner/repo/security/policy",
                            "url": "https://api.github.com/repos/attacker/repo/contents/SECURITY.md",
                        }
                    }
                },
            )
        )
        url, content, complete = pool.security_policy("owner/repo")
        self.assertEqual(url, "https://github.com/owner/repo/security/policy")
        self.assertIsNone(content)
        self.assertFalse(complete)

    def test_public_owner_email_supports_users_and_organizations(self) -> None:
        pool = github.TokenPool(["token"])
        pool.sessions[0].call = mock.Mock(
            return_value=(200, {"type": "User", "email": "owner@project.dev"})
        )
        self.assertEqual(pool.public_owner_email("owner/repo"), ("owner@project.dev", True))

        pool.sessions[0].call = mock.Mock(
            side_effect=[
                (200, {"type": "Organization", "email": None}),
                (200, {"email": "security@organization.dev"}),
            ]
        )
        self.assertEqual(
            pool.public_owner_email("organization/repo"),
            ("security@organization.dev", True),
        )

    def test_public_owner_social_accounts_accepts_only_explicit_linkedin_profiles(self) -> None:
        pool = github.TokenPool(["token"])
        pool.sessions[0].call = mock.Mock(
            return_value=(
                200,
                [
                    {
                        "provider": "linkedin",
                        "url": "https://linkedin.com/in/owner/?trk=github#profile",
                    },
                    {
                        "provider": "generic",
                        "url": "https://www.linkedin.com/in/not-explicit",
                    },
                    {
                        "provider": "LinkedIn",
                        "url": "https://www.linkedin.com/in/wrong-provider-case",
                    },
                    {
                        "provider": "linkedin",
                        "url": "https://linkedin.com.attacker.invalid/in/owner",
                    },
                    {
                        "provider": "linkedin",
                        "url": "https://www.linkedin.com/in/owner",
                    },
                ],
            )
        )

        self.assertEqual(
            pool.public_owner_social_accounts("owner/repo"),
            ((("linkedin", "https://www.linkedin.com/in/owner"),), True),
        )
        pool.sessions[0].call.assert_called_once_with(
            "https://api.github.com/users/owner/social_accounts?per_page=100",
            pool.sessions[0].core,
        )

    def test_public_linkedin_url_rejects_non_profiles_and_unsafe_authorities(self) -> None:
        self.assertEqual(
            github.public_linkedin_url("https://linkedin.com/company/example/?trk=github"),
            "https://www.linkedin.com/company/example",
        )
        for value in (
            "http://linkedin.com/in/owner",
            "https://linkedin.com.attacker.invalid/in/owner",
            "https://owner@linkedin.com/in/owner",
            "https://linkedin.com:444/in/owner",
            "https://linkedin.com/feed",
            "https://linkedin.com/in/%2e%2e/feed",
            "https://linkedin.com/in/%20owner",
        ):
            self.assertIsNone(github.public_linkedin_url(value), value)

    def test_owner_profile_readme_decodes_the_standard_owner_repository(self) -> None:
        pool = github.TokenPool(["token"])
        pool.sessions[0].call = mock.Mock(
            return_value=(
                200,
                {
                    "content": base64.b64encode(
                        b"## Connect with Me\nowner@project.dev\n"
                    ).decode(),
                    "html_url": "https://github.com/owner/owner/blob/main/README.md",
                },
            )
        )

        self.assertEqual(
            pool.owner_profile_readme("owner/repo"),
            (
                "https://github.com/owner/owner/blob/main/README.md",
                "## Connect with Me\nowner@project.dev\n",
                True,
            ),
        )
        pool.sessions[0].call.assert_called_once_with(
            "https://api.github.com/repos/owner/owner/readme",
            pool.sessions[0].core,
        )

    def test_contact_extraction_prioritizes_security_sources_and_filters_noise(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary)
            subprocess.run(["git", "init", "-q", str(checkout)], check=True)
            (checkout / "security.txt").write_text(
                "Contact: mailto:security@project.dev\nIgnored: test@example.com\n",
                encoding="utf-8",
            )
            (checkout / "package.json").write_text(
                json.dumps(
                    {
                        "bugs": {"email": "security@project.dev"},
                        "author": {"email": "author@project.dev"},
                        "maintainers": [{"email": "maintainer@project.dev"}],
                    }
                ),
                encoding="utf-8",
            )
            subprocess.run(
                ["git", "-C", str(checkout), "add", "security.txt", "package.json"],
                check=True,
            )
            contacts = controller.contact_emails_from_checkout(checkout, "owner/repo")

        self.assertEqual(contacts[0][0], "security@project.dev")
        self.assertEqual(contacts[0][2], "security")
        self.assertIn("security.txt", contacts[0][1])
        self.assertEqual(
            {email: confidence for email, _source, confidence in contacts},
            {
                "security@project.dev": "security",
                "author@project.dev": "general",
                "maintainer@project.dev": "general",
            },
        )

    def test_contact_extraction_ignores_vendored_dependency_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary)
            subprocess.run(["git", "init", "-q", str(checkout)], check=True)
            tracked = {
                "SECURITY.md": "Contact security@owner.dev\n",
                "node_modules/nodemailer/SECURITY.txt": "Contact andris@reinman.eu\n",
                "vendor/helmet/SECURITY.md": "Contact dependency@example.dev\n",
                "apps/api/package.json": json.dumps(
                    {
                        "repository": "https://github.com/owner/repo.git",
                        "author": {"email": "maintainer@owner.dev"},
                    }
                ),
            }
            for relative, content in tracked.items():
                path = checkout / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(checkout), "add", *tracked],
                check=True,
            )
            contacts = controller.contact_emails_from_checkout(checkout, "owner/repo")

        self.assertEqual(
            {email for email, _source, _confidence in contacts},
            {"security@owner.dev", "maintainer@owner.dev"},
        )

    def test_contact_extraction_ignores_nested_framework_readmes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary)
            subprocess.run(["git", "init", "-q", str(checkout)], check=True)
            tracked = {
                "README.md": "## Contact\nowner@project.dev\n",
                "frontend/README.md": (
                    "## Security Vulnerabilities\n"
                    "Please contact framework-maintainer@example.dev\n"
                ),
            }
            for relative, content in tracked.items():
                path = checkout / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(checkout), "add", *tracked], check=True
            )
            contacts = controller.contact_emails_from_checkout(checkout, "owner/repo")

        self.assertEqual(
            contacts,
            (("owner@project.dev", "README.md: Contact", "general"),),
        )

    def test_contact_extraction_rejects_noreply_and_your_email_placeholders(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary)
            subprocess.run(["git", "init", "-q", str(checkout)], check=True)
            (checkout / "README.md").write_text(
                "## Email\n"
                "SMTP_FROM=noreply@vendorbridge.com\n"
                "SMTP_USER=your-email@gmail.com\n",
                encoding="utf-8",
            )
            subprocess.run(
                ["git", "-C", str(checkout), "add", "README.md"], check=True
            )
            contacts = controller.contact_emails_from_checkout(checkout, "owner/repo")

        self.assertEqual(contacts, ())

    def test_contact_extraction_reads_owner_profile_contact_section(self) -> None:
        contacts = controller.contact_emails_from_owner_profile(
            "# Developer\n\n## Connect with Me\n- patelshlok1411@gmail.com\n"
        )

        self.assertEqual(
            contacts,
            (("patelshlok1411@gmail.com", "GitHub owner profile README", "general"),),
        )

    def test_a_periodic_gc_that_ends_under_the_minimum_also_removes_reusable_images(
        self,
    ) -> None:
        calls: list[bool] = []
        free = iter([39.4, 117.0])

        def cleanup(_baseline: object, **kwargs: object) -> dict:
            calls.append(bool(kwargs["keep_reusable_images"]))
            return {"images": 1, "failures": []}

        cycles = controller.reclaim_docker_storage(
            None,
            cache_gb=20,
            min_free_gb=40,
            run_label="run",
            keep_reusable_images=True,
            free_before=43.5,
            free_gb=lambda: next(free),
            cleanup=cleanup,
        )
        self.assertEqual(calls, [True, False])
        self.assertEqual([(before, after) for _, before, after in cycles], [(43.5, 39.4), (39.4, 117.0)])

        # Above the minimum, one cycle; already aggressive, never a second.
        for keep, after in ((True, 60.0), (False, 30.0)):
            calls.clear()
            cycles = controller.reclaim_docker_storage(
                None,
                cache_gb=20,
                min_free_gb=40,
                run_label="run",
                keep_reusable_images=keep,
                free_before=45.0,
                free_gb=lambda after=after: after,
                cleanup=cleanup,
            )
            self.assertEqual(calls, [keep])
            self.assertEqual(len(cycles), 1)

    def test_contacts_are_looked_up_only_for_repositories_with_candidates(self) -> None:
        def scenario(
            findings: list[dict], *, contacts: object = "rest", budget: bool = True, private: str = "unknown"
        ) -> tuple[controller.StaticResult, mock.Mock]:
            candidate = discover.Candidate(repo="owner/repo", security_advisories=private)
            contact_pool = mock.Mock()
            if contacts == "rest":
                del contact_pool.owner_contacts
            else:
                contact_pool.owner_contacts.return_value = contacts
                contact_pool.graphql_available.return_value = budget
            contact_pool.security_policy.return_value = (None, None, True)
            contact_pool.public_owner_email.return_value = (None, True)
            contact_pool.public_owner_social_accounts.return_value = ((), True)
            contact_pool.owner_profile_readme.return_value = (None, None, True)
            contact_pool.has_pvr.return_value = False
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                run_dir = root / "run"
                checkout = controller.checkout_directory(run_dir, candidate.repo)
                checkout.mkdir(parents=True)
                subprocess.run(["git", "init", "-q", str(checkout)], check=True)
                subprocess.run(
                    [
                        "git",
                        "-C",
                        str(checkout),
                        "-c",
                        "user.name=Test",
                        "-c",
                        "user.email=test@local.dev",
                        "commit",
                        "--allow-empty",
                        "-qm",
                        "initial",
                    ],
                    check=True,
                )
                revision = subprocess.run(
                    ["git", "-C", str(checkout), "rev-parse", "HEAD"],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()

                def scan(command: list[str], **_kwargs: object) -> mock.Mock:
                    output = Path(command[command.index("--output") + 1])
                    output.write_text(
                        json.dumps({"git": {"revision": revision}, "findings": findings})
                    )
                    return mock.Mock(returncode=0)

                with (
                    mock.patch.object(
                        controller, "clone_repository", return_value=(checkout, None)
                    ),
                    mock.patch.object(controller, "run", side_effect=scan) as scanner,
                ):
                    result = controller.static_repository(
                        candidate,
                        args=Namespace(scan_threads=1, static_timeout=60),
                        scanner=Path("/unused/jsspector"),
                        run_dir=run_dir,
                        contact_pool=contact_pool,
                    )
                scanner.assert_called_once()
            return result, contact_pool

        # No candidate: the scan is enough, and no GitHub API call is spent.
        result, contact_pool = scenario([])
        self.assertIsNone(result.skip_reason)
        self.assertEqual(result.candidates, ())
        contact_pool.security_policy.assert_not_called()
        contact_pool.public_owner_email.assert_not_called()
        contact_pool.has_pvr.assert_not_called()

        # A candidate without any disclosure channel is skipped after the lookup.
        finding = {"severity": "high", "fingerprint": "abc", "source": {"kind": "http"}}
        result, contact_pool = scenario([finding])
        self.assertEqual(result.skip_reason, "no-contact-channel")
        contact_pool.security_policy.assert_called_once()

        # One GraphQL answer stands in for every REST lookup.
        graphql = {
            "policy": (None, None, True),
            "email": ("owner@example.org", True),
            "socials": ((), True),
            "profile": (None, None, True),
        }
        result, contact_pool = scenario([finding], contacts=graphql)
        self.assertIsNone(result.skip_reason)
        self.assertIn("owner@example.org", [email for email, *_ in result.contact_emails])
        contact_pool.security_policy.assert_not_called()
        contact_pool.public_owner_email.assert_not_called()

        structural = {
            "fingerprint": "structural",
            "severity": "low",
            "class": "prototype-pollution",
            "source": {"kind": "dynamic-key"},
        }
        irrelevant_low = {
            "fingerprint": "other-low",
            "severity": "low",
            "class": "ssrf",
            "source": {"kind": "cli"},
        }
        result, _ = scenario([irrelevant_low, structural], contacts=graphql)
        self.assertEqual(
            [candidate["fingerprint"] for candidate in result.candidates],
            ["structural"],
        )

        # With every token's budget spent, the repository is deferred, not waited for.
        result, contact_pool = scenario([finding], contacts=None, budget=False)
        self.assertEqual(result.skip_reason, "contactability-unknown")
        contact_pool.security_policy.assert_not_called()
        contact_pool.has_pvr.assert_not_called()

        # One that takes private reports needs no other channel, so it is not deferred either.
        result, contact_pool = scenario([finding], contacts=None, budget=False, private="enabled")
        self.assertIsNone(result.skip_reason)
        self.assertEqual(len(result.candidates), 1)
        contact_pool.security_policy.assert_not_called()

    def test_contact_gate_separates_absence_from_operational_uncertainty(self) -> None:
        self.assertEqual(
            controller.contact_skip_reason("disabled", (), (), metadata_complete=True),
            "no-contact-channel",
        )
        self.assertEqual(
            controller.contact_skip_reason("disabled", (), (), metadata_complete=False),
            "contactability-unknown",
        )
        self.assertEqual(
            controller.contact_skip_reason("unknown", (), (), metadata_complete=True),
            "contactability-unknown",
        )
        self.assertIsNone(
            controller.contact_skip_reason(
                "disabled", (), (), metadata_complete=True, policy_url="https://github.com/o/a/security/policy"
            )
        )
        self.assertIsNone(
            controller.contact_skip_reason("enabled", (), (), metadata_complete=False)
        )
        self.assertIsNone(
            controller.contact_skip_reason(
                "disabled",
                (("owner@project.dev", "GitHub owner", "general"),),
                (),
                metadata_complete=False,
            )
        )
        self.assertIsNone(
            controller.contact_skip_reason(
                "disabled",
                (),
                (
                    (
                        "linkedin",
                        "https://www.linkedin.com/in/owner",
                        "GitHub owner social account",
                    ),
                ),
                metadata_complete=False,
            )
        )

    def test_live_discovery_resolves_advisories_in_parallel_and_prioritizes_forks(self) -> None:
        candidates = [
            discover.Candidate(repo="owner/first", forks=3),
            discover.Candidate(repo="owner/second", forks=1),
            discover.Candidate(repo="owner/third", forks=8),
        ]
        pool = mock.Mock()
        pool.recommended_parallelism = 2
        pool.has_pvr.side_effect = {
            "owner/first": False,
            "owner/second": True,
            "owner/third": False,
        }.get
        discovery = discover.Discovery(
            pool,
            discover.Config(pvr_mode="off", pvr_parallel=3),
        )
        wanted = io.StringIO()
        rejected = io.StringIO()
        with mock.patch.object(
            discovery.searcher, "stream", return_value=iter(candidates)
        ):
            discovery._sweep(
                datetime.now(timezone.utc),
                {True: wanted, False: rejected},
                None,
                lambda: False,
            )
        self.assertEqual(
            wanted.getvalue().splitlines(), ["owner/third", "owner/first"]
        )
        self.assertEqual(rejected.getvalue().splitlines(), ["owner/second"])
        self.assertEqual(discovery.metrics.pvr_checks, 3)

    def test_default_discovery_has_no_fork_or_star_exclusion(self) -> None:
        cfg = discover.Config()
        self.assertEqual(cfg.min_forks, 0)
        self.assertTrue(cfg.all_candidates)
        query = discover.tier_query(
            cfg,
            "stars:0",
            datetime(2026, 1, 1, tzinfo=timezone.utc),
            datetime(2026, 1, 2, tzinfo=timezone.utc),
        )
        self.assertNotIn("forks:", query)
        self.assertIn("stars:0", query)

    def test_discovery_filters_oversized_repositories_before_pvr(self) -> None:
        searcher = discover.Searcher(
            mock.Mock(), discover.Config(max_repo_size_kb=100 * 1024)
        )
        items = [
            {
                "full_name": "owner/too-large",
                "size": 100 * 1024 + 1,
                "owner": {},
            },
            {"full_name": "owner/kept", "size": 100 * 1024, "owner": {}},
        ]
        self.assertEqual(
            [candidate.repo for candidate in searcher._new(items, "stars:0")],
            ["owner/kept"],
        )
        self.assertEqual(searcher.metrics.oversized, 1)

    def test_unfiltered_discovery_batches_are_also_prioritized_by_forks(self) -> None:
        candidates = [
            discover.Candidate(repo="owner/least", forks=0),
            discover.Candidate(repo="owner/most", forks=20),
            discover.Candidate(repo="owner/middle", forks=4),
        ]
        discovery = discover.Discovery(
            mock.Mock(),
            discover.Config(pvr_mode="any"),
        )
        wanted = io.StringIO()
        rejected = io.StringIO()
        with mock.patch.object(
            discovery.searcher, "stream", return_value=iter(candidates)
        ):
            discovery._sweep(
                datetime.now(timezone.utc),
                {True: wanted, False: rejected},
                None,
                lambda: False,
            )
        self.assertEqual(
            wanted.getvalue().splitlines(),
            ["owner/most", "owner/middle", "owner/least"],
        )

    def test_static_analysis_starts_before_discovery_completes(self) -> None:
        static_started = threading.Event()
        discovery_completed = threading.Event()

        def fake_discovery(_path, *, on_found, **_kwargs):
            candidate = discover.Candidate(
                repo="owner/repo", security_advisories="disabled"
            )
            on_found(candidate)
            self.assertTrue(static_started.wait(2))
            discovery_completed.set()
            return [candidate], {"found": 1}

        def fake_static(candidate, **_kwargs):
            self.assertFalse(discovery_completed.is_set())
            static_started.set()
            return controller.StaticResult(
                repository=candidate.repo,
                revision="abc123",
                security_advisories=candidate.security_advisories,
            )

        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "out"
            inventory = Path(temporary) / "repos.txt"
            inventory.write_text("owner/repo\n", encoding="utf-8")
            cleanup = {"containers": (), "networks": (), "images": (), "failures": []}
            with (
                mock.patch.object(
                    controller, "candidates_from_file", side_effect=fake_discovery
                ),
                mock.patch.object(controller, "static_repository", side_effect=fake_static),
                mock.patch.object(
                    controller,
                    "cleanup_owned_docker_resources",
                    return_value=cleanup,
                ),
                mock.patch.object(
                    controller,
                    "capture_docker_inventory",
                    return_value=controller.DockerInventory(frozenset()),
                ),
                mock.patch.object(
                    controller,
                    "cleanup_online_docker_storage",
                    return_value={"images": 0, "failures": []},
                ),
                mock.patch.object(controller, "github_pool", return_value=mock.Mock()),
                mock.patch.object(controller, "free_disk_gb", return_value=500.0),
            ):
                exit_code = controller.main(
                    [
                        "--scanner",
                        controller.__file__,
                        "--repos-file",
                        str(inventory),
                        "--pvr",
                        "any",
                        "--out",
                        str(out),
                    ]
                )

            run_directories = list((out / "runs").iterdir())
            self.assertEqual(len(run_directories), 1)
            persisted_log = (run_directories[0] / "online.log").read_text(
                encoding="utf-8"
            )
            failures = json.loads(
                (run_directories[0] / "failures.json").read_text(encoding="utf-8")
            )
            metrics = json.loads(
                (run_directories[0] / "online.json").read_text(encoding="utf-8")
            )

        self.assertEqual(exit_code, 0)
        self.assertTrue(discovery_completed.is_set())
        self.assertIn("ONLINE_START", persisted_log)
        self.assertIn("ONLINE_DONE", persisted_log)
        self.assertEqual(failures, {"failures": []})
        self.assertEqual(metrics["configuration"]["fix_attempts"], 0)
        self.assertEqual(metrics["configuration"]["ai_timeout"], 60)
        self.assertEqual(metrics["configuration"]["max_checkouts"], 24)
        self.assertIsNone(controller.LOG_PATH)

    def test_checkout_budget_backpressures_static_cloning(self) -> None:
        verification_started = threading.Event()
        allow_verification = threading.Event()
        static_repositories: list[str] = []
        static_lock = threading.Lock()

        candidates = [
            discover.Candidate(repo="owner/first", security_advisories="disabled"),
            discover.Candidate(repo="owner/second", security_advisories="disabled"),
        ]

        def fake_discovery(_path, *, on_found, **_kwargs):
            for candidate in candidates:
                on_found(candidate)
            self.assertTrue(verification_started.wait(2))
            with static_lock:
                self.assertEqual(static_repositories, ["owner/first"])
            allow_verification.set()
            return candidates, {"found": len(candidates)}

        def fake_static(candidate, *, run_dir, **_kwargs):
            with static_lock:
                static_repositories.append(candidate.repo)
            checkout = controller.checkout_directory(run_dir, candidate.repo)
            checkout.mkdir(parents=True)
            return controller.StaticResult(
                repository=candidate.repo,
                revision="abc123",
                security_advisories=candidate.security_advisories,
                candidates=({"fingerprint": candidate.repo},),
                checkout=checkout,
            )

        def fake_verify(static, **_kwargs):
            verification_started.set()
            self.assertTrue(allow_verification.wait(2))
            return controller.ResearchResult(
                repository=static.repository,
                revision=static.revision,
                security_advisories=static.security_advisories,
                report={"findings": []},
            )

        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "out"
            inventory = Path(temporary) / "repos.txt"
            inventory.write_text("owner/first\nowner/second\n", encoding="utf-8")
            cleanup = {"containers": (), "networks": (), "images": (), "failures": []}
            with (
                mock.patch.object(
                    controller, "candidates_from_file", side_effect=fake_discovery
                ),
                mock.patch.object(controller, "static_repository", side_effect=fake_static),
                mock.patch.object(controller, "verify_repository", side_effect=fake_verify),
                mock.patch.object(
                    controller,
                    "cleanup_owned_docker_resources",
                    return_value=cleanup,
                ),
                mock.patch.object(
                    controller,
                    "capture_docker_inventory",
                    return_value=controller.DockerInventory(frozenset()),
                ),
                mock.patch.object(
                    controller,
                    "cleanup_online_docker_storage",
                    return_value={"images": 0, "failures": []},
                ),
                mock.patch.object(controller, "github_pool", return_value=mock.Mock()),
                mock.patch.object(controller, "free_disk_gb", return_value=500.0),
            ):
                exit_code = controller.main(
                    [
                        "--scanner",
                        controller.__file__,
                        "--repos-file",
                        str(inventory),
                        "--pvr",
                        "any",
                        "--out",
                        str(out),
                        "--max-checkouts",
                        "1",
                    ]
                )

        self.assertEqual(exit_code, 0)
        self.assertEqual(static_repositories, ["owner/first", "owner/second"])

    def test_claude_envelope_decoder_tolerates_cli_notices(self) -> None:
        value = 'notice\n{"result":"{\\"fingerprints\\":[\\"abc\\"]}"}\ntrailing'
        self.assertEqual(controller._decode_claude(value), {"fingerprints": ["abc"]})

    def test_usage_limit_reset_keeps_a_safety_margin(self) -> None:
        now = datetime(2026, 11, 25, 10, 0, tzinfo=timezone.utc)
        reset = claude_limits.resume_at("usage limit; resets at 11:30", now)
        self.assertEqual(reset.hour, 11)
        self.assertEqual(reset.minute, 31)

    def test_safe_shutdown_stops_every_registered_child(self) -> None:
        child = mock.Mock(pid=12345)
        controller.SHUTDOWN.clear()
        controller.ACTIVE_PROCESSES.clear()
        controller.ACTIVE_PROCESSES[child.pid] = child
        try:
            with mock.patch.object(controller, "terminate_process_tree") as terminate:
                controller.request_shutdown()
            self.assertTrue(controller.SHUTDOWN.is_set())
            terminate.assert_called_once_with(child)
        finally:
            controller.ACTIVE_PROCESSES.clear()
            controller.SHUTDOWN.clear()

    def test_github_waits_stop_without_starting_another_request(self) -> None:
        pool = github.TokenPool(["token"], should_stop=lambda: True)
        with mock.patch.object(github.urllib.request, "urlopen") as urlopen:
            items, total = pool.search("language:JavaScript")
        self.assertIsNone(items)
        self.assertEqual(total, 0)
        urlopen.assert_not_called()

    def test_docker_cleanup_queries_only_the_exact_run_label(self) -> None:
        completed = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(controller.subprocess, "run", return_value=completed) as run:
            resources = controller._owned_docker_resources("online_run_42")
        self.assertEqual(resources, {"containers": (), "networks": (), "images": ()})
        calls = [call.args[0] for call in run.call_args_list]
        self.assertEqual(len(calls), 3)
        for command in calls:
            self.assertIn(
                "label=ci.satori.jsspector.verify-run=online_run_42", command
            )

    def test_docker_gc_uses_image_ids_and_preserves_reusable_caches(self) -> None:
        def docker_output(command: list[str], **_kwargs):
            if command[1:3] == ["image", "ls"]:
                return mock.Mock(
                    returncode=0,
                    stdout=(
                        "session-id jsspector-verify:session\n"
                        "dangling-id <none>:<none>\n"
                        "cache-id jsspector-verify-cache:content\n"
                        "browser-base-id jsspector-verify-xss-browser:base\n"
                    ),
                )
            return mock.Mock(returncode=0, stdout="")

        with mock.patch.object(controller.subprocess, "run", side_effect=docker_output):
            resources = controller._owned_docker_resources("online_run_42")

        self.assertEqual(resources["images"], ("dangling-id", "session-id"))

    def test_only_what_a_verification_labelled_or_named_belongs_to_the_run(self) -> None:
        asked = []

        def docker(command: list[str], **_kwargs: object) -> mock.Mock:
            asked.append(command)
            self.assertEqual(command[:5], ["docker", "image", "ls", "-aq", "--filter"])
            answers = {
                "label=ci.satori.jsspector.verify-run": "dangling-id\nsession-id\n",
                "reference=jsspector-verify*": "session-id\ncache-id\n",
            }
            return mock.Mock(returncode=0, stdout=answers[command[5]])

        with mock.patch.object(controller.subprocess, "run", side_effect=docker):
            inventory = controller.capture_docker_inventory()

        assert inventory is not None
        self.assertEqual(inventory.images, {"dangling-id", "session-id", "cache-id"})
        self.assertEqual(len(asked), 2)
        with mock.patch.object(
            controller.subprocess, "run", return_value=mock.Mock(returncode=1, stdout="")
        ):
            self.assertIsNone(controller.capture_docker_inventory())

    def test_online_storage_gc_never_touches_volumes_or_the_images_of_others(self) -> None:
        listed = {
            "label=ci.satori.jsspector.verify-run": ["session-id\n", "session-id\nnew-id\n"],
            "reference=jsspector-verify*": ["session-id\n", "session-id\nnew-id\n"],
        }
        commands = []

        def docker(command: list[str], **_kwargs: object) -> mock.Mock:
            commands.append(command)
            answer = listed[command[5]].pop(0) if command[:4] == ["docker", "image", "ls", "-aq"] else ""
            if command[:3] == ["docker", "image", "inspect"]:
                self.assertEqual(command[5:], ["new-id"])
                answer = "sha256:new-id0123456789\trun_0123456789ab\n"
            return mock.Mock(returncode=0, stdout=answer, stderr="")

        with mock.patch.object(controller.subprocess, "run", side_effect=docker):
            controller.buildx_prune_flags.cache_clear()
            before = controller.capture_docker_inventory()
            controller.cleanup_online_docker_storage(before, cache_gb=20, min_free_gb=40, run_label="run")
            controller.buildx_prune_flags.cache_clear()

        removals = [command for command in commands if "rm" in command]
        self.assertEqual(removals, [["docker", "image", "rm", "new-id"]])
        self.assertFalse([command for command in commands if "volume" in command])

    def test_online_storage_gc_only_targets_objects_created_after_start(self) -> None:
        baseline = controller.DockerInventory(images=frozenset({"existing-image"}))
        current = controller.DockerInventory(images=frozenset({"existing-image", "run-image"}))
        flags = frozenset({"--max-used-space", "--min-free-space", "--timeout"})
        with (
            mock.patch.object(controller, "capture_docker_inventory", return_value=current),
            mock.patch.object(controller, "buildx_prune_flags", return_value=flags),
            mock.patch.object(controller, "stale_session_images", return_value=()),
            mock.patch.object(controller, "image_owners", return_value={"run-image": "run_0123456789ab"}),
            mock.patch.object(
                controller, "_docker_cleanup_command", return_value=None
            ) as cleanup,
        ):
            result = controller.cleanup_online_docker_storage(
                baseline,
                cache_gb=20,
                min_free_gb=100,
                run_label="run",
            )

        commands = [call.args[0] for call in cleanup.call_args_list]
        self.assertIn(["docker", "image", "rm", "run-image"], commands)
        self.assertNotIn("existing-image", str(commands))
        self.assertIn("--max-used-space", commands[-1])
        self.assertIn("--min-free-space", commands[-1])
        self.assertEqual(result["images"], 1)

    def test_periodic_storage_gc_keeps_reusable_base_images(self) -> None:
        baseline = controller.DockerInventory(images=frozenset({"old"}))
        current = controller.DockerInventory(
            images=frozenset({"old", "node-id", "session-id", "dangling-id", "xss-id"}),
        )
        listing = mock.Mock(
            returncode=0,
            stdout=(
                "node-id\tnode\n"
                "session-id\tjsspector-verify\n"
                "dangling-id\t<none>\n"
                "xss-id\tjsspector-verify-xss-browser\n"
                "old\tvllm-node\n"
            ),
        )
        flags = frozenset({"--max-used-space"})
        owners = dict.fromkeys(current.images, "run_0123456789ab")
        for keep, expected in ((True, ["dangling-id", "session-id"]), (False, None)):
            with (
                mock.patch.object(controller, "capture_docker_inventory", return_value=current),
                mock.patch.object(controller, "image_owners", return_value=owners),
                mock.patch.object(controller, "buildx_prune_flags", return_value=flags),
                mock.patch.object(controller.subprocess, "run", return_value=listing),
                mock.patch.object(
                    controller, "_docker_cleanup_command", return_value=None
                ) as cleanup,
            ):
                result = controller.cleanup_online_docker_storage(
                    baseline, cache_gb=20, min_free_gb=100, run_label="run", keep_reusable_images=keep
                )
            removed = [
                call.args[0][3:] for call in cleanup.call_args_list
                if call.args[0][:3] == ["docker", "image", "rm"]
            ]
            if keep:
                self.assertEqual(removed, [expected])
                self.assertEqual(result["kept_images"], 2)
            else:
                self.assertEqual(removed, [["dangling-id", "node-id", "session-id", "xss-id"]])
                self.assertEqual(result["kept_images"], 0)

    def test_an_image_that_a_verification_starts_again_stays_until_its_repository_is_finished(self) -> None:
        """Between two containers no container uses it, and Docker would let it go."""
        baseline = controller.DockerInventory(images=frozenset({"old"}))
        owners = {
            "done": controller.verification_run_label("online_1", "owner/done", "1", "ai"),
            "tests": controller.verification_run_label("online_1", "owner/repo", "1", "ai"),
            "drains": controller.verification_run_label("online_0", "owner/repo", "1", "ai"),
            "replay": "jss-evolve-1",
        }
        current = controller.DockerInventory(images=frozenset({"old", *owners, "gone"}))
        controller.note_repository_docker_label("owner/repo", owners["tests"])
        self.addCleanup(controller.REPOSITORY_DOCKER_LABELS.clear)
        for options, expected, aged in (
            ({"keep_reusable_images": True}, ["done"], {"old", "drains", "replay", "gone"}),
            # Disk pressure takes no work back either.
            ({}, ["done"], {"old", "drains", "replay", "gone"}),
            ({"final": True}, ["done", "tests"], {"old", "drains", "replay", "gone"}),
        ):
            with (
                self.subTest(options=options),
                mock.patch.object(controller, "capture_docker_inventory", return_value=current),
                mock.patch.object(controller, "buildx_prune_flags", return_value=frozenset()),
                mock.patch.object(controller, "reusable_images", return_value=frozenset()),
                mock.patch.object(controller, "image_owners", return_value=owners) as asked,
                mock.patch.object(controller, "stale_session_images", return_value=()) as stale,
                mock.patch.object(controller, "_docker_cleanup_command", return_value=None) as cleanup,
            ):
                controller.cleanup_online_docker_storage(
                    baseline, cache_gb=20, min_free_gb=40, run_label="online_1", **options
                )
            self.assertEqual(asked.call_args.args[0], current.images - baseline.images)
            self.assertEqual(cleanup.call_args_list[0].args[0], ["docker", "image", "rm", *expected])
            # What is not this pass's goes when it is old, and what it still works with does not.
            self.assertEqual(stale.call_args.args[0], aged)

    def test_what_a_command_started_ends_with_it_when_its_time_is_over(self) -> None:
        """The verifier gives a build a group of its own, and gets no chance to end it."""
        with tempfile.TemporaryDirectory() as folder:
            note = Path(folder) / "child"
            program = (
                "import subprocess, sys, time\n"
                "child = subprocess.Popen(['sleep', '60'], start_new_session=True)\n"
                f"open({str(note)!r}, 'w').write(str(child.pid))\n"
                "time.sleep(60)\n"
            )
            command = [sys.executable, "-c", program]
            stops = (
                lambda: controller.run(command, timeout=2),
                lambda: controller.run_verification(
                    command, log_path=Path(folder) / "log", environment=dict(os.environ), repository="o/r",
                    budgets=mock.Mock(timed_out=lambda _now: "late" if note.exists() and note.read_text() else None),
                ),
            )
            for stop in stops:
                note.unlink(missing_ok=True)
                self.assertEqual(stop().returncode, 124)
                child = int(note.read_text())
                for _ in range(100):            # whoever takes it over has to see that it ended
                    state = subprocess.run(["ps", "-o", "stat=", "-p", str(child)], text=True, capture_output=True).stdout.strip()
                    if not state or state.startswith("Z"):
                        break
                    time.sleep(0.05)
                self.assertIn(state[:1], ("", "Z"))

    def test_a_build_that_lost_its_verifier_is_found_by_its_label(self) -> None:
        label = f"--label {controller.VERIFY_RUN_LABEL_KEY}=run_1"
        listed = (
            f"  11 docker build {label} -t image -\n"
            f"  12 /usr/libexec/docker/cli-plugins/docker-buildx buildx build {label} -t image -\n"
            f"  13 docker build {label}2 -t image -\n"
            f"  14 docker run {label} image\n"
            f"  15 less build {label}\n"
            "  16 docker build -t mine .\n\n"
        )
        with (
            mock.patch.object(controller.subprocess, "run", return_value=mock.Mock(stdout=listed)),
            mock.patch.object(controller.os, "kill", side_effect=(None, ProcessLookupError, None)) as kill,
        ):
            self.assertEqual(controller.end_left_builds(lambda label: label == "run_1"), 1)
            self.assertEqual([call.args for call in kill.call_args_list], [(11, signal.SIGTERM), (12, signal.SIGTERM)])

    def test_finished_verifications_do_not_wait_for_the_layers_to_go(self) -> None:
        """Their own cleanup needs the lock, and the layers take up to minutes."""
        baseline = controller.DockerInventory(images=frozenset())
        current = controller.DockerInventory(images=frozenset({"done"}))
        locked = {}

        def docker(command: list[str]) -> None:
            locked[command[1]] = controller.DOCKER_CLEANUP_LOCK.locked()

        with (
            mock.patch.object(controller, "capture_docker_inventory", return_value=current),
            mock.patch.object(controller, "buildx_prune_flags", return_value=frozenset()),
            mock.patch.object(controller, "image_owners", return_value={"done": "run_0123456789ab"}),
            mock.patch.object(controller, "stale_session_images", return_value=()),
            mock.patch.object(controller, "_docker_cleanup_command", side_effect=docker),
        ):
            controller.cleanup_online_docker_storage(baseline, cache_gb=20, min_free_gb=40, run_label="run")
        self.assertEqual(locked, {"image": True, "buildx": False})

    def test_storage_is_cleaned_beside_the_verifications_until_the_disk_is_short(self) -> None:
        cycles: list[bool] = []
        go_on, short = threading.Event(), threading.Event()

        def clean(*, keep_reusable_images: bool) -> None:
            if keep_reusable_images:
                go_on.wait(20)
            cycles.append(keep_reusable_images)

        storage = controller.StorageCleaner(clean, every=2, too_little_disk=short.is_set)
        self.addCleanup(go_on.set)
        for _ in range(5):
            storage.repository_finished()       # none of them waits, and no second cycle begins
        self.assertEqual((cycles, storage.cycle.locked()), ([], True))
        go_on.set()
        with storage.cycle:                     # as the end of a pass does
            self.assertEqual(cycles, [True])
        short.set()
        storage.repository_finished()
        self.assertEqual(cycles, [True, False])

    def test_the_owner_of_an_image_is_read_from_its_label(self) -> None:
        printed = "sha256:aaaaaaaaaaaa0123\trun_1\nsha256:bbbbbbbbbbbb0123\t\n"
        images = frozenset({"aaaaaaaaaaaa", "bbbbbbbbbbbb", "cccccccccccc"})
        # One of them is gone: Docker prints the others and fails.
        with mock.patch.object(
            controller.subprocess, "run", return_value=mock.Mock(returncode=1, stdout=printed)
        ) as docker:
            self.assertEqual(controller.image_owners(images), {"aaaaaaaaaaaa": "run_1", "bbbbbbbbbbbb": ""})
            self.assertEqual(docker.call_args.args[0][-3:], sorted(images))
            docker.reset_mock()
            self.assertEqual(controller.image_owners(frozenset()), {})
            docker.assert_not_called()
        with mock.patch.object(controller.subprocess, "run", side_effect=OSError):
            self.assertEqual(controller.image_owners(images), {})

    def test_session_images_an_earlier_pass_left_are_stale_once_old_enough(self) -> None:
        eligible = frozenset({"left-id", "shared-id", "fresh-id", "xss-id", "mongo-id"})
        listing = mock.Mock(
            returncode=0,
            stdout=(
                "left-id\tjsspector-verify:18f0e\t2026-12-13 20:26:35 +0000 UTC\n"
                "shared-id\tjsspector-verify:18f1a\t2026-12-14 06:10:00 +0000 UTC\n"
                "shared-id\tjsspector-verify-cache:e8d8\t2026-12-14 06:10:00 +0000 UTC\n"
                "fresh-id\tjsspector-verify-browser:18f2\t2026-12-14 08:30:00 +0000 UTC\n"
                "xss-id\tjsspector-verify-xss-browser:1af2\t2026-12-12 02:00:00 +0000 UTC\n"
                "mongo-id\tmongo:7\t2026-11-20 00:00:00 +0000 UTC\n"
                "run-id\tjsspector-verify:18f3\t2026-12-14 06:00:00 +0000 UTC\n"
                "dangling-id\tjsspector-verify:<none>\t2026-12-13 01:00:00 +0000 UTC\n"
                "malformed line\n"
            ),
        )
        now = datetime(2026, 12, 14, 9, 0, tzinfo=timezone.utc)
        with mock.patch.object(controller.subprocess, "run", return_value=listing):
            stale = controller.stale_session_images(eligible, min_age_s=3600, now=now)

        # The verifier's own leftovers, by reference; not a fresh one another verifier may still
        # start, not the reusable XSS browser, not the operator's images, not an ineligible one.
        self.assertEqual(
            stale,
            (
                "jsspector-verify-cache:e8d8",
                "jsspector-verify:18f0e",
                "jsspector-verify:18f1a",
            ),
        )

    def test_periodic_gc_lets_cache_images_it_keeps_go_stale(self) -> None:
        baseline = controller.DockerInventory(images=frozenset({"old"}))
        current = controller.DockerInventory(
            images=frozenset({"old", "cache-id", "node-id", "session-id"}),
        )
        with (
            mock.patch.object(controller, "capture_docker_inventory", return_value=current),
            mock.patch.object(controller, "buildx_prune_flags", return_value=frozenset()),
            mock.patch.object(
                controller, "reusable_images", return_value=frozenset({"cache-id", "node-id"})
            ),
            mock.patch.object(
                controller, "image_owners", return_value=dict.fromkeys(current.images, "run_0123456789ab")
            ),
            mock.patch.object(controller, "stale_session_images", return_value=()) as stale,
            mock.patch.object(controller, "_docker_cleanup_command", return_value=None),
        ):
            controller.cleanup_online_docker_storage(
                baseline, cache_gb=20, min_free_gb=40, run_label="run", keep_reusable_images=True
            )

        # A cache image kept as reusable this pass is still checked for age: only the same
        # repository's fix, retry or rescue reuses it, minutes after it was built.
        self.assertEqual(stale.call_args.args[0], frozenset({"old", "cache-id", "node-id"}))

    def test_storage_gc_removes_stale_session_images_by_reference(self) -> None:
        baseline = controller.DockerInventory(images=frozenset({"old"}))
        stale = ("jsspector-verify-cache:e8d8", "jsspector-verify:18f0e")
        with (
            mock.patch.object(controller, "capture_docker_inventory", return_value=baseline),
            mock.patch.object(controller, "buildx_prune_flags", return_value=frozenset()),
            mock.patch.object(controller, "stale_session_images", return_value=stale),
            mock.patch.object(
                controller, "_docker_cleanup_command", return_value=None
            ) as cleanup,
        ):
            result = controller.cleanup_online_docker_storage(
                baseline, cache_gb=20, min_free_gb=40, run_label="run", keep_reusable_images=True
            )

        commands = [call.args[0] for call in cleanup.call_args_list]
        self.assertIn(["docker", "image", "rm", *stale], commands)
        self.assertEqual(result["stale_images"], 2)

    def test_docker_inventory_failure_disables_run_delta_deletion(self) -> None:
        with mock.patch.object(
            controller.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(["docker"], 30),
        ):
            self.assertIsNone(controller.capture_docker_inventory())

    def test_verification_labels_are_unique_and_docker_safe(self) -> None:
        first = controller.verification_run_label(
            "online_20261126T003430991573Z_88491",
            "owner/first",
            "abc123",
            "no-ai",
        )
        second = controller.verification_run_label(
            "online_20261126T003430991573Z_88491",
            "owner/second",
            "abc123",
            "no-ai",
        )
        self.assertNotEqual(first, second)
        self.assertLessEqual(len(first), 64)
        self.assertRegex(first, r"^[A-Za-z0-9_-]+$")

    def test_one_controller_owns_each_state_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary)
            first = controller.acquire_run_lock(out)
            try:
                with self.assertRaisesRegex(RuntimeError, "another jsspector online"):
                    controller.acquire_run_lock(out)
            finally:
                first.close()
            second = controller.acquire_run_lock(out)
            second.close()


class CheckoutTests(unittest.TestCase):
    def clone(self, answers: dict[str, int], revision: str | None = None) -> tuple:
        """The result of a clone whose git steps end with `answers`, and the steps."""
        steps: list = []

        def run(command: list[str], **options: Any) -> mock.Mock:
            step = next(part for part in command if part in ("clone", "fetch", "checkout"))
            steps.append((step, command, options["environment"]))
            return mock.Mock(returncode=answers.get(step, 0))

        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.object(controller, "run", side_effect=run),
            mock.patch.dict(os.environ, {"GITHUB_TOKEN": "secret"}),
        ):
            checkout, reason = controller.clone_repository(
                "o/r", revision=revision, args=Namespace(clone_timeout=9), run_dir=Path(folder)
            )
        return checkout is not None, reason, steps

    def test_a_clone_runs_nothing_of_the_repository_and_gets_no_token(self) -> None:
        cloned, reason, steps = self.clone({}, "a" * 40)
        self.assertEqual((cloned, reason), (True, None))
        self.assertEqual([step for step, _, _ in steps], ["clone", "fetch", "checkout"])
        self.assertEqual([step for step, _, _ in self.clone({})[2]], ["clone", "checkout"])
        for _, command, environment in steps:
            self.assertIn("core.hooksPath=/dev/null", command)
            self.assertIn("filter.lfs.smudge=", command)
            self.assertNotIn("secret", str(environment))

    def test_a_checkout_that_is_here_is_used_as_long_as_it_is_what_a_clone_brings(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            run_dir = Path(folder)
            checkout = controller.checkout_directory(run_dir, "o/r")

            def git(*arguments: str) -> str:
                done = subprocess.run(
                    ["git", "-c", "user.name=t", "-c", "user.email=t@localhost", "-C", str(checkout), *arguments],
                    check=True, capture_output=True, text=True, env=controller.github.git_environment(),
                )  # fmt: skip
                return done.stdout.strip()

            def asked(revision: str | None) -> list[str]:
                """The git steps of a clone that is asked for while the checkout lies here."""
                steps: list[str] = []

                def run(command: list[str], **_options: Any) -> mock.Mock:
                    steps.append(next(part for part in command if part in ("clone", "fetch", "checkout")))
                    return mock.Mock(returncode=0)

                with mock.patch.object(controller, "run", side_effect=run):
                    found, reason = controller.clone_repository(
                        "o/r", revision=revision, args=Namespace(clone_timeout=9), run_dir=run_dir
                    )
                self.assertEqual((found, reason), (checkout, None))
                return steps

            def make() -> str:
                shutil.rmtree(checkout, ignore_errors=True)
                checkout.mkdir(parents=True)
                git("init", "-q")
                (checkout / "a.js").write_text("1\n")
                (checkout / ".gitignore").write_text("node_modules\n")
                git("add", "-A")
                git("commit", "-qm", "a")
                return git("rev-parse", "HEAD")

            head = make()
            self.assertEqual((asked(None), asked(head)), ([], []), "nothing is downloaded")
            changes = {
                "changed": lambda: (checkout / "a.js").write_text("2\n"),
                "added": lambda: (checkout / "b.js").write_text("2\n"),
                "built in it": lambda: (checkout / "node_modules" / "x").mkdir(parents=True)
                or (checkout / "node_modules" / "x" / "i.js").write_text("1"),
                "too old": lambda: os.utime(checkout / ".git" / "HEAD", (1, 1)),
                "no repository": lambda: shutil.rmtree(checkout / ".git"),
            }
            for name, change in changes.items():
                with self.subTest(name):
                    make()
                    change()
                    self.assertEqual(asked(None), ["clone", "checkout"])
                    self.assertFalse(checkout.exists(), "the old one is gone before the clone")
            head = make()
            self.assertEqual(asked("b" * 40), ["clone", "fetch", "checkout"], "at another commit")
            head = make()
            os.utime(checkout / ".git" / "HEAD", (1, 1))
            self.assertEqual(asked(head), [], "a commit does not grow old")

    def test_a_clone_leaves_large_pictures_behind_and_has_everything_else(self) -> None:
        large = os.urandom(60_000)
        files = {
            "app/a.js": b"1\n", "data/large.json": large, "small.png": b"small", "public/[a] b*.PNG": large,
            "only/pictures/x.jpeg": large, "film.mp4": large, "manual.PDF": large, "linked/keep.txt": b"x",
        }
        with tempfile.TemporaryDirectory() as folder:
            served, run_dir = Path(folder, "served"), Path(folder, "run")
            environment = {**controller.github.git_environment(), "GIT_ALLOW_PROTOCOL": "file"}

            def git(*arguments: str, at: Path = served) -> str:
                command = ["git", "-c", "user.name=t", "-c", "user.email=t@localhost", "-C", str(at), *arguments]
                return subprocess.run(command, check=True, capture_output=True, text=True, env=environment).stdout.strip()

            for path, contents in files.items():
                (served / path).parent.mkdir(parents=True, exist_ok=True)
                (served / path).write_bytes(contents)
            git("init", "-q")
            git("config", "uploadpack.allowFilter", "true")
            git("config", "uploadpack.allowAnySHA1InWant", "true")
            git("add", "-A")
            git("commit", "-qm", "a")
            commit = git("rev-parse", "HEAD")
            passive = controller.github.passive_git

            def local(program: str, *arguments: str) -> list[str]:
                moved = [f"file://{served}" if part == "https://github.com/o/r.git" else part for part in arguments]
                return passive(program, "-c", "protocol.file.allow=always", *moved)

            for revision in (None, commit):
                with (
                    self.subTest(revision=revision),
                    mock.patch.object(controller.github, "passive_git", side_effect=local),
                    mock.patch.object(controller.github, "git_environment", return_value=environment),
                ):
                    checkout, reason = controller.clone_repository(
                        "o/r", revision=revision, args=Namespace(clone_timeout=60), run_dir=run_dir
                    )
                    self.assertIsNone(reason)
                    here = {path: (checkout / path).read_bytes() for path in files}
                    dots = controller.github._IN_PLACE
                    self.assertEqual(here, files | {
                        "public/[a] b*.PNG": dots["png"], "only/pictures/x.jpeg": dots["jpg"], "manual.PDF": b"", "film.mp4": b"",
                    })
                    # It counts as the clone that it is, and needs the network for nothing.
                    self.assertTrue(controller.checkout_as_cloned("git", checkout, revision))
                    (served / ".git").rename(served / "away")
                    self.assertEqual(git("status", "--porcelain", "--ignored", at=checkout), "")
                    self.assertEqual(git("diff", "HEAD", "--stat", at=checkout), "")
                    (checkout / "app" / "a.js").write_text("2\n")
                    self.assertEqual(git("diff", "--name-only", at=checkout), "app/a.js")
                    (served / "away").rename(served / ".git")
                    controller.remove_checkout(checkout, run_dir)

    def test_nothing_is_put_through_a_link_or_out_of_the_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            checkout, outside = Path(folder, "checkout"), Path(folder, "outside")
            outside.mkdir()
            checkout.mkdir()
            (checkout / "link").symlink_to(outside)
            (checkout / "x.png").symlink_to(outside / "y.png")
            (checkout / "file").write_text("a")
            controller.github.put_in_place(
                checkout, ["link/a.png", "x.png", "../outside/b.png", ".git/c.png", "file/d.png", "/e.png", "new/f.png"]
            )
            self.assertEqual(list(outside.iterdir()), [])
            self.assertEqual(sorted(path.name for path in checkout.iterdir()), ["file", "link", "new", "x.png"])
            self.assertTrue((checkout / "new" / "f.png").read_bytes().startswith(b"\x89PNG"))

    def test_a_failed_step_names_its_reason(self) -> None:
        self.assertEqual(self.clone({"clone": 128})[:2], (False, "clone-failed"))
        self.assertEqual(self.clone({"checkout": 128})[:2], (False, "clone-failed"))
        self.assertEqual(self.clone({"clone": 124})[:2], (False, "clone-timeout"))
        self.assertEqual(self.clone({"fetch": 128}, "a" * 40)[:2], (False, "clone-failed"))
        self.assertEqual(self.clone({"clone": 130})[:2], (False, "cancelled"))
        self.assertEqual(self.clone({}, "--upload-pack=x")[:2], (False, "invalid-pinned-revision"))

    def test_submodules_are_asked_for_one_by_one(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, ".gitmodules").write_text(
                '[submodule "a"]\n\tpath = a\n\turl = https://github.com/o/a.git\n'
                '[submodule "b"]\n\tpath = b\n\turl = https://github.com/o/b.git\n'
            )
            with mock.patch.object(controller, "run", return_value=mock.Mock(returncode=1)) as run:
                controller.fetch_submodules(Path(folder), "o/r", Path(folder))
        self.assertEqual([call.args[0][-1] for call in run.call_args_list], ["a", "b"])


if __name__ == "__main__":
    unittest.main()
