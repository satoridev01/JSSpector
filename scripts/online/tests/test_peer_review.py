"""Focused tests for the trusted peer-review harness."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path


ONLINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ONLINE))

import peer_review  # noqa: E402


def finding(*, fixed: bool = False) -> dict:
    value = {
        "fingerprint": "finding-1",
        "class": "path-traversal",
        "file": "x.js",
        "source": {"line": 1},
        "sink": {"api": "fs.readFileSync", "line": 2},
        "exploitation": {
            "outcome": "verified",
            "impact": "confidentiality",
        },
        "poc": {"command": "curl /../../tmp/canary", "output": "CANARY token"},
    }
    if fixed:
        value["fix"] = {"outcome": "proven", "diff": "--- a/x\n+++ b/x\n"}
    return value


class PeerReviewTests(unittest.TestCase):
    def test_model_schema_avoids_unsupported_strict_output_keywords(self) -> None:
        schema = peer_review.verdict_schema()

        # Claude CLI validates the inline schema with an older AJV build that
        # does not load the 2020-12 meta-schema.  The schema uses only the
        # supported subset, so leaving the dialect implicit is intentional.
        self.assertNotIn("$schema", schema)

        def walk(value: object) -> None:
            if isinstance(value, dict):
                self.assertNotIn("uniqueItems", value)
                for child in value.values():
                    walk(child)
            elif isinstance(value, list):
                for child in value:
                    walk(child)

        walk(schema)

    def prepare(
        self, root: Path, *, fixed: bool = False, test: str | None = None
    ) -> peer_review.ReviewBundle:
        subject = root / "subject"
        subject.mkdir(parents=True)
        (subject / "x.js").write_text(
            "const requested = req.query.file;\nfs.readFileSync(requested);\n",
            encoding="utf-8",
        )
        selected = finding(fixed=fixed)
        if test is not None:
            selected["fix"]["regression_test"] = {"outcome": "proven", "content": test}
        return peer_review.prepare_review_bundle(
            root / "review",
            subject=subject,
            repository="owner/repo",
            revision="abc123",
            report={"findings": [selected], "version": 1},
            finding=selected,
            recipe_stage=(
                {
                    "schema_version": 1,
                    "source_fingerprint": "finding-1",
                    "recipe": {"id": "anonymous"},
                }
                if fixed
                else None
            ),
            recipe_stage_sha256="b" * 64 if fixed else None,
        )

    def verdict(
        self,
        bundle: peer_review.ReviewBundle,
        *,
        decision: str = "publish_unfixed",
        exploit: str = "real",
        reproduced: bool = True,
        fix: str = "absent",
        negative_controls: list[str] | None = None,
        promote_exploit_recipe: bool = False,
    ) -> dict:
        fixed = fix == "verified"
        return {
            "schema_version": 1,
            "finding_fingerprint": bundle.fingerprint,
            "reviewed_commit": bundle.revision,
            "artifact_sha256": bundle.artifact_sha256,
            "reviewer": {
                "model": peer_review.PeerReviewConfig().model,
                "reasoning_effort": "medium",
                "duration_ms": 100,
            },
            "agents": [
                {
                    "agent": name,
                    "duration_ms": 30,
                    "conclusion": "independent result",
                    "evidence_refs": ["evidence.json#/report/findings/0"],
                }
                for name in sorted(peer_review.AGENT_NAMES)
            ],
            "exploit": {
                "verdict": exploit,
                "reproduced": reproduced,
                "oracle_kind": "unique_per_run" if exploit == "real" else "generic",
                "cia": ["confidentiality"] if exploit == "real" else [],
                "sink_observed": exploit == "real",
                "positive_controls": ["CANARY token"] if exploit == "real" else [],
                "negative_controls": negative_controls or ["harmless same-route control"],
                "evidence_refs": ["evidence.json#/report/findings/0"],
            },
            "fix": {
                "status": fix,
                "diff_sha256": bundle.fix_diff_sha256 if fixed else None,
                "exploit_blocked": fixed,
                "legitimate_behavior_preserved": fixed,
                "tests": ["poc", "benign"] if fixed else [],
                "bypasses_tested": ["encoded traversal"] if fixed else [],
            },
            "recipe": {
                "action": "promote" if fixed else "none",
                "anonymous": fixed,
                "safe_to_publish": fixed,
                "stage_sha256": bundle.recipe_stage_sha256,
            },
            "exploit_recipe": {
                "action": "promote" if promote_exploit_recipe else "none",
                "anonymous": promote_exploit_recipe,
                "safe_to_publish": promote_exploit_recipe,
                "stage_sha256": bundle.exploit_recipe_stage_sha256,
            },
            "dissent": [],
            "operational_errors": [],
            "decision": decision,
        }

    def test_real_unfixed_exploit_may_promote_anonymous_exploit_knowledge(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subject = root / "subject"
            subject.mkdir()
            selected = finding()
            stage = {
                "schema_version": 1,
                "source_fingerprint": "finding-1",
                "recipe": {
                    "schema_version": 1,
                    "id": "0123456789abcdef",
                    "class": "path-traversal",
                    "source_kind": "http",
                    "deterministic": True,
                    "proven": 1,
                },
            }
            bundle = peer_review.prepare_review_bundle(
                root / "review",
                subject=subject,
                repository="owner/repo",
                revision="abc123",
                report={"findings": [selected]},
                finding=selected,
                exploit_recipe_stage=stage,
                exploit_recipe_stage_sha256="c" * 64,
            )
            verdict = peer_review.validate_verdict(
                self.verdict(bundle, promote_exploit_recipe=True),
                bundle,
                peer_review.PeerReviewConfig(),
            )
        self.assertEqual(verdict.decision, "publish_unfixed")
        self.assertTrue(verdict.promotes_exploit_recipe)

    def test_bundle_is_content_bound_and_defines_single_reviewer_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            bundle = self.prepare(Path(temporary), fixed=True)
            evidence = json.loads(bundle.evidence.read_text())
            self.assertEqual(bundle.artifact_sha256, peer_review._sha256(evidence))
            # The digest is controller bookkeeping: the reviewer neither sees nor authors it.
            self.assertNotIn("artifact_sha256", evidence)
            self.assertNotIn(bundle.artifact_sha256, bundle.prompt.read_text())
            schema = json.loads(bundle.schema.read_text())
            self.assertNotIn("artifact_sha256", schema["properties"])
            self.assertEqual(
                evidence["report"]["findings"], [finding(fixed=True)]
            )
            self.assertEqual(evidence["fix_diff_sha256"], bundle.fix_diff_sha256)
            self.assertEqual(evidence["recipe_stage"]["recipe"]["id"], "anonymous")
            self.assertEqual(len(evidence["source_contexts"]), 1)
            source_context = evidence["source_contexts"][0]
            self.assertEqual(source_context["file"], "x.js")
            self.assertEqual(source_context["roles"], ["finding", "sink"])
            self.assertEqual(source_context["relevant_lines"], [1, 2])
            self.assertTrue(source_context["complete"])
            self.assertIn("fs.readFileSync(requested)", source_context["content"])
            self.assertEqual(evidence["source_context_omissions"], [])
            prompt = bundle.prompt.read_text()
            self.assertIn("You are the only reviewer", prompt)
            self.assertIn("does not require you to repeat", prompt)
            self.assertIn("concrete CIA-impact oracle", prompt)
            self.assertIn("`/etc/shadow`", prompt)
            self.assertIn("`oracle_kind=distinctive_system`", prompt)
            self.assertIn("`fix.outcome=proven`", prompt)
            self.assertIn("`source_contexts`", prompt)
            self.assertIn("Do not spawn or delegate to subagents", prompt)
            self.assertIn("<BEGIN_UNTRUSTED_EVIDENCE_JSON>", prompt)
            self.assertIn('"finding_fingerprint": "finding-1"', prompt)
            for name in peer_review.AGENT_NAMES:
                self.assertIn(f"ROLE {name}", prompt)
            self.assertFalse(bundle.evidence.stat().st_mode & stat.S_IWUSR)

    def test_source_context_rejects_paths_outside_the_subject(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subject = root / "subject"
            subject.mkdir()
            (root / "secret.js").write_text("must-not-leak", encoding="utf-8")
            selected = finding()
            selected["file"] = "../secret.js"
            selected["sink"] = {"file": str(root / "secret.js"), "line": 1}
            bundle = peer_review.prepare_review_bundle(
                root / "review",
                subject=subject,
                repository="owner/repo",
                revision="abc123",
                report={"findings": [selected]},
                finding=selected,
            )
            evidence_text = bundle.evidence.read_text()
            evidence = json.loads(evidence_text)
        self.assertEqual(evidence["source_contexts"], [])
        self.assertEqual(
            {item["reason"] for item in evidence["source_context_omissions"]},
            {"unsafe-path"},
        )
        self.assertNotIn("must-not-leak", evidence_text)

    def test_large_source_context_is_a_bounded_excerpt_around_the_sink(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subject = root / "subject"
            subject.mkdir()
            lines = [
                f"const line_{number} = '{('x' * 500)}';\n"
                for number in range(1, 1001)
            ]
            (subject / "large.js").write_text("".join(lines), encoding="utf-8")
            selected = finding()
            selected["file"] = "large.js"
            selected["source"] = {"line": 500}
            selected["sink"] = {"line": 505, "api": "eval"}
            bundle = peer_review.prepare_review_bundle(
                root / "review",
                subject=subject,
                repository="owner/repo",
                revision="abc123",
                report={"findings": [selected]},
                finding=selected,
            )
            context = json.loads(bundle.evidence.read_text())["source_contexts"][0]
        self.assertFalse(context["complete"])
        self.assertEqual(context["first_line"], 380)
        self.assertLessEqual(
            len(context["content"].encode("utf-8")),
            peer_review.MAX_SOURCE_CONTEXT_BYTES,
        )
        self.assertIn("line_500", context["content"])

    def test_artifact_hash_ignores_the_run_specific_report_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            selected = finding()
            bundles = []
            for index in range(2):
                subject = root / f"subject-{index}"
                subject.mkdir()
                bundles.append(
                    peer_review.prepare_review_bundle(
                        root / f"review-{index}",
                        subject=subject,
                        repository="owner/repo",
                        revision="abc123",
                        report={
                            "root": f"/volatile/run-{index}/checkout",
                            "findings": [selected],
                            "version": 1,
                        },
                        finding=selected,
                    )
                )
            evidence = json.loads(bundles[0].evidence.read_text())
        self.assertEqual(bundles[0].artifact_sha256, bundles[1].artifact_sha256)
        self.assertNotIn("root", evidence["report"])

    def test_precedents_and_prior_errors_reach_the_prompt_but_not_the_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subject = root / "subject"
            subject.mkdir()
            selected = finding()
            plain = peer_review.prepare_review_bundle(
                root / "plain",
                subject=subject,
                repository="owner/repo",
                revision="abc123",
                report={"findings": [selected]},
                finding=selected,
            )
            informed = peer_review.prepare_review_bundle(
                root / "informed",
                subject=subject,
                repository="owner/repo",
                revision="abc123",
                report={"findings": [selected]},
                finding=selected,
                precedents=[
                    {
                        "revision": "old",
                        "reviewed_at": "2026-12-01T00:00:00+00:00",
                        "verdict": {
                            "decision": "publish_unfixed",
                            "exploit": {"verdict": "real"},
                            "agents": [{"conclusion": "x" * 5_000}],
                            "dissent": ["a local tool, but the input crosses HTTP"],
                        },
                    }
                ],
                prior_errors=["delete_false_positive needs a concrete exploit refutation"],
            )
            plain_prompt = plain.prompt.read_text()
            prompt = informed.prompt.read_text()
        self.assertEqual(plain.artifact_sha256, informed.artifact_sha256)
        self.assertNotIn("<BEGIN_UNTRUSTED_PRECEDENTS_JSON>", plain_prompt)
        self.assertNotIn("rejected your earlier verdict", plain_prompt)
        self.assertIn("<BEGIN_UNTRUSTED_PRECEDENTS_JSON>", prompt)
        self.assertIn('"decision": "publish_unfixed"', prompt)
        self.assertIn("a local tool, but the input crosses HTTP", prompt)
        self.assertNotIn("x" * (peer_review.MAX_PRECEDENT_CHARS + 1), prompt)
        self.assertIn("rejected your earlier verdict", prompt)
        self.assertIn("needs a concrete exploit refutation", prompt)
        # Intended use is dissent, never a refutation.
        self.assertIn("never a refutation", plain_prompt)
        self.assertIn("Record such an\n  argument in `dissent`", plain_prompt)

    def test_command_pins_model_effort_schema_and_disables_tools_and_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            bundle = self.prepare(Path(temporary))
            command = peer_review.claude_command(bundle, peer_review.PeerReviewConfig())
        self.assertEqual(command[0], "claude")
        self.assertIn("claude-sonnet-5-6", command)
        self.assertEqual(command[command.index("--effort") + 1], "medium")
        self.assertEqual(command[command.index("--tools") + 1], "")
        self.assertEqual(command[command.index("--allowedTools") + 1], "")
        self.assertEqual(command[command.index("--permission-prompts") + 1], "none")
        self.assertIn("--restricted", command)
        self.assertIn("--no-session-persistence", command)
        self.assertIn("--json-schema", command)

    def test_environment_keeps_claude_login_location_but_drops_operational_secrets(self) -> None:
        cleaned = peer_review.sanitized_environment(
            {
                "PATH": "/bin",
                "HOME": "/home/reviewer",
                "USER": "reviewer",
                "LOGNAME": "reviewer",
                "CLAUDE_CONFIG_DIR": "/claude",
                "SATORI_TOKEN": "no",
                "SATORI_PROFILE": "no",
                "GITHUB_TOKEN": "no",
                "GH_TOKEN": "no",
                "AWS_SECRET_ACCESS_KEY": "no",
                "DOCKER_HOST": "no",
                "ANTHROPIC_API_KEY": "no",
            }
        )
        self.assertEqual(cleaned["CLAUDE_CONFIG_DIR"], "/claude")
        self.assertEqual(cleaned["USER"], "reviewer")
        self.assertEqual(cleaned["LOGNAME"], "reviewer")
        self.assertNotIn("SATORI_TOKEN", cleaned)
        self.assertNotIn("GITHUB_TOKEN", cleaned)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", cleaned)
        self.assertNotIn("DOCKER_HOST", cleaned)
        self.assertNotIn("ANTHROPIC_API_KEY", cleaned)

    def test_semantic_gate_accepts_fixed_and_unfixed_real_findings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = self.prepare(root / "unfixed")
            fixed_bundle = self.prepare(root / "fixed", fixed=True)
            unfixed = peer_review.validate_verdict(
                self.verdict(bundle), bundle, peer_review.PeerReviewConfig()
            )
            fixed = peer_review.validate_verdict(
                self.verdict(
                    fixed_bundle, decision="publish_fixed", fix="verified"
                ),
                fixed_bundle,
                peer_review.PeerReviewConfig(),
            )
        self.assertTrue(unfixed.publishable)
        self.assertFalse(unfixed.promotes_recipe)
        self.assertTrue(fixed.promotes_recipe)

    def test_inactive_recipe_does_not_require_an_available_stage_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            bundle = self.prepare(Path(temporary), fixed=True)
            value = self.verdict(bundle, decision="publish_unfixed", fix="rejected")
            value["recipe"] = {
                "action": "none",
                "anonymous": True,
                "safe_to_publish": False,
                "stage_sha256": None,
            }
            verdict = peer_review.validate_verdict(
                value, bundle, peer_review.PeerReviewConfig()
            )
        self.assertTrue(verdict.publishable)
        self.assertFalse(verdict.promotes_recipe)

    def test_controller_binds_only_requested_recipe_promotions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            bundle = self.prepare(Path(temporary), fixed=True)
            value = self.verdict(bundle, decision="publish_fixed", fix="verified")
            value["recipe"]["stage_sha256"] = "f" * 64
            normalized = peer_review._normalize_controller_fields(
                value,
                bundle=bundle,
                config=peer_review.PeerReviewConfig(),
                receipt={"agents": []},
                elapsed_s=1.0,
            )
            self.assertEqual(
                normalized["recipe"]["stage_sha256"], bundle.recipe_stage_sha256
            )
            normalized["recipe"]["action"] = "none"
            normalized = peer_review._normalize_controller_fields(
                normalized,
                bundle=bundle,
                config=peer_review.PeerReviewConfig(),
                receipt={"agents": []},
                elapsed_s=1.0,
            )
        self.assertIsNone(normalized["recipe"]["stage_sha256"])

    def test_recipe_promotion_without_a_stage_remains_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            bundle = self.prepare(Path(temporary))
            value = self.verdict(bundle, promote_exploit_recipe=True)
            normalized = peer_review._normalize_controller_fields(
                value,
                bundle=bundle,
                config=peer_review.PeerReviewConfig(),
                receipt={"agents": []},
                elapsed_s=1.0,
            )
            with self.assertRaisesRegex(ValueError, "stage hash does not match"):
                peer_review.validate_verdict(
                    normalized, bundle, peer_review.PeerReviewConfig()
                )

    def test_verified_fix_hash_is_controller_authored_and_content_bound(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            bundle = self.prepare(Path(temporary), fixed=True)
            value = self.verdict(bundle, decision="publish_fixed", fix="verified")
            value["fix"]["diff_sha256"] = "f" * 64
            normalized = peer_review._normalize_controller_fields(
                value,
                bundle=bundle,
                config=peer_review.PeerReviewConfig(),
                receipt={"agents": []},
                elapsed_s=1.25,
            )
            self.assertEqual(
                normalized["fix"]["diff_sha256"], bundle.fix_diff_sha256
            )
            peer_review.validate_verdict(
                normalized, bundle, peer_review.PeerReviewConfig()
            )
            normalized["fix"]["diff_sha256"] = "f" * 64
            with self.assertRaisesRegex(ValueError, "does not match evidence"):
                peer_review.validate_verdict(
                    normalized, bundle, peer_review.PeerReviewConfig()
                )
            no_diff = self.prepare(Path(temporary) / "without-diff")
            missing = self.verdict(no_diff, decision="publish_fixed", fix="verified")
            with self.assertRaisesRegex(ValueError, "does not match evidence"):
                peer_review.validate_verdict(
                    missing, no_diff, peer_review.PeerReviewConfig()
                )

    def test_a_regression_test_is_approved_by_its_exact_content(self) -> None:
        def reviewed(bundle, answer, **review):
            value = self.verdict(
                bundle, **{"decision": "publish_fixed", "fix": "verified", **review}
            )
            value["fix"]["regression_test_sha256"] = answer
            return peer_review._normalize_controller_fields(
                value,
                bundle=bundle,
                config=peer_review.PeerReviewConfig(),
                receipt={"agents": []},
                elapsed_s=1.0,
            )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            content = "it('stays closed', () => {});\n"
            digest = hashlib.sha256(content.encode()).hexdigest()
            bundle = self.prepare(root / "with", fixed=True, test=content)
            self.assertEqual(
                json.loads(bundle.evidence.read_text())["regression_test_sha256"], digest
            )
            config = peer_review.PeerReviewConfig()
            approved = reviewed(bundle, "f" * 64)
            self.assertEqual(approved["fix"]["regression_test_sha256"], digest)
            self.assertEqual(
                peer_review.validate_verdict(
                    approved, bundle, config
                ).regression_test_sha256,
                digest,
            )
            approved["fix"]["regression_test_sha256"] = "f" * 64
            with self.assertRaisesRegex(ValueError, "does not match evidence"):
                peer_review.validate_verdict(approved, bundle, config)
            refused = reviewed(bundle, None)
            self.assertIsNone(
                peer_review.validate_verdict(
                    refused, bundle, config
                ).regression_test_sha256
            )
            unfixed = reviewed(
                bundle, digest, decision="publish_unfixed", fix="rejected"
            )
            self.assertIsNone(unfixed["fix"]["regression_test_sha256"])

            without = self.prepare(root / "without", fixed=True)
            self.assertNotIn(
                "regression_test_sha256", json.loads(without.evidence.read_text())
            )
            self.assertIsNone(
                reviewed(without, "f" * 64)["fix"]["regression_test_sha256"]
            )

    def test_real_exploit_requires_known_cia_and_a_positive_control(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            bundle = self.prepare(Path(temporary))
            unknown = self.verdict(bundle)
            unknown["exploit"]["cia"] = ["privacy"]
            with self.assertRaisesRegex(ValueError, "unknown impact"):
                peer_review.validate_verdict(
                    unknown, bundle, peer_review.PeerReviewConfig()
                )
            no_positive = self.verdict(bundle)
            no_positive["exploit"]["positive_controls"] = []
            with self.assertRaisesRegex(ValueError, "real exploit"):
                peer_review.validate_verdict(
                    no_positive, bundle, peer_review.PeerReviewConfig()
                )
            no_negative = self.verdict(bundle)
            no_negative["exploit"]["oracle_kind"] = "distinctive_system"
            no_negative["exploit"]["negative_controls"] = []
            with self.assertRaisesRegex(ValueError, "real exploit"):
                peer_review.validate_verdict(
                    no_negative, bundle, peer_review.PeerReviewConfig()
                )
            generic = self.verdict(bundle)
            generic["exploit"]["oracle_kind"] = "generic"
            with self.assertRaisesRegex(ValueError, "real exploit"):
                peer_review.validate_verdict(
                    generic, bundle, peer_review.PeerReviewConfig()
                )

    def test_false_positive_needs_two_independent_negative_controls(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            bundle = self.prepare(Path(temporary))
            invalid = self.verdict(
                bundle,
                decision="delete_false_positive",
                exploit="false_positive",
                reproduced=False,
                fix="absent",
                negative_controls=["one"],
            )
            with self.assertRaisesRegex(ValueError, "two independent"):
                peer_review.validate_verdict(
                    invalid, bundle, peer_review.PeerReviewConfig()
                )
            duplicates = self.verdict(
                bundle,
                decision="delete_false_positive",
                exploit="false_positive",
                reproduced=False,
                fix="absent",
                negative_controls=["same", "same"],
            )
            with self.assertRaisesRegex(ValueError, "duplicates"):
                peer_review.validate_verdict(
                    duplicates, bundle, peer_review.PeerReviewConfig()
                )
            empty = self.verdict(
                bundle,
                decision="delete_false_positive",
                exploit="false_positive",
                reproduced=False,
                fix="absent",
                negative_controls=["one", " "],
            )
            with self.assertRaisesRegex(ValueError, "empty"):
                peer_review.validate_verdict(
                    empty, bundle, peer_review.PeerReviewConfig()
                )
            valid = dict(invalid)
            valid["exploit"] = dict(invalid["exploit"])
            valid["exploit"]["negative_controls"] = ["one", "two"]
            result = peer_review.validate_verdict(
                valid, bundle, peer_review.PeerReviewConfig()
            )
        self.assertEqual(result.decision, "delete_false_positive")

    def test_fake_claude_writes_a_valid_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = self.prepare(root)
            desired = self.verdict(bundle)
            # Claude does not author the evidence digest; the controller adds it.
            del desired["artifact_sha256"]
            desired["reviewer"] = {
                "model": "fabricated",
                "reasoning_effort": "fabricated",
                "duration_ms": 0,
            }
            fake = root / "fake-claude"
            fake.write_text(
                "#!/usr/bin/env python3\n"
                "import json,sys\n"
                f"value={json.dumps(desired)!r}\n"
                "sys.stdin.read()\n"
                "print(json.dumps({'type':'result','subtype':'success','is_error':False,'session_id':'00000000-0000-0000-0000-000000000001','structured_output':json.loads(value),'subagent_stats':{'spawned':0}}))\n"
            )
            fake.chmod(0o700)
            config = peer_review.PeerReviewConfig(claude_cli=str(fake), timeout_s=15)
            result = peer_review.run_peer_review(
                bundle,
                config,
                environment={
                    "PATH": os.environ["PATH"],
                },
            )
        self.assertEqual(result.returncode, 0)
        self.assertIsNotNone(result.verdict)
        self.assertEqual(result.verdict.decision, "publish_unfixed")
        self.assertEqual(result.verdict.raw["reviewer"]["model"], "claude-sonnet-5-6")
        self.assertTrue(result.collaboration_receipt["verified"])
        self.assertEqual(
            result.verdict.raw["controller_receipt"], result.collaboration_receipt
        )
        self.assertEqual(len(result.collaboration_receipt["agents"]), 1)
        self.assertEqual(
            result.collaboration_receipt["artifact_sha256"], bundle.artifact_sha256
        )
        self.assertEqual(result.verdict.raw["artifact_sha256"], bundle.artifact_sha256)
        self.assertAlmostEqual(
            result.elapsed_s,
            result.verdict.raw["reviewer"]["duration_ms"] / 1000,
            delta=0.01,
        )

    def test_collaboration_receipt_is_bound_to_the_exact_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            bundle = self.prepare(Path(temporary), fixed=True)
            receipt = {
                "schema_version": 1,
                "verified": True,
                "policy": peer_review.POLICY,
                "artifact_sha256": bundle.artifact_sha256,
                "finding_fingerprint": bundle.fingerprint,
                "reviewed_commit": bundle.revision,
                "recipe_stage_sha256": bundle.recipe_stage_sha256,
                "root_thread_sha256": "a" * 64,
                "agents": [
                    {
                        "agent": name,
                        "model": peer_review.PeerReviewConfig().model,
                        "reasoning_effort": "medium",
                        "duration_ms": 1,
                        "thread_sha256": f"{index:x}" * 64,
                        "completed": True,
                    }
                    for index, name in enumerate(sorted(peer_review.AGENT_NAMES), 1)
                ],
            }
            peer_review.validate_collaboration_receipt(
                receipt, peer_review.PeerReviewConfig(), bundle
            )
            for key in (
                "policy",
                "artifact_sha256",
                "finding_fingerprint",
                "reviewed_commit",
                "recipe_stage_sha256",
            ):
                mismatched = dict(receipt)
                mismatched[key] = "mismatch"
                with self.subTest(key=key), self.assertRaisesRegex(
                    ValueError, key
                ):
                    peer_review.validate_collaboration_receipt(
                        mismatched, peer_review.PeerReviewConfig(), bundle
                    )
            invalid_hash = dict(receipt)
            invalid_hash["root_thread_sha256"] = "z" * 64
            with self.assertRaisesRegex(ValueError, "root hash"):
                peer_review.validate_collaboration_receipt(
                    invalid_hash, peer_review.PeerReviewConfig(), bundle
                )

    def test_single_reviewer_receipt_rejects_any_spawned_child(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = self.prepare(root / "bundle")
            with self.assertRaisesRegex(ValueError, "forbids Claude subagents"):
                peer_review._collaboration_receipt(
                    {
                        "session_id": "00000000-0000-0000-0000-000000000001",
                        "subagent_stats": {"spawned": 1},
                    },
                    bundle,
                    peer_review.PeerReviewConfig(),
                    1.0,
                )

    def test_timeout_is_operational_not_a_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = self.prepare(root)
            fake = root / "slow-claude"
            fake.write_text("#!/bin/sh\nsleep 10\n")
            fake.chmod(0o700)
            config = peer_review.PeerReviewConfig(
                claude_cli=str(fake), timeout_s=1, terminate_grace_s=1
            )
            result = peer_review.run_peer_review(
                bundle, config, environment={"PATH": os.environ["PATH"]}
            )
        self.assertTrue(result.timed_out)
        self.assertEqual(result.returncode, 124)
        self.assertIsNone(result.verdict)
        self.assertEqual(result.error, "peer-review-timeout")


if __name__ == "__main__":
    unittest.main()
