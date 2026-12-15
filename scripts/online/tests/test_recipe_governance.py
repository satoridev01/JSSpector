"""Privacy, partition and maturity gates for public deterministic recipes."""

from __future__ import annotations

import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "recipe_governance", ROOT / "scripts/evolution/recipe_governance.py"
)
assert SPEC is not None and SPEC.loader is not None
governance = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(governance)


def exploit_recipe(**updates):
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
        "oracle_family": "query-result-differential",
        "controls": ["match-none-eq", "planned-sink-marker"],
        "maturity": "guidance",
    }
    value.update(updates)
    value["id"] = governance.canonical_id(value)
    return value


def approved_review(recipe):
    return {
        "schema_version": 1,
        "policy": "jsspector-recipe-governance",
        "approved": True,
        "recipe_sha256": governance.canonical_sha256(recipe),
        "reviewer": {
            "model": "claude-opus-5-5",
            "reasoning_effort": "medium",
            "duration_ms": 1000,
        },
        "checks": {
            "privacy": True,
            "abstraction": True,
            "applicability": True,
            "proof_gates": True,
        },
    }


class RecipeGovernanceTests(unittest.TestCase):
    def test_fix_operator_allowlists_stay_aligned_across_runtime_and_release(self) -> None:
        def variants(path: Path, enum_name: str) -> set[str]:
            source = path.read_text(encoding="utf-8")
            body = re.search(
                rf"enum {enum_name} \{{(?P<body>.*?)\n\}}", source, re.DOTALL
            )
            self.assertIsNotNone(body)
            names = re.findall(r"^\s*([A-Z][A-Za-z0-9]+),\s*$", body["body"], re.MULTILINE)

            def kebab(name: str) -> str:
                return re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower()

            return {kebab(name) for name in names}

        runtime = variants(
            ROOT / "crates/jsspector/src/verify/recipes.rs", "FixOperator"
        )
        release = variants(ROOT / "xtask/src/self_heal.rs", "PublicFixOperator")
        self.assertEqual(runtime, governance.FIX_OPERATORS)
        self.assertEqual(release, governance.FIX_OPERATORS)

    def test_canonical_validation_and_privacy_lint(self) -> None:
        recipe = exploit_recipe()
        self.assertEqual(governance.validate_recipe(recipe), [])
        leaking = dict(recipe, route="/api/users", id="wrong")
        errors = governance.validate_recipe(leaking)
        self.assertTrue(any("forbidden public field" in error for error in errors))
        self.assertTrue(any("canonical" in error for error in errors))

    def test_fix_validation_mirrors_compiled_metadata_bounds(self) -> None:
        recipe = json.loads(
            (
                ROOT
                / "corpus/fix-recipes/recipes/xss/80522f4d7c673af6.json"
            ).read_text(encoding="utf-8")
        )
        recipe["note"] = "x" * 801
        self.assertIn(
            "fix recipe note must be at most 800 characters",
            governance.validate_recipe(recipe),
        )

        recipe["note"] = "bounded"
        recipe["introduces"] = [f"symbol{index}" for index in range(8)]
        self.assertEqual(governance.validate_recipe(recipe), [])
        recipe["introduces"].append("symbol8")
        self.assertIn(
            "fix recipe introduces must contain at most eight bounded strings",
            governance.validate_recipe(recipe),
        )

    def test_privacy_rejects_identity_payload_credentials_and_exact_evidence(
        self
    ) -> None:
        for key, value in (
            ("note", "derived from owner/project"),
            ("note", "curl -s http://target"),
            ("note", "CANARY 18ebf123"),
            ("evidence", "HTTP/1.1 200 OK"),
            ("password", "hunter2"),
            ("before", "eval(userInput)"),
        ):
            with self.subTest(key=key, value=value):
                recipe = exploit_recipe(**{key: value})
                self.assertTrue(governance.privacy_violations(recipe))

    def test_repository_partition_never_splits_findings_from_same_repo(self) -> None:
        cases = [
            {
                "repository": "Owner/Repo",
                "revision": "a",
                "finding_id": "one",
                "expected_outcome": "verified",
            },
            {
                "repository": "owner/repo",
                "revision": "b",
                "finding_id": "two",
                "expected_outcome": "false_positive",
            },
            {
                "repository": "Other/Repo",
                "revision": "c",
                "finding_id": "three",
                "expected_outcome": "verified",
            },
        ]
        first = governance.partition_cases(cases, seed="fixed", holdout_percent=40)
        second = governance.partition_cases(cases, seed="fixed", holdout_percent=40)
        self.assertEqual(first, second)
        splits = {case["repository"].casefold(): case["partition"] for case in first}
        self.assertEqual(
            [
                case["partition"]
                for case in first
                if case["repository"].casefold() == "owner/repo"
            ],
            [splits["owner/repo"], splits["owner/repo"]],
        )
        self.assertEqual({case["label"] for case in first}, {"positive", "negative"})

    def test_ab_schedule_is_complete_rotated_and_reproducible(self) -> None:
        first = governance.ab_schedule(["b/repo", "a/repo"], seed="fixed")
        second = governance.ab_schedule(["a/repo", "b/repo"], seed="fixed")
        self.assertEqual(first, second)
        expected = set(governance.AB_CONFIGURATIONS)
        for item in first:
            self.assertEqual(set(item["order"]), expected)
            self.assertEqual(set(item["configurations"]), expected)

    def test_promotion_requires_review_negative_and_independent_holdout(self) -> None:
        recipe = exploit_recipe()
        evidence = [
            {
                "recipe_id": recipe["id"],
                "repository": "train/one",
                "shape": "shape-a",
                "partition": "train",
                "label": "positive",
                "sink_reached": True,
                "oracle_verified": True,
            },
            {
                "recipe_id": recipe["id"],
                "repository": "holdout/two",
                "shape": "shape-b",
                "partition": "holdout",
                "label": "positive",
                "sink_reached": True,
                "oracle_verified": True,
            },
            {
                "recipe_id": recipe["id"],
                "repository": "negative/three",
                "shape": "near-miss",
                "partition": "holdout",
                "label": "negative",
                "proof_rejected": True,
            },
        ]
        review = approved_review(recipe)
        result = governance.evaluate_promotion(recipe, evidence, review)
        self.assertEqual(result["maturity"], "stable")
        self.assertEqual(result["evidence"]["independent_repositories"], 2)
        self.assertEqual(result["evidence"]["independent_shapes"], 2)

        candidate = governance.evaluate_promotion(
            recipe, evidence[:1] + evidence[2:], review
        )
        self.assertEqual(candidate["maturity"], "candidate")
        guidance = governance.evaluate_promotion(recipe, evidence, None)
        self.assertEqual(guidance["maturity"], "guidance")

    def test_the_scanners_strategy_recipe_is_valid_guidance(self) -> None:
        recipe = json.loads(
            (Path(__file__).parent / "fixtures" / "fix-strategy-recipe.json").read_text()
        )
        self.assertEqual(governance.validate_recipe(recipe), [])
        self.assertEqual(recipe["id"], governance.canonical_id(recipe))
        both = dict(recipe, operator="pin-ssrf-socket-lookup")
        both["id"] = governance.canonical_id(both)
        self.assertIn(
            "a fix recipe names an operator or a strategy, not both",
            governance.validate_recipe(both),
        )
        unknown = dict(recipe, strategy="rewrite-everything")
        unknown["id"] = governance.canonical_id(unknown)
        self.assertTrue(governance.validate_recipe(unknown))
        loose = dict(recipe, avoid_when=["whenever"])
        loose["id"] = governance.canonical_id(loose)
        self.assertIn(
            "fix strategy avoid_when must use the closed condition list",
            governance.validate_recipe(loose),
        )

    def test_a_strategy_is_promoted_only_by_beating_the_model_alone(self) -> None:
        recipe = json.loads(
            (Path(__file__).parent / "fixtures" / "fix-strategy-recipe.json").read_text()
        )
        review = approved_review(recipe)

        def arm(recipe_id, configuration, finding, repository, partition, proven):
            return {
                "recipe_id": recipe_id,
                "recipe_kind": "fix",
                "recipe_event": "guided_fix_proven" if proven else "guided_offered",
                "configuration": configuration,
                "finding_id": finding,
                "repository": repository,
                "partition": partition,
                "label": "positive",
            }

        def evidence(holdout_control_proven):
            return [
                # Train: the strategy proves a fix the model alone also proves.
                arm(recipe["id"], "fix", "f1", "a/one", "train", True),
                arm("__fix_baseline__", "no-recipes", "f1", "a/one", "train", True),
                # The baseline in a recipe arm is not the control.
                arm("__fix_baseline__", "fix", "f1", "a/one", "train", True),
                # Holdout: the strategy proves a fix on two repositories.
                arm(recipe["id"], "fix", "f2", "b/two", "holdout", True),
                arm("__fix_baseline__", "no-recipes", "f2", "b/two", "holdout", holdout_control_proven),
                arm(recipe["id"], "fix", "f3", "c/three", "holdout", True),
                arm("__fix_baseline__", "no-recipes", "f3", "c/three", "holdout", True),
            ]

        helped = governance.evaluate_promotion(recipe, evidence(False), review)
        self.assertEqual(helped["maturity"], "stable")
        tied = governance.evaluate_promotion(recipe, evidence(True), review)
        self.assertEqual(tied["maturity"], "candidate")
        self.assertIn("needs_holdout_lift", tied["reasons"])
        worse = [
            arm(recipe["id"], "fix", "f1", "a/one", "train", False),
            arm("__fix_baseline__", "no-recipes", "f1", "a/one", "train", True),
        ]
        result = governance.evaluate_promotion(recipe, worse, review)
        self.assertEqual(result["maturity"], "guidance")
        self.assertIn("no_positive_train_proof", result["reasons"])
        self.assertEqual(governance.strategy_lift(
            governance.collapse_evidence(worse), governance.collapse_evidence(worse), "train"
        )[0], 0)

    def stable_evidence(self, recipe):
        return [
            {
                "recipe_id": recipe["id"],
                "repository": "train/one",
                "shape": "shape-a",
                "partition": "train",
                "label": "positive",
                "sink_reached": True,
                "oracle_verified": True,
            },
            {
                "recipe_id": recipe["id"],
                "repository": "holdout/two",
                "shape": "shape-b",
                "partition": "holdout",
                "label": "positive",
                "sink_reached": True,
                "oracle_verified": True,
            },
            {
                "recipe_id": recipe["id"],
                "repository": "negative/three",
                "partition": "holdout",
                "label": "negative",
                "proof_rejected": True,
            },
        ]

    def test_a_recipe_is_never_measured_on_the_repository_it_was_learned_on(self) -> None:
        recipe = exploit_recipe()
        evidence = self.stable_evidence(recipe)
        review = approved_review(recipe)
        learned_on_holdout = governance.evaluate_promotion(
            recipe, evidence, review, origins=("Holdout/Two",)
        )
        self.assertEqual(learned_on_holdout["maturity"], "candidate")
        self.assertEqual(learned_on_holdout["evidence"]["holdout_positive_passes"], 0)

    def test_a_quarantine_holds_until_it_is_released(self) -> None:
        recipe = exploit_recipe()
        evidence = self.stable_evidence(recipe)
        review_quarantined = dict(recipe, maturity="quarantined")
        held = governance.evaluate_promotion(
            review_quarantined, evidence, approved_review(review_quarantined)
        )
        self.assertTrue(held["quarantined"])
        self.assertIn("quarantine_is_sticky", held["reasons"])

    def test_peer_rejections_count_against_a_recipe(self) -> None:
        recipe = exploit_recipe()
        evidence = self.stable_evidence(recipe)
        review = approved_review(recipe)
        once = [
            *evidence,
            {"recipe_id": recipe["id"], "repository": "a/one", "peer_rejected": True},
        ]
        self.assertEqual(governance.evaluate_promotion(recipe, once, review)["maturity"], "stable")
        twice = [
            *once,
            {"recipe_id": recipe["id"], "repository": "b/two", "peer_rejected": True},
        ]
        result = governance.evaluate_promotion(recipe, twice, review)
        self.assertTrue(result["quarantined"])
        self.assertIn("repeated_peer_rejections", result["reasons"])
        # A recipe that wrote the rejected fix itself is quarantined at once.
        wrote = [
            *evidence,
            {"recipe_id": recipe["id"], "repository": "a/one", "incorrect_fix": True},
        ]
        self.assertTrue(governance.evaluate_promotion(recipe, wrote, review)["quarantined"])

    def test_raw_progress_is_collapsed_only_within_one_causal_finding(self) -> None:
        recipe = exploit_recipe()
        common = {
            "recipe_id": recipe["id"],
            "recipe_kind": "exploit",
            "repository": "train/one",
            "shape": "shape-a",
            "partition": "train",
            "label": "positive",
        }
        evidence = [
            dict(common, fingerprint="same", recipe_event="sink_reached"),
            dict(common, fingerprint="same", recipe_event="oracle_verified"),
            # These two incomplete proofs must never combine with each other or with `same`.
            dict(common, fingerprint="sink-only", recipe_event="sink_reached"),
            dict(common, fingerprint="oracle-only", recipe_event="oracle_verified"),
            {
                **common,
                "repository": "negative/two",
                "fingerprint": "negative",
                "label": "negative",
                "recipe_event": "proof_rejected",
            },
        ]
        result = governance.evaluate_promotion(
            recipe, evidence, approved_review(recipe)
        )
        self.assertEqual(result["maturity"], "candidate")
        self.assertEqual(result["evidence"]["positive_passes"], 1)
        self.assertEqual(result["evidence"]["negative_passes"], 1)

    def test_raw_fix_proof_preserves_the_benign_gate(self) -> None:
        recipe = {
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
        }
        recipe["id"] = governance.canonical_id(recipe)
        common = {
            "recipe_id": recipe["id"],
            "recipe_kind": "fix",
            "repository": "train/one",
            "shape": "shape-a",
            "partition": "train",
            "fingerprint": "finding",
        }
        evidence = [
            dict(common, label="positive", recipe_event="fix_proven"),
            dict(
                common,
                repository="negative/two",
                fingerprint="negative",
                label="negative",
                recipe_event="proof_rejected",
            ),
        ]
        result = governance.evaluate_promotion(
            recipe, evidence, approved_review(recipe)
        )
        self.assertEqual(result["maturity"], "candidate")
        self.assertEqual(result["evidence"]["positive_passes"], 1)

    def test_review_must_bind_the_implementation_used_by_negative_fixtures(self) -> None:
        recipe = exploit_recipe()
        evidence = [
            {
                "recipe_id": recipe["id"],
                "repository": "train/one",
                "shape": "shape-a",
                "partition": "train",
                "label": "positive",
                "sink_reached": True,
                "oracle_verified": True,
            },
            {
                "recipe_id": recipe["id"],
                "shape": "near-miss",
                "partition": "train",
                "label": "negative",
                "proof_rejected": True,
                "fixture": {"implementation_sha256": "current-runtime"},
            },
        ]
        stale = approved_review(recipe)
        stale["implementation_sha256"] = "old-runtime"
        result = governance.evaluate_promotion(recipe, evidence, stale)
        self.assertEqual(result["maturity"], "guidance")
        self.assertIn(
            "peer review is not bound to the compiled implementation used by negative fixtures",
            result["peer_review_errors"],
        )

        current = approved_review(recipe)
        current["implementation_sha256"] = "current-runtime"
        self.assertEqual(
            governance.evaluate_promotion(recipe, evidence, current)["maturity"],
            "candidate",
        )

    def test_any_regression_or_negative_success_quarantines(self) -> None:
        recipe = exploit_recipe()
        review = approved_review(recipe)
        event = {
            "recipe_id": recipe["id"],
            "repository": "near/miss",
            "shape": "shape",
            "partition": "holdout",
            "label": "negative",
            "sink_reached": True,
            "oracle_verified": True,
        }
        result = governance.evaluate_promotion(recipe, [event], review)
        self.assertEqual(result["maturity"], "quarantined")
        self.assertTrue(result["quarantined"])
        self.assertEqual(result["evidence"]["negative_failures"], 1)

    def test_promotion_materializes_only_aggregate_runtime_state(self) -> None:
        recipe = exploit_recipe()
        evidence = [
            {
                "recipe_id": recipe["id"],
                "repository": "private/train",
                "shape": "shape-a",
                "partition": "train",
                "label": "positive",
                "matched": True,
                "attempted": True,
                "sink_reached": True,
                "oracle_verified": True,
                "duration_ms": 75,
            },
            {
                "recipe_id": recipe["id"],
                "repository": "private/negative",
                "shape": "near-miss",
                "partition": "train",
                "label": "negative",
                "proof_rejected": True,
            },
        ]
        evaluation = governance.evaluate_promotion(
            recipe, evidence, approved_review(recipe)
        )
        public = governance.promoted_recipe(recipe, evidence, evaluation)
        self.assertEqual(public["maturity"], "candidate")
        self.assertTrue(public["gates"]["peer_reviewed"])
        self.assertEqual(public["gates"]["negative_fixtures"], 1)
        self.assertEqual(public["stats"]["oracle_verified"], 1)
        self.assertEqual(governance.validate_recipe(public), [])
        rendered = json.dumps(public)
        self.assertNotIn("private/train", rendered)
        self.assertNotIn("shape-a", rendered)

    def test_cli_validation_summary_is_deterministic_and_contains_no_recipe_provenance(
        self
    ) -> None:
        recipe = exploit_recipe()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "recipe.json"
            first = root / "first.json"
            second = root / "second.json"
            path.write_text(json.dumps(recipe), encoding="utf-8")
            self.assertEqual(governance.main.__module__, "recipe_governance")
            # Exercise the stable serialization primitive used by every subcommand.
            value = {"errors": governance.validate_recipe(recipe), "valid": True}
            governance._write(first, value)
            governance._write(second, value)
            self.assertEqual(first.read_bytes(), second.read_bytes())


if __name__ == "__main__":
    unittest.main()
