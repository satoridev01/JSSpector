from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "apply_recipe_governance",
    ROOT / "scripts/evolution/apply-recipe-governance.py",
)
assert SPEC is not None and SPEC.loader is not None
apply_module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(apply_module)
governance = apply_module.governance


def recipe() -> dict:
    value = {
        "schema_version": 2,
        "kind": "exploit",
        "applicability": {
            "class": "ssrf",
            "source_kind": "http",
            "sink_family": "http-request",
            "flow_shape": "direct",
            "framework_traits": [],
            "runtime_traits": [],
        },
        "operators": [{"route": "use-native-route"}],
        "payload_family": "ssrf-marker",
        "oracle_family": "ssrf-direct",
        "controls": ["planned-sink-marker", "non-matching-callback-control"],
        "maturity": "guidance",
        "gates": {},
        "stats": {},
    }
    value["id"] = governance.canonical_id(value)
    return value


def review(value: dict) -> dict:
    return {
        "schema_version": 1,
        "policy": "jsspector-recipe-governance",
        "approved": True,
        "recipe_sha256": governance.canonical_sha256(value),
        "reviewer": {
            "model": "claude-opus-5-5",
            "reasoning_effort": "medium",
            "duration_ms": 1,
        },
        "checks": {
            "privacy": True,
            "abstraction": True,
            "applicability": True,
            "proof_gates": True,
        },
    }


class ApplyRecipeGovernanceTests(unittest.TestCase):
    def fixture(self, root: Path, value: dict, events: list[dict]) -> tuple[Path, Path, Path]:
        recipe_path = root / "corpus/exploit-recipes/recipes/ssrf" / f"{value['id']}.json"
        recipe_path.parent.mkdir(parents=True)
        recipe_path.write_text(json.dumps(value), encoding="utf-8")
        evidence = root / "private/evidence.json"
        evidence.parent.mkdir(parents=True)
        evidence.write_text(json.dumps({"events": events}), encoding="utf-8")
        reviews = root / "private/reviews"
        reviews.mkdir()
        return recipe_path, evidence, reviews

    def test_sha_bound_train_and_negative_evidence_promotes_candidate(self) -> None:
        value = recipe()
        events = [
            {
                "recipe_id": value["id"],
                "repository": "private/train",
                "shape": "shape-a",
                "partition": "train",
                "label": "positive",
                "fingerprint": "positive",
                "sink_reached": True,
                "oracle_verified": True,
            },
            {
                "recipe_id": value["id"],
                "repository": "private/near-miss",
                "shape": "shape-negative",
                "partition": "train",
                "label": "negative",
                "fingerprint": "negative",
                "matched": True,
                "proof_rejected": True,
            },
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path, evidence, reviews = self.fixture(root, value, events)
            (reviews / f"{value['id']}.json").write_text(
                json.dumps(review(value)), encoding="utf-8"
            )
            result = apply_module.apply_governance(
                root=root, evidence_path=evidence, reviews=reviews, apply=True
            )
            public = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(result["changed_count"], 1)
            self.assertEqual(public["maturity"], "candidate")
            self.assertTrue(public["gates"]["peer_reviewed"])
            self.assertEqual(public["gates"]["negative_fixtures"], 1)
            self.assertNotIn("private/train", json.dumps(public))

    def test_quarantine_only_never_persists_an_eligible_promotion(self) -> None:
        value = recipe()
        events = [
            {
                "recipe_id": value["id"],
                "repository": "private/train",
                "shape": "shape-a",
                "partition": "train",
                "label": "positive",
                "fingerprint": "positive",
                "sink_reached": True,
                "oracle_verified": True,
            },
            {
                "recipe_id": value["id"],
                "repository": "private/near-miss",
                "shape": "shape-negative",
                "partition": "train",
                "label": "negative",
                "fingerprint": "negative",
                "matched": True,
                "proof_rejected": True,
            },
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path, evidence, reviews = self.fixture(root, value, events)
            (reviews / f"{value['id']}.json").write_text(
                json.dumps(review(value)), encoding="utf-8"
            )
            result = apply_module.apply_governance(
                root=root,
                evidence_path=evidence,
                reviews=reviews,
                apply=True,
                quarantine_only=True,
            )
            public = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(result["changed_count"], 0)
            self.assertEqual(public["maturity"], "guidance")

    def test_negative_success_quarantines_without_a_new_review(self) -> None:
        value = recipe()
        events = [
            {
                "recipe_id": value["id"],
                "repository": "private/negative",
                "shape": "near-miss",
                "partition": "holdout",
                "label": "negative",
                "fingerprint": "negative",
                "sink_reached": True,
                "oracle_verified": True,
            }
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path, evidence, reviews = self.fixture(root, value, events)
            result = apply_module.apply_governance(
                root=root,
                evidence_path=evidence,
                reviews=reviews,
                apply=True,
                quarantine_only=True,
            )
            public = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(result["quarantined_count"], 1)
            self.assertEqual(public["maturity"], "quarantined")
            self.assertGreater(public["stats"]["regressions"], 0)


if __name__ == "__main__":
    unittest.main()
