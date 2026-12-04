from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]


def load(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


fixtures = load(
    "record_recipe_fixture_evidence",
    "scripts/evolution/record-recipe-fixture-evidence.py",
)
assemble = load(
    "assemble_recipe_evidence",
    "scripts/evolution/assemble-recipe-evidence.py",
)


class RecipeFixtureEvidenceTests(unittest.TestCase):
    def test_registry_is_bound_to_current_canonical_recipes(self) -> None:
        for fixture in fixtures.FIXTURES:
            path = fixtures.recipe_path(ROOT, fixture.recipe)
            value = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(value["id"], fixture.recipe)
            self.assertEqual(fixtures.governance.validate_recipe(value), [])

    def test_passed_exact_test_becomes_private_negative_evidence(self) -> None:
        fixture = fixtures.FIXTURES[0]
        completed = mock.Mock(
            returncode=0,
            stdout=f"running 1 test\ntest {fixture.test} ... ok\n",
        )
        with mock.patch.object(fixtures.subprocess, "run", return_value=completed) as run:
            event = fixtures.run_fixture(ROOT, fixture)
        self.assertEqual(event["label"], "negative")
        self.assertEqual(event["outcome"], "no-match")
        self.assertTrue(event["attempted"])
        self.assertNotIn("proof_rejected", event)
        self.assertEqual(run.call_args.args[0][-3:], ["--", "--exact", "--nocapture"])

    def test_test_failure_never_emits_promotion_evidence(self) -> None:
        fixture = fixtures.FIXTURES[0]
        completed = mock.Mock(returncode=1, stdout="test failed")
        with mock.patch.object(fixtures.subprocess, "run", return_value=completed):
            with self.assertRaisesRegex(RuntimeError, "failed or did not execute"):
                fixtures.run_fixture(ROOT, fixture)

    def test_assembly_requires_explicit_partitions_and_negative_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            train = root / "train.json"
            train.write_text(
                json.dumps({"events": [{"recipe_id": "one", "label": "positive"}]}),
                encoding="utf-8",
            )
            negative = root / "negative.json"
            negative.write_text(
                json.dumps({"events": [{"recipe_id": "one", "label": "negative"}]}),
                encoding="utf-8",
            )
            result = assemble.assemble([train], [], [negative])
            self.assertEqual(result["events"][0]["partition"], "train")
            self.assertEqual(result["events"][1]["label"], "negative")


if __name__ == "__main__":
    unittest.main()
