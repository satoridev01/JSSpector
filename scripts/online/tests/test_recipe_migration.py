"""Regression coverage for privacy-preserving v1 fix-recipe migration."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "audit_v1_fix_migration",
    ROOT / "scripts/evolution/audit-v1-fix-migration.py",
)
assert SPEC is not None and SPEC.loader is not None
migration = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(migration)


class RecipeMigrationTests(unittest.TestCase):
    def test_exact_legacy_source_becomes_aggregate_semantic_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            legacy = root / "legacy"
            current = root / "current"
            legacy.mkdir()
            current.mkdir()
            (legacy / "exact.json").write_text(
                json.dumps(
                    {
                        "id": "old",
                        "class": "nosql-injection",
                        "sink": "findOne",
                        "introduces": ["sanitizeFilter"],
                        "before": "privateModel.findOne(privateRequest)",
                        "after": "privateModel.findOne(sanitizeFilter(privateRequest))",
                        "proven": 3,
                        "offered": 5,
                        "first_try": 2,
                    }
                ),
                encoding="utf-8",
            )
            (current / "guidance.json").write_text(
                json.dumps(
                    {
                        "id": "guidance-filter-sanitization",
                        "class": "nosql-injection",
                        "sink": "database-filter-sanitization",
                        "before": "",
                        "after": "",
                        "proven": 3,
                        "offered": 5,
                        "first_try": 2,
                    }
                ),
                encoding="utf-8",
            )

            result = migration.audit_migration(legacy, current)

            self.assertTrue(result["valid"])
            self.assertEqual(result["covered_recipes"], 1)
            profile = result["profiles"]["nosql/filter-sanitization"]
            self.assertEqual(profile["proven"], 3)
            rendered = json.dumps(result)
            self.assertNotIn("privateModel", rendered)
            self.assertNotIn("privateRequest", rendered)

    def test_missing_family_or_public_snippet_fails_the_audit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            legacy = root / "legacy"
            current = root / "current"
            legacy.mkdir()
            current.mkdir()
            (legacy / "old.json").write_text(
                json.dumps(
                    {
                        "class": "xss",
                        "before": "sink.innerHTML = value",
                        "after": "sink.textContent = value",
                    }
                ),
                encoding="utf-8",
            )
            (current / "unsafe.json").write_text(
                json.dumps(
                    {
                        "id": "unrelated",
                        "class": "xss",
                        "before": "source",
                        "after": "",
                    }
                ),
                encoding="utf-8",
            )

            result = migration.audit_migration(legacy, current)

            self.assertFalse(result["valid"])
            self.assertEqual(result["public_snippet_violations"], 1)
            self.assertEqual(result["missing_profiles"], ["xss/contextual-output"])


if __name__ == "__main__":
    unittest.main()
