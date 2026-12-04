from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "review_recipe", ROOT / "scripts/evolution/review-recipe.py"
)
assert SPEC is not None and SPEC.loader is not None
review_recipe = importlib.util.module_from_spec(SPEC)
sys.modules["review_recipe"] = review_recipe
SPEC.loader.exec_module(review_recipe)


class ReviewRecipeTests(unittest.TestCase):
    def test_approval_is_exact_conjunction_of_governance_checks(self) -> None:
        approved = {
            "schema_version": 1,
            "approved": True,
            "checks": {
                "privacy": True,
                "abstraction": True,
                "applicability": True,
                "proof_gates": True,
            },
            "dissent": [],
        }
        review_recipe.validate_value(approved)
        inconsistent = dict(approved, approved=False)
        with self.assertRaisesRegex(ValueError, "conjunction"):
            review_recipe.validate_value(inconsistent)

    def test_reviewer_command_is_tool_free_non_persistent_and_restricted(self) -> None:
        command = review_recipe.claude_command("claude", "claude-opus-5-5", "medium")
        self.assertIn("--no-session-persistence", command)
        self.assertIn("--restricted", command)
        self.assertEqual(command[command.index("--tools") + 1], "")
        self.assertEqual(command[command.index("--allowedTools") + 1], "")

    def test_review_artifact_contains_compiled_runtime_and_no_validation_errors(self) -> None:
        recipe = review_recipe.read_json(
            ROOT / "corpus/fix-recipes/recipes/xss/80522f4d7c673af6.json"
        )
        artifact = review_recipe.review_artifact(recipe, [])
        self.assertEqual(artifact["validation_errors"], [])
        self.assertIn("EscapeHtmlTextExpression", artifact["compiled_runtime"]["content"])
        self.assertEqual(len(artifact["compiled_runtime"]["sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
