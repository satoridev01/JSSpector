from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "evaluate_recipe_evolution",
    ROOT / "scripts/evolution/evaluate-recipe-evolution.py",
)
assert SPEC and SPEC.loader
evaluation = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evaluation)


class EvaluateRecipeEvolutionTests(unittest.TestCase):
    def summary(self, *, safety=True, lift=True, changed=1, quarantined=0):
        return {
            "acceptance": {
                "passed_safety_and_recall": safety,
                "yield_lift_observed": lift,
            },
            "governance": {
                "changed_count": changed,
                "quarantined_count": quarantined,
            },
        }

    def test_only_safe_measured_lift_can_promote(self) -> None:
        result = evaluation.decision(self.summary())
        self.assertEqual(result["outcome"], "promote")
        self.assertTrue(result["publish"])

    def test_missing_lift_holds_guidance_without_publishing(self) -> None:
        result = evaluation.decision(self.summary(lift=False))
        self.assertEqual(result["outcome"], "held")
        self.assertFalse(result["publish"])

    def test_safety_failure_cannot_publish(self) -> None:
        result = evaluation.decision(self.summary(safety=False))
        self.assertEqual(result["outcome"], "failed")
        self.assertFalse(result["publish"])

    def test_regression_publishes_only_the_quarantine_kill_switch(self) -> None:
        result = evaluation.decision(
            self.summary(safety=False, lift=False, changed=1, quarantined=1)
        )
        self.assertEqual(result["outcome"], "quarantine")
        self.assertTrue(result["publish"])

    def test_no_maturity_change_stays_held(self) -> None:
        result = evaluation.decision(self.summary(changed=0))
        self.assertEqual(result["outcome"], "held")
        self.assertFalse(result["publish"])

    def test_cli_persists_a_private_gate_decision_from_the_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            out = root / "private"
            bench = root / "bench.json"
            targets = root / "targets.json"
            reviews = root / "reviews"
            reviews.mkdir()
            bench.write_text('{"cases": []}\n', encoding="utf-8")
            targets.write_text('{}\n', encoding="utf-8")

            def completed(_command, *, root, log):
                del root, log
                summary = out / "matrix/summary.json"
                summary.parent.mkdir(parents=True)
                summary.write_text(
                    json.dumps(self.summary()) + "\n", encoding="utf-8"
                )
                return 1  # The matrix uses non-zero for held/partial work; its JSON is authoritative.

            with mock.patch.object(evaluation, "run", side_effect=completed):
                returncode = evaluation.main(
                    [
                        "--root",
                        str(root),
                        "--out",
                        str(out),
                        "--reviews",
                        str(reviews),
                        "--bench",
                        str(bench),
                        "--targets",
                        str(targets),
                    ]
                )
            self.assertEqual(returncode, 0)
            result = json.loads((out / "decision.json").read_text(encoding="utf-8"))
            self.assertEqual(result["outcome"], "promote")
            self.assertTrue(result["publish"])
            self.assertEqual((out / "decision.json").stat().st_mode & 0o777, 0o600)

    def test_cli_can_resume_with_an_existing_private_hydration_cache(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            out = root / "private"
            bench = root / "bench.json"
            targets = root / "targets.json"
            reviews = root / "reviews"
            hydration = root / "hydration"
            reviews.mkdir()
            hydration.mkdir()
            bench.write_text('{"cases": []}\n', encoding="utf-8")
            targets.write_text('{}\n', encoding="utf-8")
            commands = []

            def completed(command, *, root, log):
                del root, log
                commands.append(command)
                summary = out / "matrix/summary.json"
                summary.parent.mkdir(parents=True)
                summary.write_text(
                    json.dumps(self.summary(lift=False, changed=0)) + "\n",
                    encoding="utf-8",
                )
                return 1

            with mock.patch.object(evaluation, "run", side_effect=completed):
                returncode = evaluation.main(
                    [
                        "--root",
                        str(root),
                        "--out",
                        str(out),
                        "--reviews",
                        str(reviews),
                        "--bench",
                        str(bench),
                        "--targets",
                        str(targets),
                        "--hydration-cache",
                        str(hydration),
                        "--resume",
                    ]
                )
            self.assertEqual(returncode, 2)
            self.assertIn("--resume", commands[0])
            self.assertEqual(
                commands[0][commands[0].index("--hydration-cache") + 1],
                str(hydration.resolve()),
            )

    def test_cli_passes_the_released_scanner_into_the_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            out = root / "private"
            bench = root / "bench.json"
            targets = root / "targets.json"
            reviews = root / "reviews"
            scanner = root / "jsspector-v1"
            reviews.mkdir()
            scanner.write_bytes(b"reference")
            bench.write_text('{"cases": []}\n', encoding="utf-8")
            targets.write_text('{}\n', encoding="utf-8")
            commands = []

            def completed(command, *, root, log):
                del root, log
                commands.append(command)
                summary = out / "matrix/summary.json"
                summary.parent.mkdir(parents=True)
                summary.write_text(
                    json.dumps(self.summary(lift=False, changed=0)) + "\n",
                    encoding="utf-8",
                )
                return 1

            with mock.patch.object(evaluation, "run", side_effect=completed):
                evaluation.main(
                    [
                        "--root",
                        str(root),
                        "--out",
                        str(out),
                        "--reviews",
                        str(reviews),
                        "--bench",
                        str(bench),
                        "--targets",
                        str(targets),
                        "--released-scanner",
                        str(scanner),
                    ]
                )
            self.assertEqual(
                commands[0][commands[0].index("--released-scanner") + 1],
                str(scanner.resolve()),
            )


if __name__ == "__main__":
    unittest.main()
