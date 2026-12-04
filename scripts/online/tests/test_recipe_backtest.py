import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "recipe_backtest", ROOT / "scripts/evolution/run-recipe-backtest.py"
)
assert SPEC and SPEC.loader
backtest = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(backtest)


class RecipeBacktestTests(unittest.TestCase):
    def test_backtests_enable_only_the_clean_checkout_image_cache(self) -> None:
        environment = backtest.environment_for("both")

        self.assertEqual(environment["JSS_VERIFY_IMAGE_CACHE"], "1")
        self.assertEqual(environment["JSSPECTOR_BACKTEST_DETERMINISTIC"], "1")

    def test_every_configuration_is_scheduled_once(self) -> None:
        order = backtest.configuration_order("fixture")
        self.assertEqual(set(order), set(backtest.CONFIGURATIONS))
        self.assertEqual(order, backtest.configuration_order("fixture"))

    def test_configuration_environment_isolates_recipe_types_and_ai(self) -> None:
        environment = backtest.environment_for("exploit")
        self.assertEqual(environment["JSSPECTOR_BACKTEST_DETERMINISTIC"], "1")
        self.assertEqual(
            environment["JSSPECTOR_EVALUATE_GUIDANCE_RECIPES"], "1"
        )
        self.assertNotIn("JSSPECTOR_DISABLE_EXPLOIT_RECIPES", environment)
        self.assertEqual(environment["JSSPECTOR_DISABLE_FIX_RECIPES"], "1")
        self.assertEqual(environment["JSSPECTOR_DISABLE_DETECTION_RECIPES"], "1")
        self.assertIn(str(Path.home() / ".local/bin"), environment["PATH"].split(os.pathsep))
        self.assertIn(str(Path.home() / ".cargo/bin"), environment["PATH"].split(os.pathsep))

    @unittest.skipUnless(os.name == "posix", "mode assertions require POSIX")
    def test_isolated_environment_cannot_use_private_exact_replays(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "stores"
            environment = backtest.isolated_environment("both", root)
            self.assertEqual(
                environment["JSSPECTOR_FIX_RECIPES"], str((root / "fix").resolve())
            )
            self.assertEqual(
                environment["JSSPECTOR_EXPLOIT_RECIPES"],
                str((root / "exploit").resolve()),
            )
            self.assertEqual((root / "fix").stat().st_mode & 0o777, 0o700)

    def test_summary_keeps_only_comparable_metrics(self) -> None:
        summary = backtest.summarize(
            {
                "total": 2,
                "elapsed_ms": 30,
                "configuration": {
                    "scanner": {"version": "jsspector 1.0.0", "sha256": "abc"}
                },
                "metrics": {
                    "detected": 2,
                    "exploit_proven": 1,
                    "deterministic_exploits": 1,
                    "native_exploits": 1,
                    "recipe_exploits": 1,
                    "fix_proven": 1,
                    "recipe_fixes": 1,
                    "detection_rate": 1.0,
                    "exploit_rate": 0.5,
                    "fix_rate": 1.0,
                    "private": "ignored",
                },
            }
        )
        self.assertEqual(summary["fix_proven"], 1)
        self.assertEqual(summary["recipe_fixes"], 1)
        self.assertEqual(summary["scanner"]["version"], "jsspector 1.0.0")
        self.assertNotIn("private", summary)

    def test_comparison_matrix_reports_released_and_recipe_lift(self) -> None:
        results = {
            "released-baseline": {
                "metrics": {
                    "scanner": {"version": "jsspector 1.0.0"},
                    "detected": 2,
                    "exploit_proven": 2,
                    "fix_proven": 0,
                    "elapsed_ms": 100,
                }
            },
            "no-recipes": {
                "metrics": {
                    "scanner": {"version": "jsspector 1.1.0"},
                    "detected": 2,
                    "exploit_proven": 2,
                    "fix_proven": 0,
                    "elapsed_ms": 90,
                }
            },
            "both": {
                "metrics": {
                    "scanner": {"version": "jsspector 1.1.0"},
                    "detected": 2,
                    "exploit_proven": 2,
                    "fix_proven": 2,
                    "recipe_fixes": 2,
                    "elapsed_ms": 80,
                }
            },
        }
        matrix = backtest.comparison_matrix(results)
        self.assertEqual(
            matrix["released-to-current-recipes"]["deltas"]["fix_proven"], 2
        )
        self.assertEqual(
            matrix["current-recipe-lift"]["deltas"]["recipe_fixes"], 2
        )
        self.assertEqual(
            matrix["released-to-current-native"]["deltas"]["elapsed_ms"], -10
        )

    def test_runtime_recipe_events_become_private_governance_evidence(self) -> None:
        report = {
            "results": [
                {
                    "finding_id": "finding",
                    "fingerprint": "fingerprint",
                    "elapsed_ms": 42,
                    "recipe_events": [
                        {
                            "recipe_kind": "fix",
                            "recipe_id": "recipe",
                            "recipe_event": "fix_proven",
                            "outcome": "proven",
                        }
                    ],
                }
            ]
        }
        cases = {
            "finding": {
                "finding_id": "finding",
                "repository": "owner/repo",
                "revision": "a" * 40,
                "class": "nosql-injection",
                "expected_outcome": "verified",
                "partition": "holdout",
            }
        }
        events = backtest.recipe_evidence(report, cases, "fix")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["recipe_id"], "recipe")
        self.assertEqual(events[0]["label"], "positive")
        self.assertEqual(events[0]["partition"], "holdout")
        self.assertEqual(events[0]["repository"], "owner/repo")

    def test_runtime_report_hydrates_anonymous_recipe_shape(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            dynamic = Path(temporary) / "dynamic.json"
            dynamic.write_text(
                json.dumps(
                    {
                        "findings": [
                            {
                                "fingerprint": "fingerprint",
                                "source": {"kind": "http"},
                                "sink": {"api": "fs.readFile"},
                                "trace": [{"note": "passed to helper"}],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            report = {
                "results": [
                    {
                        "finding_id": "finding",
                        "fingerprint": "fingerprint",
                        "dynamic_report": str(dynamic),
                        "recipe_events": [
                            {
                                "recipe_kind": "fix",
                                "recipe_id": "recipe",
                                "recipe_event": "fix_proven",
                            }
                        ],
                    }
                ]
            }
            cases = {
                "finding": {
                    "finding_id": "finding",
                    "repository": "owner/repo",
                    "revision": "a" * 40,
                    "class": "path-traversal",
                    "expected_outcome": "verified",
                }
            }

            events = backtest.recipe_evidence(report, cases, "both")

            self.assertEqual(
                events[0]["shape"], "path-traversal:http:fs.readFile:traced"
            )

    def test_acceptance_separates_safety_from_observed_lift(self) -> None:
        results = {
            "no-recipes": {
                "metrics": {
                    "total": 2,
                    "detected": 2,
                    "deterministic_exploits": 1,
                    "fix_proven": 0,
                }
            },
            "detection": {
                "metrics": {
                    "total": 2,
                    "detected": 2,
                    "deterministic_exploits": 2,
                    "fix_proven": 1,
                    "false_positive_publications": 0,
                    "incorrect_published_fixes": 0,
                    "benign_control_regressions": 0,
                }
            },
        }
        accepted = backtest.acceptance(results)
        self.assertTrue(accepted["passed_safety_and_recall"])
        self.assertTrue(accepted["yield_lift_observed"])
        self.assertEqual(accepted["comparison"], "detection")

    def test_partial_fix_matrix_passes_safety_without_claiming_lift(self) -> None:
        result = backtest.acceptance(
            {
                "no-recipes": {
                    "metrics": {
                        "total": 12,
                        "detected": 12,
                        "deterministic_exploits": 4,
                        "fix_proven": 0,
                    }
                },
                "fix": {
                    "metrics": {
                        "total": 12,
                        "detected": 12,
                        "deterministic_exploits": 4,
                        "fix_proven": 0,
                        "false_positive_publications": 0,
                        "incorrect_published_fixes": 0,
                        "benign_control_regressions": 0,
                    }
                },
            }
        )
        self.assertTrue(result["passed_safety_and_recall"])
        self.assertFalse(result["yield_lift_observed"])
        self.assertEqual(result["comparison"], "fix")
        self.assertIn("fix:no-deterministic-yield-lift-observed", result["reasons"])
        self.assertNotIn("matrix-incomplete", result["reasons"])

    def test_partial_exploit_matrix_ignores_unrelated_fix_lift(self) -> None:
        result = backtest.acceptance(
            {
                "no-recipes": {
                    "metrics": {
                        "total": 2,
                        "detected": 2,
                        "deterministic_exploits": 1,
                        "fix_proven": 0,
                    }
                },
                "exploit": {
                    "metrics": {
                        "total": 2,
                        "detected": 2,
                        "deterministic_exploits": 1,
                        "fix_proven": 1,
                    }
                },
            }
        )
        self.assertTrue(result["passed_safety_and_recall"])
        self.assertFalse(result["yield_lift_observed"])
        self.assertEqual(result["comparison"], "exploit")

    def test_a_matrix_where_every_case_failed_is_not_accepted(self) -> None:
        metrics = {
            "total": 2,
            "detected": 0,
            "deterministic_exploits": 0,
            "fix_proven": 0,
            "operational_failure_rate": 1.0,
        }
        result = backtest.acceptance(
            {
                "no-recipes": {"metrics": metrics},
                "detection": {"metrics": metrics},
            }
        )
        self.assertFalse(result["passed_safety_and_recall"])
        self.assertIn(
            "no-recipes:all-cases-failed-operationally", result["reasons"]
        )

    def test_empty_reports_cannot_pass_safety(self) -> None:
        result = backtest.acceptance(
            {
                "no-recipes": {"metrics": {"total": 0, "detected": 0}},
                "fix": {"metrics": {"total": 0, "detected": 0}},
            }
        )
        self.assertFalse(result["passed_safety_and_recall"])
        self.assertFalse(result["yield_lift_observed"])
        self.assertIn("no-recipes:no-cases", result["reasons"])
        self.assertIn("fix:no-cases", result["reasons"])

    def test_incomplete_matrix_never_claims_observed_lift(self) -> None:
        result = backtest.acceptance({"both": {"metrics": {"fix_proven": 1}}})
        self.assertFalse(result["passed_safety_and_recall"])
        self.assertFalse(result["yield_lift_observed"])
        self.assertIn("matrix-incomplete", result["reasons"])

    def test_limited_backtest_is_class_balanced_and_reproducible(self) -> None:
        bench = {
            "cases": [
                {
                    "finding_id": f"a-{index}",
                    "repository": f"owner/a-{index}",
                    "class": "ssrf",
                    "expected_exploitability": "exploitable",
                }
                for index in range(4)
            ]
            + [
                {
                    "finding_id": "b-1",
                    "repository": "owner/b",
                    "class": "path-traversal",
                    "expected_exploitability": "exploitable",
                },
                {
                    "finding_id": "ignored",
                    "repository": "owner/c",
                    "class": "ssrf",
                    "expected_exploitability": "not-exploitable",
                },
            ]
        }
        first = backtest.balanced_cases(bench, 2, "fixed")
        second = backtest.balanced_cases(bench, 2, "fixed")
        self.assertEqual(first, second)
        self.assertEqual({case["class"] for case in first}, {"ssrf", "path-traversal"})

    def test_balanced_backtest_can_select_only_repository_holdouts(self) -> None:
        bench = {
            "cases": [
                {
                    "finding_id": "train",
                    "repository": "owner/train",
                    "class": "ssrf",
                    "expected_exploitability": "exploitable",
                    "partition": "train",
                },
                {
                    "finding_id": "holdout",
                    "repository": "owner/holdout",
                    "class": "ssrf",
                    "expected_exploitability": "exploitable",
                    "partition": "holdout",
                },
            ]
        }
        selected = backtest.balanced_cases(bench, 10, "fixed", "holdout")
        self.assertEqual([case["finding_id"] for case in selected], ["holdout"])

    def test_limited_backtest_keeps_reviewed_negative_fixtures(self) -> None:
        bench = {
            "cases": [
                {
                    "finding_id": "positive",
                    "repository": "owner/positive",
                    "class": "ssrf",
                    "expected_exploitability": "exploitable",
                    "expected_outcome": "verified",
                },
                {
                    "finding_id": "negative",
                    "repository": "owner/negative",
                    "class": "ssrf",
                    "expected_exploitability": "not-exploitable",
                    "expected_outcome": "false_positive",
                    "label": "negative",
                },
            ]
        }
        selected = backtest.balanced_cases(bench, 1, "fixed")
        self.assertEqual(
            {case["finding_id"] for case in selected}, {"positive", "negative"}
        )

    def test_negative_fixture_regression_fails_safety(self) -> None:
        result = backtest.acceptance(
            {
                "no-recipes": {
                    "metrics": {
                        "total": 2,
                        "detected": 1,
                        "deterministic_exploits": 1,
                        "fix_proven": 0,
                    }
                },
                "exploit": {
                    "metrics": {
                        "total": 2,
                        "detected": 1,
                        "deterministic_exploits": 2,
                        "fix_proven": 0,
                        "negative_fixture_failures": 1,
                    }
                },
            }
        )
        self.assertFalse(result["passed_safety_and_recall"])
        self.assertIn("exploit:negative-fixture-regression", result["reasons"])

    def test_per_finding_coverage_prevents_aggregate_regressions_from_hiding(self) -> None:
        cases = {
            "lost": {
                "finding_id": "lost",
                "repository": "owner/lost",
                "revision": "a" * 40,
                "class": "ssrf",
                "expected_outcome": "verified",
            },
            "gained": {
                "finding_id": "gained",
                "repository": "owner/gained",
                "revision": "b" * 40,
                "class": "ssrf",
                "expected_outcome": "verified",
            },
        }
        coverage = backtest.historical_coverage(
            cases,
            {
                "no-recipes": {
                    "results": [
                        {
                            "finding_id": "lost",
                            "detected": True,
                            "exploit_proven": True,
                            "fix_proven": False,
                        },
                        {
                            "finding_id": "gained",
                            "detected": True,
                            "exploit_proven": False,
                            "fix_proven": False,
                        },
                    ]
                },
                "detection": {
                    "results": [
                        {
                            "finding_id": "lost",
                            "detected": True,
                            "exploit_proven": False,
                            "fix_proven": False,
                        },
                        {
                            "finding_id": "gained",
                            "detected": True,
                            "exploit_proven": True,
                            "fix_proven": False,
                        },
                    ]
                },
            },
        )
        # Aggregate exploit yield is unchanged, but one historical proof disappeared.
        result = backtest.acceptance(
            {
                "no-recipes": {
                    "metrics": {
                        "total": 2,
                        "detected": 2,
                        "deterministic_exploits": 1,
                        "fix_proven": 0,
                    }
                },
                "detection": {
                    "metrics": {
                        "total": 2,
                        "detected": 2,
                        "deterministic_exploits": 1,
                        "fix_proven": 0,
                    }
                },
            },
            coverage,
        )
        self.assertFalse(result["passed_safety_and_recall"])
        self.assertIn(
            "detection:case-exploit-regression:lost", result["reasons"]
        )

    def test_historical_coverage_reports_each_capability_per_configuration(self) -> None:
        coverage = backtest.historical_coverage(
            {
                "finding": {
                    "finding_id": "finding",
                    "repository": "owner/repo",
                    "revision": "c" * 40,
                    "class": "path-traversal",
                    "expected_outcome": "verified",
                    "partition": "holdout",
                }
            },
            {
                "no-recipes": {
                    "results": [
                        {
                            "finding_id": "finding",
                            "status": "verified",
                            "detected": True,
                            "exploit_proven": True,
                            "fix_attempted": True,
                            "fix_proven": False,
                        }
                    ]
                }
            },
        )
        row = coverage["cases"][0]
        self.assertEqual(row["repository"], "owner/repo")
        self.assertEqual(row["partition"], "holdout")
        self.assertTrue(row["configurations"]["no-recipes"]["exploit_proven"])
        self.assertFalse(row["configurations"]["no-recipes"]["fix_proven"])
        self.assertEqual(
            backtest.coverage_counts(coverage)["no-recipes"]["exploited"], 1
        )

    def test_released_scanner_capability_is_a_per_finding_non_regression_gate(self) -> None:
        case = {
            "finding": {
                "finding_id": "finding",
                "repository": "owner/repo",
                "revision": "d" * 40,
                "class": "nosql-injection",
                "expected_outcome": "verified",
            }
        }
        coverage = backtest.historical_coverage(
            case,
            {
                "released-baseline": {
                    "results": [
                        {
                            "finding_id": "finding",
                            "detected": True,
                            "exploit_proven": True,
                            "fix_proven": True,
                        }
                    ]
                },
                "no-recipes": {
                    "results": [
                        {
                            "finding_id": "finding",
                            "detected": True,
                            "exploit_proven": True,
                            "fix_proven": False,
                        }
                    ]
                },
                "detection": {
                    "results": [
                        {
                            "finding_id": "finding",
                            "detected": True,
                            "exploit_proven": True,
                            "fix_proven": False,
                        }
                    ]
                },
            },
        )
        metrics = {
            "total": 1,
            "detected": 1,
            "deterministic_exploits": 1,
            "fix_proven": 0,
        }
        result = backtest.acceptance(
            {
                "released-baseline": {"metrics": {**metrics, "fix_proven": 1}},
                "no-recipes": {"metrics": metrics},
                "detection": {"metrics": metrics},
            },
            coverage,
        )
        self.assertFalse(result["passed_safety_and_recall"])
        self.assertIn(
            "detection:released-case-fix-regression:finding", result["reasons"]
        )

    @unittest.skipUnless(os.name == "posix", "mode assertions require POSIX")
    def test_results_are_private(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "private" / "result.json"
            backtest.private_json(path, {"ok": True})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)


if __name__ == "__main__":
    unittest.main()
