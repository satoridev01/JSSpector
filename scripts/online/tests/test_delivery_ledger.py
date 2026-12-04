"""Tests for the private customer-delivery ledger."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "build_delivery_ledger",
    ROOT / "scripts/evolution/build-delivery-ledger.py",
)
assert SPEC is not None and SPEC.loader is not None
ledger = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ledger)


def issue(issue_id: str, title: str, fix: bool = False) -> dict:
    snapshot = {
        "revision": "a" * 40,
        "ruleId": "ssrf",
        "filePath": "server.js",
        "title": title,
        "severity": "high",
        "verification": {"outcome": "verified"},
    }
    if fix:
        snapshot["fix"] = {"outcome": "proven", "diff": "safe"}
    return {
        "id": issue_id,
        "execution_id": "report",
        "repository": "Owner/Repo",
        "title": title,
        "status": "TP",
        "exploitability": "EXPLOITABLE",
        "identity": {"check_id": "ssrf", "path": "server.js"},
        "snapshot": snapshot,
    }


class DeliveryLedgerTests(unittest.TestCase):
    def test_attached_local_and_pending_are_distinct(self) -> None:
        local_title = "local proof"
        proof = {
            "repository": "owner/repo",
            "revision": "a" * 40,
            "class": "ssrf",
            "file": "server.js",
            "title": local_title,
            "fingerprint": "fingerprint",
            "fix_strategy": "deterministic-recipe:recipe",
        }
        value = ledger.build_ledger(
            {
                "items": [
                    issue("attached", "attached", fix=True),
                    issue("local", local_title),
                    issue("pending", "pending"),
                ]
            },
            [proof],
        )
        states = {entry["issue_id"]: entry for entry in value["issues"]}
        self.assertEqual(states["attached"]["delivery_state"], "customer-ready")
        self.assertEqual(
            states["local"]["delivery_state"],
            "ready-for-peer-review-and-import",
        )
        self.assertEqual(states["pending"]["delivery_state"], "pending-fix")
        self.assertEqual(value["summary"]["attached_fix_proven"], 1)
        self.assertEqual(value["summary"]["local_fix_proven"], 1)

    def test_proof_from_another_revision_does_not_make_issue_ready(self) -> None:
        proof = {
            "repository": "owner/repo",
            "revision": "b" * 40,
            "class": "ssrf",
            "file": "server.js",
            "title": "same",
        }
        value = ledger.build_ledger({"items": [issue("issue", "same")]}, [proof])
        self.assertEqual(value["issues"][0]["delivery_state"], "pending-fix")

    def test_repository_urls_are_normalized_without_weakening_other_keys(self) -> None:
        proof = {
            "repository": "https://github.com/Owner/Repo.git",
            "revision": "a" * 40,
            "class": "ssrf",
            "file": "server.js",
            "title": "same",
        }
        value = ledger.build_ledger({"items": [issue("issue", "same")]}, [proof])
        self.assertEqual(
            value["issues"][0]["delivery_state"],
            "ready-for-peer-review-and-import",
        )


if __name__ == "__main__":
    unittest.main()
