from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import github  # noqa: E402


def answer(data: dict) -> tuple[int, dict]:
    return 200, {"data": data}


class OwnerContactsTests(unittest.TestCase):
    def pool(self) -> github.TokenPool:
        return github.TokenPool(["token"])

    def test_one_graphql_call_answers_every_contact_lookup(self) -> None:
        data = {
            "repository": {
                "securityPolicyUrl": "https://github.com/owner/repo/security/policy",
                "isSecurityPolicyEnabled": True,
                "rootPolicy": None,
                "githubPolicy": {"text": "Report to security@example.org"},
                "docsPolicy": None,
            },
            "repositoryOwner": {
                "__typename": "User",
                "email": "owner@example.org",
                "socialAccounts": {
                    "nodes": [
                        {"provider": "LINKEDIN", "url": "https://www.linkedin.com/in/owner"},
                        {"provider": "TWITTER", "url": "https://twitter.com/owner"},
                    ]
                },
                "profile": {"url": "https://github.com/owner/owner", "readme": {"text": "hi"}},
            },
        }
        pool = self.pool()
        with mock.patch.object(github.Session, "post", return_value=answer(data)) as post:
            contacts = pool.owner_contacts("owner/repo")
        post.assert_called_once()
        body = post.call_args.args[1]
        self.assertEqual(body["variables"], {"owner": "owner", "name": "repo"})
        self.assertEqual(
            contacts["policy"],
            (
                "https://github.com/owner/repo/security/policy",
                "Report to security@example.org",
                True,
            ),
        )
        self.assertEqual(contacts["email"], ("owner@example.org", True))
        self.assertEqual(len(contacts["socials"][0]), 1)
        self.assertEqual(contacts["socials"][0][0][0], "linkedin")
        self.assertEqual(contacts["profile"][1:], ("hi", True))

    def test_a_policy_outside_the_owner_is_ignored_and_errors_fall_back(self) -> None:
        data = {
            "repository": {
                "securityPolicyUrl": "https://github.com/someone-else/repo/security/policy",
                "isSecurityPolicyEnabled": True,
                "rootPolicy": {"text": "x"},
            },
            "repositoryOwner": {"__typename": "Organization", "email": None},
        }
        pool = self.pool()
        with mock.patch.object(github.Session, "post", return_value=answer(data)):
            contacts = pool.owner_contacts("owner/repo")
        self.assertEqual(contacts["policy"], (None, None, True))
        self.assertEqual(contacts["email"], (None, True))
        with mock.patch.object(
            github.Session, "post", return_value=(200, {"errors": [{"message": "x"}]})
        ):
            self.assertIsNone(pool.owner_contacts("owner/repo"))
        with mock.patch.object(github.Session, "post", return_value=(502, None)):
            self.assertIsNone(pool.owner_contacts("owner/repo"))

    def test_a_spent_budget_defers_instead_of_waiting(self) -> None:
        pool = self.pool()
        session = pool.sessions[0]
        session.graphql.remaining = 0
        session.graphql.reset = time.time() + github.CONTACT_DEFER_S + 600
        with mock.patch.object(github.Session, "post") as post:
            self.assertIsNone(pool.owner_contacts("owner/repo"))
        post.assert_not_called()
        self.assertFalse(pool.graphql_available())


if __name__ == "__main__":
    unittest.main()
