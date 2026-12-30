from __future__ import annotations

import os
import socket
import sys
import tempfile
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

    def test_an_owner_without_a_profile_page_still_has_a_policy(self) -> None:
        """GitHub answers whole and adds an error for the page that is not there. Of 189 repositories that were
        passed over for having no channel, all of a sample of 30 had a policy."""
        url = "https://github.com/owner/repo/security/policy"
        data = {"repository": {"securityPolicyUrl": url, "isSecurityPolicyEnabled": True},
                "repositoryOwner": {"__typename": "User", "email": None, "profile": None}}

        def asked(*paths: list) -> dict | None:
            errors = [{"type": "NOT_FOUND", "path": path, "message": "Could not resolve"} for path in paths]
            with mock.patch.object(github.Session, "post", return_value=(200, {"data": data, "errors": errors})):
                return self.pool().owner_contacts("owner/repo")

        for optional in ("profile", "defaults"):
            self.assertEqual(asked(["repositoryOwner", optional])["policy"], (url, None, True))
        # The repository itself is not there, or something else went wrong.
        self.assertIsNone(asked(["repository"]))
        self.assertIsNone(asked(["repositoryOwner", "profile"], ["repository"]))
        with mock.patch.object(github.Session, "post", return_value=(200, {"data": data, "errors": [{"type": "RATE_LIMITED"}]})):
            self.assertIsNone(self.pool().owner_contacts("owner/repo"))

    def test_a_profile_that_does_not_speak_of_a_policy_leaves_the_question_open(self) -> None:
        pool = self.pool()
        for files, known in (({"license": None}, False), ({"security": None}, True), (None, False)):
            pool.sessions[0].call = mock.Mock(return_value=(200, {"files": files}))
            self.assertEqual(pool.security_policy("owner/repo"), (None, None, known))

    def test_a_spent_budget_defers_instead_of_waiting(self) -> None:
        pool = self.pool()
        session = pool.sessions[0]
        session.graphql.remaining = 0
        session.graphql.reset = time.time() + github.CONTACT_DEFER_S + 600
        with mock.patch.object(github.Session, "post") as post:
            self.assertIsNone(pool.owner_contacts("owner/repo"))
        post.assert_not_called()
        self.assertFalse(pool.graphql_available())


class StrangersRepositoryTests(unittest.TestCase):
    MODULES = {
        "docs/theme": "https://github.com/acme/theme.git",
        "libs/tag": "git@github.com:acme/tag.git",
        "plain": "http://10.0.0.7/x.git",
        "elsewhere": "https://git.example.org/x.git",
        "../out": "https://github.com/acme/out.git",
        "lib": "../lib.git",
    }

    def fetched(self, files: dict[str, str] | None = None, go_on: bool = True) -> list:
        """What git was asked for in a checkout with these submodules, one call for each."""
        calls: list = []

        def run(command: list[str], environment: dict[str, str], seconds: float) -> bool:
            calls.append((command, environment, seconds))
            return go_on

        with tempfile.TemporaryDirectory() as folder:
            for name, text in {
                ".gitmodules": "".join(
                    f'[submodule "{path}"]\n\tpath = {path}\n\turl = {url}\n'
                    for path, url in self.MODULES.items()
                ),
                **(files or {}),
            }.items():
                Path(folder, name).parent.mkdir(parents=True, exist_ok=True)
                Path(folder, name).write_text(text)
            github.fetch_submodules(folder, "git", run)
        return calls

    def test_the_users_tokens_and_git_settings_stay_out(self) -> None:
        user = {"GITHUB_TOKEN": "secret", "GH_TOKEN": "secret", "GIT_ASKPASS": "/ask", "PATH": "/bin"}
        with mock.patch.dict(os.environ, {**user, "https_proxy": "http://127.0.0.1:3"}, clear=True):
            environment = github.git_environment()
        self.assertNotIn("secret", str(environment))
        self.assertEqual(environment["PATH"], "/bin")
        self.assertEqual(environment["https_proxy"], "http://127.0.0.1:3")
        self.assertEqual(environment["GIT_CONFIG_GLOBAL"], os.devnull)
        self.assertNotIn("GIT_ASKPASS", environment)
        command = github.passive_git("git", "clone", "x")
        self.assertEqual(command[-2:], ["clone", "x"])
        self.assertIn("credential.helper=", command)
        self.assertIn(f"core.hooksPath={os.devnull}", command)
        self.assertIn("filter.lfs.smudge=", command)

    def test_downloads_take_the_hosts_budget_while_its_proxy_answers(self) -> None:
        with socket.create_server(("127.0.0.1", 0)) as server:
            url = f"http://127.0.0.1:{server.getsockname()[1]}"
            with mock.patch.dict(os.environ, {"SPECTOR_DOWNLOAD_PROXY": url}):
                self.assertIn(f"http.proxy={url}", github.passive_git("git", "clone", "x"))
        with mock.patch.dict(os.environ, {"SPECTOR_DOWNLOAD_PROXY": url}):
            self.assertIsNone(github.download_proxy())  # it is gone: git goes out directly
        for wrong in ("", "https://127.0.0.1:1", "http://127.0.0.1", "http://127.0.0.1:99999999"):
            with mock.patch.dict(os.environ, {"SPECTOR_DOWNLOAD_PROXY": wrong}):
                self.assertNotIn("http.proxy", str(github.passive_git("git", "clone", "x")))

    def test_each_submodule_is_fetched_on_its_own_from_a_public_service(self) -> None:
        calls = self.fetched()
        self.assertEqual([command[-1] for command, _, _ in calls], ["docs/theme", "libs/tag", "lib"])
        for command, _, _ in calls:
            self.assertEqual(
                command[command.index("submodule") : -1],
                ["submodule", "update", "--init", "--depth", "1", "--"],
            )
            self.assertIn("protocol.allow=never", command)
            self.assertIn("url.https://github.com/.insteadOf=git@github.com:", command)
            self.assertIn("credential.helper=", command)
        self.assertEqual(len(self.fetched(go_on=False)), 1)

    def test_the_submodules_that_a_build_file_names_come_first(self) -> None:
        files = {
            "server/package.json": '{"dependencies": {"tag": "file:../libs/tag"}}',
            "README.md": "see docs/theme",
            "a/b/c/d/package.json": "docs/theme",
            "Makefile": "x:\n\tmake -C mylib/x\n",
        }
        calls = self.fetched(files)
        self.assertEqual([command[-1] for command, _, _ in calls], ["libs/tag", "docs/theme", "lib"])
        self.assertGreater(calls[0][2], github.OTHER_SUBMODULE_SECONDS)
        self.assertLessEqual(max(call[2] for call in calls[1:]), github.OTHER_SUBMODULE_SECONDS)

    def test_a_repository_without_submodules_asks_for_none(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(github.submodules(folder), [])


if __name__ == "__main__":
    unittest.main()
