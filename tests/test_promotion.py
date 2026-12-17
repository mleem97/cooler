# SPDX-License-Identifier: Apache-2.0
"""Offline regression tests for safe, SHA-bound GitHub promotion."""
import copy
from pathlib import Path
import subprocess
import unittest

from scripts import promotion as p

SHA = "a" * 40
BASE = "b" * 40
REPO = "mleem97/cooler"


def pr(author="mleem97", branch="fix/docs-update", draft=False):
    return {"number": 12, "state": "open", "draft": draft, "title": "fix: docs",
            "mergeable": True, "mergeable_state": "clean",
            "base": {"ref": "main", "sha": BASE},
            "head": {"ref": branch, "sha": SHA, "repo": {"full_name": REPO}},
            "user": {"login": author}, "labels": []}


def file(path="docs/example.md", patch=None):
    return {"filename": path, "status": "modified",
            "additions": 2, "deletions": 0, "patch": patch}


def run(name, sha=SHA, conclusion="success"):
    return {"name": name, "head_sha": sha, "head_branch": "fix/docs-update",
            "event": "pull_request", "status": "completed", "conclusion": conclusion,
            "run_started_at": "2026-12-03T11:00:00Z", "id": 4,
            "run_attempt": 1, "pull_requests": [{"number": 12}]}


class FakeAPI:
    repo = REPO

    def __init__(self):
        self.item = pr()
        self.updated = copy.deepcopy(self.item)
        self.files = [file()]
        self.reviews = []
        self.branches = []
        self.closed = []
        self.calls = []
        self.workflows = [run(name) for name in sorted(p.REQUIRED_WORKFLOWS)]

    def get(self, path):
        self.calls.append(("GET", path))
        if path.startswith("/pulls/"):
            return self.updated if self.calls.count(("GET", path)) > 1 else self.item
        if path.startswith("/actions/runs?"):
            return {"workflow_runs": self.workflows}
        if path.startswith("/compare/"):
            return {"ahead_by": 1, "files": self.files}
        raise AssertionError(path)

    def pages(self, path, max_pages=5):
        self.calls.append(("LIST", path))
        if path == "/branches":
            return self.branches
        if path.startswith("/pulls?state=closed&"):
            return self.closed
        if path.startswith("/pulls?"):
            return [] if self.branches else [self.item]
        if path.endswith("/files"):
            return self.files
        if path.endswith("/reviews"):
            return self.reviews
        raise AssertionError(path)

    def put(self, path, obj):
        self.calls.append(("PUT", path, obj))
        return {"merged": True}

    def post(self, path, obj):
        self.calls.append(("POST", path, obj))
        return {"number": 17}


class PromotionTests(unittest.TestCase):
    def test_github_compare_endpoint_allows_only_valid_triple_dot_refs(self):
        class FakeResponse:
            def __enter__(self): return self
            def __exit__(self, *args): return None
            def read(self, *args): return b'{"ahead_by":1}'
        requested = []
        def opener(request, timeout=20):
            requested.append(request.full_url)
            return FakeResponse()
        api = p.GitHub(REPO, "test-token", opener=opener)
        self.assertEqual(api.get("/compare/main...fix%2Fci-update")["ahead_by"], 1)
        self.assertTrue(requested[-1].endswith("/compare/main...fix%2Fci-update"))
        for path in ("/compare/main...%2E%2E%2Fevil", "/compare/main...release%2F1",
                     "/compare/main...foo/../../secrets", "/foo/../bar",
                     "/compare/main...fix%2Fbad%0Aheader"):
            with self.subTest(path=path), self.assertRaises(p.PromotionError):
                api.get(path)

    def test_allowed_docs(self):
        self.assertTrue(p.allow_change(pr(), [file()], REPO)[0])

    def test_protected_files_never_merged(self):
        for path in (".github/workflows/ci.yml", ".forgejo/workflows/ci.yml",
                     "install.sh", "scripts/promotion.py", "cooler/setup.py",
                     "cooler/security.py", "legacy/setup.sh", "AGENTS.md"):
            with self.subTest(path=path):
                self.assertFalse(p.allow_change(pr(), [file(path)], REPO)[0])

    def test_forks_drafts_unknown_authors_rejected(self):
        self.assertFalse(p.allow_change(pr(author="someone"), [file()], REPO)[0])
        self.assertFalse(p.allow_change(pr(draft=True), [file()], REPO)[0])
        changed = pr()
        changed["head"]["repo"]["full_name"] = "someone/fork"
        self.assertFalse(p.allow_change(changed, [file()], REPO)[0])

    def test_auto_branch_filters(self):
        self.assertTrue(p.branch_candidate("docs/new-guide"))
        for name in ("main", "release/1.0", "fix/draft-work", "fix//bad", "../bad"):
            self.assertFalse(p.branch_candidate(name))

    def test_current_head_workflows_required(self):
        api = FakeAPI()
        self.assertTrue(p.checks_passed(api, api.item)[0])
        api.workflows.pop()
        self.assertFalse(p.checks_passed(api, api.item)[0])
        api.workflows = [run(name, conclusion="failure") for name in p.REQUIRED_WORKFLOWS]
        self.assertFalse(p.checks_passed(api, api.item)[0])
        api.workflows = [run(name, sha="c" * 40) for name in p.REQUIRED_WORKFLOWS]
        self.assertFalse(p.checks_passed(api, api.item)[0])

    def test_sha_rechecked_before_merge(self):
        api = FakeAPI()
        api.updated["head"]["sha"] = "d" * 40
        self.assertIn("changed before merge", p.promote_prs(api, apply=True)[0])
        self.assertFalse(any(c[0] == "PUT" for c in api.calls))

    def test_auto_merge_is_sha_bound(self):
        api = FakeAPI()
        self.assertIn("merge requested", p.promote_prs(api, apply=True)[0])
        merges = [c for c in api.calls if c[0] == "PUT"]
        self.assertEqual(len(merges), 1)
        self.assertEqual(merges[0][2]["sha"], SHA)
        self.assertEqual(merges[0][2]["merge_method"], "squash")

    def test_change_request_and_dry_run(self):
        api = FakeAPI()
        api.reviews = [{"user": {"login": "reviewer"}, "state": "CHANGES_REQUESTED"}]
        self.assertIn("changes requested", p.promote_prs(api, apply=True)[0])
        api.reviews = []
        p.promote_prs(api, apply=False)
        self.assertFalse(any(c[0] == "PUT" for c in api.calls))

    def test_branches_create_pr_not_direct_merge(self):
        api = FakeAPI()
        api.branches = [{"name": "docs/new-guide", "commit": {"sha": SHA}}]
        result = p.promote_branches(api, apply=True)
        self.assertEqual(len(result), 1)
        self.assertFalse([c for c in api.calls if c[0] == "POST"][0][2]["draft"])
        self.assertFalse(any(c[0] == "PUT" for c in api.calls))
        api = FakeAPI()
        api.branches = [{"name": "feat/change-auth", "commit": {"sha": SHA}}]
        api.files = [file("cooler/security.py")]
        p.promote_branches(api, apply=True)
        self.assertTrue([c for c in api.calls if c[0] == "POST"][0][2]["draft"])

    def test_dependabot_pinned_sha_only(self):
        patch = ("@@ -1,2 +1,2 @@\n"
                 "-      - uses: actions/checkout@" + "a" * 40 + " # v7.0.0\n"
                 "+      - uses: actions/checkout@" + "b" * 40 + " # v7.0.1")
        item = pr(author="dependabot[bot]", branch="dependabot/github_actions/actions/checkout-7.0.1")
        item["title"] = "Bump actions/checkout from 7.0.0 to 7.0.1"
        self.assertTrue(p.allow_change(item, [file(".github/workflows/ci.yml", patch)], REPO)[0])
        item["title"] = "Bump actions/checkout from 7.0.0 to 8.0.0"
        self.assertFalse(p.allow_change(item, [file(".github/workflows/ci.yml", patch)], REPO)[0])
        item["title"] = "Bump actions/checkout from 7.0.0 to 7.1.0"
        bad = patch.replace("+      - uses: actions/checkout", "+      - uses: someone/unknown")
        self.assertFalse(p.allow_change(item, [file(".github/workflows/ci.yml", bad)], REPO)[0])

    def test_branch_previously_merged_at_exact_head_is_not_reopened(self):
        api = FakeAPI()
        branch = "docs/new-guide"
        api.branches = [{"name": branch, "commit": {"sha": SHA}}]
        old = pr(branch=branch)
        old["state"] = "closed"
        old["merged_at"] = "2026-12-03T11:00:00Z"
        api.closed = [old]
        self.assertEqual(p.promote_branches(api, apply=True), [])
        self.assertFalse(any(call[0] == "POST" for call in api.calls))
        self.assertIn(("LIST", "/pulls?state=closed&base=main&head=mleem97%3Adocs%2Fnew-guide"), api.calls)

    def test_advanced_head_and_unmerged_or_fork_history_do_not_block(self):
        branch = "docs/new-guide"
        for variant in ("advanced", "unmerged", "fork", "other-base", "other-ref"):
            with self.subTest(variant=variant):
                api = FakeAPI()
                api.branches = [{"name": branch, "commit": {"sha": SHA}}]
                old = pr(branch=branch)
                old["state"] = "closed"
                old["merged_at"] = "2026-12-03T11:00:00Z"
                if variant == "advanced":
                    old["head"]["sha"] = BASE
                elif variant == "unmerged":
                    old["merged_at"] = None
                elif variant == "fork":
                    old["head"]["repo"]["full_name"] = "somebody/cooler"
                elif variant == "other-base":
                    old["base"]["ref"] = "dev"
                else:
                    old["head"]["ref"] = "docs/other"
                api.closed = [old]
                self.assertEqual(len(p.promote_branches(api, apply=True)), 1)
                self.assertTrue(any(call[0] == "POST" for call in api.calls))

    def test_bootstrap_has_valid_bash_syntax(self):
        root = Path(__file__).resolve().parents[1]
        result = subprocess.run(["bash", "-n", str(root / "scripts/bootstrap.sh")],
                                capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode())


if __name__ == "__main__":
    unittest.main()
