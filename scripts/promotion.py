#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Conservative GitHub branch -> PR -> main promotion from a trusted checkout.

Never check out or execute PR code in a privileged workflow. Changes must be
from the repository owner's branches (or genuine Dependabot metadata), pass
current-head GitHub Actions, and avoid security-critical paths.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$")
VERSION_BUMP = re.compile(r"\bfrom\s+v?(\d+)\.(\d+)\.(\d+)\s+to\s+v?(\d+)\.(\d+)\.(\d+)\b", re.IGNORECASE)
PINNED_USE = re.compile(r"^\s*(?:-\s*)?uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([a-fA-F0-9]{40})(?:\s*#.*)?\s*$")
ALLOWED_PREFIXES = ("feat/", "fix/", "chore/", "docs/", "test/", "refactor/", "perf/", "ci/")
BLOCK_LABELS = frozenset({"do-not-merge", "manual-review", "security-review", "needs-review", "hold", "wip", "dependencies-major", "breaking-change"})
REQUIRED_WORKFLOWS = frozenset({"Cooler CI", "Static security and supply-chain checks"})
HIGH_RISK = (
    ".github/**", ".forgejo/**", ".pre-commit-config.yaml", ".gitmodules",
    "AGENTS.md", "SECURITY.md", "LICENSE", "NOTICE", "install.sh", "uninstall.sh",
    "legacy/**", "deploy/**", "systemd/**", "scripts/**",
    "cooler/actionsrunner.py", "cooler/autoscale.py", "cooler/backup.py", "cooler/cli.py",
    "cooler/completions.py", "cooler/coolify_cli.py", "cooler/forgejo_runners.py",
    "cooler/manager.py", "cooler/provision.py", "cooler/runners.py",
    "cooler/runtime.py", "cooler/security.py", "cooler/services.py",
    "cooler/sharing.py", "cooler/sharing_cli.py", "cooler/updater.py",
    "cooler/setup.py",
)
MAX_BODY_BYTES = 2_000_000


class PromotionError(RuntimeError):
    """The GitHub API or a safety invariant prevented a promotion."""


class GitHub:
    def __init__(self, repo: str, token: str, *, opener=None):
        if not REPO_RE.fullmatch(repo) or ".." in repo:
            raise PromotionError("Invalid repository identifier")
        self.repo = repo
        self.token = token
        self.opener = opener or urllib.request.urlopen
        self.base = f"https://api.github.com/repos/{repo}"

    def request(self, method: str, path: str, payload: dict | None = None):
        if not path.startswith("/") or "//" in path or "\n" in path:
            raise PromotionError("Unexpected GitHub API path")
        if ".." in path:
            # GitHub's compare API requires three literal dots between refs.
            # Only permit the exact main...<validated-branch> form.
            prefix = "/compare/main..."
            if not path.startswith(prefix) or not branch_candidate(
                urllib.parse.unquote(path[len(prefix):])
            ):
                raise PromotionError("Unexpected GitHub API path")
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "cooler-promotion/1", "X-GitHub-Api-Version": "2022-11-28"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with self.opener(request, timeout=20) as response:
                raw = response.read(MAX_BODY_BYTES + 1)
                if len(raw) > MAX_BODY_BYTES:
                    raise PromotionError("GitHub response exceeds size limit")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as error:
            raise PromotionError(f"GitHub HTTP {error.code} on {method} {path.split('?')[0]}") from error
        except (urllib.error.URLError, TimeoutError, ValueError) as error:
            raise PromotionError(f"GitHub API unavailable or invalid response for {method} {path.split('?')[0]}") from error

    def get(self, path: str):
        return self.request("GET", path)

    def post(self, path: str, data: dict):
        return self.request("POST", path, data)

    def put(self, path: str, data: dict):
        return self.request("PUT", path, data)

    def pages(self, path: str, *, max_pages: int = 5) -> list:
        output = []
        sep = "&" if "?" in path else "?"
        for page in range(1, max_pages + 1):
            values = self.get(f"{path}{sep}per_page=100&page={page}")
            if not isinstance(values, list):
                raise PromotionError("Expected paginated list from GitHub")
            output.extend(values)
            if len(values) < 100:
                return output
        raise PromotionError("Pagination limit exceeded: aborting rather than ignoring resources")


def branch_candidate(name: str) -> bool:
    return bool(BRANCH_RE.fullmatch(name) and ".." not in name
                and all(part not in ("", ".", "..") for part in name.split("/"))
                and name.startswith(ALLOWED_PREFIXES)
                and not any(word in name.lower() for word in ("/wip", "draft", "/hold", "-wip")))


def is_protected_path(path: str) -> bool:
    return any(fnmatch.fnmatchcase(path, pattern) for pattern in HIGH_RISK)


def files_info(api: GitHub, number: int) -> list[dict]:
    return api.pages(f"/pulls/{number}/files", max_pages=3)


def semver_bump(title: str) -> str | None:
    match = VERSION_BUMP.search(title)
    if not match:
        return None
    old = tuple(int(value) for value in match.groups()[:3])
    new = tuple(int(value) for value in match.groups()[3:])
    if new <= old or new[0] != old[0]:
        return None
    return "patch" if new[1] == old[1] else "minor"


def safe_dependabot_diff(files: list[dict]) -> bool:
    """Only same-action pinned SHA rotations in GitHub Actions workflows."""
    if not files or len(files) > 8:
        return False
    for entry in files:
        path, patch = entry.get("filename", ""), entry.get("patch")
        if not (path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml"))
                and entry.get("status") == "modified" and isinstance(patch, str)):
            return False
        before, after = [], []
        for line in patch.splitlines():
            if line.startswith(("+++", "---", "@@")) or not line.startswith(("+", "-")):
                continue
            match = PINNED_USE.fullmatch(line[1:])
            if not match:
                return False
            (after if line[0] == "+" else before).append(match.group(1).lower())
        if not before or before != after:
            return False
    return True


def allow_change(pr: dict, files: list[dict], repo: str) -> tuple[bool, str]:
    if pr.get("state") != "open" or pr.get("draft"):
        return False, "closed or draft PR"
    if pr.get("base", {}).get("ref") != "main":
        return False, "PR does not target main"
    if pr.get("head", {}).get("repo", {}).get("full_name", "").lower() != repo.lower():
        return False, "fork PR requires human review"
    if pr.get("head", {}).get("ref", "").startswith("release/"):
        return False, "release branch requires human review"
    if not re.fullmatch(r"[a-f0-9]{40}", str(pr.get("head", {}).get("sha", ""))):
        return False, "unexpected head SHA"
    if any(str(label.get("name", "")).lower() in BLOCK_LABELS for label in pr.get("labels", [])):
        return False, "manual-review/hold label"
    if re.search(r"(?:^|\W)(?:WIP|DRAFT|DO NOT MERGE)(?:\W|$)", pr.get("title", ""), re.IGNORECASE):
        return False, "work in progress"
    if not files or len(files) > 15:
        return False, "unreviewed or oversized changeset"
    if sum(int(item.get("additions", 0)) + int(item.get("deletions", 0)) for item in files) > 600:
        return False, "changeset exceeds automation size limit"
    author = pr.get("user", {}).get("login", "")
    if author == "dependabot[bot]":
        if not pr.get("head", {}).get("ref", "").startswith("dependabot/github_actions/"):
            return False, "unrecognized Dependabot ecosystem"
        kind = semver_bump(pr.get("title", ""))
        if kind not in ("patch", "minor") or not safe_dependabot_diff(files):
            return False, "unverified, major or unsafe Dependabot update"
        return True, f"verified Dependabot {kind} update"
    if author != repo.split("/", 1)[0]:
        return False, "untrusted author"
    if not branch_candidate(pr.get("head", {}).get("ref", "")):
        return False, "branch outside automatic promotion policy"
    if any(is_protected_path(entry.get("filename", "")) for entry in files):
        return False, "protected file requires human review"
    return True, "owner PR with bounded noncritical changes"


def checks_passed(api: GitHub, pr: dict) -> tuple[bool, str]:
    sha = pr["head"]["sha"]
    runs = api.get("/actions/runs?" + urllib.parse.urlencode({
        "event": "pull_request", "head_sha": sha, "per_page": 100,
    }))
    if not isinstance(runs, dict) or not isinstance(runs.get("workflow_runs"), list):
        return False, "cannot verify GitHub Actions runs"
    latest = {}
    for entry in runs["workflow_runs"]:
        if entry.get("head_sha") != sha or entry.get("event") != "pull_request" or entry.get("head_branch") != pr["head"].get("ref"):
            continue
        numbers = [x.get("number") for x in entry.get("pull_requests", []) if isinstance(x, dict)]
        if numbers and pr["number"] not in numbers:
            continue
        name = entry.get("name")
        key = (entry.get("run_started_at") or entry.get("created_at") or "", entry.get("run_attempt", 0), entry.get("id", 0))
        if name not in latest or key > latest[name][0]:
            latest[name] = (key, entry)
    missing = REQUIRED_WORKFLOWS - set(latest)
    if missing:
        return False, "missing required PR workflows: " + ", ".join(sorted(missing))
    for name, (_, entry) in latest.items():
        if entry.get("status") != "completed" or entry.get("conclusion") != "success":
            return False, f"PR workflow not successful: {name}"
    return True, "all current-head PR workflows successful"


def no_changes_requested(api: GitHub, number: int) -> bool:
    reviews = api.pages(f"/pulls/{number}/reviews", max_pages=3)
    latest = {}
    for item in reviews:
        login = item.get("user", {}).get("login")
        if login and item.get("state") in ("CHANGES_REQUESTED", "APPROVED", "DISMISSED"):
            latest[login] = item["state"]
    return "CHANGES_REQUESTED" not in latest.values()


def promote_branches(api: GitHub, *, apply: bool, max_create: int = 8) -> list[str]:
    branches = api.pages("/branches", max_pages=3)
    current = api.pages("/pulls?state=open&base=main", max_pages=3)
    existing = {p.get("head", {}).get("ref") for p in current
                if p.get("head", {}).get("repo", {}).get("full_name", "").lower() == api.repo.lower()}
    output = []
    for branch in branches:
        if len(output) >= max_create:
            break
        name = branch.get("name", "")
        if not branch_candidate(name) or name in existing:
            continue
        comparison = api.get("/compare/main..." + urllib.parse.quote(name, safe=""))
        if int(comparison.get("ahead_by", 0)) <= 0:
            continue
        head_sha = (branch.get("commit") or {}).get("sha")
        if not isinstance(head_sha, str) or not re.fullmatch(r"[a-f0-9]{40}", head_sha):
            raise PromotionError("GitHub branch did not report an exact head SHA")
        head_filter = urllib.parse.urlencode({"head": f"{api.repo.split('/')[0]}:{name}"})
        closed = api.pages(f"/pulls?state=closed&base=main&{head_filter}", max_pages=3)
        prior_merge = False
        for item in closed:
            head = item.get("head") or {}
            if (item.get("merged_at")
                    and (item.get("base") or {}).get("ref") == "main"
                    and head.get("ref") == name and head.get("sha") == head_sha
                    and (head.get("repo") or {}).get("full_name", "").lower() == api.repo.lower()):
                prior_merge = True
                break
        if prior_merge:
            continue
        files = comparison.get("files") or []
        draft = (not files or any(is_protected_path(item.get("filename", "")) for item in files)
                 or len(files) > 15 or
                 sum(int(item.get("additions", 0)) + int(item.get("deletions", 0)) for item in files) > 600)
        output.append(f"branch {name}: {'draft' if draft else 'ready'} PR {'would be created' if not apply else 'requested'}")
        if apply:
            api.post("/pulls", {
                "title": name.replace("/", ": ", 1).replace("_", " ")[:100],
                "head": name, "base": "main", "draft": draft,
                "body": "Automatically opened by Cooler promotion.\n\n"
                        "Required CI and GitHub branch protections are enforced. "
                        "High-risk changes require manual review.\n"
                        "For missing CI after bot-created PRs, configure a scoped GitHub App token.",
            })
            existing.add(name)
    return output


def promote_prs(api: GitHub, *, apply: bool, max_merges: int = 5) -> list[str]:
    output = []
    merges = 0
    for stub in api.pages("/pulls?state=open&base=main", max_pages=3):
        if merges >= max_merges:
            break
        number = stub.get("number")
        if not isinstance(number, int):
            continue
        item = api.get(f"/pulls/{number}")
        if item.get("draft") or item.get("mergeable") is not True or item.get("mergeable_state") != "clean":
            output.append(f"PR #{number}: draft/not clean")
            continue
        allowed, reason = allow_change(item, files_info(api, number), api.repo)
        if not allowed:
            output.append(f"PR #{number}: skipped {reason}")
            continue
        if not no_changes_requested(api, number):
            output.append(f"PR #{number}: changes requested in review")
            continue
        passed, detail = checks_passed(api, item)
        if not passed:
            output.append(f"PR #{number}: waiting on checks ({detail})")
            continue
        if apply:
            latest = api.get(f"/pulls/{number}")
            if (latest.get("head", {}).get("sha") != item["head"]["sha"]
                    or latest.get("base", {}).get("sha") != item["base"]["sha"]
                    or latest.get("draft") or latest.get("mergeable_state") != "clean"):
                output.append(f"PR #{number}: changed before merge, skipped")
                continue
            api.put(f"/pulls/{number}/merge", {
                "sha": item["head"]["sha"], "merge_method": "squash",
                "commit_title": item.get("title", f"PR #{number}")[:120] + f" (#{number})",
            })
            merges += 1
        output.append(f"PR #{number}: {reason}, {'merge requested' if apply else 'eligible for merge'}")
    return output


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Promote eligible Cooler branches and PRs without bypassing protections")
    p.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "mleem97/cooler"))
    p.add_argument("--apply", action="store_true")
    p.add_argument("--branches-only", action="store_true")
    p.add_argument("--prs-only", action="store_true")
    options = p.parse_args(argv)
    if options.branches_only and options.prs_only:
        p.error("--branches-only and --prs-only are mutually exclusive")
    token = os.environ.get("COOLER_PROMOTION_TOKEN") or os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN", "")
    if options.apply and not token:
        p.error("A GitHub token is required for --apply")
    api = GitHub(options.repo, token)
    try:
        reports = []
        if not options.prs_only:
            reports.extend(promote_branches(api, apply=options.apply))
        if not options.branches_only:
            reports.extend(promote_prs(api, apply=options.apply))
    except PromotionError as error:
        print(f"Promotion blocked: {error}", file=sys.stderr)
        return 1
    print("\n".join(reports) if reports else "No branches or PRs eligible for promotion")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
