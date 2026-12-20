"""Publisher: turn a verified run into a real GitHub pull request.

Security / reliability properties:
  * Runs as a SEPARATE step from the agent: the GitHub token is never in the environment of the
    code under test (the Verifier also strips tokens, as defence in depth).
  * Policy gate: only `fixed` runs become ready PRs; `fixed_unverified` becomes a DRAFT PR;
    anything else is never published.
  * Idempotent: the branch name is derived from the upgrade set, so re-running updates the same
    PR (force-push + body refresh) instead of opening duplicates.
  * Works without write access: forks the target and opens a cross-repo PR.
  * Token is passed to git via an HTTP header, never embedded in a URL that could be logged.
"""
from __future__ import annotations

import base64
import re
import subprocess
import time
from typing import Callable, Optional

import requests

from .models import RunState
from .report import group_advisories

API = "https://api.github.com"
GitRunner = Callable[[list[str], str], str]


class PublishError(Exception):
    pass


def run_git(args: list[str], cwd: str) -> str:
    p = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        # never echo args (may contain the auth header); stderr from git does not include it
        raise PublishError(f"git {args[0] if args[0] != '-c' else args[2]} failed: {p.stderr.strip()[:400]}")
    return p.stdout


class GitHub:
    def __init__(self, token: str, session: Optional[requests.Session] = None,
                 sleep: Callable[[float], None] = time.sleep):
        self.token = token
        self.s = session or requests.Session()
        self.s.headers.update({"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                               "X-GitHub-Api-Version": "2022-11-28"})
        self.sleep = sleep

    def _req(self, method: str, path: str, ok=(200, 201, 202), **kw) -> requests.Response:
        r = self.s.request(method, f"{API}{path}", timeout=30, **kw)
        if r.status_code not in ok:
            raise PublishError(f"GitHub {method} {path}: HTTP {r.status_code} {r.text[:300]}")
        return r

    def login(self) -> str:
        return self._req("GET", "/user").json()["login"]

    def repo(self, full: str) -> dict:
        return self._req("GET", f"/repos/{full}").json()

    def fork(self, full: str, login: str) -> str:
        self._req("POST", f"/repos/{full}/forks")
        name = full.split("/")[1]
        for _ in range(20):  # forks are created asynchronously
            r = self.s.get(f"{API}/repos/{login}/{name}", timeout=30)
            if r.status_code == 200:
                return f"{login}/{name}"
            self.sleep(3)
        raise PublishError("fork did not become available in time")

    def find_open_pr(self, full: str, head: str) -> Optional[dict]:
        prs = self._req("GET", f"/repos/{full}/pulls", params={"head": head, "state": "open"}).json()
        return prs[0] if prs else None

    def create_pr(self, full: str, **body) -> dict:
        return self._req("POST", f"/repos/{full}/pulls", json=body).json()

    def update_pr(self, full: str, number: int, **body) -> dict:
        return self._req("PATCH", f"/repos/{full}/pulls/{number}", json=body).json()


def branch_name(state: RunState) -> str:
    parts = [f"{u.package}-{u.to_version}" for u in sorted(state.upgrades, key=lambda u: u.package)]
    return "patchwright/" + re.sub(r"[^A-Za-z0-9._/-]+", "-", "_".join(parts))[:100]


def pr_title(state: RunState) -> str:
    ups = ", ".join(f"{u.package} {u.from_version} → {u.to_version}" for u in state.upgrades)
    cves = sorted({i for _, _, ids, _ in group_advisories(state.vulnerabilities) for i in ids if i.startswith("CVE-")})
    suffix = f" ({', '.join(cves[:3])}{'…' if len(cves) > 3 else ''})" if cves else ""
    return f"security: upgrade {ups}{suffix}"[:250]


def _auth_header(token: str) -> str:
    raw = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return f"http.https://github.com/.extraheader=AUTHORIZATION: basic {raw}"


def publish(repo_dir: str, target: str, state: RunState, gh: GitHub, git: GitRunner = run_git) -> dict:
    """Returns {"action": created|updated|skipped, "url": ..., "reason": ...}."""
    if state.status not in ("fixed", "fixed_unverified"):
        return {"action": "skipped", "reason": f"status is {state.status!r}; only verified fixes are published"}
    # Only TRACKED files are ever committed: Patcher/Fixer can only modify existing files (guardrail),
    # so untracked artefacts (egg-info, caches, logs) can never leak into a PR.
    if not git(["status", "--porcelain", "--untracked-files=no"], repo_dir).strip():
        return {"action": "skipped", "reason": "no changes in working tree"}

    info = gh.repo(target)
    base = info["default_branch"]
    can_push = bool(info.get("permissions", {}).get("push"))
    login = gh.login()
    push_repo = target if can_push else gh.fork(target, login)
    branch = branch_name(state)

    git(["checkout", "-B", branch], repo_dir)
    git(["add", "-u"], repo_dir)
    for f in state.added_files:  # proven exploit tests: new files we created and verified ourselves
        git(["add", "--", f], repo_dir)
    git(["-c", "user.name=patchwright[bot]", "-c", "user.email=patchwright-bot@users.noreply.github.com",
         "commit", "-m", pr_title(state), "-m", f"Automated by Patchwright run {state.run_id}"], repo_dir)
    git(["-c", _auth_header(gh.token), "push", "--force", f"https://github.com/{push_repo}.git",
         f"HEAD:refs/heads/{branch}"], repo_dir)

    head = branch if can_push else f"{login}:{branch}"
    body = state.report_md or ""
    draft = state.status == "fixed_unverified"
    existing = gh.find_open_pr(target, f"{push_repo.split('/')[0]}:{branch}")
    if existing:
        pr = gh.update_pr(target, existing["number"], body=body, title=pr_title(state))
        return {"action": "updated", "url": pr["html_url"], "number": pr["number"]}
    pr = gh.create_pr(target, title=pr_title(state), head=head, base=base, body=body, draft=draft,
                      maintainer_can_modify=True)
    return {"action": "created", "url": pr["html_url"], "number": pr["number"], "draft": draft}
