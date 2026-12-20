from patchwright.models import RunState, Upgrade, Vulnerability
from patchwright.publish import GitHub, PublishError, branch_name, pr_title, publish


def state(status="fixed"):
    return RunState(
        run_id="gh-1", repo_path="/x", status=status, report_md="## Patchwright report",
        vulnerabilities=[Vulnerability(id="GHSA-8q59", package="pyyaml", current_version="5.3",
                                       aliases=["CVE-2020-14343"])],
        upgrades=[Upgrade(package="pyyaml", from_version="5.3", to_version="6.0", fixes=["GHSA-8q59"])],
    )


class FakeGH:
    token = "t0ken"

    def __init__(self, can_push=True, existing=None):
        self.can_push, self.existing, self.calls = can_push, existing, []

    def repo(self, full):
        return {"default_branch": "main", "permissions": {"push": self.can_push}}

    def login(self):
        return "sagaarun"

    def fork(self, full, login):
        self.calls.append(("fork", full))
        return f"{login}/{full.split('/')[1]}"

    def find_open_pr(self, full, head):
        self.calls.append(("find", full, head))
        return self.existing

    def create_pr(self, full, **body):
        self.calls.append(("create", full, body))
        return {"html_url": f"https://github.com/{full}/pull/7", "number": 7}

    def update_pr(self, full, number, **body):
        self.calls.append(("update", full, number))
        return {"html_url": f"https://github.com/{full}/pull/{number}", "number": number}


class FakeGit:
    def __init__(self, dirty=True):
        self.dirty, self.cmds = dirty, []

    def __call__(self, args, cwd):
        self.cmds.append(args)
        return " M requirements.txt\n" if args[:1] == ["status"] and self.dirty else ""


def test_title_and_branch_are_deterministic():
    assert branch_name(state()) == "patchwright/pyyaml-6.0"
    assert pr_title(state()) == "security: upgrade pyyaml 5.3 → 6.0 (CVE-2020-14343)"


def test_only_verified_fixes_are_published():
    for st in ("failed", "partial", "clean"):
        r = publish("/repo", "o/r", state(st), FakeGH(), FakeGit())
        assert r["action"] == "skipped"


def test_creates_pr_on_own_repo_and_hides_token_from_urls():
    gh, git = FakeGH(), FakeGit()
    r = publish("/repo", "sagaarun/demo", state(), gh, git)
    assert r == {"action": "created", "url": "https://github.com/sagaarun/demo/pull/7", "number": 7, "draft": False}
    push = next(c for c in git.cmds if "push" in c)
    assert "https://github.com/sagaarun/demo.git" in push
    assert not any("t0ken" in part for part in push)  # token only travels base64'd in a header
    create = next(c for c in gh.calls if c[0] == "create")[2]
    assert create["head"] == "patchwright/pyyaml-6.0" and create["base"] == "main"
    assert ["add", "-u"] in git.cmds and ["add", "-A"] not in git.cmds  # tracked files only


def test_forks_when_no_push_access():
    gh, git = FakeGH(can_push=False), FakeGit()
    publish("/repo", "someorg/lib", state(), gh, git)
    assert ("fork", "someorg/lib") in gh.calls
    create = next(c for c in gh.calls if c[0] == "create")[2]
    assert create["head"] == "sagaarun:patchwright/pyyaml-6.0"
    assert any("https://github.com/sagaarun/lib.git" in c for c in git.cmds if "push" in c)


def test_rerun_updates_existing_pr_instead_of_duplicating():
    gh = FakeGH(existing={"number": 3})
    r = publish("/repo", "sagaarun/demo", state(), gh, FakeGit())
    assert r["action"] == "updated" and not any(c[0] == "create" for c in gh.calls)


def test_unverified_fix_becomes_draft():
    gh = FakeGH()
    r = publish("/repo", "sagaarun/demo", state("fixed_unverified"), gh, FakeGit())
    assert r["draft"] is True


def test_clean_tree_is_skipped():
    assert publish("/repo", "o/r", state(), FakeGH(), FakeGit(dirty=False))["action"] == "skipped"


def test_github_errors_are_explicit():
    class S:
        headers = {}

        def request(self, *a, **k):
            class R:
                status_code, text = 403, "Resource not accessible by personal access token"
            return R()
    try:
        GitHub("x", session=S()).repo("o/r")
        raise AssertionError
    except PublishError as e:
        assert "403" in str(e)


def test_proven_exploit_tests_are_committed():
    st = state()
    st.added_files = ["tests/test_security_pyyaml.py"]
    git = FakeGit()
    publish("/repo", "sagaarun/demo", st, FakeGH(), git)
    assert ["add", "--", "tests/test_security_pyyaml.py"] in git.cmds
