import os
import shutil

import pytest

from patchwright.agents import planner
from patchwright.agents.patcher import apply_upgrades
from patchwright.agents.scanner import OSVClient, find_dependencies
from patchwright.config import Guardrails
from patchwright.guardrails import GuardrailViolation, apply_edits, is_test_path
from patchwright.models import Edit, Vulnerability

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "demo_repo")


@pytest.fixture
def repo(tmp_path):
    dst = tmp_path / "repo"
    shutil.copytree(FIXTURE, dst)
    return str(dst)


def test_find_dependencies_parses_pins_and_normalises(tmp_path):
    (tmp_path / "requirements.txt").write_text("Django==3.2.1\nrequests[socks]==2.19.0 ; python_version>'3'\n"
                                               "flask>=2\n# c\nPyYAML==5.3  # pinned\n")
    names = {(d.name, d.version) for d in find_dependencies(str(tmp_path))}
    assert names == {("django", "3.2.1"), ("requests", "2.19.0"), ("pyyaml", "5.3")}


def test_planner_picks_minimal_fix_and_ladder():
    vulns = [
        Vulnerability(id="A", package="lib", current_version="1.0", fixed_versions=["1.2", "2.0.1"]),
        Vulnerability(id="B", package="lib", current_version="1.0", fixed_versions=["1.3"]),
        Vulnerability(id="C", package="dead", current_version="0.1", fixed_versions=[]),
    ]
    ups, unfixable = planner.plan(vulns)
    assert len(ups) == 1
    u = ups[0]
    assert (u.to_version, u.candidates, u.fixes) == ("1.3", ["1.3", "2.0.1"], ["A", "B"])
    assert unfixable == ["C"]


def test_patcher_rewrites_pin_only(repo):
    deps = find_dependencies(repo)
    ups, _ = planner.plan([Vulnerability(id="X", package="fakelib", current_version="1.4.0",
                                         fixed_versions=["2.0.1"])])
    apply_upgrades(repo, deps, ups)
    txt = open(os.path.join(repo, "requirements.txt")).read()
    assert "fakelib==2.0.1" in txt and "# demo app pins" in txt


@pytest.mark.parametrize("path,expected", [
    ("tests/test_a.py", True), ("pkg/test_x.py", True), ("conftest.py", True),
    ("app.py", False), ("pkg/contest.py", False),
])
def test_is_test_path(path, expected):
    assert is_test_path(path) is expected


@pytest.mark.parametrize("edit,why", [
    (Edit(path="tests/test_app.py", search="==", replace="!="), "tests is forbidden"),
    (Edit(path="../outside.py", search="x", replace="y"), "escapes repo"),
    (Edit(path="app.py", search="nope", replace="y"), "exactly once"),
    (Edit(path="app.py", search="fakelib.fetch(url)", replace='"ghp_' + "a" * 36 + '"'), "secret"),
    (Edit(path="app.py", search="fakelib.fetch(url)", replace="os.system('rm -rf /')"), "dangerous"),
    (Edit(path="app.py", search="fakelib.fetch(url)", replace="yaml.load(url, Loader=yaml.UnsafeLoader)"),
     "unsafe YAML"),
    (Edit(path="app.py", search="fakelib.fetch(url)", replace="yaml.load(url, Loader=yaml.Loader)"), "unsafe YAML"),
    (Edit(path="app.py", search="fakelib.fetch(url)", replace="requests.get(url, verify=False)"), "TLS"),
])
def test_guardrails_block(repo, edit, why):
    with pytest.raises(GuardrailViolation, match=why):
        apply_edits(repo, [edit], Guardrails())


def test_guardrails_allow_the_safe_yaml_fix(repo):
    # exactly what the Fixer produced in real run gh-49973286570 (adapted to the fixture file)
    apply_edits(repo, [Edit(path="app.py", search="fakelib.fetch(url)",
                            replace="yaml.load(url, Loader=yaml.SafeLoader)")], Guardrails())


def test_guardrails_are_all_or_nothing(repo):
    good = Edit(path="app.py", search="fakelib.fetch(url)", replace="fakelib.request('GET', url)")
    bad = Edit(path="tests/test_app.py", search="==", replace="!=")
    before = open(os.path.join(repo, "app.py")).read()
    with pytest.raises(GuardrailViolation):
        apply_edits(repo, [good, bad], Guardrails())
    assert open(os.path.join(repo, "app.py")).read() == before


class _Resp:
    def __init__(self, code, data):
        self.status_code, self._d = code, data

    def json(self):
        return self._d

    def raise_for_status(self):
        pass


class _Session:
    def __init__(self):
        self.posts = 0

    def post(self, url, json, timeout):
        self.posts += 1
        if self.posts == 1:
            return _Resp(503, {})  # transient: client must retry
        return _Resp(200, {"results": [{"vulns": [{"id": "GHSA-1"}]}]})

    def get(self, url, timeout):
        return _Resp(200, {"id": "GHSA-1", "summary": "bad", "aliases": ["CVE-2024-1"], "affected": [
            {"package": {"ecosystem": "PyPI", "name": "FakeLib"},
             "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.0.1"}]}]}]})


def test_osv_client_retries_and_extracts_fixed_versions(repo):
    v = OSVClient(session=_Session()).vulns_for(find_dependencies(repo))
    assert len(v) == 1 and v[0].fixed_versions == ["2.0.1"] and "CVE-2024-1" in v[0].aliases
