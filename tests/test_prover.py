"""Differential exploit verification, run for REAL: fakelib's behaviour depends on the pinned version,
so 'reinstall the vulnerable version' == rewrite the pin, and every check executes actual pytest."""
import os
import re
import shutil

import pytest

from patchwright.agents import prover
from patchwright.agents.verifier import Verifier
from patchwright.config import Budget, Settings
from patchwright.guardrails import GuardrailViolation
from patchwright.llm.router import Router
from patchwright.models import FailedTest, RunState, Upgrade, VerifyResult
from patchwright.models import TestOutcome as Outcome
from patchwright.orchestrator import Orchestrator
from patchwright.state import CheckpointStore
from patchwright.trace import Tracer
from tests.fakes import FakeClock, FakeOSV, ScriptedProvider
from tests.test_e2e import FIXTURE, GOOD, OSV_TABLE
from tests.fakes import fix_json
import json

PROVEN_TEST = '''# GHSA-demo: SSRF via non-http schemes
import fakelib


def test_file_scheme_is_rejected():
    assert not fakelib.is_safe_url("file:///etc/passwd")
'''
USELESS_TEST = '''import fakelib


def test_https_allowed():
    assert fakelib.is_safe_url("https://example.com")
'''
NEW_API_ONLY = '''import fakelib


def test_uses_new_api():
    assert fakelib.request("GET", "x") == "GET x"
'''


def exploit(code, feasible=True, advisory="GHSA-demo"):
    return json.dumps({"feasible": feasible, "advisory": advisory, "rationale": "r", "test_code": code})


class FixtureVerifier(Verifier):
    """use_venv=False runs real pytest; pinning rewrites the fixture's version pin."""
    def __init__(self, **kw):
        super().__init__(use_venv=False, timeout_s=60, **kw)
        self.pins = []

    def pin(self, repo, package, version):
        self.pins.append(version)
        p = os.path.join(repo, "requirements.txt")
        txt = re.sub(r"fakelib==[\d.]+", f"fakelib=={version}", open(p).read())
        open(p, "w").write(txt)
        return True, ""


@pytest.fixture
def repo(tmp_path):
    d = tmp_path / "repo"
    shutil.copytree(FIXTURE, d)
    (d / "requirements.txt").write_text("fakelib==2.0.1\n")       # state after a verified upgrade
    (d / "app.py").write_text('import fakelib\n\n\ndef load(url):\n    return fakelib.request("GET", url)\n')
    return str(d)


UP = Upgrade(package="fakelib", from_version="1.4.0", to_version="2.0.1", fixes=["GHSA-demo"])


def mk_router(script):
    c = FakeClock()
    return Router([ScriptedProvider("groq", script)], sleep=c.sleep, clock=c)


def test_guardrails_on_llm_written_tests():
    prover.check_test_code(PROVEN_TEST)
    bad = {
        "import socket\ndef test_x():\n    pass\n": "may not import socket",
        "import yaml\ndef test_x():\n    yaml.load('!!python/object/apply:os.system [id]')\n": "dangerous call",
        "def helper():\n    pass\n": "no test_ function",
        "def test_x(:\n": "not valid Python",
        "import http.client\ndef test_x():\n    pass\n": "may not import http.client",
        "import time\ndef test_x():\n    time.sleep(5)\n": "forbidden operation",
    }
    for code, why in bad.items():
        with pytest.raises(GuardrailViolation, match=re.escape(why)):
            prover.check_test_code(code)
    prover.check_test_code("from urllib.parse import quote\ndef test_x():\n    assert quote('a b')\n")


def test_only_assertion_failures_count_as_detection():
    fail = lambda m: VerifyResult(outcome=Outcome.TEST_FAILURE, failed=[FailedTest(test_id="t", message=m)])
    assert prover.is_assertion_failure(fail("AssertionError: assert not True"))[0]
    assert prover.is_assertion_failure(fail("assert True is False"))[0]
    assert prover.is_assertion_failure(fail("Failed: DID NOT RAISE <class 'ValueError'>"))[0]
    assert not prover.is_assertion_failure(fail("AttributeError: module has no attribute 'request'"))[0]
    assert not prover.is_assertion_failure(fail("collection failure"))[0]
    assert not prover.is_assertion_failure(VerifyResult(outcome=Outcome.PASSED))[0]


def test_useless_test_rejected_then_real_exploit_test_proven(repo):
    v = FixtureVerifier()
    p = prover.prove(repo, mk_router([exploit(USELESS_TEST), exploit(PROVEN_TEST)]), v, UP, [], attempts=2)
    assert p.status == "proven" and p.attempts == 2
    assert p.test_path == os.path.join("tests", "test_security_fakelib.py")
    assert "assert not True" in p.old_failure or "AssertionError" in p.old_failure
    assert os.path.exists(os.path.join(repo, p.test_path))
    assert "fakelib==2.0.1" in open(os.path.join(repo, "requirements.txt")).read()  # restored
    assert v.pins == ["1.4.0", "2.0.1", "1.4.0", "2.0.1"]


def test_test_using_api_missing_on_old_version_is_not_proof(repo):
    p = prover.prove(repo, mk_router([exploit(NEW_API_ONLY)]), FixtureVerifier(), UP, [], attempts=1)
    assert p.status == "not_proven" and "errored instead of failing an assertion" in p.reason
    assert not os.path.exists(os.path.join(repo, "tests", "test_security_fakelib.py"))  # cleaned up


def test_infeasible_and_llm_outage_are_skipped_not_failures(repo):
    p = prover.prove(repo, mk_router([exploit("", feasible=False)]), FixtureVerifier(), UP, [])
    assert p.status == "skipped" and "not demonstrable" in p.reason
    p = prover.prove(repo, mk_router([]), FixtureVerifier(), UP, [])
    assert p.status == "skipped" and "LLM unavailable" in p.reason


def test_end_to_end_fix_then_prove(tmp_path):
    shutil.copytree(FIXTURE, tmp_path / "repo")
    cfg = Settings(budget=Budget(), runs_dir=str(tmp_path / "runs"), use_venv=False)
    store = CheckpointStore(cfg.runs_dir)
    tracer = Tracer(os.path.join(store.run_dir("r1"), "trace.jsonl"), "r1")
    c = FakeClock()
    router = Router([ScriptedProvider("groq", [fix_json([GOOD]), exploit(PROVEN_TEST)])], tracer,
                    sleep=c.sleep, clock=c)
    o = Orchestrator(RunState(run_id="r1", repo_path=str(tmp_path / "repo")), cfg, store, tracer, router,
                     FixtureVerifier(tracer=tracer), FakeOSV(OSV_TABLE))
    s = o.run()
    assert s.status == "fixed", s.error
    assert [p.status for p in s.proofs] == ["proven"]
    assert s.added_files == [os.path.join("tests", "test_security_fakelib.py")]
    assert "prove->report" in s.history
    assert "Exploit proof" in s.report_md and "✅ proven" in s.report_md


def test_proof_failure_never_downgrades_a_verified_fix(tmp_path):
    shutil.copytree(FIXTURE, tmp_path / "repo")
    cfg = Settings(budget=Budget(proof_attempts=2), runs_dir=str(tmp_path / "runs"), use_venv=False)
    store = CheckpointStore(cfg.runs_dir)
    c = FakeClock()
    router = Router([ScriptedProvider("groq", [fix_json([GOOD]), exploit(USELESS_TEST), exploit(USELESS_TEST)])],
                    sleep=c.sleep, clock=c)
    o = Orchestrator(RunState(run_id="r1", repo_path=str(tmp_path / "repo")), cfg, store,
                     Tracer(os.path.join(store.run_dir("r1"), "t.jsonl"), "r1"), router,
                     FixtureVerifier(), FakeOSV(OSV_TABLE))
    s = o.run()
    assert s.status == "fixed" and s.proofs[0].status == "not_proven" and s.added_files == []


# ---- regressions from benchmark run 50582646604 -----------------------------------------------------
from patchwright.llm.providers import ProviderError
from patchwright.models import Vulnerability


def test_prompt_is_deduplicated_and_bounded_django_413():
    vulns = [Vulnerability(id=f"GHSA-{i}", package="django", current_version="3.2.0", summary="s" * 80,
                           details="d" * 3000, aliases=[f"CVE-2024-{i}", f"PYSEC-{i}"]) for i in range(60)]
    vulns += [Vulnerability(id="PYSEC-0", package="django", current_version="3.2.0", aliases=["CVE-2024-0"])]
    chosen = prover.select_advisories(vulns)
    assert len(chosen) == prover.MAX_ADVISORIES and len({c.id for c in chosen}) == len(chosen)
    up = Upgrade(package="django", from_version="3.2.0", to_version="5.2.19", fixes=["x"])
    assert len(prover.build_prompt(up, vulns, "f" * 5000)) <= prover.MAX_PROMPT_CHARS + 20


def test_package_under_test_may_be_imported_even_if_network_capable():
    code = "import requests\n\n\ndef test_x():\n    assert requests.utils.quote('a b') == 'a%20b'\n"
    with pytest.raises(GuardrailViolation):
        prover.check_test_code(code)                                   # generic policy
    prover.check_test_code(code, allowed=prover._import_names("requests"))  # proving requests itself


def test_proof_tests_run_with_network_disabled(repo):
    path = os.path.join(repo, "tests", "test_net.py")
    open(path, "w").write("import socket\n\n\ndef test_net():\n    socket.create_connection(('example.com', 80))\n")
    r = FixtureVerifier().run_test_file(repo, os.path.join("tests", "test_net.py"))
    assert r.outcome == Outcome.TEST_FAILURE
    assert "network access is disabled" in (r.failed[0].message + r.failed[0].traceback)


def test_prover_waits_out_rate_limits_instead_of_skipping(repo):
    c = FakeClock()
    limited = [ProviderError("groq HTTP 429: rate limit", 429, retryable=True)] * 3
    router = Router([ScriptedProvider("groq", limited + [exploit(PROVEN_TEST)])], sleep=c.sleep, clock=c, max_retries=2)
    p = prover.prove(repo, router, FixtureVerifier(), UP, [], wait_s=30)
    assert p.status == "proven"
    assert 30 in c.sleeps
