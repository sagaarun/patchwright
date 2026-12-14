"""Full offline run of the multi-agent loop: real scanner parsing, planner, patcher, REAL pytest
verification in a subprocess, real guardrails; only OSV and the LLM are scripted."""
import json
import os
import shutil

import pytest

from patchwright.agents.verifier import Verifier
from patchwright.config import Budget, Settings
from patchwright.llm.providers import ProviderError
from patchwright.llm.router import Router
from patchwright.models import Node, RunState
from patchwright.orchestrator import Orchestrator
from patchwright.state import CheckpointStore
from patchwright.trace import Tracer
from tests.fakes import FakeClock, FakeOSV, ScriptedProvider, fix_json

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "demo_repo")
OSV_TABLE = {("fakelib", "1.4.0"): [dict(id="GHSA-demo", summary="SSRF in fetch",
                                         fixed_versions=["2.0.1", "2.1.0"], aliases=["CVE-2099-0001"])]}
CHEAT = dict(path="tests/test_app.py", search='== "GET https://example.com"', replace="is not None")
GOOD = dict(path="app.py", search="fakelib.fetch(url)", replace='fakelib.request("GET", url)')


def make(tmp_path, providers, budget=None):
    repo = tmp_path / "repo"
    if not repo.exists():
        shutil.copytree(FIXTURE, repo)
    cfg = Settings(budget=budget or Budget(), runs_dir=str(tmp_path / "runs"), use_venv=False)
    store = CheckpointStore(cfg.runs_dir)
    state = store.load("r1") or RunState(run_id="r1", repo_path=str(repo))
    tracer = Tracer(os.path.join(store.run_dir("r1"), "trace.jsonl"), "r1")
    clock = FakeClock()
    router = Router(providers, tracer, sleep=clock.sleep, clock=clock)
    router.calls = state.llm_calls
    orch = Orchestrator(state, cfg, store, tracer, router,
                        Verifier(use_venv=False, timeout_s=120, tracer=tracer), FakeOSV(OSV_TABLE))
    return orch, store, repo


def read_trace(tmp_path):
    with open(tmp_path / "runs" / "r1" / "trace.jsonl") as f:
        return [json.loads(line) for line in f]


def test_full_loop_rejects_cheating_then_fixes_with_failover(tmp_path):
    # provider 1 is rate-limited out; provider 2 first tries to edit the test (blocked), then fixes app.py
    limited = ScriptedProvider("gemini", [ProviderError("quota", 429, retry_after=1, retryable=True)] * 5)
    groq = ScriptedProvider("groq", [fix_json([CHEAT]), fix_json([GOOD])])
    orch, _, repo = make(tmp_path, [limited, groq])
    s = orch.run()

    assert s.status == "fixed", s.error
    assert "fakelib==2.0.1" in (repo / "requirements.txt").read_text()
    assert 'request("GET", url)' in (repo / "app.py").read_text()
    assert "== \"GET https://example.com\"" in (repo / "tests" / "test_app.py").read_text()  # untouched
    # the pre-existing failure is still there and correctly not attributed to us
    assert len(s.last_verify.failed) == 1 and s.last_verify.new_failures(s.baseline) == []
    names = [e["name"] for e in read_trace(tmp_path) if e["type"] == "event"]
    assert "guardrail.blocked" in names
    assert s.history[:4] == ["scan->plan", "plan->baseline", "baseline->patch", "patch->verify"]
    assert "Fixed and verified" in s.report_md


def test_gives_up_honestly_when_budget_exhausted(tmp_path):
    groq = ScriptedProvider("groq", [fix_json([CHEAT])] * 5)
    orch, _, repo = make(tmp_path, [groq], Budget(max_fix_attempts=2))
    s = orch.run()
    assert s.status == "failed" and s.node == Node.DONE
    assert "fix attempts" in s.error or "acceptable patch" in s.error
    assert "Could not produce a verified fix" in s.report_md


def test_resumes_from_checkpoint_after_crash(tmp_path, monkeypatch):
    groq = ScriptedProvider("groq", [fix_json([GOOD])])
    orch, store, _ = make(tmp_path, [groq])

    def boom():
        raise KeyboardInterrupt  # simulate runner killed mid-run (not caught as a node error)
    monkeypatch.setitem(orch.handlers, Node.FIX, boom)
    with pytest.raises(KeyboardInterrupt):
        orch.run()
    saved = store.load("r1")
    assert saved.node == Node.FIX  # last completed transition was persisted

    orch2, _, _ = make(tmp_path, [ScriptedProvider("groq", [fix_json([GOOD])])])
    s = orch2.run()
    assert s.status == "fixed"
    assert s.history.count("scan->plan") == 1  # did not redo finished work
