"""Regression tests from REAL run gh-49600684256:
  gemini -> HTTP 503 'This model is currently experiencing high demand'
  groq   -> HTTP 404 'model llama-3.3-70b-versatile does not exist' (retired model)
"""
import os
import shutil
from dataclasses import dataclass, field

from patchwright.agents.verifier import Verifier
from patchwright.config import Budget, Settings
from patchwright.llm.providers import ProviderError, _SelfHealing, rank_gemini_models, rank_openai_models
from patchwright.llm.router import Router
from patchwright.models import RunState
from patchwright.orchestrator import Orchestrator
from patchwright.state import CheckpointStore
from patchwright.trace import Tracer
from tests.fakes import FakeClock, FakeOSV, ScriptedProvider, fix_json
from tests.test_e2e import FIXTURE, GOOD, OSV_TABLE

DEAD = ProviderError('groq HTTP 404: {"error":{"code":"model_not_found"}}', 404, retryable=False)
BUSY = ProviderError("gemini HTTP 503: high demand", 503, retryable=True)


@dataclass
class FakeHealing(_SelfHealing):
    catalog: list = field(default_factory=list)
    behaviour: dict = field(default_factory=dict)   # model -> list of outcomes
    asked: list = field(default_factory=list)
    events: list = field(default_factory=list)

    def __post_init__(self):
        self.on_event = lambda name, **kw: self.events.append((name, kw))

    def _list_models(self):
        return self.catalog

    def _complete_with(self, model, system, user, timeout):
        self.asked.append(model)
        out = self.behaviour.get(model, ["ok"]).pop(0) if self.behaviour.get(model) else "ok"
        if isinstance(out, Exception):
            raise out
        return f'{{"model": "{model}"}}', 5


def test_retired_model_is_replaced_permanently():
    p = FakeHealing(name="groq", model="llama-3.3-70b-versatile", rpm=30,
                    catalog=["openai/gpt-oss-120b", "llama-3.1-8b-instant"],
                    behaviour={"llama-3.3-70b-versatile": [DEAD, DEAD]})
    p.complete("s", "u", 5)
    p.complete("s", "u", 5)
    assert p.asked == ["llama-3.3-70b-versatile", "openai/gpt-oss-120b", "openai/gpt-oss-120b"]
    assert p.model == "openai/gpt-oss-120b"
    assert ("llm.model_switch", {"provider": "groq", "frm": "llama-3.3-70b-versatile",
                                 "to": "openai/gpt-oss-120b", "reason": "model_not_found",
                                 "permanent": True}) in p.events


def test_overloaded_model_fails_over_within_provider_but_not_permanently():
    p = FakeHealing(name="gemini", model="gemini-flash-latest", rpm=10,
                    catalog=["gemini-flash-latest", "gemini-flash-lite-latest"],
                    behaviour={"gemini-flash-latest": [BUSY]})
    text, _ = p.complete("s", "u", 5)
    assert "lite" in text and p.model == "gemini-flash-latest"  # primary kept for next time


def test_non_model_errors_are_not_swallowed():
    p = FakeHealing(name="g", model="m", rpm=10, catalog=["m2"],
                    behaviour={"m": [ProviderError("rate", 429, retryable=True)]})
    try:
        p.complete("s", "u", 5)
        raise AssertionError("should raise")
    except ProviderError as e:
        assert e.status == 429 and p.asked == ["m"]  # 429 is the router's job (backoff), not a model hop


def test_rank_openai_models_prefers_big_chat_models():
    ids = ["whisper-large-v3", "llama-3.1-8b-instant", "openai/gpt-oss-120b", "meta-llama/llama-guard-4-12b",
           "groq/compound", "qwen/qwen3-32b", "playai-tts"]
    assert rank_openai_models(ids) == ["openai/gpt-oss-120b", "qwen/qwen3-32b", "llama-3.1-8b-instant"]


def test_rank_gemini_models_prefers_stable_flash():
    gen = ["generateContent"]
    models = [{"name": "models/gemini-2.5-pro", "supportedGenerationMethods": gen},
              {"name": "models/gemini-2.5-flash", "supportedGenerationMethods": gen},
              {"name": "models/gemini-3.1-flash-preview", "supportedGenerationMethods": gen},
              {"name": "models/gemini-3.1-flash-lite", "supportedGenerationMethods": gen},
              {"name": "models/gemini-2.5-flash-image", "supportedGenerationMethods": gen},
              {"name": "models/text-embedding-004", "supportedGenerationMethods": ["embedContent"]}]
    models.append({"name": "models/gemini-4-argon", "supportedGenerationMethods": gen})  # seen in a real run
    assert rank_gemini_models(models) == ["gemini-2.5-flash", "gemini-3.1-flash-preview",
                                          "gemini-3.1-flash-lite", "gemini-2.5-pro", "gemini-4-argon"]


def test_total_llm_outage_waits_then_recovers(tmp_path):
    """Both providers down during FIX -> orchestrator waits (no attempt burned), retries, succeeds."""
    shutil.copytree(FIXTURE, tmp_path / "repo")
    down = [BUSY] * 3
    gemini = ScriptedProvider("gemini", down + [fix_json([GOOD])])
    groq = ScriptedProvider("groq", [DEAD])
    cfg = Settings(budget=Budget(llm_outage_wait_s=60, max_llm_calls=20), runs_dir=str(tmp_path / "runs"),
                   use_venv=False)
    store = CheckpointStore(cfg.runs_dir)
    tracer = Tracer(os.path.join(store.run_dir("r1"), "trace.jsonl"), "r1")
    clock = FakeClock()
    router = Router([gemini, groq], tracer, sleep=clock.sleep, clock=clock, max_calls=20)
    orch = Orchestrator(RunState(run_id="r1", repo_path=str(tmp_path / "repo")), cfg, store, tracer, router,
                        Verifier(use_venv=False, timeout_s=120, tracer=tracer), FakeOSV(OSV_TABLE))
    waits = []
    orch.sleep = waits.append
    s = orch.run()
    assert s.status == "fixed", s.error
    assert waits == [60] and s.llm_outage_waits == 1 and s.fix_attempts == 1


def test_openrouter_discovery_only_considers_free_models(monkeypatch):
    from patchwright.llm import providers as pv

    class R:
        status_code = 200
        headers = {}
        def json(self):
            return {"data": [{"id": "meta-llama/llama-3.1-405b-instruct"}, {"id": "qwen/qwen3-32b:free"},
                             {"id": "meta-llama/llama-3.3-70b-instruct:free"}]}
    monkeypatch.setattr(pv.requests, "get", lambda *a, **k: R())
    p = pv.OpenAICompatible(name="openrouter", model="x", rpm=20, base_url="https://openrouter.ai/api/v1", api_key="k")
    assert p._list_models() == ["meta-llama/llama-3.3-70b-instruct:free", "qwen/qwen3-32b:free"]
