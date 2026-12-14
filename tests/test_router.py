import pytest
from pydantic import BaseModel

from patchwright.llm.providers import ProviderError
from patchwright.llm.router import (BudgetExceeded, CircuitBreaker, LLMUnavailable, Router, TokenBucket,
                                    extract_json)
from tests.fakes import FakeClock, ScriptedProvider


class Out(BaseModel):
    answer: int


def mk(providers, **kw):
    clock = FakeClock()
    return Router(providers, sleep=clock.sleep, clock=clock, **kw), clock


def test_honours_retry_after_then_succeeds():
    p = ScriptedProvider("a", [ProviderError("rate", 429, retry_after=7, retryable=True), '{"answer": 1}'])
    r, clock = mk([p])
    assert r.structured(Out, "s", "u").answer == 1
    assert 7 in clock.sleeps


def test_fails_over_on_auth_error_without_retrying():
    bad = ScriptedProvider("bad", [ProviderError("nope", 401, retryable=False)])
    good = ScriptedProvider("good", ['{"answer": 2}'])
    r, _ = mk([bad, good])
    assert r.structured(Out, "s", "u").answer == 2
    assert bad.calls == 1
    assert r.breakers["bad"].state == "open"


def test_self_repairs_invalid_output():
    p = ScriptedProvider("a", ['{"answer": "not a number"}', 'Sure! ```json\n{"answer": 3}\n```'])
    r, _ = mk([p])
    assert r.structured(Out, "s", "u").answer == 3


def test_all_providers_down_raises_llm_unavailable():
    p = ScriptedProvider("a", [ProviderError("x", 503, retryable=True)] * 10)
    r, _ = mk([p], max_retries=1)
    with pytest.raises(LLMUnavailable):
        r.structured(Out, "s", "u")


def test_call_budget_is_hard():
    p = ScriptedProvider("a", ['{"bad": 1}'] * 10)
    r, _ = mk([p], max_calls=1)
    with pytest.raises(BudgetExceeded):
        r.structured(Out, "s", "u")


def test_token_bucket_throttles_to_rpm():
    clock = FakeClock()
    b = TokenBucket(60, clock=clock, sleep=clock.sleep)
    for _ in range(60):
        b.acquire()
    waited = b.acquire()
    assert waited == pytest.approx(1.0, rel=0.01)


def test_circuit_breaker_half_opens_after_cooldown():
    clock = FakeClock()
    cb = CircuitBreaker(failure_threshold=2, cooldown_s=10, clock=clock)
    cb.failure(); cb.failure()
    assert not cb.allow()
    clock.t += 10
    assert cb.state == "half_open" and cb.allow()
    cb.failure()  # a failure while half-open re-opens immediately
    assert not cb.allow()


def test_extract_json_handles_prose_and_fences():
    assert extract_json('here you go: {"a": 1} thanks') == '{"a": 1}'
    with pytest.raises(ValueError):
        extract_json("no json")
