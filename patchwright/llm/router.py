"""Resilient multi-provider LLM router.

Guarantees for every call:
  * client-side token-bucket rate limiting per provider (stay under free-tier RPM, avoid 429s)
  * retries with exponential backoff + jitter, honouring Retry-After
  * per-provider circuit breaker (stop hammering a provider that is down or out of daily quota)
  * failover to the next provider in priority order
  * structured output: response must parse AND validate against a pydantic schema;
    one self-repair round-trip on validation failure, then failover
  * hard call budget per run
"""
from __future__ import annotations

import json
import random
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional, Type, TypeVar

from pydantic import BaseModel, ValidationError

from ..trace import NullTracer, Tracer
from .providers import Provider, ProviderError

T = TypeVar("T", bound=BaseModel)


class LLMUnavailable(Exception):
    """Every provider failed or the budget is spent. Callers must degrade gracefully."""


class BudgetExceeded(LLMUnavailable):
    pass


@dataclass
class TokenBucket:
    rate_per_min: int
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    _tokens: float = field(init=False)
    _last: float = field(init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)

    def __post_init__(self) -> None:
        self._tokens = float(self.rate_per_min)
        self._last = self.clock()

    def acquire(self) -> float:
        """Block until a token is available. Returns seconds waited."""
        waited = 0.0
        while True:
            with self._lock:
                now = self.clock()
                self._tokens = min(self.rate_per_min, self._tokens + (now - self._last) * self.rate_per_min / 60)
                self._last = now
                if self._tokens >= 1:
                    self._tokens -= 1
                    return waited
                need = (1 - self._tokens) * 60 / self.rate_per_min
            self.sleep(need)
            waited += need


@dataclass
class CircuitBreaker:
    failure_threshold: int = 3
    cooldown_s: float = 60.0
    clock: Callable[[], float] = time.monotonic
    failures: int = 0
    opened_at: Optional[float] = None
    current_cooldown: Optional[float] = None

    @property
    def state(self) -> str:
        if self.opened_at is None:
            return "closed"
        cool = self.current_cooldown if self.current_cooldown is not None else self.cooldown_s
        return "half_open" if self.clock() - self.opened_at >= cool else "open"

    def trip(self, cooldown_s: float) -> None:
        """Open immediately for a provider-specified duration (e.g. a 429's retry delay)."""
        self.opened_at, self.current_cooldown = self.clock(), cooldown_s

    def allow(self) -> bool:
        return self.state != "open"

    def success(self) -> None:
        self.failures, self.opened_at, self.current_cooldown = 0, None, None

    def failure(self, hard: bool = False) -> None:
        self.failures += 1
        if hard or self.failures >= self.failure_threshold or self.state == "half_open":
            self.opened_at = self.clock()


_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.S)


def extract_json(text: str) -> str:
    """Models without strict JSON mode sometimes wrap output in fences or prose."""
    m = _FENCE.search(text)
    if m:
        text = m.group(1)
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("no JSON object in response")
    return text[start:end + 1]


class Router:
    def __init__(self, providers: list[Provider], tracer: Tracer | None = None, max_calls: int = 12,
                 max_retries: int = 2, timeout_s: float = 30.0,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic):
        self.providers = providers
        self.tracer = tracer or NullTracer()
        self.max_calls = max_calls
        self.max_retries = max_retries
        self.timeout_s = timeout_s
        self.sleep = sleep
        self.buckets = {p.name: TokenBucket(p.rpm, clock=clock, sleep=sleep) for p in providers}
        self.breakers = {p.name: CircuitBreaker(clock=clock) for p in providers}
        self.calls = 0
        self.tokens = 0
        for p in providers:  # self-healing providers report model switches/discovery into the trace
            if hasattr(p, "on_event"):
                p.on_event = self.tracer.event

    def reset_breakers(self) -> None:
        for b in self.breakers.values():
            b.success()

    def _has_alternative(self, p: Provider) -> bool:
        return any(q.name != p.name and self.breakers[q.name].allow() for q in self.providers)

    def _call_once(self, p: Provider, system: str, user: str) -> str:
        for attempt in range(self.max_retries + 1):
            if self.calls >= self.max_calls:
                raise BudgetExceeded(f"LLM call budget of {self.max_calls} reached")
            waited = self.buckets[p.name].acquire()
            self.calls += 1
            t0 = time.monotonic()
            try:
                text, toks = p.complete(system, user, self.timeout_s)
                self.tokens += toks
                self.breakers[p.name].success()
                self.tracer.event("llm.call", provider=p.name, attempt=attempt, ok=True, tokens=toks,
                                  latency_ms=round((time.monotonic() - t0) * 1000), throttled_s=round(waited, 2))
                return text
            except ProviderError as e:
                self.tracer.event("llm.call", provider=p.name, attempt=attempt, ok=False, status=e.status,
                                  error=str(e)[:200], latency_ms=round((time.monotonic() - t0) * 1000))
                # 401/403/404 => misconfigured: open breaker immediately, don't retry.
                if not e.retryable:
                    self.breakers[p.name].failure(hard=True)
                    raise
                # Rate-limited while another provider is healthy: fail over NOW instead of sleeping and
                # re-asking (a real benchmark run burned 3 calls per fix this way). Bench the provider for
                # as long as it asked, or an hour if its daily quota is gone.
                if e.status == 429 and self._has_alternative(p):
                    text = str(e).lower().replace("_", "").replace(" ", "")
                    # daily cap or no free quota at all (real Gemini text: "You exceeded your current quota,
                    # please check your plan and billing details") -> bench for an hour, not a minute
                    exhausted = any(k in text for k in ("perday", "currentquota", "billing", "limit:0"))
                    cool = 3600.0 if exhausted else float(e.retry_after or 60)
                    self.breakers[p.name].trip(cool)
                    self.tracer.event("llm.rate_limited_failover", provider=p.name, cooldown_s=cool)
                    raise
                if e.status is None and self._has_alternative(p):  # network error / read timeout
                    self.breakers[p.name].trip(120.0)
                    self.tracer.event("llm.timeout_failover", provider=p.name, cooldown_s=120.0)
                    raise
                self.breakers[p.name].failure()
                if attempt == self.max_retries or not self.breakers[p.name].allow():
                    raise
                delay = e.retry_after if e.retry_after is not None else min(30.0, 2 ** attempt + random.random())
                self.sleep(delay)
        raise AssertionError("unreachable")

    def structured(self, schema: Type[T], system: str, user: str, purpose: str = "") -> T:
        schema_hint = json.dumps(schema.model_json_schema())
        sys_full = (f"{system}\n\nRespond with ONE JSON object only, no prose, matching this JSON schema:\n"
                    f"{schema_hint}")
        errors: list[str] = []
        with self.tracer.span("llm.structured", purpose=purpose, schema=schema.__name__) as res:
            for p in self.providers:
                if not self.breakers[p.name].allow():
                    errors.append(f"{p.name}: circuit open")
                    continue
                prompt = user
                for repair in range(2):  # original + one self-repair
                    try:
                        raw = self._call_once(p, sys_full, prompt)
                    except BudgetExceeded:
                        raise
                    except ProviderError as e:
                        errors.append(f"{p.name}: {e}")
                        break
                    try:
                        out = schema.model_validate_json(extract_json(raw))
                        res.update(provider=p.name, repaired=bool(repair))
                        return out
                    except (ValidationError, ValueError) as e:
                        self.tracer.event("llm.invalid_output", provider=p.name, error=str(e)[:300])
                        errors.append(f"{p.name}: invalid output")
                        prompt = (f"{user}\n\nYour previous reply was invalid: {str(e)[:500]}\n"
                                  f"Previous reply:\n{raw[:2000]}\nReturn corrected JSON only.")
            res.update(errors=errors)
            raise LLMUnavailable("; ".join(errors) or "no providers configured")
