"""Self-healing provider adapters. Each returns (text, tokens_used) or raises ProviderError.

All providers here have free tiers. Free-tier model line-ups change constantly (a real run hit
`llama-3.3-70b-versatile ... model_not_found` on Groq and `503 high demand` on Gemini), so
providers never trust a hard-coded model name:

  * 404 / model not found  -> query the provider's model-list API, pick the best available
                              chat model, switch to it permanently for this run
  * 503 / 529 overloaded   -> fail over to the next-best model on the SAME provider immediately
                              (cheaper than burning retries on an overloaded model)
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Callable, Optional, Protocol

import requests


class ProviderError(Exception):
    def __init__(self, msg: str, status: Optional[int] = None, retry_after: Optional[float] = None,
                 retryable: bool = False):
        super().__init__(msg)
        self.status = status
        self.retry_after = retry_after
        self.retryable = retryable


class Provider(Protocol):
    name: str
    rpm: int

    def complete(self, system: str, user: str, timeout: float) -> tuple[str, int]: ...


def _raise_for(resp: requests.Response, name: str) -> None:
    if resp.status_code < 400:
        return
    ra = resp.headers.get("retry-after")
    try:
        retry_after = float(ra) if ra else None
    except ValueError:
        retry_after = None
    retryable = resp.status_code in (408, 409, 429) or resp.status_code >= 500
    raise ProviderError(f"{name} HTTP {resp.status_code}: {resp.text[:300]}", resp.status_code,
                        retry_after, retryable)


def _is_model_missing(e: ProviderError) -> bool:
    return e.status == 404 or (e.status == 400 and "model" in str(e).lower() and "not" in str(e).lower())


def _is_overloaded(e: ProviderError) -> bool:
    return e.status in (503, 529)


# ---- model ranking (pure functions, unit-tested) ---------------------------------------------------
_NON_CHAT = re.compile(r"whisper|tts|guard|embed|compound|playai|vision|image|audio|live|transcri|moderation"
                       r"|orpheus|distil|aqa|learnlm", re.I)


def _size_b(model_id: str) -> float:
    m = re.findall(r"(\d+(?:\.\d+)?)b\b", model_id.lower())
    return max((float(x) for x in m), default=0.0)


def rank_openai_models(ids: list[str]) -> list[str]:
    """Largest general chat models first: bigger open models fix code noticeably better."""
    chat = [i for i in ids if not _NON_CHAT.search(i)]
    return sorted(chat, key=lambda i: (-_size_b(i), "preview" in i, i))


def rank_gemini_models(models: list[dict]) -> list[str]:
    """Known Flash family first (best free-tier limits), newest stable before preview, lite as fallback.
    Unrecognised families (codename/experimental models, e.g. 'gemini-4-argon' seen in a real run) go last:
    a high version number alone is no evidence a model is usable on the free tier."""
    out = []
    for m in models:
        name = m.get("name", "").removeprefix("models/")
        if "generateContent" not in m.get("supportedGenerationMethods", []):
            continue
        if "gemini" not in name or _NON_CHAT.search(name) or "thinking" in name:
            continue
        ver = re.search(r"gemini-(\d+(?:\.\d+)?)", name)
        family = 0 if "flash" in name and "lite" not in name else 1 if "lite" in name else 2 if "pro" in name else 3
        out.append((
            family,
            ("preview" in name or "exp" in name),
            -(float(ver.group(1)) if ver else 0.0),
            name,
        ))
    return [t[-1] for t in sorted(out)]


# ---- base class -------------------------------------------------------------------------------------
@dataclass
class _SelfHealing:
    name: str
    model: str
    rpm: int
    max_model_hops: int = 2
    on_event: Callable[..., None] = field(default=lambda *a, **k: None, repr=False)
    _ranked: Optional[list[str]] = field(default=None, init=False, repr=False)

    def _list_models(self) -> list[str]:  # pragma: no cover - overridden
        raise NotImplementedError

    def _complete_with(self, model: str, system: str, user: str, timeout: float) -> tuple[str, int]:
        raise NotImplementedError  # pragma: no cover

    def ranked_models(self) -> list[str]:
        if self._ranked is None:
            try:
                self._ranked = self._list_models()
                self.on_event("llm.models_discovered", provider=self.name, models=self._ranked[:8])
            except Exception as e:  # discovery is best-effort
                self.on_event("llm.models_discovery_failed", provider=self.name, error=str(e)[:200])
                self._ranked = []
        return self._ranked

    def complete(self, system: str, user: str, timeout: float) -> tuple[str, int]:
        tried: list[str] = []
        model = self.model
        for _ in range(self.max_model_hops + 1):
            tried.append(model)
            try:
                return self._complete_with(model, system, user, timeout)
            except ProviderError as e:
                missing, overloaded = _is_model_missing(e), _is_overloaded(e)
                if not (missing or overloaded):
                    raise
                nxt = next((m for m in self.ranked_models() if m not in tried), None)
                if nxt is None:
                    raise
                if missing:  # permanent: never ask for the dead model again this run
                    self.model = nxt
                self.on_event("llm.model_switch", provider=self.name, frm=model, to=nxt,
                              reason="model_not_found" if missing else f"overloaded_{e.status}",
                              permanent=missing)
                model = nxt
        raise ProviderError(f"{self.name}: all models tried ({', '.join(tried)})", 503, retryable=True)


@dataclass
class OpenAICompatible(_SelfHealing):
    """Groq, OpenRouter (':free' models), Cerebras, GitHub Models, local Ollama all speak this."""
    base_url: str = ""
    api_key: str = ""
    json_mode: bool = True

    def _list_models(self) -> list[str]:
        r = requests.get(f"{self.base_url}/models", timeout=20,
                         headers={"Authorization": f"Bearer {self.api_key}"})
        _raise_for(r, self.name)
        ids = [m["id"] for m in r.json().get("data", []) if m.get("active", True)]
        if "openrouter.ai" in self.base_url:  # $0 budget: never let discovery pick a paid model
            ids = [i for i in ids if i.endswith(":free")]
        return rank_openai_models(ids)

    def _complete_with(self, model: str, system: str, user: str, timeout: float) -> tuple[str, int]:
        body = {
            "model": model,
            "temperature": 0.1,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        if self.json_mode:
            body["response_format"] = {"type": "json_object"}
        try:
            r = requests.post(f"{self.base_url}/chat/completions", json=body, timeout=timeout,
                              headers={"Authorization": f"Bearer {self.api_key}"})
        except requests.RequestException as e:
            raise ProviderError(f"{self.name} network: {e}", retryable=True) from e
        _raise_for(r, self.name)
        data = r.json()
        try:
            text = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as e:
            raise ProviderError(f"{self.name} malformed response", retryable=True) from e
        return text, int((data.get("usage") or {}).get("total_tokens", 0))


GEMINI_API = "https://generativelanguage.googleapis.com/v1beta"


@dataclass
class Gemini(_SelfHealing):
    api_key: str = ""

    def _list_models(self) -> list[str]:
        r = requests.get(f"{GEMINI_API}/models", params={"pageSize": 200}, timeout=20,
                         headers={"x-goog-api-key": self.api_key})
        _raise_for(r, self.name)
        return rank_gemini_models(r.json().get("models", []))

    def _complete_with(self, model: str, system: str, user: str, timeout: float) -> tuple[str, int]:
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
        }
        try:
            r = requests.post(f"{GEMINI_API}/models/{model}:generateContent", json=body, timeout=timeout,
                              headers={"x-goog-api-key": self.api_key})
        except requests.RequestException as e:
            raise ProviderError(f"{self.name} network: {e}", retryable=True) from e
        _raise_for(r, self.name)
        data = r.json()
        try:
            text = "".join(p.get("text", "") for p in data["candidates"][0]["content"]["parts"])
        except (KeyError, IndexError, TypeError) as e:
            raise ProviderError(f"{self.name} empty/blocked response", retryable=True) from e
        return text, int((data.get("usageMetadata") or {}).get("totalTokenCount", 0))


def providers_from_env() -> list[Provider]:
    """Priority order comes from PW_PROVIDER_ORDER (default: groq first). In real runs Groq's free tier answered
    ~0.9s at 88-100% success while Gemini's free quota was exhausted; the router fails over either way."""
    made: dict[str, Provider] = {}
    if k := os.environ.get("GEMINI_API_KEY"):
        made["gemini"] = Gemini(name="gemini", model=os.environ.get("PW_GEMINI_MODEL", "gemini-flash-latest"),
                                rpm=int(os.environ.get("PW_GEMINI_RPM", 10)), api_key=k)
    if k := os.environ.get("GROQ_API_KEY"):
        made["groq"] = OpenAICompatible(name="groq", model=os.environ.get("PW_GROQ_MODEL", "openai/gpt-oss-120b"),
                                        rpm=int(os.environ.get("PW_GROQ_RPM", 30)),
                                        base_url="https://api.groq.com/openai/v1", api_key=k)
    if k := os.environ.get("OPENROUTER_API_KEY"):
        made["openrouter"] = OpenAICompatible(name="openrouter",
                                              model=os.environ.get("PW_OPENROUTER_MODEL", "openrouter/free"),
                                              rpm=int(os.environ.get("PW_OPENROUTER_RPM", 20)),
                                              base_url="https://openrouter.ai/api/v1", api_key=k, json_mode=False)
    if base := os.environ.get("OLLAMA_BASE_URL"):  # e.g. http://localhost:11434/v1
        made["ollama"] = OpenAICompatible(name="ollama", model=os.environ.get("PW_OLLAMA_MODEL", "qwen2.5-coder:7b"),
                                          rpm=1000, base_url=base, api_key="ollama", json_mode=False)
    order = [x.strip() for x in os.environ.get("PW_PROVIDER_ORDER", "groq,gemini,openrouter,ollama").split(",")]
    return [made[n] for n in order if n in made] + [p for n, p in made.items() if n not in order]
