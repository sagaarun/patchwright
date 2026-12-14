"""Thin provider adapters. Each returns (text, tokens_used) or raises ProviderError.

All providers here have free tiers (no card required at time of writing). Model names are env-
configurable because free-tier model line-ups change often - check each console's limits page.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional, Protocol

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


@dataclass
class OpenAICompatible:
    """Groq, OpenRouter (':free' models), Cerebras, GitHub Models, local Ollama all speak this."""
    name: str
    base_url: str
    api_key: str
    model: str
    rpm: int = 20
    json_mode: bool = True

    def complete(self, system: str, user: str, timeout: float) -> tuple[str, int]:
        body = {
            "model": self.model,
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
        return text, int(data.get("usage", {}).get("total_tokens", 0))


@dataclass
class Gemini:
    name: str
    api_key: str
    model: str
    rpm: int = 10

    def complete(self, system: str, user: str, timeout: float) -> tuple[str, int]:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent"
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
        }
        try:
            r = requests.post(url, json=body, timeout=timeout, headers={"x-goog-api-key": self.api_key})
        except requests.RequestException as e:
            raise ProviderError(f"{self.name} network: {e}", retryable=True) from e
        _raise_for(r, self.name)
        data = r.json()
        try:
            text = "".join(p.get("text", "") for p in data["candidates"][0]["content"]["parts"])
        except (KeyError, IndexError, TypeError) as e:
            raise ProviderError(f"{self.name} empty/blocked response", retryable=True) from e
        return text, int(data.get("usageMetadata", {}).get("totalTokenCount", 0))


def providers_from_env() -> list[Provider]:
    """Priority order = list order. Configure any subset; at least one key is required for LLM steps."""
    out: list[Provider] = []
    if k := os.environ.get("GEMINI_API_KEY"):
        out.append(Gemini("gemini", k, os.environ.get("PW_GEMINI_MODEL", "gemini-flash-latest"),
                          rpm=int(os.environ.get("PW_GEMINI_RPM", 10))))
    if k := os.environ.get("GROQ_API_KEY"):
        out.append(OpenAICompatible("groq", "https://api.groq.com/openai/v1", k,
                                    os.environ.get("PW_GROQ_MODEL", "llama-3.3-70b-versatile"),
                                    rpm=int(os.environ.get("PW_GROQ_RPM", 30))))
    if k := os.environ.get("OPENROUTER_API_KEY"):
        out.append(OpenAICompatible("openrouter", "https://openrouter.ai/api/v1", k,
                                    os.environ.get("PW_OPENROUTER_MODEL", "openrouter/free"),
                                    rpm=int(os.environ.get("PW_OPENROUTER_RPM", 20)), json_mode=False))
    if base := os.environ.get("OLLAMA_BASE_URL"):  # e.g. http://localhost:11434/v1
        out.append(OpenAICompatible("ollama", base, "ollama", os.environ.get("PW_OLLAMA_MODEL", "qwen2.5-coder:7b"),
                                    rpm=1000, json_mode=False))
    return out
