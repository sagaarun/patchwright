"""Runtime configuration. Everything is overridable by env var so CI and local runs share code."""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env_int(key: str, default: int) -> int:
    try:
        return int(os.environ.get(key, default))
    except ValueError:
        return default


@dataclass(frozen=True)
class Budget:
    max_fix_attempts: int = field(default_factory=lambda: _env_int("PW_MAX_FIX_ATTEMPTS", 3))
    max_escalations: int = field(default_factory=lambda: _env_int("PW_MAX_ESCALATIONS", 4))
    max_llm_calls: int = field(default_factory=lambda: _env_int("PW_MAX_LLM_CALLS", 24))
    llm_outage_waits: int = field(default_factory=lambda: _env_int("PW_LLM_OUTAGE_WAITS", 2))
    llm_outage_wait_s: int = field(default_factory=lambda: _env_int("PW_LLM_OUTAGE_WAIT_S", 60))
    max_wall_s: int = field(default_factory=lambda: _env_int("PW_MAX_WALL_S", 1800))
    max_proofs: int = field(default_factory=lambda: _env_int("PW_MAX_PROOFS", 2))
    proof_attempts: int = field(default_factory=lambda: _env_int("PW_PROOF_ATTEMPTS", 3))
    test_timeout_s: int = field(default_factory=lambda: _env_int("PW_TEST_TIMEOUT_S", 600))


@dataclass(frozen=True)
class Guardrails:
    max_edits_per_fix: int = 8
    max_changed_lines: int = 120
    forbid_test_edits: bool = True
    allowed_suffixes: tuple[str, ...] = (".py", ".cfg", ".toml", ".ini", ".txt")


@dataclass(frozen=True)
class Settings:
    budget: Budget = field(default_factory=Budget)
    guardrails: Guardrails = field(default_factory=Guardrails)
    runs_dir: str = field(default_factory=lambda: os.environ.get("PW_RUNS_DIR", "runs"))
    prove: bool = field(default_factory=lambda: os.environ.get("PW_PROVE", "1") == "1")
    use_venv: bool = field(default_factory=lambda: os.environ.get("PW_USE_VENV", "1") == "1")
