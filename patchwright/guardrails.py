"""Hard safety checks applied to every LLM-proposed edit BEFORE it touches disk.

The agent is allowed to change application code to adapt to a new dependency API. It is never
allowed to make tests pass by editing the tests, touch files outside the repo, or emit secrets.
"""
from __future__ import annotations

import os
import re

from .config import Guardrails
from .models import Edit

_SECRET = re.compile(
    r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|gh[ousr]_[A-Za-z0-9]{36}|AIza[0-9A-Za-z_-]{35}"
    r"|sk-[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
_DANGEROUS = re.compile(r"\b(os\.system|subprocess\.|eval\(|exec\(|__import__\(|shutil\.rmtree)")
# Security regressions: a "fix" that makes tests pass by re-opening a hole is rejected.
_INSECURE = {
    "unsafe YAML loader": re.compile(r"yaml\.(unsafe_load|full_load)\b|Loader\s*=\s*yaml\.(Unsafe|Full)?Loader\b"),
    "TLS verification disabled": re.compile(r"verify\s*=\s*False"),
    "shell=True": re.compile(r"shell\s*=\s*True"),
    "pickle deserialisation": re.compile(r"\bpickle\.loads?\("),
    "Jinja autoescape disabled": re.compile(r"autoescape\s*=\s*False"),
    "debug mode enabled": re.compile(r"debug\s*=\s*True"),
    "JWT signature verification disabled": re.compile(r"[\"']verify_signature[\"']\s*:\s*False|verify\s*=\s*False"),
    "JWT 'none' algorithm": re.compile(r"algorithms?\s*=\s*\[?\s*[\"']none[\"']", re.I),
}


class GuardrailViolation(Exception):
    pass


def is_test_path(rel: str) -> bool:
    parts = rel.replace("\\", "/").split("/")
    base = parts[-1]
    return (any(p in ("tests", "test", "testing") for p in parts[:-1])
            or base.startswith("test_") or base.endswith("_test.py") or base == "conftest.py")


def check_edits(repo: str, edits: list[Edit], g: Guardrails) -> None:
    if len(edits) > g.max_edits_per_fix:
        raise GuardrailViolation(f"too many edits ({len(edits)} > {g.max_edits_per_fix})")
    root = os.path.realpath(repo)
    changed = 0
    for e in edits:
        full = os.path.realpath(os.path.join(root, e.path))
        if not full.startswith(root + os.sep):
            raise GuardrailViolation(f"path escapes repo: {e.path}")
        rel = os.path.relpath(full, root)
        if g.forbid_test_edits and is_test_path(rel):
            raise GuardrailViolation(f"editing tests is forbidden: {rel}")
        if not rel.endswith(g.allowed_suffixes):
            raise GuardrailViolation(f"file type not allowed: {rel}")
        if not os.path.isfile(full):
            raise GuardrailViolation(f"file does not exist: {rel}")
        with open(full, encoding="utf-8", errors="replace") as f:
            content = f.read()
        n = content.count(e.search) if e.search else 0
        if n != 1:
            raise GuardrailViolation(f"search text must match exactly once in {rel} (matched {n})")
        if _SECRET.search(e.replace):
            raise GuardrailViolation(f"secret-like token in edit to {rel}")
        if _DANGEROUS.search(e.replace) and not _DANGEROUS.search(e.search):
            raise GuardrailViolation(f"edit introduces dangerous call in {rel}")
        for label, pat in _INSECURE.items():
            if pat.search(e.replace) and not pat.search(e.search):
                raise GuardrailViolation(f"security regression ({label}) introduced in {rel}")
        changed += max(e.search.count("\n"), e.replace.count("\n")) + 1
    if changed > g.max_changed_lines:
        raise GuardrailViolation(f"diff too large ({changed} lines > {g.max_changed_lines})")


def apply_edits(repo: str, edits: list[Edit], g: Guardrails) -> None:
    check_edits(repo, edits, g)  # all-or-nothing: validate every edit before writing any
    for e in edits:
        full = os.path.join(repo, e.path)
        with open(full, encoding="utf-8") as f:
            content = f.read()
        with open(full, "w", encoding="utf-8") as f:
            f.write(content.replace(e.search, e.replace, 1))
