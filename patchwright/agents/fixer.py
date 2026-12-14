"""Fixer agent (LLM): adapts application code to the upgraded dependency's API.

Context is built deterministically and kept small (free-tier token limits): only the failing
tracebacks, the repo source files those tracebacks point at, and the upgrade being applied.
Every proposal passes through guardrails before it is written; rejected proposals are fed back.
"""
from __future__ import annotations

import os
import re

from ..config import Guardrails
from ..guardrails import GuardrailViolation, apply_edits, is_test_path
from ..llm.router import Router
from ..models import Edit, FailedTest, FixProposal, Upgrade
from ..trace import NullTracer, Tracer

SYSTEM = """You are a senior Python engineer fixing breakage caused by a SECURITY dependency upgrade.
Rules:
- The upgraded versions are mandatory. Never downgrade or unpin them.
- Change application code only. You may READ tests but you must NEVER edit test files.
- Make the smallest correct change. Prefer the new library API over shims.
- Each edit's `search` must be copied EXACTLY from the file shown, including whitespace, and be unique.
- If the failures are unrelated to the upgrade or you cannot fix them safely, set give_up=true."""

_FILE_REF = re.compile(r'(?:File "([^"]+)", line (\d+))|(?:^([\w./\\-]+\.py):(\d+):)', re.M)
MAX_FILE_CHARS = 6000
MAX_CONTEXT_CHARS = 24000


def referenced_files(repo: str, failures: list[FailedTest]) -> list[str]:
    root = os.path.realpath(repo)
    seen: list[str] = []
    for f in failures:
        for m in _FILE_REF.finditer(f.traceback):
            p = m.group(1) or m.group(3)
            full = os.path.realpath(p if os.path.isabs(p) else os.path.join(root, p))
            if full.startswith(root + os.sep) and os.path.isfile(full) and "site-packages" not in full:
                rel = os.path.relpath(full, root)
                if rel not in seen:
                    seen.append(rel)
    # source files first (what we may edit), then tests (read-only context)
    return sorted(seen, key=is_test_path)


def build_prompt(repo: str, upgrades: list[Upgrade], failures: list[FailedTest], feedback: str = "") -> str:
    parts = ["## Upgrades applied (mandatory)"]
    parts += [f"- {u.package}: {u.from_version} -> {u.to_version} (fixes {', '.join(u.fixes)})" for u in upgrades]
    parts.append("\n## New test failures (did not fail before the upgrade)")
    for f in failures[:6]:
        parts.append(f"### {f.test_id}\n{f.message}\n```\n{f.traceback[-2500:]}\n```")
    parts.append("\n## Relevant files")
    budget = MAX_CONTEXT_CHARS - sum(len(p) for p in parts)
    for rel in referenced_files(repo, failures):
        with open(os.path.join(repo, rel), encoding="utf-8", errors="replace") as fh:
            body = fh.read()[:MAX_FILE_CHARS]
        tag = " (TEST - read only)" if is_test_path(rel) else ""
        chunk = f"### {rel}{tag}\n```python\n{body}\n```"
        if len(chunk) > budget:
            break
        parts.append(chunk)
        budget -= len(chunk)
    if feedback:
        parts.append(f"\n## Your previous proposal was rejected\n{feedback}")
    return "\n".join(parts)


def fix(repo: str, router: Router, upgrades: list[Upgrade], failures: list[FailedTest], g: Guardrails,
        tracer: Tracer | None = None, feedback: str = "") -> tuple[list[Edit], str]:
    """Returns (applied_edits, feedback_for_next_round). Empty edits + feedback => rejected/give-up."""
    tracer = tracer or NullTracer()
    with tracer.span("agent.fixer") as res:
        proposal = router.structured(FixProposal, SYSTEM, build_prompt(repo, upgrades, failures, feedback),
                                     purpose="fix")
        res.update(rationale=proposal.rationale[:400], edits=len(proposal.edits), give_up=proposal.give_up)
        if proposal.give_up or not proposal.edits:
            return [], "model gave up: " + proposal.rationale[:300]
        try:
            apply_edits(repo, proposal.edits, g)
        except GuardrailViolation as e:
            tracer.event("guardrail.blocked", reason=str(e))
            res.update(blocked=str(e))
            return [], f"Guardrail rejected your edits: {e}"
        res.update(files=sorted({e.path for e in proposal.edits}))
        return proposal.edits, ""
