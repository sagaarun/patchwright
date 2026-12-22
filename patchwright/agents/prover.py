"""Prover agent: differential exploit verification.

Tests passing after an upgrade prove that *nothing broke*. They don't prove that *the vulnerability is gone*:
for that, every patching tool simply trusts the advisory. The Prover produces evidence instead:

    1. The LLM writes a small security test for the advisory, asserting the SAFE behaviour.
    2. On the NEW (fixed) version the test must PASS.
    3. The OLD (vulnerable) version is reinstalled into the sandbox, and the test must FAIL with an ASSERTION,
       not with an import error or a missing function. Only then has the test actually detected the
       vulnerable behaviour.
    4. The new version is restored, and the proven test ships in the PR as a permanent regression guard.

An LLM-written test is only trusted after this two-version check: an LLM is good at writing tests that
look right, and the old/new run is what separates the ones that actually detect the bug. Proof is additive
evidence. Failing to prove never downgrades a verified fix.
"""
from __future__ import annotations

import ast
import os
import re
from typing import Protocol

from ..guardrails import _DANGEROUS, _SECRET, GuardrailViolation
from ..llm.router import LLMUnavailable, Router
from ..models import ExploitTest, Proof, TestOutcome, Upgrade, VerifyResult, Vulnerability
from ..trace import NullTracer, Tracer

SYSTEM = """You are a security engineer. A Python dependency was upgraded to fix a published vulnerability.
Write ONE small pytest file that is a REGRESSION TEST for that vulnerability, exercising the library's public API
directly. The test must assert the SAFE behaviour, so it FAILS (with an assertion, or pytest.raises not raising)
on the vulnerable version and PASSES on the fixed version.
Hard rules:
- Offline and deterministic: no network, no sockets, no subprocesses, no sleeping, under 2 seconds.
- Harmless payloads only: never reference os.system, subprocess, eval/exec or file deletion, even inside strings.
  To show that object construction or code execution happens, use harmless callables (e.g. builtins.len,
  collections.OrderedDict) or a class defined in the test module.
- Use only APIs that exist in BOTH versions, so the old version fails by assertion, not by AttributeError/ImportError.
- If the vulnerability needs timing, a network, large inputs (DoS/ReDoS) or platform-specific setup, set
  feasible=false and explain why.
- At most 60 lines. Start the file with a comment naming the advisory."""

_FORBIDDEN_IMPORTS = {"socket", "subprocess", "requests", "http", "urllib.request", "ftplib", "smtplib", "shutil",
                      "ctypes", "multiprocessing", "asyncio", "telnetlib", "paramiko"}
_FORBIDDEN_TEXT = re.compile(r"os\.(remove|unlink|rmdir|rename|kill)|while\s+True|time\.sleep|\bnetwork\b\s*=")
MAX_LINES = 80


class ProofEnv(Protocol):
    def pin(self, repo: str, package: str, version: str) -> tuple[bool, str]: ...
    def run_test_file(self, repo: str, rel_path: str, label: str = "proof") -> VerifyResult: ...


def check_test_code(code: str, allowed: frozenset[str] = frozenset()) -> None:
    if len(code.splitlines()) > MAX_LINES:
        raise GuardrailViolation(f"proof test too long ({len(code.splitlines())} lines > {MAX_LINES})")
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        raise GuardrailViolation(f"proof test is not valid Python: {e}") from e
    if not any(isinstance(n, ast.FunctionDef) and n.name.startswith("test_") for n in ast.walk(tree)):
        raise GuardrailViolation("proof test defines no test_ function")
    for n in ast.walk(tree):
        names = []
        if isinstance(n, ast.Import):
            names = [a.name for a in n.names]
        elif isinstance(n, ast.ImportFrom) and n.module:
            names = [n.module]
        for name in names:
            if name.split(".")[0] in allowed:
                continue  # the package under test itself; network is still blocked at runtime
            if name in _FORBIDDEN_IMPORTS or name.split(".")[0] in _FORBIDDEN_IMPORTS - {"urllib"}:
                raise GuardrailViolation(f"proof test may not import {name} (sandbox policy: offline, no processes)")
    for pat, label in ((_DANGEROUS, "dangerous call"), (_SECRET, "secret-like token"), (_FORBIDDEN_TEXT, "forbidden operation")):
        m = pat.search(code)
        if m:
            raise GuardrailViolation(f"proof test contains {label}: {m.group(0)!r}")


def _import_names(package: str) -> frozenset[str]:
    p = package.lower()
    return frozenset({p, p.replace("-", "_")})


def is_assertion_failure(r: VerifyResult) -> tuple[bool, str]:
    """The old version must fail *because the assertion caught the vulnerable behaviour*."""
    if r.outcome != TestOutcome.TEST_FAILURE or not r.failed:
        return False, ""
    msgs = [f.message or "" for f in r.failed]
    for m in msgs:
        if m.startswith("assert") or "AssertionError" in m or "DID NOT RAISE" in m:
            return True, m[:300]
    return False, (msgs[0] if msgs else "")[:300]


def proof_path(repo: str, package: str) -> str:
    safe = re.sub(r"[^a-z0-9]+", "_", package.lower())
    folder = "tests" if os.path.isdir(os.path.join(repo, "tests")) else ""
    return os.path.join(folder, f"test_security_{safe}.py") if folder else f"test_security_{safe}.py"


MAX_ADVISORIES = 5
MAX_PROMPT_CHARS = 6000


def select_advisories(vulns: list[Vulnerability]) -> list[Vulnerability]:
    """One entry per real CVE (OSV lists the same bug as GHSA-/PYSEC-), most descriptive first, capped:
    a real run sent all of Django 3.2.0's advisories and got HTTP 413 'request too large'."""
    seen: set[str] = set()
    out: list[Vulnerability] = []
    for v in sorted(vulns, key=lambda v: (-len(v.details or v.summary), v.id)):
        keys = {v.id, *v.aliases}
        if keys & seen:
            continue
        seen |= keys
        out.append(v)
    return out[:MAX_ADVISORIES]


def build_prompt(upgrade: Upgrade, vulns: list[Vulnerability], feedback: str) -> str:
    chosen = select_advisories(vulns)
    parts = [f"Package: {upgrade.package}", f"Vulnerable version: {upgrade.from_version}",
             f"Fixed version (now installed): {upgrade.to_version}", "",
             f"## Advisories fixed by this upgrade ({len(chosen)} of {len(vulns)} shown)"]
    for v in chosen:
        cves = ", ".join(a for a in v.aliases if a.startswith("CVE-"))
        parts.append(f"### {v.id} {cves}\n{v.summary}\n{(v.details or '')[:700]}")
    parts.append("\nPick the ONE advisory that is most clearly demonstrable with a unit test. Only assert behaviour "
                 "the advisory says the FIXED version has (e.g. the exception it raises or the value it rejects); "
                 "if unsure what the fixed version does, prefer asserting that the vulnerable effect does NOT happen.")
    if feedback:
        parts.append(f"\n## Your previous attempt was rejected\n{feedback[:800]}")
    text = "\n".join(parts)
    return text if len(text) <= MAX_PROMPT_CHARS else text[:MAX_PROMPT_CHARS] + "\n[truncated]"


def prove(repo: str, router: Router, env: ProofEnv, upgrade: Upgrade, vulns: list[Vulnerability],
          tracer: Tracer | None = None, attempts: int = 3, rate_limit_waits: int = 2,
          wait_s: float = 30.0) -> Proof:
    tracer = tracer or NullTracer()
    rel = proof_path(repo, upgrade.package)
    full = os.path.join(repo, rel)
    proof = Proof(package=upgrade.package, old_version=upgrade.from_version, new_version=upgrade.to_version,
                  status="not_proven")
    feedback = ""
    with tracer.span("agent.prover", package=upgrade.package) as res:
        waits = 0
        for attempt in range(1, attempts + 1):
            proof.attempts = attempt
            t = None
            while t is None:
                try:
                    t = router.structured(ExploitTest, SYSTEM, build_prompt(upgrade, vulns, feedback), purpose="prove")
                except LLMUnavailable as e:
                    transient = "429" in str(e) or "rate" in str(e).lower() or "circuit open" in str(e)
                    if transient and waits < rate_limit_waits and "budget" not in str(e).lower():
                        waits += 1
                        tracer.event("prover.rate_limit_wait", wait_s=wait_s, round=waits)
                        router.sleep(wait_s)
                        router.reset_breakers()
                        continue
                    proof.status, proof.reason = "skipped", f"LLM unavailable: {str(e)[:200]}"
                    break
            if t is None:
                break
            proof.advisory = t.advisory
            if not t.feasible or not t.test_code.strip():
                proof.status, proof.reason = "skipped", f"not demonstrable offline: {t.rationale[:300]}"
                break
            try:
                check_test_code(t.test_code, allowed=_import_names(upgrade.package))
            except GuardrailViolation as e:
                tracer.event("guardrail.blocked", agent="prover", reason=str(e))
                feedback = f"Guardrail rejected the test: {e}"
                continue

            with open(full, "w", encoding="utf-8") as f:
                f.write(t.test_code.rstrip() + "\n")
            verdict, why = _differential(repo, rel, env, upgrade, tracer)
            tracer.event("prover.differential", package=upgrade.package, attempt=attempt, verdict=verdict, detail=why)
            if verdict == "proven":
                proof.status, proof.test_path, proof.old_failure = "proven", rel, why
                proof.reason = t.rationale[:300]
                break
            os.remove(full)
            if verdict == "env_error":
                proof.status, proof.reason = "skipped", why
                break
            feedback = why
        else:
            proof.reason = f"no test passed differential verification after {attempts} attempt(s): {feedback[:300]}"
        res.update(status=proof.status, advisory=proof.advisory, attempts=proof.attempts)
    return proof


def _differential(repo: str, rel: str, env: ProofEnv, u: Upgrade, tracer: Tracer) -> tuple[str, str]:
    new = env.run_test_file(repo, rel, "proof_new")
    if new.outcome != TestOutcome.PASSED or new.passed_count < 1:
        msg = new.failed[0].message if new.failed else new.log_tail[-300:]
        return "rejected", f"The test does not pass on the FIXED version {u.to_version}: {msg[:400]}"
    ok, log = env.pin(repo, u.package, u.from_version)
    if not ok:
        env.pin(repo, u.package, u.to_version)
        return "env_error", f"could not reinstall vulnerable {u.package}=={u.from_version} for the check"
    try:
        old = env.run_test_file(repo, rel, "proof_old")
    finally:
        restored, _ = env.pin(repo, u.package, u.to_version)
        tracer.event("prover.restore", package=u.package, version=u.to_version, ok=restored)
    if old.outcome == TestOutcome.PASSED:
        return "rejected", (f"The test also PASSES on the vulnerable version {u.from_version}, so it does not detect "
                            f"the vulnerability. Assert the behaviour that differs.")
    good, msg = is_assertion_failure(old)
    if not good:
        return "rejected", (f"On the vulnerable version {u.from_version} the test errored instead of failing an "
                            f"assertion ({msg}). Use only APIs present in both versions.")
    return "proven", msg
