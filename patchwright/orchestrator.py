"""Orchestrator: an explicit, checkpointed state machine over specialised agents.

    SCAN -> PLAN -> BASELINE -> PATCH -> VERIFY --passed--> REPORT -> DONE
                                  ^        |  \\--new test failures--> FIX --edits--> VERIFY
                                  |        |                            \\--rejected--> FIX (with feedback)
                                  +-ESCALATE<--install conflict
    any node --budget/LLM outage/unrecoverable--> REPORT (status=failed|partial) -> DONE

Design choices:
  * Only FIX uses an LLM. Everything that decides "is it fixed?" is deterministic.
  * Baseline run first, so pre-existing failing tests are never blamed on (or "fixed" by) the agent.
  * Every transition is checkpointed atomically; `resume` continues from the last finished node.
  * Failure is a first-class outcome: the run always ends in REPORT with an honest status.
"""
from __future__ import annotations

import subprocess
import time
from typing import Callable

from .agents import fixer, patcher, planner, prover, resolver, scanner
from .agents.verifier import Verifier
from .config import Settings
from .llm.router import BudgetExceeded, LLMUnavailable, Router
from .models import Node, RunState, TestOutcome, Upgrade
from .report import render_report
from .state import CheckpointStore
from .trace import Tracer


class Orchestrator:
    def __init__(self, state: RunState, settings: Settings, store: CheckpointStore, tracer: Tracer,
                 router: Router, verifier: Verifier, osv: scanner.OSVClient, index=None):
        self.s = state
        self.cfg = settings
        self.store = store
        self.tracer = tracer
        self.router = router
        self.verifier = verifier
        self.osv = osv
        self.index = index
        self.sleep = time.sleep  # injectable for tests
        self.handlers: dict[Node, Callable[[], Node]] = {
            Node.SCAN: self._scan, Node.PLAN: self._plan, Node.BASELINE: self._baseline,
            Node.PATCH: self._patch, Node.VERIFY: self._verify, Node.FIX: self._fix,
            Node.ESCALATE: self._escalate, Node.PROVE: self._prove, Node.REPORT: self._report,
        }

    # ---- driver -------------------------------------------------------------------------------
    def run(self) -> RunState:
        if not self.s.started_at:
            self.s.started_at = time.time()
        self.tracer.event("run.start", node=self.s.node.value, resumed=bool(self.s.history))
        while self.s.node not in (Node.DONE, Node.FAILED):
            node = self.s.node
            if node != Node.REPORT and time.time() - self.s.started_at > self.cfg.budget.max_wall_s:
                self._fail(f"wall-clock budget of {self.cfg.budget.max_wall_s}s exceeded")
                continue
            with self.tracer.span(f"node.{node.value}") as res:
                try:
                    nxt = self.handlers[node]()
                except BudgetExceeded as e:
                    nxt = self._fail(str(e))
                except LLMUnavailable as e:
                    nxt = self._on_llm_outage(node, e)
                except Exception as e:  # unexpected bug: record it, still produce a report
                    self.tracer.event("run.exception", node=node.value, error=f"{type(e).__name__}: {e}")
                    nxt = self._fail(f"internal error in {node.value}: {type(e).__name__}: {e}")
                res.update(next=nxt.value)
            self.s.history.append(f"{node.value}->{nxt.value}")
            self.s.node = nxt
            self.s.llm_calls, self.s.llm_tokens = self.router.calls, self.router.tokens
            self.store.save(self.s)
        self.tracer.event("run.end", status=self.s.status, llm_calls=self.s.llm_calls,
                          duration_s=round(time.time() - self.s.started_at, 1))
        return self.s

    def _on_llm_outage(self, node: Node, e: Exception) -> Node:
        """Every provider failed at once (e.g. Gemini 503 'high demand' + Groq misconfigured).
        Free tiers recover within minutes, so wait and retry the SAME step a bounded number of
        times; the failed round does not count as a fix attempt."""
        b = self.cfg.budget
        if node != Node.FIX or self.s.llm_outage_waits >= b.llm_outage_waits:
            return self._fail(f"all LLM providers unavailable: {e}")
        self.s.llm_outage_waits += 1
        self.s.fix_attempts = max(0, self.s.fix_attempts - 1)
        self.tracer.event("llm.outage_wait", wait_s=b.llm_outage_wait_s, round=self.s.llm_outage_waits,
                          of=b.llm_outage_waits, cause=str(e)[:300])
        self.sleep(b.llm_outage_wait_s)
        self.router.reset_breakers()
        return Node.FIX

    def _fail(self, reason: str) -> Node:
        self.s.error = reason
        self.s.status = "partial" if self.s.applied_edits else "failed"
        self.tracer.event("run.fail", reason=reason)
        return Node.REPORT

    # ---- nodes ----------------------------------------------------------------------------------
    def _scan(self) -> Node:
        self.s.dependencies, self.s.vulnerabilities = scanner.scan(self.s.repo_path, self.osv, self.tracer)
        if not self.s.vulnerabilities:
            self.s.status = "clean"
            return Node.REPORT
        return Node.PLAN

    def _plan(self) -> Node:
        self.s.upgrades, self.s.unfixable = planner.plan(self.s.vulnerabilities, self.tracer, self.index)
        if not self.s.upgrades:
            self.s.status = "failed"
            self.s.error = "no fixed versions published for the detected vulnerabilities"
            return Node.REPORT
        return Node.BASELINE

    def _baseline(self) -> Node:
        self.s.baseline = self.verifier.verify(self.s.repo_path, "baseline")
        if self.s.baseline.outcome in (TestOutcome.INSTALL_ERROR, TestOutcome.TIMEOUT):
            return self._fail(f"repository does not build/test before any change "
                              f"({self.s.baseline.outcome.value}); refusing to attribute breakage")
        return Node.PATCH

    def _patch(self) -> Node:
        patcher.apply_upgrades(self.s.repo_path, self.s.dependencies, self.s.upgrades, self.tracer)
        return Node.VERIFY

    def _verify(self) -> Node:
        r = self.verifier.verify(self.s.repo_path, "after_patch")
        self.s.last_verify = r
        if r.outcome == TestOutcome.INSTALL_ERROR:
            return Node.ESCALATE
        if r.outcome == TestOutcome.TIMEOUT:
            return self._fail("test suite timed out after upgrade")
        if r.outcome == TestOutcome.NO_TESTS or self.s.baseline.outcome == TestOutcome.NO_TESTS:
            self.s.status = "fixed_unverified"
            return Node.REPORT
        new = r.new_failures(self.s.baseline)
        self.tracer.event("verify.diff", new_failures=[f.test_id for f in new],
                          preexisting=len(r.failed) - len(new))
        if not new:
            self.s.status = "fixed"
            wants_proof = self.cfg.prove and any(u.fixes for u in self.s.upgrades) and hasattr(self.verifier, "pin")
            return Node.PROVE if wants_proof else Node.REPORT
        if self.s.fix_attempts >= self.cfg.budget.max_fix_attempts:
            return self._fail(f"{len(new)} test(s) still failing after {self.s.fix_attempts} fix attempts")
        return Node.FIX

    def _fix(self) -> Node:
        self.s.fix_attempts += 1
        failures = self.s.last_verify.new_failures(self.s.baseline)
        edits, feedback = fixer.fix(self.s.repo_path, self.router, self.s.upgrades, failures,
                                    self.cfg.guardrails, self.tracer, self.s.fix_feedback)
        self.s.fix_feedback = feedback
        if edits:
            self.s.applied_edits.extend(edits)
            return Node.VERIFY
        if self.s.fix_attempts >= self.cfg.budget.max_fix_attempts or feedback.startswith("model gave up"):
            return self._fail(f"fixer could not produce an acceptable patch: {feedback}")
        return Node.FIX

    def _escalate(self) -> Node:
        if self.s.escalations >= self.cfg.budget.max_escalations:
            return self._fail("dependency install failed at every candidate version within the escalation budget")
        # 1) dependency negotiation: another pin blocks the upgrade -> co-upgrade it minimally
        if self._co_upgrade():
            self.s.escalations += 1
            return Node.PATCH
        # 2) otherwise walk each package's version ladder
        moved = False
        for u in self.s.upgrades:
            i = u.candidates.index(u.to_version) if u.to_version in u.candidates else -1
            if i + 1 < len(u.candidates):
                nxt = u.candidates[i + 1]
                self.tracer.event("escalate", package=u.package, frm=u.to_version, to=nxt)
                u.to_version = nxt
                moved = True
        if not moved:
            return self._fail("install failed and no further candidate version to try:\n"
                              + (self.s.last_verify.log_tail[-800:] if self.s.last_verify else ""))
        self.s.escalations += 1
        return Node.PATCH

    def _co_upgrade(self) -> bool:
        log = self.s.last_verify.log_tail if self.s.last_verify else ""
        conflicts = resolver.parse_conflicts(log)
        if not conflicts or self.index is None:
            return False
        by_pkg = {u.package: u for u in self.s.upgrades}
        pinned = {d.name: d.version for d in self.s.dependencies}
        changed = False
        for c in conflicts:
            if c.package not in pinned:
                continue
            try:
                choice = resolver.choose(c, self.index.releases(c.package))
            except Exception as e:
                self.tracer.event("coupgrade.index_error", package=c.package, error=str(e)[:200])
                continue
            if choice is None:
                self.tracer.event("coupgrade.unsatisfiable", package=c.package, spec=c.spec, by=c.required_by)
                continue
            why = f"co-upgrade required by {c.required_by} (needs {c.package}{c.spec})"
            u = by_pkg.get(c.package)
            if u is None:
                u = Upgrade(package=c.package, from_version=pinned[c.package], to_version=choice, fixes=[],
                            candidates=[choice], rationale=why)
                self.s.upgrades.append(u)
                by_pkg[c.package] = u
            elif u.to_version != choice:
                u.to_version, u.rationale = choice, f"{u.rationale}; {why}"
                if choice not in u.candidates:
                    u.candidates.insert(0, choice)
            else:
                continue
            self.tracer.event("coupgrade", package=c.package, frm=c.pinned, to=choice, by=c.required_by,
                              spec=c.spec)
            changed = True
        return changed

    def _prove(self) -> Node:
        """Additive evidence only: nothing in here may turn a verified fix into a failure."""
        b = self.cfg.budget
        done = {p.package for p in self.s.proofs}
        targets = [u for u in self.s.upgrades if u.fixes and u.package not in done][: max(0, b.max_proofs - len(done))]
        for u in targets:
            vulns = [v for v in self.s.vulnerabilities if v.package == u.package]
            try:
                p = prover.prove(self.s.repo_path, self.router, self.verifier, u, vulns, self.tracer, b.proof_attempts,
                                 wait_s=b.llm_outage_wait_s / 2)
            except Exception as e:  # incl. budget exhaustion: record, never fail the run
                self.tracer.event("prover.error", package=u.package, error=f"{type(e).__name__}: {e}"[:300])
                from .models import Proof
                p = Proof(package=u.package, old_version=u.from_version, new_version=u.to_version,
                          status="skipped", reason=f"{type(e).__name__}: {str(e)[:200]}")
            self.s.proofs.append(p)
            if p.status == "proven" and p.test_path not in self.s.added_files:
                self.s.added_files.append(p.test_path)
            self.store.save(self.s)  # checkpoint between packages
        return Node.REPORT

    def _report(self) -> Node:
        if self.s.status == "running":
            self.s.status = "failed"
        diff = ""
        try:
            diff = subprocess.run(["git", "diff"], cwd=self.s.repo_path, capture_output=True, text=True,
                                  timeout=30).stdout
        except Exception:
            pass
        self.s.report_md = render_report(self.s, diff)
        return Node.DONE
