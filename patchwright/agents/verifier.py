"""Verifier agent (deterministic): the ground truth. Installs deps in an isolated venv and runs the
test suite with a hard timeout. Output is parsed from JUnit XML, never from LLM judgement.

On GitHub Actions each run is already an ephemeral VM, so the venv + subprocess timeout gives
isolation for free. Locally, run the whole CLI inside Docker for the same guarantee.
"""
from __future__ import annotations

import glob
import os
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from typing import Callable, Optional

from ..models import FailedTest, TestOutcome, VerifyResult
from ..trace import NullTracer, Tracer

Runner = Callable[[list[str], str, int], tuple[int, str]]


def default_runner(cmd: list[str], cwd: str, timeout: int) -> tuple[int, str]:
    env = {**os.environ, "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    # strip our own secrets: code under test must never see LLM/GitHub keys
    for k in list(env):
        if k.endswith(("_API_KEY", "_TOKEN")) or k in ("GITHUB_TOKEN", "GH_TOKEN"):
            env.pop(k)
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


# Proof tests are LLM-written: run them with networking disabled at the socket level, not just by policy.
NO_NETWORK_BOOT = (
    "import socket, sys\n"
    "def _blocked(*a, **k):\n"
    "    raise OSError('network access is disabled in the Patchwright proof sandbox')\n"
    "socket.socket.connect = _blocked\n"
    "socket.socket.connect_ex = _blocked\n"
    "socket.create_connection = _blocked\n"
    "import pytest\n"
    "sys.exit(pytest.main(sys.argv[1:]))\n"
)


def parse_junit(path: str) -> tuple[list[FailedTest], int]:
    root = ET.parse(path).getroot()
    failed: list[FailedTest] = []
    total = skipped = 0
    for tc in root.iter("testcase"):
        total += 1
        tid = f"{tc.get('classname', '')}::{tc.get('name', '')}"
        bad = tc.find("failure") if tc.find("failure") is not None else tc.find("error")
        if bad is not None:
            failed.append(FailedTest(test_id=tid, message=(bad.get("message") or "")[:500],
                                     traceback=(bad.text or "")[-3000:]))
        elif tc.find("skipped") is not None:
            skipped += 1
    return failed, total - len(failed) - skipped


class Verifier:
    def __init__(self, venv_dir: Optional[str] = None, use_venv: bool = True, timeout_s: int = 600,
                 runner: Runner = default_runner, tracer: Tracer | None = None):
        self.venv_dir = venv_dir or tempfile.mkdtemp(prefix="pw-venv-")
        self.use_venv = use_venv
        self.timeout_s = timeout_s
        self.run = runner
        self.tracer = tracer or NullTracer()
        self._venv_ready = False

    @property
    def python(self) -> str:
        if not self.use_venv:
            return sys.executable
        return os.path.join(self.venv_dir, "Scripts" if os.name == "nt" else "bin", "python")

    def _install(self, repo: str, deadline: float) -> tuple[bool, str]:
        logs = []
        if self.use_venv and not self._venv_ready:
            code, out = self.run([sys.executable, "-m", "venv", self.venv_dir], repo, 120)
            if code != 0:
                return False, out
            self._venv_ready = True
        steps: list[list[str]] = []
        if self.use_venv:
            steps.append([self.python, "-m", "pip", "install", "-q", "pytest"])
            for req in sorted(glob.glob(os.path.join(repo, "**", "requirements*.txt"), recursive=True)):
                # NOT quiet: pip only prints "The conflict is caused by: X depends on Y>=N" at normal
                # verbosity, and the dependency negotiator needs exactly those lines (real run:
                # flask-coupgrade failed because -q hid them). --progress-bar off keeps logs small.
                steps.append([self.python, "-m", "pip", "install", "--progress-bar", "off", "-r", req])
            if any(os.path.exists(os.path.join(repo, f)) for f in ("pyproject.toml", "setup.py")):
                steps.append([self.python, "-m", "pip", "install", "-q", "--no-deps", "-e", "."])
        for cmd in steps:
            remaining = int(deadline - time.time())
            if remaining <= 0:
                raise subprocess.TimeoutExpired(cmd, self.timeout_s)
            code, out = self.run(cmd, repo, remaining)
            logs.append(out)
            if code != 0:
                return False, out  # the failing step's own output, so the conflict report isn't truncated away
        return True, "\n".join(logs)

    # ---- operations used by the Prover for differential verification ---------------------------
    def pin(self, repo: str, package: str, version: str) -> tuple[bool, str]:
        """Install exactly package==version into the run's venv (never into the host interpreter)."""
        if not self.use_venv:
            return False, "pinning requires an isolated venv"
        try:
            code, out = self.run([self.python, "-m", "pip", "install", "--progress-bar", "off",
                                  f"{package}=={version}"], repo, self.timeout_s)
        except subprocess.TimeoutExpired:
            return False, "timeout"
        return code == 0, out[-3000:]

    def run_test_file(self, repo: str, rel_path: str, label: str = "proof") -> VerifyResult:
        with self.tracer.span(f"agent.verifier.{label}") as res:
            t0 = time.time()
            junit = os.path.join(tempfile.mkdtemp(prefix="pw-junit-"), "junit.xml")
            try:
                code, out = self.run([self.python, "-c", NO_NETWORK_BOOT, "-q", "-p", "no:cacheprovider",
                                      f"--junitxml={junit}", rel_path], repo, min(self.timeout_s, 120))
            except subprocess.TimeoutExpired:
                res.update(outcome="timeout")
                return VerifyResult(outcome=TestOutcome.TIMEOUT, duration_s=time.time() - t0)
            if not os.path.exists(junit) or code == 5:
                res.update(outcome="no_tests")
                return VerifyResult(outcome=TestOutcome.NO_TESTS, log_tail=out[-2000:], duration_s=time.time() - t0)
            failed, passed = parse_junit(junit)
            r = VerifyResult(outcome=TestOutcome.TEST_FAILURE if failed else TestOutcome.PASSED, failed=failed,
                             passed_count=passed, log_tail=out[-2000:], duration_s=time.time() - t0)
            res.update(outcome=r.outcome.value, passed=passed, failed=len(failed))
            return r

    def verify(self, repo: str, label: str = "verify") -> VerifyResult:
        with self.tracer.span(f"agent.verifier.{label}") as res:
            t0 = time.time()
            deadline = t0 + self.timeout_s
            try:
                ok, log = self._install(repo, deadline)
                if not ok:
                    r = VerifyResult(outcome=TestOutcome.INSTALL_ERROR, log_tail=log[-6000:],
                                     duration_s=time.time() - t0)
                    res.update(outcome=r.outcome.value)
                    return r
                junit = os.path.join(tempfile.mkdtemp(prefix="pw-junit-"), "junit.xml")
                code, out = self.run([self.python, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                                      f"--junitxml={junit}"], repo, max(1, int(deadline - time.time())))
            except subprocess.TimeoutExpired:
                r = VerifyResult(outcome=TestOutcome.TIMEOUT, duration_s=time.time() - t0)
                res.update(outcome=r.outcome.value)
                return r
            dur = time.time() - t0
            if code == 5:  # pytest: no tests collected
                r = VerifyResult(outcome=TestOutcome.NO_TESTS, duration_s=dur, log_tail=out[-2000:])
            elif not os.path.exists(junit):
                r = VerifyResult(outcome=TestOutcome.TEST_FAILURE, duration_s=dur, log_tail=out[-4000:],
                                 failed=[FailedTest(test_id="<collection>", traceback=out[-3000:])])
            else:
                failed, passed = parse_junit(junit)
                r = VerifyResult(outcome=TestOutcome.TEST_FAILURE if failed else TestOutcome.PASSED,
                                 failed=failed, passed_count=passed, duration_s=dur, log_tail=out[-2000:])
            res.update(outcome=r.outcome.value, passed=r.passed_count, failed=len(r.failed),
                       duration_s=round(dur, 1))
            return r
