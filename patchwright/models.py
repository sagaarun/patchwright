"""Typed data contracts shared by every agent. All inter-agent data is validated here."""
from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class Dependency(BaseModel):
    name: str
    version: str
    file: str
    line_no: int


class Vulnerability(BaseModel):
    id: str
    package: str
    current_version: str
    summary: str = ""
    details: str = ""
    fixed_versions: list[str] = Field(default_factory=list)
    aliases: list[str] = Field(default_factory=list)
    affected_versions: list[str] = Field(default_factory=list)  # explicit list from OSV, if given


class Upgrade(BaseModel):
    package: str
    from_version: str
    to_version: str
    fixes: list[str]
    candidates: list[str] = Field(default_factory=list)  # escalation ladder, in preference order
    rationale: str = ""


class TestOutcome(str, Enum):
    PASSED = "passed"
    TEST_FAILURE = "test_failure"
    INSTALL_ERROR = "install_error"
    TIMEOUT = "timeout"
    NO_TESTS = "no_tests"


class FailedTest(BaseModel):
    test_id: str
    message: str = ""
    traceback: str = ""


class VerifyResult(BaseModel):
    outcome: TestOutcome
    failed: list[FailedTest] = Field(default_factory=list)
    passed_count: int = 0
    duration_s: float = 0.0
    log_tail: str = ""

    def new_failures(self, baseline: Optional["VerifyResult"]) -> list[FailedTest]:
        """Failures that did NOT already exist before we touched anything."""
        if baseline is None:
            return self.failed
        pre = {f.test_id for f in baseline.failed}
        return [f for f in self.failed if f.test_id not in pre]


class Edit(BaseModel):
    path: str = Field(description="Repo-relative file path")
    search: str = Field(description="Exact text currently in the file, must match once")
    replace: str


class FixProposal(BaseModel):
    rationale: str
    edits: list[Edit] = Field(default_factory=list, max_length=8)
    give_up: bool = False


class ExploitTest(BaseModel):
    feasible: bool = Field(description="false if this vulnerability cannot be shown by a small offline unit test")
    advisory: str = Field(default="", description="the advisory/CVE id this test targets")
    rationale: str = Field(description="what vulnerable behaviour the test checks, and why it differs between versions")
    test_code: str = Field(default="", description="a complete pytest file")


class Proof(BaseModel):
    package: str
    old_version: str
    new_version: str
    status: str                      # proven | not_proven | skipped
    advisory: str = ""
    test_path: str = ""
    old_failure: str = ""            # the assertion message seen on the vulnerable version
    reason: str = ""
    attempts: int = 0


class Node(str, Enum):
    SCAN = "scan"
    PLAN = "plan"
    BASELINE = "baseline"
    PATCH = "patch"
    VERIFY = "verify"
    FIX = "fix"
    ESCALATE = "escalate"
    PROVE = "prove"
    REPORT = "report"
    DONE = "done"
    FAILED = "failed"


class RunState(BaseModel):
    """Single source of truth for a run. Checkpointed after every node -> crash-resumable."""
    run_id: str
    repo_path: str
    node: Node = Node.SCAN
    dependencies: list[Dependency] = Field(default_factory=list)
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    upgrades: list[Upgrade] = Field(default_factory=list)
    baseline: Optional[VerifyResult] = None
    last_verify: Optional[VerifyResult] = None
    fix_attempts: int = 0
    escalations: int = 0
    llm_outage_waits: int = 0
    applied_edits: list[Edit] = Field(default_factory=list)
    fix_feedback: str = ""
    unfixable: list[str] = Field(default_factory=list)
    status: str = "running"  # running | fixed | fixed_unverified | partial | failed | clean
    history: list[str] = Field(default_factory=list)
    proofs: list[Proof] = Field(default_factory=list)
    added_files: list[str] = Field(default_factory=list)  # new files the PR must include (proof tests)  # node transitions, for the trace viewer
    llm_calls: int = 0
    llm_tokens: int = 0
    started_at: float = 0.0
    error: Optional[str] = None
    report_md: Optional[str] = None
