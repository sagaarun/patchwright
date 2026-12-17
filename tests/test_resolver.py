from patchwright.agents.registry import Release
from patchwright.agents.resolver import Conflict, choose, parse_conflicts
from patchwright.config import Settings
from patchwright.llm.router import Router
from patchwright.models import Dependency, Node, RunState, Upgrade, VerifyResult
from patchwright.models import TestOutcome as Outcome
from patchwright.orchestrator import Orchestrator
from patchwright.state import CheckpointStore
from patchwright.trace import NullTracer

PIP_LOG = """
ERROR: Cannot install -r /tmp/repo/requirements.txt (line 1) and itsdangerous==1.1.0 because these package versions have conflicting dependencies.

The conflict is caused by:
    The user requested itsdangerous==1.1.0
    The user requested Flask==2.2.5
    flask 2.2.5 depends on itsdangerous>=2.0
    flask 2.2.5 depends on click>=8.0

To fix this you could try to:
1. loosen the range of package versions you've specified
"""


def rel(v, ok=True, pre=False):
    return Release(v, yanked=False, prerelease=pre, has_wheels=True, compatible_wheel=ok, python_ok=True)


ITSD = [rel("1.1.0"), rel("2.0.0rc1", pre=True), rel("2.0.0", ok=False), rel("2.0.1"), rel("2.2.0")]


def test_parse_conflicts_from_real_pip_output():
    assert parse_conflicts(PIP_LOG) == [Conflict("itsdangerous", "1.1.0", ">=2.0", "flask 2.2.5")]
    # click isn't pinned by the user -> not our business


def test_parse_ignores_satisfied_constraints():
    log = "The user requested idna==3.7\n    requests 2.32.0 depends on idna>=2.5"
    assert parse_conflicts(log) == []


def test_choose_minimal_installable_stable():
    assert choose(Conflict("itsdangerous", "1.1.0", ">=2.0", "flask 2.2.5"), ITSD) == "2.0.1"
    assert choose(Conflict("x", "1", ">=9", "y 1"), ITSD) is None


class Idx:
    def releases(self, name):
        return ITSD


def test_orchestrator_escalates_by_co_upgrading_blocking_pin(tmp_path):
    s = RunState(run_id="r", repo_path=str(tmp_path), node=Node.ESCALATE,
                 dependencies=[Dependency(name="flask", version="1.1.2", file="requirements.txt", line_no=1),
                               Dependency(name="itsdangerous", version="1.1.0", file="requirements.txt", line_no=2)],
                 upgrades=[Upgrade(package="flask", from_version="1.1.2", to_version="2.2.5", fixes=["GHSA-x"],
                                   candidates=["2.2.5"])],
                 last_verify=VerifyResult(outcome=Outcome.INSTALL_ERROR, log_tail=PIP_LOG))
    cfg = Settings(runs_dir=str(tmp_path / "runs"))
    o = Orchestrator(s, cfg, CheckpointStore(cfg.runs_dir), NullTracer(), Router([]), None, None, Idx())
    assert o._escalate() == Node.PATCH
    co = next(u for u in s.upgrades if u.package == "itsdangerous")
    assert (co.from_version, co.to_version, co.fixes) == ("1.1.0", "2.0.1", [])
    assert "required by flask 2.2.5" in co.rationale
    assert s.escalations == 1
