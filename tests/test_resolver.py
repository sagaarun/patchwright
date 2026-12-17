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


# ---- full replay of benchmark run 49976747636 / flask-coupgrade --------------------------------
from patchwright.agents.verifier import Verifier
from patchwright.models import Vulnerability

QUIET_LOG = ("ERROR: Cannot install -r /tmp/case/requirements.txt (line 1) and itsdangerous==1.1.0 because these "
             "package versions have conflicting dependencies.\nERROR: ResolutionImpossible: for help visit ...")


def test_quiet_pip_output_hides_the_conflict_so_we_must_not_use_q():
    assert parse_conflicts(QUIET_LOG) == []   # what the real run saw: nothing to negotiate with
    seen = []

    def runner(cmd, cwd, timeout):
        seen.append(cmd)
        return (1, PIP_LOG) if "-r" in cmd else (0, "")

    import os
    import tempfile
    d = tempfile.mkdtemp()
    open(os.path.join(d, "requirements.txt"), "w").write("flask==2.2.5\n")
    r = Verifier(use_venv=True, runner=runner, timeout_s=60).verify(d)
    req_cmd = next(c for c in seen if "-r" in c)
    assert "-q" not in req_cmd
    assert parse_conflicts(r.log_tail)  # the negotiator can now see the conflict


MARKUP_LOG = """The conflict is caused by:
    The user requested MarkupSafe==2.0.1
    werkzeug 3.1.9 depends on MarkupSafe>=2.1.1"""


class ScriptedVerifier:
    def __init__(self, results):
        self.results = results

    def verify(self, repo, label="verify"):
        return self.results.pop(0)


class MultiIdx:
    def releases(self, name):
        return {"itsdangerous": ITSD,
                "markupsafe": [rel("2.0.1", ok=False), rel("2.1.1"), rel("3.0.2")]}.get(name, [])


def test_flask_scenario_negotiates_two_pins_then_verifies(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "Flask==1.1.2\nWerkzeug==1.0.1\nMarkupSafe==2.0.1\nitsdangerous==1.1.0\n")
    ok = VerifyResult(outcome=Outcome.PASSED, passed_count=1)
    verifier = ScriptedVerifier([
        ok,                                                                        # baseline
        VerifyResult(outcome=Outcome.INSTALL_ERROR, log_tail=PIP_LOG),             # needs itsdangerous
        VerifyResult(outcome=Outcome.INSTALL_ERROR, log_tail=MARKUP_LOG),          # then markupsafe
        ok,                                                                        # installs + passes
    ])

    class OSV:
        def vulns_for(self, deps):
            return [Vulnerability(id="GHSA-f", package="flask", current_version="1.1.2", fixed_versions=["2.2.5"]),
                    Vulnerability(id="GHSA-w", package="werkzeug", current_version="1.0.1",
                                  fixed_versions=["3.1.9"])]

    cfg = Settings(runs_dir=str(tmp_path / "runs"))
    s = RunState(run_id="r", repo_path=str(tmp_path))
    o = Orchestrator(s, cfg, CheckpointStore(cfg.runs_dir), NullTracer(), Router([]), verifier, OSV(), MultiIdx())
    s = o.run()
    assert s.status == "fixed", s.error
    req = (tmp_path / "requirements.txt").read_text()
    assert "itsdangerous==2.0.1" in req and "MarkupSafe==2.1.1" in req and "Flask==2.2.5" in req
    assert s.escalations == 2
    assert "co-upgrade" in s.report_md
