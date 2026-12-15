"""Regression tests built from a REAL failed run (gh-49587884578):
PyYAML 5.3 -> 5.4 chosen from OSV data, but 5.4 has no cp311 wheel and its sdist no longer builds."""
from packaging.tags import Tag

from patchwright.agents.planner import plan
from patchwright.agents.registry import PyPIIndex, Release, wheel_compatible
from patchwright.models import Vulnerability

CP311_LINUX = frozenset({Tag("cp311", "cp311", "manylinux_2_17_x86_64"), Tag("py3", "none", "any")})

PYPI_PYYAML = {"releases": {
    "5.3": [{"filename": "PyYAML-5.3.tar.gz", "packagetype": "sdist"}],
    "5.3.1": [{"filename": "PyYAML-5.3.1.tar.gz", "packagetype": "sdist"}],
    "5.4": [{"filename": "PyYAML-5.4-cp39-cp39-manylinux1_x86_64.whl", "packagetype": "bdist_wheel"},
            {"filename": "PyYAML-5.4.tar.gz", "packagetype": "sdist"}],
    "5.4.1": [{"filename": "PyYAML-5.4.1-cp39-cp39-manylinux1_x86_64.whl", "packagetype": "bdist_wheel"},
              {"filename": "PyYAML-5.4.1.tar.gz", "packagetype": "sdist"}],
    "6.0": [{"filename": "PyYAML-6.0-cp310-cp310-manylinux_2_17_x86_64.whl", "packagetype": "bdist_wheel"},
            {"filename": "PyYAML-6.0.tar.gz", "packagetype": "sdist", "requires_python": ">=3.6"}],
    "6.0.1": [{"filename": "PyYAML-6.0.1-cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
               "packagetype": "bdist_wheel", "requires_python": ">=3.6"}],
    "6.0.2rc1": [{"filename": "PyYAML-6.0.2rc1-cp311-cp311-manylinux_2_17_x86_64.whl",
                  "packagetype": "bdist_wheel"}],
    "6.0.2": [{"filename": "PyYAML-6.0.2-cp311-cp311-manylinux_2_17_x86_64.whl", "packagetype": "bdist_wheel",
               "requires_python": ">=3.8"}],
}}

VULNS = [
    Vulnerability(id="GHSA-6757-jp84-gxfx", package="pyyaml", current_version="5.3",
                  fixed_versions=["5.3.1"], aliases=["CVE-2020-1747"]),
    Vulnerability(id="GHSA-8q59-q68h-6hv4", package="pyyaml", current_version="5.3",
                  fixed_versions=["5.4"], aliases=["CVE-2020-14343"]),
]


class FakeIndex:
    def __init__(self, data=PYPI_PYYAML, fail=False):
        self.idx = PyPIIndex(supported_tags=CP311_LINUX, python_version="3.11.9")
        self.data, self.fail = data, fail

    def releases(self, name):
        if self.fail:
            raise ConnectionError("pypi down")
        return self.idx.parse(self.data)


def test_wheel_compatibility_uses_interpreter_tags():
    assert wheel_compatible(["PyYAML-6.0.1-cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"], CP311_LINUX)
    assert not wheel_compatible(["PyYAML-5.4-cp39-cp39-manylinux1_x86_64.whl"], CP311_LINUX)
    assert wheel_compatible(["requests-2.32.0-py3-none-any.whl"], CP311_LINUX)


def test_pure_sdist_packages_are_not_penalised():
    r = Release("1.0", yanked=False, prerelease=False, has_wheels=False, compatible_wheel=False, python_ok=True)
    assert r.installable


def test_planner_skips_uninstallable_minimal_fix_real_pyyaml_case():
    (u,), _ = plan(VULNS, index=FakeIndex())
    assert u.to_version == "6.0.1"                       # first fixed release with a cp311 wheel
    assert u.candidates[:2] == ["6.0.1", "6.0.2"]         # installable ones first, prerelease excluded
    assert "5.4" in u.candidates[2:]                      # source-build fallbacks still on the ladder
    assert "5.4 is the minimal fix" in u.rationale and "major version jump" in u.rationale


def test_planner_excludes_versions_osv_lists_as_affected():
    vulns = [VULNS[0], VULNS[1].model_copy(update={"affected_versions": ["6.0.1"]})]
    (u,), _ = plan(vulns, index=FakeIndex())
    assert u.to_version == "6.0.2" and "6.0.1" not in u.candidates


def test_planner_falls_back_to_osv_when_registry_is_down():
    (u,), _ = plan(VULNS, index=FakeIndex(fail=True))
    assert u.to_version == "5.4" and "OSV data only" in u.rationale


def test_report_merges_duplicate_advisory_ids():
    from patchwright.report import group_advisories
    dupes = VULNS + [Vulnerability(id="PYSEC-2021-142", package="pyyaml", current_version="5.3",
                                   aliases=["CVE-2020-14343"])]
    rows = group_advisories(dupes)
    assert len(rows) == 2
    assert any("PYSEC-2021-142" in r[2] and "GHSA-8q59-q68h-6hv4" in r[2] for r in rows)
