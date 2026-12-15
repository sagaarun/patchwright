"""Planner agent (deterministic): pick the least disruptive version that (1) fixes every known vuln
for the package, (2) is not itself listed as affected, and (3) will actually install on the
Verifier's interpreter. Produces an ordered escalation ladder and a human-readable rationale.

Learned from a real run: PyYAML 5.3 -> 5.4 is the textbook minimal fix, but 5.4 ships no wheel for
CPython 3.11 and its source build is broken. The planner now prefers installable releases.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Optional, Protocol

from packaging.version import InvalidVersion, Version

from ..models import Upgrade, Vulnerability
from ..trace import NullTracer, Tracer
from .registry import Release


class Index(Protocol):
    def releases(self, name: str) -> list[Release]: ...


def _v(s: str) -> Version | None:
    try:
        return Version(s)
    except InvalidVersion:
        return None


def _ladder_from_index(pkg: str, floor: Version, cur: Version, vs: list[Vulnerability], index: Index,
                       tracer: Tracer) -> tuple[list[str], str] | None:
    try:
        rels = index.releases(pkg)
    except Exception as e:  # registry outage must not kill the run: fall back to OSV data only
        tracer.event("planner.index_unavailable", package=pkg, error=str(e)[:200])
        return None
    affected = {a for v in vs for a in v.affected_versions}
    safe = [r for r in rels
            if not r.prerelease and not r.yanked and r.python_ok
            and (_v(r.version) or cur) >= floor and r.version not in affected]
    if not safe:
        return None
    good = [r.version for r in safe if r.installable]
    risky = [r.version for r in safe if not r.installable]
    ladder = good + risky  # each group ascending => minimal disruption within installable first
    minimal = safe[0].version
    if good and good[0] != minimal:
        why = (f"{minimal} is the minimal fix but has no compatible wheel for this Python "
               f"(would need a source build); chose {good[0]}, the first fixed release that installs cleanly")
    elif good:
        why = f"{good[0]} is the minimal fixed release and installs cleanly"
    else:
        why = f"no fixed release ships a compatible wheel; trying {minimal} (source build) first"
    major_jump = (_v(ladder[0]) or cur).major > cur.major
    if major_jump:
        why += f"; NOTE major version jump {cur} -> {ladder[0]}: expect API changes for the Fixer"
    return ladder, why


def plan(vulns: list[Vulnerability], tracer: Tracer | None = None,
         index: Optional[Index] = None) -> tuple[list[Upgrade], list[str]]:
    """Returns (upgrades, unfixable_vuln_ids)."""
    tracer = tracer or NullTracer()
    with tracer.span("agent.planner") as res:
        by_pkg: dict[str, list[Vulnerability]] = defaultdict(list)
        for v in vulns:
            by_pkg[v.package].append(v)

        upgrades: list[Upgrade] = []
        unfixable: list[str] = []
        for pkg, vs in sorted(by_pkg.items()):
            cur = _v(vs[0].current_version)
            if cur is None:
                unfixable += [v.id for v in vs]
                continue
            floor: Version | None = None
            osv_ladder: set[Version] = set()
            fixes: list[str] = []
            for v in vs:
                fixed = sorted(x for x in (_v(f) for f in v.fixed_versions) if x and x > cur)
                if not fixed:
                    unfixable.append(v.id)
                    continue
                fixes.append(v.id)
                osv_ladder.update(fixed)
                floor = fixed[0] if floor is None else max(floor, fixed[0])
            if floor is None:
                continue

            ladder = [str(x) for x in sorted(x for x in osv_ladder if x >= floor)]
            why = f"{ladder[0]} is the smallest version fixing all {len(set(fixes))} advisories (OSV data only)"
            if index is not None:
                found = _ladder_from_index(pkg, floor, cur, vs, index, tracer)
                if found:
                    ladder, why = found
            upgrades.append(Upgrade(package=pkg, from_version=str(cur), to_version=ladder[0],
                                    fixes=sorted(set(fixes)), candidates=ladder, rationale=why))
            tracer.event("planner.decision", package=pkg, choice=ladder[0], ladder=ladder[:6], rationale=why)
        res.update(upgrades=[f"{u.package} {u.from_version}->{u.to_version}" for u in upgrades],
                   unfixable=unfixable)
        return upgrades, unfixable
