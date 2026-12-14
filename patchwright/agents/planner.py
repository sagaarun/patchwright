"""Planner agent (deterministic): choose the *least disruptive* version that fixes every known
vuln per package, plus an ascending escalation ladder used when that version won't install."""
from __future__ import annotations

from collections import defaultdict

from packaging.version import InvalidVersion, Version

from ..models import Upgrade, Vulnerability
from ..trace import NullTracer, Tracer


def _v(s: str) -> Version | None:
    try:
        return Version(s)
    except InvalidVersion:
        return None


def plan(vulns: list[Vulnerability], tracer: Tracer | None = None) -> tuple[list[Upgrade], list[str]]:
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
            target: Version | None = None
            ladder: set[Version] = set()
            fixes: list[str] = []
            for v in vs:
                fixed = sorted(x for x in (_v(f) for f in v.fixed_versions) if x and x > cur)
                if not fixed:
                    unfixable.append(v.id)
                    continue
                fixes.append(v.id)
                ladder.update(fixed)
                # smallest fix above current = minimal jump for this vuln
                target = fixed[0] if target is None else max(target, fixed[0])
            if target is None:
                continue
            candidates = [str(x) for x in sorted(x for x in ladder if x >= target)]
            upgrades.append(Upgrade(package=pkg, from_version=str(cur), to_version=str(target),
                                    fixes=sorted(set(fixes)), candidates=candidates))
        res.update(upgrades=[f"{u.package} {u.from_version}->{u.to_version}" for u in upgrades],
                   unfixable=unfixable)
        return upgrades, unfixable
