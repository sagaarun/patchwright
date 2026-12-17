"""Dependency negotiation (deterministic): when a security upgrade can't install because ANOTHER
pinned package is too old, read pip's conflict report and propose the minimal co-upgrade.

pip reports conflicts like:
    The conflict is caused by:
        The user requested itsdangerous==1.1.0
        flask 2.2.5 depends on itsdangerous>=2.0
We parse that, pick the smallest installable release satisfying the constraint, and pin it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from .registry import Release
from .scanner import normalize

_REQUESTED = re.compile(r"The user requested ([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;]+)")
_DEPENDS = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9._-]*) ([^\s]+) depends on ([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?"
    r"\s*([<>=!~][^\s;]*)")


@dataclass(frozen=True)
class Conflict:
    package: str        # the pinned package that is too old/new
    pinned: str
    spec: str           # constraint it must satisfy
    required_by: str    # "flask 2.2.5"


def parse_conflicts(log: str) -> list[Conflict]:
    pins = {normalize(n): v for n, v in _REQUESTED.findall(log)}
    out: dict[tuple[str, str], Conflict] = {}
    for parent, pver, dep, spec in _DEPENDS.findall(log):
        name = normalize(dep)
        if name not in pins:
            continue
        try:
            if Version(pins[name]) in SpecifierSet(spec):
                continue
        except (InvalidVersion, InvalidSpecifier):
            continue
        out[(name, spec)] = Conflict(name, pins[name], spec, f"{normalize(parent)} {pver}")
    return list(out.values())


def choose(conflict: Conflict, releases: list[Release], also: list[str] = ()) -> str | None:
    """Smallest stable, installable release satisfying the conflict (and any extra specs)."""
    specs = [SpecifierSet(conflict.spec), *(SpecifierSet(s) for s in also)]
    ok = [r for r in releases if not r.prerelease and r.installable
          and all(Version(r.version) in s for s in specs)]
    return min(ok, key=lambda r: Version(r.version)).version if ok else None
