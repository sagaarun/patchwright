"""Patcher agent (deterministic): rewrite pins in every requirements file that references the pkg."""
from __future__ import annotations

import os
import re

from ..models import Dependency, Upgrade
from ..trace import NullTracer, Tracer
from .scanner import normalize


def apply_upgrades(repo: str, deps: list[Dependency], upgrades: list[Upgrade],
                   tracer: Tracer | None = None) -> list[str]:
    tracer = tracer or NullTracer()
    with tracer.span("agent.patcher") as res:
        targets = {u.package: u.to_version for u in upgrades}
        touched: set[str] = set()
        for d in deps:
            if d.name not in targets:
                continue
            path = os.path.join(repo, d.file)
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
            line = lines[d.line_no - 1]
            pat = re.compile(r"^(\s*)([A-Za-z0-9][A-Za-z0-9._-]*)(\s*(?:\[[^\]]*\])?\s*==\s*)([A-Za-z0-9.+!_-]+)")
            m = pat.match(line)
            if not m or normalize(m.group(2)) != d.name:
                continue
            lines[d.line_no - 1] = pat.sub(lambda mm: f"{mm.group(1)}{mm.group(2)}{mm.group(3)}{targets[d.name]}",
                                           line, count=1)
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(lines)
            touched.add(d.file)
        res.update(files=sorted(touched), targets=targets)
        return sorted(touched)
