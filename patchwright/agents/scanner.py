"""Scanner agent (deterministic, no LLM): find pinned deps and query OSV.dev (free, keyless)."""
from __future__ import annotations

import glob
import os
import re
from typing import Optional

import requests

from ..models import Dependency, Vulnerability
from ..trace import NullTracer, Tracer

_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)\s*(?:[;#].*)?$")
OSV = "https://api.osv.dev/v1"


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def find_dependencies(repo: str) -> list[Dependency]:
    deps: list[Dependency] = []
    for path in sorted(glob.glob(os.path.join(repo, "**", "requirements*.txt"), recursive=True)):
        rel = os.path.relpath(path, repo)
        if any(part.startswith(".") or part in ("node_modules", "venv") for part in rel.split(os.sep)[:-1]):
            continue
        with open(path, encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                m = _PIN.match(line)
                if m:
                    deps.append(Dependency(name=normalize(m.group(1)), version=m.group(2), file=rel, line_no=i))
    return deps


class OSVClient:
    def __init__(self, session: Optional[requests.Session] = None, timeout: float = 30, retries: int = 3):
        self.s = session or requests.Session()
        self.timeout = timeout
        self.retries = retries

    def _post(self, url: str, body: dict) -> dict:
        last: Exception | None = None
        for _ in range(self.retries):
            try:
                r = self.s.post(url, json=body, timeout=self.timeout)
                if r.status_code < 500:
                    r.raise_for_status()
                    return r.json()
                last = RuntimeError(f"OSV {r.status_code}")
            except requests.RequestException as e:
                last = e
        raise RuntimeError(f"OSV unreachable: {last}")

    def _get(self, url: str) -> dict:
        last: Exception | None = None
        for _ in range(self.retries):
            try:
                r = self.s.get(url, timeout=self.timeout)
                if r.status_code < 500:
                    r.raise_for_status()
                    return r.json()
                last = RuntimeError(f"OSV {r.status_code}")
            except requests.RequestException as e:
                last = e
        raise RuntimeError(f"OSV unreachable: {last}")

    def vulns_for(self, deps: list[Dependency]) -> list[Vulnerability]:
        if not deps:
            return []
        queries = [{"package": {"name": d.name, "ecosystem": "PyPI"}, "version": d.version} for d in deps]
        batch = self._post(f"{OSV}/querybatch", {"queries": queries})
        out: list[Vulnerability] = []
        cache: dict[str, dict] = {}
        for dep, res in zip(deps, batch.get("results", [])):
            for v in res.get("vulns", []) or []:
                vid = v["id"]
                detail = cache.get(vid) or cache.setdefault(vid, self._get(f"{OSV}/vulns/{vid}"))
                out.append(Vulnerability(
                    id=vid, package=dep.name, current_version=dep.version,
                    summary=detail.get("summary", "")[:300],
                    details=(detail.get("details") or "")[:2500],
                    fixed_versions=_fixed_versions(detail, dep.name),
                    aliases=detail.get("aliases", []),
                    affected_versions=_affected_versions(detail, dep.name),
                ))
        return out


def _fixed_versions(detail: dict, pkg: str) -> list[str]:
    fixed: list[str] = []
    for aff in detail.get("affected", []):
        p = aff.get("package", {})
        if p.get("ecosystem") != "PyPI" or normalize(p.get("name", "")) != pkg:
            continue
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if "fixed" in ev:
                    fixed.append(ev["fixed"])
    return sorted(set(fixed))


def _affected_versions(detail: dict, pkg: str) -> list[str]:
    out: set[str] = set()
    for aff in detail.get("affected", []):
        p = aff.get("package", {})
        if p.get("ecosystem") == "PyPI" and normalize(p.get("name", "")) == pkg:
            out.update(aff.get("versions", []) or [])
    return sorted(out)


def scan(repo: str, osv: OSVClient, tracer: Tracer | None = None) -> tuple[list[Dependency], list[Vulnerability]]:
    tracer = tracer or NullTracer()
    with tracer.span("agent.scanner") as res:
        deps = find_dependencies(repo)
        vulns = osv.vulns_for(deps)
        res.update(dependencies=len(deps), vulnerabilities=len(vulns),
                   packages=sorted({v.package for v in vulns}))
        return deps, vulns
