"""Package-index knowledge for the Planner: which releases exist, and which will actually install
on the interpreter the Verifier uses. Uses the free, keyless PyPI JSON API."""
from __future__ import annotations

import platform
from dataclasses import dataclass
from typing import Iterable, Optional

import requests
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.tags import Tag, sys_tags
from packaging.utils import InvalidWheelFilename, parse_wheel_filename
from packaging.version import InvalidVersion, Version


@dataclass(frozen=True)
class Release:
    version: str
    yanked: bool
    prerelease: bool
    has_wheels: bool
    compatible_wheel: bool
    python_ok: bool

    @property
    def installable(self) -> bool:
        """Likely to install without a source build on this interpreter.

        A release that ships wheels, but none for us, will need a source build: these are
        what broke PyYAML 5.4 on Python 3.11. Pure-sdist packages are not penalised.
        """
        if not self.python_ok or self.yanked:
            return False
        return self.compatible_wheel or not self.has_wheels


def wheel_compatible(filenames: Iterable[str], supported: frozenset[Tag]) -> bool:
    for fn in filenames:
        try:
            tags = parse_wheel_filename(fn)[3]
        except InvalidWheelFilename:
            continue
        if tags & supported:
            return True
    return False


class PyPIIndex:
    def __init__(self, session: Optional[requests.Session] = None, timeout: float = 20,
                 supported_tags: Optional[frozenset[Tag]] = None, python_version: Optional[str] = None):
        self.s = session or requests.Session()
        self.timeout = timeout
        self.tags = supported_tags if supported_tags is not None else frozenset(sys_tags())
        self.py = Version(python_version or platform.python_version())
        self._cache: dict[str, list[Release]] = {}

    def releases(self, name: str) -> list[Release]:
        if name in self._cache:
            return self._cache[name]
        r = self.s.get(f"https://pypi.org/pypi/{name}/json", timeout=self.timeout)
        r.raise_for_status()
        out = self.parse(r.json())
        self._cache[name] = out
        return out

    def parse(self, data: dict) -> list[Release]:
        out: list[Release] = []
        for ver, files in (data.get("releases") or {}).items():
            try:
                v = Version(ver)
            except InvalidVersion:
                continue
            if not files:
                continue
            wheels = [f["filename"] for f in files if f.get("packagetype") == "bdist_wheel"]
            rp = next((f.get("requires_python") for f in files if f.get("requires_python")), None)
            try:
                py_ok = rp is None or self.py in SpecifierSet(rp)
            except InvalidSpecifier:
                py_ok = True
            out.append(Release(
                version=ver,
                yanked=all(f.get("yanked") for f in files),
                prerelease=v.is_prerelease or v.is_devrelease,
                has_wheels=bool(wheels),
                compatible_wheel=wheel_compatible(wheels, self.tags),
                python_ok=py_ok,
            ))
        return sorted(out, key=lambda r: Version(r.version))
