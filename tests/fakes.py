from __future__ import annotations

import json
from dataclasses import dataclass, field

from patchwright.llm.providers import ProviderError


@dataclass
class ScriptedProvider:
    """Replays a script of responses: str -> returned text, ProviderError -> raised."""
    name: str
    script: list
    rpm: int = 1000
    calls: int = 0

    def complete(self, system: str, user: str, timeout: float):
        self.calls += 1
        item = self.script.pop(0) if self.script else ProviderError("script exhausted", 500, retryable=True)
        if isinstance(item, Exception):
            raise item
        return item, 10


@dataclass
class FakeClock:
    t: float = 0.0
    sleeps: list = field(default_factory=list)

    def __call__(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.sleeps.append(s)
        self.t += s


class FakeOSV:
    def __init__(self, table: dict[tuple[str, str], list[dict]]):
        self.table = table

    def vulns_for(self, deps):
        from patchwright.models import Vulnerability
        out = []
        for d in deps:
            for v in self.table.get((d.name, d.version), []):
                out.append(Vulnerability(package=d.name, current_version=d.version, **v))
        return out


def fix_json(edits, rationale="adapt to new API", give_up=False) -> str:
    return json.dumps({"rationale": rationale, "edits": edits, "give_up": give_up})
