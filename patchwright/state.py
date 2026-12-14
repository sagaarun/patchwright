"""Atomic checkpoint store. A run killed at any point (runner timeout, rate-limit stall, crash)
resumes from the last completed node instead of starting over."""
from __future__ import annotations

import os
import tempfile

from .models import RunState


class CheckpointStore:
    def __init__(self, runs_dir: str):
        self.runs_dir = runs_dir

    def run_dir(self, run_id: str) -> str:
        d = os.path.join(self.runs_dir, run_id)
        os.makedirs(d, exist_ok=True)
        return d

    def path(self, run_id: str) -> str:
        return os.path.join(self.run_dir(run_id), "state.json")

    def save(self, state: RunState) -> None:
        target = self.path(state.run_id)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(target), suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(state.model_dump_json(indent=2))
        os.replace(tmp, target)  # atomic on POSIX: never a half-written checkpoint

    def load(self, run_id: str) -> RunState | None:
        p = os.path.join(self.runs_dir, run_id, "state.json")
        if not os.path.exists(p):
            return None
        with open(p, encoding="utf-8") as f:
            return RunState.model_validate_json(f.read())
