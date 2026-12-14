"""Structured, replayable tracing. Every agent step and LLM call becomes a JSONL span.

Judges (and the dashboard) can reconstruct the full decision tree of any run from trace.jsonl.
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from contextlib import contextmanager
from typing import Any, Iterator


class Tracer:
    def __init__(self, path: str, run_id: str):
        self.path = path
        self.run_id = run_id
        self._local = threading.local()
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    def _stack(self) -> list[str]:
        if not hasattr(self._local, "stack"):
            self._local.stack = []
        return self._local.stack

    def _write(self, record: dict[str, Any]) -> None:
        record.setdefault("run_id", self.run_id)
        record.setdefault("ts", time.time())
        line = json.dumps(record, default=str)
        with self._lock, open(self.path, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def event(self, name: str, **attrs: Any) -> None:
        stack = self._stack()
        self._write({"type": "event", "name": name, "parent": stack[-1] if stack else None, "attrs": attrs})

    @contextmanager
    def span(self, name: str, **attrs: Any) -> Iterator[dict[str, Any]]:
        stack = self._stack()
        span_id = uuid.uuid4().hex[:12]
        parent = stack[-1] if stack else None
        start = time.time()
        result: dict[str, Any] = {}
        self._write({"type": "span_start", "span_id": span_id, "parent": parent, "name": name, "attrs": attrs})
        stack.append(span_id)
        status = "ok"
        err = None
        try:
            yield result
        except BaseException as e:  # recorded (incl. interrupts), then re-raised
            status, err = "error", f"{type(e).__name__}: {e}"
            raise
        finally:
            stack.pop()
            self._write({
                "type": "span_end", "span_id": span_id, "parent": parent, "name": name,
                "status": status, "error": err, "duration_ms": round((time.time() - start) * 1000, 1),
                "result": result,
            })


class NullTracer(Tracer):
    def __init__(self) -> None:  # noqa: D401 - no file
        self.run_id = "null"
        self._local = threading.local()

    def _write(self, record: dict[str, Any]) -> None:
        pass
