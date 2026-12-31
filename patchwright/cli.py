"""Usage:
    python -m patchwright run  <repo_dir> [--run-id ID]
    python -m patchwright resume <run_id>
Writes runs/<id>/{state.json,trace.jsonl,report.md,summary.json}.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid

from .agents.registry import PyPIIndex
from .agents.scanner import OSVClient
from .agents.verifier import Verifier
from .config import Settings
from .llm.providers import providers_from_env
from .llm.router import Router
from .models import RunState
from .orchestrator import Orchestrator
from .state import CheckpointStore
from .trace import Tracer


def build(state: RunState, cfg: Settings, store: CheckpointStore) -> Orchestrator:
    rd = store.run_dir(state.run_id)
    tracer = Tracer(os.path.join(rd, "trace.jsonl"), state.run_id)
    router = Router(providers_from_env(), tracer, max_calls=cfg.budget.max_llm_calls)
    router.calls, router.tokens = state.llm_calls, state.llm_tokens  # budget survives resume
    verifier = Verifier(venv_dir=os.path.join(rd, "venv"), use_venv=cfg.use_venv,
                        timeout_s=cfg.budget.test_timeout_s, tracer=tracer)
    return Orchestrator(state, cfg, store, tracer, router, verifier, OSVClient(), PyPIIndex())


def finish(state: RunState, store: CheckpointStore) -> int:
    rd = store.run_dir(state.run_id)
    with open(os.path.join(rd, "report.md"), "w", encoding="utf-8") as f:
        f.write(state.report_md or "")
    summary = {
        "run_id": state.run_id, "status": state.status, "repo": os.path.basename(state.repo_path.rstrip("/")),
        "vulns": len(state.vulnerabilities), "upgrades": [u.model_dump() for u in state.upgrades],
        "fix_attempts": state.fix_attempts, "edits": len(state.applied_edits),
        "proofs": [{"package": p.package, "status": p.status, "advisory": p.advisory} for p in state.proofs], "escalations": state.escalations, "llm_calls": state.llm_calls,
        "duration_s": round(time.time() - state.started_at, 1), "error": state.error, "path": state.history,
    }
    with open(os.path.join(rd, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(state.report_md)
    return 0 if state.status in ("fixed", "clean", "fixed_unverified") else 1


def _publish(run_id: str, target: str, store: CheckpointStore) -> int:
    from .publish import GitHub, PublishError, publish
    state = store.load(run_id)
    token = os.environ.get("PW_GITHUB_TOKEN")
    if state is None or not token:
        print("missing checkpoint or PW_GITHUB_TOKEN", file=sys.stderr)
        return 2
    try:
        res = publish(state.repo_path, target, state, GitHub(token))
    except PublishError as e:
        res = {"action": "error", "reason": str(e)}
    with open(os.path.join(store.run_dir(run_id), "publish.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res))
    return 0 if res["action"] in ("created", "updated", "skipped") else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="patchwright")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("repo")
    r.add_argument("--run-id", default=None)
    rs = sub.add_parser("resume")
    rs.add_argument("run_id")
    pb = sub.add_parser("publish", help="open/update a PR for a finished run (needs PW_GITHUB_TOKEN)")
    pb.add_argument("run_id")
    pb.add_argument("--target", required=True, help="owner/name of the repository")
    br = sub.add_parser("bench-report", help="aggregate benchmark artifacts into a scored table")
    br.add_argument("artifacts")
    br.add_argument("--manifest", default="benchmark/cases.json")
    st = sub.add_parser("site", help="build the static dashboard from benchmark artifacts")
    st.add_argument("artifacts")
    st.add_argument("--manifest", default="benchmark/cases.json")
    st.add_argument("--out", default="site")
    st.add_argument("--run-url", default="")
    st.add_argument("--video-url", default="")
    st.add_argument("--demo-pr-url", default="")
    a = ap.parse_args(argv)
    if a.cmd == "site":
        from .site import build as build_site
        d = build_site(a.artifacts, a.manifest, a.out, a.run_url, a.video_url, a.demo_pr_url)
        print(f"site written to {a.out}/index.html ({len(d['cases'])} cases)")
        return 0
    if a.cmd == "bench-report":
        from .bench import main as bench_main
        return bench_main(a.artifacts, a.manifest)

    cfg = Settings()
    store = CheckpointStore(cfg.runs_dir)
    if a.cmd == "publish":
        return _publish(a.run_id, a.target, store)
    if a.cmd == "resume":
        state = store.load(a.run_id)
        if state is None:
            print(f"no checkpoint for {a.run_id}", file=sys.stderr)
            return 2
    else:
        rid = a.run_id or time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        state = store.load(rid) or RunState(run_id=rid, repo_path=os.path.abspath(a.repo))
    state = build(state, cfg, store).run()
    return finish(state, store)


if __name__ == "__main__":
    sys.exit(main())
