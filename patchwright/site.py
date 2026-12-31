"""Static dashboard builder: benchmark artifacts -> one self-contained index.html (no CDN, no server).

Published to GitHub Pages by the benchmark workflow, so judges get a live URL with the results table,
per-case execution timelines reconstructed from trace.jsonl, and provider-level LLM reliability stats.
"""
from __future__ import annotations

import glob
import json
import os
import time
from collections import defaultdict

from .bench import load_results, render, verdict

_TEMPLATE = os.path.join(os.path.dirname(__file__), "site_template.html")


def read_trace(path: str) -> list[dict]:
    out = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue  # a truncated last line (killed runner) must not break the site
    except FileNotFoundError:
        pass
    return out


def _clip(v, n=600):
    s = v if isinstance(v, str) else json.dumps(v, default=str)
    return s if len(s) <= n else s[:n] + "…"


def timeline(events: list[dict]) -> dict:
    """Pair span_start/span_end into bars; keep point events. Times are relative to run start."""
    if not events:
        return {"spans": [], "events": [], "total_ms": 0}
    t0 = min(e["ts"] for e in events)
    starts = {e["span_id"]: e for e in events if e["type"] == "span_start"}
    spans = []
    for e in events:
        if e["type"] != "span_end":
            continue
        st = starts.get(e["span_id"])
        begin = (st["ts"] - t0) * 1000 if st else (e["ts"] - t0) * 1000 - e.get("duration_ms", 0)
        spans.append({"id": e["span_id"], "parent": e.get("parent"), "name": e["name"],
                      "start_ms": round(begin), "duration_ms": e.get("duration_ms", 0),
                      "status": e.get("status"), "error": e.get("error"),
                      "result": {k: _clip(v, 300) for k, v in (e.get("result") or {}).items()}})
    # spans still open when the run died are shown as unfinished
    ended = {s["id"] for s in spans}
    for sid, st in starts.items():
        if sid not in ended:
            spans.append({"id": sid, "parent": st.get("parent"), "name": st["name"],
                          "start_ms": round((st["ts"] - t0) * 1000), "duration_ms": 0,
                          "status": "unfinished", "error": None, "result": {}})
    pts = [{"name": e["name"], "t_ms": round((e["ts"] - t0) * 1000),
            "attrs": {k: _clip(v) for k, v in (e.get("attrs") or {}).items()}}
           for e in events if e["type"] == "event"]
    total = max([s["start_ms"] + s["duration_ms"] for s in spans] + [p["t_ms"] for p in pts] + [0])
    return {"spans": sorted(spans, key=lambda s: s["start_ms"]), "events": pts, "total_ms": total}


def provider_stats(all_events: list[dict]) -> dict:
    stats: dict[str, dict] = defaultdict(lambda: {"calls": 0, "ok": 0, "errors": defaultdict(int), "latency_ms": []})
    for e in all_events:
        if e.get("type") == "event" and e.get("name") == "llm.call":
            a = e.get("attrs", {})
            p = stats[a.get("provider", "?")]
            p["calls"] += 1
            if a.get("ok"):
                p["ok"] += 1
                if a.get("latency_ms") is not None:
                    p["latency_ms"].append(a["latency_ms"])
            else:
                p["errors"][str(a.get("status") or "network")] += 1
    out = {}
    for name, p in stats.items():
        lat = sorted(p["latency_ms"])
        out[name] = {"calls": p["calls"], "ok": p["ok"], "errors": dict(p["errors"]),
                     "median_latency_ms": lat[len(lat) // 2] if lat else None}
    return out


def youtube_embed(url: str) -> str:
    """Turn a YouTube watch/share link into a privacy-friendly embed URL ('' if it isn't one)."""
    import re as _re
    m = _re.search(r"(?:youtu\.be/|youtube\.com/(?:watch\?(?:.*&)?v=|embed/|shorts/))([A-Za-z0-9_-]{11})", url or "")
    return f"https://www.youtube-nocookie.com/embed/{m.group(1)}" if m else ""


def build(artifacts_dir: str, manifest: str, out_dir: str, run_url: str = "", video_url: str = "",
          demo_pr_url: str = "") -> dict:
    with open(manifest, encoding="utf-8") as f:
        cases = json.load(f)
    results = load_results(artifacts_dir)
    _, stats = render(cases, results)

    traces: dict[str, list[dict]] = {}
    reports: dict[str, str] = {}
    for p in glob.glob(os.path.join(artifacts_dir, "**", "summary.json"), recursive=True):
        d = os.path.dirname(p)
        rid = json.load(open(p, encoding="utf-8"))["run_id"]
        traces[rid] = read_trace(os.path.join(d, "trace.jsonl"))
        rp = os.path.join(d, "report.md")
        reports[rid] = open(rp, encoding="utf-8").read() if os.path.exists(rp) else ""

    first_ts = min((e["ts"] for t in traces.values() for e in t if "ts" in e), default=None)
    data = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        # the date the benchmark actually RAN (from its traces), not the date this page was rebuilt
        "run_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(first_ts)) if first_ts else "",
        "run_url": run_url,
        "video_url": video_url,
        "video_embed": youtube_embed(video_url),
        "demo_pr_url": demo_pr_url,
        "stats": stats,
        "providers": provider_stats([e for t in traces.values() for e in t]),
        "cases": [{
            **c,
            "verdict": verdict(c["kind"], results.get(c["name"])),
            "summary": results.get(c["name"]),
            "report_md": reports.get(c["name"], ""),
            "timeline": timeline(traces.get(c["name"], [])),
        } for c in cases],
    }
    os.makedirs(out_dir, exist_ok=True)
    payload = json.dumps(data, default=str).replace("</", "<\\/")  # cannot break out of the script tag
    with open(_TEMPLATE, encoding="utf-8") as f:
        html = f.read().replace("/*__DATA__*/null", payload)
    with open(os.path.join(out_dir, "index.html"), "w", encoding="utf-8") as f:
        f.write(html)
    with open(os.path.join(out_dir, "data.json"), "w", encoding="utf-8") as f:
        json.dump(data, f, default=str)
    return data
