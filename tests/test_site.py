import json

from patchwright.site import build, provider_stats, timeline


def ev(t, **kw):
    return {"ts": t, "run_id": "c1", **kw}


TRACE = [
    ev(100.0, type="span_start", span_id="a", parent=None, name="node.fix", attrs={}),
    ev(100.1, type="event", name="llm.call", parent="a", attrs={"provider": "gemini", "ok": False, "status": 429}),
    ev(100.2, type="event", name="llm.call", parent="a", attrs={"provider": "groq", "ok": True, "latency_ms": 900}),
    ev(101.0, type="span_end", span_id="a", parent=None, name="node.fix", status="ok", duration_ms=1000.0, result={}),
    ev(101.1, type="span_start", span_id="b", parent=None, name="node.verify", attrs={}),  # runner killed here
]


def test_timeline_pairs_spans_and_marks_unfinished():
    tl = timeline(TRACE)
    names = {s["name"]: s for s in tl["spans"]}
    assert names["node.fix"]["duration_ms"] == 1000.0 and names["node.fix"]["start_ms"] == 0
    assert names["node.verify"]["status"] == "unfinished"
    assert [e["name"] for e in tl["events"]] == ["llm.call", "llm.call"]


def test_provider_stats():
    p = provider_stats(TRACE)
    assert p["gemini"] == {"calls": 1, "ok": 0, "errors": {"429": 1}, "median_latency_ms": None}
    assert p["groq"]["ok"] == 1 and p["groq"]["median_latency_ms"] == 900


def test_build_embeds_data_safely(tmp_path):
    art = tmp_path / "artifacts" / "bench-c1"
    art.mkdir(parents=True)
    (art / "summary.json").write_text(json.dumps({"run_id": "c1", "status": "fixed", "upgrades": [], "edits": 1}))
    (art / "trace.jsonl").write_text("\n".join(json.dumps(e) for e in TRACE) + "\n{truncated")
    (art / "report.md").write_text("## ok </script><script>alert(1)</script>")
    manifest = tmp_path / "cases.json"
    manifest.write_text(json.dumps([{"name": "c1", "kind": "api-break", "description": "d"}]))
    data = build(str(tmp_path / "artifacts"), str(manifest), str(tmp_path / "site"), "https://github.com/o/r/actions/runs/1")
    html = (tmp_path / "site" / "index.html").read_text()
    assert data["stats"]["correct"] == 1
    assert data["run_at"] == "1970-01-01 00:01 UTC"   # from the trace's own timestamps (ts=100.0), not build time
    assert "</script><script>alert(1)" not in html          # cannot break out of the data block
    assert html.count("</script>") == 2                      # only the template's own two closing tags
    assert '"run_url": "https://github.com/o/r/actions/runs/1"' in html


def test_youtube_links_become_privacy_friendly_embeds():
    from patchwright.site import youtube_embed
    for url in ("https://www.youtube.com/watch?v=dQw4w9WgXcQ", "https://youtu.be/dQw4w9WgXcQ?si=abc",
                "https://www.youtube.com/watch?feature=share&v=dQw4w9WgXcQ"):
        assert youtube_embed(url) == "https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ"
    assert youtube_embed("") == "" and youtube_embed("https://vimeo.com/123") == ""
