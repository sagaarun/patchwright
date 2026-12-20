"""Evidence-first PR body: what was vulnerable, what changed, and proof the tests pass."""
from __future__ import annotations

from .models import RunState

BADGE = {
    "fixed": "✅ Fixed and verified",
    "fixed_unverified": "⚠️ Patched, but the repo has no tests to verify against",
    "partial": "🟡 Partially fixed - needs human review",
    "failed": "❌ Could not produce a verified fix",
    "clean": "✅ No known vulnerabilities in pinned dependencies",
}


def group_advisories(vulns):
    """OSV returns the same CVE under several IDs (GHSA-..., PYSEC-...). Merge them for humans."""
    groups: list[dict] = []
    for v in vulns:
        keys = {v.id, *v.aliases}
        g = next((g for g in groups if g["pkg"] == v.package and g["keys"] & keys), None)
        if g is None:
            g = {"pkg": v.package, "ver": v.current_version, "keys": set(), "ids": [], "summary": ""}
            groups.append(g)
        g["keys"] |= keys
        g["ids"].append(v.id)
        g["summary"] = g["summary"] or v.summary
    out = []
    for g in groups:
        cves = sorted(k for k in g["keys"] if k.startswith("CVE-"))
        out.append((g["pkg"], g["ver"], cves + sorted(set(g["ids"])), g["summary"]))
    return out


def render_report(s: RunState, diff: str = "") -> str:
    lines = [f"## Patchwright: {BADGE.get(s.status, s.status)}", ""]
    if s.vulnerabilities:
        lines += ["### Vulnerabilities found", "| Package | Version | Advisory | Summary |", "|---|---|---|---|"]
        for pkg, ver, ids, summary in group_advisories(s.vulnerabilities):
            lines.append(f"| {pkg} | {ver} | {', '.join(ids)} | {summary[:90]} |")
        lines.append("")
    if s.upgrades:
        lines += ["### Upgrades"]
        for u in s.upgrades:
            kind = "" if u.fixes else " _(co-upgrade)_"
            lines.append(f"- `{u.package}` {u.from_version} → **{u.to_version}**{kind}")
            if u.rationale:
                lines.append(f"  - _Why this version:_ {u.rationale}")
        lines.append("")
    if s.unfixable:
        lines += [f"**No fix published yet for:** {', '.join(s.unfixable)}", ""]
    if s.baseline and s.last_verify:
        b, a = s.baseline, s.last_verify
        lines += ["### Verification (tests run in isolated environment)",
                  "| | Outcome | Passed | Failed |", "|---|---|---|---|",
                  f"| Before upgrade | {b.outcome.value} | {b.passed_count} | {len(b.failed)} |",
                  f"| After Patchwright | {a.outcome.value} | {a.passed_count} | {len(a.failed)} |", ""]
        pre = len(a.failed) - len(a.new_failures(b))
        if pre:
            lines += [f"_{pre} test(s) were already failing before any change and are not attributed to this PR._", ""]
    if s.proofs:
        lines += ["### Exploit proof (differential verification)",
                  "_An LLM-written security test is kept only if it **fails on the vulnerable version** with an "
                  "assertion and **passes on the fixed version**, both run in the sandbox._", "",
                  "| Package | Advisory | Result | Evidence |", "|---|---|---|---|"]
        for p in s.proofs:
            if p.status == "proven":
                ev = (f"fails on {p.old_version}: `{p.old_failure[:120]}` · passes on {p.new_version} · "
                      f"added as `{p.test_path}`")
                lines.append(f"| {p.package} | {p.advisory or '-'} | ✅ proven | {ev} |")
            else:
                label = "⏭ skipped" if p.status == "skipped" else "➖ not proven"
                lines.append(f"| {p.package} | {p.advisory or '-'} | {label} | {p.reason[:160]} |")
        lines.append("")
    if s.applied_edits:
        lines += [f"### Code adaptations ({len(s.applied_edits)} edit(s) by the Fixer agent, all guardrail-checked)", ""]
    if s.error:
        lines += ["### Why it stopped", f"```\n{s.error[:1500]}\n```", ""]
    lines += [f"<sub>run `{s.run_id}` · {s.fix_attempts} fix attempt(s) · {s.escalations} escalation(s) · "
              f"{s.llm_calls} LLM call(s) · path: {' → '.join(h.split('->')[0] for h in s.history)}</sub>"]
    if diff:
        lines += ["", "<details><summary>Full diff</summary>", "", "```diff", diff[:20000], "```", "</details>"]
    return "\n".join(lines)
