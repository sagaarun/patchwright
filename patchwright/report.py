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


def render_report(s: RunState, diff: str = "") -> str:
    lines = [f"## Patchwright: {BADGE.get(s.status, s.status)}", ""]
    if s.vulnerabilities:
        lines += ["### Vulnerabilities found", "| Package | Version | Advisory | Summary |", "|---|---|---|---|"]
        for v in s.vulnerabilities:
            alias = next((a for a in v.aliases if a.startswith("CVE-")), "")
            lines.append(f"| {v.package} | {v.current_version} | {v.id} {alias} | {v.summary[:90]} |")
        lines.append("")
    if s.upgrades:
        lines += ["### Upgrades", *[f"- `{u.package}` {u.from_version} → **{u.to_version}**" for u in s.upgrades], ""]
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
    if s.applied_edits:
        lines += [f"### Code adaptations ({len(s.applied_edits)} edit(s) by the Fixer agent, all guardrail-checked)", ""]
    if s.error:
        lines += ["### Why it stopped", f"```\n{s.error[:1500]}\n```", ""]
    lines += [f"<sub>run `{s.run_id}` · {s.fix_attempts} fix attempt(s) · {s.escalations} escalation(s) · "
              f"{s.llm_calls} LLM call(s) · path: {' → '.join(h.split('->')[0] for h in s.history)}</sub>"]
    if diff:
        lines += ["", "<details><summary>Full diff</summary>", "", "```diff", diff[:20000], "```", "</details>"]
    return "\n".join(lines)
