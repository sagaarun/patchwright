# Patchwright

**An autonomous multi-agent system that patches vulnerable Python dependencies, rewrites the code the
upgrade breaks, and does not count a fix as done until the project's own tests pass in a sandbox.**

Dependabot bumps a version and leaves you to deal with the red CI. Patchwright handles that part too.

## Architecture

```
            ┌──────────── deterministic ────────────┐        ┌─ LLM ─┐
SCAN ──► PLAN ──► BASELINE ──► PATCH ──► VERIFY ──passed──► REPORT
 OSV.dev   minimal   tests before   pin      │  ▲
           fix +     any change     rewrite  │  └── edits ──┐
           ladder                            │              │
                         install conflict ◄──┤        FIX (guardrailed)
                         ESCALATE ──► PATCH  └─ new failures ─┘
```

| Agent | LLM? | Responsibility |
|---|---|---|
| Scanner | no | Parse pinned deps, query OSV.dev, extract fixed versions |
| Planner | no | Least-disruptive fixing version per package + escalation ladder |
| Patcher | no | Rewrite pins in every requirements file |
| Verifier | no | Isolated venv install + pytest with hard timeout, parsed from JUnit XML |
| Fixer | **yes** | Adapt app code to the new API, from failing tracebacks and referenced files only |
| Orchestrator | no | Checkpointed state machine, budgets, failure routing, report |

**Only one agent uses an LLM, and nothing the LLM says decides success.** The Verifier decides.

## Reliability engineering

- **Multi-provider router** (`llm/router.py`): token-bucket rate limiting per provider, exponential
  backoff that honours `Retry-After`, per-provider circuit breakers, ordered failover, and a hard call budget.
- **Structured outputs**: every LLM reply must validate against a pydantic schema. One self-repair round, then failover.
- **Baseline attribution**: tests are run *before* any change. Pre-existing failures are never blamed on the agent, and the agent can't get credit for "fixing" them.
- **Guardrails** (`guardrails.py`): no test edits, no paths outside the repo, unique-match edits only, diff-size cap,
  secret and dangerous-call detection. All-or-nothing application. Rejections are fed back to the model.
- **Crash-resumable**: atomic checkpoint after every node; `python -m patchwright resume <run_id>`.
- **Secrets isolation**: the code under test runs with API keys and tokens stripped from its environment.
- **Honest outcomes**: `fixed`, `fixed_unverified`, `partial`, `failed` or `clean`, always with a report explaining why.
- **Full trace**: every node, agent, LLM call, retry, guardrail block and decision goes to `trace.jsonl`.

## Runs entirely on free tiers

| Need | Free service |
|---|---|
| Compute and sandbox | GitHub Actions (free for public repos) |
| Vulnerability data | OSV.dev API (keyless) |
| LLMs | Gemini API free tier, Groq free tier, OpenRouter free models, or local Ollama |

## Quick start

```bash
pip install -e ".[dev]"
pytest                                   # 26 tests, fully offline, including an end-to-end agent run
export GEMINI_API_KEY=...   GROQ_API_KEY=...   # either one is enough
python -m patchwright run path/to/python/repo
```

To run it on GitHub, add the keys as repository secrets, then go to **Actions → patchwright → Run workflow** and enter `owner/repo`.

### Automatic pull requests

Add a GitHub token as the repository secret `PW_GITHUB_TOKEN` (a classic token with the `public_repo` scope).
Verified fixes are then opened as PRs, with the report as the PR description. Running again updates the same PR. If the
token can't push to the target, Patchwright forks it and opens a PR from the fork. The token exists only in the publish
step, never while the target's code runs, and only files already in the repo are committed.

Outputs go to `runs/<id>/`: `report.md` (PR body), `trace.jsonl`, `state.json` and `summary.json`.

## Configuration

| Env var | Default | Meaning |
|---|---|---|
| `PW_MAX_FIX_ATTEMPTS` | 3 | Fixer rounds before giving up |
| `PW_MAX_ESCALATIONS` | 2 | Version-ladder steps on install conflicts |
| `PW_MAX_LLM_CALLS` | 12 | Hard LLM call budget per run |
| `PW_MAX_WALL_S` | 1800 | Wall-clock budget per run |
| `PW_TEST_TIMEOUT_S` | 600 | Install + test timeout |
| `PW_GEMINI_MODEL` / `PW_GROQ_MODEL` | see `providers.py` | Model names (free line-ups change; check the console) |

## Scope (deliberate)

Python, with `==` pins in `requirements*.txt`, and pytest. Narrow on purpose so every claim can be checked.
