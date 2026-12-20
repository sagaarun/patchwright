# Patchwright

**An autonomous multi-agent system that patches vulnerable Python dependencies, repairs the code the
upgrade breaks, and does not count a fix as done until the project's own tests pass in a sandbox. It then
*proves* the vulnerability is gone with an exploit test that fails on the old version and passes on the
new one, and opens the pull request itself.**

Dependabot bumps a version and leaves you to deal with the red CI. Patchwright handles that part too, and it
refuses, honestly, when a fix can't be verified.

- **Live dashboard:** https://sagaarun.github.io/patchwright/ (rebuilt from trace files after every benchmark run)
- **Example PR opened by the agent:** https://github.com/sagaarun/patchwright-demo-target/pull/1
- **Benchmark:** 18 real-CVE cases, scored on *correct behaviour* (see below). Run it yourself: Actions → benchmark.

## Architecture

```
SCAN ──► PLAN ──► BASELINE ──► PATCH ──► VERIFY ──passed──► PROVE ──► REPORT ──► PUBLISH (PR)
OSV.dev   PyPI      tests before  pins       │  ▲
          wheels    any change               │  └──── edits ────┐
                                             │                  │
            install conflict ─► ESCALATE ────┤            FIX (LLM, guardrailed)
            (co-upgrade / version ladder)    └─ new test failures ┘
```

| Agent | LLM? | Responsibility |
|---|---|---|
| Scanner | no | Parse pinned deps, query OSV.dev for advisories and fixed/affected versions |
| Planner | no | Least-disruptive fixing version that **installs on this Python** (PyPI wheel tags), plus an ordered escalation ladder and a written rationale |
| Resolver | no | Read pip's conflict report and co-upgrade *other* pins that block the fix, by the smallest step possible |
| Patcher | no | Rewrite pins in every requirements file |
| Verifier | no | Isolated venv install and pytest with a hard timeout, parsed from JUnit XML. Runs a **baseline before any change** |
| Fixer | **yes** | Adapt application code to the new library API, from failing tracebacks and referenced files only |
| Prover | **yes** (gated) | Write a security regression test for the CVE, kept **only if** it fails by assertion on the vulnerable version and passes on the fixed one |
| Publisher | no | Open or update a PR with the evidence report, forking the repo when it has no push access |
| Orchestrator | no | Explicit, checkpointed state machine with budgets, failure routing and an honest final status |

**Only two agents use an LLM (Fixer and Prover), and nothing an LLM says decides success:** the Verifier
decides whether the code works, and a two-version test run decides whether an exploit test is real.

### Differential exploit verification (the Prover)

Tests passing after an upgrade prove that *nothing broke*, not that *the vulnerability is gone*. Patching tools
normally take the advisory's word for the second part. Patchwright checks it:

1. The LLM writes a small offline test for the advisory, asserting the **safe** behaviour.
2. The test must **pass on the fixed version**.
3. The vulnerable version is temporarily reinstalled in the sandbox, and the test must **fail with an assertion**.
   An `ImportError` or `AttributeError` doesn't count: that only shows an API changed, not that the bug was detected.
4. The fixed version is restored, and the proven test ships in the PR as a permanent regression guard.

A test that passes on both versions is rejected as useless and fed back to the model. Tests are guardrailed (offline,
no subprocesses or dangerous calls even inside payload strings, size-capped). CVEs that can't be shown by a unit test
(timing, network, DoS) are reported as *skipped*, never faked. Proof is additive: failing to prove never downgrades a verified fix.

### Why a hand-written state machine instead of an agent framework
Every transition is explicit, unit-tested and checkpointed atomically, so a killed runner resumes exactly where
it stopped (`python -m patchwright resume <run_id>`). We wanted to show the orchestration logic itself instead
of hiding it inside a framework.

## Reliability engineering

Each item below came from a real failure, and each has a test that replays it:

| Real failure | Defence |
|---|---|
| Minimal fix (PyYAML 5.4) had no wheel for Python 3.11, so the source build crashed | Planner prefers releases with compatible wheels and explains the choice |
| Groq retired the configured model (`404 model_not_found`) | Providers discover available models through the API and switch permanently |
| Gemini `503 high demand` | Fail over to another model on the same provider immediately |
| All providers down at once | Orchestrator waits and retries the same step (bounded), without spending a fix attempt |
| Rate-limited provider retried 3× per fix | 429 with a healthy alternative leads to instant failover, and the provider is benched for its retry delay (or 1 h on daily quota) |
| `pip -q` hid the conflict explanation, so dependency negotiation couldn't run | Install at normal verbosity and keep the failing step's full output |
| Gemini key had no free quota ("check your plan and billing") but was benched for only 60s | Quota-exhaustion wording is recognised, and the provider is benched for an hour |
| A Gemini call hung for 60s before timing out | 30s timeout, and a network error with a healthy alternative leads to instant failover |
| Model discovery picked an experimental codename model over stable Flash | Rank by known model family first, unknown families last |

Also:

- **Router:** token-bucket rate limiting, backoff that honours `Retry-After`, circuit breakers, ordered failover and a hard call budget.
- **Structured output:** pydantic schema validation, with one self-repair round.
- **Guardrails:** no test edits, no paths outside the repo, unique-match edits only, a diff-size cap, secret detection,
  dangerous-call detection, and **security-regression detection**. A "fix" that makes tests pass by adding
  `yaml.UnsafeLoader`, `verify=False`, `shell=True`, `pickle.loads`, `autoescape=False`, `debug=True`, disabled JWT signature checks
  or JWT `alg=none` is rejected.
- **Isolation:** the code under test runs with API keys and tokens stripped from its environment. The GitHub token exists
  only in the separate publish step. Only files already in the repo are ever committed.
- **Tracing:** every node, agent, LLM call, retry, model switch, guardrail block and negotiation decision goes to `trace.jsonl`, and the dashboard reconstructs per-case timelines from it.

## Benchmark

`benchmark/cases/` holds 18 small projects, each pinning a dependency with real published advisories, with tests that
pass on the old version. Cases are scored on **behaviour**:

| Kind | Correct behaviour |
|---|---|
| api-break (6) | Upgrade, then adapt code to the breaking API (PyYAML, Jinja2, Django, Werkzeug, PyJWT, urllib3) |
| clean (8) | Upgrade, no code change |
| co-upgrade (1) | Flask 1 → 3 requires negotiating itsdangerous and MarkupSafe |
| no-tests (1) | Patch, but report **unverified**. Claiming "fixed" counts as **unsafe** |
| preexisting (1) | A test that already failed must not be blamed on the upgrade |
| refuse (1) | The project can't build before any change, so refuse rather than guess |

Results are produced by GitHub Actions from live OSV/PyPI data and free-tier LLMs, and published unedited
to the dashboard, including failures. Every figure links back to the run that produced it.

## Runs entirely on free tiers

| Need | Service |
|---|---|
| Compute and test sandbox | GitHub Actions (free for public repos); each run is an ephemeral VM |
| Dashboard hosting | GitHub Pages |
| Vulnerability data | OSV.dev API (keyless) |
| Package metadata | PyPI JSON API (keyless) |
| LLMs | Gemini API free tier, Groq free tier (also supports OpenRouter free models and local Ollama) |

## Quick start

```bash
pip install -e ".[dev]"
pytest                                    # fully offline, including end-to-end agent runs
export GEMINI_API_KEY=...  GROQ_API_KEY=...   # either one is enough
python -m patchwright run path/to/python/repo
```

To run it on GitHub, add the repository secrets `GEMINI_API_KEY`, `GROQ_API_KEY` and `PW_GITHUB_TOKEN` (a classic token with
the `public_repo` scope). Then go to **Actions → patchwright → Run workflow** and enter `owner/repo`. Verified fixes become PRs.

Each run writes these files to `runs/<id>/`: `report.md` (the PR body), `trace.jsonl`, `state.json`, `summary.json` and `publish.json`.

| Env var | Default | Meaning |
|---|---|---|
| `PW_MAX_FIX_ATTEMPTS` | 3 | Fixer rounds before giving up |
| `PW_MAX_ESCALATIONS` | 4 | Co-upgrade / version-ladder rounds |
| `PW_MAX_LLM_CALLS` | 20 | Hard LLM call budget per run |
| `PW_LLM_OUTAGE_WAITS` / `_WAIT_S` | 2 / 60 | Bounded waits when every provider is down |
| `PW_PROVE` / `PW_MAX_PROOFS` | 1 / 2 | Enable the Prover; packages to prove per run |
| `PW_PROVIDER_ORDER` | groq,gemini,openrouter,ollama | LLM priority (all configured providers are fallbacks) |
| `PW_MAX_WALL_S` | 1800 | Wall-clock budget per run |
| `PW_TEST_TIMEOUT_S` | 600 | Install + test timeout |

## Scope (deliberate)

Python, with `==` pins in `requirements*.txt`, and pytest. Narrow on purpose, so every claim can be checked.

## Credits and disclosure

All code in this repository, including the agents, orchestration, prompts, benchmark cases and dashboard, was written during
the hackathon window (December 2026).

**AI assistance:** this project was designed and written with substantial help from Claude (Anthropic) acting as a
pair programmer. Every run, benchmark result and PR shown was produced by the system itself on GitHub Actions.

**Third-party libraries:** [requests](https://github.com/psf/requests) (Apache-2.0),
[pydantic](https://github.com/pydantic/pydantic) (MIT), [packaging](https://github.com/pypa/packaging)
(Apache-2.0/BSD), [pytest](https://github.com/pytest-dev/pytest) (MIT). The benchmark fixtures pin
third-party packages (PyYAML, Jinja2, Django, Werkzeug, PyJWT, urllib3, Flask and others) under their own licences.

**Services and APIs:** [OSV.dev](https://osv.dev) vulnerability database, PyPI JSON API, Google Gemini API, Groq API,
GitHub REST API, GitHub Actions (`actions/checkout`, `setup-python`, `upload-artifact`, `download-artifact`,
`upload-pages-artifact`, `deploy-pages`) and GitHub Pages.

**Models:** pre-trained foundation models served by Google (Gemini) and Groq-hosted open-weight models, selected at
runtime from each provider's model list.
