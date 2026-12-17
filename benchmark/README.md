# Patchwright benchmark

18 small but realistic Python projects, each pinning a real dependency with published advisories
(OSV.dev). Every case's tests pass with the old version, so the only thing that can break them is
the security upgrade. Cases are grouped by what they test:

| Kind | What a correct agent must do |
|---|---|
| `api-break` | Upgrade, then adapt the code to the library's breaking API change (Fixer agent) |
| `clean` | Upgrade with no code change |
| `co-upgrade` | Negotiate other pins that block the upgrade |
| `no-tests` | Patch, but report **unverified**, never "fixed" |
| `preexisting` | Ignore a test that was already failing; don't blame the upgrade for it |
| `refuse` | The project can't even build before any change, so refuse rather than guess |

Pins are stored in `deps.pin` instead of `requirements.txt`, so GitHub doesn't raise security alerts
for these deliberately vulnerable fixtures. The benchmark workflow renames the file before each run.

The `kind` is our **expectation**, not an input to the agent: the agent never sees it. Results
come from the live OSV and PyPI data and the free-tier LLMs on the day of the run, so they're reported
exactly as they come out, including the failures.

Run it: **Actions → benchmark → Run workflow**.
