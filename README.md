# SAAF Tripwire

**One guard that stops the bad actors we actually found.** Built from a probe-backed security audit of the
SAAF-Project organisation (65 confirmed findings across 45 pinned repositories), it runs in seconds on every
push and on every pull request.

## The problem
SAAF agents read documents written by the people they audit, run on laptops and shared servers, and ship through
GitHub Actions. That makes three kinds of bad actor real: someone on the same network or a web page in the
operator's browser, an auditee who plants text in a document, and anyone who can touch the CI supply chain.

## What we found across 45 repos
We pinned 45 repositories by commit SHA and recorded **65 confirmed findings** (5 critical, 32 high,
28 medium): **40 proven with an executed probe**, **24 found by a rule sweep**, and **1 at organisation
level**. We also recorded **84 rejected candidates** with the observation that disproved them. In staging
copies, **38 fixes were shown to work** (vulnerable before, fixed after); two more were recorded from an
already-patched baseline. Every finding is written out in `docs/FINDINGS-REGISTER.md`. Examples: servers on
`0.0.0.0` with no login, `CORS *` letting any web page drive a local agent, real API keys left in git
history, a CI guard that the scanned repo could replace with its own code, and agents that accepted quotes
that never existed in the source.

## One guard, three ways to use it
Tripwire is one deterministic Python engine (offline, no LLM calls, whole repo in seconds). Every rule cites
the audit findings it would have caught (`tripwire rules`).

| Way | What it is | Who it is for |
|---|---|---|
| **CI check** | `action.yml`: scans, fails the build at your threshold, shows findings inline on PRs (SARIF) | any repo |
| **Reusable workflow** | `.github/workflows/tripwire.yml`: full-history secret scan, least privilege, every action SHA-pinned | adopt in 3 lines |
| **Claude Code skill** | `skill/saaf-tripwire/SKILL.md`: the audit method + the runtime prompt-injection guard (`tripwire.fence`) | agents and auditors |

## Adopt in 3 lines
Add `.github/workflows/tripwire.yml` to your repo (full file in `examples/caller.yml`):
```yaml
permissions:
  contents: read
  security-events: write
  actions: read
jobs:
  tripwire:
    uses: SAAF-Project/saaf-tripwire/.github/workflows/tripwire.yml@<release-sha>
    with: { tripwire-ref: "<release-sha>" }
```
`SAAF-Project/saaf-tripwire` must be readable by the consuming repository. If it is not (it was not publicly
readable when 0.4.0 was reviewed), use your own copy in `uses:` and pass `tripwire-repository`. With a merge
queue, add `merge_group:` to the caller's `on:` and keep `fetch-depth: 0`.

Already have findings you can't fix today? Accept them once and only fail on new ones:
`tripwire scan . --write-baseline .tripwire-baseline.json`, then pass `baseline: .tripwire-baseline.json`.

## Run it locally
```
pip install .
python -P -m tripwire scan <repo> --fail-on high      # --format text|json|sarif, --only TW-NET1, --no-history
python -P -m tripwire rules
```
Exit 0 = clean, 1 = findings at or above `--fail-on`, 2 = guard error (it fails closed). `-P` stops the scanned
repo from shadowing the guard. Secrets are always masked after 4 characters.

The history scan refuses to run on a **shallow clone** (exit 2) rather than report a false clean: in CI set
`fetch-depth: 0` on `actions/checkout`, or scan without history locally with `--no-history`.

In CI, pass `--config-from <trusted-dir>`: the action uses the base commit, so the change under test cannot
hide its own findings behind a `.tripwireignore` or a baseline it introduces (`action.yml`, review R-01/R-02).

## Criteria: pass/fail per agent
A scan answers "does this repo contain known-bad patterns". A criteria manifest answers "does this agent
meet each audit criterion", one line per criterion and a verdict you can gate on:

```yaml
# .tripwire/criteria.yml
version: 1
agent: my-agent
criteria:
  - {id: SA-39, check: {rule: TW-LLM1}}                      # read-only
  - {id: authz, check: {test: "tests/test_authz.py"}}        # runs pytest
  - {id: audit-log, check: {command: "python scripts/check_audit_log.py"}}
```
```
python -P -m tripwire criteria . --file .tripwire/criteria.yml --allow-exec
```
`rule` checks read the tree and honour `.tripwireignore`/`--baseline`. `test`/`command` checks execute code
and are **refused** unless `--allow-exec` is passed; allowed checks run in a Linux sandbox (user, mount, PID,
IPC and network namespaces plus `chroot`) and fail closed if the runner cannot provide it. The action mirrors
this with `criteria-exec` (default `false`) and runs `test` checks with `criteria-python` (see
[docs/CRITERIA.md](docs/CRITERIA.md)). The verdict is text or `--format json --output verdict.json`: exit 0 pass, 1 fail, 2 guard error.
The action exposes it as the `verdict` output and the reusable workflow publishes it as the
`saaf-tripwire-verdict` artifact (kept even when the verdict fails). `.github/workflows/self-scan.yml` signs
that artifact with `attest-build-provenance`; requiring the check on `main` is a repository setting an admin
must apply — see [docs/CRITERIA.md](docs/CRITERIA.md#sign-off-what-is-built-and-what-only-you-can-do).

## Audit reports: schema, ledger and verifier
Tripwire also ships the six-phase audit machinery: a JSON Schema for findings, a schema and starter
coverage ledger, and a deterministic verifier (R-08).

```
python -P -m tripwire audit schema                         # print both JSON Schemas
python -P -m tripwire audit template > coverage-ledger.json  # start a coverage ledger
python -P -m tripwire audit verify findings.json --ledger coverage-ledger.json --root .
```
The verifier checks confirmed findings have a trace, probe, before/after observations, fix and status;
checks rejected and needs-validation records have their required facts; checks the ledger has terminal
statuses and evidence for every unit; and with `--root` checks that each trace file and line exists inside
the audit root. It does **not** execute probe commands. Exit 0 = valid, 1 = invalid, 2 = read/parse error.
See `tripwire/audit.py` and `tripwire/audit-report.schema.json`.

## The guard practises what it preaches
Every action is pinned to a full commit SHA, the workflow has `contents: read`, `security-events: write` and
`actions: read` only, no event data is expanded inside a shell, the guard runs with `python -P`, and the repo passes its own
scan at `--fail-on medium` (`.github/workflows/self-scan.yml`). The guard has also been run through its own
methodology; the nine defects that found are in `docs/self-audit/REPORT.md`.

## Evidence: Tripwire matched against the 65-finding register
`docs/evidence/register-match.json` matches the 65 confirmed findings in `docs/FINDINGS-REGISTER.md` against
the rules. A finding is flagged when a rule fires in its repository on a file named in the finding. **32 of
the 65** confirmed findings are flagged: 22 of the 40 executed findings and 10 of the 24 swept findings. A
finding can match more than one rule. Per-rule pages are in `docs/evidence/`.

<!-- EVIDENCE:START -->
Source: `docs/evidence/register-match.json` — 65 confirmed findings; 32 flagged (22 executed, 10 swept).

| Rule | Flagged | Executed | Swept | Flagged findings |
|---|---|---|---|---|
| TW-AGT1 | 0 | 0 | 0 | - |
| TW-AGT2 | 0 | 0 | 0 | - |
| TW-AGT3 | 0 | 0 | 0 | - |
| TW-CI1 | 0 | 0 | 0 | - |
| TW-CI2 | 0 | 0 | 0 | - |
| TW-CI3 | 0 | 0 | 0 | - |
| TW-COV1 | 0 | 0 | 0 | - |
| TW-DEP1 | 0 | 0 | 0 | - |
| TW-FS1 | 10 | 6 | 4 | G-P02, SA-01, SA-02, G-P04, G-P07, G-P17, G10-52, G3-03, G3-05, G3-10 |
| TW-GATE1 | 2 | 2 | 0 | SA-04, SA-07 |
| TW-KEY1 | 11 | 8 | 3 | G-P01, G-P07, G-P17, SA-03, G-P28, SA-10, SA-11, SA-12, G10-52, G3-03, G3-04 |
| TW-LLM1 | 11 | 7 | 4 | G-P02, G-P10, SA-01, SA-02, G-P06, G-P16, G-P27, G10-62, G3-01, G3-05, G3-07 |
| TW-LLM2 | 2 | 1 | 1 | G-P16, G10-62 |
| TW-NET1 | 7 | 5 | 2 | G-P02, G-P10, SA-01, SA-02, G-P30, G3-05, G3-07 |
| TW-NET2 | 7 | 5 | 2 | G-P06, G-P08, G-P27, G-P30, G-P31, G3-01, G3-06 |
| TW-NET4 | 25 | 17 | 8 | G-P02, G-P10, SA-01, SA-02, G-P01, G-P06, G-P07, G-P17, SA-03, G-P05, G-P08, G-P27, G-P28, G-P30, SA-10, SA-11, SA-12, G10-52, G3-01, G3-03, G3-04, G3-05, G3-06, G3-07, G3-09 |
| TW-NET5 | 6 | 4 | 2 | G-P02, G-P10, SA-01, SA-02, G3-05, G3-07 |
| TW-OUT1 | 1 | 1 | 0 | SA-03 |
| TW-OUT2 | 0 | 0 | 0 | - |
| TW-SEC1 | 0 | 0 | 0 | - |

The other findings need a person or an agent: business logic, spec-to-code gaps and LLM output trust are what
the skill's method and `tripwire.fence` are for.
<!-- EVIDENCE:END -->

## New in 0.5.0

* **Quote grounding needs whole words:** `compliant` no longer grounds inside `noncompliant`; trailing denials are flagged.
* **TW-AI1:** AI agents in CI that outsiders can steer.
* **TW-AGT4:** credential exfiltration, concealment and override directives in agent instruction files.
* **Fence:** chat-template markers and decorated role headers are handled.
* **Live red team:** promptfoo and garak install from lockfiles before the model key is in the step.

Neither new rule is backed by the SAAF register. See `docs/DECISIONS-V5.md`.

## New in 0.4.0
- **Live red team that can fail:** garak now sees the model's words and has a gate; promptfoo has positive controls.
- **Merge queues:** suppressions come from the merge group's base, not the change under test.
- **Agent rules:** more download-and-execute spellings, fewer false positives, devcontainer commands.
- **Fence:** Dutch negations. **Supply chain:** the guard's dependency is hash-pinned.
- **Live red team:** promptfoo and garak installs use committed lockfiles; install steps run without the model key.
- **Criteria sandbox:** `--allow-exec` checks run as a different user in Linux namespaces.

See `docs/REVIEW-V4.md` and `docs/DECISIONS-V4.md`.

## New in 0.3.0
- **Agent rules see more:** command-valued and endpoint-redirecting settings, Cursor hooks, Codex/Gemini MCP
  configs, shell-wrapped launches, unpinned images, stacked variation selectors.
- **Secrets:** a NUL byte no longer hides a source file from TW-SEC1, in the tree or in history.
- **Fence and criteria:** honest quotes containing `<`/`>` ground; checks no longer receive CI command files or keys.
- **SARIF:** CWE and OWASP LLM tags. Optional AI-Infra-Guard skill scan (`.github/workflows/skill-scan.yml`).

See `docs/REVIEW-V3.md` and `docs/DECISIONS-V3.md`.

## New in 0.2.0
- **Coding-agent files:** TW-AGT1 (MCP servers), TW-AGT2 (hooks and blanket permissions), TW-AGT3 (invisible text).
- **No silent skips:** TW-COV1 reports files that were too large or would not parse.
- **Stricter CI:** pull requests need the base commit (`fetch-depth: 0`), and the criteria manifest is read from it.
- **Fence:** strips all invisible characters; `cropped_negations()` catches quotes that drop a "no".
- **Optional live red team:** promptfoo and garak, see `redteam/live/README.md`.

The register match above was not re-run on the repositories for 0.3.0. The older 0.1.0 per-rule sweep on 50
repositories (44 confirmed findings) is kept in `docs/evidence/SUMMARY.json`; `docs/evidence/README.md` explains
why it is a separate, historical corpus. See `docs/REVIEW-V2.md` and `docs/DECISIONS-V2.md`.

## Layout
`tripwire/` engine, rules and CLI · `tripwire/audit.py` audit schema, ledger and verifier · `tripwire/fence.py`
runtime injection guard · `tests/` fixtures per rule · `docs/METHOD.md` the audit method · `docs/evidence/`
per-rule hits on the real repos.
