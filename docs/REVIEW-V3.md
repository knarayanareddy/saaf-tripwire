# End-to-end review: SAAF Tripwire 0.2.0 → 0.3.0

Base commit: `10ab196` (main). Reviewed on the public repository `knarayanareddy/saaf-tripwire`.

## Verdict
The core design is sound: a deterministic, offline gate that fails closed, takes its control config from the
base commit, and keeps model-based testing advisory. All 328 existing tests passed before any change.
The weak point was the newest surface. The coding-agent rules (TW-AGT1/2/3) matched the obvious spelling of
each attack and little else, and one NUL byte hid a committed key from the flagship secret rule.

## What it is
| Part | Role |
|---|---|
| `tripwire/` (20 rules) | static engine: CI, network, output, LLM, secrets, coverage, agent-harness rules |
| `tripwire/fence.py` | runtime prompt-injection fence and quote grounding |
| `tripwire/criteria.py` | per-agent pass/fail manifest and verdict |
| `action.yml`, `.github/workflows/` | composite action, reusable workflow, self-scan, live red team |
| `redteam/live/` | optional promptfoo and garak runs |
| `skill/saaf-tripwire/` | the audit method as an agent skill |

## Confirmed defects (each reproduced on 0.2.0, each fixed)
| ID | Severity | Defect in 0.2.0 |
|---|---|---|
| V3-01 | High | TW-AGT2 ignored `apiKeyHelper`, a setting that runs a command |
| V3-02 | High | TW-AGT2 ignored `ANTHROPIC_BASE_URL` redirects (CVE-2026-21852 class) |
| V3-03 | High | TW-AGT2 ignored `statusLine` commands |
| V3-04 | High | TW-AGT2 never read `.cursor/hooks.json` |
| V3-05 | Medium | TW-AGT2 missed `allowed-tools: Bash` written as a YAML list |
| V3-06 | High | TW-AGT1 never read `.codex/config.toml` |
| V3-07 | High | TW-AGT1 missed MCP servers inside `.gemini/settings.json` (and `.claude/settings.json`) |
| V3-08 | High | TW-AGT1 missed `bash -c "npx ..."` |
| V3-09 | Medium | TW-AGT1 missed `uv tool run` (and `npm exec`) |
| V3-10 | Medium | TW-AGT1 missed `docker run image:latest` |
| V3-11 | High | download-and-execute via `bash <(curl ...)` was not matched |
| V3-12 | High | TW-AGT3 missed data smuggled in variation selectors |
| V3-13 | Medium | a verbatim quote copied from fenced text containing `<` or `>` was rejected |
| V3-14 | Medium | a verbatim quote of a line the fence marks `[quoted]` was rejected |
| V3-15 | High | criteria checks inherited `GITHUB_ENV` and API keys |
| V3-16 | Medium | `.tripwireignore` pattern `?*` hid every finding and was not refused |
| V3-17 | High | TW-SEC1 skipped a source file that contained one NUL byte |
| V3-18 | High | the TW-SEC1 history scan showed no diff for such a file, so a deleted key stayed invisible |

Also changed without a probe ID: `self-scan.yml` signed verdicts on pull requests, where the pull request's own
code runs in the job that writes the verdict. Signing is now push-only (design fix, not exercised on GitHub).

## Verification
| Check | Result |
|---|---|
| Tests | 419 passed (328 original, 40 new in 0.3.0, 9 follow-up regression cases, 42 for the later AGT1/AGT3, audit-verifier and criteria-sandbox work) |
| Self-scan `--fail-on medium` with baseline, full history | 0 findings |
| Criteria verdict with baseline | PASS 3/3 |
| `docs/review/repro-2026-11-16.sh` | exit 0 |
| `actionlint` on all workflows | clean |
| `docs/self-audit/probes/probes.py` | 13/14. A8 fails because this sandbox lacks `ensurepip`; it fails identically on 0.2.0 |
| Agent rules on the 8 repositories from the post | two new hits, both real `curl | bash` / `irm | iex` lines in skill files |

One false positive was found during that last run and fixed before release: the new selector check fired on
`.wav` files that the decoder took for UTF-16.

## Not verified
- No GitHub Actions run. `redteam-live.yml` and `skill-scan.yml` have not executed: there is no model key here.
  The `aig-skill-scan` flags were checked against `--help` only, and its exit-code behaviour is unknown.
- The 50-repository recall table was not re-run (it needs the SAAF repositories). It still describes 0.1.0.
- Windows and macOS were not tested.

## Fixed after this review
- **TW-AGT3:** a payload spread one selector per visible character is now flagged. Interleaved selectors are
decoded with both common byte mappings; normal emoji variation selectors stay quiet.
- **TW-AGT1:** `npm`/`pnpm`/`yarn`/`bun` scripts are followed through `package.json`; `python -m` servers
  that are not local or standard-library modules are flagged; `docker compose run` is followed to the
  compose service image.
- **R-08:** the product now ships the six-phase audit report schema, coverage ledger schema and starter
  template, and a deterministic verifier (`tripwire audit verify`). The self-audit validator now calls the
  product verifier. The verifier checks structure, ledger statuses and optional trace files/lines; it does
  not run probe commands.
- The 2026-12-24 evidence items are addressed: README, HOW-IT-WORKS and the pitch use the shipped
  65-finding register; the legacy 0.1.0 corpus is labelled in `docs/evidence/README.md`; legacy `SA-20+`
  IDs are marked historical; all 20 rules have evidence pages; and the pitch placeholders are filled.
- `LICENSE` (MIT) is present.
- **`--allow-exec` sandbox:** `test:`/`command:` checks now run in Linux user, mount, PID, IPC and
  network namespaces plus `chroot`. The child runs as a different user (namespace uid 0 when the guard
  is unprivileged, `nobody` when the guard is root), sees only a copied `/work` tree and read-only
  `nosuid,nodev` runtime paths, has no shared IPC or network, and cannot write the host tree. Setuid bits
  are stripped and `PR_SET_NO_NEW_PRIVS` is set. Timeout cleanup works on both the rootless path and
  the passwordless-`sudo` fallback. If the sandbox cannot start, the criterion returns `error` (exit 2)
  and the check does not run.

## Still open
Nothing from this review remains open.
