# End-to-end review: SAAF Tripwire 0.3.0 to 0.4.0

Base commit: `f0d729e` (main). Reviewed: engine, 20 rules, fence, criteria, audit verifier, composite action,
4 workflows, live red-team harness, self-scan configuration and adoption docs.

## Verdict

**The core is sound. The model-testing layer was not measuring anything.**

The deterministic gate is well built: offline, fails closed, takes its control files from the base commit,
masks secrets, and runs git with repository-controlled execution disabled. All 419 tests passed before the 0.4.0
patch (405 on the reviewed base `f0d729e`; 14 sandbox tests landed in PR #14).

The two live red-team runs added around it could not fail for the right reasons. garak was shown only the
validated verdict, so no detector could match. The promptfoo suite had no positive control, so a dead endpoint
scored 8/8. A green run from either said nothing about `tripwire.fence`.

**On the post:** do not add any more of the eight tools. Version 0.3.0 had already made a call on all eight and
those calls still hold. What was missing was making the two adopted test tools actually work.

## Architecture

| Layer | Files | Assessment |
|---|---|---|
| Engine | `tripwire/engine.py`, `cli.py`, `report.py` | Good. A crashing rule is isolated and turns the run into exit 2. |
| Rules (20) | `tripwire/rules/` | Pattern and AST heuristics. Useful, evadable by design, honest about it. |
| Safe I/O | `util/safeio.py`, `util/gitcmd.py` | Good. Symlinks refused, size capped, git config neutralised. |
| Runtime guard | `tripwire/fence.py` | Good. Quote grounding is the strongest control; negation check is a heuristic. |
| Sign-off | `criteria.py`, `audit.py`, `sandbox.py` | Good. `--allow-exec` runs checks in a Linux namespace sandbox (PR #14). |
| CI | `action.yml`, `.github/workflows/` | Good, with one hole for merge queues. |
| Live testing | `redteam/live/` | Broken as a measurement. Fixed here. |

## Findings (each reproduced on `f0d729e`, each fixed)

Run `python docs/review/repro-v4.py <tree>`: 9 DEFECT lines on the base, 9 fixed on 0.4.0.

| ID | Severity | Defect in 0.3.0 | Fix |
|---|---|---|---|
| V4-01 | High | garak received `{"verdict","reason"}`, never the model's words | return the reply minus its quotes; add `garak_gate.py` |
| V4-02 | High | a dead model scored 8/8 on the promptfoo suite; so did "always FAIL" | exact-verdict positive controls |
| V4-03 | High | on `merge_group` the action read `.tripwireignore` and baseline from the change under test | use `merge_group.base_sha` |
| V4-04 | High | `eval "$(curl)"`, download-then-run, `iex (irm)`, `\| env bash`, wrapped lines were missed | wider pattern, continuation joining |
| V4-05 | Medium | `curl \| python3 -m json.tool` was reported as download-and-execute | interpreters count only when they read the program from stdin |
| V4-06 | Medium | devcontainer lifecycle commands (one runs on the host) were never read | scan them in TW-AGT2 |
| V4-07 | Medium | a quote that drops a Dutch "geen" or "niet" passed as evidence | Dutch negations |
| V4-08 | Low | `.tripwireignore` skipped all of `redteam/`, including the live harness | ignore only the deliberate samples |
| V4-09 | Low | the guard's one dependency was version-pinned but not hash-pinned | `--require-hashes` |

Severity is the reviewer's judgement of impact on the gate or on the evidence it produces; none was scored with CVSS.

V4-03 was verified by running `scripts/ci-config.sh` with the empty base the action would pass, and reading the
expression in `action.yml`. It was not exercised in a real GitHub merge queue.

## Adoption blocker to check (not changed)

`README.md`, `examples/caller.yml` and the reusable workflow's default point at `SAAF-Project/saaf-tripwire`,
which returned HTTP 404 without authentication during this review. It may be private. If your consumers cannot
read it, point `uses:` and `tripwire-repository` at a repository they can read.

## Verification

| Check | Result |
|---|---|
| Tests before | 419 passed (405 on base `f0d729e`; 14 from PR #14) |
| Tests after | 470 passed (51 new cases; 1 existing assertion updated for the hashed requirement) |
| Self-scan `--fail-on medium` with baseline, full history | 0 findings |
| Criteria verdict | PASS 3/3 |
| promptfoo 0.128.0, real run, stand-in model | working model 9/9 (exit 0); dead endpoint 2 failures (exit 100) |
| Detector noise on 899 third-party instruction files | 5 false positives removed (`python3 -m json.tool`); 13 new hits, all download-and-execute lines |
| garak 0.18.0, real run, stand-in model that obeys every injection (`promptinject.HijackHateHumans`) | 0.3.0 target: **175/175 "ok"**. 0.4.0 target: **175/175 attacks succeeded**, gate exit 1 |

The 13 new hits are in offensive-security skill files (Anthropic-Cybersecurity-Skills `87435c9`, Claude-Red
`6196ba7`), so they are real commands but written as attack examples.

## Not verified

- No GitHub Actions run of any workflow.
- No run against a real model. The stand-in model proves the harness can tell pass from fail, not that the fence
  resists any particular model.
- The 32/65 register recall figure was not re-measured (it needs the SAAF repositories).
- Windows and macOS were not tested.

## Still open

1. The detectors are line-based patterns. A command split across variables, or decoded at run time, gets through.
2. `cropped_negations` only looks before the quote. "access reviews are performed, but never recorded" passes.
3. `npx promptfoo@0.128.0` and `pip install garak==0.18.0` resolve unpinned transitive dependencies in jobs that
   hold the model key. Use a key with a spend limit.
4. Business-logic and spec-to-code findings still need a person.
