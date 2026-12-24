# End-to-end review of SAAF Tripwire 0.1.0

**Reviewed:** `knarayanareddy/saaf-tripwire` at `5688169` (main).
**Method:** read the engine, rules, action, workflows, fence and prior reviews; ran the test suite; then wrote hostile inputs and executed them against the unmodified code.

## Verdict

The core is good and worth keeping: a small deterministic engine, fail-closed on rule crashes, secret masking in two layers, git invoked with repo-controlled execution disabled, SHA-pinned actions, and an unusually honest record of its own previous reviews. **Do not rewrite it.**

The weaknesses share one theme: **several paths still report "clean" or "pass" without having looked, or let the change under test decide what gets looked at.** The repo's own review closed this for `.tripwireignore` and the baseline, but not for the criteria manifest, unreadable files or shallow checkouts. It also has no coverage of the coding-agent files (MCP configs, hooks, skills) that are now a primary attack surface.

## Baseline

| Check | Result on 0.1.0 |
|---|---|
| Unit tests | 303 of 304 pass. The one failure needs the package installed (`python -P -m tripwire`); all 304 pass with `PYTHONPATH` set |
| Self-scan at `--fail-on medium` with its baseline | 0 findings, 16 rules |
| v2 on the same suite | 321 of 321 pass (304 original, unchanged, plus 17 new) |
| v2 self-scan | 0 findings, 20 rules |

## Findings

Severity is my judgement. Every row was executed on both versions; the captured output is shown in the web report.

| ID | Severity | Finding | Fixed in |
|---|---|---|---|
| V2-01 | **High** | The criteria manifest is read from the pull request even when `--config-from` points at the base commit. A PR swaps the check to a rule that passes and the verdict flips from FAIL to PASS | `criteria.py`, `ci-config.sh`, `action.yml` |
| V2-02 | **High** | A file over 8 MB is dropped without a word. Padding a file hides a key from the tree scan | `rules/cov_unscanned.py` |
| V2-03 | **High** | One syntax error removes a Python file from every AST rule; an unfenced prompt then scans clean | `rules/cov_unscanned.py` |
| V2-04 | **High** | `fence.neutralise()` lets Unicode Tag characters through, so invisible instructions reach the model inside the fence | `fence.py` |
| V2-05 | **High** | No rule looks at MCP configs, agent hooks, blanket permissions or hidden text in `CLAUDE.md` / `SKILL.md` | `rules/agt_*.py` |
| V2-06 | Medium | Groq, xAI, GitLab, npm (and others) keys passed as bare arguments are not detected | `rules/sec_secrets.py`, `report.py` |
| V2-07 | Medium | `check_quotes` accepts a quote cropped from its negation: "access reviews are performed" grounds against "**no** access reviews are performed" | new `fence.cropped_negations()` |
| V2-08 | Medium | A baseline is a set, so one accepted finding also suppresses later ones with the same digit-normalised message in the same file | `cli.py` |
| V2-09 | **High** | On a PR whose base commit is missing (shallow checkout), `ci-config.sh` warns and then trusts the PR's own `.tripwireignore` | `ci-config.sh` |

V2-09 applies to users of the composite action with `history: false` and a default checkout. The bundled reusable workflow uses `fetch-depth: 0` and was not exposed.

## Smaller observations (not changed)

- `pyproject.toml` declares MIT, but there is no `LICENSE` file. Add one; it is a legal choice, so I did not make it for you.
- The README and examples point at `SAAF-Project/saaf-tripwire` while this review was of the `knarayanareddy` copy. Confirm which is canonical before adopters pin a SHA.
- The recall table in the README was produced by 0.1.0 on 50 repositories I do not have. It has **not** been re-measured for v2.

## What is still open after v2

1. `test:` and `command:` criteria execute code from the PR. The manifest now comes from the base, but the test files do not. Protect them with CODEOWNERS.
2. A PR can edit the workflow that calls the guard. Only branch protection (required check plus owner review of `.github/`) stops that.
3. `cropped_negations` is an English heuristic. It cannot tell whether a grounded quote is *relevant*.
4. Static rules are not a proof of safety. A clean result means "none of these 20 patterns".
5. The live red-team workflow has never run on GitHub or against a real model. promptfoo was run locally against a stub; garak was not installed or run.
