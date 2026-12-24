# Every decision, explained

Each entry gives the choice, the reason, what I rejected and what it costs you.

## A. Direction

### A1. Upgrade in place instead of rewriting
**Choice.** v2 is an overlay of complete files on your repo. Public behaviour (commands, exit codes, rule IDs, action inputs) is unchanged.
**Why.** The engine already has the hard properties (determinism, fail-closed rule crashes, safe git), and 304 tests describe them. A rewrite would throw that evidence away.
**Rejected.** Porting to TypeScript or a new plugin framework: large churn and no security gain.
**Cost.** Some existing design limits remain, such as vocabulary-based taint tracking in the LLM rules.

### A2. The gate stays deterministic, offline and LLM-free
**Choice.** No tool that calls a model can block a merge.
**Why.** A gate must give the same answer for the same commit. A model-based scanner can be prompt-injected by the code it reads, needs a secret on pull requests, and sends source to a third party. Any one of those is disqualifying for a required check.
**Consequence.** This single rule decides most of the integration questions below.

### A3. Fix the guard before adding tools
**Choice.** The false-"clean" defects (V2-01, 02, 03, 09) come first.
**Why.** Adding eight integrations to a gate that a pull request can talk into passing adds no security.

## B. The eight repositories in the post

The post recommends them as "the only ones worth it". Most are **offensive tools or agent knowledge packs**, which is a different job from a CI guard. Popularity was not a criterion. The star counts come from the post and I did not verify them (the GitHub API was rate-limited).

### B1. promptfoo: **integrate**, as an optional live test
**Why.** `tripwire.fence` claims to resist prompt injection, but its tests only check string transformations. Nothing tested it against a model. promptfoo gives readable, versioned attack cases with a pass/fail result and is MIT licensed.
**How.** A custom provider runs each document through fence, JSON validation and quote grounding. Version pinned to 0.128.0. A control run with the fence off shows whether the fence matters.
**Not in the gate** because results depend on a model (A2). Note that promptfoo's README says it is now part of OpenAI; if vendor neutrality matters to you, weigh that.
**Caveat.** With the fence off, the control also skips validation, so the comparison measures the whole pipeline, not the fence alone.

### B2. garak: **integrate**, as an optional weekly probe
**Why.** promptfoo cases are the attacks I thought of. garak (Apache-2.0) brings a maintained library of latent-injection and prompt-injection probes I did not write.
**How.** A 10-line `function` generator target, matching the signature in garak 0.18.0 source. No garak code is vendored.
**Cost.** Heavy install, many model calls, noisy detectors. Its score is for reading, not gating. **I did not run garak itself.**

### B3. Tencent AI-Infra-Guard: **borrow the threat classes, do not depend on it**
**Why.** It is the closest match to a real gap: scanning MCP servers and skills. But `aig-mcp-scan` and `aig-skill-scan` require `LLM_API_KEY` according to its README, which breaks A2.
**How.** I wrote deterministic rules TW-AGT1 to AGT3 for the statically decidable part. I copied no code.
**When to use the real thing.** Before approving a third-party MCP server or skill, run it by hand. It reasons about tool behaviour, which regexes cannot.

### B4. Anthropic-Cybersecurity-Skills: **reference only**
**Why.** It is a large community library (its README states it is not affiliated with Anthropic). Vendoring hundreds of instruction files into a security repo adds a supply-chain surface that you would have to review, since skills are instructions your agent obeys.
**Used for.** A false-positive corpus for the new rules.

### B5. Claude-Red: **do not integrate**
**Why.** Offensive techniques for red-team operators. A repo whose job is to stop attacks in CI has no use for them, and loading them into an auditing agent widens what it can be steered into doing. **Used for** false-positive testing only.

### B6. pentest-ai-agents: **do not integrate**
**Why.** Same reasoning. Its 0 findings from the new rules was a useful quiet-corpus result.

### B7. PentestGPT: **do not integrate**
**Why.** An autonomous agent that drives tools against live targets. It needs authorisation and scope, is non-deterministic, and tests running systems, not diffs.
**If you want it,** run it as a separate, authorised engagement against a staging deployment.

### B8. T3MP3ST: **do not integrate**
**Why.** Autonomous offensive framework, and AGPL-3.0: combining its code with an MIT project would impose copyleft obligations.

## C. The fixes

### C1. Criteria manifest comes from the base commit (V2-01)
**Why.** The manifest defines "pass". That is control-plane input, the same class as the ignore file and baseline, which your earlier review already moved to the base commit.
**Choice.** `criteria.run` loads from `--config-from` when given; `ci-config.sh` copies the manifest from the base; names containing `..` or starting with `/` are refused.
**Rejected.** Comparing the two manifests and warning: warnings get ignored.
**Cost (behaviour change).** A PR that *introduces* a manifest and enables the input fails. Merge the manifest first. This matches how baselines already behave.

### C2. Missing base commit is an error (V2-09)
**Why.** "I cannot find the trusted config" must not mean "use the untrusted one".
**Cost (behaviour change).** Shallow PR checkouts now exit 2. Fix: `fetch-depth: 0`.
**Also.** Paths are now resolved as `base:./name`, so scanning a sub-directory reads that directory's config rather than the repo root's.

### C3. Unread content is a finding, not silence (V2-02, V2-03)
**Choice.** A rule, TW-COV1, instead of a log line or a hard crash.
**Why.** As a finding it shows up in SARIF, respects `--fail-on`, and can be accepted deliberately through the ignore file.
**Severity.** Oversize text is high; an unparsable Python file is high only if it talks to an LLM, otherwise medium, so a stray Python 2 script does not block by default.
**Rejected.** Raising the 8 MB cap: it only moves the hiding place and risks memory exhaustion.
**Cost.** Large legitimate data files get flagged (AI-Infra-Guard has one). Ignore them after review.

### C4. Strip every invisible code point in the fence (V2-04)
**Choice.** Remove Unicode category `Cf` and variation selectors, not a hand-written list.
**Why.** The old list had six characters and missed the whole Tags block. Lists of invisible characters go stale.
**Cost.** Zero-width joiners used by emoji and some scripts (Persian, Indic) are removed from the text sent to the model. Quote checking normalises both sides, so grounding still works.

### C5. Fold look-alike letters only to *detect* role headers
**Why.** `SYSTЕM:` with a Cyrillic Е slipped past. Rewriting all look-alikes would corrupt genuine Russian or Greek evidence, so the folded copy is used for matching and the original text is kept.

### C6. Cropped negation is a separate function
**Choice.** `cropped_negations()` sits beside `check_quotes()`, which is unchanged.
**Why.** Changing what `check_quotes` returns would silently alter every existing caller, and this heuristic is weaker than verbatim grounding. Treat a hit as "needs a human".
**Action for you.** Existing agents get the protection only when they call it.

### C7. Baselines count entries (V2-08)
**Why.** One line in a baseline should accept one finding.
**Compatibility.** The file format is unchanged, and `--write-baseline` already wrote one entry per finding. Hand-deduplicated baselines may now surface extra findings, which is the point.
**Limit.** Fingerprints ignore line numbers, so *which* identical finding counts as accepted is positional. The number is right; the line reported may be the old one.

### C8. Add distinctive key prefixes only (V2-06)
**Why.** `gsk_`, `glpat-`, `npm_` and similar are near-zero false positive. I did not loosen the generic entropy rule, which would add noise.

## D. The new agent rules

### D1. Three rules, not one
AGT1 (what MCP servers run), AGT2 (what executes or skips approval) and AGT3 (what you cannot see) have different fixes and different false-positive profiles, so each can be ignored or selected with `--only`.

### D2. Severity follows evidence
Download-and-execute in a hook or MCP command is critical. Unpinned packages and `Bash(*)` are high. A committed hook that is not obviously dangerous is medium, as is `curl | sh` inside instruction text, because security documentation legitimately contains install commands. On the Claude-Red and Cybersecurity-Skills corpora these were the only AGT2 hits, and none reached high.

### D3. Emoji flags are exempt, narrowly
Subdivision flags are built from tag characters. Only a black flag, 2 to 7 lowercase or digit tags and a cancel tag are exempt, which limits how much can hide in the exemption.

### D4. Unparsable config files are reported
A broken `.mcp.json` yields a medium finding instead of being skipped, for the same reason as C3.

## E. Workflow and packaging

### E1. Live tests run weekly or by hand, never on pull requests
So the model key is never available to untrusted code, and flaky model output never blocks a merge.

### E2. Every new action is pinned to a commit SHA and tools to exact versions
The repo's own rules demand it, and the self-scan covers the new workflow. Transitive dependencies of `npx` and `pip install garak` are **not** locked; that is acceptable for a non-blocking job with a read-only token, but the model key is exposed to them. Use a low-limit, dedicated key.

### E3. Adapters live in `redteam/live/`
Not `redteam/garak/`, which would shadow the real `garak` package when `redteam/run.py` puts `redteam/` on the import path.

### E4. Version 0.2.0
New rules and two stricter CI behaviours can turn a green build red, so this is not a patch release. Read C1 and C2 before upgrading pinned consumers.

### E5. What I deliberately did not do
No LICENSE file, no change to the 50-repo recall table, no new runtime dependency, no dashboard inside the guard, and no auto-fixing. A security gate that edits code is a second thing to secure.
