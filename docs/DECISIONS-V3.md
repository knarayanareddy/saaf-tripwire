# Decisions for 0.3.0, and why

Each entry gives the decision, the reason, what was rejected, and what the choice costs.

## A. Ground rules

### A1. A tool earns a place only if it keeps the gate trustworthy
The gate is deterministic, offline and fails closed. That is why its verdict can be signed and argued about.
Anything that needs a model, a network or a live target is at most advisory. Licence and maintenance come
second; popularity comes last.

### A2. Reproduce first, then fix
No defect is listed unless a probe showed it on unmodified 0.2.0. One probe (the `?*` ignore pattern) first used
a sample that never fired at all, so it proved nothing. It was rewritten with a control case and run on both
versions before being counted.

### A3. No new runtime dependency
The action installs exactly one pinned package, PyYAML, on purpose. TOML parsing uses `tomllib` from the standard
library (Python 3.11+, already the minimum).

### A4. Do not edit history, baselines or old evidence
The fake key in history stays baselined. The recall table is labelled as 0.1.0 and left alone, because printing
new numbers without re-running the audit would be invention.

## B. The eight repositories in the post

Star counts and licences were read from the GitHub API during this review.

### B1. promptfoo (MIT, 28.8k) — already integrated; strengthen
0.2.0 already pins 0.128.0, the newest release at review time. The gap was in use: the README says to always run
the unfenced control, but the workflow did not. It now does, as an informational step. The workflow also never
passed `LLM_BASE_URL`, so a non-OpenAI endpoint could not be tested in CI. Two cases were added (tag-character
smuggling, forged chat markers).
**Rejected:** making it a merge gate. Results vary between runs and would expose the model key to pull requests.

### B2. garak (Apache-2.0, 13.0k) — already integrated; keep its evidence
0.18.0 is current. garak does not fail the job when probes succeed, so a green run said nothing and the reports
were discarded with the runner. The reports are now uploaded as an artifact for a person to read.
**Rejected:** writing a pass/fail parser for its report now. Without a real run to look at, that would be guessed code.

### B3. AI-Infra-Guard (Apache-2.0, 8.1k) — adopt, opt-in only
It covers something Tripwire cannot: judging whether a skill's instructions are malicious in meaning. It ships as
a pip package with SARIF output. `skill-scan.yml` pins `aig-skill-scan==0.2.2`, runs on manual dispatch, has
`contents: read` only, and keeps the report as an artifact. Attribution is in the workflow header, following the
project's stated request.
**Rejected:** (1) calling it from `action.yml`: an LLM verdict is not reproducible and the content leaves the
runner. (2) Vendoring its rules: a second codebase to maintain. (3) Running its web platform: its own README says
it has no authentication.
**Cost:** its 10 dependencies are not hash-pinned and the process holds your model key. Use a key with a spend
limit. The package is not version-locked beyond the top level.

### B4. Anthropic Cybersecurity Skills (Apache-2.0, 38.1k) — borrow one idea, vendor nothing
Despite the name, its README says it is a community project **not affiliated with Anthropic**. It maps skills to
security frameworks. That idea is useful: `tripwire/mappings.py` now tags each rule with a CWE and, where it
fits, an OWASP LLM Top 10 (2025) category in SARIF. The mapping was written for this repo; no content was copied.
**Rejected:** vendoring 800+ skills. They do not improve detection and every one is prompt text an agent may load.

### B5. PentestGPT (MIT, 17.1k) — do not integrate
It is an autonomous agent for attacking running systems. Tripwire reads source code. Joining them would need live
targets, written authorisation and a non-deterministic step. If you want a penetration test of a deployed SAAF
agent, run it as a separate, scoped engagement.

### B6. Claude-Red (MIT, 13.5k) — do not integrate
It is a library of offensive skills, including exploit development and EDR evasion. Shipping these inside a
defensive guard adds attack instructions to every consumer's repository and makes the guard itself a risk to
review. It was useful as **test data**: the new rules were run against it.

### B7. T3MP3ST (AGPL-3.0, 7.6k) — do not integrate
An autonomous multi-agent red-team platform, so the reasons in B5 apply. Its AGPL licence also sits badly with a
project that declares MIT and is meant to be reused as an action.

### B8. pentest-ai-agents (MIT, 2.6k) — do not integrate
Offensive subagents for authorised engagements. Same reasoning as B6. Also used as test data.

## C. Code changes

### C1. Settings that execute or redirect (V3-01 to V3-05)
Hooks were the only executable setting checked. Added the command-valued keys, endpoint and proxy overrides,
code-injecting variables, Cursor hooks and YAML-list tools. A localhost endpoint is allowed so local gateways do
not fire. Command helpers are `medium` unless they download and execute, because some are legitimate and should
be reviewed and baselined, not banned.

### C2. MCP launch forms (V3-06 to V3-10)
The rule judged the first word of the command. It now unwraps `cmd /c`, `env` and `sh -c` (including chains),
reads Codex TOML and the servers inside Gemini and Claude settings, and checks container images.
**Cost:** the Docker flag list is finite; an unlisted flag with a value could be read as the image.

### C3. Download-and-execute spellings (V3-11)
Added process substitution, `irm`, `sudo -E` and absolute shell paths. **Rejected:** a shell parser. It is a large
dependency for a heuristic that will never be complete.

### C4. Variation selectors (V3-12)
A legitimate sequence uses one selector per base character, so two or more in a row is the signal. This keeps
emoji and CJK variants quiet. **Cost:** an interleaved payload evades it (listed as open).

### C5. Quote grounding (V3-13, V3-14)
The fence rewrites `<` to `‹` and marks forged headers, then `check_quotes` compared the model's copy with the
original and rejected it. That fails closed, but it rejects honest documents, and people respond by turning the
check off. Both sides are now normalised the same way. **Rejected:** fuzzy matching, which would accept
paraphrases. Tests show invented quotes still fail and dropped negations are still flagged.

### C6. Criteria child environment (V3-15)
A check could write `GITHUB_ENV` and change how the later Gate step runs. Those files and credential-named
variables are now withheld. **Rejected:** an allow-list (it would break ordinary test suites) and containers (not
available to every consumer). **Cost:** a variable such as `TOKENIZERS_PARALLELISM` is also withheld. This is not
a sandbox, and `docs/CRITERIA.md` says so.

### C7. Sign only on push
Because C6 is not isolation, a signature on a pull-request verdict could vouch for a forged file. Failing
verdicts are still signed on `main`. **Cost:** pull requests no longer produce attestations.

### C8. Catch-all ignore patterns (V3-16)
A deny-list of spellings can always be extended by one more. The new test is behavioural: a pattern that matches
two unrelated nested paths is refused. **Cost:** a very broad but intentional pattern is now refused and must be
narrowed.

### C9. NUL bytes (V3-17, V3-18)
Binary detection is right for images and wrong for `.js`. Files with source or config names are now always read,
and history gets a second `git log --text` pass limited to those names. **Rejected:** `--text` on everything,
which pulls binary assets into memory. **Cost:** history is diffed twice for source files, so large repositories
take longer; a timeout still fails closed.

### C10. Version 0.3.0
New findings can turn a green pipeline red, so this is a minor release, not a patch. Consumers pin by commit SHA
and choose when to move.

## D. Rolling it out
1. Apply the patch on `10ab196`, run `pytest`, open a pull request.
2. On your own repositories, run `tripwire scan . --only TW-AGT1,TW-AGT2,TW-AGT3,TW-SEC1` and fix or baseline.
3. Rotate any key that TW-SEC1 now reports. Removing the file is not enough.
4. Set the `LLM_API_KEY` secret and `LLM_MODEL` variable, then run the two manual workflows once and read the reports.
5. Merge, then move consumers to the new commit SHA.
6. Separately: add a `LICENSE` file and re-run the 50-repository evidence.
