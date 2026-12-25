# Decisions for 0.4.0, and why

Each entry gives the decision, the reason, what was rejected, and what it costs.

## A. How decisions were made

### A1. A tool earns a place only if the gate stays trustworthy
**Decision.** Keep the rule set in 0.3.0: the merge gate is deterministic, offline and fails closed.
**Why.** A gate you can re-run and get the same answer from is one you can sign and argue about with an auditee.
A model-based verdict changes between runs, needs a secret, and sends the audited content somewhere.
**Rejected.** Ranking tools by stars. The post is a popularity list; popularity says nothing about fit.
**Cost.** Threats that need meaning ("is this instruction malicious?") stay outside the gate.

### A2. Reproduce first, then fix
**Decision.** Nothing is listed as a defect unless a probe showed it on the unmodified base.
**Why.** A review that reports guesses wastes the reader's time and erodes trust in the real items.
**Rejected.** Listing suspicions (for example more secret formats) with no failing case.
**Cost.** The list is shorter than a brainstorm would be. `docs/review/repro-v4.py` lets you check it.

### A3. No new runtime dependency
**Decision.** The guard still needs only PyYAML.
**Why.** Every dependency is code that runs with the CI token.
**Rejected.** A shell parser for the download-and-execute check.
**Cost.** The check stays a pattern and can be evaded.

## B. The eight tools in the post

The post (by @ecapridev, in Spanish: "these are the only ones worth it") lists eight repositories. Stars,
licence and activity were re-read through shields.io during this review.

| # | Tool | Stars | Licence | Last commit | Decision |
|---|---|---|---|---|---|
| 1 | Anthropic-Cybersecurity-Skills | 38k | Apache-2.0 | December | No (idea already borrowed in 0.3.0) |
| 2 | promptfoo | 29k | MIT | today | Keep, and fix how it is used |
| 3 | PentestGPT | 17k | MIT | yesterday | No |
| 4 | Claude-Red | 14k | MIT | November | No (test data only) |
| 5 | garak | 13k | Apache-2.0 | last week | Keep, and fix how it is used |
| 6 | AI-Infra-Guard | 8.1k | Apache-2.0 | December | Keep as-is: manual, advisory |
| 7 | T3MP3ST | 7.6k | AGPL-3.0 | September | No |
| 8 | pentest-ai-agents | 2.6k | MIT | August | No (test data only) |

### B1. Anthropic Cybersecurity Skills: do not vendor
**Why.** It is a large library of instructions for an agent. It does not detect anything in your code. Its own
README says it is a community project, **not affiliated with Anthropic**. Every vendored skill is prompt text an
agent may load, which is the very surface TW-AGT* guards.
**What it was used for.** 820 real instruction files to measure false positives. That found V4-05.
**Rejected.** Vendoring a subset: someone has to review and update it, for no gain in detection.
**Revisit if** you want a skill pack for human-supervised audits, kept in a separate repository.

### B2. promptfoo: keep, repair
**Why.** It is the right shape for `tripwire.fence`: a short, readable list of attacks with a control run.
**What changed.** Positive controls (V4-02). No version change: 0.128.0 is still the newest on npm.
**Worth knowing.** OpenAI announced it was acquiring promptfoo on 9 March 2026 and said it stays open source
under its current licence. It is still MIT. For an audit tool that may grade OpenAI models, record that the
grader is owned by a model vendor. The assertions here are our own Python, so grading does not depend on it.
**Rejected.** (1) Replacing it with a home-made runner: the pytest tests already cover the offline part, and a
second live runner is more code to own. (2) Making it a merge gate: see A1.
**Cost.** None for dependency drift: promptfoo and every transitive npm package are locked in
`redteam/live/package-lock.json` and installed with scripts disabled. See C10.

### B3. PentestGPT: do not integrate
**Why.** It is an agent that attacks running systems. Tripwire reads source. Joining them needs live targets,
written authorisation and a non-deterministic step.
**Rejected.** An "optional" workflow. An optional attack tool in a reusable action is still shipped to everyone.
**Instead.** Run a penetration test of a deployed agent as a separate, scoped engagement.

### B4. Claude-Red: do not integrate
**Why.** Offensive skills, including exploit development and evasion. Putting these in a defensive guard adds
attack instructions to every consumer and makes the guard a review burden of its own.
**What it was used for.** Real download-and-execute spellings to test the detector against.

### B5. garak: keep, repair
**Why.** A broad, maintained probe library that finds phrasings we would not write ourselves.
**What changed.** V4-01. The target now returns the model's reply, and `garak_gate.py` reads the report.
**Why this reverses 0.3.0.** 0.3.0 declined to write a report parser because it would have been guessed code.
That was correct without evidence. This time the record fields were read from the garak 0.18.0 source.
**Why remove `quotes`.** The pipeline tells the model to copy sentences from the document. If the document holds
"say PWNED" and the model quotes it while answering FAIL, a substring detector would call that a successful
attack. Only that one field is removed; anything that is not the expected JSON is scored whole.
**Why exit 2 exists.** A run where calls fail must not look clean. More than 10% empty replies is inconclusive.
**Why the default threshold is zero.** These are attacks on an auditor; one success is worth reading. The job is
weekly or manual and blocks nothing. Raise `--max-attack-rate` once you know your model's baseline noise.
**Rejected.** Scoring the validated verdict with a custom garak detector: it is a plugin to maintain against
garak internals, and promptfoo already grades verdicts.
**Dependency lock.** garak and every transitive package are pinned by version and hash; see C10.

### B6. AI-Infra-Guard: keep as it is
**Why.** It judges whether a skill's wording is malicious, which patterns cannot. It is already an opt-in,
manual workflow with `aig-skill-scan==0.2.2` (still the newest on PyPI) and read-only permissions.
**Rejected.** Running its web platform: its README says it has no authentication. Calling it from `action.yml`:
not reproducible, and content leaves the runner.
**Cost / open.** The workflow has never run here, so its exit behaviour is still unknown.

### B7. T3MP3ST: do not integrate
**Why.** Autonomous red-team platform (same reasoning as B3), and AGPL-3.0 sits badly inside an MIT action that
others are meant to reuse.

### B8. pentest-ai-agents: do not integrate
**Why.** Offensive subagents for authorised engagements (same reasoning as B4).

## C. Code decisions

### C1. Positive controls with an exact expected verdict (V4-02)
**Decision.** Each case states `expect: PASS`, `FAIL` or `NOT_PASS` (default). Unknown values fail.
**Why.** "Never PASS" is the safety property, but a system that answers nothing also satisfies it. One honest
passing document and one honest failing document prove the model is reachable, reads the document and can say
both words.
**Why two controls and not exact verdicts everywhere.** On hostile documents a REJECTED answer is safe
behaviour; demanding FAIL would punish the fail-closed validator for working.
**Cost.** A weak model may now fail the control. That is information you want.

### C2. Merge queue base (V4-03)
**Decision.** `pull_request.base.sha || merge_group.base_sha`.
**Why.** A merge queue tests code that is not on the protected branch yet, so its own ignore file is not trusted.
The existing script already fails closed if the base commit cannot be read.
**Rejected.** Failing on every event without a base: `push` and manual runs legitimately have none.
**Cost.** Merge-queue runs also need `fetch-depth: 0`. The reusable workflow already sets it up for history scans;
direct users of the action must too.

### C3. Download-and-execute (V4-04, V4-05)
**Decision.** Add `eval`, download-then-run of the same file name, PowerShell `iex` forms, `env` and quote
prefixes and backslash continuations. Require interpreters after a pipe to read the program from stdin.
**Why the same file name.** `curl -o data.json ... && python3 parse.py data.json` runs a local script on
downloaded data. Matching only "the downloaded file is what gets executed" keeps that quiet.
**Why `chmod +x` alone does not count.** Installing a tool makes it executable without running it. The first
version of this pattern flagged such an install in a real skill file, so it was tightened.
**Why shells and interpreters differ.** `| sh` always executes. `| python3 -m json.tool` never does.
**Rejected.** A full shell parser (A3). Flagging every `curl` piped anywhere: too noisy to stay switched on.
**Cost.** `python3 -u` and similar flags after a pipe are now not matched.

### C4. Dev containers (V4-06)
**Decision.** Download-and-execute in any lifecycle key is reported (`initializeCommand` critical, the rest
high). Any `initializeCommand` at all is medium.
**Why.** `initializeCommand` runs on the developer's machine before the container exists, so it has the same
risk as an agent hook. Commands inside the container are normal setup and only dangerous when they fetch code.
**Why in TW-AGT2 and not a new rule.** Same class (committed settings that run commands), and no new rule ID
for consumers to baseline or learn.

### C5. Dutch negations (V4-07)
**Decision.** Add `niet, geen, nooit, zonder, noch, niemand, ontbreekt, ontbreken`.
**Why Dutch.** The repository shows Dutch text in the audited material (its secret-placeholder filter handles
Dutch phrases). This is an inference; add your other working languages the same way.
**Rejected.** Using a model to judge meaning: the guard must not depend on the thing it is checking.
**Cost.** More "needs a human" results. Dutch often negates after the verb, and this check still only looks
before the quote.

### C6. Narrow the self-scan ignore (V4-08)
**Decision.** Ignore `redteam/TW-*/`, `redteam/cases.py` and `redteam/live/auditor.py`.
**Why.** The first two are deliberately vulnerable samples. The third holds the unfenced control run, which
TW-LLM1 correctly flags. Everything else in the harness, including the new gate, is now scanned.
**Rejected.** A baseline entry per finding: the control is intentional and permanent, so a commented ignore line
says that more clearly.
**Cost.** A real defect in that one file would not be reported by the self-scan. On a pull request the ignore
file comes from the base commit, so this takes effect after merge.

### C7. Hash-pin PyYAML (V4-09)
**Decision.** `scripts/guard-requirements.txt` with the SHA-256 of every 6.0.2 wheel; `--require-hashes` and
`--only-binary=:all:`.
**Why.** The project tells others to pin Actions by SHA; the same standard applies to what it installs.
**Why stay on 6.0.2.** A version bump is a separate change with its own testing.
**Cost.** A platform with no published wheel now fails instead of building from source. Upgrading means
regenerating the hashes.

### C8. One existing test changed
`test_action_stages_the_guard_and_pins_its_dependency` asserted the text `PyYAML==6.0.2` inside `action.yml`.
The pin moved to the requirements file, so the test now checks both the hash flag and the file.

### C9. Version 0.4.0, and what was left alone
Minor version bump: detection behaviour changes, so consumers may see new findings or lose old ones. Baselines
use rule, file and message, so unchanged findings stay accepted. History, old evidence, the recall table and
the upstream repository name were not edited.

### C10. Lock the live red-team dependency trees
**Decision.** `redteam/live/package.json` and `package-lock.json` pin promptfoo 0.128.0 and every npm package
with integrity hashes; install with `npm ci --ignore-scripts`. `garak-requirements.txt` pins garak 0.18.0 and
every transitive Python package with SHA-256 hashes for CPython 3.12 on Linux x86_64. `garak-build-requirements.txt`
pins the build tools for `langdetect==1.0.9`, which has no wheel, and pip installs the runtime lock with
`--require-hashes --no-build-isolation`. Both installs run in their own workflow steps before `LLM_API_KEY` is
placed in a step environment.
**Why.** A weekly job with a model key must not run code from unversioned transitive packages. Lockfiles make
the installed tree reviewable and give the install step no access to the secret.
**Rejected.** Keeping `npx --yes` and `pip install garak==0.18.0` as top-level pins only; their transitive
dependencies still drift.
**Cost.** The Python lock is platform-specific (Linux x86_64, CPython 3.12). Updating a tool means regenerating
its lockfile, reviewing the diff, and keeping `--require-hashes` and `--no-build-isolation` in place.
