# TW-FS1 evidence — symlinks and path traversal

Source of truth for public figures: `docs/evidence/register-match.json` (shipped register, 65 confirmed
findings). The legacy 0.1.0 sweep is in `docs/evidence/SUMMARY.json`; see `docs/evidence/README.md`.

## Shipped register match

TW-FS1 flags 10 confirmed findings: 6 executed and 4 swept.

| Finding | Repository | Tier |
|---|---|---|
| G-P02 | OWASP-top-10-LLM-assessment | executed |
| SA-01 | OWASP-top-10-LLM-assessment | executed |
| SA-02 | OWASP-top-10-LLM-assessment | executed |
| G-P04 | joiners-movers-leavers-agent | executed |
| G-P07 | FieldworkOrchestration | executed |
| G-P17 | FieldworkOrchestration | executed |
| G10-52 | FieldworkOrchestration | static |
| G3-03 | FieldworkOrchestration | static |
| G3-05 | OWASP-top-10-LLM-assessment | static |
| G3-10 | joiners-movers-leavers-agent | static |

## Legacy 0.1.0 sweep

- Hits: 22 across 12 repositories.
- Legacy in-scope: SA-37. Caught: SA-37 (100%).
- Hit repositories: Audit-criteria, Compliance-Report-Generator, FieldworkOrchestration,
  OWASP-top-10-LLM-assessment, SAAF-Project, SAAF-circuit-breaker, Stress-test---standalone-criteria,
  agent-drift-rater, agent-rogue-risk-assessor, joiners-movers-leavers-agent, llm_owasp, saaf-guard.
