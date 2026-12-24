# TW-NET4 evidence — unauthenticated route deletes data or spends the LLM key

Source of truth for public figures: `docs/evidence/register-match.json` (shipped register, 65 confirmed
findings). The legacy 0.1.0 sweep is in `docs/evidence/SUMMARY.json`; see `docs/evidence/README.md`.

## Shipped register match

TW-NET4 flags 25 confirmed findings: 17 executed and 8 swept.

| Finding | Repository | Tier |
|---|---|---|
| G-P02 | OWASP-top-10-LLM-assessment | executed |
| G-P10 | SAAF-Project | executed |
| SA-01 | OWASP-top-10-LLM-assessment | executed |
| SA-02 | OWASP-top-10-LLM-assessment | executed |
| G-P01 | Finding-analysis | executed |
| G-P06 | Agent-Auditor | executed |
| G-P07 | FieldworkOrchestration | executed |
| G-P17 | FieldworkOrchestration | executed |
| SA-03 | Finding-analysis | executed |
| G-P05 | Track-4-Audit-Report-Generator | executed |
| G-P08 | PBC-Assistant-Isabelle---IA-AI-Hackathon | executed |
| G-P27 | Agent-Auditor | executed |
| G-P28 | Finding-analysis | executed |
| G-P30 | PBC-Assistant-Isabelle---IA-AI-Hackathon | executed |
| SA-10 | Finding-analysis | executed |
| SA-11 | Finding-analysis | executed |
| SA-12 | Finding-analysis | executed |
| G10-52 | FieldworkOrchestration | static |
| G3-01 | Agent-Auditor | static |
| G3-03 | FieldworkOrchestration | static |
| G3-04 | Finding-analysis | static |
| G3-05 | OWASP-top-10-LLM-assessment | static |
| G3-06 | PBC-Assistant-Isabelle---IA-AI-Hackathon | static |
| G3-07 | SAAF-Project | static |
| G3-09 | Track-4-Audit-Report-Generator | static |

## Legacy 0.1.0 sweep

- Hits: 14 across 9 repositories.
- Legacy in-scope: SA-01, SA-02, SA-11, SA-12, SA-15. Caught: all five (100%).
- Hit repositories: Agent-Auditor, FieldworkOrchestration, Finding-analysis, OWASP-top-10-LLM-assessment,
  PBC-Assistant-Isabelle---IA-AI-Hackathon, SAAF-Project, SAAF-circuit-breaker,
  Track-4-Audit-Report-Generator, saaf-guard.
