# TW-NET1 evidence — server listens on all interfaces with no authentication

Source of truth for public figures: `docs/evidence/register-match.json` (shipped register, 65 confirmed
findings). The legacy 0.1.0 sweep is in `docs/evidence/SUMMARY.json`; see `docs/evidence/README.md`.

## Shipped register match

TW-NET1 flags 7 confirmed findings: 5 executed and 2 swept.

| Finding | Repository | Tier |
|---|---|---|
| G-P02 | OWASP-top-10-LLM-assessment | executed |
| G-P10 | SAAF-Project | executed |
| SA-01 | OWASP-top-10-LLM-assessment | executed |
| SA-02 | OWASP-top-10-LLM-assessment | executed |
| G-P30 | PBC-Assistant-Isabelle---IA-AI-Hackathon | executed |
| G3-05 | OWASP-top-10-LLM-assessment | static |
| G3-07 | SAAF-Project | static |

## Legacy 0.1.0 sweep

- Hits: 6 across 5 repositories.
- Legacy in-scope: SA-01, SA-02, SA-11, SA-12, SA-13. Caught: SA-01, SA-02, SA-11, SA-13 (80%).
- Hit repositories: OWASP-top-10-LLM-assessment, PBC-Assistant-Isabelle---IA-AI-Hackathon, SAAF-Project,
  Track-4-Audit-Report-Generator, saaf-guard.
