# TW-NET5 evidence — server fetches a caller-controlled URL or path

Source of truth for public figures: `docs/evidence/register-match.json` (shipped register, 65 confirmed
findings). The legacy 0.1.0 sweep is in `docs/evidence/SUMMARY.json`; see `docs/evidence/README.md`.

## Shipped register match

TW-NET5 flags 6 confirmed findings: 4 executed and 2 swept.

| Finding | Repository | Tier |
|---|---|---|
| G-P02 | OWASP-top-10-LLM-assessment | executed |
| G-P10 | SAAF-Project | executed |
| SA-01 | OWASP-top-10-LLM-assessment | executed |
| SA-02 | OWASP-top-10-LLM-assessment | executed |
| G3-05 | OWASP-top-10-LLM-assessment | static |
| G3-07 | SAAF-Project | static |

## Legacy 0.1.0 sweep

- Hits: 6 across 3 repositories.
- Legacy in-scope: SA-01, SA-02, SA-11, SA-13, SA-22. Caught: all five (100%).
- Hit repositories: OWASP-top-10-LLM-assessment, SAAF-Project, saaf-portal.
