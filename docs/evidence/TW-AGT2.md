# TW-AGT2 evidence — committed agent settings that execute code

Source of truth for public figures: `docs/evidence/register-match.json` (shipped register, 65 confirmed
findings). The legacy 0.1.0 sweep is in `docs/evidence/SUMMARY.json`; see `docs/evidence/README.md`.

## Shipped register match

TW-AGT2 flags 0 confirmed findings. The shipped register was produced before this rule existed, so no
register finding is mapped to it. The rule comes from review V2-05; see `docs/REVIEW-V2.md`.

## Tests

Positive and safe cases are in `tests/test_v2.py` and `tests/test_v3.py`. The v0.3.0 cases cover
`apiKeyHelper`, `statusLine`, endpoint/proxy redirects, code-injecting env keys, Cursor hooks and YAML-list
`allowed-tools: Bash`.
