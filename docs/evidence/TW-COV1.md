# TW-COV1 evidence — files the scan could not read or parse

Source of truth for public figures: `docs/evidence/register-match.json` (shipped register, 65 confirmed
findings). The legacy 0.1.0 sweep is in `docs/evidence/SUMMARY.json`; see `docs/evidence/README.md`.

## Shipped register match

TW-COV1 flags 0 confirmed findings. The shipped register was produced before this rule existed, so no
register finding is mapped to it. The rule comes from review V2-02 and V2-03: a silently skipped unreadable
or unparseable file must not make a scan look clean. See `docs/REVIEW-V2.md`.

## Tests

Positive and safe cases are in `tests/test_v2.py` and `tests/test_self_hardening.py`.
