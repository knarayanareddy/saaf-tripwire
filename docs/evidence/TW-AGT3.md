# TW-AGT3 evidence — hidden Unicode in code and agent files

Source of truth for public figures: `docs/evidence/register-match.json` (shipped register, 65 confirmed
findings). The legacy 0.1.0 sweep is in `docs/evidence/SUMMARY.json`; see `docs/evidence/README.md`.

## Shipped register match

TW-AGT3 flags 0 confirmed findings. The shipped register was produced before this rule existed, so no
register finding is mapped to it. The rule comes from review V2-04 and the garak latent-injection probes;
see `docs/REVIEW-V2.md`.

## Tests

Positive and safe cases are in `tests/test_v2.py` and `tests/test_v3.py`. The v0.3.0 cases cover stacked
variation selectors, single-selector safe text, and binary audio that decodes as UTF-16.

Later follow-up cases cover a payload spread one selector per visible character. Interleaved selectors are
decoded using both common byte mappings; printable text is flagged, and longer spread runs with varied
selectors are flagged even when the bytes are not text. Normal single selectors and many emoji variation
selectors stay quiet.
