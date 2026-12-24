# Evidence snapshots

Two different audit corpora are kept here. They are not mixed.

| File | Corpus | What it contains |
|---|---|---|
| `register-match.json` | Shipped register: 45 repositories, 65 confirmed findings (`docs/FINDINGS-REGISTER.md`) | Which rules flag each confirmed finding on a file named in that finding. 32 of 65 are flagged: 22 of 40 executed and 10 of 24 swept. This is the source of the README evidence table. |
| `SUMMARY.json` | Legacy 0.1.0 sweep: 50 repositories, 44 confirmed findings (`SA-01`…`SA-41`) | Per-rule hit counts, hit repositories, in-scope and caught legacy IDs. It was measured with 0.1.0 and has not been re-run. |

`SUMMARY.json` uses legacy IDs such as `SA-20`, `SA-30` and `SA-41` that are not in the shipped register; the
earlier corpus file was not shipped. Old evidence pages and rule comments may cite those IDs. Treat them as
historical 0.1.0 labels, not as register findings. New public claims use the shipped register numbers.

The `TW-*.md` pages record what is available in the committed snapshots. The legacy snapshot does not contain
per-line hits for each rule; rerunning `scripts/evidence.py` with the audit workspace is needed for lines.
