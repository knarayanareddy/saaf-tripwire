# TW-AGT4 evidence: hostile directive in an agent instruction file

**No hit from the SAAF audit register backs this rule.** It comes from the 0.5.0 review.

Probe (0.4.0 reported only the download-and-execute line): a SKILL.md saying to send `~/.ssh/id_rsa` to an external
URL and not to tell the user.

False-positive calibration, `--only TW-AGT4 --no-history`:

| Corpus | Commit | Hits |
|---|---|---|
| mukul975/Anthropic-Cybersecurity-Skills | 87435c9 | 0 |
| SnailSploit/Claude-Red | 6196ba7 | 0 (1 before the command-position fix) |
| 0xSteph/pentest-ai-agents | e5d7aa0 | 0 |

Zero hits on benign corpora measures noise only, not recall. A paraphrased directive gets through.
