# TW-AI1 evidence: AI agent in CI that outsiders can steer

**No hit from the SAAF audit register backs this rule.** It comes from the 0.5.0 review.

Probe (0.4.0 reported nothing): an `issue_comment` workflow with `permissions: write-all`, passing
`${{ github.event.comment.body }}` to `claude-code-action` with `--dangerously-skip-permissions`.
0.5.0 reports it as critical. Tests: `tests/test_v5.py`.

Limits: only known agent actions and CLIs are recognised; a custom script that calls a model API is left to TW-LLM1.
