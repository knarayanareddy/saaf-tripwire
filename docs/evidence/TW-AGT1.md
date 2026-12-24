# TW-AGT1 evidence — committed MCP server config

Source of truth for public figures: `docs/evidence/register-match.json` (shipped register, 65 confirmed
findings). The legacy 0.1.0 sweep is in `docs/evidence/SUMMARY.json`; see `docs/evidence/README.md`.

## Shipped register match

TW-AGT1 flags 0 confirmed findings. The shipped register was produced before this rule existed, so no
register finding is mapped to it. The rule comes from review V2-05 and the MCP threat class; see
`docs/REVIEW-V2.md`.

## Tests

Positive and safe cases are in `tests/test_v2.py` and `tests/test_v3.py`. The v0.3.0 cases cover Codex TOML,
Gemini/Claude settings, shell wrappers (`cmd /c`, `env`, `sh -c`), `uv tool run`, `npm exec`, unpinned Docker
images, process substitution and `curl | sudo -E /bin/bash`.

Later follow-up cases cover launchers that hide the real command: `npm`/`pnpm`/`yarn`/`bun` scripts resolved
through `package.json` (including chained compose scripts and remote-exec scripts), `python -m` modules that
are not local or standard-library code, and `docker compose run` services whose image is unpinned or missing
a fixed tag. Pinned scripts, pinned images, local Python modules and standard-library modules stay quiet.
