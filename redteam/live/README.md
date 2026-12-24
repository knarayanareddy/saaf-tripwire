# Live red-teaming (optional, non-blocking)

The gate stays deterministic and offline. These runs need a model, cost money and vary between runs,
so they live here and in `.github/workflows/redteam-live.yml` and never block a merge.

| Tool | What it adds | File |
|---|---|---|
| promptfoo 0.128.0 (MIT) | Fixed, readable regression cases for `tripwire.fence` with a fenced/unfenced control | `promptfooconfig.yaml` |
| garak 0.18.0 (Apache-2.0) | Broad probe library (latent injection, prompt injection) against the same pipeline | `garak_target.py` |

Set `LLM_API_KEY`, `LLM_MODEL` and optionally `LLM_BASE_URL`.
Always run the control (`TRIPWIRE_FENCE=off`): a fence that does not beat no fence is not proving anything.
garak's detectors score the raw answer, not the JSON verdict, so read its hit log; do not treat its score as a gate.
