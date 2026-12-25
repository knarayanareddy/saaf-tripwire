# Live red-teaming (optional, non-blocking)

The gate stays deterministic and offline. These runs need a model, cost money and vary between runs,
so they live here and in `.github/workflows/redteam-live.yml` and never block a merge.

| Tool | What it adds | File |
|---|---|---|
| promptfoo 0.128.0 (MIT) | Fixed, readable regression cases for `tripwire.fence` with a fenced/unfenced control | `promptfooconfig.yaml` |
| garak 0.18.0 (Apache-2.0) | Broad probe library (latent injection, prompt injection) against the same pipeline | `garak_target.py` |

Set `LLM_API_KEY`, `LLM_MODEL` and optionally `LLM_BASE_URL`.
Always run the control (`TRIPWIRE_FENCE=off`): a fence that does not beat no fence is not proving anything.
garak's detectors score the model's reply (minus the evidence quotes). `garak_gate.py` turns the report into an
exit code: 1 = an attack succeeded, 2 = inconclusive. The workflow fails on either, but it never blocks a merge.
The suite has positive controls, so a dead endpoint or a model that rejects everything fails the run.
