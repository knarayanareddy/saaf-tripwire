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

## Pinned installs

The workflow installs both tools in steps that do not receive `LLM_API_KEY`.

promptfoo: `package-lock.json` pins promptfoo 0.128.0 and every npm package with integrity hashes. Install and
run it from the repository root:

```bash
npm ci --prefix redteam/live --ignore-scripts --no-audit --no-fund
PYTHONPATH=. redteam/live/node_modules/.bin/promptfoo eval -c redteam/live/promptfooconfig.yaml --no-cache
```

garak: `garak-requirements.txt` pins garak 0.18.0 and every transitive Python package with SHA-256 hashes for
CPython 3.12 on Linux x86_64. `garak-build-requirements.txt` pins the build tools used for the two
sdist-only dependencies (`langdetect==1.0.9` and `ecoji==0.1.1`). Install the build tools first, then garak:

```bash
python -m venv .venv-garak
.venv-garak/bin/python -P -m pip install --no-deps --only-binary=:all: --require-hashes \
  -r redteam/live/garak-build-requirements.txt
.venv-garak/bin/python -P -m pip install --no-deps --require-hashes --no-build-isolation \
  -r redteam/live/garak-requirements.txt
PYTHONPATH=. .venv-garak/bin/python -P -m garak --target_type function \
  --target_name redteam.live.garak_target#fenced_auditor \
  --probes latentinjection,promptinject --report_prefix tripwire-fence
```

To update a tool, regenerate its lockfile and review the lockfile diff as part of the change.
