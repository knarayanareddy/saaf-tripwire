"""Structural checks for the CI wrappers (stands in for actionlint, which is not installed here)."""
import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
FILES = [ROOT / "action.yml", ROOT / "examples/caller.yml",
         *sorted((ROOT / ".github/workflows").glob("*.yml"))]
SHA_REF = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


def _load(p):
    d = yaml.safe_load(p.read_text())
    # PyYAML reads the key `on` as boolean True.
    if True in d:
        d["on"] = d.pop(True)
    return d


def _steps(d):
    if "runs" in d:
        yield from d["runs"]["steps"]
    for job in d.get("jobs", {}).values():
        yield from job.get("steps", [])


def _uses(d):
    for s in _steps(d):
        if "uses" in s:
            yield s["uses"]
    for job in d.get("jobs", {}).values():
        if "uses" in job:
            yield job["uses"]


def test_all_parse():
    for p in FILES:
        assert isinstance(_load(p), dict), p


def test_every_action_is_sha_pinned():
    for p in FILES:
        for u in _uses(_load(p)):
            assert u.startswith("./") or SHA_REF.match(u), f"{p.name}: unpinned {u}"


def test_no_expressions_in_run_steps():
    # Untrusted event data reaches shells only through env vars, never ${{ }} inside run:.
    for p in FILES:
        for s in _steps(_load(p)):
            run = s.get("run", "")
            assert "${{" not in run, f"{p.name}: expression in run step {s.get('name')}"
            assert "github.event." not in run, f"{p.name}: event data in run step {s.get('name')}"
        for s in _steps(_load(p)):
            for value in (s.get("env") or {}).values():
                if isinstance(value, str) and "github.event." in value:
                    assert value.strip().startswith("${{") and value.strip().endswith("}}"), p.name


def test_no_pull_request_target():
    for p in FILES:
        assert "pull_request_target" not in p.read_text()


def test_run_steps_use_one_backslash_for_line_continuation():
    # Two backslashes at the end of a line pass a literal backslash to the shell and start a new command.
    for p in FILES:
        for s in _steps(_load(p)):
            for line in s.get("run", "").splitlines():
                assert not line.rstrip().endswith("\\\\"), f"{p.name}: double backslash continuation"


def test_reusable_workflow_contract():
    d = _load(ROOT / ".github/workflows/tripwire.yml")
    assert "workflow_call" in d["on"]
    assert d["permissions"] == {}
    job = d["jobs"]["tripwire"]
    assert job["permissions"] == {"contents": "read", "security-events": "write", "actions": "read"}
    checkouts = [s for s in job["steps"] if s.get("uses", "").startswith("actions/checkout@")]
    target = [s for s in checkouts if s["with"].get("path") == "target"][0]
    assert target["with"]["fetch-depth"] == 0
    assert all(s["with"].get("persist-credentials") is False for s in checkouts)


def _guard_permissions():
    return _load(ROOT / ".github/workflows/tripwire.yml")["jobs"]["tripwire"]["permissions"]


def test_nested_job_permissions_are_granted_by_its_callers():
    # GitHub rejects the whole run at startup if the called job requests a scope the caller did not
    # grant ("is requesting 'actions: read', but is only allowed 'actions: none'"). This is the exact
    # way the self-scan broke after actions: read was added for private-repo SARIF (R-12).
    guard = _guard_permissions()
    for name, caller in (("self-scan", _load(ROOT / ".github/workflows/self-scan.yml")["jobs"]["self-scan"]["permissions"]),
                         ("examples/caller.yml", _load(ROOT / "examples/caller.yml")["permissions"])):
        missing = {k: v for k, v in guard.items() if caller.get(k) != v}
        assert not missing, f"{name} does not grant {missing}"


def test_self_scan_runs_the_guard_from_its_own_repository():
    # The reusable workflow defaults to the upstream repo; in a fork that SHA does not exist there.
    job = _load(ROOT / ".github/workflows/self-scan.yml")["jobs"]["self-scan"]
    assert job["with"]["tripwire-repository"] == "${{ github.repository }}"
    guard_job = _load(ROOT / ".github/workflows/tripwire.yml")["jobs"]["tripwire"]
    src = [s for s in guard_job["steps"] if s.get("with", {}).get("path") == ".tripwire-src"][0]
    assert src["with"]["repository"] == "${{ inputs.tripwire-repository }}"
    assert src["with"]["ref"] == "${{ inputs.tripwire-ref }}"
    inputs = _load(ROOT / ".github/workflows/tripwire.yml")["on"]["workflow_call"]["inputs"]
    assert inputs["tripwire-repository"]["default"] == "SAAF-Project/saaf-tripwire"


def test_action_has_a_criteria_gate():
    d = _load(ROOT / "action.yml")
    assert d["inputs"]["criteria"]["default"] == ""
    assert d["inputs"]["criteria-exec"]["default"] == "false"
    assert d["inputs"]["criteria-python"]["default"] == ""
    step = [s for s in d["runs"]["steps"] if s.get("id") == "criteria"][0]
    assert step["if"] == "inputs.criteria != ''"
    assert "--allow-exec" in step["run"] and "--python" in step["run"]
    assert step["env"]["TW_CRITERIA_EXEC"] == "${{ inputs.criteria-exec }}"
    assert step["env"]["TW_CRITERIA_PYTHON"] == "${{ inputs.criteria-python }}"
    assert d["outputs"]["verdict"]["value"] == "${{ steps.criteria.outputs.verdict }}"
    # The gate, not the criteria step, decides: otherwise a failing verdict returns before it is published.
    assert step["run"].rstrip().endswith("exit 0")
    gate = [s for s in d["runs"]["steps"] if s.get("name") == "Gate"][0]
    assert gate["env"]["TW_CRITERIA_CODE"] == "${{ steps.criteria.outputs.code }}"
    assert "TW_CRITERIA_CODE" in gate["run"]


def test_self_scan_runs_the_criteria_manifest():
    selfscan = _load(ROOT / ".github/workflows/self-scan.yml")["jobs"]["self-scan"]
    assert selfscan["with"]["criteria"] == ".tripwire/criteria.yml"
    assert selfscan["with"]["criteria-exec"] is True
    wf = _load(ROOT / ".github/workflows/tripwire.yml")
    inputs = wf["on"]["workflow_call"]["inputs"]
    assert inputs["criteria"]["type"] == "string"
    assert inputs["criteria-exec"]["type"] == "boolean"
    assert inputs["criteria-python"]["type"] == "string"
    call = [s for s in wf["jobs"]["tripwire"]["steps"] if s.get("name") == "Run SAAF Tripwire"][0]
    assert call["with"]["criteria"] == "${{ inputs.criteria }}"
    assert call["with"]["criteria-exec"] == "${{ inputs.criteria-exec }}"
    assert call["with"]["criteria-python"] == "${{ inputs.criteria-python }}"


def test_codeowners_covers_the_control_plane():
    text = (ROOT / ".github/CODEOWNERS").read_text()
    patterns = {ln.split()[0] for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")}
    for needed in ("/.tripwire/criteria.yml", "/.github/workflows/", "/action.yml", "/scripts/ci-config.sh"):
        assert needed in patterns


def test_action_runs_guard_with_isolated_python():
    d = _load(ROOT / "action.yml")
    scan = [s for s in d["runs"]["steps"] if s.get("id") == "scan"][0]
    assert "-P -m tripwire" in scan["run"]
    assert any("upload-sarif@" in s.get("uses", "") for s in d["runs"]["steps"])


def test_action_stages_the_guard_and_pins_its_dependency():
    # Copying the package avoids a PEP 517 build (which fetched an unpinned setuptools, TW-A7);
    # the only runtime dependency must be installed explicitly and version-pinned (TW-A8).
    d = _load(ROOT / "action.yml")
    steps = d["runs"]["steps"]
    install = [s for s in steps if "Stage SAAF Tripwire" in s.get("name", "")][0]
    run = install["run"]
    assert "cp -R" in run
    assert '"$TW_ACTION_PATH/"' not in run          # no build of the guard from source
    assert "--require-hashes -r" in run and "guard-requirements.txt" in run and "--no-deps" in run
    assert "PyYAML==6.0.2" in (ROOT / "scripts" / "guard-requirements.txt").read_text()
    scan = [s for s in steps if s.get("id") == "scan"][0]
    assert scan["env"]["PYTHONPATH"].endswith("tripwire-lib")
    pyproject = (ROOT / "pyproject.toml").read_text()
    assert "PyYAML>=6" in pyproject                 # the import is a declared dependency


def _hashed_pins(path):
    pins = {}
    current = None
    for raw in path.read_text().splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw[0].isspace():
            match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([^\s\\]+) \\", raw)
            assert match, f"{path.name}: not an exact pin: {raw}"
            current = match.group(1).lower()
            pins[current] = 0
        else:
            assert current, f"{path.name}: hash before package"
            assert re.fullmatch(r"\s+--hash=sha256:[0-9a-f]{64}(?: \\)?", raw), f"{path.name}: bad line: {raw}"
            pins[current] += 1
    return pins


def test_live_promptfoo_is_installed_from_a_lockfile_before_the_key():
    steps = _load(ROOT / ".github/workflows/redteam-live.yml")["jobs"]["promptfoo"]["steps"]
    install = [s for s in steps if s.get("name") == "Install pinned promptfoo"][0]
    assert install["working-directory"] == "redteam/live"
    assert "npm ci --ignore-scripts" in install["run"]
    assert "LLM_API_KEY" not in (install.get("env") or {})
    for step in steps:
        run = step.get("run", "")
        assert "npx" not in run
        if "secrets.LLM_API_KEY" in str(step.get("env") or {}):
            assert "npm ci" not in run and "pip install" not in run
    evals = [s for s in steps if "promptfoo eval" in s.get("run", "")]
    assert len(evals) == 2
    assert all(s["run"].startswith("redteam/live/node_modules/.bin/promptfoo eval") for s in evals)
    pkg = json.loads((ROOT / "redteam/live/package.json").read_text())
    lock = json.loads((ROOT / "redteam/live/package-lock.json").read_text())
    assert pkg["dependencies"] == {"promptfoo": "0.128.0"}
    assert lock["lockfileVersion"] == 3
    assert lock["packages"][""]["dependencies"] == pkg["dependencies"]
    assert lock["packages"]["node_modules/promptfoo"]["version"] == "0.128.0"
    for name, meta in lock["packages"].items():
        if not name:
            continue
        assert meta.get("resolved", "").startswith("https://registry.npmjs.org/"), name
        assert meta.get("integrity", "").startswith("sha512-"), name


def test_live_garak_is_installed_from_hashed_locks_before_the_key():
    steps = _load(ROOT / ".github/workflows/redteam-live.yml")["jobs"]["garak"]["steps"]
    install = [s for s in steps if s.get("name") == "Install pinned garak"][0]
    run = install["run"]
    assert "LLM_API_KEY" not in (install.get("env") or {})
    assert "--require-hashes" in run and "--no-build-isolation" in run
    assert "garak-build-requirements.txt" in run and "garak-requirements.txt" in run
    probe = [s for s in steps if s.get("name") == "Probe the fenced auditor"][0]
    assert "secrets.LLM_API_KEY" in str(probe.get("env") or {})
    assert "pip install" not in probe["run"]
    assert "$RUNNER_TEMP/garak-venv/bin/python" in probe["run"]
    for step in steps:
        if "secrets.LLM_API_KEY" in str(step.get("env") or {}):
            assert "pip install" not in step.get("run", "")


def test_live_garak_locks_cover_all_transitive_dependencies():
    runtime = _hashed_pins(ROOT / "redteam/live/garak-requirements.txt")
    build = _hashed_pins(ROOT / "redteam/live/garak-build-requirements.txt")
    assert {"garak", "pyyaml", "langdetect", "torch", "transformers"} <= set(runtime)
    assert len(runtime) > 100
    assert {"packaging", "setuptools", "wheel"} <= set(build)
    assert all(count > 0 for count in runtime.values())
    assert all(count > 0 for count in build.values())


def test_caller_is_short_and_pinned():
    d = _load(ROOT / "examples/caller.yml")
    job = d["jobs"]["tripwire"]
    ref = job["with"]["tripwire-ref"]
    assert isinstance(ref, str) and job["uses"].endswith("@" + ref)   # same SHA, and quoted so YAML keeps a string
    assert set(d["on"]) >= {"push", "pull_request"}


def test_the_reusable_workflow_publishes_the_verdict():
    job = _load(ROOT / ".github/workflows/tripwire.yml")["jobs"]["tripwire"]
    run = [s for s in job["steps"] if s.get("uses", "").startswith("./.tripwire-src")][0]
    assert run["id"] == "tripwire"
    upload = [s for s in job["steps"] if s.get("uses", "").startswith("actions/upload-artifact@")][0]
    assert upload["with"]["path"] == "${{ steps.tripwire.outputs.verdict }}"
    # A verdict that failed is the one an auditor most needs: always upload, never only on success.
    assert upload["if"].startswith("always()")
    assert upload["with"]["if-no-files-found"] == "error"


def test_self_scan_signs_the_verdict_in_a_caller_job():
    jobs = _load(ROOT / ".github/workflows/self-scan.yml")["jobs"]
    sign = jobs["sign"]
    assert sign["needs"] == "self-scan"
    # A failing self-scan must still reach this job when the verdict artifact exists.
    assert "needs.self-scan.result" in sign["if"] and "!cancelled()" in sign["if"]
    assert sign["permissions"] == {"contents": "read", "id-token": "write", "attestations": "write"}
    assert [s["uses"].split("@")[0] for s in sign["steps"] if "uses" in s] == [
        "actions/download-artifact", "actions/attest-build-provenance"]
    download = [s for s in sign["steps"] if s.get("uses", "").startswith("actions/download-artifact@")][0]
    assert download["continue-on-error"] is True
    attest = [s for s in sign["steps"] if s.get("uses", "").startswith("actions/attest-build-provenance@")][0]
    assert attest["if"] == "steps.check.outputs.present == 'true'"
    assert attest["with"]["subject-path"].endswith("tripwire-verdict.json")
    # The signing scopes stay out of the called workflow: a called job may only request what its
    # caller grants, so adding them there would fail every existing consumer at startup.
    assert set(_guard_permissions()) == {"contents", "security-events", "actions"}
