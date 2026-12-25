"""Per-agent criteria verdicts: the pass/fail layer the scan alone does not provide.

A manifest maps each audit criterion to one check:

    version: 1
    agent: my-agent
    criteria:
      - {id: SA-39, check: {rule: TW-LLM1}}
      - {id: authz,  check: {test: "tests/test_authz.py::test_every_route"}}
      - {id: audit-log, check: {command: "python scripts/check_audit_log.py"}}

`rule` checks are read-only and always allowed. `test`/`command` checks execute code
from the scanned tree, so they are refused unless the caller passes --allow-exec
(the action exposes this as `criteria-exec`, default false). Allowed checks run in a
Linux namespace sandbox, not as the guard user; if the sandbox cannot start, the
criterion returns an error and the check does not run.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml

from . import __version__, engine, report
from .util.gitcmd import run_git

CHECK_KINDS = ("rule", "test", "command")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")


class CriteriaError(Exception):
    """The manifest or invocation is invalid; maps to exit 2 (fail closed)."""


def _safe(text: Any) -> str:
    return report._safe(str(text))[:300]


def _masked(text: Any) -> str:
    """Sanitise, mask key-shaped strings, then bound the length (for verdict details and errors)."""
    return report.mask(report._safe(str(text)))[:300]


def load_manifest(root: Path, name: str) -> tuple[dict, list[dict]]:
    root = root.resolve()
    p = (root / name).resolve()
    if p != root and root not in p.parents:
        raise CriteriaError(f"criteria file must be inside {root}: {name}")
    if not p.is_file():
        raise CriteriaError(f"criteria file not found: {p}")
    try:
        data = yaml.safe_load(p.read_text())
    except OSError as exc:
        raise CriteriaError(f"cannot read {p}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise CriteriaError(f"{p} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise CriteriaError("criteria file must be a mapping with a `criteria:` list")
    if data.get("version", 1) != 1:
        raise CriteriaError(f"unsupported criteria version: {data.get('version')!r}")
    criteria = data.get("criteria")
    if not isinstance(criteria, list) or not criteria:
        raise CriteriaError("`criteria:` must be a non-empty list")
    seen: set[str] = set()
    for i, c in enumerate(criteria):
        where = f"criteria[{i}]"
        if not isinstance(c, dict):
            raise CriteriaError(f"{where} must be a mapping")
        cid = c.get("id")
        if not isinstance(cid, str) or not ID_RE.match(cid):
            raise CriteriaError(f"{where}.id must match {ID_RE.pattern}")
        if cid in seen:
            raise CriteriaError(f"duplicate criterion id: {cid}")
        seen.add(cid)
        check = c.get("check")
        if not isinstance(check, dict) or len(check) != 1:
            raise CriteriaError(f"{where}.check must have exactly one of {', '.join(CHECK_KINDS)}")
        kind, value = next(iter(check.items()))
        if kind not in CHECK_KINDS:
            raise CriteriaError(f"{where}.check has unknown kind {kind!r}")
        if not isinstance(value, str) or not value.strip():
            raise CriteriaError(f"{where}.check.{kind} must be a non-empty string")
    return data, criteria


def _run_rule(root: Path, rule_id: str, *, history: bool, baseline: str | None,
              config_from: str | None) -> tuple[str, str]:
    if rule_id not in {m.RULE["id"] for m in engine.load_rules()}:
        return "error", f"unknown rule {rule_id}"
    from .cli import scan as scan_repo  # local: cli imports this module for the subcommand
    try:
        findings, meta, _ = scan_repo(root, history=history, only={rule_id},
                                      baseline=baseline, config_from=config_from)
    except Exception as exc:                       # missing baseline, bad config, ...
        return "error", _masked(f"{type(exc).__name__}: {exc}")
    if meta.get("errors"):
        return "error", _masked(meta["errors"][0].get("error", "rule failed"))
    if findings:
        first = report.sort_findings(findings)[0]
        return "fail", f"{len(findings)} finding(s); first at {_safe(first.file)}:{first.line}"
    if len(findings) == 0:                      # only a positive read may pass ...
        return "pass", "0 findings"
    return "error", "unclassified rule result"  # ... anything else blocks (TW-GATE1's own advice)


# Writing to these lets a child change later CI steps (including the Gate); the rest are credentials.
_CI_CONTROL = re.compile(r"^(GITHUB_(ENV|OUTPUT|PATH|STATE|STEP_SUMMARY)|RUNNER_TEMP|BASH_ENV|ACTIONS_.*)$")
_SECRET_NAME = re.compile(r"TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|API_?KEY|PRIVATE_KEY|ACCESS_KEY", re.I)


def _child_env() -> dict[str, str]:
    """Environment for test/command checks; the sandbox adds filesystem and user isolation."""
    return {k: v for k, v in os.environ.items() if not (_CI_CONTROL.match(k) or _SECRET_NAME.search(k))}


def _run_process(argv: list[str], root: Path, timeout: int = 900):
    from . import sandbox
    try:
        return sandbox.run(argv, root, env=_child_env(), timeout=timeout)
    except sandbox.SandboxError as exc:
        return None, str(exc)
    except OSError as exc:
        return None, f"{argv[0]}: {exc.strerror or exc}"


def _last_line(proc: subprocess.CompletedProcess) -> str:
    lines = [ln.strip() for ln in ((proc.stdout or "") + (proc.stderr or "")).splitlines() if ln.strip()]
    return _masked(lines[-1] if lines else f"exit {proc.returncode}")


def _exec_check(root: Path, check: dict, allow_exec: bool, python_exe: str | None = None) -> tuple[str, str]:
    kind, value = next(iter(check.items()))
    if not allow_exec:
        return "error", ("execution disabled: pass --allow-exec (action: criteria-exec: true) "
                         "to run test/command checks")
    if kind == "test":
        argv = [python_exe or sys.executable, "-m", "pytest", "-q", value]
    else:
        argv = shlex.split(value)
    if not argv:
        return "error", "empty command"
    proc, err = _run_process(argv, root)
    if proc is None:
        return "error", _masked(err)
    if proc.returncode == 0:
        return "pass", _last_line(proc)
    if kind == "test" and "No module named pytest" in ((proc.stdout or "") + (proc.stderr or "")):
        return "error", f"pytest is not installed in {python_exe or sys.executable}"
    return "fail", _last_line(proc)


def error_verdict(root: Path, message: str) -> dict:
    """A well-formed verdict for a guard error (invalid manifest, bad invocation)."""
    root = Path(root).resolve()
    try:
        commit = run_git(root, ["rev-parse", "HEAD"]).stdout.strip() or None
    except Exception:
        commit = None
    return {"tool": "saaf-tripwire", "version": __version__, "agent": root.name, "commit": commit,
            "criteria": [], "summary": {"total": 0, "pass": 0, "fail": 0, "error": 1},
            "verdict": "error", "error": _masked(message)}


def run(root: Path, *, file: str = ".tripwire/criteria.yml", history: bool = True,
        baseline: str | None = None, config_from: str | None = None,
        allow_exec: bool = False, python: str | None = None) -> tuple[dict, int]:
    root = Path(root).resolve()
    # The manifest decides what "pass" means, so it is control-plane input exactly like .tripwireignore and the
    # baseline: when a trusted directory is given (CI: the base commit) it is read from there, never from the PR.
    data, criteria = load_manifest(Path(config_from) if config_from else root, file)
    try:
        commit = run_git(root, ["rev-parse", "HEAD"]).stdout.strip() or None
    except Exception:
        commit = None
    results = []
    for c in criteria:
        check = c["check"]
        kind = next(iter(check))
        if kind == "rule":
            status, detail = _run_rule(root, check["rule"], history=history,
                                       baseline=baseline, config_from=config_from)
        else:
            status, detail = _exec_check(root, check, allow_exec, python)
        results.append({"id": c["id"], "title": c.get("title", ""), "check": check,
                        "status": status, "detail": detail})
    summary = {"total": len(results),
               "pass": sum(r["status"] == "pass" for r in results),
               "fail": sum(r["status"] == "fail" for r in results),
               "error": sum(r["status"] == "error" for r in results)}
    overall = "error" if summary["error"] else "fail" if summary["fail"] else "pass"
    verdict = {"tool": "saaf-tripwire", "version": __version__,
               "agent": data.get("agent") or root.name, "commit": commit,
               "criteria": results, "summary": summary, "verdict": overall}
    return verdict, {"pass": 0, "fail": 1, "error": 2}[overall]


def to_text(v: dict) -> str:
    lines = []
    for r in v["criteria"]:
        kind, value = next(iter(r["check"].items()))
        lines.append(f"{r['status'].upper():5}  {_safe(r['id']):<28} {_safe(kind)} {_safe(value)}: {r['detail']}")
    if v.get("error"):
        lines.append(f"ERROR: {_safe(v['error'])}")
    s = v["summary"]
    lines += ["", f"VERDICT: {v['verdict'].upper()}  ({s['pass']} passed, {s['fail']} failed, "
                  f"{s['error']} error)  agent={_safe(v['agent'])}"]
    return "\n".join(lines)


def write_json(v: dict) -> str:
    return json.dumps(v, indent=2)
