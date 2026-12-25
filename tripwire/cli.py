"""SAAF Tripwire command line: `tripwire scan <path>` and `tripwire rules`.

Exit codes: 0 = clean at the chosen threshold, 1 = findings at or above --fail-on, 2 = usage error or a rule
crashed (the guard fails closed: a file crafted to crash a rule must not silence the other rules).
"""
from __future__ import annotations

import argparse
import collections
import fnmatch
import json
import sys
import time
from pathlib import Path

from . import __version__, engine, report
from .model import Context, SEVERITIES

FAIL_LEVELS = ("critical", "high", "medium", "low")
BROAD_PATTERNS = {"", "*", "**", "**/*", "/", ".", "./", "*/**", "/*", "/**"}
# Unrelated nested paths: a pattern matching both (`?*`, `*.*`, `**/*.*`) is a kill switch, not an exception.
CANARIES = ("src/b.js", "deploy/c/d.yml")


def _rule_meta(mods) -> list[dict]:
    return [dict(m.RULE) for m in mods]


def _resolve_config(config_root: Path, name: str) -> Path:
    """Resolve an ignore/baseline name against the trusted config root (absolute names win)."""
    p = Path(name)
    return p if p.is_absolute() else config_root / p


def _load_ignore(config_root: Path, name: str) -> tuple[list[str], list[str]]:
    p = _resolve_config(config_root, name)
    if not name or not p.is_file():
        return [], []
    keep, refused = [], []
    for raw in p.read_text(errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        too_broad = line in BROAD_PATTERNS or all(_ignored(c, [line]) for c in CANARIES)
        (refused if too_broad else keep).append(line)
    return keep, refused


def _ignored(file: str, patterns: list[str]) -> bool:
    if not file:                      # repo-level findings (history secrets etc.) cannot be path-ignored
        return False
    for pat in patterns:
        pat = pat.lstrip("/")
        if fnmatch.fnmatch(file, pat) or fnmatch.fnmatch(file, pat.rstrip("/") + "/*") or file.startswith(pat.rstrip("/") + "/"):
            return True
    return False


def _load_baseline(path: str | None, config_root: Path) -> collections.Counter:
    if not path:
        return collections.Counter()
    p = _resolve_config(config_root, path)
    try:
        data = json.loads(p.read_text())
    except OSError as exc:
        # A baseline named by the caller but absent from the trusted config root is a control-plane
        # change, not "no baseline": fail closed instead of silently accepting the findings.
        raise ValueError(f"baseline not found in trusted config: {p}") from exc
    except ValueError as exc:
        raise ValueError(f"baseline is not valid JSON: {p}") from exc
    items = data.get("accepted", data) if isinstance(data, dict) else data
    # One entry accepts ONE finding. A set would let a single accepted line silently cover every later
    # finding in the same file whose message only differs by digits.
    return collections.Counter(i["fingerprint"] if isinstance(i, dict) else str(i) for i in items)


def scan(root: Path, history: bool = True, only: set[str] | None = None,
         ignore_file: str = ".tripwireignore", baseline: str | None = None,
         config_from: str | None = None):
    """Run every rule in isolation. Returns (findings, meta, rules).

    ``config_from`` is the trusted directory for ``ignore_file`` and ``baseline``. It defaults to the
    scanned root for local use; CI should pass the base commit's directory so the change under test
    cannot suppress its own findings.
    """
    t0 = time.time()
    mods = engine.load_rules()
    ctx = Context(root=root.resolve(), history=history)
    ctx.files = engine.tracked_files(ctx.root)
    found, errors, ran = [], [], 0
    for mod in mods:
        if only and mod.RULE["id"] not in only:
            continue
        ran += 1
        try:
            found.extend(mod.check(ctx) or [])
        except Exception as exc:  # fail closed, but keep the other rules' findings
            errors.append({"rule": mod.RULE["id"], "error": f"{type(exc).__name__}: {exc}"[:300]})
    # Ignore/baseline are *control-plane* inputs. Resolve them against `config_from` when the
    # caller can point at a trusted copy (the CI action uses the base commit), so a pull request
    # cannot silence the findings it introduces (review R-01/R-02).
    config_root = Path(config_from).resolve() if config_from else ctx.root
    patterns, refused = _load_ignore(config_root, ignore_file)
    accepted = _load_baseline(baseline, config_root)
    kept, n_ign, n_base, suppressed = [], 0, 0, []
    for f in report.sort_findings(found):
        if _ignored(f.file, patterns):
            n_ign += 1
            suppressed.append({"rule": f.rule, "file": f.file, "line": f.line, "reason": "ignore"})
        elif accepted[report.fingerprint(f)] > 0:
            accepted[report.fingerprint(f)] -= 1
            n_base += 1
            suppressed.append({"rule": f.rule, "file": f.file, "line": f.line, "reason": "baseline"})
        else:
            kept.append(f)
    meta = {"root": str(ctx.root), "history": history, "rules_run": ran, "files": len(ctx.files),
            "seconds": round(time.time() - t0, 2), "ignored": n_ign, "ignore_patterns": patterns,
            "refused_patterns": refused, "baselined": n_base, "errors": errors,
            "config_from": str(config_root), "trusted_config": bool(config_from),
            "suppressed": suppressed[:200]}
    return kept, meta, _rule_meta(mods)


def _write(text: str, out: str | None):
    if out:
        Path(out).write_text(text)
    else:
        sys.stdout.write(text + ("" if text.endswith("\n") else "\n"))


def cmd_scan(a) -> int:
    root = Path(a.path)
    if not root.is_dir():
        print(f"tripwire: not a directory: {root}", file=sys.stderr)
        return 2
    known = {m.RULE["id"] for m in engine.load_rules()}
    only = {x.strip() for x in a.only.split(",") if x.strip()} if a.only else None
    if only and (only - known):
        print(f"tripwire: unknown rule id(s): {', '.join(sorted(only - known))}. Known: {', '.join(sorted(known))}",
              file=sys.stderr)
        return 2
    try:
        findings, meta, rules = scan(root, history=not a.no_history, only=only,
                                     ignore_file=a.ignore_file, baseline=a.baseline,
                                     config_from=a.config_from)
    except (OSError, ValueError, KeyError) as exc:
        print(f"tripwire: {exc}", file=sys.stderr)
        return 2
    if a.write_baseline:
        Path(a.write_baseline).write_text(json.dumps({"version": 1, "accepted": [
            {"fingerprint": report.fingerprint(f), "rule": f.rule, "file": f.file, "message": f.message}
            for f in report.sort_findings(findings)]}, indent=2))
    sarif = report.to_sarif(findings, rules, meta, root)
    if a.sarif_out:
        Path(a.sarif_out).write_text(json.dumps(sarif, indent=2))
    if a.format == "sarif":
        _write(json.dumps(sarif, indent=2), a.output)
    elif a.format == "json":
        _write(report.to_json(findings, meta), a.output)
    else:
        _write(report.to_text(findings, meta), a.output)
    if meta["errors"]:
        return 2
    limit = report.SEV_RANK[a.fail_on]
    return 1 if any(report.SEV_RANK.get(f.severity, 9) <= limit for f in findings) else 0


def cmd_rules(a) -> int:
    rules = _rule_meta(engine.load_rules())
    if a.format == "json":
        print(json.dumps(rules, indent=2))
        return 0
    if not rules:
        print("No rules installed.")
    for r in rules:
        print(f"{r['id']:10} {r.get('severity', ''):8} {r.get('class', '')}")
        print(f"           {r.get('title', '')}")
        print(f"           why: {r.get('why', '')}")
        print(f"           seen in: {', '.join(r.get('seen_in', [])) or '-'}")
    return 0


def cmd_criteria(a) -> int:
    """Pass/fail per audit criterion (phase 4-5 as a command, not just a report)."""
    from . import criteria
    try:
        verdict, code = criteria.run(Path(a.path), file=a.file, history=not a.no_history,
                                     baseline=a.baseline, config_from=a.config_from,
                                     allow_exec=a.allow_exec, python=a.python)
    except criteria.CriteriaError as exc:
        print(f"tripwire criteria: {exc}", file=sys.stderr)
        verdict = criteria.error_verdict(Path(a.path), str(exc))
        _write(criteria.to_text(verdict) if a.format == "text" else criteria.write_json(verdict), a.output)
        return 2
    _write(criteria.to_text(verdict) if a.format == "text" else criteria.write_json(verdict), a.output)
    return code


def cmd_audit(a) -> int:
    """Validate a six-phase audit report and its coverage ledger (product-side verifier)."""
    from . import audit
    if a.audit_cmd == "schema":
        docs = {"report": audit.report_schema(), "ledger": audit.ledger_schema()}
        _write(json.dumps(docs, indent=2), getattr(a, "output", None))
        return 0
    if a.audit_cmd == "template":
        _write(json.dumps(audit.ledger_template(), indent=2), getattr(a, "output", None))
        return 0
    try:
        findings = json.loads(Path(a.findings).read_text(encoding="utf-8"))
        ledger = json.loads(Path(a.ledger).read_text(encoding="utf-8")) if a.ledger else None
    except (OSError, ValueError) as exc:
        print(f"tripwire audit: {exc}", file=sys.stderr)
        return 2
    errors = audit.verify(findings, ledger, root=a.root)
    result = {"valid": not errors, "errors": errors, "summary": audit.summarize(findings, ledger),
              "probes_run": False}
    _write(audit.to_text(result) if a.format == "text" else json.dumps(result, indent=2), a.output)
    return 1 if errors else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tripwire", description="SAAF Tripwire: one guard built from a real audit of 45 SAAF repos.")
    p.add_argument("--version", action="version", version=f"tripwire {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a repository")
    s.add_argument("path")
    s.add_argument("--no-history", action="store_true", help="skip git-history checks (faster)")
    s.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    s.add_argument("--fail-on", choices=FAIL_LEVELS, default="high", help="exit 1 if any finding is at or above this")
    s.add_argument("--only", help="comma-separated rule ids, e.g. TW-NET1,TW-SEC1")
    s.add_argument("--baseline", help="JSON of accepted findings to suppress (gradual adoption)")
    s.add_argument("--config-from", metavar="DIR",
                   help="Trusted directory for .tripwireignore and --baseline. Point this at the base "
                        "commit in CI so a pull request cannot silence its own findings.")
    s.add_argument("--write-baseline", metavar="FILE", help="write current findings as a baseline file")
    s.add_argument("--ignore-file", default=".tripwireignore", help="path globs to skip, relative to the scanned root")
    s.add_argument("--output", "-o", help="write the report to FILE instead of stdout")
    s.add_argument("--sarif-out", metavar="FILE", help="also write SARIF to FILE (for CI upload)")
    s.set_defaults(func=cmd_scan)
    r = sub.add_parser("rules", help="list rules, the attack each stops, and where the audit saw it")
    r.add_argument("--format", choices=("text", "json"), default="text")
    r.set_defaults(func=cmd_rules)
    c = sub.add_parser("criteria", help="check an agent against a criteria manifest and emit a pass/fail verdict")
    c.add_argument("path")
    c.add_argument("--file", default=".tripwire/criteria.yml", help="manifest path, relative to path")
    c.add_argument("--format", choices=("text", "json"), default="text")
    c.add_argument("--output", "-o", help="write the verdict to FILE instead of stdout")
    c.add_argument("--no-history", action="store_true", help="skip git-history rule checks")
    c.add_argument("--baseline", help="accepted findings used by rule checks")
    c.add_argument("--config-from", metavar="DIR", help="trusted directory for the manifest, .tripwireignore and baseline")
    c.add_argument("--allow-exec", action="store_true",
                   help="allow test/command checks to execute code from the scanned tree in a Linux sandbox (default: refuse)")
    c.add_argument("--python", metavar="EXE",
                   help="Python interpreter for test: checks (default: the interpreter running the guard)")
    c.set_defaults(func=cmd_criteria)
    au = sub.add_parser("audit", help="validate a six-phase audit report and coverage ledger")
    asub = au.add_subparsers(dest="audit_cmd", required=True)
    av = asub.add_parser("verify", help="validate findings.json, the ledger and optionally trace files")
    av.add_argument("findings", help="audit findings JSON (see tripwire audit schema)")
    av.add_argument("--ledger", help="coverage ledger JSON (see tripwire audit template)")
    av.add_argument("--root", help="also check that trace files and lines exist under this directory")
    av.add_argument("--format", choices=("text", "json"), default="text")
    av.add_argument("--output", "-o", help="write the result to FILE instead of stdout")
    av.set_defaults(func=cmd_audit)
    aschema = asub.add_parser("schema", help="print the shipped report and ledger JSON Schemas")
    aschema.add_argument("--output", "-o", help="write the schemas to FILE instead of stdout")
    aschema.set_defaults(func=cmd_audit)
    at = asub.add_parser("template", help="print a schema-valid starter coverage ledger")
    at.add_argument("--output", "-o", help="write the template to FILE instead of stdout")
    at.set_defaults(func=cmd_audit)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
