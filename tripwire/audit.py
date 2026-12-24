"""Product-side six-phase audit machinery: report schema, coverage ledger and verifier.

The JSON schemas and the starter ledger ship inside the package. No third-party
validator is needed; the checks below enforce the same constraints explicitly.
The verifier never runs probe commands: it checks the structured records, the
coverage ledger and, when a root is given, that each trace file and line exists.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

SEVERITIES = {"critical", "high", "medium", "low", "info"}
CLASSES = {"ai-and-llm", "web-protocol-and-auth", "client-side", "data-isolation",
           "resource-exhaustion", "supply-chain-and-release", "business-logic", "quality"}
VERDICTS = {"confirmed", "rejected", "needs_validation"}
STATUSES = {"fixed", "mitigated", "open"}
LEDGER_STATUSES = {"covered", "out_of_scope"}
ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")

BASE = Path(__file__).resolve().parent
REPORT_SCHEMA_PATH = BASE / "audit-report.schema.json"
LEDGER_SCHEMA_PATH = BASE / "audit-ledger.schema.json"
LEDGER_TEMPLATE_PATH = BASE / "audit-ledger.template.json"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def report_schema() -> dict:
    """Return the shipped audit report JSON Schema."""
    return _load(REPORT_SCHEMA_PATH)


def ledger_schema() -> dict:
    """Return the shipped coverage ledger JSON Schema."""
    return _load(LEDGER_SCHEMA_PATH)


def ledger_template() -> dict:
    """Return a schema-valid starter coverage ledger."""
    return _load(LEDGER_TEMPLATE_PATH)


def _err(errors: list[str], where: str, msg: str) -> None:
    errors.append(f"{where}: {msg}")


def _nonempty(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def validate_findings(data: object) -> list[str]:
    """Validate an audit report against the constraints in the shipped report schema."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["report: must be an object"]
    audit = data.get("audit")
    if not isinstance(audit, dict):
        _err(errors, "audit", "missing object")
        audit = {}
    for k in ("target", "commit", "method", "reproduce"):
        value = audit.get(k)
        if not isinstance(value, str) or not value.strip():
            _err(errors, f"audit.{k}", "required non-empty string")
    if isinstance(audit.get("commit"), str) and audit["commit"].strip() and len(audit["commit"]) < 7:
        _err(errors, "audit.commit", "must be at least 7 characters")
    if isinstance(audit.get("method"), str) and audit["method"].strip() and len(audit["method"]) < 10:
        _err(errors, "audit.method", "must be at least 10 characters")
    records = data.get("records")
    if not isinstance(records, list) or not records:
        _err(errors, "records", "must be a non-empty array")
        return errors
    seen: set[str] = set()
    for i, r in enumerate(records):
        w = f"records[{i}]"
        if not isinstance(r, dict):
            _err(errors, w, "not an object")
            continue
        rid = r.get("id", "")
        if not isinstance(rid, str) or not ID_RE.match(rid):
            _err(errors, f"{w}.id", f"bad id {rid!r}")
        elif rid in seen:
            _err(errors, f"{w}.id", f"duplicate {rid}")
        if isinstance(rid, str):
            seen.add(rid)
        verdict = r.get("verdict")
        if verdict not in VERDICTS:
            _err(errors, f"{w}.verdict", f"bad verdict {verdict!r}")
        if r.get("class") not in CLASSES:
            _err(errors, f"{w}.class", f"bad class {r.get('class')!r}")
        for k in ("component", "summary"):
            if not _nonempty(r.get(k)):
                _err(errors, f"{w}.{k}", "required non-empty string")
        if isinstance(r.get("summary"), str) and r["summary"].strip() and len(r["summary"]) < 12:
            _err(errors, f"{w}.summary", "must be at least 12 characters")
        if verdict == "confirmed":
            if r.get("severity") not in SEVERITIES:
                _err(errors, f"{w}.severity", f"bad severity {r.get('severity')!r}")
            trace = r.get("trace")
            if not isinstance(trace, list) or not trace:
                _err(errors, f"{w}.trace", "confirmed record needs at least one trace entry")
            else:
                for j, t in enumerate(trace):
                    if not isinstance(t, dict) or not all(k in t for k in ("file", "line", "note")):
                        _err(errors, f"{w}.trace[{j}]", "needs file, line, note")
                        continue
                    if not isinstance(t["file"], str) or not t["file"].strip():
                        _err(errors, f"{w}.trace[{j}].file", "must be a non-empty string")
                    if not isinstance(t["note"], str):
                        _err(errors, f"{w}.trace[{j}].note", "must be a string")
                    if not isinstance(t["line"], int) or isinstance(t["line"], bool) or t["line"] < 1:
                        _err(errors, f"{w}.trace[{j}].line", "must be a positive integer")
            probe = r.get("probe")
            if not isinstance(probe, dict) or not _nonempty(probe.get("command")) or not _nonempty(probe.get("expectation")):
                _err(errors, f"{w}.probe", "needs command and expectation")
            for k in ("observedBefore", "observedAfter", "fix"):
                if not _nonempty(r.get(k)):
                    _err(errors, f"{w}.{k}", "confirmed record needs this string")
            if r.get("status") not in STATUSES:
                _err(errors, f"{w}.status", f"bad status {r.get('status')!r}")
        elif verdict == "rejected":
            if not _nonempty(r.get("refutation")):
                _err(errors, f"{w}.refutation", "rejected record needs the observation that killed it")
        elif verdict == "needs_validation":
            if "severity" in r:
                _err(errors, f"{w}.severity", "needs_validation records must not carry a severity")
            if not _nonempty(r.get("unresolved")):
                _err(errors, f"{w}.unresolved", "needs_validation record needs the exact unresolved fact")
    return errors


def validate_ledger(data: object) -> list[str]:
    """Validate a coverage ledger against the constraints in the shipped ledger schema."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["coverage-ledger: must be an object"]
    for k in ("target", "commit"):
        if not _nonempty(data.get(k)):
            _err(errors, f"coverage-ledger.{k}", "required non-empty string")
    units = data.get("units")
    if not isinstance(units, list) or not units:
        return errors + ["coverage-ledger.units: must be a non-empty array"]
    seen: set[str] = set()
    for i, u in enumerate(units):
        w = f"units[{i}]"
        if not isinstance(u, dict):
            _err(errors, w, "not an object")
            continue
        uid = u.get("id")
        if not _nonempty(uid):
            _err(errors, f"{w}.id", "required")
        elif uid in seen:
            _err(errors, f"{w}.id", f"duplicate {uid}")
        if isinstance(uid, str):
            seen.add(uid)
        status = u.get("status")
        if status not in LEDGER_STATUSES:
            _err(errors, f"{w}.status", f"{status!r} is not a terminal ledger status (covered or out_of_scope)")
        if status == "covered":
            for k in ("check", "result"):
                if not _nonempty(u.get(k)):
                    _err(errors, f"{w}.{k}", "covered unit needs check and result")
        elif status == "out_of_scope":
            if not _nonempty(u.get("reason")):
                _err(errors, f"{w}.reason", "out_of_scope unit needs a named reason")
        if u.get("class") not in CLASSES:
            _err(errors, f"{w}.class", f"bad class {u.get('class')!r}")
    return errors


def _line_count(path: Path) -> int:
    count = 0
    last = b""
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            count += chunk.count(b"\n")
            last = chunk
    if last and not last.endswith(b"\n"):
        count += 1
    return count


def _check_traces(findings: dict, root: Path) -> list[str]:
    errors: list[str] = []
    root = root.resolve()
    records = findings.get("records")
    if not isinstance(records, list):
        return errors
    for i, r in enumerate(records):
        if not isinstance(r, dict):
            continue
        trace = r.get("trace")
        if not isinstance(trace, list):
            continue
        rid = r.get("id", f"records[{i}]")
        for j, t in enumerate(trace):
            if not isinstance(t, dict) or not isinstance(t.get("file"), str):
                continue
            target = (root / t["file"]).resolve()
            where = f"{rid}.trace[{j}]"
            if target != root and root not in target.parents:
                _err(errors, where, f"trace file escapes audit root: {t['file']}")
            elif not target.is_file():
                _err(errors, where, f"trace file not found: {t['file']}")
            elif isinstance(t.get("line"), int) and not isinstance(t.get("line"), bool):
                if t["line"] > _line_count(target):
                    _err(errors, where, f"trace line {t['line']} is past the end of {t['file']}")
    return errors


def verify(findings: object, ledger: object | None = None, root: str | Path | None = None) -> list[str]:
    """Independently check an audit report, its optional coverage ledger and trace claims."""
    errors = validate_findings(findings)
    if ledger is not None:
        errors += validate_ledger(ledger)
        if isinstance(findings, dict) and isinstance(findings.get("audit"), dict) \
                and isinstance(ledger, dict):
            ft, lt = findings["audit"].get("target"), ledger.get("target")
            if _nonempty(ft) and _nonempty(lt) and ft != lt:
                errors.append(f"coverage-ledger.target: {lt!r} does not match audit.target {ft!r}")
    if root is not None and isinstance(findings, dict):
        errors += _check_traces(findings, Path(root))
    return errors


def summarize(findings: object, ledger: object | None = None) -> dict:
    """Deterministic counts for a valid or invalid report and ledger."""
    records = findings.get("records") if isinstance(findings, dict) else None
    recs = records if isinstance(records, list) else []
    counts = {v: sum(1 for r in recs if isinstance(r, dict) and r.get("verdict") == v)
              for v in ("confirmed", "rejected", "needs_validation")}
    units = ledger.get("units") if isinstance(ledger, dict) else None
    us = units if isinstance(units, list) else []
    return {
        "records": len(recs),
        **counts,
        "units": len(us),
        "covered": sum(1 for u in us if isinstance(u, dict) and u.get("status") == "covered"),
        "out_of_scope": sum(1 for u in us if isinstance(u, dict) and u.get("status") == "out_of_scope"),
    }


def to_text(result: dict) -> str:
    """Render a verify result as the short text report."""
    if not result["valid"]:
        lines = [f"INVALID — {len(result['errors'])} problem(s)"]
        lines += [f"  {e}" for e in result["errors"]]
        return "\n".join(lines)
    s = result["summary"]
    if s["units"]:
        tail = f"; ledger {s['units']} units ({s['covered']} covered, {s['out_of_scope']} out_of_scope)"
    else:
        tail = ""
    return (f"VALID — {s['confirmed']} confirmed, {s['rejected']} rejected, "
            f"{s['needs_validation']} needs_validation{tail}")
