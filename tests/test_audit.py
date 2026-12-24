"""Product-side six-phase audit schema, coverage ledger and verifier (R-08)."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from tripwire import audit, cli

ROOT = Path(__file__).resolve().parents[1]


def confirmed(rid="TW-A1", **over):
    r = {
        "id": rid,
        "verdict": "confirmed",
        "severity": "high",
        "class": "ai-and-llm",
        "component": "rules/demo.py",
        "summary": "A sufficiently long confirmed finding summary.",
        "trace": [{"file": "a.py", "line": 2, "note": "the sink"}],
        "probe": {"command": "python probe.py", "expectation": "fails before, passes after"},
        "observedBefore": "vulnerable",
        "observedAfter": "fixed",
        "fix": "patched",
        "status": "fixed",
    }
    r.update(over)
    return r


def report(*records):
    return {
        "audit": {
            "target": "demo",
            "commit": "1234567",
            "method": "six-phase security audit workflow",
            "reproduce": "python docs/self-audit/validate.py",
        },
        "records": list(records) or [confirmed()],
    }


def ledger(*units):
    return {
        "target": "demo",
        "commit": "1234567",
        "units": list(units) or [
            {"id": "U01", "class": "quality", "status": "out_of_scope", "reason": "not reachable"}
        ],
    }


def test_shipped_schema_ledger_template_and_verifier_agree():
    schema = audit.report_schema()
    lschema = audit.ledger_schema()
    assert schema.get("$schema") and schema.get("title") and "records" in schema["properties"]
    assert lschema.get("$schema") and lschema.get("title") and "units" in lschema["properties"]
    template = audit.ledger_template()
    assert audit.validate_ledger(template) == []
    assert template["units"]


def test_self_audit_validates_with_the_product_verifier():
    findings = json.loads((ROOT / "docs/self-audit/findings.json").read_text())
    ledger_doc = json.loads((ROOT / "docs/self-audit/coverage-ledger.json").read_text())
    assert audit.verify(findings, ledger_doc) == []
    summary = audit.summarize(findings, ledger_doc)
    assert summary["confirmed"] == 9 and summary["rejected"] == 5 and summary["needs_validation"] == 3
    assert summary["covered"] == 15 and summary["out_of_scope"] == 3


def test_self_audit_validate_script_uses_the_product_verifier():
    p = subprocess.run([sys.executable, str(ROOT / "docs/self-audit/validate.py")],
                       capture_output=True, text=True)
    assert p.returncode == 0 and "VALID — 9 confirmed" in p.stdout, p.stderr


def test_verify_accepts_a_valid_report_and_ledger():
    findings = report(
        confirmed("TW-A1"),
        {"id": "TW-R1", "verdict": "rejected", "class": "quality", "component": "x",
         "summary": "A rejected candidate with a refutation.", "refutation": "the probe disproved it"},
        {"id": "TW-N1", "verdict": "needs_validation", "class": "quality", "component": "x",
         "summary": "A candidate that still needs validation.", "unresolved": "needs a large repo"},
    )
    assert audit.verify(findings, ledger()) == []
    assert audit.summarize(findings, ledger())["records"] == 3


def test_verify_reports_report_and_ledger_problems():
    bad = report(
        confirmed("TW-A1", trace=[], probe={"command": "", "expectation": "x"}),
        confirmed("TW-A1", summary="short"),
        {"id": "TW-N1", "verdict": "needs_validation", "class": "nope", "component": "",
         "summary": "A candidate that still needs validation.", "severity": "high", "unresolved": ""},
    )
    bad["audit"]["commit"] = "abc"
    errors = "\n".join(audit.verify(bad, ledger(
        {"id": "U01", "class": "quality", "status": "covered"},
        {"id": "U01", "class": "quality", "status": "out_of_scope"},
        {"id": "U02", "class": "nope", "status": "needs_validation"},
    )))
    for needle in ("audit.commit", "duplicate TW-A1", "trace", "probe", "summary", "class",
                   "covered unit needs check and result", "duplicate U01", "out_of_scope unit needs",
                   "not a terminal ledger status", "severity"):
        assert needle in errors, (needle, errors)


def test_verify_checks_trace_files_and_lines_under_root(tmp_path):
    (tmp_path / "a.py").write_text("one\ntwo\nthree\n")
    assert audit.verify(report(), root=tmp_path) == []
    line_past_end = report(confirmed(trace=[{"file": "a.py", "line": 9, "note": "sink"}]))
    missing = report(confirmed(trace=[{"file": "missing.py", "line": 1, "note": "sink"}]))
    escape = report(confirmed(trace=[{"file": "../outside.py", "line": 1, "note": "sink"}]))
    assert "past the end" in "\n".join(audit.verify(line_past_end, root=tmp_path))
    assert "trace file not found" in "\n".join(audit.verify(missing, root=tmp_path))
    assert "escapes audit root" in "\n".join(audit.verify(escape, root=tmp_path))


def test_verify_reports_a_ledger_target_mismatch():
    other = ledger()
    other["target"] = "another-target"
    assert "does not match audit.target" in "\n".join(audit.verify(report(), other))


def test_audit_cli_verify_schema_and_template(tmp_path, capsys):
    findings_path = tmp_path / "findings.json"
    ledger_path = tmp_path / "ledger.json"
    findings_path.write_text(json.dumps(report()))
    ledger_path.write_text(json.dumps(ledger()))
    assert cli.main(["audit", "verify", str(findings_path), "--ledger", str(ledger_path),
                     "--format", "json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["valid"] is True and result["probes_run"] is False
    assert result["summary"]["confirmed"] == 1
    assert cli.main(["audit", "verify", str(findings_path), "--ledger", str(ledger_path),
                     "--root", str(tmp_path)]) == 1
    assert "trace file not found" in capsys.readouterr().out
    assert cli.main(["audit", "schema"]) == 0
    schemas = json.loads(capsys.readouterr().out)
    assert schemas["report"]["title"] and schemas["ledger"]["title"]
    assert cli.main(["audit", "template"]) == 0
    assert audit.validate_ledger(json.loads(capsys.readouterr().out)) == []
    assert cli.main(["audit", "verify", str(tmp_path / "missing.json")]) == 2
    assert "tripwire audit:" in capsys.readouterr().err


def test_audit_template_help_lists_commands():
    from contextlib import redirect_stdout
    import io
    buf = io.StringIO()
    with redirect_stdout(buf):
        with pytest.raises(SystemExit) as exc:
            cli.main(["audit", "--help"])
    assert exc.value.code == 0 and "verify" in buf.getvalue()
