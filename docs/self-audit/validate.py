#!/usr/bin/env python3
"""Validate the self-audit's structured output with the product-side verifier.

The report schema, coverage ledger schema and verifier now live in `tripwire.audit`,
so the self-audit uses the same machinery that ships to users. Exit 1 on any violation.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tripwire import audit


def main() -> int:
    schema = audit.report_schema()
    if schema.get("$schema") is None:
        print("audit-report.schema.json: not a JSON Schema document", file=sys.stderr)
        return 1
    findings = json.loads((HERE / "findings.json").read_text(encoding="utf-8"))
    ledger = json.loads((HERE / "coverage-ledger.json").read_text(encoding="utf-8"))
    errors = audit.verify(findings, ledger)
    if errors:
        print(f"INVALID — {len(errors)} problem(s)", file=sys.stderr)
        for e in errors:
            print(f"  {e}", file=sys.stderr)
        return 1
    result = {"valid": True, "errors": [], "summary": audit.summarize(findings, ledger)}
    print(audit.to_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
