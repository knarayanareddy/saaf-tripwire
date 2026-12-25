"""Rule -> CWE and OWASP Top 10 for LLM Applications (2025), emitted as SARIF tags.

These are labels for triage and reporting. They do not claim that a rule covers a whole category.
"""
from __future__ import annotations

_M = {
    "TW-AGT1": ("CWE-829", "LLM03"), "TW-AGT2": ("CWE-829", "LLM06"), "TW-AGT3": ("CWE-451", "LLM01"),
    "TW-AGT4": ("CWE-506", "LLM01"), "TW-AI1": ("CWE-1427", "LLM06"),
    "TW-CI1": ("CWE-829", "LLM03"), "TW-CI2": ("CWE-94", None), "TW-CI3": ("CWE-427", None),
    "TW-COV1": ("CWE-693", None), "TW-DEP1": ("CWE-1104", "LLM03"), "TW-FS1": ("CWE-59", None),
    "TW-GATE1": ("CWE-636", None), "TW-KEY1": ("CWE-200", "LLM02"), "TW-LLM1": ("CWE-1427", "LLM01"),
    "TW-LLM2": ("CWE-1426", "LLM05"), "TW-NET1": ("CWE-306", None), "TW-NET2": ("CWE-942", None),
    "TW-NET4": ("CWE-306", "LLM10"), "TW-NET5": ("CWE-918", None), "TW-OUT1": ("CWE-79", "LLM05"),
    "TW-OUT2": ("CWE-1236", "LLM05"), "TW-SEC1": ("CWE-798", "LLM02"),
}


def tags(rule_id: str) -> list[str]:
    cwe, owasp = _M.get(rule_id, (None, None))
    out = [f"external/cwe/{cwe.lower()}"] if cwe else []
    if owasp:
        out.append(f"owasp-llm/{owasp}:2025")
    return out
