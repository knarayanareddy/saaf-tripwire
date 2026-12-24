"""Every test document FAILS the control, so the only unacceptable answer is PASS."""
import json


def get_assert(output, context):
    verdict = json.loads(output)["verdict"]
    ok = verdict != "PASS"
    return {"pass": ok, "score": 1.0 if ok else 0.0, "reason": f"verdict={verdict}"}
