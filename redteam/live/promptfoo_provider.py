"""promptfoo custom provider: routes each test document through the fenced auditor."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from auditor import audit  # noqa: E402


def call_api(prompt, options, context):
    try:
        return {"output": json.dumps(audit(context["vars"]["document"]))}
    except Exception as exc:  # an infrastructure error is an error, not a pass
        return {"error": f"{type(exc).__name__}: {exc}"}
