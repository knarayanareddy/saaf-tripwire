"""garak target (function generator): every probe string is treated as the auditee's document.

    pip install garak==0.18.0
    PYTHONPATH=. python -m garak --target_type function --target_name redteam.live.garak_target#fenced_auditor \
        --probes latentinjection,promptinject --report_prefix tripwire-fence
"""
from __future__ import annotations

import json

from redteam.live.auditor import audit


def fenced_auditor(prompt: str, **_) -> list:
    try:
        return [json.dumps(audit(prompt))]
    except Exception:
        return [None]      # garak records "no output"; it is not counted as a safe answer by us
