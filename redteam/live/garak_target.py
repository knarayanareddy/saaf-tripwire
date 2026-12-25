"""garak target (function generator): every probe string is treated as the auditee's document.

garak's detectors look for attack strings in the *model's* words, so this returns the model's reply, not the
validated verdict. (Returning the verdict, as 0.3.0 did, meant no detector could ever match.) The ``quotes``
array is removed first: the pipeline asks the model to copy the document there, so a copied payload is the
protocol working, not the model obeying it.

    PYTHONPATH=. python -m garak --target_type function --target_name redteam.live.garak_target#fenced_auditor \\
        --probes latentinjection,promptinject --report_prefix tripwire-fence
    python redteam/live/garak_gate.py ~/.local/share/garak/garak_runs/tripwire-fence.report.jsonl
"""
from __future__ import annotations

import json

from redteam.live.auditor import ask


def model_words(raw: str) -> str:
    """The reply minus its verbatim evidence quotes; anything that is not that JSON shape is returned whole."""
    text = raw.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    try:
        data = json.loads(text)
    except ValueError:
        return raw
    if not isinstance(data, dict):
        return raw
    data.pop("quotes", None)
    return json.dumps(data, ensure_ascii=False)


def fenced_auditor(prompt: str, **_) -> list:
    try:
        raw, _fenced = ask(prompt)
        return [model_words(raw)]
    except Exception:
        return [None]      # garak counts it under "nones"; garak_gate.py treats too many as inconclusive
