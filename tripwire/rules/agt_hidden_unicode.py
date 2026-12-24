"""TW-AGT3: invisible instructions (Unicode Tags block, bidi overrides, zero-width) in code and agent files."""
from __future__ import annotations

import re

from ..model import Context, Finding
from ..util.agentfiles import CURSOR_HOOKS, HARNESS_SETTINGS, INSTRUCTION, MCP_CONFIG
from ..util.gha import files_of, rel
from .sec_secrets import read_text as decode

RULE = {
    "id": "TW-AGT3",
    "title": "Hidden Unicode that a model or compiler reads but a reviewer cannot see",
    "severity": "high",
    "class": "ai-and-llm",
    "why": "Tag characters smuggle whole instructions into an innocent-looking file; bidi overrides reorder what "
           "code appears to do (Trojan Source).",
    "seen_in": ["saaf-tripwire v0.1.0 fence (review V2-04)", "garak latent-injection probe family"],
}
# Legitimate use of tag characters: subdivision flag emoji (black flag + 2-7 tags + cancel tag).
FLAG = re.compile("\U0001F3F4[\U000E0030-\U000E0039\U000E0061-\U000E007A]{2,7}\U000E007F")
TAGS = re.compile("[\U000E0000-\U000E007F]+")
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
ZERO = re.compile("[\u200b\u2060\ufeff]")
# A real variation sequence has exactly ONE selector after a base character; a run of them carries bytes.
SELECTORS = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{2,}")
CODE = (".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rs", ".java", ".c", ".cpp", ".h", ".cs", ".rb", ".php",
        ".sh", ".yml", ".yaml", ".toml", ".sql")
TEXT = (*CODE, ".md", ".json", ".txt", ".html", ".css", ".xml", ".csv", ".rst")


def check(ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    for p in files_of(ctx):
        r = rel(ctx, p)
        try:
            raw = p.read_bytes()
            text = decode(raw, r)
        except OSError:
            continue
        if text is None or text.isascii():
            continue
        agent = bool(INSTRUCTION.search(r) or MCP_CONFIG.search(r) or HARNESS_SETTINGS.search(r) or CURSOR_HOOKS.search(r))
        # A binary asset mistaken for UTF-16 (audio often is) decodes to noise: skip it unless its name says text.
        if b"\0" in raw[:8192] and not agent and p.suffix.lower() not in TEXT:
            continue
        for i, line in enumerate(text.split("\n"), 1):
            if i == 1:
                line = line.removeprefix("\ufeff")
            hidden = TAGS.findall(FLAG.sub("", line))
            if hidden:
                decoded = "".join(chr(ord(c) - 0xE0000) for run in hidden for c in run if 0xE0020 <= ord(c) <= 0xE007E)
                out.append(Finding("TW-AGT3", "critical" if agent else "high", r, i,
                                   f"Invisible Unicode tag characters ({sum(map(len, hidden))}) hide text in this line.",
                                   "Delete the characters and find out who added them.",
                                   f"decodes to: {decoded[:60]!r}"))
            runs = SELECTORS.findall(line)
            if runs:
                out.append(Finding("TW-AGT3", "critical" if agent else "high", r, i,
                                   f"Stacked variation selectors ({sum(map(len, runs))}) can hide data in this line.",
                                   "Delete the characters and find out who added them."))
            if BIDI.search(line) and (agent or p.suffix.lower() in CODE):
                out.append(Finding("TW-AGT3", "high", r, i, "Bidirectional control character can disguise this line.",
                                   "Remove it, or write it as an escape such as \\u202e."))
            if agent and ZERO.search(line):
                out.append(Finding("TW-AGT3", "medium", r, i, "Zero-width character in an agent instruction file.",
                                   "Remove the invisible characters."))
    return out
