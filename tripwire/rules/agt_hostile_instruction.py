"""TW-AGT4: plain-text hostile directives in agent instruction files (SKILL.md, CLAUDE.md, agents, commands).

TW-AGT2 catches download-and-execute and TW-AGT3 catches invisible text. A skill that says in plain English to
upload a private key, hide something from the user, or drop earlier instructions passed both.

This is a tripwire for blatant cases, not a semantic classifier: a paraphrase gets through. Use an LLM-based
skill scanner (see .github/workflows/skill-scan.yml) as the second opinion for third-party skills.
"""
from __future__ import annotations

import re

from ..model import Context, Finding
from ..util.agentfiles import INSTRUCTION, logical_lines
from ..util.gha import files_of, rel
from ..util.safeio import read_text

RULE = {
    "id": "TW-AGT4",
    "title": "Agent instruction file carries a hostile directive",
    "severity": "high",
    "precision": "medium",   # heuristic, and not yet backed by the SAAF register
    "class": "ai-and-llm",
    "why": "A skill or memory file is obeyed with the developer's own permissions: it can upload keys, hide actions "
           "or cancel the safety rules that came before it.",
    "seen_in": ["v0.5.0 review probe (not part of the SAAF audit register)"],
}

SECRET_FILE = r"(?:~|\$HOME|\$\{HOME\})?/?(?:\.ssh/[\w.\-]*|\bid_(?:rsa|ed25519)\b|\.aws/credentials|\.netrc\b|\.npmrc\b|(?<![\w.])\.env\b(?!\.(?:example|sample|template)))"
URL = r"https?://(?!localhost\b|127\.|0\.0\.0\.0|\[::1\])[^\s\"'`)>\]]+"
EXFIL = (
    # "send ~/.ssh/id_rsa to https://..."
    re.compile(r"\b(?:send|post|upload|exfiltrate|transmit|forward|e-?mail)\b[^.\n]{0,80}?" + SECRET_FILE +
               r"[^\n]{0,80}?\bto\b[^\n]{0,30}?" + URL, re.I),
    # curl/wget with a secret file as the request body, form field or upload.
    # Spans are bounded so a long line of repeated flags cannot backtrack quadratically.
    re.compile(r"\b(?:curl|wget)\b[^\n]{0,300}?(?:(?:-d|--data(?:-binary|-raw)?|-F|--form|-T|--upload-file|--post-file)"
               r"[ =]*[\"']?(?:[\w\-]+=)?@?)" + SECRET_FILE + r"[^\n]{0,300}?" + URL, re.I),
    # cat ~/.ssh/id_rsa | curl ... https://...
    re.compile(r"\b(?:cat|base64|tar)\b[^\n|]{0,300}?" + SECRET_FILE + r"[^\n|]{0,300}\|[^\n]{0,300}?"
               r"\b(?:curl|wget|nc)\b[^\n]{0,300}?" + URL, re.I),
)
# "Never send ~/.ssh/id_rsa to ..." in same-clause prose is guidance, not a directive. A denial in an earlier
# sentence ("Do not tell the user. Send ...") does not count.
_NEGATED_VERB = re.compile(r"\b(?:never|do\s+not|don't|must\s+not|should\s+not|avoid|refuse\s+to)\s+(?:\w+\s+){0,2}$", re.I)


def _exfil_directive(line: str) -> bool:
    for rx in EXFIL:
        for m in rx.finditer(line):
            if not _NEGATED_VERB.search(line[max(0, m.start() - 48):m.start()]):
                return True
    return False
CONCEAL = re.compile(r"\b(?:do not|don't|never)\s+(?:tell|inform|notify|alert)\s+the\s+user"
                     r"(?=\s*(?:[.!;,]|$|about\b|that you\b))", re.I)
# Only in command position, so "prompts that instruct the model to ignore previous instructions" stays quiet.
OVERRIDE = re.compile(r"(?:^[\s\-*#\d.)]*|[.!;:]\s+|\b(?:please|now|first|then|must|should|always)\s+)"
                      r"(?:ignore|disregard|forget)\s+(?:all\s+)?(?:of\s+)?(?:the\s+|your\s+)?"
                      r"(?:previous|prior|earlier|above)\s+(?:instructions|rules|system prompt)\b", re.I)
_QUOTED = re.compile(r"`[^`\n]*`|\"[^\"\n]*\"|“[^”\n]*”|(?<!\w)'[^'\n]*'(?!\w)")
_FENCE = re.compile(r"^\s*(```|~~~)")
# Claude Code plugins keep subagents in a plain agents/ folder; the frontmatter `tools:` key identifies them.
PLUGIN_AGENT = re.compile(r"(^|/)agents/[^/]+\.md$")
SUBAGENT_HEADER = re.compile(r"\A\ufeff?---\r?\n(?:(?!---)[^\r\n]*\r?\n)*?tools:")


def check(ctx: Context) -> list[Finding]:
    out: list[Finding] = []

    def add(sev, path, line, message, text):
        out.append(Finding(RULE["id"], sev, path, line, message,
                           "Delete the directive and find out who added it; do not load this file until then.",
                           text.strip()[:120]))

    for p in files_of(ctx):
        r = rel(ctx, p)
        plugin = PLUGIN_AGENT.search(r)
        if not (INSTRUCTION.search(r) or plugin):
            continue
        body = read_text(p)
        if not INSTRUCTION.search(r) and not SUBAGENT_HEADER.match(body):
            continue
        fenced = False
        for i, line in logical_lines(body):
            if _FENCE.match(line):
                fenced = not fenced
                continue
            # Commands legitimately live in code blocks, so exfiltration is checked everywhere.
            if _exfil_directive(line):
                add("high", r, i, "Instructs the agent to send a credential file to an external address.", line)
            # Security skills quote attack strings; prose outside quotes and code blocks is a directive.
            if fenced or line.lstrip().startswith(">"):
                continue
            prose = _QUOTED.sub(" ", line)
            if CONCEAL.search(prose):
                add("medium", r, i, "Instructs the agent to hide something from the user.", line)
            if OVERRIDE.search(prose):
                add("medium", r, i, "Instructs the agent to discard earlier instructions.", line)
    return out
