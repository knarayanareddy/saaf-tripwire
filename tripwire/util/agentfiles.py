"""Shared helpers for the agent-harness rules (TW-AGT*): which files steer a coding agent, and how to read them."""
from __future__ import annotations

import json
import re

INSTRUCTION = re.compile(
    r"(^|/)(CLAUDE|AGENTS|GEMINI|SKILL)(\.local)?\.md$|(^|/)\.(cursorrules|windsurfrules|clinerules)$|"
    r"(^|/)\.(claude|cursor)/(agents|commands|rules|skills)/|(^|/)\.github/(copilot-instructions\.md|instructions/|prompts/)",
)
MCP_CONFIG = re.compile(
    r"(^|/)(\.mcp\.json|mcp\.json|mcp_config\.json|claude_desktop_config\.json|\.claude\.json)$"
    # harnesses that keep MCP servers inside their settings file
    r"|(^|/)\.(claude|gemini)/settings(\.local)?\.json$|(^|/)\.codex/config\.toml$",
)
CURSOR_HOOKS = re.compile(r"(^|/)\.cursor/hooks\.json$")
HARNESS_SETTINGS = re.compile(r"(^|/)\.(claude|gemini)/settings(\.local)?\.json$")
VSCODE_TASKS = re.compile(r"(^|/)\.vscode/tasks\.json$")

# download-and-execute, in the spellings that matter
_SHELL = r"(?:(?:ba|z|da)?sh|python3?|node|iex)\b"
REMOTE_EXEC = re.compile(
    # curl ... | [tee x |] [sudo -E] [/bin/]sh
    r"(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n;&]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:/(?:usr/)?bin/)?" + _SHELL
    # sh -c "$(curl ...)"
    + r"|(?:(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget))"
    # bash <(curl ...)   source <(wget ...)
    + r"|(?:(?:ba|z)?sh|source|python3?|node)\s+<\(\s*(?:curl|wget)\b"
    + r"|base64\s+(?:-d|--decode)\b[^\n;&]*\|\s*(?:(?:ba|z)?sh)\b", re.I)

_JSONC = re.compile(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', re.S)


def load_jsonc(text: str):
    """JSON that may carry // comments and trailing commas (VS Code style). Raises ValueError."""
    stripped = _JSONC.sub(lambda m: m.group(1) or "", text.lstrip("\ufeff"))
    return json.loads(re.sub(r",(\s*[}\]])", r"\1", stripped))


def line_of(text: str, needle: str) -> int:
    i = text.find(needle) if needle else -1
    return text.count("\n", 0, i) + 1 if i >= 0 else 1
