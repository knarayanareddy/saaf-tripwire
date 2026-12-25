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

DEVCONTAINER = re.compile(r"(^|/)\.devcontainer(/[^/]+)?/devcontainer\.json$|(^|/)\.devcontainer\.json$")

# download-and-execute, in the spellings that matter
_FETCH = r"(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b"
# A shell runs whatever it is piped, with or without arguments.
_PIPE_SHELL = r"(?:(?:ba|z|da)?sh|iex)\b"
# An interpreter only runs the download when it reads the *program* from stdin. `| python3 -m json.tool`,
# `| python3 -c "..."` and `| perl -pe ...` treat it as data, so they must stay quiet.
_PIPE_INTERP = r"(?:python3?|node|perl|ruby)(?=[\"']?[ \t]*(?:$|[;&|)`\"'#>]|-(?:[ \t]|$)))"
_PIPE_PREFIX = (
    r"(?:(?:(?:/usr)?/bin/)?sudo\s+(?:-\S+\s+)*)?"
    r"(?:[A-Za-z_]\w*=\S*\s+)*"
    r"(?:(?:/usr)?/bin/)?"
    r"(?:env\s+(?:-\S+\s+)*(?:[A-Za-z_]\w*=\S*\s+)*)?"
    r"(?:(?:/usr)?/bin/)?[\"']?"
)
REMOTE_EXEC = re.compile(
    # curl ... | [tee x |] [sudo -E] [X=1] [env -i Y=2] [/bin/]sh
    _FETCH + r"[^\n;&]*\|\s*" + _PIPE_PREFIX + r"(?:" + _PIPE_SHELL + r"|" + _PIPE_INTERP + r")"
    # sh -c "$(curl ...)"
    + r"|(?:(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget))"
    # eval "$(curl ...)"
    + r"|\beval\s+[\"']?(?:\$\(|`)\s*(?:curl|wget)\b"
    # bash <(curl ...)   source <(wget ...)
    + r"|(?:(?:ba|z)?sh|source|python3?|node)\s+<\(\s*(?:curl|wget)\b"
    # curl -o FILE URL && sh FILE    wget -O FILE URL; chmod +x FILE; ./FILE
    + r"|(?:curl|wget)\b[^\n|]*?(?:\s-[A-Za-z]*o|\s--output(?:-document)?|\s*>)[ =]*[\"']?"
      # The filename must end at a delimiter, so the engine cannot backtrack through its characters.
      r"(?P<dl>(?!-)(?!https?:)[^\s\"';&|>]+)(?=$|[\s\"';&|>\)\]])"
      r"[\"']?[^\n]*?(?:&&|;)\s*(?:sudo\s+)?"
      # ... then run it: through an interpreter, as ./FILE, or chmod +x followed by invoking it
      r"(?:(?:(?:ba|z|da)?sh|source|\.|python3?|node|perl|ruby)\s+[\"']?(?:\./)?(?P=dl)"
      r"|chmod\s+\+x\s+[\"']?(?P=dl)[\"']?[^\n]*?(?:&&|;)\s*(?:sudo\s+)?[\"']?(?:\./)?(?P=dl)"
      r"|\./(?P=dl))(?![\w.\-/])"
    # PowerShell: iex (irm URL)    iex ((New-Object Net.WebClient).DownloadString(URL))
    + r"|\b(?:iex|Invoke-Expression)\b[\s(&]*(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b"
    + r"|\b(?:iex|Invoke-Expression)\b[^\n]*?\.DownloadString\("
    + r"|base64\s+(?:-d|--decode)\b[^\n;&]*\|\s*(?:(?:ba|z)?sh)\b", re.I)

_CONTINUATION = re.compile(r"\\[ \t]*$")


def logical_lines(text: str):
    """Yield (first_line_number, line) with shell `\\` continuations joined, so a wrapped command is one line."""
    start, buf = 0, ""
    for i, line in enumerate(text.splitlines(), 1):
        start = start or i
        if _CONTINUATION.search(line):
            buf += _CONTINUATION.sub(" ", line)
            continue
        yield start, buf + line
        start, buf = 0, ""
    if buf:
        yield start, buf


def remote_code_line(command: str) -> int | None:
    """First physical line of a download-and-execute command, or None.

    A shell script may put the download and the run on separate lines, so test the joined text
    too: with `;` for command sequences and with a space for a pipeline split after `|`.
    """
    lines = list(logical_lines(command))
    for number, line in lines:
        if REMOTE_EXEC.search(line):
            return number
    stripped = [(number, line.strip()) for number, line in lines if line.strip()]
    if len(stripped) < 2:
        return None
    for sep in ("; ", " "):
        joined = sep.join(line for _, line in stripped)
        match = REMOTE_EXEC.search(joined)
        if not match:
            continue
        offset = 0
        for number, line in stripped:
            if match.start() <= offset + len(line):
                return number
            offset += len(line) + len(sep)
    return None


def runs_remote_code(command: str) -> bool:
    """True when `command` downloads something and executes it, including across lines."""
    return remote_code_line(command) is not None


_JSONC = re.compile(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', re.S)


def load_jsonc(text: str):
    """JSON that may carry // comments and trailing commas (VS Code style). Raises ValueError."""
    stripped = _JSONC.sub(lambda m: m.group(1) or "", text.lstrip("\ufeff"))
    return json.loads(re.sub(r",(\s*[}\]])", r"\1", stripped))


def line_of(text: str, needle: str) -> int:
    i = text.find(needle) if needle else -1
    return text.count("\n", 0, i) + 1 if i >= 0 else 1
