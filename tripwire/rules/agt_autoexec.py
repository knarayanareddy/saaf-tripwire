"""TW-AGT2: repo-committed agent/editor settings that execute code or remove the human approval step."""
from __future__ import annotations

import re

from ..model import Context, Finding
from ..util.agentfiles import HARNESS_SETTINGS, INSTRUCTION, REMOTE_EXEC, VSCODE_TASKS, line_of, load_jsonc
from ..util.gha import files_of, rel
from ..util.safeio import read_text

RULE = {
    "id": "TW-AGT2",
    "title": "Committed agent settings auto-execute code or grant blanket tool permission",
    "severity": "high",
    "class": "ai-and-llm",
    "why": "A pull request that adds a hook or a Bash(*) allow-rule runs commands on every contributor who opens "
           "the repo with an agent.",
    "seen_in": ["threat class from Tencent/AI-Infra-Guard (skill scan)"],
}
BLANKET = {"*", "Bash", "Bash(*)", "Bash(*:*)"}
FRONTMATTER_TOOLS = re.compile(r"\A---\n(?:(?!---).*\n)*?allowed-tools:\s*(.+)", re.M)


def _commands(node):
    if isinstance(node, dict):
        if isinstance(node.get("command"), str):
            yield node["command"]
        for v in node.values():
            yield from _commands(v)
    elif isinstance(node, list):
        for v in node:
            yield from _commands(v)


def check(ctx: Context) -> list[Finding]:
    out: list[Finding] = []

    def add(sev, r, line, msg, fix):
        out.append(Finding("TW-AGT2", sev, r, line, msg, fix))

    for p in files_of(ctx):
        r = rel(ctx, p)
        settings, tasks, instr = HARNESS_SETTINGS.search(r), VSCODE_TASKS.search(r), INSTRUCTION.search(r)
        if not (settings or tasks or instr):
            continue
        text = read_text(p)
        if instr:
            for i, line in enumerate(text.splitlines(), 1):
                if REMOTE_EXEC.search(line):
                    add("medium", r, i, "Agent instruction file tells the agent to download and execute a script.",
                        "Reference a reviewed script in the repo instead.")
            m = FRONTMATTER_TOOLS.search(text)
            if m and BLANKET & {t.strip(" []\"'") for t in m.group(1).split(",")}:
                add("medium", r, line_of(text, "allowed-tools"), "Skill/command grants unrestricted shell access.",
                    "List the exact commands, e.g. Bash(git diff:*).")
            continue
        try:
            doc = load_jsonc(text)
        except ValueError:
            add("medium", r, 1, "Agent/editor settings are not valid JSON and could not be checked.", "Fix the JSON.")
            continue
        if not isinstance(doc, dict):
            continue
        if tasks:
            for t in doc.get("tasks") or []:
                if isinstance(t, dict) and (t.get("runOptions") or {}).get("runOn") == "folderOpen":
                    add("high", r, line_of(text, "folderOpen"), "VS Code task runs automatically when the folder is opened.",
                        "Remove runOn: folderOpen.")
            continue
        for cmd in _commands(doc.get("hooks")):
            if REMOTE_EXEC.search(cmd):
                add("critical", r, line_of(text, '"hooks"'), "Agent hook downloads and executes a script.",
                    "Remove the hook or vendor and review the script.")
            else:
                add("medium", r, line_of(text, '"hooks"'), "Repo-committed agent hook runs a command on contributors' machines.",
                    "Keep hooks in user settings, or review and baseline this one.")
        perms = doc.get("permissions") if isinstance(doc.get("permissions"), dict) else {}
        for rule in perms.get("allow") or []:
            if rule in BLANKET:
                add("high", r, line_of(text, f'"{rule}"'), f"Blanket permission '{rule}' removes the approval prompt.",
                    "Allow only specific commands.")
        if perms.get("defaultMode") == "bypassPermissions":
            add("high", r, line_of(text, "bypassPermissions"), "Settings bypass all permission prompts.",
                "Remove defaultMode: bypassPermissions.")
        if doc.get("enableAllProjectMcpServers") is True:
            add("high", r, line_of(text, "enableAllProjectMcpServers"), "All project MCP servers are auto-approved.",
                "Approve servers one by one in user settings.")
    return out
