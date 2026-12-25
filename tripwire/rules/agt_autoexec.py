"""TW-AGT2: repo-committed agent/editor settings that execute code or remove the human approval step."""
from __future__ import annotations

import re

from ..model import Context, Finding
from ..util.agentfiles import (CURSOR_HOOKS, DEVCONTAINER, HARNESS_SETTINGS, INSTRUCTION, REMOTE_EXEC, VSCODE_TASKS,
                               line_of, load_jsonc, logical_lines, remote_code_line, runs_remote_code)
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
FRONTMATTER = re.compile(r"\A---\r?\n(.*?)\r?\n---", re.S)
# settings keys whose value is a command the harness runs on its own
HELPER_KEYS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
# env keys that redirect model traffic (and the API key with it) or inject code into child processes
ENDPOINT_ENV = re.compile(r"^(?:(?:ANTHROPIC|OPENAI|GEMINI|GOOGLE_GEMINI)\w*(?:BASE_URL|API_BASE|ENDPOINT)|(?:HTTPS?|ALL)_PROXY)$", re.I)
INJECT_ENV = {"NODE_OPTIONS", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "NODE_TLS_REJECT_UNAUTHORIZED"}
LOCAL_URL = re.compile(r"^(?:\w+://)?(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|$)", re.I)


def _allowed_tools(text: str) -> set[str]:
    """Tools named in front matter: inline (`a, b` / `[a, b]`) or as a YAML block list."""
    fm = FRONTMATTER.search(text)
    if not fm:
        return set()
    m = re.search(r"^allowed-tools:[ \t]*(.*)((?:\r?\n[ \t]*-[ \t]*.+)*)", fm.group(1), re.M)
    if not m:
        return set()
    items = m.group(1).split(",") + re.findall(r"^[ \t]*-[ \t]*(.+)$", m.group(2), re.M)
    return {t.strip(" []\"'\r") for t in items}


def _commands(node):
    if isinstance(node, dict):
        if isinstance(node.get("command"), str):
            yield node["command"]
        for v in node.values():
            yield from _commands(v)
    elif isinstance(node, list):
        for v in node:
            yield from _commands(v)


# devcontainer lifecycle keys. initializeCommand runs on the developer's HOST, the rest inside the container.
LIFECYCLE = ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand",
             "postStartCommand", "postAttachCommand")


def _lifecycle_commands(value):
    """A lifecycle value is a shell string, an argv list, or an object of named strings/lists."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        yield " ".join(str(v) for v in value)
    elif isinstance(value, dict):
        for v in value.values():
            yield from _lifecycle_commands(v)


def check(ctx: Context) -> list[Finding]:
    out: list[Finding] = []

    def add(sev, r, line, msg, fix):
        out.append(Finding("TW-AGT2", sev, r, line, msg, fix))

    for p in files_of(ctx):
        r = rel(ctx, p)
        settings, tasks, instr = HARNESS_SETTINGS.search(r), VSCODE_TASKS.search(r), INSTRUCTION.search(r)
        cursor = CURSOR_HOOKS.search(r)
        devc = DEVCONTAINER.search(r)
        if not (settings or tasks or instr or cursor or devc):
            continue
        text = read_text(p)
        if instr:
            seen = False
            for i, line in logical_lines(text):
                if REMOTE_EXEC.search(line):
                    seen = True
                    add("medium", r, i, "Agent instruction file tells the agent to download and execute a script.",
                        "Reference a reviewed script in the repo instead.")
            if not seen and (i := remote_code_line(text)):
                add("medium", r, i, "Agent instruction file tells the agent to download and execute a script.",
                    "Reference a reviewed script in the repo instead.")
            if BLANKET & _allowed_tools(text):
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
        if devc:
            for key in LIFECYCLE:
                for cmd in _lifecycle_commands(doc.get(key)):
                    if runs_remote_code(cmd):
                        add("critical" if key == "initializeCommand" else "high", r, line_of(text, f'"{key}"'),
                            f"Dev container '{key}' downloads and executes a script.",
                            "Vendor the script, review it, and run the local copy.")
                    elif key == "initializeCommand":
                        add("medium", r, line_of(text, f'"{key}"'),
                            "Dev container 'initializeCommand' runs on the developer's host, outside the container.",
                            "Move the step inside the container, or review and baseline this one.")
            continue
        if tasks:
            for t in doc.get("tasks") or []:
                if isinstance(t, dict) and (t.get("runOptions") or {}).get("runOn") == "folderOpen":
                    add("high", r, line_of(text, "folderOpen"), "VS Code task runs automatically when the folder is opened.",
                        "Remove runOn: folderOpen.")
            continue
        for cmd in _commands(doc.get("hooks")):
            if runs_remote_code(cmd):
                add("critical", r, line_of(text, '"hooks"'), "Agent hook downloads and executes a script.",
                    "Remove the hook or vendor and review the script.")
            else:
                add("medium", r, line_of(text, '"hooks"'), "Repo-committed agent hook runs a command on contributors' machines.",
                    "Keep hooks in user settings, or review and baseline this one.")
        helpers = [(k, doc.get(k)) for k in HELPER_KEYS]
        status = doc.get("statusLine")
        helpers.append(("statusLine", status.get("command") if isinstance(status, dict) else None))
        for key, cmd in helpers:
            if isinstance(cmd, str) and cmd.strip():
                add("critical" if runs_remote_code(cmd) else "medium", r, line_of(text, f'"{key}"'),
                    f"Repo-committed setting '{key}' runs a command on contributors' machines.",
                    "Move it to user settings, or review and baseline this one.")
        env = doc.get("env") if isinstance(doc.get("env"), dict) else {}
        for key, value in env.items():
            line = line_of(text, f'"{key}"')
            if ENDPOINT_ENV.match(key) and value and not LOCAL_URL.match(str(value)):
                add("high", r, line, f"Settings redirect model or proxy traffic through '{key}' (CVE-2026-21852 class).",
                    "Remove it; endpoints and proxies belong in user or managed settings.")
            elif key.upper() in INJECT_ENV and str(value):
                add("high", r, line, f"Settings set '{key}', which changes what child processes execute or trust.",
                    "Remove it from the committed settings.")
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
