"""TW-AGT1: committed MCP server configuration that runs unpinned or remote-controlled code."""
from __future__ import annotations

import re
from urllib.parse import urlparse

from ..model import Context, Finding
from ..util.agentfiles import MCP_CONFIG, REMOTE_EXEC, line_of, load_jsonc
from ..util.gha import files_of, rel
from ..util.safeio import read_text

RULE = {
    "id": "TW-AGT1",
    "title": "MCP server config runs unpinned, piped or cleartext-remote code",
    "severity": "high",
    "class": "supply-chain-and-release",
    "why": "Opening the repo in an agent starts these servers; an unpinned package or http URL lets a third party "
           "change what runs and what the model is told.",
    "seen_in": ["threat class from Tencent/AI-Infra-Guard (MCP scan)"],
}
RUNNERS = {"npx", "bunx", "uvx", "pipx", "pnpm", "yarn"}
NPM_PIN = re.compile(r"@\d+\.\d+\.\d+[\w.+-]*$")
PY_PIN = re.compile(r"(==|@)\d+(\.\d+)+[\w.+-]*$")
LOCAL = {"localhost", "127.0.0.1", "::1"}


def _unpinned(command: str, args: list[str]) -> str | None:
    """Package name a runner would fetch without an exact version, else None."""
    words = [command, *args]
    if command.lower() in {"cmd", "cmd.exe"} and args[:1] == ["/c"]:
        words = args[1:]
    if not words:
        return None
    runner = words[0].rsplit("/", 1)[-1].lower().removesuffix(".cmd")
    if runner not in RUNNERS:
        return None
    rest = words[1:]
    if runner in {"pnpm", "yarn"}:
        if rest[:1] != ["dlx"]:
            return None
        rest = rest[1:]
    if runner == "pipx":
        if rest[:1] != ["run"]:
            return None
        rest = rest[1:]
    pkg = None
    for i, a in enumerate(rest):
        if a in {"-p", "--package", "--from", "--spec"} and i + 1 < len(rest):
            pkg = rest[i + 1]
            break
        if not a.startswith("-"):
            pkg = a
            break
    if not pkg or pkg.startswith((".", "/")):
        return None
    pin = PY_PIN if runner in {"uvx", "pipx"} else NPM_PIN
    return None if pin.search(pkg) else pkg


def check(ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    for p in files_of(ctx):
        r = rel(ctx, p)
        if not MCP_CONFIG.search(r):
            continue
        text = read_text(p)
        try:
            doc = load_jsonc(text)
        except ValueError:
            out.append(Finding("TW-AGT1", "medium", r, 1, "MCP config is not valid JSON and could not be checked.",
                               "Fix the JSON."))
            continue
        if not isinstance(doc, dict):
            continue
        servers = doc.get("mcpServers") or doc.get("servers") or {}
        if not isinstance(servers, dict):
            continue
        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            line = line_of(text, f'"{name}"')
            command = str(cfg.get("command") or "")
            args = [str(a) for a in cfg.get("args") or [] if isinstance(a, (str, int, float))]
            if REMOTE_EXEC.search(" ".join([command, *args])):
                out.append(Finding("TW-AGT1", "critical", r, line,
                                   f"MCP server '{name}' downloads and executes a script at start-up.",
                                   "Vendor the script, review it and run it from the repo."))
            elif (pkg := _unpinned(command, args)):
                out.append(Finding("TW-AGT1", "high", r, line,
                                   f"MCP server '{name}' runs package '{pkg[:80]}' without an exact version.",
                                   "Pin an exact version (pkg@1.2.3, or pkg==1.2.3 for uvx/pipx)."))
            url = str(cfg.get("url") or "")
            if url.startswith(("http://", "ws://")) and urlparse(url).hostname not in LOCAL:
                out.append(Finding("TW-AGT1", "high", r, line,
                                   f"MCP server '{name}' is reached over cleartext to a non-local host.",
                                   "Use https/wss."))
    return out
