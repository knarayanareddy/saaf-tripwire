"""TW-AGT1: committed MCP server configuration that runs unpinned or remote-controlled code."""
from __future__ import annotations

import re
import shlex
import tomllib
from urllib.parse import urlparse

from ..model import Context, Finding
from ..util.agentfiles import HARNESS_SETTINGS, MCP_CONFIG, REMOTE_EXEC, line_of, load_jsonc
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
RUNNERS = {"npx", "bunx", "uvx", "pipx", "pnpm", "yarn", "npm", "uv"}
SHELLS = {"sh", "bash", "zsh", "dash"}
# options of `docker run` that consume the next word
DOCKER_VALUE = {"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "--network", "-w", "--workdir",
                "--mount", "-u", "--user", "--env-file", "--entrypoint", "--platform", "-m", "--memory",
                "--gpus", "--cpus", "--memory-swap", "--shm-size", "-h", "--hostname", "-l", "--label", "--add-host",
                "--security-opt", "--cap-add", "--cap-drop", "--runtime", "--ulimit", "--tmpfs", "--device", "--dns",
                "--pull", "--restart", "--log-driver", "--log-opt", "--ipc", "--pid", "--group-add", "--expose"}
NPM_PIN = re.compile(r"@\d+\.\d+\.\d+[\w.+-]*$")
PY_PIN = re.compile(r"(==|@)\d+(\.\d+)+[\w.+-]*$")
# Runner options: package selectors, and options that take a value so the value is not read as the package.
NPM_PKG_OPTS = {"-p", "--package"}
PY_PKG_OPTS = {"--from", "--spec"}
NPM_VALUE_OPTS = {"--registry", "--cache", "--userconfig", "--prefix", "--workspace", "-w", "--filter",
                  "--call", "-c", "--shell", "-s", "--node-option"}
PY_VALUE_OPTS = {"-p", "--python", "--with", "--index", "--index-url", "--extra-index-url",
                 "--find-links", "--constraint", "--override", "--refresh"}
LOCAL = {"localhost", "127.0.0.1", "::1"}


def _base(word: str) -> str:
    return word.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".cmd").removesuffix(".exe")


def _unwrap(words: list[str], depth: int = 0) -> list[list[str]]:
    """Peel `cmd /c`, `env X=1` and `sh -c "..."` so the real program is what gets judged."""
    if not words or depth > 3:
        return [words] if words else []
    head = _base(words[0])
    if head == "cmd" and [w.lower() for w in words[1:2]] == ["/c"]:
        return _unwrap(words[2:], depth + 1)
    if head == "env":
        rest = words[1:]
        while rest and (rest[0].startswith("-") or "=" in rest[0]):
            rest = rest[1:]
        return _unwrap(rest, depth + 1)
    if head in SHELLS:
        for i, w in enumerate(words[1:-1], 1):
            if re.fullmatch(r"-[a-z]*c", w):
                try:
                    lex = shlex.shlex(words[i + 1], posix=True, punctuation_chars=True)
                    lex.whitespace_split = True
                    tokens = list(lex)
                except ValueError:
                    return [words]
                parts, current = [], []
                for t in tokens:
                    if t and set(t) <= set(";&|()"):
                        parts.append(current)
                        current = []
                    else:
                        current.append(t)
                parts.append(current)
                return [x for part in parts for x in _unwrap(part, depth + 1)]
    return [words]


def _unpinned_image(words: list[str]) -> str | None:
    """Image that `docker|podman run` would pull without a digest or an explicit non-latest tag."""
    if len(words) < 2 or _base(words[0]) not in {"docker", "podman"} or words[1] != "run":
        return None
    skip = False
    for w in words[2:]:
        if skip:
            skip = False
        elif w in DOCKER_VALUE:
            skip = True
        elif not w.startswith("-"):
            tag = w.rsplit("/", 1)[-1].partition(":")[2]
            return None if "@sha256:" in w or (tag and tag != "latest") else w
    return None


def _unpinned(words: list[str]) -> str | None:
    """Package name a runner would fetch without an exact version, else None."""
    if not words:
        return None
    runner = _base(words[0])
    if runner not in RUNNERS:
        return None
    rest = words[1:]
    if runner in {"pnpm", "yarn"}:
        if rest[:1] != ["dlx"]:
            return None
        rest = rest[1:]
    if runner == "npm":
        if rest[:1] not in (["exec"], ["x"]):
            return None
        rest = rest[1:]
    if runner == "uv":
        if rest[:2] != ["tool", "run"]:
            return None
        rest = rest[2:]
    if runner == "pipx":
        if rest[:1] != ["run"]:
            return None
        rest = rest[1:]
    py = runner in {"uvx", "pipx", "uv"}
    pkg_opts = PY_PKG_OPTS if py else NPM_PKG_OPTS
    value_opts = (PY_VALUE_OPTS if py else NPM_VALUE_OPTS) - pkg_opts
    pkg, i = None, 0
    while i < len(rest):
        a = rest[i]
        if a in pkg_opts:
            pkg = rest[i + 1] if i + 1 < len(rest) else None
            break
        if a.startswith(tuple(o + "=" for o in pkg_opts)):
            pkg = a.split("=", 1)[1]
            break
        if a in value_opts:
            i += 2
            continue
        if not a.startswith("-"):
            pkg = a
            break
        i += 1
    if not pkg or pkg.startswith((".", "/")):
        return None
    pin = PY_PIN if py else NPM_PIN
    return None if pin.search(pkg) else pkg


def check(ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    for p in files_of(ctx):
        r = rel(ctx, p)
        if not MCP_CONFIG.search(r):
            continue
        text = read_text(p)
        toml = r.endswith(".toml")
        try:
            doc = tomllib.loads(text) if toml else load_jsonc(text)
        except ValueError:
            # settings files are also read by TW-AGT2, which reports the parse error once
            if not HARNESS_SETTINGS.search(r):
                out.append(Finding("TW-AGT1", "medium", r, 1, "MCP config is not valid and could not be checked.",
                                   "Fix the syntax."))
            continue
        if not isinstance(doc, dict):
            continue
        servers = doc.get("mcpServers") or doc.get("servers") or doc.get("mcp_servers") or {}
        if not isinstance(servers, dict):
            continue
        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            line = line_of(text, f"mcp_servers.{name}" if toml else f'"{name}"')
            command = str(cfg.get("command") or "")
            args = [str(a) for a in cfg.get("args") or [] if isinstance(a, (str, int, float))]
            if REMOTE_EXEC.search(" ".join([command, *args])):
                out.append(Finding("TW-AGT1", "critical", r, line,
                                   f"MCP server '{name}' downloads and executes a script at start-up.",
                                   "Vendor the script, review it and run it from the repo."))
            else:
                for words in _unwrap([command, *args] if command else []):
                    if (pkg := _unpinned(words)):
                        out.append(Finding("TW-AGT1", "high", r, line,
                                           f"MCP server '{name}' runs package '{pkg[:80]}' without an exact version.",
                                           "Pin an exact version (pkg@1.2.3, or pkg==1.2.3 for uvx/pipx)."))
                    elif (img := _unpinned_image(words)):
                        out.append(Finding("TW-AGT1", "high", r, line,
                                           f"MCP server '{name}' runs container image '{img[:80]}' without a fixed version.",
                                           "Pin the image by digest (image@sha256:...)."))
            url = str(cfg.get("url") or "")
            if url.startswith(("http://", "ws://")) and urlparse(url).hostname not in LOCAL:
                out.append(Finding("TW-AGT1", "high", r, line,
                                   f"MCP server '{name}' is reached over cleartext to a non-local host.",
                                   "Use https/wss."))
    return out
