"""TW-AGT1: committed MCP server configuration that runs unpinned or remote-controlled code."""
from __future__ import annotations

import re
import shlex
import sys
import tomllib
from pathlib import Path
from urllib.parse import urlparse

import yaml

from ..model import Context, Finding
from ..util.agentfiles import HARNESS_SETTINGS, MCP_CONFIG, REMOTE_EXEC, line_of, load_jsonc
from ..util.gha import files_of, rel
from ..util.safeio import is_safe_file, read_text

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
PYTHON_RE = re.compile(r"^(?:python(?:\d+(?:\.\d+)?)?|py)$")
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
COMPOSE_FILES = ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml")
COMPOSE_GLOBAL_VALUE = {"-f", "--file", "-p", "--project-name", "--project-directory", "--env-file",
                        "--profile", "--ansi", "--progress"}
COMPOSE_RUN_VALUE = {"-e", "--env", "-v", "--volume", "-p", "--publish", "-w", "--workdir", "-u", "--user",
                     "--name", "--entrypoint", "-l", "--label", "--cap-add", "--cap-drop", "--device",
                     "--env-from-file", "--pull", "--pid", "--ipc", "--network", "--platform", "--memory",
                     "--cpus", "--user", "--workdir"}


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


def _shell_parts(script: str) -> list[list[str]]:
    """Split a package.json script into simple commands on shell operators."""
    try:
        lex = shlex.shlex(script, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:
        return []
    parts: list[list[str]] = []
    current: list[str] = []
    for t in tokens:
        if t and set(t) <= set(";&|()"):
            if current:
                parts.append(current)
                current = []
        else:
            current.append(t)
    if current:
        parts.append(current)
    return parts


def _image_unpinned(image: str) -> str | None:
    """Return the image name if it has no digest and no fixed version tag, else None."""
    image = image.strip().strip("\"'")
    if not image or "$" in image:
        return None
    if "@sha256:" in image:
        return None
    last = image.rsplit("/", 1)[-1]
    tag = last.partition(":")[2]
    return None if tag and tag != "latest" else image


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
            return _image_unpinned(w)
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


def _within(root: Path, path: Path) -> bool:
    try:
        base = Path(root).resolve()
        target = Path(path).resolve()
    except OSError:
        return False
    return target == base or base in target.parents


def _package_scripts(root: Path, prefix: str | None) -> dict:
    base = Path(root)
    if prefix:
        candidate = base / prefix
        if not _within(base, candidate):
            return {}
        base = candidate
    path = base / "package.json"
    if not is_safe_file(path, base):
        return {}
    try:
        doc = load_jsonc(read_text(path))
    except ValueError:
        return {}
    scripts = doc.get("scripts") if isinstance(doc, dict) else None
    return scripts if isinstance(scripts, dict) else {}


def _script_command(words: list[str], root: Path) -> str | None:
    """Resolve `npm|pnpm|yarn|bun run <name>` through the repo's package.json scripts."""
    if not words:
        return None
    runner = _base(words[0])
    if runner not in {"npm", "pnpm", "yarn", "bun"}:
        return None
    rest = words[1:]
    prefix = None
    i = 0
    while i < len(rest) and rest[i].startswith("-"):
        a = rest[i]
        if a in {"--prefix", "-C", "--cwd", "--dir"} and i + 1 < len(rest):
            prefix = rest[i + 1]
            i += 2
            continue
        if a.startswith(("--prefix=", "--cwd=", "--dir=")):
            prefix = a.split("=", 1)[1]
            i += 1
            continue
        if a in {"--workspace", "-w", "--filter"} and i + 1 < len(rest):
            i += 2
            continue
        i += 1
    rest = rest[i:]
    name = None
    if runner == "npm":
        if rest[:1] in (["run"], ["run-script"]) and len(rest) >= 2 and not rest[1].startswith("-"):
            name = rest[1]
        elif rest[:1] == ["start"]:
            name = "start"
    elif runner in {"pnpm", "yarn", "bun"}:
        if rest[:1] == ["run"] and len(rest) >= 2 and not rest[1].startswith("-"):
            name = rest[1]
        elif runner == "pnpm" and rest[:1] == ["run-script"] and len(rest) >= 2:
            name = rest[1]
        elif runner in {"yarn", "bun"} and rest and not rest[0].startswith("-") \
                and rest[0] not in {"install", "add", "dlx", "exec", "x", "init", "create", "test",
                                    "upgrade", "remove", "why", "info", "link", "unlink", "pack", "publish"}:
            name = rest[0]
    if not name:
        return None
    script = _package_scripts(root, prefix).get(name)
    return script if isinstance(script, str) and script.strip() else None


def _python_module(words: list[str], root: Path) -> str | None:
    """A `python -m module` launch whose module is neither local nor in the standard library."""
    if not words or not PYTHON_RE.match(_base(words[0])):
        return None
    rest = words[1:]
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "-m":
            if i + 1 >= len(rest):
                return None
            module = rest[i + 1]
            if not re.fullmatch(r"[A-Za-z_][\w.]*", module):
                return None
            top = module.split(".", 1)[0]
            if top in getattr(sys, "stdlib_module_names", ()) or top in {"pip", "setuptools", "wheel"}:
                return None
            for base in (Path(root), Path(root) / "src"):
                if (base / f"{top}.py").is_file() or (base / top / "__init__.py").is_file():
                    return None
            return module
        if a in {"-c", "-"}:
            return None
        if a in {"-X", "-W"}:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return None
    return None


def _compose_run_service(words: list[str]) -> tuple[str, str | None] | None:
    """Return (service, compose-file argument) for `docker compose run ...`, else None."""
    if not words:
        return None
    base = _base(words[0])
    if base in {"docker", "podman"}:
        if len(words) < 2 or words[1] != "compose":
            return None
        rest = words[2:]
    elif base == "docker-compose":
        rest = words[1:]
    else:
        return None
    file_arg = None
    i = 0
    run: list[str] | None = None
    while i < len(rest):
        a = rest[i]
        if a == "run":
            run = rest[i + 1:]
            break
        if a in {"-f", "--file"} and i + 1 < len(rest):
            file_arg = rest[i + 1]
            i += 2
            continue
        if a.startswith("--file="):
            file_arg = a.split("=", 1)[1]
            i += 1
            continue
        if a in COMPOSE_GLOBAL_VALUE and i + 1 < len(rest):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return None
    if run is None:
        return None
    i = 0
    while i < len(run):
        a = run[i]
        if a in COMPOSE_RUN_VALUE and i + 1 < len(run):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a, file_arg
    return None


def _compose_file(root: Path, file_arg: str | None) -> Path | None:
    base = Path(root)
    if file_arg:
        if Path(file_arg).is_absolute():
            return None
        candidate = base / file_arg
        if not _within(base, candidate):
            return None
        return candidate if is_safe_file(candidate, base) else None
    for name in COMPOSE_FILES:
        candidate = base / name
        if is_safe_file(candidate, base):
            return candidate
    return None


def _compose_service_image(words: list[str], root: Path) -> str | None:
    got = _compose_run_service(words)
    if not got:
        return None
    service, file_arg = got
    path = _compose_file(root, file_arg)
    if path is None:
        return None
    try:
        doc = yaml.safe_load(read_text(path))
    except (yaml.YAMLError, ValueError, TypeError):
        return None
    services = doc.get("services") if isinstance(doc, dict) else None
    svc = services.get(service) if isinstance(services, dict) else None
    image = svc.get("image") if isinstance(svc, dict) else None
    return _image_unpinned(image) if isinstance(image, str) else None


def _launch_hits(words: list[str], ctx: Context, name: str, depth: int,
                 seen_scripts: frozenset[str]) -> list[tuple[str, str, str]]:
    hits: list[tuple[str, str, str]] = []
    if not words:
        return hits
    text = " ".join(words)
    if REMOTE_EXEC.search(text):
        hits.append(("critical", f"MCP server '{name}' downloads and executes a script at start-up.",
                     "Vendor the script, review it and run it from the repo."))
        return hits
    if (pkg := _unpinned(words)):
        hits.append(("high", f"MCP server '{name}' runs package '{pkg[:80]}' without an exact version.",
                     "Pin an exact version (pkg@1.2.3, or pkg==1.2.3 for uvx/pipx)."))
    if (img := _unpinned_image(words)):
        hits.append(("high", f"MCP server '{name}' runs container image '{img[:80]}' without a fixed version.",
                     "Pin the image by digest (image@sha256:...)."))
    if (module := _python_module(words, ctx.root)):
        hits.append(("high", f"MCP server '{name}' runs Python module '{module[:80]}' that is not in this "
                             "repository, without a pinned version.",
                     "Vendor the module or pin its package version in the repository."))
    if (img := _compose_service_image(words, ctx.root)):
        hits.append(("high", f"MCP server '{name}' runs container image '{img[:80]}' without a fixed version.",
                     "Pin the image by digest (image@sha256:...)."))
    if depth < 4:
        script = _script_command(words, ctx.root)
        if script and script not in seen_scripts:
            if REMOTE_EXEC.search(script):
                hits.append(("critical", f"MCP server '{name}' downloads and executes a script at start-up.",
                             "Vendor the script, review it and run it from the repo."))
            else:
                for part in _shell_parts(script):
                    for sub in _unwrap(part):
                        hits.extend(_launch_hits(sub, ctx, name, depth + 1, seen_scripts | {script}))
    return hits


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
            words = [command, *args] if command else []
            if REMOTE_EXEC.search(" ".join(words)):
                out.append(Finding("TW-AGT1", "critical", r, line,
                                   f"MCP server '{name}' downloads and executes a script at start-up.",
                                   "Vendor the script, review it and run it from the repo."))
            else:
                seen: set[tuple[str, str, str]] = set()
                for sub in _unwrap(words):
                    for hit in _launch_hits(sub, ctx, name, 0, frozenset()):
                        seen.add(hit)
                for severity, message, fix in sorted(seen):
                    out.append(Finding("TW-AGT1", severity, r, line, message, fix))
            url = str(cfg.get("url") or "")
            if url.startswith(("http://", "ws://")) and urlparse(url).hostname not in LOCAL:
                out.append(Finding("TW-AGT1", "high", r, line,
                                   f"MCP server '{name}' is reached over cleartext to a non-local host.",
                                   "Use https/wss."))
    return out
