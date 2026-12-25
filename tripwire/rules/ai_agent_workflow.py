"""TW-AI1: an AI agent in CI that outsiders can steer.

TW-CI2 catches ``${{ github.event.* }}`` expanded into ``run:`` (shell injection). An agent step is a second
interpreter: the same text placed in ``with: prompt:`` or handed over through ``env:`` is *instructions* to a
model that may hold tools and a write token. Quoting does not help, so this needs its own rule.
"""
from __future__ import annotations

import re

from ..model import Context, Finding
from ..util.gha import load_workflows
from .ci_workflow_injection import SAFE_NAME, TAINT, UNTRUSTED_TRIGGERS

RULE = {
    "id": "TW-AI1",
    "title": "AI agent in CI can be steered by outsiders",
    "severity": "high",
    "precision": "medium",   # heuristic, and not yet backed by the SAAF register
    "class": "ai-and-llm",
    "why": "An issue, comment or PR body becomes instructions to an agent that holds tools, secrets or a write token.",
    "seen_in": ["v0.5.0 review probe (not part of the SAAF audit register)"],
}

AGENT_USES = re.compile(r"^(anthropics/claude-code(-base)?-action|google-github-actions/run-gemini-cli|"
                        r"google-gemini/|openai/codex-action|actions/ai-inference)", re.I)
# A CLI name at a command position, so `pip install aider-chat` or `echo claude` stay quiet.
AGENT_CLI = re.compile(r"(?:^|[;&|(]\s*|\$\(\s*|\bnpx\s+(?:--?\S+\s+)*)\s*"
                       r"(?:claude\s+(?:-|\")|codex\s+exec\b|gemini\s+(?:-|\")|aider\s+-|opencode\s+run\b|"
                       r"@anthropic-ai/claude-code\b|@openai/codex\b|@google/gemini-cli\b)", re.I)
BYPASS = re.compile(r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo\b|"
                    r"--yes-always\b|bypassPermissions|danger-full-access|--approval-mode[= ]+yolo|"
                    r"allowed_non_write_users:\s*[\"']?\*", re.I)
TRUSTED_ONLY = re.compile(r"author_association[^\n]*\b(OWNER|MEMBER|COLLABORATOR)\b")
_LEVELS = ("critical", "high", "medium")


def _tainted(text: str) -> bool:
    return any(not SAFE_NAME.search(m.group(1)) for m in TAINT.finditer(text))


def _env_ref(name: str):
    """A reference to env var `name`: $NAME, ${NAME}, env.NAME, env['NAME'] or $env:NAME."""
    return re.compile(r"\$\{?%s\b|env\.%s\b|env\[[\"']?%s[\"']?\]|\$env:%s\b"
                      % ((re.escape(name),) * 4))


def _tainted_env(env: dict) -> set[str]:
    """Env keys whose value carries outsider text, directly or through another env key."""
    tainted = {k for k, v in env.items() if _tainted(str(v))}
    changed = True
    while changed:
        changed = False
        for k, v in env.items():
            if k not in tainted and any(_env_ref(t).search(str(v)) for t in tainted):
                tainted.add(k)
                changed = True
    return tainted


def check(ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    for wf in load_workflows(ctx):
        trig = wf.triggers
        exposed = bool(trig & UNTRUSTED_TRIGGERS)
        for st in wf.steps():
            uses = str(st.data.get("uses", ""))
            run = "\n".join(t for _, t in st.run_lines() if not t.lstrip().startswith("#"))
            if not (AGENT_USES.match(uses) or AGENT_CLI.search(run.replace("\\\n", " ")) or
                    any(AGENT_CLI.search(x) for x in run.splitlines())):
                continue
            with_ = st.data.get("with") if isinstance(st.data.get("with"), dict) else {}
            blob = "\n".join([run] + [f"{k}: {v}" for k, v in with_.items()])
            carriers = _tainted_env(st.env)
            tainted = _tainted(blob) or any(_env_ref(k).search(blob) for k in carriers)
            bypass = BYPASS.search(blob)
            if tainted and bypass:
                level = 0
            elif (tainted or bypass) and exposed:
                level = 1
            elif tainted:
                level = 2
            else:
                continue
            guards = " ".join(str(d.get("if", "")) for d in (st.job_data or {}, st.data))
            if TRUSTED_ONLY.search(guards) and "!=" not in guards and "||" not in guards:
                level = min(level + 1, 2)
            what = " and ".join(w for w, on in (("outsider-written text reaches its prompt", tainted),
                                                ("its permission checks are switched off", bool(bypass))) if on)
            out.append(Finding(
                RULE["id"], _LEVELS[level], wf.rel, st.line,
                f"AI agent step in job '{st.job}': {what}.",
                "Run the agent with read-only tools and permissions, never skip permission checks, gate the job on "
                "author_association, and give the model outsider text only as fenced data.",
                (bypass.group(0) if bypass else uses or "agent CLI")[:80]))
    return out
