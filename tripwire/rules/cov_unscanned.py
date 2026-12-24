"""TW-COV1: content the guard could not inspect. "Not read" must never be reported as "clean"."""
from __future__ import annotations

import ast
import os
import stat
import warnings

import yaml

from ..model import Context, Finding
from ..util.gha import is_action_path, is_workflow_path
from ..util.llmscan import LLM_IMPORT, LLM_URL_RE, TEST_PATH
from ..util.safeio import MAX_BYTES, is_safe_file, read_text
from ..util.webscan import CODE as WEB_CODE

RULE = {
    "id": "TW-COV1",
    "title": "File the guard could not inspect (too large or unparsable)",
    "severity": "high",
    "class": "supply-chain-and-release",
    "why": "Padding a file past the size cap, or adding one syntax error, silently removed it from every rule.",
    "seen_in": ["saaf-tripwire v0.1.0 (review V2-02, V2-03)"],
}
PY_LIMIT = 2_000_000   # must match util.llmscan.py_files
WEB_LIMIT = 1_500_000  # must match util.webscan.files


def _is_text(path) -> bool:
    try:
        with open(path, "rb") as fh:
            return b"\0" not in fh.read(8192)
    except OSError:
        return True      # unreadable: report it rather than assume it is binary


def check(ctx: Context) -> list[Finding]:
    from ..engine import listed_paths  # lazy: engine imports the rules package
    out: list[Finding] = []
    for p in listed_paths(ctx.root):
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue          # symlinks and submodules are refused by design (safeio)
        rel = p.relative_to(ctx.root).as_posix()
        if st.st_size > MAX_BYTES:
            if _is_text(p):
                out.append(Finding("TW-COV1", "high", rel, 0,
                                   f"Text file is larger than the {MAX_BYTES // 1_000_000} MB cap and was not scanned by any rule.",
                                   "Split or remove the file, or ignore it in .tripwireignore after reviewing it."))
            continue
        if not is_safe_file(p, ctx.root):
            continue
        reported = False
        if p.suffix == ".py" and not TEST_PATH.search(rel):
            src = read_text(p)
            problem = ""
            if not src and st.st_size:
                problem = "could not be read"
            elif len(src) > PY_LIMIT:
                problem = "is too large to parse"
            else:
                try:
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore")
                        ast.parse(src)
                except (SyntaxError, ValueError, RecursionError, MemoryError):
                    problem = "does not parse"
            if problem:
                llm = bool(LLM_IMPORT.search(src) or LLM_URL_RE.search(src))
                out.append(Finding("TW-COV1", "high" if llm else "medium", rel, 0,
                                   f"Python file {problem}, so the AST rules skipped it.",
                                   "Fix the syntax, permissions or size (or run the guard with a matching Python version)."))
                reported = True
        elif is_workflow_path(rel) or is_action_path(rel):
            text = read_text(p)
            if not text and st.st_size:
                out.append(Finding("TW-COV1", "medium", rel, 0,
                                   "Workflow/action YAML could not be read, so the CI rules skipped it.",
                                   "Fix the file permissions."))
                reported = True
            else:
                try:
                    yaml.compose(text, Loader=yaml.SafeLoader)
                except (yaml.YAMLError, RecursionError):
                    out.append(Finding("TW-COV1", "medium", rel, 0,
                                       "Workflow/action YAML does not parse, so the CI rules could only partly check it.",
                                       "Fix the YAML."))
                    reported = True
        if not reported and not TEST_PATH.search(rel) and p.suffix.lower() in WEB_CODE and st.st_size > WEB_LIMIT:
            out.append(Finding("TW-COV1", "medium", rel, 0,
                               f"Code/HTML file is larger than the {WEB_LIMIT // 1000} KB cap; web and output rules skipped it.",
                               "Split or remove the file, or ignore it in .tripwireignore after reviewing it."))
    return out
