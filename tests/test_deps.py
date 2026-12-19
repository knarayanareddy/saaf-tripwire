"""Offline tests for tripwire.deps using a stub pip-audit on PATH."""
import sys
from tripwire import deps


def _stub(tmp_path, rc, stdout, stderr):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    script = bindir / "stub.py"
    script.write_text(
        "import sys\n"
        f"sys.stdout.write({stdout!r})\n"
        f"sys.stderr.write({stderr!r})\n"
        f"sys.exit({rc})\n"
    )
    exe = bindir / "pip-audit"
    exe.write_text(f"#!/bin/sh\nexec {sys.executable} -P {script} \"$@\"\n")
    exe.chmod(0o755)
    return bindir


def test_known_vulnerabilities_on_stderr_fail(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.31.0\n")
    bindir = _stub(
        tmp_path, 1,
        "Name Version ID Fix Versions\nrequests 2.31.0 PYSEC-0000 2.32.0\n",
        "WARNING: informational\nFound 6 known vulnerabilities in 1 package\n",
    )
    monkeypatch.setenv("PATH", f"{bindir}:{tmp_path / 'nobin'}")
    assert deps.main([str(repo)]) == 1


def test_unpinned_error_is_only_a_warning(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests>=2\n")
    bindir = _stub(tmp_path, 1, "", "ERROR: Could not find a version that satisfies the requirement\n")
    monkeypatch.setenv("PATH", f"{bindir}:{tmp_path / 'nobin'}")
    assert deps.main([str(repo)]) == 0


def test_clean_audit_passes(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.32.4\n")
    bindir = _stub(tmp_path, 0, "No known vulnerabilities found\n", "")
    monkeypatch.setenv("PATH", f"{bindir}:{tmp_path / 'nobin'}")
    assert deps.main([str(repo)]) == 0
