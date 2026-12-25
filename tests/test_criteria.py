"""Criteria runner: per-agent pass/fail, safe by default."""
import json
import os
import socket
import sys
from pathlib import Path

import pytest
import yaml

from tripwire import cli, criteria, report, sandbox

VULN = '''from flask import Flask
app = Flask(__name__)
@app.route("/")
def index():
    return "x"
app.run(host="0.0.0.0", port=5000)
'''


def _manifest(root: Path, items, **top):
    (root / ".tripwire").mkdir(parents=True, exist_ok=True)
    data = {"version": 1, **top,
            "criteria": [{"id": i["id"], "check": {i["kind"]: i["value"]}} for i in items]}
    (root / ".tripwire/criteria.yml").write_text(yaml.safe_dump(data, sort_keys=False))


def _repo(tmp_path: Path, code: str = "print(1)\n") -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "app.py").write_text(code)
    return tmp_path


def test_rule_check_passes_then_fails(tmp_path):
    safe = _repo(tmp_path / "safe")
    _manifest(safe, [{"id": "net", "kind": "rule", "value": "TW-NET1"}])
    v, code = criteria.run(safe, history=False)
    assert code == 0 and v["verdict"] == "pass"

    bad = _repo(tmp_path / "bad", VULN)
    _manifest(bad, [{"id": "net", "kind": "rule", "value": "TW-NET1"}])
    v, code = criteria.run(bad, history=False)
    assert code == 1 and v["verdict"] == "fail"
    assert v["criteria"][0]["status"] == "fail" and "finding" in v["criteria"][0]["detail"]


def test_rule_check_honours_the_baseline(tmp_path):
    root = _repo(tmp_path, VULN)
    _manifest(root, [{"id": "net", "kind": "rule", "value": "TW-NET1"}])
    found, meta, _ = cli.scan(root, history=False, only={"TW-NET1"})
    assert found and not meta["errors"]
    (root / "baseline.json").write_text(json.dumps(
        {"accepted": [{"fingerprint": report.fingerprint(found[0])}]}))
    v, code = criteria.run(root, history=False, baseline="baseline.json")
    assert code == 0 and v["verdict"] == "pass"


def test_exec_checks_are_refused_without_opt_in(tmp_path):
    root = _repo(tmp_path)
    _manifest(root, [{"id": "cmd", "kind": "command", "value": f'"{sys.executable}" -c "print(1)"'}])
    v, code = criteria.run(root, history=False)
    assert code == 2 and v["verdict"] == "error"
    assert "execution disabled" in v["criteria"][0]["detail"]

    v, code = criteria.run(root, history=False, allow_exec=True)
    assert code == 0 and v["verdict"] == "pass"


def test_command_failure_and_test_check(tmp_path):
    root = _repo(tmp_path)
    _manifest(root, [{"id": "cmd", "kind": "command", "value": f'"{sys.executable}" -c "raise SystemExit(3)"'}])
    v, code = criteria.run(root, history=False, allow_exec=True)
    assert code == 1 and v["criteria"][0]["status"] == "fail"

    (root / "tests").mkdir()
    (root / "tests/test_ok.py").write_text("def test_ok():\n    assert True\n")
    _manifest(root, [{"id": "unit", "kind": "test", "value": "tests/test_ok.py"}])
    v, code = criteria.run(root, history=False, allow_exec=True)
    assert code == 0 and v["criteria"][0]["status"] == "pass"


@pytest.mark.parametrize("payload", [
    "criteria: []\n",
    "version: 9\ncriteria:\n  - {id: a, check: {rule: TW-NET1}}\n",
    "criteria:\n  - {id: a, check: {rule: TW-NET1}}\n  - {id: a, check: {rule: TW-NET1}}\n",
    "criteria:\n  - {id: a, check: {nope: x}}\n",
    "criteria:\n  - {id: 'bad id', check: {rule: TW-NET1}}\n",
])
def test_invalid_manifests_fail_closed(tmp_path, payload):
    root = _repo(tmp_path)
    (root / ".tripwire").mkdir()
    (root / ".tripwire/criteria.yml").write_text(payload)
    with pytest.raises(criteria.CriteriaError):
        criteria.run(root, history=False)


def test_test_check_accepts_a_configured_interpreter(tmp_path):
    root = _repo(tmp_path)
    _manifest(root, [{"id": "unit", "kind": "test", "value": "tests/does_not_exist.py"}])
    fake = tmp_path / "fake-python"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    v, code = criteria.run(root, history=False, allow_exec=True, python=str(fake))
    assert code == 0 and v["criteria"][0]["status"] == "pass"


def test_invalid_manifest_writes_error_verdict(tmp_path, capsys):
    root = _repo(tmp_path)
    (root / ".tripwire").mkdir()
    (root / ".tripwire/criteria.yml").write_text("criteria: []\n")
    out = tmp_path / "verdict.json"
    code = cli.main(["criteria", str(root), "--file", ".tripwire/criteria.yml",
                     "--format", "json", "--output", str(out), "--no-history"])
    assert code == 2
    v = json.loads(out.read_text())
    assert v["verdict"] == "error" and v["criteria"] == []
    assert v["summary"] == {"total": 0, "pass": 0, "fail": 0, "error": 1}
    assert "non-empty list" in v["error"]
    assert "criteria: `criteria:` must be a non-empty list" in capsys.readouterr().err


def test_command_runs_as_a_different_user_in_a_sandbox(tmp_path):
    root = _repo(tmp_path)
    _manifest(root, [{"id": "uid", "kind": "command",
                      "value": f'"{sys.executable}" -c "import os; print(os.geteuid())"'}])
    v, code = criteria.run(root, history=False, allow_exec=True)
    assert code == 0 and v["criteria"][0]["status"] == "pass"
    assert v["criteria"][0]["detail"] != str(os.geteuid())


def test_sandbox_hides_host_files_and_discards_repo_writes(tmp_path):
    secret = tmp_path / "outside-secret.txt"
    secret.write_text("host-visible")
    root = _repo(tmp_path / "repo")
    _manifest(root, [
        {"id": "write", "kind": "command",
         "value": f'"{sys.executable}" -c "from pathlib import Path; Path(\'made.txt\').write_text(\'x\')"'},
        {"id": "leak", "kind": "command",
         "value": f'"{sys.executable}" -c "open({str(secret)!r}).read()"'},
    ])
    v, code = criteria.run(root, history=False, allow_exec=True)
    assert code == 1
    assert [r["status"] for r in v["criteria"]] == ["pass", "fail"]
    assert not (root / "made.txt").exists()
    assert not (root / "outside-secret.txt").exists()


def test_sandbox_runtime_is_read_only(tmp_path):
    root = _repo(tmp_path)
    _manifest(root, [{"id": "ro", "kind": "command",
                      "value": f'"{sys.executable}" -c "open(\'/usr/tw-write-test\', \'w\').write(\'x\')"'}])
    v, code = criteria.run(root, history=False, allow_exec=True)
    assert code == 1 and v["criteria"][0]["status"] == "fail"


def test_sandbox_has_no_network_access(tmp_path):
    root = _repo(tmp_path)
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        port = server.getsockname()[1]
        code_text = (
            "import socket, sys; "
            f"socket.create_connection(('127.0.0.1', {port}), timeout=1); "
            "sys.exit(0)"
        )
        _manifest(root, [{"id": "net", "kind": "command",
                          "value": f'"{sys.executable}" -c "{code_text}"'}])
        v, code = criteria.run(root, history=False, allow_exec=True)
    assert code == 1 and v["criteria"][0]["status"] == "fail"


def test_sandbox_unavailable_fails_closed_without_running_the_check(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    _manifest(root, [{"id": "write", "kind": "command",
                      "value": f'"{sys.executable}" -c "open(\'pwned.txt\', \'w\').write(\'x\')"'}])
    monkeypatch.setattr(sandbox, "_unshare", lambda: None)
    v, code = criteria.run(root, history=False, allow_exec=True)
    assert code == 2 and v["verdict"] == "error"
    assert "sandbox" in v["criteria"][0]["detail"]
    assert not (root / "pwned.txt").exists()


def test_sandbox_start_failure_fails_closed(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    _manifest(root, [{"id": "write", "kind": "command",
                      "value": f'"{sys.executable}" -c "open(\'pwned.txt\', \'w\').write(\'x\')"'}])
    monkeypatch.setattr(sandbox, "_unshare", lambda: "/bin/false")
    v, code = criteria.run(root, history=False, allow_exec=True)
    assert code == 2 and v["criteria"][0]["status"] == "error"
    assert "sandbox failed to start" in v["criteria"][0]["detail"]
    assert not (root / "pwned.txt").exists()


def test_sandbox_timeout_kills_the_check(tmp_path):
    import time
    import uuid
    root = _repo(tmp_path)
    marker = f"tw-timeout-{uuid.uuid4().hex}"
    proc, err = sandbox.run([sys.executable, "-c", "import time; time.sleep(30)", marker], root,
                            env=criteria._child_env(), timeout=1)
    assert proc is None and "timed out after 1s" in err

    def still_running() -> bool:
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                cmdline = (entry / "cmdline").read_bytes()
            except OSError:
                continue
            if marker.encode() in cmdline:
                return True
        return False

    time.sleep(0.2)
    assert not still_running()


def test_sandbox_has_a_private_ipc_namespace(tmp_path):
    root = _repo(tmp_path)
    proc, err = sandbox.run(
        [sys.executable, "-c", "import os; print(os.readlink('/proc/self/ns/ipc'))"],
        root, env=criteria._child_env(), timeout=20)
    assert err is None and proc.returncode == 0
    assert proc.stdout.strip() != os.readlink("/proc/self/ns/ipc")


def test_sandbox_sets_no_new_privs(tmp_path):
    root = _repo(tmp_path)
    code = "print(next(l.split()[1] for l in open('/proc/self/status') if l.startswith('NoNewPrivs:')))"
    proc, err = sandbox.run([sys.executable, "-c", code], root,
                            env=criteria._child_env(), timeout=20)
    assert err is None and proc.returncode == 0
    assert proc.stdout.strip() == "1"


def test_sandbox_runtime_mount_is_nosuid_and_nodev(tmp_path):
    root = _repo(tmp_path)
    code = "print(next(l.split()[3] for l in open('/proc/mounts') if l.split()[1] == '/usr'))"
    proc, err = sandbox.run([sys.executable, "-c", code], root,
                            env=criteria._child_env(), timeout=20)
    assert err is None and proc.returncode == 0
    flags = set(proc.stdout.strip().split(","))
    assert {"ro", "nosuid", "nodev"} <= flags


def test_sandbox_strips_setuid_bits_from_the_repo_copy(tmp_path):
    root = _repo(tmp_path)
    suid = root / "suid-file"
    suid.write_text("#!/bin/sh\n")
    suid.chmod(0o4755)
    code = "import os; print(int(bool(os.stat('suid-file').st_mode & 0o4000)))"
    _manifest(root, [{"id": "suid", "kind": "command",
                      "value": f'"{sys.executable}" -c "{code}"'}])
    v, code_rc = criteria.run(root, history=False, allow_exec=True)
    assert code_rc == 0 and v["criteria"][0]["detail"] == "0"


def test_timeout_wrapper_reports_timeout():
    timeout_tool = sandbox._find_tool("timeout")
    assert timeout_tool
    out, err, rc, timed_out = sandbox._execute(
        [timeout_tool, "-s", "KILL", "1s", sys.executable, "-c", "import time; time.sleep(30)"],
        1, wrapper_timeout=True)
    assert timed_out is True and rc in (124, 137, -9)


def test_timeout_wrapper_does_not_misread_an_immediate_exit():
    timeout_tool = sandbox._find_tool("timeout")
    assert timeout_tool
    out, err, rc, timed_out = sandbox._execute(
        [timeout_tool, "5s", sys.executable, "-c", "raise SystemExit(124)"],
        5, wrapper_timeout=True)
    assert timed_out is False and rc == 124


def test_status_file_refuses_a_symlink(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep")
    link = tmp_path / "status"
    link.symlink_to(victim)
    with pytest.raises(FileExistsError):
        sandbox._create_status(link)
    assert victim.read_text() == "keep"


def test_command_detail_is_secret_masked(tmp_path):
    root = _repo(tmp_path)
    secret = "gsk_" + "Ab3" * 12
    _manifest(root, [{"id": "leak", "kind": "command",
                      "value": f'"{sys.executable}" -c "print({secret!r}); raise SystemExit(3)"'}])
    v, code = criteria.run(root, history=False, allow_exec=True)
    assert code == 1
    detail = v["criteria"][0]["detail"]
    assert secret not in detail and "gsk_********" in detail


def test_manifest_cannot_escape_the_root(tmp_path):
    root = _repo(tmp_path / "repo")
    (tmp_path / "outside.yml").write_text("criteria:\n  - {id: a, check: {rule: TW-NET1}}\n")
    with pytest.raises(criteria.CriteriaError):
        criteria.run(root, file="../outside.yml", history=False)


def test_cli_json_verdict_and_exit_codes(tmp_path, capsys):
    root = _repo(tmp_path, VULN)
    _manifest(root, [{"id": "net", "kind": "rule", "value": "TW-NET1"}], agent="demo")
    out = tmp_path / "verdict.json"
    code = cli.main(["criteria", str(root), "--file", ".tripwire/criteria.yml",
                     "--format", "json", "--output", str(out), "--no-history"])
    assert code == 1
    v = json.loads(out.read_text())
    assert v["agent"] == "demo" and v["verdict"] == "fail"
    assert v["summary"] == {"total": 1, "pass": 0, "fail": 1, "error": 0}
    assert set(v["criteria"][0]) >= {"id", "check", "status", "detail"}

    code = cli.main(["criteria", str(root), "--file", "missing.yml", "--no-history"])
    assert code == 2
    assert "criteria file not found" in capsys.readouterr().err
