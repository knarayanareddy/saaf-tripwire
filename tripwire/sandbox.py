"""Sandboxed execution for criteria ``test:`` and ``command:`` checks.

A check must not run as the same user as the guard, and must not see the guard's
writable files, home directory, processes, shared memory, or network. On Linux this
module builds a small root filesystem and starts the check inside new user, mount,
PID, IPC and network namespaces, then ``chroot``s into that root:

* The guard is unprivileged: the child is uid 0 inside its own user namespace.  The
  host maps that uid back to the guard's uid, so the kernel does not grant the child
  rights over host files.  Only the copied repository (``/work``) and read-only
  runtime directories (``/usr``, ``/etc``, the Python prefix and PATH directories)
  are visible.
* The guard is root: the child is dropped to uid/gid 65534 (``nobody``) after the
  chroot and the copied repository is owned by that uid.

Writes to ``/work`` stay in the temporary copy and are discarded. The network
namespace has no external interfaces; the PID namespace hides host processes; the
IPC namespace has separate SysV/POSIX IPC objects. If the platform cannot provide
these namespaces, execution fails closed with an error; there is no fallback that
runs the check as the guard.
"""
from __future__ import annotations

import ctypes
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

WORK = "/work"
_CONFIG = ".tripwire-sandbox.json"
_RUNTIME = ("/usr", "/etc")
_DEVICES = ("null", "zero", "full", "random", "urandom", "tty")
_NOBODY = 65534


class SandboxError(Exception):
    """The sandbox could not be created; criteria returns a guard error (exit 2)."""


def _find_tool(name: str) -> str | None:
    """Prefer system paths over PATH; these tools may be run as root through sudo."""
    for directory in ("/usr/bin", "/bin", "/usr/sbin", "/sbin"):
        candidate = Path(directory) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(name)


def _trusted_root_tool(path: str | None) -> bool:
    if not path or not os.path.isabs(path):
        return False
    try:
        st = os.stat(path)
        parent = os.stat(Path(path).parent)
    except OSError:
        return False
    trusted_parent = parent.st_uid == 0 and not (parent.st_mode & (stat.S_IWGRP | stat.S_IWOTH))
    return (trusted_parent and stat.S_ISREG(st.st_mode) and st.st_uid == 0
            and bool(st.st_mode & 0o111)
            and not (st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)))


def _unshare() -> str | None:
    return _find_tool("unshare")


def _inside(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _copy_tree(src: Path, dst: Path) -> None:
    """Copy regular files and symlinks; skip sockets, FIFOs and device nodes."""
    dst.mkdir(parents=True, exist_ok=True)
    for dirpath, dirnames, filenames in os.walk(src, topdown=True, followlinks=False):
        here = Path(dirpath)
        out = dst / here.relative_to(src)
        out.mkdir(parents=True, exist_ok=True)
        for name in list(dirnames):
            p = here / name
            if p.is_symlink():
                os.symlink(os.readlink(p), out / name)
                dirnames.remove(name)
        for name in filenames:
            p = here / name
            target = out / name
            try:
                if p.is_symlink():
                    os.symlink(os.readlink(p), target)
                elif p.is_file():
                    shutil.copy2(p, target)
                    mode = stat.S_IMODE(os.lstat(target).st_mode) & ~0o6000
                    os.chmod(target, mode)
            except OSError as exc:
                raise SandboxError(f"cannot copy the scanned tree into the sandbox: {exc}") from exc


def _canonical_bind(path: Path) -> Path:
    for alias, real in (("/bin", "/usr/bin"), ("/sbin", "/usr/sbin"),
                        ("/lib", "/usr/lib"), ("/lib64", "/usr/lib64")):
        a = Path(alias)
        if path == a or a in path.parents:
            return Path(real) / path.relative_to(a)
    return path


def _is_python_prefix(prefix: Path) -> bool:
    if prefix == Path("/"):
        return False
    if (prefix / "pyvenv.cfg").exists():
        return True
    return any((prefix / "lib").glob("python*"))


def _bind_runtime_path(binds: list[Path], path: Path) -> None:
    """Bind only what is needed. Generic tool directories can contain unrelated host data."""
    path = Path(os.path.normpath(path))
    if path.name in ("bin", "sbin"):
        prefix = path.parent
        if _is_python_prefix(prefix):
            _add_bind(binds, prefix)
            return
    _add_bind(binds, path)


def _bind_executable(binds: list[Path], exe: str) -> None:
    p = Path(os.path.normpath(os.path.abspath(exe)))
    if p.parent.name in ("bin", "sbin"):
        prefix = p.parent.parent
        if prefix != Path("/") and (p.name.startswith("python") or _is_python_prefix(prefix)):
            _add_bind(binds, prefix)
            return
    # A non-Python tool: bind the binary only, not the directory beside it.
    _add_bind(binds, p)


def _ignored_bind(path: Path) -> bool:
    if path == Path("/"):
        return True
    if path in (Path("/usr"), Path("/etc")):
        return False
    # These are symlinks to /usr on merged-/usr systems and already exist in the chroot.
    if path in (Path("/bin"), Path("/sbin"), Path("/lib"), Path("/lib64")):
        return True
    for skipped in (Path("/usr"), Path("/etc"), Path("/proc"), Path("/sys"), Path("/dev"), Path(WORK)):
        if _inside(path, skipped):
            return True
    return False


def _add_bind(binds: list[Path], path: Path | None) -> None:
    if path is None:
        return
    path = _canonical_bind(Path(os.path.normpath(path)))
    if _ignored_bind(path):
        return
    if any(path == b or b in path.parents for b in binds):
        return
    binds[:] = [b for b in binds if path not in b.parents]
    binds.append(path)


def _target_env(env: dict[str, str]) -> dict[str, str]:
    clean = dict(env)
    for key in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE", "VIRTUAL_ENV",
                "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PWD", "OLDPWD", "HOME",
                "TMPDIR", "TEMP", "TMP"):
        clean.pop(key, None)
    clean.update(HOME="/tmp", TMPDIR="/tmp", TMP="/tmp", TEMP="/tmp", PWD=WORK)
    return clean


def _plan(argv: list[str], root: Path, env: dict[str, str]) -> tuple[list[str], list[Path]]:
    """Map an executable inside the scanned root to /work, and list read-only host binds."""
    argv = list(argv)
    binds: list[Path] = []
    for runtime in _RUNTIME:
        candidate = Path(runtime)
        if candidate.is_dir():
            _add_bind(binds, candidate)

    raw_path = env.get("PATH") or "/usr/local/bin:/usr/bin:/bin"
    path_entries: list[str] = []
    for entry in raw_path.split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        p = Path(os.path.normpath(entry))
        if _inside(p, root):
            rel = p.relative_to(root)
            path_entries.append(str(Path(WORK) / rel))
            continue
        if p.is_dir():
            path_entries.append(str(p))
            _bind_runtime_path(binds, p)
    for default in ("/usr/local/bin", "/usr/bin", "/bin"):
        if default not in path_entries:
            path_entries.append(default)
    env["PATH"] = os.pathsep.join(dict.fromkeys(path_entries))

    exe = argv[0]
    if os.path.isabs(exe):
        lexical = Path(os.path.normpath(exe))
        if _inside(lexical, root):
            argv[0] = str(Path(WORK) / lexical.relative_to(root))
        else:
            _bind_executable(binds, exe)
    elif os.sep in exe:
        # Relative script such as ./check.sh or .venv/bin/python: it lives in /work.
        pass
    else:
        found = shutil.which(exe, path=env["PATH"])
        if found and os.path.isabs(found):
            lexical = Path(os.path.normpath(found))
            if not _inside(lexical, root):
                _bind_executable(binds, found)
    return argv, sorted(binds, key=lambda p: (len(p.parts), str(p)))


def _write_config(rootfs: Path, argv: list[str], env: dict[str, str], binds: list[Path],
                  *, unprivileged: bool) -> None:
    config = {
        "argv": argv,
        "env": env,
        "binds": [str(p) for p in binds],
        "unprivileged": unprivileged,
    }
    (rootfs / _CONFIG).write_text(json.dumps(config))
    os.chmod(rootfs / _CONFIG, 0o600)


def _prepare(argv: list[str], root: Path, env: dict[str, str], binds: list[Path]) -> Path:
    rootfs = Path(tempfile.mkdtemp(prefix="tripwire-sandbox-"))
    try:
        # Traverse-only root: other local users cannot list the sandbox. /work is owner-only.
        os.chmod(rootfs, 0o711)
        for name in ("work", "usr", "etc", "tmp", "proc", "dev", "dev/shm", "run", "home", "root", "sys", "var", "var/tmp"):
            (rootfs / name).mkdir(parents=True, exist_ok=True)
        _copy_tree(root, rootfs / "work")
        os.chmod(rootfs / "work", 0o700)
        for link, target in (("bin", "usr/bin"), ("sbin", "usr/sbin"), ("lib", "usr/lib"), ("lib64", "usr/lib64")):
            os.symlink(target, rootfs / link)
        _write_config(rootfs, argv, env, binds, unprivileged=True)
        return rootfs
    except BaseException:
        shutil.rmtree(rootfs, ignore_errors=True)
        raise


def _mount(src: str | None, dst: Path, *, fstype: str | None = None, options: str | None = None) -> None:
    cmd = [_find_tool("mount") or "/usr/bin/mount"]
    if fstype:
        cmd += ["-t", fstype]
    if options:
        cmd += ["-o", options]
    if src:
        cmd.append(src)
    cmd.append(str(dst))
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        raise SandboxError(f"mount {dst} failed: {detail[-1] if detail else proc.returncode}")


def _chown_tree(path: Path, uid: int, gid: int) -> None:
    for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
        os.chown(dirpath, uid, gid)
        for name in dirnames + filenames:
            p = Path(dirpath) / name
            if not p.is_symlink():
                os.chown(p, uid, gid)


def _setup(rootfs: Path, config: dict) -> None:
    """Mount the read-only runtime and writable scratch areas, all inside the namespaces."""
    # Scratch space is private to this sandbox and discarded with the rootfs.
    _mount("tmpfs", rootfs / "tmp", fstype="tmpfs", options="mode=1777,nosuid,nodev")
    _mount("tmpfs", rootfs / "var/tmp", fstype="tmpfs", options="mode=1777,nosuid,nodev")
    _mount("tmpfs", rootfs / "dev/shm", fstype="tmpfs", options="mode=1777,nosuid,nodev")
    _mount("proc", rootfs / "proc", fstype="proc", options="nosuid,nodev,noexec")
    for dev in _DEVICES:
        source = Path("/dev") / dev
        target = rootfs / "dev" / dev
        if source.exists() and not target.exists():
            target.touch(mode=0o666)
        if source.exists() and target.exists():
            _mount(str(source), target, options="bind")
    for name, target in (("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"),
                         ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2")):
        link = rootfs / "dev" / name
        if not link.exists() and not link.is_symlink():
            os.symlink(target, link)

    # Binds are mounted after the tmpfs mounts so a runtime prefix under /tmp stays visible.
    for bind in config["binds"]:
        source = Path(bind)
        if not source.exists():
            continue
        target = rootfs / bind.lstrip("/")
        if source.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.touch(exist_ok=True)
        # Two steps: a single `mount -o bind,ro` fails to remount on some filesystems.
        _mount(str(source), target, options="bind")
        _mount(None, target, options="remount,bind,ro,nosuid,nodev")


def _no_new_privs() -> None:
    """Stop setuid/setgid binaries and file capabilities from raising the check's uid."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        err = ctypes.get_errno()
        raise OSError(err, "prctl(PR_SET_NO_NEW_PRIVS) failed")


def _helper(rootfs: Path, status_path: Path) -> int:
    fd = -1

    def report(message: str) -> None:
        if fd < 0:
            return
        try:
            os.write(fd, message.encode("utf-8", "replace"))
        except OSError:
            pass

    try:
        # The parent creates the file first. Refuse a symlink or missing status file so an
        # attacker cannot make the root helper truncate another file.
        fd = os.open(status_path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
        # The fd must close when exec succeeds, but stay open if exec fails so we can report it.
        os.set_inheritable(fd, False)
        config_path = rootfs / _CONFIG
        config = json.loads(config_path.read_text())
        config_path.unlink()
        _setup(rootfs, config)
        os.chroot(rootfs)
        os.chdir(WORK)
        if not config.get("unprivileged"):
            # Root fallback: the copied tree is owned by nobody and the check drops to nobody.
            _chown_tree(Path(WORK), _NOBODY, _NOBODY)
            os.setgroups([])
            os.setgid(_NOBODY)
            os.setuid(_NOBODY)
        _no_new_privs()
        env = config["env"]
        argv = config["argv"]
        report("OK\n")
        try:
            os.execvpe(argv[0], argv, env)
        except OSError as exc:
            report(f"ERROR:{argv[0]}: {exc.strerror or exc}\n")
            return 127
    except BaseException as exc:  # setup failures, including mount/chroot errors
        message = f"{type(exc).__name__}: {exc}"
        report(f"ERROR:{message}\n")
        print(f"tripwire sandbox: {message}", file=sys.stderr)
        return 125


def _helper_python() -> str:
    # The helper uses only the standard library and must be runnable by root too.
    return _find_tool("python3") or sys.executable


def _execute(cmd: list[str], timeout: int, *, wrapper_timeout: bool = False) -> tuple[str, str, int | None, bool]:
    started = time.monotonic()
    # On the sudo path, GNU timeout enforces the deadline inside the root command. Give it
    # a short grace period to finish killing the namespace before the parent falls back to killpg.
    wait = timeout + 5 if wrapper_timeout else timeout
    try:
        proc = subprocess.Popen(
            cmd, cwd="/tmp", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, start_new_session=True,
        )
        try:
            out, err = proc.communicate(timeout=wait)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                out, err = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate()
        else:
            timed_out = False
        # GNU timeout can exit 124/137, or be killed with its child group (-9), depending on
        # whether it is a process-group leader (for example under sudo).
        if (wrapper_timeout and not timed_out and proc.returncode in (124, 137, -9)
                and time.monotonic() - started >= timeout - 0.2):
            timed_out = True
        return out, err, proc.returncode, timed_out
    except OSError as exc:
        return "", f"{cmd[0]}: {exc.strerror or exc}", None, False


def _parse_result(out: str, err: str, returncode: int | None, timed_out: bool, timeout: int,
                  status_text: str, argv: list[str]):
    """Return (CompletedProcess|None, error|None, started, setup_failed)."""
    if timed_out:
        return None, f"timed out after {timeout}s", True, False
    lines = status_text.splitlines()
    had_ok = "OK" in lines
    error_lines = [ln[6:].strip() for ln in lines if ln.startswith("ERROR:")]
    if had_ok:
        # The helper reported OK before exec; an ERROR here is an exec failure, not sandbox setup.
        if error_lines:
            return None, error_lines[-1], False, False
        assert returncode is not None
        return subprocess.CompletedProcess(argv, returncode, out, err), None, True, False
    if error_lines:
        return None, error_lines[-1], False, True
    detail_lines = [ln.strip() for ln in (err or "").splitlines() if ln.strip()]
    detail = detail_lines[-1] if detail_lines else f"unshare exit {returncode if returncode is not None else '?'}"
    return None, f"sandbox failed to start: {detail}", False, True


def _create_status(path: Path) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)


def _truncate_status(path: Path) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
    os.close(fd)


def run(argv: list[str], root: Path, *, env: dict[str, str], timeout: int = 900):
    """Run ``argv`` in a sandbox and return ``(CompletedProcess, None)`` or ``(None, error)``."""
    if not sys.platform.startswith("linux"):
        raise SandboxError("sandbox requires Linux (user, mount, PID, IPC and network namespaces)")
    unshare = _unshare()
    if not unshare:
        raise SandboxError("sandbox unavailable: Linux `unshare` (util-linux) is required")
    root = Path(root).resolve()
    if not root.is_dir():
        raise SandboxError(f"scanned root is not a directory: {root}")

    env = _target_env(env)
    argv, binds = _plan(argv, root, env)
    rootfs = _prepare(argv, root, env, binds)
    status_path = rootfs.with_name(rootfs.name + ".status")
    try:
        _create_status(status_path)
    except OSError as exc:
        shutil.rmtree(rootfs, ignore_errors=True)
        raise SandboxError(f"cannot create sandbox status file: {exc}") from exc
    used_sudo = False
    try:
        helper_python = _helper_python()
        helper = [helper_python, "-P", str(Path(__file__).resolve()),
                  "--setup", str(rootfs), "--status", str(status_path)]
        flags = ["--mount", "--propagation", "private", "--pid", "--fork",
                 "--kill-child=SIGKILL", "--net", "--ipc"]
        if os.geteuid() == 0:
            # Guard is root: no user namespace; the helper drops the check to nobody.
            _write_config(rootfs, argv, env, binds, unprivileged=False)
            normal = [unshare, *flags, *helper]
        else:
            normal = [unshare, "--user", "--map-root-user", *flags, *helper]
        out, err, rc, timed_out = _execute(normal, timeout)
        status_text = status_path.read_text(errors="replace") if status_path.exists() else ""
        result, error, started, setup_failed = _parse_result(
            out, err, rc, timed_out, timeout, status_text, argv)

        if error and setup_failed and os.geteuid() != 0:
            # Ubuntu blocks unprivileged user namespaces with AppArmor. If passwordless sudo is
            # available (GitHub-hosted runners), use it only for fixed, root-owned tools to run
            # this fixed helper; the check itself still runs after chroot as nobody. GNU timeout
            # is inside the root command so cleanup does not depend on killing sudo's process group.
            sudo = _find_tool("sudo")
            timeout_tool = _find_tool("timeout")
            rm_tool = _find_tool("rm")
            mount_tool = _find_tool("mount")
            root_tools = (sudo, unshare, timeout_tool, rm_tool, mount_tool, helper_python)
            if all(_trusted_root_tool(tool) for tool in root_tools):
                used_sudo = True
                _write_config(rootfs, argv, env, binds, unprivileged=False)
                _truncate_status(status_path)
                root_cmd = [sudo, "-n", timeout_tool, "-s", "KILL", f"{timeout}s",
                            unshare, *flags, *helper]
                out, err, rc, timed_out = _execute(root_cmd, timeout, wrapper_timeout=True)
                status_text = status_path.read_text(errors="replace") if status_path.exists() else ""
                sudo_result, sudo_error, started, _ = _parse_result(
                    out, err, rc, timed_out, timeout, status_text, argv)
                if sudo_result is not None:
                    result, error = sudo_result, None
                elif started or status_text.strip():
                    result, error = None, sudo_error
                # If sudo itself failed before the helper ran, keep the original sandbox error.
        if error:
            return None, error
        return result, None
    finally:
        if used_sudo:
            sudo = _find_tool("sudo")
            rm_tool = _find_tool("rm")
            if sudo and rm_tool:
                subprocess.run([sudo, "-n", rm_tool, "-rf", "--", str(rootfs), str(status_path)],
                               capture_output=True)
        shutil.rmtree(rootfs, ignore_errors=True)
        try:
            status_path.unlink()
        except OSError:
            pass


def main() -> int:
    if len(sys.argv) == 5 and sys.argv[1] == "--setup" and sys.argv[3] == "--status":
        return _helper(Path(sys.argv[2]), Path(sys.argv[4]))
    print("tripwire.sandbox is an internal helper", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
