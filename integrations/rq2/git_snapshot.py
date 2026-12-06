"""Git configuration layout evidence from the owning RQ2 executor."""

from functools import lru_cache
import os
from pathlib import Path
import subprocess


GIT = Path("/usr/bin/git")
VARIANT = "git_system_configuration"


def quiet_namespace(pids):
    live = set()
    exited = 0
    for path in Path("/proc").iterdir():
        if not path.name.isdecimal():
            continue
        try:
            # The comm field can contain spaces and closing parentheses.
            state = (path / "stat").read_text().rsplit(") ", 1)[1].split()[0]
        except FileNotFoundError:
            continue
        # PID 1 can retain exited, orphaned shell children until batch exit.
        if state in {"Z", "X"}:
            exited += 1
        else:
            live.add(int(path.name))
    if live == pids and len({os.readlink(f"/proc/{pid}/ns/mnt") for pid in pids}) == 1:
        return exited
    return None


@lru_cache(maxsize=1)
def default_system_config():
    def probe(*args):
        return subprocess.run(
            [GIT, "--no-pager", *args], cwd="/",
            env={"LC_ALL": "C", "GIT_CONFIG_GLOBAL": os.devnull},
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=2,
        )

    result = probe("var", "GIT_CONFIG_SYSTEM")
    if result.returncode == 0:
        path = result.stdout.removesuffix("\n")
    else:
        result = probe("config", "--system", "--no-includes", "--show-origin",
                       "--name-only", "--null", "--list")
        if result.returncode == 0:
            origin = result.stdout.split("\0", 1)[0]
            if not origin.startswith("file:"):
                return None
            path = origin.removeprefix("file:")
        else:
            start = "fatal: unable to read config file '"
            end = "': No such file or directory\n"
            if not (result.stderr.startswith(start) and result.stderr.endswith(end)):
                return None
            path = result.stderr[len(start):-len(end)]
    return path if Path(path).is_absolute() and len(path) <= 4096 and not any(
        char in path for char in "\0\r\n"
    ) else None


def observe_git_layout(shell, guard, image):
    """Only attest while this worker exclusively owns a paused executor."""
    if os.getpid() != 1:
        return None, "unexpected_executor"
    try:
        if not os.statvfs("/").f_flag & os.ST_RDONLY:
            return None, "writable_root"
        target = shell.boundary()
        pids = {os.getpid(), target.process.pid, guard.pid}
        if len(pids) != 3 or quiet_namespace(pids) is None:
            return None, "unexpected_live_process"
        # These Bash builtins inspect the same shell that owns the pending check.
        probe = target.execute("builtin type -t git; builtin command -v git")
        if probe["returncode"] or probe["output_truncated"] or probe["stdout"].splitlines() != ["file", str(GIT)]:
            return None, "git_resolution_mismatch"
        system_config = default_system_config()
        if system_config is None:
            return None, "git_system_config_unavailable"
        exited = quiet_namespace(pids)
        if exited is None:
            return None, "executor_namespace_changed"
        return {
            "layout": {
                "variant": VARIANT,
                "system_config": system_config,
                "configuration_snapshot_held": True,
            },
            "executable": str(GIT),
            "image": image,
            "quiescent_pids": sorted(pids),
            "exited_processes": exited,
        }, "held"
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return None, "observation_unavailable"
