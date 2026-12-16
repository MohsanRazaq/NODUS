from __future__ import annotations

import os
import sys
import select
import pwd
import shutil
import signal
import stat
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

from nodus.monitor.proc_reader import parse_proc_status


ProcessIdentity = tuple[int, int]


def _read_status_fields(pid: int) -> dict[str, str]:
    fields: dict[str, str] = {}
    with Path(f"/proc/{pid}/status").open("r", encoding="utf-8") as status_file:
        for line in status_file:
            key, separator, value = line.partition(":")
            if separator and key in {"Uid", "Gid", "NoNewPrivs"}:
                fields[key] = value.strip()
    return fields


def _process_group_exists(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


@dataclass
class AgentProcess:
    """A launched agent and the process group created for its execution."""

    process: subprocess.Popen[bytes]
    process_identity: ProcessIdentity
    uid: int
    gid: int
    command: tuple[str, ...]

    @property
    def pid(self) -> int:
        return self.process.pid

    @property
    def process_group_id(self) -> int:
        # start_new_session=True makes the child PID its session and group ID.
        return self.process.pid

    def poll(self) -> int | None:
        return self.process.poll()

    def wait(self, timeout: float | None = None) -> int:
        return self.process.wait(timeout=timeout)

    def terminate(self, grace_seconds: float = 2.0) -> int:
        """Terminate the agent's process group, escalating to SIGKILL.

        Descendants that deliberately create a new session/process group are
        outside this cleanup boundary; a cgroup is needed to contain those.
        """
        if grace_seconds < 0:
            raise ValueError("grace_seconds must be non-negative")

        pgid = self.process_group_id
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass

        deadline = time.monotonic() + grace_seconds
        while time.monotonic() < deadline:
            self.process.poll()  # Reap the group leader if it has exited.
            if not _process_group_exists(pgid):
                break
            time.sleep(0.05)

        if _process_group_exists(pgid):
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        try:
            return self.process.wait(timeout=max(grace_seconds, 0.1))
        except subprocess.TimeoutExpired:
            self.process.kill()
            return self.process.wait()

    def __enter__(self) -> "AgentProcess":
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.terminate()


class AgentLauncher:
    """Launch an untrusted Linux agent as a dedicated unprivileged account.

    The launcher requires root so it can set the target UID/GID and clear
    supplementary groups. `setpriv` applies PR_SET_NO_NEW_PRIVS before exec.
    No shell is involved and the caller's environment is not inherited.
    """

    def __init__(
        self,
        agent_user: str = "nodus-agent",
        *,
        setpriv_path: str | None = None,
    ) -> None:
        if not hasattr(os, "geteuid") or os.name != "posix":
            raise OSError("AgentLauncher requires a Linux/POSIX environment")
        if os.uname().sysname != "Linux":
            raise OSError("AgentLauncher requires Linux")
        if os.geteuid() != 0:
            raise PermissionError(
                "AgentLauncher must run as root to drop UID/GID and clear "
                "supplementary groups"
            )

        self.account = pwd.getpwnam(agent_user)
        if self.account.pw_uid == 0:
            raise ValueError("The agent account must not be root")

        discovered_setpriv = setpriv_path or shutil.which("setpriv")
        if not discovered_setpriv:
            raise RuntimeError(
                "util-linux 'setpriv' is required for --no-new-privs enforcement"
            )
        setpriv_file = Path(discovered_setpriv).resolve(strict=True)
        setpriv_info = setpriv_file.stat()
        setpriv_mode = stat.S_IMODE(setpriv_info.st_mode)
        if (
            not setpriv_file.is_file()
            or setpriv_info.st_uid != 0
            or setpriv_mode & (stat.S_IWGRP | stat.S_IWOTH)
            or not setpriv_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        ):
            raise PermissionError(
                "setpriv must be a root-owned executable that is not group/world writable"
            )
        self.setpriv_path = str(setpriv_file)

        probe = subprocess.run(
            [self.setpriv_path, "--help"],
            check=False,
            capture_output=True,
            text=True,
        )
        help_text = f"{probe.stdout}\n{probe.stderr}"
        if "--no-new-privs" not in help_text:
            raise RuntimeError(
                "Installed setpriv does not advertise --no-new-privs support"
            )

    def _validate_working_directory(self, cwd: str | Path) -> Path:
        path = Path(cwd).resolve(strict=True)
        if not path.is_dir():
            raise NotADirectoryError(str(path))

        info = path.stat()
        mode = stat.S_IMODE(info.st_mode)
        if info.st_uid != self.account.pw_uid:
            raise PermissionError(
                f"Agent working directory must be owned by "
                f"{self.account.pw_name}: {path}"
            )
        if mode & stat.S_IRWXU != stat.S_IRWXU:
            raise PermissionError(
                f"Agent working directory must grant its owner read/write/execute: "
                f"{path}"
            )
        if mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise PermissionError(
                f"Agent working directory must not be group/world writable: {path}"
            )
        return path

    def launch(
        self,
        command: Sequence[str],
        *,
        cwd: str | Path,
        env: Mapping[str, str] | None = None,
        stdin: int | None = subprocess.DEVNULL,
        stdout: int | None = None,
        stderr: int | None = None,
    ) -> AgentProcess:
        """Launch `command` without a shell and verify the child's OS state."""
        if isinstance(command, (str, bytes)):
            raise TypeError("command must be a sequence of arguments, not a string")
        argv = tuple(command)
        if not argv or any(not isinstance(arg, str) or "\x00" in arg for arg in argv):
            raise ValueError("command must contain non-empty string arguments")
        if not argv[0]:
            raise ValueError("command executable cannot be empty")

        working_directory = self._validate_working_directory(cwd)
        child_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": self.account.pw_dir,
            "USER": self.account.pw_name,
            "LOGNAME": self.account.pw_name,
            "LANG": "C.UTF-8",
        }
        if env:
            child_env.update({str(key): str(value) for key, value in env.items()})
        # Identity and working-directory variables are controlled by NODUS.
        child_env.update(
            {
                "HOME": self.account.pw_dir,
                "USER": self.account.pw_name,
                "LOGNAME": self.account.pw_name,
                "PWD": str(working_directory),
            }
        )

        # Resolve the exact executable before applying Landlock.
        if os.sep in argv[0]:
            executable_candidate = Path(argv[0])
            if not executable_candidate.is_absolute():
                executable_candidate = working_directory / executable_candidate
            executable_path = executable_candidate.resolve(strict=True)
        else:
            resolved_executable = shutil.which(
                argv[0],
                path=child_env.get("PATH", "/usr/bin:/bin"),
            )
            if resolved_executable is None:
                raise FileNotFoundError(
                    f"Agent executable not found: {argv[0]}"
                )
            executable_path = Path(resolved_executable).resolve(strict=True)

        if not executable_path.is_file():
            raise PermissionError(
                f"Agent executable is not a regular file: {executable_path}"
            )

        if not os.access(executable_path, os.X_OK):
            raise PermissionError(
                f"Agent executable is not executable: {executable_path}"
            )

        bootstrap_path = Path(
            "/usr/local/lib/nodus/landlock_bootstrap.py"
        ).resolve(strict=True)

        wrapped_argv = [
            self.setpriv_path,
            "--no-new-privs",
            "--",
            "/usr/bin/python3",
            str(bootstrap_path),
            "--workspace",
            str(working_directory),
            "--exec-path",
            str(executable_path),
            "--",
            *argv,
        ]

        ready_read_fd, ready_write_fd = os.pipe()
        child_env["NODUS_LANDLOCK_READY_FD"] = str(ready_write_fd)

        try:
            process = subprocess.Popen(
                wrapped_argv,
                cwd=str(working_directory),
                env=child_env,
                stdin=stdin,
                stdout=stdout,
                stderr=stderr,
                user=self.account.pw_uid,
                group=self.account.pw_gid,
                extra_groups=(),
                umask=0o077,
                start_new_session=True,
                close_fds=True,
                pass_fds=(ready_write_fd,),
            )
        except Exception:
            os.close(ready_read_fd)
            os.close(ready_write_fd)
            raise
        finally:
            os.close(ready_write_fd)

        try:
            readable, _, _ = select.select(
                [ready_read_fd], [], [], 2.0
            )
            handshake = (
                os.read(ready_read_fd, 128).decode(
                    "ascii", errors="replace"
                )
                if readable else ""
            )
        finally:
            os.close(ready_read_fd)

        if not handshake.startswith("LANDLOCK_READY:"):
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

            process.wait()

            raise RuntimeError(
                "Agent launch rejected: Landlock bootstrap did not "
                "confirm successful enforcement"
            )

        try:
            # Verify the real kernel state, not just the requested configuration.
            deadline = time.monotonic() + 1.0
            identity: ProcessIdentity | None = None
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    break
                try:
                    fields = _read_status_fields(process.pid)
                    proc_record = parse_proc_status(process.pid)
                except (FileNotFoundError, ProcessLookupError, PermissionError):
                    fields = {}
                    proc_record = None

                uid_fields = fields.get("Uid", "").split()
                gid_fields = fields.get("Gid", "").split()
                if (
                    fields.get("NoNewPrivs") == "1"
                    and len(uid_fields) >= 2
                    and len(gid_fields) >= 2
                    and int(uid_fields[1]) == self.account.pw_uid
                    and int(gid_fields[1]) == self.account.pw_gid
                    and proc_record is not None
                ):
                    identity = proc_record["process_identity"]
                    break
                time.sleep(0.01)

            if identity is None:
                return_code = process.poll()
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
                raise RuntimeError(
                    "Agent failed launch verification: expected effective "
                    f"UID/GID {self.account.pw_uid}/{self.account.pw_gid} and "
                    f"NoNewPrivs: 1 (returncode={return_code})"
                )

            return AgentProcess(
                process=process,
                process_identity=identity,
                uid=self.account.pw_uid,
                gid=self.account.pw_gid,
                command=argv,
            )
        except Exception:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
            raise
