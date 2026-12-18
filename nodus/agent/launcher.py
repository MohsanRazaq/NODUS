from __future__ import annotations

import os
import sys
import select
import socket
import pwd
import shutil
import signal
import stat
import subprocess
import time
import uuid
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


def _cgroup_pids(control_group: str) -> list[int]:
    """Read PIDs assigned to a verified cgroup path."""
    root = Path("/sys/fs/cgroup").resolve(strict=True)
    candidate = (root / control_group.lstrip("/")).resolve(strict=True)

    if not candidate.is_relative_to(root):
        raise PermissionError("Cgroup path escaped the cgroup mount")

    members = candidate / "cgroup.procs"
    return [
        int(value)
        for value in members.read_text(encoding="ascii").split()
    ]


def _stop_unit(
    systemctl_path: str,
    unit_name: str,
    grace_seconds: float = 0.5,
) -> None:
    """Gracefully stop a transient service, then enforce cgroup cleanup."""
    result = subprocess.run(
        [
            systemctl_path, "show", unit_name,
            "-p", "ControlGroup",
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    control_group = next(
        (
            line.partition("=")[2]
            for line in result.stdout.splitlines()
            if line.startswith("ControlGroup=")
        ),
        "",
    )

    subprocess.run(
        [
            systemctl_path, "kill", "--signal=SIGTERM",
            "--kill-whom=all", unit_name,
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )

    deadline = time.monotonic() + grace_seconds
    members: list[int] = []

    while control_group and time.monotonic() < deadline:
        try:
            members = _cgroup_pids(control_group)
        except (FileNotFoundError, ProcessLookupError):
            members = []

        if not members:
            break
        time.sleep(0.05)

    if control_group:
        try:
            members = _cgroup_pids(control_group)
        except (FileNotFoundError, ProcessLookupError):
            members = []

    if members:
        subprocess.run(
            [
                systemctl_path, "kill", "--signal=SIGKILL",
                "--kill-whom=all", unit_name,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )

    subprocess.run(
        [systemctl_path, "stop", unit_name],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )

    if control_group:
        try:
            remaining = _cgroup_pids(control_group)
        except (FileNotFoundError, ProcessLookupError):
            remaining = []

        if remaining:
            raise RuntimeError(
                f"Service cleanup failed; processes remain: {remaining}"
            )


@dataclass
class AgentProcess:
    """An agent managed inside a systemd service cgroup."""

    process: subprocess.Popen[bytes]
    agent_pid: int
    process_identity: ProcessIdentity
    uid: int
    gid: int
    command: tuple[str, ...]
    unit_name: str
    control_group: str
    systemctl_path: str
    max_pids: int

    @property
    def pid(self) -> int:
        return self.agent_pid

    def poll(self) -> int | None:
        return self.process.poll()

    def wait(self, timeout: float | None = None) -> int:
        return self.process.wait(timeout=timeout)

    def terminate(self, grace_seconds: float = 2.0) -> int:
        """Terminate every process in the agent's systemd cgroup."""
        if grace_seconds < 0:
            raise ValueError("grace_seconds must be non-negative")

        subprocess.run(
            [self.systemctl_path, "kill", "--signal=SIGTERM",
            "--kill-whom=all", self.unit_name],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )

        deadline = time.monotonic() + grace_seconds
        while time.monotonic() < deadline:
            try:
                members = _cgroup_pids(self.control_group)
            except (FileNotFoundError, ProcessLookupError):
                members = []

            if not members:
                break
            time.sleep(0.05)

        try:
            members = _cgroup_pids(self.control_group)
        except (FileNotFoundError, ProcessLookupError):
            members = []

        if members:
            subprocess.run(
                [self.systemctl_path, "kill", "--signal=SIGKILL",
                "--kill-whom=all", self.unit_name],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )

        stop_result = subprocess.run(
            [self.systemctl_path, "stop", self.unit_name],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )

        try:
            remaining = _cgroup_pids(self.control_group)
        except (FileNotFoundError, ProcessLookupError):
            remaining = []

        if remaining:
            raise RuntimeError(
                "Agent service cleanup failed: processes remain in cgroup "
                f"{self.control_group}: {remaining} "
                f"(systemctl stop rc={stop_result.returncode})"
            )

        try:
            return self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            return self.process.wait()

    def __enter__(self) -> "AgentProcess":
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.terminate()


class AgentLauncher:
    """
    The launcher requires root so it can set the target UID/GID and clear
    supplementary groups. `setpriv` applies PR_SET_NO_NEW_PRIVS before exec.
    No shell is involved and the caller's environment is not inherited.
    """

    def __init__(
        self,
        agent_user: str = "nodus-agent",
        *,
        setpriv_path: str | None = None,
        max_pids: int = 64,
        systemd_run_path: str | None = None,
        systemctl_path: str | None = None,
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

        if isinstance(max_pids, bool) or not isinstance(max_pids, int) or max_pids < 1:
            raise ValueError("max_pids must be a positive integer")
        self.max_pids = max_pids

        def trusted_system_binary(candidate: str | None, name: str) -> str:
            discovered = candidate or shutil.which(name)
            if not discovered:
                raise RuntimeError(f"{name} is required for cgroup containment")

            binary = Path(discovered).resolve(strict=True)
            info = binary.stat()
            mode = stat.S_IMODE(info.st_mode)

            if (
                not binary.is_file()
                or info.st_uid != 0
                or mode & (stat.S_IWGRP | stat.S_IWOTH)
                or not mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            ):
                raise PermissionError(
                    f"{name} must be root-owned and not group/world writable"
                )
            return str(binary)

        self.systemd_run_path = trusted_system_binary(
            systemd_run_path, "systemd-run"
        )
        self.systemctl_path = trusted_system_binary(
            systemctl_path, "systemctl"
        )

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
        for root, directories, files in os.walk(path, followlinks=False):
            entries = [Path(root) / name for name in directories + files]

            for entry in entries:
                info = entry.lstat()

                if not stat.S_ISDIR(info.st_mode) and info.st_nlink > 1:
                    raise PermissionError(
                        f"Workspace contains a hard-linked entry: {entry}"
                    )

            directories[:] = [
                name for name in directories
                if not (Path(root) / name).is_symlink()
            ]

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

        unit_name = f"nodus-agent-{uuid.uuid4().hex}.service"

        wrapped_argv = [
            self.setpriv_path,
            f"--reuid={self.account.pw_uid}",
            f"--regid={self.account.pw_gid}",
            "--clear-groups",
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

        service_argv = [
            self.systemd_run_path,
            "--service-type=exec",
            "--pty",
            "--wait",
            "--collect",
            "--quiet",
            f"--unit={unit_name.removesuffix('.service')}",
            f"--property=TasksMax={self.max_pids}",
            "--property=IPAddressDeny=any",
            "--property=NoExecPaths=/usr/bin/bash /bin/bash",
            "--property=KillMode=control-group",
            "--property=TimeoutStopSec=2s",
            "--",
            *wrapped_argv,
        ]

        ready_socket_dir = Path("/run/nodus")
        ready_socket_dir.mkdir(mode=0o711, exist_ok=True)
        directory_stat = ready_socket_dir.lstat()

        if not stat.S_ISDIR(directory_stat.st_mode) or directory_stat.st_uid != 0:
            raise PermissionError("Unsafe NODUS readiness socket directory")

        os.chmod(ready_socket_dir, 0o711)

        ready_socket_path = ready_socket_dir / (
            f"{uuid.uuid4().hex}.sock"
        )
        ready_server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        ready_server.bind(str(ready_socket_path))
        os.chown(
            ready_socket_path,
            self.account.pw_uid,
            self.account.pw_gid,
        )
        os.chmod(ready_socket_path, 0o600)
        ready_server.listen(1)
        ready_server.settimeout(8.0)
        child_env["NODUS_LANDLOCK_READY_SOCKET"] = str(ready_socket_path)

        service_argv.insert(
            service_argv.index("--"),
            f"--setenv=NODUS_LANDLOCK_READY_SOCKET={ready_socket_path}",
        )

        try:
            process = subprocess.Popen(
                service_argv,
                cwd=str(working_directory),
                env=child_env,
                stdin=stdin,
                stdout=stdout,
                stderr=stderr,
                umask=0o077,
                start_new_session=True,
                close_fds=True,
            )
        except Exception:
            ready_server.close()
            ready_socket_path.unlink(missing_ok=True)
            raise

        connection = None
        try:
            connection, _ = ready_server.accept()
            connection.settimeout(5)

            received = bytearray()
            while len(received) < 128:
                chunk = connection.recv(128 - len(received))
                if not chunk:
                    break
                received.extend(chunk)
                if b"\n" in received:
                    break

            handshake = received.decode("ascii", errors="strict")
        except (socket.timeout, UnicodeDecodeError):
            handshake = ""
        finally:
            ready_server.close()
            ready_socket_path.unlink(missing_ok=True)

        handshake_fields = handshake.rstrip("\n").split(":")
        try:
            if len(handshake_fields) != 7:
                raise ValueError("Invalid handshake field count")

            marker, abi, handshake_pid, starttime, euid, egid, nnp = (
                handshake_fields
            )
            abi = int(abi)
            agent_pid = int(handshake_pid)
            expected_starttime = int(starttime)
            euid = int(euid)
            egid = int(egid)

            if (
                marker != "LANDLOCK_READY"
                or abi < 1
                or agent_pid <= 1
                or expected_starttime <= 0
                or euid != self.account.pw_uid
                or egid != self.account.pw_gid
                or nnp != "1"
                or not handshake.endswith("\n")
            ):
                raise ValueError("Invalid process security identity")
        except (ValueError, TypeError):
            if connection is not None:
                connection.close()
                connection = None
            _stop_unit(self.systemctl_path, unit_name)
            try:
                stdout_data, stderr_data = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                stdout_data, stderr_data = process.communicate()

            diagnostics = []
            if stdout_data:
                diagnostics.append(
                    "stdout: " + stdout_data.decode(errors="replace").strip()
                )
            if stderr_data:
                diagnostics.append(
                    "stderr: " + stderr_data.decode(errors="replace").strip()
                )

            detail = "; ".join(item for item in diagnostics if item)
            raise RuntimeError(
                "Agent launch rejected: invalid Landlock readiness identity"
                f" (handshake={handshake!r})"
                + (f"; bootstrap output: {detail}" if detail else
                   "; bootstrap produced no captured output")
            )


        try:
            unit_result = subprocess.run(
                [
                    self.systemctl_path,
                    "show",
                    unit_name,
                    "-p", "ControlGroup",
                    "-p", "TasksMax",
                    "-p", "MainPID",
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=5,
            )

            unit_fields = {}
            for line in unit_result.stdout.splitlines():
                key, separator, value = line.partition("=")
                if separator:
                    unit_fields[key] = value

            control_group = unit_fields.get("ControlGroup", "")
            tasks_max = unit_fields.get("TasksMax", "")
            systemd_pid = int(unit_fields.get("MainPID", "0"))
            if systemd_pid != agent_pid:
                raise RuntimeError(
                    "systemd MainPID does not match the verified bootstrap PID"
                )

            if not control_group.startswith("/"):
                raise RuntimeError("systemd did not provide a valid cgroup path")

            if int(tasks_max) != self.max_pids:
                raise RuntimeError(
                    f"systemd TasksMax mismatch: expected {self.max_pids}, "
                    f"received {tasks_max!r}"
                )

            cgroup_root = Path("/sys/fs/cgroup").resolve(strict=True)
            cgroup_dir = (
                cgroup_root / control_group.lstrip("/")
            ).resolve(strict=True)

            if not cgroup_dir.is_relative_to(cgroup_root):
                raise PermissionError("Agent cgroup escaped cgroup v2 root")

            kernel_limit = (cgroup_dir / "pids.max").read_text(
                encoding="ascii"
            ).strip()

            if kernel_limit != str(self.max_pids):
                raise RuntimeError(
                    f"Kernel pids.max mismatch: expected {self.max_pids}, "
                    f"received {kernel_limit!r}"
                )

            proc_cgroup = Path(f"/proc/{agent_pid}/cgroup").read_text(
                encoding="utf-8"
            )
            unified_entry = next(
                (
                    line.partition("::")[2]
                    for line in proc_cgroup.splitlines()
                    if line.startswith("0::")
                ),
                None,
            )

            members = _cgroup_pids(control_group)

            if unified_entry != control_group or agent_pid not in members:
                raise RuntimeError(
                    "Agent process is not a member of its verified cgroup"
                )

            # Verify the real kernel state, not just the requested configuration.
            deadline = time.monotonic() + 1.0
            identity: ProcessIdentity | None = None
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    break
                try:
                    fields = _read_status_fields(agent_pid)
                    proc_record = parse_proc_status(agent_pid)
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

            if identity != (agent_pid, expected_starttime):
                raise RuntimeError(
                    "Agent process identity does not match the bootstrap handshake"
                )
            assert identity is not None

            assert connection is not None
            connection.sendall(b"GO\n")
            connection.close()
            connection = None

            return AgentProcess(
                process=process,
                agent_pid=agent_pid,
                process_identity=identity,
                uid=self.account.pw_uid,
                gid=self.account.pw_gid,
                command=argv,
                unit_name=unit_name,
                control_group=control_group,
                systemctl_path=self.systemctl_path,
                max_pids=self.max_pids,
            )
        except Exception:
            if connection is not None:
                connection.close()

            try:
                _stop_unit(self.systemctl_path, unit_name)
            finally:
                if process.poll() is None:
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
            raise
