
from __future__ import annotations

import argparse
import ctypes
import errno
import os
import platform
import shutil
import socket
import stat
import sys
from pathlib import Path


# Linux Landlock syscall numbers (x86_64 and aarch64).
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446

LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_RULE_PATH_BENEATH = 1

PR_SET_NO_NEW_PRIVS = 38

# Filesystem access rights.
EXECUTE = 1 << 0
WRITE_FILE = 1 << 1
READ_FILE = 1 << 2
READ_DIR = 1 << 3
REMOVE_DIR = 1 << 4
REMOVE_FILE = 1 << 5
MAKE_CHAR = 1 << 6
MAKE_DIR = 1 << 7
MAKE_REG = 1 << 8
MAKE_SOCK = 1 << 9
MAKE_FIFO = 1 << 10
MAKE_BLOCK = 1 << 11
MAKE_SYM = 1 << 12
REFER = 1 << 13
TRUNCATE = 1 << 14

BASE_RIGHTS = (1 << 13) - 1


class RulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
    ]


class PathBeneathAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
        ("reserved", ctypes.c_int32),
    ]


libc = ctypes.CDLL("libc.so.6", use_errno=True)


def syscall(number: int, *args: object) -> int:
    result = libc.syscall(number, *args)
    if result < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return int(result)


def query_abi() -> int:
    if platform.system() != "Linux":
        raise RuntimeError("Landlock requires Linux")

    return syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        ctypes.c_void_p(),
        ctypes.c_size_t(0),
        ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
    )


def rights_for_abi(abi: int) -> int:
    rights = BASE_RIGHTS

    if abi >= 2:
        rights |= REFER

    if abi >= 3:
        rights |= TRUNCATE

    return rights


def add_path_rule(
    ruleset_fd: int,
    path: Path,
    allowed_access: int,
    handled_access: int,
) -> None:
    resolved = path.resolve(strict=True)

    flags = getattr(os, "O_PATH", None)
    if flags is None:
        raise RuntimeError("This Python/Linux environment lacks O_PATH")

    flags |= os.O_CLOEXEC

    fd = os.open(resolved, flags)

    try:
        # READ_DIR applies to directories, not regular files.
        effective_access = allowed_access & handled_access

        if not resolved.is_dir():
            effective_access &= ~READ_DIR

        attr = PathBeneathAttr(
            allowed_access=effective_access,
            parent_fd=fd,
            reserved=0,
        )

        try:
            syscall(
                SYS_LANDLOCK_ADD_RULE,
                ctypes.c_int(ruleset_fd),
                ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                ctypes.byref(attr),
                ctypes.c_uint32(0),
            )
        except OSError as exc:
            raise OSError(
                exc.errno,
                f"Landlock ADD_RULE failed for {resolved}: {exc.strerror}",
            ) from exc
    finally:
        os.close(fd)


def runtime_read_paths() -> list[Path]:
    """
    Read-only operating-system paths required by ordinary Linux programs.

    /usr includes system executables, libraries and Python installations.
    These paths are not writable under this policy.
    """
    candidates = [
        "/usr",
        "/bin",
        "/lib",
        "/lib64",
        "/etc/ssl",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/nsswitch.conf",
        "/etc/ld.so.cache",
        "/dev/null",
        "/dev/urandom",
        "/dev/random",
    ]

    result = []

    for item in candidates:
        path = Path(item)

        if path.exists():
            result.append(path.resolve(strict=True))

    return result


def install_landlock(
    workspace: Path,
    executable: Path,
    extra_read_paths: list[Path],
) -> dict[str, int]:
    if os.geteuid() == 0:
        raise PermissionError(
            "Landlock bootstrap must run as the unprivileged agent account"
        )

    workspace = workspace.resolve(strict=True)

    if not workspace.is_dir():
        raise NotADirectoryError(str(workspace))

    if workspace.stat().st_uid != os.geteuid():
        raise PermissionError("Agent workspace is not owned by the agent UID")

    abi = query_abi()
    handled = rights_for_abi(abi)

    ruleset_attr = RulesetAttr(handled_access_fs=handled)

    ruleset_fd = syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        ctypes.byref(ruleset_attr),
        ctypes.sizeof(ruleset_attr),
        ctypes.c_uint32(0),
    )

    try:
        # Runtime paths remain readable and executable.
        # Dynamic child-execution policy requires a separate enforcement layer.
        read_access = READ_FILE | READ_DIR | EXECUTE

        paths = runtime_read_paths()
        paths.extend(extra_read_paths)

        unique_paths = {
            str(path.resolve(strict=True)): path.resolve(strict=True)
            for path in paths
        }

        for path in unique_paths.values():
            add_path_rule(
                ruleset_fd,
                path,
                read_access,
                handled,
            )

        # Only the executable explicitly approved by NODUS can execute.
        approved_executable = executable.resolve(strict=True)
        add_path_rule(
            ruleset_fd,
            approved_executable,
            READ_FILE | EXECUTE,
            handled,
        )

        # Workspace: full ordinary filesystem access.
        # Device-node creation is intentionally excluded.
        workspace_access = handled & ~(MAKE_CHAR | MAKE_BLOCK | REFER)

        add_path_rule(
            ruleset_fd,
            workspace,
            workspace_access,
            handled,
        )

        # Landlock requires no_new_privs or suitable privilege.
        with open("/proc/self/status", encoding="utf-8") as status_file:
            status = status_file.read()

        if "NoNewPrivs:\t1" not in status:
            raise RuntimeError("NoNewPrivs is not active before Landlock")

        syscall(
            SYS_LANDLOCK_RESTRICT_SELF,
            ctypes.c_int(ruleset_fd),
            ctypes.c_uint32(0),
        )

    finally:
        os.close(ruleset_fd)

    return {
        "landlock_abi": abi,
        "handled_access_fs": handled,
    }


def main() -> None:
    parser = argparse.ArgumentParser()

    parser.add_argument("--workspace", required=True)
    parser.add_argument("--exec-path", required=True)
    parser.add_argument("--read", action="append", default=[])
    parser.add_argument("command", nargs=argparse.REMAINDER)

    args = parser.parse_args()

    command = args.command

    if command and command[0] == "--":
        command = command[1:]

    if not command:
        raise ValueError("Missing agent command")

    executable = Path(args.exec_path).resolve(strict=True)
    workspace = Path(args.workspace).resolve(strict=True)
    extra_read_paths = [Path(item) for item in args.read]

    pid = os.getpid()

    stat_data = Path("/proc/self/stat").read_text(encoding="ascii")
    closing_bracket = stat_data.rfind(")")
    starttime = int(stat_data[closing_bracket + 2:].split()[19])

    status = Path("/proc/self/status").read_text(encoding="ascii")
    status_fields = {
        line.partition(":")[0]: line.partition(":")[2].strip()
        for line in status.splitlines()
        if ":" in line
    }

    uid_fields = status_fields.get("Uid", "").split()
    gid_fields = status_fields.get("Gid", "").split()

    if (
        len(uid_fields) < 2
        or len(gid_fields) < 2
        or status_fields.get("NoNewPrivs") != "1"
    ):
        raise RuntimeError("Bootstrap process security identity is invalid")

    result = install_landlock(
        workspace=workspace,
        executable=executable,
        extra_read_paths=extra_read_paths,
    )

    # Confirm enforcement to the parent through the service readiness socket.
    ready_socket_path = os.environ.pop(
        "NODUS_LANDLOCK_READY_SOCKET", None
    )
    if not ready_socket_path:
        raise RuntimeError("Missing NODUS Landlock readiness socket")

    handshake = (
        f"LANDLOCK_READY:{result['landlock_abi']}:{pid}:{starttime}:"
        f"{int(uid_fields[1])}:{int(gid_fields[1])}:1\n"
    )

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as ready_socket:
        ready_socket.connect(ready_socket_path)
        ready_socket.sendall(handshake.encode("ascii"))

        acknowledgement = ready_socket.recv(16)
        if acknowledgement != b"GO\n":
            raise RuntimeError("Launcher did not approve process execution")

    os.execvpe(command[0], command, os.environ)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            f"NODUS Landlock bootstrap failed: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        raise SystemExit(125)
