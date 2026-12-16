from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import pwd
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_SYSCALL_BY_ARCH = {
    "x86_64": 444,
    "aarch64": 444,
    "arm64": 444,
    "riscv64": 444,
}


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    required: bool
    detail: str


def _command_output(argv: list[str], timeout: float = 3.0) -> str | None:
    try:
        result = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def _systemd_version() -> int | None:
    binary = shutil.which("systemctl")
    if not binary:
        return None
    value = _command_output([binary, "show", "--property=Version", "--value"])
    if not value:
        value = _command_output([binary, "--version"])
        if value:
            value = value.split()[1] if len(value.split()) > 1 else ""
    try:
        return int(value.split(".", 1)[0]) if value else None
    except ValueError:
        return None


def _landlock_abi() -> int | None:
    if platform.system() != "Linux":
        return None
    number = LANDLOCK_SYSCALL_BY_ARCH.get(platform.machine().lower())
    if number is None:
        return None
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        result = libc.syscall(
            ctypes.c_long(number),
            ctypes.c_void_p(),
            ctypes.c_size_t(0),
            ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
        )
    except (AttributeError, OSError):
        return None
    return int(result) if result >= 0 else None


def _is_cgroup_v2() -> bool:
    try:
        mounts = Path("/proc/mounts").read_text(encoding="utf-8")
        controllers = Path("/sys/fs/cgroup/cgroup.controllers").read_text(
            encoding="ascii"
        ).split()
    except OSError:
        return False
    has_mount = any(
        len(fields := line.split()) >= 3 and fields[2] == "cgroup2"
        for line in mounts.splitlines()
    )
    return has_mount and "pids" in controllers


def _distro() -> str:
    try:
        data = platform.freedesktop_os_release()
        return data.get("PRETTY_NAME") or data.get("ID") or "Unknown Linux"
    except (AttributeError, OSError):
        return "Unknown Linux"


def collect_checks() -> list[Check]:
    is_linux = platform.system() == "Linux"
    checks: list[Check] = [
        Check("linux", is_linux, True, platform.system()),
    ]
    if not is_linux:
        return checks

    release = platform.release()
    checks.append(Check("kernel", bool(release), True, release or "unknown"))

    euid = os.geteuid() if hasattr(os, "geteuid") else -1
    checks.append(
        Check(
            "root_privileges",
            euid == 0,
            True,
            "running as root" if euid == 0 else "run the installer/preflight with sudo",
        )
    )

    for name in ("systemd-run", "systemctl", "setpriv"):
        path = shutil.which(name)
        checks.append(
            Check(name, path is not None, True, path or "not found in PATH")
        )

    systemd_version = _systemd_version()
    checks.append(
        Check(
            "systemd_version",
            systemd_version is not None and systemd_version >= 243,
            True,
            (
                f"systemd {systemd_version}"
                if systemd_version is not None
                else "system systemd manager/version not detected"
            )
            + " (NODUS requires >= 243 for configured unit properties)",
        )
    )

    cgroup_v2 = _is_cgroup_v2()
    checks.append(
        Check(
            "cgroup_v2_pids",
            cgroup_v2,
            True,
            "unified cgroup v2 with pids controller"
            if cgroup_v2
            else "cgroup v2 or its pids controller is unavailable",
        )
    )

    abi = _landlock_abi()
    checks.append(
        Check(
            "landlock_abi",
            abi is not None and abi >= 1,
            True,
            f"Landlock ABI {abi}" if abi is not None else "Landlock syscall unavailable",
        )
    )

    try:
        account = pwd.getpwnam("nodus-agent")
        account_ok = account.pw_uid != 0
        account_detail = f"uid={account.pw_uid}, gid={account.pw_gid}"
    except KeyError:
        account_ok = False
        account_detail = "nodus-agent account is not installed (installer can create it)"
    checks.append(
        Check("agent_account", account_ok, False, account_detail)
    )

    checks.append(
        Check("distribution", True, False, _distro())
    )
    return checks


def build_report() -> dict[str, Any]:
    checks = collect_checks()
    required = [item for item in checks if item.required]
    return {
        "product": "NODUS",
        "platform": platform.platform(),
        "ready": all(item.ok for item in required),
        "checks": [asdict(item) for item in checks],
        "summary": {
            "passed": sum(item.ok for item in checks),
            "failed_required": sum(not item.ok for item in required),
            "warnings": sum(not item.ok for item in checks if not item.required),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check whether this Linux host supports the NODUS agent runtime."
    )
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.add_argument(
        "--require-runtime",
        action="store_true",
        help="return exit status 1 if required runtime capabilities are missing",
    )
    args = parser.parse_args()
    report = build_report()

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"NODUS host preflight — {report['platform']}")
        for item in report["checks"]:
            marker = "PASS" if item["ok"] else ("FAIL" if item["required"] else "WARN")
            print(f"[{marker}] {item['name']}: {item['detail']}")
        state = "READY" if report["ready"] else "NOT READY"
        print(
            f"\n{state}: {report['summary']['passed']} checks passed; "
            f"{report['summary']['failed_required']} required checks failed."
        )

    return 1 if args.require_runtime and not report["ready"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
