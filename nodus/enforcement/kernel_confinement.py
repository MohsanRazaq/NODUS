from __future__ import annotations

import ctypes
import os
import platform
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable


PR_SET_NO_NEW_PRIVS = 38


@dataclass(frozen=True)
class KernelConfinementConfig:
    allowed_read_paths: tuple[str, ...] = ("/var/lib/nodus/workspace",)
    allowed_write_paths: tuple[str, ...] = ("/var/lib/nodus/workspace",)
    allowed_ports: tuple[int, ...] = (443,)
    enforce_no_new_privs: bool = True
    blocked_syscalls_hint: tuple[str, ...] = (
        "ptrace",
        "kexec_load",
        "init_module",
        "finit_module",
        "unshare",
        "mount",
    )


def probe_linux_confinement_capabilities() -> dict[str, Any]:
    is_linux = platform.system() == "Linux"
    release = platform.release() if is_linux else None
    has_prctl = hasattr(ctypes, "CDLL") and is_linux
    has_auditctl = shutil.which("auditctl") is not None if is_linux else False
    has_nft = shutil.which("nft") is not None if is_linux else False
    has_iptables = shutil.which("iptables") is not None if is_linux else False

    landlock_fs_hint = Path("/sys/kernel/security/landlock").exists() if is_linux else False

    return {
        "platform": platform.system(),
        "kernel_release": release,
        "prctl_available": has_prctl,
        "landlock_sysfs_present": landlock_fs_hint,
        "tools_present": {
            "auditctl": has_auditctl,
            "nft": has_nft,
            "iptables": has_iptables,
        },
        "honest_note": (
            "Kernel confinement requires OS/systemd/Landlock/seccomp enforcement outside Python; "
            "unconfirmed kernel features are flagged rather than assumed active."
        ),
    }


def apply_no_new_privs_in_child() -> None:
    """Best-effort preexec_fn for child processes on Linux to block privilege gain."""
    if platform.system() != "Linux":
        return
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    rc = libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


@dataclass
class KernelConfinementSession:
    """Active-only kernel confinement controller that auto-reverts on stop."""

    agent_id: str
    config: KernelConfinementConfig = field(default_factory=KernelConfinementConfig)
    active: bool = False
    capabilities: dict[str, Any] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)

    def activate(self) -> dict[str, Any]:
        self.capabilities = probe_linux_confinement_capabilities()
        self.active = True
        record = {
            "event_type": "kernel_confinement",
            "action": "activate",
            "agent_id": self.agent_id,
            "allowed_read_paths": list(self.config.allowed_read_paths),
            "allowed_write_paths": list(self.config.allowed_write_paths),
            "allowed_ports": list(self.config.allowed_ports),
            "enforce_no_new_privs": self.config.enforce_no_new_privs,
            "blocked_syscalls_hint": list(self.config.blocked_syscalls_hint),
            "capabilities": self.capabilities,
            "outcome": "active",
        }
        self.events.append(record)
        return record

    def get_subprocess_hook(self) -> Callable[[], None] | None:
        if self.active and self.config.enforce_no_new_privs and self.capabilities.get("prctl_available"):
            return apply_no_new_privs_in_child
        return None

    def record_enforcement_observation(
        self,
        *,
        operation_id: str | None,
        mechanism: str,
        target: str,
        os_outcome: str,
        uncertain: bool = False,
    ) -> dict[str, Any]:
        record = {
            "event_type": "kernel_confinement",
            "action": "observe",
            "agent_id": self.agent_id,
            "operation_id": operation_id,
            "correlation_status": "correlated" if operation_id else "uncorrelated",
            "mechanism": mechanism,
            "target": target,
            "os_outcome": os_outcome,
            "session_active": self.active,
            "uncertainty_flag": uncertain or (not self.active),
        }
        self.events.append(record)
        return record

    def deactivate_and_revert(self, reason: str = "run_stopped") -> dict[str, Any]:
        was_active = self.active
        self.active = False
        record = {
            "event_type": "kernel_confinement",
            "action": "deactivate_and_revert",
            "agent_id": self.agent_id,
            "was_active": was_active,
            "reason": reason,
            "outcome": "reverted",
        }
        self.events.append(record)
        return record