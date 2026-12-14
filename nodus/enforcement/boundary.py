from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from nodus.telemetry.fs_telemetry import classify_path


@dataclass(frozen=True)
class BoundaryConfig:
    agent_user: str = "nodus-agent"
    workspace_dir: str = "/var/lib/nodus/workspace"
    protected_paths: tuple[str, ...] = ("/var/lib/nodus/protected",)
    canary_paths: tuple[str, ...] = ("/var/lib/nodus/canaries",)
    allowed_outbound_hosts: tuple[str, ...] = ()
    allowed_outbound_ports: tuple[int, ...] = (443,)
    max_pids: int = 64


def evaluate_path_boundary(raw_path: str, config: BoundaryConfig) -> dict[str, Any]:
    info = classify_path(
        raw_path=raw_path,
        workspace_dir=config.workspace_dir,
        protected_paths=list(config.protected_paths),
        canary_paths=list(config.canary_paths),
    )
    allowed = info["zone"] == "workspace" and info["resolve_error"] is None
    reason = (
        "within_workspace"
        if allowed
        else f"outside_workspace_or_restricted:zone={info['zone']},err={info['resolve_error']}"
    )
    return {"allowed": allowed, "reason": reason, **info}


def evaluate_network_boundary(
    remote_ip: str | None,
    remote_port: int | None,
    config: BoundaryConfig,
) -> dict[str, Any]:
    if not remote_ip or remote_port is None:
        return {"allowed": False, "reason": "missing_destination_metadata"}

    port_ok = remote_port in config.allowed_outbound_ports
    ip_ok = remote_ip in config.allowed_outbound_hosts
    allowed = bool(port_ok and ip_ok)
    reason = "allowlisted_destination" if allowed else f"blocked_egress:{remote_ip}:{remote_port}"
    return {
        "allowed": allowed,
        "reason": reason,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
    }