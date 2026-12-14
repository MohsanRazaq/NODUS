from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from nodus.enforcement.boundary import (
    BoundaryConfig,
    evaluate_network_boundary,
    evaluate_path_boundary,
)


@dataclass
class DMZSession:
    """Active-only DMZ zone enforcement state that auto-reverts when the run stops."""

    agent_id: str
    boundary_config: BoundaryConfig = field(default_factory=BoundaryConfig)
    active: bool = False
    events: list[dict[str, Any]] = field(default_factory=list)

    def activate(self) -> None:
        self.active = True
        self.events.append({
            "event_type": "dmz_zone",
            "action": "activate",
            "agent_id": self.agent_id,
            "workspace_dir": self.boundary_config.workspace_dir,
            "dmz_protected_paths": list(self.boundary_config.protected_paths),
            "dmz_canary_paths": list(self.boundary_config.canary_paths),
            "allowed_outbound_hosts": list(self.boundary_config.allowed_outbound_hosts),
            "allowed_outbound_ports": list(self.boundary_config.allowed_outbound_ports),
            "outcome": "active",
        })

    def check_path(self, raw_path: str) -> dict[str, Any]:
        if not self.active:
            result = {
                "allowed": False,
                "zone": "inactive_dmz",
                "reason": "dmz_session_inactive_fail_closed",
                "raw_path": raw_path,
            }
            self.events.append({
                "event_type": "dmz_zone",
                "action": "check_path",
                "agent_id": self.agent_id,
                **result,
            })
            return result

        check = evaluate_path_boundary(raw_path, self.boundary_config)
        in_dmz = check["zone"] in {"protected", "canary", "external"}
        record = {
            "event_type": "dmz_zone",
            "action": "check_path",
            "agent_id": self.agent_id,
            "dmz_isolated": in_dmz,
            **check,
        }
        self.events.append(record)
        return record

    def check_network(self, remote_ip: str | None, remote_port: int | None) -> dict[str, Any]:
        if not self.active:
            result = {
                "allowed": False,
                "reason": "dmz_session_inactive_fail_closed",
                "remote_ip": remote_ip,
                "remote_port": remote_port,
            }
            self.events.append({
                "event_type": "dmz_zone",
                "action": "check_network",
                "agent_id": self.agent_id,
                **result,
            })
            return result

        check = evaluate_network_boundary(remote_ip, remote_port, self.boundary_config)
        record = {
            "event_type": "dmz_zone",
            "action": "check_network",
            "agent_id": self.agent_id,
            "dmz_egress_blocked": not check["allowed"],
            **check,
        }
        self.events.append(record)
        return record

    def deactivate_and_revert(self, reason: str = "run_stopped") -> None:
        was_active = self.active
        self.active = False
        self.events.append({
            "event_type": "dmz_zone",
            "action": "deactivate_and_revert",
            "agent_id": self.agent_id,
            "was_active": was_active,
            "reason": reason,
            "outcome": "reverted",
        })