from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class PolicyConfig:
    disallowed_executables: tuple[str, ...] = (
        "/bin/sh",
        "/bin/bash",
        "/usr/bin/nc",
        "/usr/bin/netcat",
        "/usr/bin/socat",
    )
    allowed_outbound_destinations: tuple[tuple[str, int], ...] = ()
    alert_on_uncorrelated_activity: bool = True
    flag_exec_changes: bool = True


@dataclass
class PolicyEvaluation:
    decision: str
    rule_id: str
    severity: str
    reason: str
    os_outcome: str | None = None
    policy_vs_os_mismatch: bool = False
    matched_rules: list[str] = field(default_factory=list)


def _extract_os_outcome(event: dict[str, Any]) -> str | None:
    for key in ("outcome", "enforcement_outcome", "os_outcome"):
        val = event.get(key)
        if isinstance(val, str) and val:
            return val
    return None


def _is_mismatch(decision: str, os_outcome: str | None) -> bool:
    if not os_outcome:
        return False
    normalized = os_outcome.lower()
    was_blocked = normalized in {"denied", "blocked", "eacces", "eperm", "err_blocked"}
    was_allowed = normalized in {"allowed", "connected", "ok", "succeeded"}

    if decision == "deny" and was_allowed:
        return True
    if decision == "allow" and was_blocked:
        return True
    return False


def evaluate_event(event: dict[str, Any], config: PolicyConfig) -> PolicyEvaluation:
    event_type = event.get("event_type", "process")
    os_outcome = _extract_os_outcome(event)
    triggered: list[tuple[str, str, str, str]] = []

    # 1. Protected or canary path access
    zone = event.get("zone")
    if zone in {"protected", "canary"}:
        triggered.append((
            "deny",
            f"POL-FS-{zone.upper()}",
            "critical" if zone == "protected" else "high",
            f"access_attempt_in_{zone}_zone:{event.get('resolved_path') or event.get('raw_path')}",
        ))

    if event.get("boundary_denied") is True and zone not in {"protected", "canary"}:
        triggered.append((
            "deny",
            "POL-FS-BOUNDARY",
            "high",
            f"workspace_boundary_violation:{event.get('boundary_reason', 'outside_workspace')}",
        ))

    # 2. Outbound network destination check
    if event_type == "network":
        remote_ip = event.get("remote_ip")
        remote_port = event.get("remote_port")
        dest = (remote_ip, remote_port)
        if remote_ip and remote_port is not None and dest not in config.allowed_outbound_destinations:
            triggered.append((
                "deny",
                "POL-NET-EGRESS",
                "high",
                f"unauthorized_outbound_destination:{remote_ip}:{remote_port}",
            ))

    # 3. Prohibited command / executable or execve() change
    exe_path = event.get("exe_path")
    if exe_path and exe_path in config.disallowed_executables:
        triggered.append((
            "deny",
            "POL-EXEC-PROHIBITED",
            "high",
            f"prohibited_executable:{exe_path}",
        ))

    if config.flag_exec_changes and event.get("exec_changed") is True:
        triggered.append((
            "alert",
            "POL-EXEC-CHANGED",
            "medium",
            f"process_image_changed_via_execve:pid={event.get('PID') or event.get('pid')}",
        ))

    # 4. Uncorrelated activity alert
    if config.alert_on_uncorrelated_activity and event.get("correlation_status") == "uncorrelated":
        triggered.append((
            "alert",
            "POL-CORR-UNCORRELATED",
            "low",
            f"activity_outside_tracked_operation:{event.get('correlation_reason', 'uncorrelated')}",
        ))

    if not triggered:
        mismatch = _is_mismatch("allow", os_outcome)
        return PolicyEvaluation(
            decision="allow",
            rule_id="POL-DEFAULT-ALLOW",
            severity="low",
            reason="matched_permitted_baseline",
            os_outcome=os_outcome,
            policy_vs_os_mismatch=mismatch,
            matched_rules=[],
        )

    # Precedence: deny > alert
    denies = [t for t in triggered if t[0] == "deny"]
    chosen = denies[0] if denies else triggered[0]
    decision, rule_id, severity, reason = chosen
    mismatch = _is_mismatch(decision, os_outcome)

    return PolicyEvaluation(
        decision=decision,
        rule_id=rule_id,
        severity=severity,
        reason=reason,
        os_outcome=os_outcome,
        policy_vs_os_mismatch=mismatch,
        matched_rules=[t[1] for t in triggered],
    )