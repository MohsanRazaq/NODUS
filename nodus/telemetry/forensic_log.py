from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


class ForensicEventWriter:
    """Appends correlated forensic records to JSONL and memory without SQLite."""

    def __init__(self, jsonl_path: str | Path | None = None) -> None:
        self.jsonl_path = Path(jsonl_path) if jsonl_path else None
        self.records: list[dict[str, Any]] = []

    def build_record(
        self,
        *,
        event_type: str,
        agent_id: str,
        operation_id: str | None,
        correlation_status: str | None = None,
        correlation_reason: str | None = None,
        process_identity: tuple[int, int] | list[int] | None = None,
        pid: int | None = None,
        ppid: int | None = None,
        exe_path: str | None = None,
        target: str | None = None,
        policy_decision: str | None = None,
        rule_id: str | None = None,
        os_outcome: str | None = None,
        policy_vs_os_mismatch: bool = False,
        session_active: bool = True,
        uncertain: bool = False,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        resolved_status = correlation_status or (
            "correlated" if operation_id else "uncorrelated"
        )
        resolved_reason = correlation_reason or (
            "matched_operation" if operation_id else "no_matching_operation_window"
        )
        is_uncertain = bool(
            uncertain
            or (resolved_status != "correlated")
            or (process_identity is None)
            or (not session_active)
        )

        record: dict[str, Any] = {
            "timestamp": _utc_now_iso(),
            "event_type": event_type,
            "agent_id": agent_id,
            "operation_id": operation_id,
            "correlation_status": resolved_status,
            "correlation_reason": resolved_reason,
            "process_identity": (
                list(process_identity) if isinstance(process_identity, tuple) else process_identity
            ),
            "pid": pid,
            "ppid": ppid,
            "exe_path": exe_path,
            "target": target,
            "policy_decision": policy_decision,
            "rule_id": rule_id,
            "os_outcome": os_outcome,
            "policy_vs_os_mismatch": policy_vs_os_mismatch,
            "session_active": session_active,
            "uncertainty_flag": is_uncertain,
        }
        if extra:
            record["details"] = extra
        return record

    def emit(self, record: dict[str, Any]) -> dict[str, Any]:
        self.records.append(record)
        if self.jsonl_path is not None:
            self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            with self.jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, default=str) + "\n")
        return record

    def log_run_start(self, *, agent_id: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.emit(
            self.build_record(
                event_type="run_lifecycle",
                agent_id=agent_id,
                operation_id=None,
                correlation_status="uncorrelated",
                correlation_reason="run_start_marker",
                os_outcome="active",
                session_active=True,
                uncertain=False,
                extra={"lifecycle": "start", **(details or {})},
            )
        )

    def log_run_stop_and_revert(
        self, *, agent_id: str, reason: str = "run_stopped", details: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return self.emit(
            self.build_record(
                event_type="run_lifecycle",
                agent_id=agent_id,
                operation_id=None,
                correlation_status="uncorrelated",
                correlation_reason="run_stop_revert_marker",
                os_outcome="reverted",
                session_active=False,
                uncertain=False,
                extra={"lifecycle": "stop_and_revert", "reason": reason, **(details or {})},
            )
        )