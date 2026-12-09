from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any


@dataclass
class OperationRecord:
    operation_id: str
    agent_id: str
    tool_name: str
    target_summary: str | None
    started_at_monotonic: float
    started_at_wall: float
    status: str = "running"
    ended_at_monotonic: float | None = None
    ended_at_wall: float | None = None
    result_summary: Any = None
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


class OperationTracker:
    def __init__(
        self,
        agent_id: str,
        agent_pid: int | None = None,
        agent_identity: Any = None,
    ):
        self.agent_id = agent_id
        self.agent_pid = agent_pid
        self.agent_identity = agent_identity
        self.operations: dict[str, OperationRecord] = {}

    def start_operation(
        self,
        tool_name: str,
        target_summary: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        op_id = f"op_{uuid.uuid4().hex[:12]}"
        record = OperationRecord(
            operation_id=op_id,
            agent_id=self.agent_id,
            tool_name=tool_name,
            target_summary=target_summary,
            started_at_monotonic=time.monotonic(),
            started_at_wall=time.time(),
            metadata=dict(metadata) if metadata else {},
        )
        self.operations[op_id] = record
        return op_id

    def end_operation(
        self,
        operation_id: str,
        status: str = "ok",
        result_summary: Any = None,
        error: str | None = None,
    ) -> OperationRecord | None:
        record = self.operations.get(operation_id)
        if record is None:
            return None

        record.status = status
        record.ended_at_monotonic = time.monotonic()
        record.ended_at_wall = time.time()
        record.result_summary = result_summary
        record.error = error
        return record

    def active_operations(
        self, at_monotonic: float | None = None
    ) -> list[OperationRecord]:
        t = time.monotonic() if at_monotonic is None else at_monotonic
        active: list[OperationRecord] = []
        for op in self.operations.values():
            end_t = (
                op.ended_at_monotonic
                if op.ended_at_monotonic is not None
                else t
            )
            if op.started_at_monotonic <= t <= end_t:
                active.append(op)
        return active