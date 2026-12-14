from __future__ import annotations
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from nodus.agent.tracker import OperationRecord, OperationTracker
if TYPE_CHECKING:
    from nodus.telemetry.fs_telemetry import FileTelemetryEvent
    from nodus.telemetry.net_telemetry import NetworkTelemetryEvent

@dataclass
class CorrelationResult:
    operation_id: str | None
    status: str  # "correlated", "uncorrelated", or "ambiguous"
    reason: str

class OperationCorrelator:
    def __init__(
        self,
        tracker:OperationTracker,
        grace_seconds:float=0.5,
        descendant_identities:set[Any] | None=None,
        ): 
        self.tracker=tracker
        self.grace_seconds=grace_seconds
        self.descendant_identities=descendant_identities or set ()
        
    def set_descendant_identities(self,identities:set[Any])->None:
        self.descendant_identities=set(identities)
        
    def _is_agent_related(self,proc_record:dict[str,Any])->bool:
        identity=proc_record.get("process_identity")
        pid = proc_record.get("PID")
        ppid = proc_record.get("PPID")

        if self.tracker.agent_identity is not None and identity == self.tracker.agent_identity:
            return True
        if self.tracker.agent_pid is not None and (pid == self.tracker.agent_pid or ppid == self.tracker.agent_pid):
            return True
        if identity is not None and identity in self.descendant_identities:
            return True
        return False
        
    
    def correlate(
        
        self,proc_record:dict[str,Any],
        event_monotonic:float|None=None,)->CorrelationResult:
        
        if event_monotonic is None:
            return CorrelationResult(
                operation_id=None,
                status="uncorrelated",
                reason="missing_event_timestamp",
            )

        if not self._is_agent_related(proc_record):
            return CorrelationResult(
                operation_id=None,
                status="uncorrelated",
                reason="process_not_agent_or_descendant",
            )

        candidates: list[OperationRecord] = []
        for op in self.tracker.operations.values():
            start = op.started_at_monotonic - self.grace_seconds
            end = (
                op.ended_at_monotonic
                if op.ended_at_monotonic is not None
                else event_monotonic
            ) + self.grace_seconds

            if start <= event_monotonic <= end:
                candidates.append(op)

        if len(candidates) == 1:
            op = candidates[0]
            return CorrelationResult(
                operation_id=op.operation_id,
                status="correlated",
                reason=f"matched_window_and_lineage:{op.tool_name}",
            )

        if len(candidates) > 1:
            return CorrelationResult(
                operation_id=None,
                status="ambiguous",
                reason=f"multiple_active_operations:{len(candidates)}",
            )

        return CorrelationResult(
            operation_id=None,
            status="uncorrelated",
            reason="no_matching_operation_window",
        )
        
def attach_correlation(
    event: FileTelemetryEvent | NetworkTelemetryEvent,
    correlator: OperationCorrelator | None,
) -> FileTelemetryEvent | NetworkTelemetryEvent:
    if correlator is None:
        event.operation_id = None
        event.correlation_status = "uncorrelated"
        event.correlation_reason = "no_correlator_configured"
        event.uncertainty_flag = True
        return event

    proc_stub = {
        "process_identity": event.process_identity,
        "PID": event.pid,
        "PPID": event.ppid,
    }
    result = correlator.correlate(proc_stub, event_monotonic=event.monotonic_ts)
    event.operation_id = result.operation_id
    event.correlation_status = result.status
    event.correlation_reason = result.reason
    if result.status != "correlated":
        event.uncertainty_flag = True
    return event
        
