from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any, Callable

from nodus.policy.engine import PolicyConfig, PolicyEvaluation, evaluate_event


class ExecutionDeniedError(PermissionError):
    def __init__(self, operation_id: str, evaluation: PolicyEvaluation) -> None:
        self.operation_id = operation_id
        self.evaluation = evaluation
        super().__init__(
            f"Operation {operation_id} denied [{evaluation.rule_id}]: {evaluation.reason}"
        )


@dataclass
class GateRecord:
    operation_id: str
    agent_id: str
    action_type: str
    allowed: bool
    evaluation: PolicyEvaluation
    result: Any = None
    error: str | None = None


class ExecutionGate:
    """Single pre-action checkpoint that fails closed if policy evaluation fails."""

    def __init__(self, policy_config: PolicyConfig | None = None) -> None:
        self.policy_config = policy_config or PolicyConfig()
        self.records: list[GateRecord] = []

    def execute(
        self,
        *,
        agent_id: str,
        action_type: str,
        event_payload: dict[str, Any],
        handler: Callable[[str], Any],
    ) -> Any:
        operation_id = f"op_{uuid.uuid4().hex[:12]}"
        enriched_event = {
            **event_payload,
            "agent_id": agent_id,
            "operation_id": operation_id,
            "correlation_status": event_payload.get("correlation_status", "correlated"),
        }

        try:
            evaluation = evaluate_event(enriched_event, self.policy_config)
        except Exception as exc:
            # Fail closed: any policy engine error blocks execution
            fallback_eval = PolicyEvaluation(
                decision="deny",
                rule_id="POL-GATE-FAILCLOSED",
                severity="critical",
                reason=f"Policy evaluation error (fail-closed): {exc}",
                os_outcome="blocked_before_exec",
                policy_vs_os_mismatch=False,
                matched_rules=["POL-GATE-FAILCLOSED"],
            )
            self.records.append(
                GateRecord(
                    operation_id=operation_id,
                    agent_id=agent_id,
                    action_type=action_type,
                    allowed=False,
                    evaluation=fallback_eval,
                    error=str(exc),
                )
            )
            raise ExecutionDeniedError(operation_id, fallback_eval) from exc

        if evaluation.decision == "deny":
            self.records.append(
                GateRecord(
                    operation_id=operation_id,
                    agent_id=agent_id,
                    action_type=action_type,
                    allowed=False,
                    evaluation=evaluation,
                )
            )
            raise ExecutionDeniedError(operation_id, evaluation)

        result = handler(operation_id)
        self.records.append(
            GateRecord(
                operation_id=operation_id,
                agent_id=agent_id,
                action_type=action_type,
                allowed=True,
                evaluation=evaluation,
                result=result,
            )
        )
        return result