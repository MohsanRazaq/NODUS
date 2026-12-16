from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Any, Callable

from nodus.enforcement.gate import ExecutionGate
from nodus.policy.engine import PolicyConfig


class StagingSession:
    """Ephemeral scratch staging that discards on deny/error and cleans up on stop."""

    def __init__(
        self,
        *,
        live_workspace: str | Path,
        agent_id: str,
        policy_config: PolicyConfig | None = None,
        gate: ExecutionGate | None = None,
    ) -> None:
        self.live_workspace = Path(live_workspace).resolve()
        self.agent_id = agent_id
        self.gate = gate or ExecutionGate(policy_config=policy_config)
        self.scratch_dir: Path | None = None
        self.events: list[dict[str, Any]] = []

    def start(self) -> Path:
        self.live_workspace.mkdir(parents=True, exist_ok=True)
        self.scratch_dir = Path(tempfile.mkdtemp(prefix="nodus_cow_stage_", dir="/tmp"))
        self.events.append({
            "event_type": "staging_session",
            "action": "start",
            "agent_id": self.agent_id,
            "scratch_dir": str(self.scratch_dir),
            "outcome": "ok",
        })
        return self.scratch_dir

    def run_staged(
        self,
        *,
        action_type: str,
        event_payload: dict[str, Any],
        stage_fn: Callable[[Path, str], Any],
        promote_rel_paths: list[str] | None = None,
    ) -> Any:
        if self.scratch_dir is None:
            self.start()
        assert self.scratch_dir is not None
        scratch_dir = self.scratch_dir

        def _handler(operation_id: str) -> Any:
            staged_result = stage_fn(scratch_dir, operation_id)
            if promote_rel_paths:
                for rel in promote_rel_paths:
                    rel_path = Path(rel)
                    if rel_path.is_absolute() or ".." in rel_path.parts:
                        raise ValueError(f"Unsafe promotion path rejected: {rel}")
                    src = (scratch_dir / rel_path).resolve()
                    dst = (self.live_workspace / rel_path).resolve()
                    if not src.is_relative_to(scratch_dir.resolve()):
                        raise ValueError(f"Source escapes scratch staging: {rel}")
                    if not dst.is_relative_to(self.live_workspace):
                        raise ValueError(f"Destination escapes live workspace: {rel}")
                    if src.exists():
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src, dst)
            return staged_result

        try:
            result = self.gate.execute(
                agent_id=self.agent_id,
                action_type=action_type,
                event_payload=event_payload,
                handler=_handler,
            )
            rec = self.gate.records[-1]
            self.events.append({
                "event_type": "staging_operation",
                "operation_id": rec.operation_id,
                "agent_id": self.agent_id,
                "action_type": action_type,
                "policy_decision": rec.evaluation.decision,
                "rule_id": rec.evaluation.rule_id,
                "outcome": "promoted_or_completed",
            })
            return result
        except Exception as exc:
            self.discard_scratch(reason=f"blocked_or_failed:{type(exc).__name__}")
            raise

    def discard_scratch(self, reason: str = "policy_deny_or_error") -> None:
        if self.scratch_dir and self.scratch_dir.exists():
            shutil.rmtree(self.scratch_dir, ignore_errors=True)
        self.events.append({
            "event_type": "staging_session",
            "action": "discard_scratch",
            "agent_id": self.agent_id,
            "reason": reason,
            "outcome": "reverted",
        })

    def stop_and_revert(self) -> None:
        if self.scratch_dir and self.scratch_dir.exists():
            shutil.rmtree(self.scratch_dir, ignore_errors=True)
        self.scratch_dir = None
        self.events.append({
            "event_type": "staging_session",
            "action": "stop_and_revert",
            "agent_id": self.agent_id,
            "outcome": "reverted",
        })