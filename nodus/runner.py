from __future__ import annotations

import os
import signal
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from nodus.agent.launcher import AgentLauncher, AgentProcess
from nodus.enforcement.boundary import BoundaryConfig
from nodus.enforcement.dmz import DMZSession
from nodus.enforcement.gate import ExecutionGate
from nodus.enforcement.kernel_confinement import (
    KernelConfinementConfig,
    KernelConfinementSession,
)
from nodus.enforcement.staging import StagingSession
from nodus.policy.engine import PolicyConfig, evaluate_event
from nodus.telemetry.forensic_log import ForensicEventWriter
from nodus.workspace import WorkspaceManager, WorkspaceTransaction


class NodusRuntime:
    """Single end-to-end active-only runtime with automatic revert on stop/exit."""

    def __init__(
        self,
        *,
        agent_id: str,
        live_workspace: str | Path,
        jsonl_path: str | Path | None = None,
        policy_config: PolicyConfig | None = None,
        boundary_config: BoundaryConfig | None = None,
        kernel_config: KernelConfinementConfig | None = None,
        process_identity: tuple[int, int] | None = None,
    ) -> None:
        self.agent_id = agent_id
        self.live_workspace = Path(live_workspace).resolve()
        self.policy_config = policy_config or PolicyConfig()
        self.boundary_config = boundary_config or BoundaryConfig(
            workspace_dir=str(self.live_workspace)
        )
        self.kernel_config = kernel_config or KernelConfinementConfig(
            allowed_read_paths=(str(self.live_workspace),),
            allowed_write_paths=(str(self.live_workspace),),
            allowed_ports=self.boundary_config.allowed_outbound_ports,
        )

        self.gate = ExecutionGate(policy_config=self.policy_config)
        self.staging = StagingSession(
            live_workspace=self.live_workspace,
            agent_id=self.agent_id,
            gate=self.gate,
        )
        self.dmz = DMZSession(
            agent_id=self.agent_id,
            boundary_config=self.boundary_config,
        )
        self.kernel = KernelConfinementSession(
            agent_id=self.agent_id,
            config=self.kernel_config,
        )
        self.forensic = ForensicEventWriter(jsonl_path=jsonl_path)

        pid = os.getpid()
        self.process_identity = process_identity or (pid, 0)
        self.active = False
        self.agent_user = "nodus-agent"
        self.agent_launcher: AgentLauncher | None = None
        self.agent_processes: list[AgentProcess] = []
        self.workspace_manager: WorkspaceManager | None = None
        self.workspace_transaction = WorkspaceTransaction()
        self.workspace_session = None
        self.agent_workspace: Path | None = None
        self._prev_sigint: Any = None
        self._prev_sigterm: Any = None

    def _handle_signal(self, signum: int, _frame: Any) -> None:
        self.stop_and_revert(reason=f"signal_{signum}")
        raise SystemExit(128 + signum)

    def start(self) -> None:
        if self.active:
            return
        self.staging.start()
        self.agent_launcher = AgentLauncher(
            self.agent_user, max_pids=self.boundary_config.max_pids
        )
        self.workspace_manager = WorkspaceManager()
        self.workspace_session = self.workspace_manager.create(
            self.live_workspace,
            self.agent_launcher.account.pw_uid,
            self.agent_launcher.account.pw_gid,
        )
        self.agent_workspace = self.workspace_session.workspace
        self.dmz.activate()
        caps = self.kernel.activate()
        self.active = True

        self._prev_sigint = signal.signal(signal.SIGINT, self._handle_signal)
        self._prev_sigterm = signal.signal(signal.SIGTERM, self._handle_signal)

        self.forensic.log_run_start(
            agent_id=self.agent_id,
            details={
                "workspace": str(self.agent_workspace),
                "source_workspace": str(self.live_workspace),
                "workspace_session_id": self.workspace_session.session_id,
                "scratch_dir": str(self.staging.scratch_dir),
                "landlock_sysfs_present": caps.get("landlock_sysfs_present"),
            },
        )

    def run_action(
        self,
        *,
        action_type: str,
        event_payload: dict[str, Any],
        stage_fn: Callable[[Path, str], Any],
        promote_rel_paths: list[str] | None = None,
        remote_ip: str | None = None,
        remote_port: int | None = None,
    ) -> Any:
        if not self.active:
            raise RuntimeError("NodusRuntime is not active; fail-closed")

        if remote_ip is not None or remote_port is not None:
            net_check = self.dmz.check_network(remote_ip, remote_port)
            if not net_check["allowed"]:
                merged = {
                    **event_payload,
                    "event_type": "network",
                    "remote_ip": remote_ip,
                    "remote_port": remote_port,
                    "outcome": event_payload.get("outcome", "denied"),
                }
                self._record_gate_outcome(
                    action_type=action_type,
                    event_payload=merged,
                    target=f"{remote_ip}:{remote_port}",
                    allowed=False,
                    operation_id=None,
                    rule_id="POL-NET-EGRESS",
                    decision="deny",
                    os_outcome="denied",
                    mismatch=False,
                )
                raise PermissionError(f"Network egress blocked by DMZ: {net_check['reason']}")

        target_path = event_payload.get("resolved_path") or event_payload.get("raw_path")
        if target_path:
            path_check = self.dmz.check_path(str(target_path))
            if not path_check["allowed"]:
                event_payload = {
                    **event_payload,
                    "zone": path_check["zone"],
                    "resolved_path": path_check.get("resolved_path", str(target_path)),
                    "boundary_denied": True,
                    "boundary_reason": path_check["reason"],
                }

        try:
            result = self.staging.run_staged(
                action_type=action_type,
                event_payload=event_payload,
                stage_fn=stage_fn,
                promote_rel_paths=promote_rel_paths,
            )
            rec = self.gate.records[-1]
            self._record_gate_outcome(
                action_type=action_type,
                event_payload=event_payload,
                target=str(target_path) if target_path else action_type,
                allowed=True,
                operation_id=rec.operation_id,
                rule_id=rec.evaluation.rule_id,
                decision=rec.evaluation.decision,
                os_outcome=rec.evaluation.os_outcome or "allowed",
                mismatch=rec.evaluation.policy_vs_os_mismatch,
            )
            return result
        except Exception as exc:
            rec = self.gate.records[-1] if self.gate.records else None
            op_id = rec.operation_id if rec else None
            rule_id = rec.evaluation.rule_id if rec else "POL-GATE-FAILCLOSED"
            decision = rec.evaluation.decision if rec else "deny"
            mismatch = rec.evaluation.policy_vs_os_mismatch if rec else False
            self._record_gate_outcome(
                action_type=action_type,
                event_payload=event_payload,
                target=str(target_path) if target_path else action_type,
                allowed=False,
                operation_id=op_id,
                rule_id=rule_id,
                decision=decision,
                os_outcome="denied",
                mismatch=mismatch,
                extra={"error": str(exc)},
            )
            raise

    def launch_agent(
        self,
        command: Sequence[str],
        *,
        event_payload: dict[str, Any] | None = None,
        env: Mapping[str, str] | None = None,
        stdin: int | None = subprocess.DEVNULL,
        stdout: int | None = None,
        stderr: int | None = None,
    ) -> AgentProcess:
        """Launch an agent through the policy gate as nodus-agent."""
        if not self.active:
            raise RuntimeError("NodusRuntime is not active; fail-closed")
        if isinstance(command, (str, bytes)):
            raise TypeError("command must be a sequence of arguments")

        argv = tuple(command)
        if not argv or any(not isinstance(arg, str) or not arg for arg in argv):
            raise ValueError("command must contain non-empty string arguments")

        if self.agent_launcher is None:
            self.agent_launcher = AgentLauncher(
                self.agent_user,
                max_pids=self.boundary_config.max_pids,
            )

        def launch_in_stage(stage_dir: Path, operation_id: str) -> AgentProcess:
            os.chmod(stage_dir, 0o711)
            workspace = self.agent_workspace
            if workspace is None:
                raise RuntimeError("isolated project workspace is unavailable")
            process = self.agent_launcher.launch(
                argv, cwd=workspace, env=env,
                stdin=stdin, stdout=stdout, stderr=stderr,
            )
            self.agent_processes.append(process)
            return process

        payload = {
            **(event_payload or {}),
            "event_type": "process",
            "exe_path": argv[0],
            "correlation_status": "correlated",
        }
        process = self.run_action(
            action_type="agent_execution",
            event_payload=payload,
            stage_fn=launch_in_stage,
        )

        # Record the verified identity of the actual launched agent,
        # rather than the identity of the NODUS runtime process.
        gate_record = self.gate.records[-1]
        account = self.agent_launcher.account

        try:
            self.forensic.emit(
                self.forensic.build_record(
                    event_type="agent_process_started",
                    agent_id=self.agent_id,
                    operation_id=gate_record.operation_id,
                    correlation_status="correlated",
                    correlation_reason="agent_launcher_verified",
                    process_identity=process.process_identity,
                    pid=process.pid,
                    exe_path=argv[0],
                    target="agent_execution",
                    policy_decision=gate_record.evaluation.decision,
                    rule_id=gate_record.evaluation.rule_id,
                    os_outcome="started",
                    policy_vs_os_mismatch=(
                        gate_record.evaluation.policy_vs_os_mismatch
                    ),
                    session_active=self.active,
                    uncertain=False,
                    extra={
                        "action_type": "agent_execution",
                        "agent_uid": account.pw_uid,
                        "agent_gid": account.pw_gid,
                    },
                )
            )
        except Exception:
            # Do not leave an unrecorded agent running if forensic
            # recording fails.
            try:
                process.terminate()
            finally:
                if process in self.agent_processes:
                    self.agent_processes.remove(process)
            raise

        return process

    def record_uncorrelated_observation(
        self,
        *,
        event_type: str,
        target: str | None,
        os_outcome: str | None,
        reason: str = "no_matching_operation_window",
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload = {
            "event_type": event_type,
            "resolved_path": target,
            "outcome": os_outcome,
            "correlation_status": "uncorrelated",
            "correlation_reason": reason,
            **(extra or {}),
        }
        ev = evaluate_event(payload, self.policy_config)
        return self.forensic.emit(
            self.forensic.build_record(
                event_type=event_type,
                agent_id=self.agent_id,
                operation_id=None,
                correlation_status="uncorrelated",
                correlation_reason=reason,
                process_identity=self.process_identity,
                pid=self.process_identity[0],
                target=target,
                policy_decision=ev.decision,
                rule_id=ev.rule_id,
                os_outcome=os_outcome,
                policy_vs_os_mismatch=ev.policy_vs_os_mismatch,
                session_active=self.active,
                uncertain=True,
                extra=extra,
            )
        )

    def _record_gate_outcome(
        self,
        *,
        action_type: str,
        event_payload: dict[str, Any],
        target: str,
        allowed: bool,
        operation_id: str | None,
        rule_id: str,
        decision: str,
        os_outcome: str,
        mismatch: bool,
        extra: dict[str, Any] | None = None,
    ) -> None:
        corr_status = event_payload.get("correlation_status") or (
            "correlated" if operation_id else "uncorrelated"
        )
        corr_reason = event_payload.get("correlation_reason") or (
            f"matched_window_and_lineage:{action_type}"
            if corr_status == "correlated"
            else "no_matching_operation_window"
        )
        self.forensic.emit(
            self.forensic.build_record(
                event_type=event_payload.get("event_type", action_type),
                agent_id=self.agent_id,
                operation_id=operation_id,
                correlation_status=corr_status,
                correlation_reason=corr_reason,
                process_identity=self.process_identity,
                pid=self.process_identity[0],
                exe_path=event_payload.get("exe_path"),
                target=target,
                policy_decision=decision,
                rule_id=rule_id,
                os_outcome=os_outcome,
                policy_vs_os_mismatch=mismatch,
                session_active=self.active,
                uncertain=(corr_status != "correlated" or not self.active),
                extra={"action_type": action_type, "allowed": allowed, **(extra or {})},
            )
        )

    def stop_and_revert(self, reason: str = "run_stopped") -> None:
        if (
            not self.active
            and self.staging.scratch_dir is None
            and not self.agent_processes
        ):
            return

        self.active = False
        termination_errors: list[str] = []
        for agent in reversed(self.agent_processes):
            try:
                # The leader may have exited while detached descendants
                # remain alive in its cgroup. Always stop the complete service cgroup.
                agent.terminate()
            except Exception as exc:
                termination_errors.append(
                    f"pid={agent.pid}: {type(exc).__name__}: {exc}"
                )

        self.agent_processes.clear()
        if self.workspace_session is not None:
            self.workspace_transaction.recover(self.workspace_session)
        self.staging.stop_and_revert()
        self.dmz.deactivate_and_revert(reason=reason)
        self.kernel.deactivate_and_revert(reason=reason)
        self.forensic.log_run_stop_and_revert(
            agent_id=self.agent_id,
            reason=reason,
            details={
                "timestamp_mono": round(time.monotonic(), 4),
                "agent_termination_errors": termination_errors,
            },
        )
        if self._prev_sigint is not None:
            signal.signal(signal.SIGINT, self._prev_sigint)
            self._prev_sigint = None
        if self._prev_sigterm is not None:
            signal.signal(signal.SIGTERM, self._prev_sigterm)
            self._prev_sigterm = None

    def review_workspace(self):
        if self.workspace_session is None:
            raise RuntimeError("no workspace session is active")
        self.workspace_transaction.recover(self.workspace_session)
        return self.workspace_transaction.review(self.workspace_session)

    def apply_workspace_changes(self, approved_digest: str):
        if self.workspace_session is None:
            raise RuntimeError("no workspace session is active")
        self.workspace_transaction.recover(self.workspace_session)
        return self.workspace_transaction.apply(self.workspace_session, approved_digest)

    def destroy_workspace(self) -> None:
        if self.workspace_session is not None and self.workspace_manager is not None:
            self.workspace_manager.destroy(self.workspace_session)
            self.workspace_session = None
            self.agent_workspace = None

    def __enter__(self) -> "NodusRuntime":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, _tb: Any) -> None:
        reason = "run_completed" if exc is None else f"run_error:{exc_type.__name__}"
        self.stop_and_revert(reason=reason)