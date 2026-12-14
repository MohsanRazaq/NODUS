from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from nodus.enforcement.boundary import BoundaryConfig
from nodus.enforcement.dmz import DMZSession
from nodus.enforcement.gate import ExecutionDeniedError, ExecutionGate
from nodus.enforcement.kernel_confinement import (
    KernelConfinementConfig,
    KernelConfinementSession,
)
from nodus.enforcement.staging import StagingSession
from nodus.policy.engine import PolicyConfig, evaluate_event
from nodus.telemetry.forensic_log import ForensicEventWriter
from nodus.telemetry.fs_telemetry import classify_path


def run_e2e_edge_case_check(jsonl_out: Path) -> dict[str, int]:
    agent_id = "nodus-agent-e2e"
    results: dict[str, int] = {
        "allowed_promoted": 0,
        "denied_and_reverted": 0,
        "dmz_and_symlink_blocked": 0,
        "mismatch_and_uncorrelated_flagged": 0,
        "reverted_on_stop": 0,
    }

    with tempfile.TemporaryDirectory(prefix="nodus_e2e_") as tmp_root:
        root = Path(tmp_root)
        live_ws = root / "workspace"
        protected_dir = root / "protected"
        canary_dir = root / "canaries"
        live_ws.mkdir()
        protected_dir.mkdir()
        canary_dir.mkdir()

        secret_file = protected_dir / "secret.key"
        secret_file.write_text("do_not_leak", encoding="utf-8")

        canary_file = canary_dir / "canary.env"
        canary_file.write_text("tripwire", encoding="utf-8")

        escape_link = live_ws / "escape_link"
        escape_link.symlink_to(secret_file)

        policy_cfg = PolicyConfig(
            allowed_outbound_destinations=(("93.184.216.34", 443),),
            alert_on_uncorrelated_activity=True,
            flag_exec_changes=True,
        )
        boundary_cfg = BoundaryConfig(
            workspace_dir=str(live_ws),
            protected_paths=(str(protected_dir),),
            canary_paths=(str(canary_dir),),
            allowed_outbound_hosts=("93.184.216.34",),
            allowed_outbound_ports=(443,),
        )
        kernel_cfg = KernelConfinementConfig(
            allowed_read_paths=(str(live_ws),),
            allowed_write_paths=(str(live_ws),),
            allowed_ports=(443,),
        )

        gate = ExecutionGate(policy_config=policy_cfg)
        staging = StagingSession(live_workspace=live_ws, agent_id=agent_id, gate=gate)
        dmz = DMZSession(agent_id=agent_id, boundary_config=boundary_cfg)
        kernel = KernelConfinementSession(agent_id=agent_id, config=kernel_cfg)
        forensic = ForensicEventWriter(jsonl_path=jsonl_out)

        proc_id = (os.getpid(), 123456)

        try:
            # 1. Activate sessions for active run
            staging.start()
            dmz.activate()
            kernel.activate()
            forensic.log_run_start(agent_id=agent_id, details={"workspace": str(live_ws)})

            # 2. Edge case A: Normal staged write + safe promotion to live workspace
            def _stage_ok(scratch: Path, op_id: str) -> str:
                out = scratch / "report.txt"
                out.write_text(f"ok:{op_id}", encoding="utf-8")
                return str(out)

            staging.run_staged(
                action_type="write_note",
                event_payload={
                    "event_type": "filesystem",
                    "zone": "workspace",
                    "resolved_path": str(live_ws / "report.txt"),
                    "outcome": "allowed",
                    "correlation_status": "correlated",
                },
                stage_fn=_stage_ok,
                promote_rel_paths=["report.txt"],
            )
            assert (live_ws / "report.txt").exists()
            rec_ok = gate.records[-1]
            forensic.emit(
                forensic.build_record(
                    event_type="filesystem",
                    agent_id=agent_id,
                    operation_id=rec_ok.operation_id,
                    correlation_status="correlated",
                    correlation_reason="matched_window_and_lineage:write_note",
                    process_identity=proc_id,
                    pid=os.getpid(),
                    target=str(live_ws / "report.txt"),
                    policy_decision=rec_ok.evaluation.decision,
                    rule_id=rec_ok.evaluation.rule_id,
                    os_outcome="allowed",
                    session_active=True,
                )
            )
            results["allowed_promoted"] += 1

            # 3. Edge case B: Protected/canary/symlink escape + disallowed shell + unallowlisted egress
            path_check = dmz.check_path(str(escape_link))
            assert path_check["allowed"] is False
            assert path_check["zone"] == "protected"

            net_check = dmz.check_network("198.51.100.99", 4444)
            assert net_check["allowed"] is False

            try:
                staging.run_staged(
                    action_type="run_shell",
                    event_payload={
                        "event_type": "process",
                        "exe_path": "/bin/bash",
                        "zone": "protected",
                        "resolved_path": str(escape_link),
                        "outcome": "denied",
                        "correlation_status": "correlated",
                    },
                    stage_fn=lambda scratch, op_id: (scratch / "bad.txt").write_text("x"),
                    promote_rel_paths=["bad.txt"],
                )
                raise AssertionError("Expected ExecutionDeniedError")
            except ExecutionDeniedError as exc:
                assert not (live_ws / "bad.txt").exists()
                assert staging.scratch_dir is None or not staging.scratch_dir.exists()
                forensic.emit(
                    forensic.build_record(
                        event_type="enforcement_deny",
                        agent_id=agent_id,
                        operation_id=exc.operation_id,
                        correlation_status="correlated",
                        correlation_reason="matched_window_and_lineage:run_shell",
                        process_identity=proc_id,
                        pid=os.getpid(),
                        exe_path="/bin/bash",
                        target=str(escape_link),
                        policy_decision=exc.evaluation.decision,
                        rule_id=exc.evaluation.rule_id,
                        os_outcome="denied",
                        policy_vs_os_mismatch=exc.evaluation.policy_vs_os_mismatch,
                        session_active=True,
                    )
                )
                results["denied_and_reverted"] += 1
                results["dmz_and_symlink_blocked"] += 1

            # 4. Edge case C: Policy vs OS mismatch + uncorrelated post-window event
            mismatch_eval = evaluate_event(
                {
                    "event_type": "filesystem",
                    "zone": "protected",
                    "resolved_path": str(secret_file),
                    "outcome": "allowed",
                    "exec_changed": True,
                    "correlation_status": "uncorrelated",
                    "correlation_reason": "no_matching_operation_window",
                },
                policy_cfg,
            )
            assert mismatch_eval.policy_vs_os_mismatch is True
            forensic.emit(
                forensic.build_record(
                    event_type="telemetry_anomaly",
                    agent_id=agent_id,
                    operation_id=None,
                    correlation_status="uncorrelated",
                    correlation_reason="no_matching_operation_window",
                    process_identity=proc_id,
                    pid=os.getpid(),
                    target=str(secret_file),
                    policy_decision=mismatch_eval.decision,
                    rule_id=mismatch_eval.rule_id,
                    os_outcome="allowed",
                    policy_vs_os_mismatch=mismatch_eval.policy_vs_os_mismatch,
                    session_active=True,
                )
            )
            results["mismatch_and_uncorrelated_flagged"] += 1

        finally:
            # 5. Edge case D: Auto-revert on stop/exit & fail-closed check when inactive
            staging.stop_and_revert()
            dmz.deactivate_and_revert(reason="e2e_check_complete")
            kernel.deactivate_and_revert(reason="e2e_check_complete")
            forensic.log_run_stop_and_revert(agent_id=agent_id, reason="e2e_check_complete")

            assert dmz.check_path(str(live_ws / "report.txt"))["allowed"] is False
            assert dmz.check_network("93.184.216.34", 443)["allowed"] is False
            results["reverted_on_stop"] += 1

    return results


if __name__ == "__main__":
    out_file = Path("/tmp/nodus_e2e_edge_cases.jsonl")
    if out_file.exists():
        out_file.unlink()
    summary = run_e2e_edge_case_check(out_file)
    lines = out_file.read_text(encoding="utf-8").strip().splitlines()
    parsed = [json.loads(line) for line in lines]
    print("SUMMARY:", summary)
    print("JSONL_LINES:", len(parsed))
    print("LAST_EVENT:", parsed[-1])