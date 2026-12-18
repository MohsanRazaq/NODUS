import pytest
from nodus.enforcement.gate import ExecutionDeniedError
from nodus.runner import NodusRuntime


def make_runtime(workspace):
    runtime = NodusRuntime(
        agent_id="phase6-boundary-test",
        live_workspace=workspace,
    )
    runtime.active = True
    runtime.dmz.activate()
    runtime.staging.start()
    return runtime


def test_runtime_denies_external_path_before_execution(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")

    runtime = make_runtime(workspace)
    calls = []

    try:
        with pytest.raises(ExecutionDeniedError):
            runtime.run_action(
                action_type="filesystem_read",
                event_payload={
                    "event_type": "filesystem",
                    "resolved_path": str(outside),
                },
                stage_fn=lambda *_: calls.append("executed"),
            )

        assert calls == []
        record = runtime.gate.records[-1]
        assert record.allowed is False
        assert record.evaluation.decision == "deny"
        assert record.evaluation.rule_id == "POL-FS-BOUNDARY"
        assert runtime.forensic.records[-1]["policy_decision"] == "deny"
    finally:
        runtime.staging.stop_and_revert()
        runtime.dmz.deactivate_and_revert()


def test_runtime_denies_symlink_escape_before_execution(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    escape = workspace / "escape"
    escape.symlink_to(outside)

    runtime = make_runtime(workspace)
    calls = []

    try:
        with pytest.raises(ExecutionDeniedError):
            runtime.run_action(
                action_type="filesystem_read",
                event_payload={
                    "event_type": "filesystem",
                    "resolved_path": str(escape),
                },
                stage_fn=lambda *_: calls.append("executed"),
            )

        assert calls == []
        assert runtime.gate.records[-1].evaluation.decision == "deny"
    finally:
        runtime.staging.stop_and_revert()
        runtime.dmz.deactivate_and_revert()


def test_runtime_allows_path_inside_workspace(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    allowed = workspace / "task.txt"
    allowed.write_text("inside", encoding="utf-8")

    runtime = make_runtime(workspace)

    try:
        result = runtime.run_action(
            action_type="filesystem_read",
            event_payload={
                "event_type": "filesystem",
                "resolved_path": str(allowed),
            },
            stage_fn=lambda *_: "executed",
        )

        assert result == "executed"
        assert runtime.gate.records[-1].allowed is True
    finally:
        runtime.staging.stop_and_revert()
        runtime.dmz.deactivate_and_revert()
