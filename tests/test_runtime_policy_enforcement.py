from __future__ import annotations

import os
import pwd
import time
from pathlib import Path

import pytest

from nodus.agent.launcher import AgentLauncher
from nodus.enforcement.gate import ExecutionDeniedError
from nodus.runner import NodusRuntime


def _require_agent_account():
    if os.geteuid() != 0:
        pytest.skip("Requires root")

    try:
        return pwd.getpwnam("nodus-agent")
    except KeyError:
        pytest.skip("nodus-agent account is not provisioned")


def test_denied_executable_never_reaches_launcher(tmp_path, monkeypatch):
    _require_agent_account()

    live_workspace = tmp_path / "live"
    live_workspace.mkdir()

    runtime = NodusRuntime(
        agent_id="policy-denial-test",
        live_workspace=live_workspace,
    )

    launcher_calls = []

    def forbidden_launch(*args, **kwargs):
        launcher_calls.append(args)
        raise AssertionError("Denied command reached AgentLauncher.launch")

    monkeypatch.setattr(AgentLauncher, "launch", forbidden_launch)

    runtime.start()

    try:
        with pytest.raises(ExecutionDeniedError):
            runtime.launch_agent(["/bin/bash"])

        assert launcher_calls == []

        gate_record = runtime.gate.records[-1]
        assert gate_record.allowed is False
        assert gate_record.evaluation.decision == "deny"
        assert gate_record.evaluation.rule_id == "POL-EXEC-PROHIBITED"

        denied_records = [
            record for record in runtime.forensic.records
            if record.get("rule_id") == "POL-EXEC-PROHIBITED"
        ]

        assert denied_records

        record = denied_records[-1]
        assert record["policy_decision"] == "deny"
        assert record["os_outcome"] == "denied"
        assert record["operation_id"] == gate_record.operation_id
        assert record["details"]["allowed"] is False

    finally:
        runtime.stop_and_revert()


def test_allowed_agent_has_actual_process_identity_in_forensic_log(tmp_path):
    account = _require_agent_account()

    live_workspace = tmp_path / "live"
    live_workspace.mkdir()

    runtime = NodusRuntime(
        agent_id="policy-allow-test",
        live_workspace=live_workspace,
    )

    process = None

    try:
        runtime.start()
        process = runtime.launch_agent(["/usr/bin/sleep", "30"])

        records = [
            record for record in runtime.forensic.records
            if record.get("event_type") == "agent_process_started"
        ]

        assert records, (
            f"Missing agent_process_started event. "
            f"Forensic records={runtime.forensic.records!r}; "
            f"Gate records={runtime.gate.records!r}"
        )
        record = records[-1]

        assert record["pid"] == process.pid
        assert record["process_identity"] == list(process.process_identity)
        assert record["process_identity"][0] == process.pid
        assert record["policy_decision"] == "allow"
        assert record["rule_id"] == "POL-DEFAULT-ALLOW"
        assert record["os_outcome"] == "started"
        assert record["correlation_status"] == "correlated"
        assert record["uncertainty_flag"] is False

        assert record["details"]["agent_uid"] == account.pw_uid
        assert record["details"]["agent_gid"] == account.pw_gid

    finally:
        runtime.stop_and_revert()

    assert process is not None
    assert process.poll() is not None


def test_runtime_shutdown_terminates_agent_and_descendant(tmp_path):
    account = _require_agent_account()

    # Place the PID file directly under /tmp. The agent can create
    # its own uniquely named file without traversing pytest's
    # root-owned temporary directory hierarchy.
    child_pid_file = (
        Path("/tmp")
        / f"nodus-child-{os.getpid()}-{time.monotonic_ns()}.pid"
    )

    live_workspace = tmp_path / "live"
    live_workspace.mkdir()

    runtime = NodusRuntime(
        agent_id="runtime-descendant-test",
        live_workspace=live_workspace,
    )

    command = [
        "/usr/bin/python3",
        "-c",
        (
            "import pathlib, subprocess, time, sys; "
            "p = subprocess.Popen(['/usr/bin/sleep', '30']); "
            "pathlib.Path(sys.argv[1]).write_text(str(p.pid)); "
            "time.sleep(30)"
        ),
        str(child_pid_file),
    ]

    agent = None

    try:
        runtime.start()
        agent = runtime.launch_agent(command)

        deadline = time.monotonic() + 5

        while not child_pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.02)

        assert child_pid_file.exists(), "Agent did not create its child PID file"
        child_pid = int(child_pid_file.read_text())

        assert agent.poll() is None
        assert Path(f"/proc/{child_pid}").exists()

    finally:
        runtime.stop_and_revert()
        child_pid_file.unlink(missing_ok=True)

    assert agent is not None

    deadline = time.monotonic() + 3
    while agent.poll() is None and time.monotonic() < deadline:
        time.sleep(0.02)

    assert agent.poll() is not None

    # A terminated process can briefly remain as a zombie.
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        proc_status = Path(f"/proc/{child_pid}/status")

        if not proc_status.exists():
            break

        state_line = next(
            (line for line in proc_status.read_text().splitlines()
             if line.startswith("State:")),
            "",
        )

        if "Z" in state_line:
            break

        time.sleep(0.02)

    proc_status = Path(f"/proc/{child_pid}/status")

    if proc_status.exists():
        state_line = next(
            (line for line in proc_status.read_text().splitlines()
             if line.startswith("State:")),
            "",
        )
        assert "Z" in state_line, "Agent descendant is still running"
