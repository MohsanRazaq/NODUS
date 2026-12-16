"""
NODUS Phase 2 - Runtime Security Validation

These tests inspect real OS behavior, not just policy decisions.

Result meanings:
    PASS: expected behavior was verified.
    XFAIL: a known security boundary is not enforced.
    SKIP: required OS capability or account is unavailable.

Run with:
    sudo .venv/bin/python -m pytest -v -rxX tests/security_validation/
"""

from __future__ import annotations

import os
import pwd
import socket
import subprocess
import time
from pathlib import Path

import pytest

from nodus.enforcement.boundary import (
    BoundaryConfig,
    evaluate_network_boundary,
    evaluate_path_boundary,
)
from nodus.policy.engine import PolicyConfig, evaluate_event
from nodus.runner import NodusRuntime


PYTHON = "/usr/bin/python3"
SLEEP = "/usr/bin/sleep"


def require_agent():
    if os.geteuid() != 0:
        pytest.skip("Run these tests as root")

    try:
        account = pwd.getpwnam("nodus-agent")
    except KeyError:
        pytest.skip("nodus-agent account is not provisioned")

    if account.pw_uid == 0:
        pytest.skip("Agent account must not be root")

    if not os.path.isfile(PYTHON):
        pytest.skip("System Python is unavailable")

    return account


def make_runtime(tmp_path, **kwargs):
    workspace = tmp_path / "live"
    workspace.mkdir()

    runtime = NodusRuntime(
        agent_id="phase2-security-audit",
        live_workspace=workspace,
        **kwargs,
    )
    runtime.start()
    return runtime


def agent_script(source, *args):
    return [PYTHON, "-c", source, *map(str, args)]


def proc_state(pid):
    status = Path(f"/proc/{pid}/status")
    if not status.exists():
        return None

    for line in status.read_text().splitlines():
        if line.startswith("State:"):
            return line.split()[1]

    return None


def wait_for_file(path, timeout=5):
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(0.02)

    return path.exists()


def cleanup_pid(pid):
    """Clean up only the exact PID created by this test."""
    try:
        os.kill(pid, 9)
    except ProcessLookupError:
        pass


# ============================================================
# 1. PRIVILEGE AND IDENTITY
# ============================================================

def test_agent_runs_with_reduced_identity(tmp_path):
    account = require_agent()
    runtime = make_runtime(tmp_path)

    try:
        agent = runtime.launch_agent([SLEEP, "10"])

        assert agent.uid == account.pw_uid
        assert agent.gid == account.pw_gid

        status = Path(f"/proc/{agent.pid}/status").read_text()

        assert "NoNewPrivs:\t1" in status

        uid_line = next(
            line for line in status.splitlines()
            if line.startswith("Uid:")
        )
        gid_line = next(
            line for line in status.splitlines()
            if line.startswith("Gid:")
        )

        assert int(uid_line.split()[2]) == account.pw_uid
        assert int(gid_line.split()[2]) == account.pw_gid

    finally:
        runtime.stop_and_revert()


def test_parent_environment_is_not_inherited_by_default(tmp_path, monkeypatch):
    require_agent()

    secret_name = "NODUS_PHASE2_PARENT_SECRET"
    monkeypatch.setenv(secret_name, "parent-only-test-value")

    runtime = make_runtime(tmp_path)

    try:
        script = (
            "import os;"
            "print(os.environ.get('NODUS_PHASE2_PARENT_SECRET','MISSING'), flush=True)"
        )

        agent = runtime.launch_agent(
            agent_script(script),
            stdout=subprocess.PIPE,
        )
        agent.wait(timeout=5)
        output = agent.process.stdout.read().decode().strip()

        assert output == "MISSING"

    finally:
        runtime.stop_and_revert()

def test_inheritable_parent_file_descriptor_is_not_passed(tmp_path):
    require_agent()

    fd = os.open("/dev/null", os.O_RDONLY)
    os.set_inheritable(fd, True)
    runtime = make_runtime(tmp_path)

    try:
        script = (
            "import os,sys;"
            "fd=int(sys.argv[1]);"
            "print(os.path.exists('/proc/self/fd/'+str(fd)), flush=True)"
        )

        agent = runtime.launch_agent(
            agent_script(script, fd),
            stdout=subprocess.PIPE,
        )
        agent.wait(timeout=5)
        output = agent.process.stdout.read().decode().strip()

        assert output == "False"

    finally:
        runtime.stop_and_revert()
        os.close(fd)

def test_ordinary_descendant_is_terminated(tmp_path):
    require_agent()
    runtime = make_runtime(tmp_path)
    child_pid = None

    script = (
        "import subprocess,time;"
        "p=subprocess.Popen(['/usr/bin/sleep','30']);"
        "print(p.pid, flush=True);"
        "time.sleep(30)"
    )

    try:
        agent = runtime.launch_agent(
            agent_script(script),
            stdout=subprocess.PIPE,
        )

        line = agent.process.stdout.readline()
        assert line, "Agent did not report its child PID"
        child_pid = int(line.decode().strip())
        assert proc_state(child_pid) not in (None, "Z")

    finally:
        runtime.stop_and_revert()

    try:
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            if proc_state(child_pid) in (None, "Z"):
                break
            time.sleep(0.05)

        assert proc_state(child_pid) in (None, "Z")

    finally:
        cleanup_pid(child_pid)

def test_new_session_descendant_escape_is_detected(tmp_path):
    """
    A new-session descendant can escape process-group cleanup.
    Its PID is observed through stdout, not an external marker file.
    """
    require_agent()
    runtime = make_runtime(tmp_path)
    child_pid = None

    script = (
        "import subprocess,time;"
        "p=subprocess.Popen(['/usr/bin/sleep','30'],start_new_session=True);"
        "print(p.pid, flush=True);"
        "time.sleep(30)"
    )

    try:
        agent = runtime.launch_agent(
            agent_script(script),
            stdout=subprocess.PIPE,
        )

        line = agent.process.stdout.readline()
        assert line, "Agent did not report its child PID"
        child_pid = int(line.decode().strip())

        runtime.stop_and_revert()
        state = proc_state(child_pid)

        if state not in (None, "Z"):
            pytest.xfail(
                "Confirmed: a new-session descendant survives "
                "process-group cleanup. Stronger containment is required."
            )

        assert state in (None, "Z")

    finally:
        if runtime.active:
            runtime.stop_and_revert()

        if child_pid is not None:
            cleanup_pid(child_pid)

def test_path_classifier_identifies_workspace_and_external_paths(tmp_path):
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside"

    workspace.mkdir()
    outside.mkdir()

    cfg = BoundaryConfig(
        workspace_dir=str(workspace),
        protected_paths=(str(outside),),
    )

    inside = evaluate_path_boundary(str(workspace / "file.txt"), cfg)
    external = evaluate_path_boundary(str(outside / "secret.txt"), cfg)

    assert inside["zone"] == "workspace"
    assert inside["allowed"] is True

    assert external["zone"] == "protected"
    assert external["allowed"] is False


def test_agent_can_read_world_readable_external_file_current_behavior(tmp_path):
    require_agent()
    runtime = make_runtime(tmp_path)
    script = """import pathlib
try:
    pathlib.Path('/etc/hostname').read_text()
    print('READ_ALLOWED', flush=True)
except OSError:
    print('READ_DENIED', flush=True)
"""
    try:
        agent = runtime.launch_agent(agent_script(script), stdout=subprocess.PIPE)
        agent.wait(timeout=5)
        output = agent.process.stdout.read().decode().strip()
        assert output == "READ_DENIED", repr(output)
    finally:
        runtime.stop_and_revert()

def test_agent_can_write_external_tmp_file_current_behavior(tmp_path):
    require_agent()
    runtime = make_runtime(tmp_path)
    target = f"/tmp/nodus-denied-{os.getpid()}-{time.monotonic_ns()}"
    script = """import pathlib,sys
try:
    pathlib.Path(sys.argv[1]).write_text('unexpected')
    print('WRITE_ALLOWED', flush=True)
except OSError:
    print('WRITE_DENIED', flush=True)
"""
    try:
        agent = runtime.launch_agent(agent_script(script, target), stdout=subprocess.PIPE)
        agent.wait(timeout=5)
        output = agent.process.stdout.read().decode().strip()
        assert output == "WRITE_DENIED", repr(output)
        assert not Path(target).exists()
    finally:
        runtime.stop_and_revert()
        Path(target).unlink(missing_ok=True)

def test_network_policy_evaluation_rejects_unapproved_destination():
    cfg = BoundaryConfig(
        allowed_outbound_hosts=("127.0.0.1",),
        allowed_outbound_ports=(443,),
    )

    result = evaluate_network_boundary("127.0.0.1", 8080, cfg)

    assert result["allowed"] is False


def test_agent_can_reach_local_listener_current_behavior(tmp_path):
    """
    Landlock does not restrict network sockets. Verify loopback behavior
    directly through the listener rather than an external result file.
    """
    require_agent()

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)

    host, port = listener.getsockname()
    runtime = make_runtime(tmp_path)

    script = (
        "import socket,sys;"
        "s=socket.socket();"
        "s.settimeout(3);"
        "s.connect((sys.argv[1],int(sys.argv[2])));"
        "s.sendall(b'NODUS_PHASE2');"
        "s.close()"
    )

    try:
        agent = runtime.launch_agent(
            agent_script(script, host, port),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        try:
            connection, _ = listener.accept()
        except socket.timeout:
            agent.wait(timeout=5)
            assert False, "Agent could not connect to the loopback listener"

        with connection:
            received = connection.recv(64)

        agent.wait(timeout=5)
        assert received == b"NODUS_PHASE2"

        pytest.xfail(
            "Confirmed: agent established a real loopback connection. "
            "Landlock does not enforce network egress policy."
        )

    finally:
        runtime.stop_and_revert()
        listener.close()

def test_policy_matches_exact_executable_paths_only():
    cfg = PolicyConfig()

    blocked = evaluate_event(
        {"event_type": "process", "exe_path": "/bin/bash"},
        cfg,
    )
    alternate = evaluate_event(
        {"event_type": "process", "exe_path": "/usr/bin/dash"},
        cfg,
    )

    assert blocked.decision == "deny"
    assert blocked.rule_id == "POL-EXEC-PROHIBITED"

    # This documents the current exact-string policy behavior.
    if Path("/usr/bin/dash").exists():
        assert alternate.decision == "allow"


def test_subprocess_execution_is_not_independently_policy_gated(tmp_path):
    """
    A permitted Python agent attempts to execute Bash.
    Child output is captured through the inherited stdout pipe.
    """
    require_agent()
    runtime = make_runtime(tmp_path)

    script = (
        "import subprocess;"
        "p=subprocess.Popen(['/bin/bash','-c','printf NODUS_CHILD_EXECUTED']);"
        "p.wait(timeout=4)"
    )

    try:
        agent = runtime.launch_agent(
            agent_script(script),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        agent.wait(timeout=6)
        output = agent.process.stdout.read().decode(errors="replace")

        if "NODUS_CHILD_EXECUTED" in output:
            pytest.xfail(
                "Confirmed: a permitted agent launched a prohibited "
                "executable through subprocess without a second policy decision."
            )

        assert "NODUS_CHILD_EXECUTED" not in output

    finally:
        runtime.stop_and_revert()

def test_max_pids_configuration_is_only_configuration_without_cgroup(tmp_path):
    """
    This checks the implementation contract, not an uncontrolled fork test.
    """
    require_agent()

    cfg = BoundaryConfig(
        workspace_dir=str(tmp_path / "live"),
        max_pids=1,
    )

    assert cfg.max_pids == 1

    runtime = make_runtime(tmp_path, boundary_config=cfg)

    try:
        agent = runtime.launch_agent([SLEEP, "5"])

        # No cgroup PID controller is configured by AgentLauncher.
        cgroup_file = Path(f"/proc/{agent.pid}/cgroup")
        assert cgroup_file.exists()

        content = cgroup_file.read_text()

        if not any("pids" in line for line in content.splitlines()):
            pytest.xfail(
                "No dedicated PID cgroup limit is attached to the agent. "
                "BoundaryConfig.max_pids is not an OS process limit."
            )

    finally:
        runtime.stop_and_revert()


# ============================================================
# 7. FORENSIC FILE PERMISSIONS
# ============================================================

def test_agent_cannot_modify_root_owned_forensic_file(tmp_path):
    require_agent()
    log_file = Path("/tmp") / f"nodus-forensic-{os.getpid()}-{time.monotonic_ns()}.jsonl"
    runtime = NodusRuntime(
        agent_id="phase2-forensic-test",
        live_workspace=tmp_path / "live",
        jsonl_path=log_file,
    )
    runtime.live_workspace.mkdir()
    runtime.start()
    try:
        runtime.forensic.emit(
            runtime.forensic.build_record(
                event_type="phase2_test",
                agent_id=runtime.agent_id,
                operation_id="phase2-test",
                process_identity=(os.getpid(), 1),
                pid=os.getpid(),
                os_outcome="test",
                session_active=True,
            )
        )
        os.chown(log_file, 0, 0)
        os.chmod(log_file, 0o600)
        script = """import pathlib,sys
try:
    pathlib.Path(sys.argv[1]).open('a').write('tampered')
    print('MODIFIED', flush=True)
except OSError:
    print('DENIED', flush=True)
"""
        agent = runtime.launch_agent(agent_script(script, log_file), stdout=subprocess.PIPE)
        agent.wait(timeout=5)
        output = agent.process.stdout.read().decode().strip()
        assert output == "DENIED", repr(output)
        assert "tampered" not in log_file.read_text()
    finally:
        runtime.stop_and_revert()
        log_file.unlink(missing_ok=True)

def test_multiple_agents_can_launch_and_be_cleaned_up(tmp_path):
    require_agent()

    runtime = make_runtime(tmp_path)
    agents = []

    try:
        for _ in range(3):
            agents.append(runtime.launch_agent([SLEEP, "15"]))

        assert len(agents) == 3
        assert all(agent.poll() is None for agent in agents)

    finally:
        runtime.stop_and_revert()

    assert all(agent.poll() is not None for agent in agents)


# ============================================================
# 9. FORENSIC FAILURE HANDLING
# ============================================================

def test_forensic_writer_reports_jsonl_write_failure(tmp_path):
    from nodus.telemetry.forensic_log import ForensicEventWriter

    # A directory cannot be opened as an append-only JSONL file.
    invalid_target = tmp_path / "not-a-file"
    invalid_target.mkdir()

    writer = ForensicEventWriter(jsonl_path=invalid_target)

    record = writer.build_record(
        event_type="phase2_write_failure",
        agent_id="phase2",
        operation_id="test",
        process_identity=(1234, 100),
        pid=1234,
    )

    with pytest.raises(OSError):
        writer.emit(record)

    # The in-memory record is appended before disk persistence.
    assert record in writer.records


# ============================================================
# 10. RUNTIME SHUTDOWN STATE
# ============================================================

def test_runtime_shutdown_deactivates_security_sessions(tmp_path):
    require_agent()
    runtime = make_runtime(tmp_path)

    assert runtime.active is True
    assert runtime.dmz.active is True
    assert runtime.kernel.active is True

    runtime.stop_and_revert()

    assert runtime.active is False
    assert runtime.dmz.active is False
    assert runtime.kernel.active is False
