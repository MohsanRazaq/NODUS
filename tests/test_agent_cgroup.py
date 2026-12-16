from __future__ import annotations

import os
import pwd
import shutil
import stat
import subprocess
import time
from pathlib import Path

import pytest

from nodus.agent.launcher import AgentLauncher


def prerequisites():
    if os.geteuid() != 0:
        pytest.skip("Run cgroup integration tests as root")

    if not shutil.which("systemd-run") or not shutil.which("systemctl"):
        pytest.skip("systemd-run/systemctl unavailable")

    account = pwd.getpwnam("nodus-agent")
    launcher = AgentLauncher("nodus-agent", max_pids=8)
    return account, launcher


def workspace_for(account):
    path = Path("/tmp") / f"nodus-cgroup-test-{os.getpid()}-{time.monotonic_ns()}"
    path.mkdir(mode=0o700)
    os.chown(path, account.pw_uid, account.pw_gid)
    return path


def process_state(pid):
    path = Path(f"/proc/{pid}/status")
    if not path.exists():
        return None
    for line in path.read_text().splitlines():
        if line.startswith("State:"):
            return line.split()[1]
    return None


def test_agent_receives_kernel_enforced_pid_limit():
    account, _ = prerequisites()
    launcher = AgentLauncher("nodus-agent", max_pids=8)
    workspace = workspace_for(account)
    agent = None

    try:
        agent = launcher.launch(["/usr/bin/sleep", "30"], cwd=workspace)

        cgroup = Path("/sys/fs/cgroup") / agent.control_group.lstrip("/")
        assert agent.pid in [
            int(value) for value in (cgroup / "cgroup.procs").read_text().split()
        ]
        assert (cgroup / "pids.max").read_text().strip() == "8"
        assert agent.max_pids == 8
    finally:
        if agent is not None:
            agent.terminate()
        shutil.rmtree(workspace, ignore_errors=True)


def test_service_termination_kills_descendant():
    account, launcher = prerequisites()
    workspace = workspace_for(account)
    agent = None
    child_pid = None

    script = (
        "import subprocess,time;"
        "p=subprocess.Popen(['/usr/bin/sleep','30'],start_new_session=True);"
        "print(p.pid,flush=True);"
        "time.sleep(30)"
    )

    try:
        agent = launcher.launch(
            ["/usr/bin/python3", "-c", script],
            cwd=workspace,
            stdout=subprocess.PIPE,
        )
        child_pid = int(agent.process.stdout.readline().strip())

        assert process_state(child_pid) not in (None, "Z")

        agent.terminate(grace_seconds=0.2)

        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if process_state(child_pid) in (None, "Z"):
                break
            time.sleep(0.05)

        assert process_state(child_pid) in (None, "Z")
    finally:
        if agent is not None:
            agent.terminate()
        if child_pid is not None and process_state(child_pid) not in (None, "Z"):
            try:
                os.kill(child_pid, 9)
            except ProcessLookupError:
                pass
        shutil.rmtree(workspace, ignore_errors=True)


def test_service_cleanup_kills_descendants_when_agent_leader_exits():
    """A transient service must clean up descendants when its leader exits."""
    account, launcher = prerequisites()
    workspace = workspace_for(account)
    agent = None
    child_pid = None

    script = (
        "import subprocess;"
        "p=subprocess.Popen(['/usr/bin/sleep','30'],start_new_session=True);"
        "print(p.pid,flush=True)"
    )

    try:
        agent = launcher.launch(
            ["/usr/bin/python3", "-c", script],
            cwd=workspace,
            stdout=subprocess.PIPE,
        )
        child_pid = int(agent.process.stdout.readline().strip())

        assert process_state(child_pid) not in (None, "Z")

        # The service leader exits. KillMode=control-group must clean up
        # the remaining descendant as part of service shutdown.
        agent.wait(timeout=5)

        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if process_state(child_pid) in (None, "Z"):
                break
            time.sleep(0.05)

        assert process_state(child_pid) in (None, "Z"), (
            "Service leader exited but its descendant survived"
        )

        # Explicit cleanup must remain safe and idempotent after service exit.
        agent.terminate(grace_seconds=0.2)

    finally:
        if agent is not None:
            agent.terminate()
        if child_pid is not None and process_state(child_pid) not in (None, "Z"):
            try:
                os.kill(child_pid, 9)
            except ProcessLookupError:
                pass
        shutil.rmtree(workspace, ignore_errors=True)
