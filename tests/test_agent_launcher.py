from __future__ import annotations

import os
import pwd
import shutil
import stat
import tempfile
from pathlib import Path

import pytest

from nodus.agent.launcher import AgentLauncher


def _launcher_or_skip() -> tuple[AgentLauncher, pwd.struct_passwd]:
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        pytest.skip("integration test requires root to drop agent UID/GID")
    try:
        account = pwd.getpwnam("nodus-agent")
    except KeyError:
        pytest.skip("nodus-agent account is not provisioned")
    if not shutil.which("setpriv"):
        pytest.skip("util-linux setpriv is not installed")
    try:
        launcher = AgentLauncher("nodus-agent")
    except (OSError, RuntimeError, PermissionError) as exc:
        pytest.skip(f"launcher prerequisites unavailable: {exc}")
    return launcher, account


def _agent_workspace(account: pwd.struct_passwd) -> Path:
    path = Path(tempfile.mkdtemp(prefix="nodus-agent-test-", dir="/tmp"))
    os.chown(path, account.pw_uid, account.pw_gid)
    os.chmod(path, stat.S_IRWXU)
    return path


def test_launch_sets_no_new_privs_and_drops_identity():
    launcher, account = _launcher_or_skip()
    workspace = _agent_workspace(account)
    agent = None
    try:
        agent = launcher.launch(["/usr/bin/sleep", "30"], cwd=workspace)

        status = Path(f"/proc/{agent.pid}/status").read_text(encoding="utf-8")
        fields = {
            line.partition(":")[0]: line.partition(":")[2].strip()
            for line in status.splitlines()
            if ":" in line
        }

        assert fields["NoNewPrivs"] == "1"
        assert int(fields["Uid"].split()[1]) == account.pw_uid
        assert int(fields["Gid"].split()[1]) == account.pw_gid
        assert agent.process_identity[0] == agent.pid
        assert agent.process_identity[1] > 0
    finally:
        if agent is not None:
            agent.terminate()
        shutil.rmtree(workspace, ignore_errors=True)


def test_launcher_rejects_string_command_instead_of_argument_sequence():
    launcher, account = _launcher_or_skip()
    workspace = _agent_workspace(account)
    try:
        with pytest.raises(TypeError, match="sequence of arguments"):
            launcher.launch("sleep 30", cwd=workspace)  # type: ignore[arg-type]
    finally:
        shutil.rmtree(workspace, ignore_errors=True)


def test_launcher_rejects_workspace_owned_by_another_account(tmp_path: Path):
    launcher, _account = _launcher_or_skip()
    with pytest.raises(PermissionError, match="must be owned"):
        launcher.launch(["/usr/bin/sleep", "1"], cwd=tmp_path)


def test_terminate_kills_same_process_group_descendants():
    launcher, account = _launcher_or_skip()
    workspace = _agent_workspace(account)
    agent = None
    try:
        command = [
            "/usr/bin/python3",
            "-c",
            (
                "import subprocess, time; "
                "child = subprocess.Popen(['/usr/bin/sleep', '30']); "
                "print(child.pid, flush=True); time.sleep(30)"
            ),
        ]
        agent = launcher.launch(command, cwd=workspace, stdout=-1)
        assert agent.process.stdout is not None
        child_pid = int(agent.process.stdout.readline().strip())

        agent.terminate(grace_seconds=0.2)

        # A killed orphan can briefly remain as a zombie until the system
        # reaps it. A zombie is dead and cannot continue executing.
        import time
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            status_path = Path(f"/proc/{child_pid}/status")
            if not status_path.exists():
                break
            state_line = next(
                (line for line in status_path.read_text(encoding="utf-8").splitlines()
                 if line.startswith("State:")),
                "",
            )
            if state_line.split()[1:2] == ["Z"]:
                break
            time.sleep(0.05)
        else:
            pytest.fail("agent descendant remained alive after process-group termination")
    finally:
        if agent is not None and agent.poll() is None:
            agent.terminate()
        shutil.rmtree(workspace, ignore_errors=True)
