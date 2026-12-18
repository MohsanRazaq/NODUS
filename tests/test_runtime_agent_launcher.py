from __future__ import annotations

import os
import pwd
from pathlib import Path

import pytest

from nodus.runner import NodusRuntime


def test_runtime_launches_and_cleans_up_agent(tmp_path: Path):
    if os.geteuid() != 0:
        pytest.skip("requires root to launch under nodus-agent")
    try:
        account = pwd.getpwnam("nodus-agent")
    except KeyError:
        pytest.skip("nodus-agent account is not provisioned")

    live_workspace = tmp_path / "live"
    live_workspace.mkdir()
    os.chown(live_workspace, account.pw_uid, account.pw_gid)
    runtime = NodusRuntime(
        agent_id="runtime-launcher-test",
        live_workspace=live_workspace,
    )
    agent = None
    try:
        runtime.start()
        agent = runtime.launch_agent(["/usr/bin/sleep", "30"])
        status = Path(f"/proc/{agent.pid}/status").read_text()
        fields = {
            line.partition(":")[0]: line.partition(":")[2].strip()
            for line in status.splitlines() if ":" in line
        }
        assert fields["NoNewPrivs"] == "1"
        assert int(fields["Uid"].split()[1]) == account.pw_uid
        assert int(fields["Gid"].split()[1]) == account.pw_gid
        assert agent.process_identity[0] == agent.pid
        assert agent.poll() is None
    finally:
        runtime.stop_and_revert()

    assert agent is not None
    assert agent.poll() is not None


def test_runtime_rejects_agent_launch_before_start(tmp_path: Path):
    runtime = NodusRuntime(
        agent_id="inactive-launcher-test",
        live_workspace=tmp_path,
    )
    with pytest.raises(RuntimeError, match="not active"):
        runtime.launch_agent(["/usr/bin/sleep", "1"])
