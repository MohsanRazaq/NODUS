from pathlib import Path
from types import SimpleNamespace

from nodus.workspace.manager import initialize_isolated_git


def test_git_commands_trust_only_the_exact_workspace(monkeypatch, tmp_path):
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(stdout=b"baseline-id")

    monkeypatch.setattr("nodus.workspace.manager.subprocess.run", fake_run)

    result = initialize_isolated_git(tmp_path)

    assert result == "baseline-id"
    assert len(calls) == 8

    for command, kwargs in calls:
        assert command[0] == "git"
        assert command[1] == "-c"
        assert command[2] == f"safe.directory={tmp_path}"
        assert command[3:5] == ["-C", str(tmp_path)]
        assert kwargs["env"]["GIT_CONFIG_GLOBAL"] == "/dev/null"
        assert kwargs["check"] is True
