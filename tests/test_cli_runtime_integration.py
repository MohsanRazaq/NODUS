from types import SimpleNamespace
import sys

from nodus import cli


class FakeProcess:
    def __init__(self, return_code=0):
        self.return_code = return_code

    def wait(self):
        return self.return_code


class FakeRuntime:
    instances = []
    next_changes = []
    review_error = None

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.launch_args = None
        self.stopped = False
        self.destroyed = False
        self.applied = None
        self.changes = list(type(self).next_changes)
        self.digest = "digest-123"
        self.instances.append(self)

    def start(self):
        pass

    def launch_agent(self, command, **kwargs):
        self.launch_args = (command, kwargs)
        return FakeProcess(7)

    def stop_and_revert(self, reason):
        self.stopped = True

    def review_workspace(self):
        review_error = type(self).review_error
        if review_error is not None:
            raise review_error
        return self.changes, self.digest

    def apply_workspace_changes(self, digest):
        self.applied = digest
        return {"status": "committed", "applied": ["app.py"]}

    def destroy_workspace(self):
        self.destroyed = True


def install_fake_runtime(monkeypatch):
    FakeRuntime.instances.clear()
    FakeRuntime.next_changes = []
    FakeRuntime.review_error = None
    monkeypatch.setitem(
        sys.modules,
        "nodus.runner",
        SimpleNamespace(NodusRuntime=FakeRuntime),
    )


def test_cli_passthrough_preserves_arguments_and_terminal_streams(monkeypatch):
    install_fake_runtime(monkeypatch)
    monkeypatch.setattr(cli, "input", lambda *_: "n", raising=False)

    result = cli.main(["claude", "--model", "test-model"])

    runtime = FakeRuntime.instances[-1]
    assert result == 7
    assert runtime.launch_args[0] == ["claude", "--model", "test-model"]
    assert runtime.launch_args[1] == {
        "stdin": None,
        "stdout": None,
        "stderr": None,
    }
    assert runtime.stopped
    assert runtime.destroyed


def test_double_dash_passthrough(monkeypatch):
    install_fake_runtime(monkeypatch)
    monkeypatch.setattr(cli, "input", lambda *_: "n", raising=False)

    assert cli.main(["--", "python3", "agent.py", "--flag"]) == 7
    assert FakeRuntime.instances[-1].launch_args[0] == [
        "python3", "agent.py", "--flag"
    ]


def test_approved_changes_are_applied(monkeypatch, capsys):
    install_fake_runtime(monkeypatch)
    FakeRuntime.next_changes = [SimpleNamespace(status="modified", path="app.py")]
    monkeypatch.setattr("builtins.input", lambda *_: "y")

    assert cli._run_agent(["claude"]) == 7
    runtime = FakeRuntime.instances[-1]
    assert runtime.applied == "digest-123"
    assert runtime.destroyed
    assert "1 paths applied" in capsys.readouterr().out

def test_review_failure_retains_session(monkeypatch):
    install_fake_runtime(monkeypatch)
    FakeRuntime.review_error = RuntimeError("review failed")
    monkeypatch.setattr("builtins.input", lambda *_: "n")

    try:
        cli._run_agent(["claude"])
    except RuntimeError:
        pass
    else:
        raise AssertionError("review failure should propagate")

    runtime = FakeRuntime.instances[-1]
    assert runtime.stopped
    assert not runtime.destroyed
