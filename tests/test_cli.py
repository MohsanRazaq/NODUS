from importlib.metadata import PackageNotFoundError

from nodus import cli


def test_preflight_forwards_flags(monkeypatch):
    captured = {}

    class Result:
        returncode = 7

    def fake_run(command, check):
        captured["command"] = command
        captured["check"] = check
        return Result()

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    assert cli.main(["preflight", "--json", "--require-runtime"]) == 7
    assert captured["command"][-2:] == ["--json", "--require-runtime"]
    assert captured["check"] is False


def test_version_prints_package_version(monkeypatch, capsys):
    monkeypatch.setattr(cli, "version", lambda name: "0.1.0")
    assert cli.main(["version"]) == 0
    assert "NODUS 0.1.0" in capsys.readouterr().out
