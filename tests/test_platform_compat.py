from __future__ import annotations

from nodus.platform.compat import (
    Check,
    _is_cgroup_v2,
    _landlock_abi,
    _systemd_version,
    build_report,
)


def test_systemd_version_parser_returns_integer_or_none():
    value = _systemd_version()
    assert value is None or isinstance(value, int)


def test_landlock_probe_returns_integer_or_none():
    value = _landlock_abi()
    assert value is None or isinstance(value, int)


def test_cgroup_probe_returns_boolean():
    assert isinstance(_is_cgroup_v2(), bool)


def test_report_has_required_checks_and_consistent_summary():
    report = build_report()
    assert report["product"] == "NODUS"
    assert isinstance(report["ready"], bool)
    assert report["summary"]["failed_required"] == sum(
        not item["ok"] for item in report["checks"] if item["required"]
    )
    assert all(
        {"name", "ok", "required", "detail"} <= set(item)
        for item in report["checks"]
    )


def test_non_linux_report_fails_closed(monkeypatch):
    import nodus.platform.compat as compat

    monkeypatch.setattr(compat.platform, "system", lambda: "Windows")
    checks = compat.collect_checks()
    assert checks == [Check("linux", False, True, "Windows")]
