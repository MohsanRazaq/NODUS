from __future__ import annotations

import os
import pwd
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from nodus.agent.launcher import AgentLauncher


def setup_agent():
    if os.geteuid() != 0:
        pytest.skip("requires root and nodus-agent")

    try:
        account = pwd.getpwnam("nodus-agent")
        launcher = AgentLauncher("nodus-agent")
    except (KeyError, OSError, RuntimeError, PermissionError) as exc:
        pytest.skip(f"launcher prerequisites unavailable: {exc}")

    workspace = Path(tempfile.mkdtemp(prefix="nodus-p7-workspace-"))
    outside = Path(tempfile.mkdtemp(prefix="nodus-p7-outside-"))

    for path in (workspace, outside):
        os.chown(path, account.pw_uid, account.pw_gid)
        os.chmod(path, 0o700)

    return launcher, account, workspace, outside


def run_probe(launcher, workspace, code):
    agent = launcher.launch(
        ["/usr/bin/python3", "-c", code],
        cwd=workspace,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        stdout, stderr = agent.process.communicate(timeout=15)
        return agent.process.returncode, stdout.decode(), stderr.decode()
    finally:
        if agent.poll() is None:
            agent.terminate()


def cleanup(workspace, outside):
    shutil.rmtree(workspace, ignore_errors=True)
    shutil.rmtree(outside, ignore_errors=True)


def test_workspace_read_write_allowed_and_external_read_write_denied():
    launcher, account, workspace, outside = setup_agent()
    external = outside / "external.txt"
    external.write_text("secret", encoding="utf-8")
    os.chown(external, account.pw_uid, account.pw_gid)
    external.chmod(0o600)

    code = f"""
from pathlib import Path

inside = Path({str(workspace / "inside.txt")!r})
outside = Path({str(external)!r})

inside.write_text("allowed")
assert inside.read_text() == "allowed"

try:
    outside.read_text()
    print("EXTERNAL_READ_ALLOWED")
except PermissionError:
    print("EXTERNAL_READ_DENIED")

try:
    outside.write_text("modified")
    print("EXTERNAL_WRITE_ALLOWED")
except PermissionError:
    print("EXTERNAL_WRITE_DENIED")
"""

    try:
        rc, stdout, stderr = run_probe(launcher, workspace, code)
        assert rc == 0, stderr
        assert "EXTERNAL_READ_DENIED" in stdout
        assert "EXTERNAL_WRITE_DENIED" in stdout
        assert "EXTERNAL_READ_ALLOWED" not in stdout
        assert "EXTERNAL_WRITE_ALLOWED" not in stdout
    finally:
        cleanup(workspace, outside)


def test_symlink_escape_denied_by_landlock():
    launcher, account, workspace, outside = setup_agent()
    external = outside / "external.txt"
    external.write_text("secret", encoding="utf-8")
    os.chown(external, account.pw_uid, account.pw_gid)
    external.chmod(0o600)

    escape = workspace / "escape"
    escape.symlink_to(external)

    code = f"""
from pathlib import Path

try:
    Path({str(escape)!r}).read_text()
    print("SYMLINK_ESCAPE_ALLOWED")
except PermissionError:
    print("SYMLINK_ESCAPE_DENIED")
"""

    try:
        rc, stdout, stderr = run_probe(launcher, workspace, code)
        assert rc == 0, stderr
        assert "SYMLINK_ESCAPE_DENIED" in stdout
        assert "SYMLINK_ESCAPE_ALLOWED" not in stdout
    finally:
        cleanup(workspace, outside)


def test_launcher_rejects_preexisting_hardlink_escape():
    launcher, account, workspace, outside = setup_agent()
    external = outside / "external.txt"
    external.write_text("secret", encoding="utf-8")
    os.chown(external, account.pw_uid, account.pw_gid)
    external.chmod(0o600)

    hardlink = workspace / "hardlink"
    os.link(external, hardlink)

    try:
        with pytest.raises(PermissionError, match="hard-linked entry"):
            launcher.launch(
                ["/usr/bin/true"],
                cwd=workspace,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
    finally:
        cleanup(workspace, outside)



def test_landlock_rejects_cross_directory_link_and_rename():
    launcher, account, workspace, outside = setup_agent()

    source_dir = workspace / "source"
    target_dir = workspace / "target"
    source_dir.mkdir()
    target_dir.mkdir()

    for directory in (source_dir, target_dir):
        os.chown(directory, account.pw_uid, account.pw_gid)
        os.chmod(directory, 0o700)

    source = source_dir / "data.txt"

    code = f"""
import errno
import os
from pathlib import Path

source = Path({str(source)!r})
target_dir = Path({str(target_dir)!r})

source.write_text("test-data")

def denied(operation):
    try:
        operation()
        return False
    except OSError as exc:
        if exc.errno not in (errno.EACCES, errno.EXDEV):
            raise
        return True

assert denied(lambda: os.link(source, target_dir / "linked.txt"))
print("CROSS_DIRECTORY_LINK_DENIED")

assert denied(lambda: os.rename(source, target_dir / "moved.txt"))
print("CROSS_DIRECTORY_RENAME_DENIED")

assert source.exists()
"""

    try:
        rc, stdout, stderr = run_probe(launcher, workspace, code)

        assert rc == 0, (
            f"returncode={rc}, stdout={stdout!r}, stderr={stderr!r}"
        )
        assert "CROSS_DIRECTORY_LINK_DENIED" in stdout
        assert "CROSS_DIRECTORY_RENAME_DENIED" in stdout
        assert "CROSS_DIRECTORY_LINK_ALLOWED" not in stdout
        assert "CROSS_DIRECTORY_RENAME_ALLOWED" not in stdout
    finally:
        cleanup(workspace, outside)


def test_landlock_restrictions_inherited_by_child_process():
    launcher, account, workspace, outside = setup_agent()
    external = outside / "external.txt"
    external.write_text("secret", encoding="utf-8")
    os.chown(external, account.pw_uid, account.pw_gid)
    external.chmod(0o600)

    code = f"""
import subprocess
import sys

child_code = (
    "from pathlib import Path; "
    "p = Path({str(external)!r}); "
    "exec('try:\\\\n p.read_text()\\\\n print(\\\\\\"CHILD_READ_ALLOWED\\\\\\")"
    "\\\\nexcept PermissionError:\\\\n print(\\\\\\"CHILD_READ_DENIED\\\\\\")')"
)

result = subprocess.run(
    [sys.executable, "-c", child_code],
    capture_output=True,
    text=True,
)

print(result.stdout, end="")
if result.returncode:
    print(result.stderr)
    raise SystemExit(result.returncode)
"""

    try:
        rc, stdout, stderr = run_probe(launcher, workspace, code)
        assert rc == 0, stderr
        assert "CHILD_READ_DENIED" in stdout
        assert "CHILD_READ_ALLOWED" not in stdout
    finally:
        cleanup(workspace, outside)
