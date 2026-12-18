import os
import subprocess

from nodus.workspace import WorkspaceManager, WorkspacePolicy, inspect_changes


def make_repo(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    subprocess.run(["git", "init", "--quiet", str(source)], check=True)
    subprocess.run(["git", "-C", str(source), "config", "user.name", "NODUS Tests"], check=True)
    subprocess.run(["git", "-C", str(source), "config", "user.email", "tests@localhost"], check=True)
    (source / "app.py").write_text("print('safe')\n")
    (source / ".env").write_text("SECRET=do-not-copy\n")
    (source / "large.bin").write_bytes(b"x" * 4096)
    (source / ".venv").mkdir()
    (source / ".venv" / "payload").write_text("do-not-copy")
    subprocess.run(["git", "-C", str(source), "add", "app.py", "large.bin", ".venv"], check=True)
    subprocess.run(["git", "-C", str(source), "commit", "-m", "baseline", "--quiet"], check=True)
    return source


def make_manager(tmp_path):
    root = tmp_path / "managed"
    root.mkdir(mode=0o700)
    return WorkspaceManager(root, WorkspacePolicy(max_file_bytes=8192), require_root=False)


def test_snapshot_excludes_secrets_and_runtime_artifacts(tmp_path):
    source = make_repo(tmp_path)
    manager = make_manager(tmp_path)
    session = manager.create(source, os.getuid(), os.getgid())
    assert (session.workspace / "app.py").read_text() == "print('safe')\n"
    assert not (session.workspace / ".env").exists()
    assert not (session.workspace / ".venv").exists()
    assert (session.workspace / ".git").is_dir()
    assert inspect_changes(session.workspace, session.manifest_path) == []
    manager.destroy(session)


def test_change_detection_reports_create_modify_delete(tmp_path):
    source = make_repo(tmp_path)
    manager = make_manager(tmp_path)
    session = manager.create(source, os.getuid(), os.getgid())
    (session.workspace / "app.py").write_text("print('changed')\n")
    (session.workspace / "new.txt").write_text("new\n")
    (session.workspace / "large.bin").unlink()
    changes = {item.path: item.status for item in inspect_changes(session.workspace, session.manifest_path)}
    assert changes == {"app.py": "modified", "large.bin": "deleted", "new.txt": "created"}
    manager.destroy(session)


def test_snapshot_rejects_symlink_in_tracked_path(tmp_path):
    source = make_repo(tmp_path)
    outside = tmp_path / "outside"
    outside.write_text("outside")
    (source / "escape").symlink_to(outside)
    subprocess.run(["git", "-C", str(source), "add", "escape"], check=True)
    manager = make_manager(tmp_path)
    try:
        manager.create(source, os.getuid(), os.getgid())
    except (OSError, ValueError):
        pass
    else:
        raise AssertionError("tracked symlink was not rejected")
