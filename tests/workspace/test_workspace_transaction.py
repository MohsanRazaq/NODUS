import os
from pathlib import Path

import pytest

from nodus.workspace.manager import WorkspaceManager
from nodus.workspace.transaction import WorkspaceTransaction


def make_project(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "tracked.txt").write_text("original")
    os.system(f"git -C '{source}' init -q")
    os.system(f"git -C '{source}' config user.email test@example.invalid")
    os.system(f"git -C '{source}' config user.name Test")
    os.system(f"git -C '{source}' add tracked.txt")
    os.system(f"git -C '{source}' commit -qm initial")
    return source


def test_approved_changes_sync_and_reject_stale_approval(tmp_path):
    source = make_project(tmp_path)
    manager = WorkspaceManager(tmp_path / "sessions", require_root=False)
    session = manager.create(source, os.getuid(), os.getgid())
    transaction = WorkspaceTransaction()
    (session.workspace / "tracked.txt").write_text("agent update")
    (session.workspace / "new.txt").write_text("new file")
    changes, digest = transaction.review(session)
    assert {item.status for item in changes} == {"modified", "created"}
    (session.workspace / "new.txt").write_text("changed after approval")
    with pytest.raises(PermissionError):
        transaction.apply(session, digest)
    changes, digest = transaction.review(session)
    result = transaction.apply(session, digest)
    assert result["status"] == "committed"
    assert (source / "tracked.txt").read_text() == "agent update"
    assert (source / "new.txt").read_text() == "changed after approval"
    manager.destroy(session)


def test_source_conflict_prevents_any_sync(tmp_path):
    source = make_project(tmp_path)
    manager = WorkspaceManager(tmp_path / "sessions", require_root=False)
    session = manager.create(source, os.getuid(), os.getgid())
    transaction = WorkspaceTransaction()
    (session.workspace / "tracked.txt").write_text("agent update")
    _, digest = transaction.review(session)
    (source / "tracked.txt").write_text("user changed original")
    with pytest.raises(RuntimeError, match="source conflict"):
        transaction.apply(session, digest)
    assert (source / "tracked.txt").read_text() == "user changed original"
    manager.destroy(session)


def test_deleted_file_is_synchronized(tmp_path):
    source = make_project(tmp_path)
    manager = WorkspaceManager(tmp_path / "sessions", require_root=False)
    session = manager.create(source, os.getuid(), os.getgid())
    transaction = WorkspaceTransaction()
    (session.workspace / "tracked.txt").unlink()
    _, digest = transaction.review(session)
    result = transaction.apply(session, digest)
    assert result["status"] == "committed"
    assert not (source / "tracked.txt").exists()
    manager.destroy(session)


def test_partial_failure_rolls_back_prior_file_changes(tmp_path, monkeypatch):
    import nodus.workspace.transaction as transaction_module

    source = make_project(tmp_path)
    (source / "z-new.txt").write_text("before")
    os.system(f"git -C '{source}' add z-new.txt")
    os.system(f"git -C '{source}' commit -qm second")
    manager = WorkspaceManager(tmp_path / "sessions", require_root=False)
    session = manager.create(source, os.getuid(), os.getgid())
    transaction = WorkspaceTransaction()
    (session.workspace / "tracked.txt").write_text("changed")
    (session.workspace / "z-new.txt").write_text("changed too")
    _, digest = transaction.review(session)
    original_copy = transaction_module._install_workspace_file

    def fail_on_second(workspace_fd, relative, destination_fd, destination_name):
        if relative == "z-new.txt":
            raise OSError("simulated write failure")
        return original_copy(workspace_fd, relative, destination_fd, destination_name)

    monkeypatch.setattr(transaction_module, "_install_workspace_file", fail_on_second)
    with pytest.raises(OSError, match="simulated write failure"):
        transaction.apply(session, digest)
    assert (source / "tracked.txt").read_text() == "original"
    assert (source / "z-new.txt").read_text() == "before"
    manager.destroy(session)



def test_recovery_rolls_back_interrupted_transaction(tmp_path):
    import json
    from nodus.workspace.transaction import _atomic_json, _backup_file, _open_parent

    source = make_project(tmp_path)
    manager = WorkspaceManager(tmp_path / "sessions", require_root=False)
    session = manager.create(source, os.getuid(), os.getgid())
    tx = WorkspaceTransaction()
    original = (source / "tracked.txt").read_text()
    (session.workspace / "tracked.txt").write_text("agent version")
    changes, digest = tx.review(session)

    transactions_root = session.session_root / "transactions"
    transaction_root = transactions_root / "simulated-crash"
    backup_root = transaction_root / "backups"
    backup_root.mkdir(parents=True, mode=0o700)
    source_fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY)
    try:
        parent, name = _open_parent(source_fd, "tracked.txt")
        try:
            _backup_file(parent, name, backup_root / "0.bin")
        finally:
            os.close(parent)
    finally:
        os.close(source_fd)

    journal_path = transaction_root / "journal.json"
    journal = {
        "version": 2,
        "transaction_id": "simulated-crash",
        "session_id": session.session_id,
        "status": "applying",
        "changes": [{
            "path": "tracked.txt",
            "backup": "0.bin",
            "before": [session.files[0].sha256, session.files[0].size, session.files[0].mode],
        }],
    }
    _atomic_json(journal_path, journal)
    (source / "tracked.txt").write_text("partially synchronized")

    assert tx.recover(session) == ["simulated-crash"]
    assert (source / "tracked.txt").read_text() == original
    assert json.loads(journal_path.read_text())["status"] == "rolled_back"
    manager.destroy(session)


def test_recovery_is_idempotent(tmp_path):
    from nodus.workspace.transaction import _atomic_json, _backup_file, _open_parent

    source = make_project(tmp_path)
    manager = WorkspaceManager(tmp_path / "sessions", require_root=False)
    session = manager.create(source, os.getuid(), os.getgid())
    tx = WorkspaceTransaction()
    transaction_root = session.session_root / "transactions" / "crash-twice"
    backup_root = transaction_root / "backups"
    backup_root.mkdir(parents=True, mode=0o700)
    source_fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY)
    try:
        parent, name = _open_parent(source_fd, "tracked.txt")
        try:
            _backup_file(parent, name, backup_root / "0.bin")
        finally:
            os.close(parent)
    finally:
        os.close(source_fd)
    journal = {
        "version": 2,
        "transaction_id": "crash-twice",
        "session_id": session.session_id,
        "status": "applying",
        "changes": [{
            "path": "tracked.txt",
            "backup": "0.bin",
            "before": [session.files[0].sha256, session.files[0].size, session.files[0].mode],
        }],
    }
    _atomic_json(transaction_root / "journal.json", journal)
    (source / "tracked.txt").write_text("partial")
    assert tx.recover(session) == ["crash-twice"]
    assert tx.recover(session) == []
    assert (source / "tracked.txt").read_text() == "original"
    manager.destroy(session)


def test_recovery_refuses_missing_backup_without_destroying_source(tmp_path):
    from nodus.workspace.transaction import _atomic_json

    source = make_project(tmp_path)
    manager = WorkspaceManager(tmp_path / "sessions", require_root=False)
    session = manager.create(source, os.getuid(), os.getgid())
    tx = WorkspaceTransaction()
    transaction_root = session.session_root / "transactions" / "broken"
    (transaction_root / "backups").mkdir(parents=True, mode=0o700)
    journal = {
        "version": 2,
        "transaction_id": "broken",
        "session_id": session.session_id,
        "status": "applying",
        "changes": [{
            "path": "tracked.txt",
            "backup": "missing.bin",
            "before": [session.files[0].sha256, session.files[0].size, session.files[0].mode],
        }],
    }
    _atomic_json(transaction_root / "journal.json", journal)
    (source / "tracked.txt").write_text("partial")
    with pytest.raises(FileNotFoundError):
        tx.recover(session)
    assert (source / "tracked.txt").read_text() == "partial"
    manager.destroy(session)
