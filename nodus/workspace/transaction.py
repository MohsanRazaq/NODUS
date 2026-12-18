import hashlib
import json
import os
import secrets
import stat
import uuid
from pathlib import Path

from .manifest import hash_fd, inspect_changes
from .models import ChangeRecord, WorkspacePolicy
from .policy import validate_relative_path


def _change_payload(session_id, changes):
    return {
        "session_id": session_id,
        "changes": [
            {
                "path": item.path,
                "status": item.status,
                "before_sha256": item.before_sha256,
                "after_sha256": item.after_sha256,
                "before_size": item.before_size,
                "after_size": item.after_size,
            }
            for item in changes
        ],
    }


def changeset_digest(session_id: str, changes: list[ChangeRecord]) -> str:
    raw = json.dumps(_change_payload(session_id, changes), sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def _open_parent(root_fd: int, relative: str, create: bool = False):
    parts = validate_relative_path(relative).split("/")
    current = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            try:
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0), dir_fd=current)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, 0o755, dir_fd=current)
                os.fsync(current)
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0), dir_fd=current)
            os.close(current)
            current = next_fd
        return current, parts[-1]
    except Exception:
        os.close(current)
        raise


def _source_state(root_fd: int, relative: str):
    try:
        parent, name = _open_parent(root_fd, relative)
    except FileNotFoundError:
        return None
    try:
        try:
            fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=parent)
        except FileNotFoundError:
            return None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError(f"unsafe source object: {relative}")
            digest, size = hash_fd(fd)
            return digest, size, stat.S_IMODE(info.st_mode) & 0o755
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def _write_all(fd: int, data: bytes):
    view = memoryview(data)
    while view:
        count = os.write(fd, view)
        if count <= 0:
            raise OSError("short write")
        view = view[count:]


def _atomic_json(path: Path, payload: dict):
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        _write_all(fd, json.dumps(payload, sort_keys=True).encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, path)
    dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _backup_file(parent_fd: int, name: str, backup_path: Path):
    source_fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=parent_fd)
    target_fd = os.open(backup_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        info = os.fstat(source_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("unsafe source object during backup")
        while True:
            block = os.read(source_fd, 1024 * 1024)
            if not block:
                break
            _write_all(target_fd, block)
        os.fchmod(target_fd, stat.S_IMODE(info.st_mode) & 0o755)
        os.fsync(target_fd)
    finally:
        os.close(source_fd)
        os.close(target_fd)
    backup_dir_fd = os.open(backup_path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(backup_dir_fd)
    finally:
        os.close(backup_dir_fd)


def _install_workspace_file(workspace_fd: int, relative: str, destination_fd: int, destination_name: str):
    source_parent, source_name = _open_parent(workspace_fd, relative)
    try:
        source_fd = os.open(source_name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=source_parent)
    finally:
        os.close(source_parent)
    temporary = f".nodus-{secrets.token_hex(12)}.tmp"
    try:
        info = os.fstat(source_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(f"unsafe workspace file: {relative}")
        target_fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=destination_fd)
        try:
            while True:
                block = os.read(source_fd, 1024 * 1024)
                if not block:
                    break
                _write_all(target_fd, block)
            os.fchmod(target_fd, stat.S_IMODE(info.st_mode) & 0o755)
            os.fsync(target_fd)
        finally:
            os.close(target_fd)
        os.replace(temporary, destination_name, src_dir_fd=destination_fd, dst_dir_fd=destination_fd)
        os.fsync(destination_fd)
    except Exception:
        try:
            os.unlink(temporary, dir_fd=destination_fd)
        except FileNotFoundError:
            pass
        raise
    finally:
        os.close(source_fd)


def _restore_entry(source_fd: int, transaction_root: Path, entry: dict):
    relative = validate_relative_path(entry["path"])
    parent, name = _open_parent(source_fd, relative, create=True)
    try:
        before = entry.get("before")
        current = _source_state(source_fd, relative)
        if before is None:
            if current is not None:
                os.unlink(name, dir_fd=parent)
                os.fsync(parent)
            return
        expected = tuple(before)
        if current == expected:
            return
        backup_name = entry.get("backup")
        if not backup_name:
            raise RuntimeError(f"cannot recover {relative}: durable backup is missing")
        backup_path = transaction_root / "backups" / backup_name
        backup_fd = os.open(backup_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        temporary = f".nodus-recover-{secrets.token_hex(8)}"
        restore_fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=parent)
        try:
            while True:
                block = os.read(backup_fd, 1024 * 1024)
                if not block:
                    break
                _write_all(restore_fd, block)
            os.fchmod(restore_fd, expected[2])
            os.fsync(restore_fd)
        finally:
            os.close(backup_fd)
            os.close(restore_fd)
        os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
        if _source_state(source_fd, relative) != expected:
            raise RuntimeError(f"recovery verification failed: {relative}")
    finally:
        os.close(parent)


class WorkspaceTransaction:
    def __init__(self, policy: WorkspacePolicy | None = None):
        self.policy = policy or WorkspacePolicy()

    def review(self, session):
        changes = inspect_changes(session.workspace, session.manifest_path, self.policy)
        return changes, changeset_digest(session.session_id, changes)

    def apply(self, session, approved_digest: str):
        changes, current_digest = self.review(session)
        if not secrets.compare_digest(current_digest, approved_digest):
            raise PermissionError("approval does not match the current exact change set")
        if not changes:
            return {"transaction_id": None, "applied": [], "status": "no_changes"}

        transactions_root = session.session_root / "transactions"
        transactions_root.mkdir(mode=0o700, exist_ok=True)
        os.chmod(transactions_root, 0o700)
        transaction_id = uuid.uuid4().hex
        transaction_root = transactions_root / transaction_id
        backup_root = transaction_root / "backups"
        backup_root.mkdir(parents=True, mode=0o700)
        journal_path = transaction_root / "journal.json"
        source_fd = os.open(session.source, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
        workspace_fd = os.open(session.workspace, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
        applied = []
        try:
            baseline = {item.path: item for item in session.files}
            for change in changes:
                current = _source_state(source_fd, change.path)
                before = baseline.get(change.path)
                expected = (before.sha256, before.size, before.mode) if before else None
                if current != expected:
                    raise RuntimeError(f"source conflict detected: {change.path}")

            journal = {
                "version": 2,
                "transaction_id": transaction_id,
                "session_id": session.session_id,
                "status": "applying",
                "changes": [],
            }
            _atomic_json(journal_path, journal)

            for index, change in enumerate(changes):
                parent, name = _open_parent(source_fd, change.path, create=change.status != "deleted")
                try:
                    current = _source_state(source_fd, change.path)
                    before = baseline.get(change.path)
                    expected = (before.sha256, before.size, before.mode) if before else None
                    if current != expected:
                        raise RuntimeError(f"source changed during synchronization: {change.path}")

                    backup_name = None
                    if current is not None:
                        backup_name = f"{index}.bin"
                        _backup_file(parent, name, backup_root / backup_name)

                    entry = {
                        "path": change.path,
                        "backup": backup_name,
                        "before": list(current) if current is not None else None,
                    }
                    journal["changes"].append(entry)
                    _atomic_json(journal_path, journal)

                    if change.status == "deleted":
                        os.unlink(name, dir_fd=parent)
                        os.fsync(parent)
                    else:
                        _install_workspace_file(workspace_fd, change.path, parent, name)
                    applied.append(change.path)
                finally:
                    os.close(parent)

            journal["status"] = "committed"
            _atomic_json(journal_path, journal)
            return {
                "transaction_id": transaction_id,
                "applied": applied,
                "status": "committed",
            }
        except Exception:
            for entry in reversed(journal["changes"] if "journal" in locals() else []):
                _restore_entry(source_fd, transaction_root, entry)
            if "journal" in locals():
                journal["status"] = "rolled_back"
                _atomic_json(journal_path, journal)
            raise
        finally:
            os.close(source_fd)
            os.close(workspace_fd)

    def recover(self, session):
        transactions_root = session.session_root / "transactions"
        if not transactions_root.exists():
            return []
        source_fd = os.open(session.source, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
        recovered = []
        try:
            for transaction_root in sorted(transactions_root.iterdir()):
                journal_path = transaction_root / "journal.json"
                if not journal_path.is_file() or journal_path.is_symlink():
                    continue
                journal = json.loads(journal_path.read_text(encoding="utf-8"))
                if journal.get("version") != 2 or journal.get("session_id") != session.session_id:
                    raise RuntimeError(f"invalid transaction journal: {journal_path}")
                if journal.get("status") in {"committed", "rolled_back"}:
                    continue
                if journal.get("status") != "applying":
                    raise RuntimeError(f"unknown transaction state: {journal_path}")
                for entry in reversed(journal.get("changes", [])):
                    _restore_entry(source_fd, transaction_root, entry)
                journal["status"] = "rolled_back"
                _atomic_json(journal_path, journal)
                recovered.append(journal["transaction_id"])
        finally:
            os.close(source_fd)
        return recovered
