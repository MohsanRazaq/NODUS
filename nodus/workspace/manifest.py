import hashlib
import json
import os
import stat
import os
import stat
from pathlib import Path

from .models import ChangeRecord, FileRecord, WorkspacePolicy
from .policy import is_excluded, validate_relative_path


def hash_fd(fd: int) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        block = os.read(fd, 1024 * 1024)
        if not block:
            break
        size += len(block)
        digest.update(block)
    return digest.hexdigest(), size


def hash_file(path: Path) -> FileRecord:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(f"unsupported file type or hard link: {path}")
        digest, size = hash_fd(fd)
        return FileRecord(path.as_posix(), digest, size, stat.S_IMODE(info.st_mode) & 0o755)
    finally:
        os.close(fd)


def write_manifest(path: Path, records: list[FileRecord]) -> None:
    payload = {
        "version": 1,
        "files": [record.to_dict() for record in sorted(records, key=lambda item: item.path)],
    }
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("x", encoding="utf-8") as stream:
        json.dump(payload, stream, sort_keys=True, separators=(",", ":"))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def read_manifest(path: Path) -> dict[str, FileRecord]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("version") != 1 or not isinstance(payload.get("files"), list):
        raise ValueError("unsupported workspace manifest")
    result = {}
    for item in payload["files"]:
        record = FileRecord(**item)
        if record.path in result:
            raise ValueError("duplicate manifest path")
        result[record.path] = record
    return result


def inspect_changes(workspace: Path, manifest_path: Path, policy: WorkspacePolicy | None = None) -> list[ChangeRecord]:
    policy = policy or WorkspacePolicy()
    baseline = read_manifest(manifest_path)
    current = {}
    for root, dirs, names in os.walk(workspace, topdown=True, followlinks=False):
        for name in dirs:
            if (Path(root) / name).is_symlink():
                raise ValueError(f"symlink directory rejected: {(Path(root) / name).relative_to(workspace)}")
        dirs[:] = sorted(name for name in dirs if name != ".git")
        for name in names:
            path = Path(root) / name
            relative = validate_relative_path(path.relative_to(workspace).as_posix())
            if relative == ".git" or relative.startswith(".git/") or is_excluded(relative, policy):
                continue
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError(f"unsafe workspace object detected: {relative}")
            current[relative] = hash_file(path)

    changes = []
    for relative in sorted(set(baseline) | set(current)):
        before = baseline.get(relative)
        after = current.get(relative)
        if before is None:
            status = "created"
        elif after is None:
            status = "deleted"
        elif before.sha256 != after.sha256 or before.mode != after.mode:
            status = "modified"
        else:
            continue
        changes.append(ChangeRecord(
            path=relative, status=status,
            before_sha256=before.sha256 if before else None,
            after_sha256=after.sha256 if after else None,
            before_size=before.size if before else None,
            after_size=after.size if after else None,
        ))
    return changes
