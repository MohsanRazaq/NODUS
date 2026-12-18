import hashlib
import os
import stat
import subprocess
from pathlib import Path

from .manifest import hash_fd
from .models import FileRecord, WorkspacePolicy
from .policy import is_excluded, is_explicitly_included, validate_relative_path


def _filesystem_candidates(source: Path, policy: WorkspacePolicy) -> list[str]:
    candidates = []

    for current, dirs, files in os.walk(source, topdown=True, followlinks=False):
        current_path = Path(current)
        relative_dir = current_path.relative_to(source)

        dirs[:] = [
            name for name in dirs
            if not (current_path / name).is_symlink()
            and not is_excluded(
                (relative_dir / name).as_posix() if relative_dir.parts else name,
                policy,
            )
        ]

        for name in files:
            path = current_path / name
            if path.is_symlink() or not path.is_file():
                continue

            relative = path.relative_to(source).as_posix()
            relative = validate_relative_path(relative)

            if not is_excluded(relative, policy):
                candidates.append(relative)

    return sorted(candidates)


def _git_candidates(source: Path, policy: WorkspacePolicy) -> list[str]:
    probe = subprocess.run(
        ["git", "-C", str(source), "rev-parse", "--is-inside-work-tree"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    if probe.returncode != 0:
        error = probe.stderr.decode(errors="replace").lower()
        if "not a git repository" in error or "outside repository" in error:
            return _filesystem_candidates(source, policy)
        raise subprocess.CalledProcessError(
            probe.returncode, probe.args, probe.stdout, probe.stderr
        )

    result = subprocess.run(
        ["git", "-C", str(source), "ls-files", "-co", "--exclude-standard", "-z"],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )

    candidates = set()
    for raw in result.stdout.split(b"\0"):
        if raw:
            relative = validate_relative_path(os.fsdecode(raw))
            if not is_excluded(relative, policy):
                candidates.add(relative)

    if policy.include_ignored:
        result = subprocess.run(
            ["git", "-C", str(source), "ls-files", "-o", "-i", "--exclude-standard", "-z"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        for raw in result.stdout.split(b"\0"):
            if raw:
                relative = validate_relative_path(os.fsdecode(raw))
                if is_explicitly_included(relative, policy) and not is_excluded(relative, policy):
                    candidates.add(relative)

    return sorted(candidates)


def _open_dir_at(parent_fd: int, name: str) -> int:
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0), dir_fd=parent_fd)


def _copy_one(source_fd: int, destination: Path, relative: str, policy: WorkspacePolicy) -> FileRecord:
    parts = relative.split("/")
    current_fd = os.dup(source_fd)
    try:
        for part in parts[:-1]:
            next_fd = _open_dir_at(current_fd, part)
            os.close(current_fd)
            current_fd = next_fd
        fd = os.open(parts[-1], os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=current_fd)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                raise ValueError(f"non-regular file rejected: {relative}")
            if before.st_nlink != 1:
                raise ValueError(f"hard-linked file rejected: {relative}")
            if before.st_size > policy.max_file_bytes:
                raise ValueError(f"file exceeds per-file limit: {relative}")
            digest, size = hash_fd(fd)
            if size > policy.max_file_bytes:
                raise ValueError(f"file grew beyond per-file limit: {relative}")
            os.lseek(fd, 0, os.SEEK_SET)
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            out_fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            copied = 0
            copied_digest = hashlib.sha256()
            try:
                while True:
                    block = os.read(fd, 1024 * 1024)
                    if not block:
                        break
                    copied += len(block)
                    if copied > policy.max_file_bytes:
                        raise ValueError(f"file grew beyond per-file limit: {relative}")
                    copied_digest.update(block)
                    view = memoryview(block)
                    while view:
                        written = os.write(out_fd, view)
                        view = view[written:]
                os.fsync(out_fd)
            finally:
                os.close(out_fd)
            after = os.fstat(fd)
            if copied != size or copied_digest.hexdigest() != digest or (
                before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns
            ) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
                destination.unlink(missing_ok=True)
                raise RuntimeError(f"source changed while snapshotting: {relative}")
            mode = stat.S_IMODE(before.st_mode) & 0o755
            os.chmod(destination, mode)
            return FileRecord(relative, digest, size, mode)
        finally:
            os.close(fd)
    finally:
        os.close(current_fd)


def create_snapshot(source: Path, destination: Path, policy: WorkspacePolicy) -> list[FileRecord]:
    candidates = _git_candidates(source, policy)
    if len(candidates) > policy.max_files:
        raise ValueError("project exceeds workspace file-count limit")
    source_fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    records = []
    total = 0
    try:
        for relative in candidates:
            record = _copy_one(source_fd, destination / relative, relative, policy)
            total += record.size
            if total > policy.max_total_bytes:
                raise ValueError("project exceeds workspace total-size limit")
            records.append(record)
    finally:
        os.close(source_fd)
    return records
