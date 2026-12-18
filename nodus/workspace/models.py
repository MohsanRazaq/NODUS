from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class WorkspacePolicy:
    max_files: int = 20000
    max_file_bytes: int = 50 * 1024 * 1024
    max_total_bytes: int = 1024 * 1024 * 1024
    include_ignored: tuple[str, ...] = ()
    excluded_names: tuple[str, ...] = (
        ".git", ".venv", "venv", "env", "node_modules", "__pycache__",
        ".pytest_cache", ".mypy_cache", ".ruff_cache", "build", "dist",
    )
    excluded_suffixes: tuple[str, ...] = (".egg-info", ".pyc", ".pyo", ".bak")
    excluded_files: tuple[str, ...] = (
        ".env", ".env.*", "id_rsa", "id_ed25519", "id_ecdsa",
        "credentials", "secrets.json", "secrets.yaml", "secrets.yml",
    )


@dataclass(frozen=True)
class FileRecord:
    path: str
    sha256: str
    size: int
    mode: int

    def to_dict(self):
        return asdict(self)


@dataclass(frozen=True)
class ChangeRecord:
    path: str
    status: str
    before_sha256: Optional[str] = None
    after_sha256: Optional[str] = None
    before_size: Optional[int] = None
    after_size: Optional[int] = None


@dataclass
class WorkspaceSession:
    session_id: str
    source: Path
    session_root: Path
    workspace: Path
    manifest_path: Path
    source_uid: int
    source_gid: int
    files: list[FileRecord] = field(default_factory=list)
