import fnmatch
from pathlib import PurePosixPath

from .models import WorkspacePolicy


_SECRET_NAMES = (
    "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore",
    "*_rsa", "*_ed25519", "*_ecdsa", "*_dsa",
    "*credential*", "*secret*", "*token*",
)


def validate_relative_path(value: str) -> str:
    path = PurePosixPath(value)
    if not value or path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise ValueError(f"unsafe relative path: {value!r}")
    if "\x00" in value or "\\" in value:
        raise ValueError(f"unsafe relative path: {value!r}")
    if path.parts[0] == ".git":
        raise ValueError("Git metadata is never eligible for snapshotting")
    return path.as_posix()


def is_excluded(relative: str, policy: WorkspacePolicy) -> bool:
    path = PurePosixPath(relative)
    parts = path.parts
    if any(part in policy.excluded_names for part in parts):
        return True
    if any(part.endswith(policy.excluded_suffixes) for part in parts):
        return True
    name = path.name
    if any(fnmatch.fnmatchcase(name, pattern) for pattern in policy.excluded_files):
        return True
    if name.startswith(".env"):
        return True
    if any(fnmatch.fnmatchcase(name.lower(), pattern) for pattern in _SECRET_NAMES):
        return True
    return False


def is_explicitly_included(relative: str, policy: WorkspacePolicy) -> bool:
    return any(fnmatch.fnmatchcase(relative, pattern) for pattern in policy.include_ignored)
