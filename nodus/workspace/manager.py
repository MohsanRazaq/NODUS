import os
import shutil
import subprocess
import stat
import uuid
from pathlib import Path

from .manifest import write_manifest
from .models import WorkspacePolicy, WorkspaceSession
from .scanner import create_snapshot


def initialize_isolated_git(workspace: Path) -> str:
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(workspace),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
    }

    def run(args):
        return subprocess.run(
            [
                "git",
                "-c", f"safe.directory={workspace}",
                "-C", str(workspace),
                *args,
            ],
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    run(["init", "--quiet"])
    run(["config", "--local", "user.name", "NODUS Workspace"])
    run(["config", "--local", "user.email", "nodus-workspace@localhost"])
    run(["config", "--local", "core.hooksPath", os.devnull])
    run(["config", "--local", "core.autocrlf", "false"])
    run(["add", "--all", "--", "."])
    run(["-c", "commit.gpgsign=false", "commit", "--allow-empty", "--quiet", "-m", "NODUS workspace baseline"])
    return run(["rev-parse", "HEAD"]).stdout.decode().strip()


class WorkspaceManager:
    def __init__(
        self,
        root: Path = Path("/var/lib/nodus/sessions"),
        policy: WorkspacePolicy | None = None,
        require_root: bool = True,
    ):
        self.root = Path(root)
        self.policy = policy or WorkspacePolicy()
        self.require_root = require_root
        self.manager_uid = 0 if require_root else os.geteuid()
        self.manager_gid = 0 if require_root else os.getegid()

    def _prepare_root(self):
        self.root.mkdir(parents=True, exist_ok=True, mode=0o711)
        info = self.root.lstat()

        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise ValueError("workspace session root must be a real directory")

        if info.st_uid != self.manager_uid:
            raise PermissionError("workspace session root has unsafe owner")

        if stat.S_IMODE(info.st_mode) != 0o711:
            os.chmod(self.root, 0o711)

    def create(self, source: Path, agent_uid: int, agent_gid: int) -> WorkspaceSession:
        if self.require_root and os.geteuid() != 0:
            raise PermissionError("workspace creation requires root")
        source = Path(source).resolve(strict=True)
        if not source.is_dir() or source == Path("/"):
            raise ValueError("source must be a non-root project directory")
        source_info = source.stat()
        if self.require_root and source_info.st_uid == 0:
            raise PermissionError("source project must not be owned by the NODUS manager identity")
        self._prepare_root()

        session_id = uuid.uuid4().hex
        session_root = self.root / session_id
        workspace = session_root / "project"
        session_root.mkdir(mode=0o711)
        workspace.mkdir(mode=0o700)
        os.chown(session_root, self.manager_uid, self.manager_gid)
        os.chown(workspace, agent_uid, agent_gid)

        try:
            records = create_snapshot(source, workspace, self.policy)
            for current, dirs, names in os.walk(workspace, topdown=True, followlinks=False):
                os.chown(current, agent_uid, agent_gid)
                for name in names:
                    path = Path(current) / name
                    if not path.is_symlink():
                        os.chown(path, agent_uid, agent_gid)
            initialize_isolated_git(workspace)
            git_dir = workspace / ".git"
            for current, dirs, names in os.walk(git_dir, topdown=True, followlinks=False):
                os.chown(current, agent_uid, agent_gid)
                for name in names:
                    item = Path(current) / name
                    if not item.is_symlink():
                        os.chown(item, agent_uid, agent_gid)
            manifest_path = session_root / "baseline.json"
            write_manifest(manifest_path, records)
            os.chown(manifest_path, self.manager_uid, self.manager_gid)
            os.chmod(manifest_path, 0o600)
            return WorkspaceSession(
                session_id=session_id, source=source, session_root=session_root,
                workspace=workspace, manifest_path=manifest_path,
                source_uid=source_info.st_uid, source_gid=source_info.st_gid,
                files=records,
            )
        except Exception:
            shutil.rmtree(session_root, ignore_errors=True)
            raise

    def destroy(self, session: WorkspaceSession) -> None:
        expected_parent = self.root.resolve(strict=True)
        actual_parent = session.session_root.parent.resolve(strict=True)
        if actual_parent != expected_parent or session.session_root.name != session.session_id:
            raise ValueError("refusing to remove workspace outside managed root")
        if session.workspace.exists():
            for current, dirs, names in os.walk(session.workspace, topdown=False, followlinks=False):
                for name in names:
                    path = Path(current) / name
                    if path.is_symlink() or path.is_file():
                        path.unlink()
                for name in dirs:
                    path = Path(current) / name
                    if path.is_symlink():
                        path.unlink()
                    else:
                        path.rmdir()
            session.workspace.rmdir()
        transactions = session.session_root / "transactions"
        if transactions.exists():
            shutil.rmtree(transactions)
        session.manifest_path.unlink(missing_ok=True)
        session.session_root.rmdir()
