from __future__ import annotations
import errno,os,time
from dataclasses import dataclass,field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

def _is_within(target:str,root:str |None)->bool:
    if not root:
        return False
    
    root_norm=os.path.abspath(root)
    
    try:
        return os.path.commonpath([target,root_norm])==root_norm
    except ValueError:
        return False
    
    
def classify_path(
    
    raw_path:str,
    workspace_dir:str|None=None,
    protected_paths:list[str]|None=None,
    canary_paths:list[str]|None=None,
)->dict[str,Any]:
    normalized_path=os.path.abspath(raw_path)
    resolve_error:str |None=None
    
    try:
        resolved_path=os.path.realpath(raw_path)
    except OSError as exc:
        resolved_path=normalized_path
        
        resolve_error=errno.errorcode.get(exc.errno or -1,str(exc.errno))
        
    candidate=resolved_path or normalized_path
    canaries=canary_paths or []
    protected=protected_paths or []
    
    if any(candidate==os.path.realpath(c) or _is_within(candidate,c) for c in canaries):
        zone="canary"
    elif any(candidate==os.path.realpath(p) or _is_within(candidate,p) for p in protected):
        zone="protected"
    elif _is_within(candidate,workspace_dir):
        zone="workspace"
    else:
        zone="external"
        
    return {
        "raw_path":raw_path,
        "normalized_path":normalized_path,
        "resolved_path":resolved_path,
        "zone":zone,
        "resolve_error":resolve_error,
    }
    
    
@dataclass
class FileTelemetryEvent:
    timestamp: str
    monotonic_ts: float
    pid: int | None
    ppid: int | None
    process_identity: tuple[int, int] | None
    operation: str
    raw_path: str
    normalized_path: str
    resolved_path: str
    zone: str
    outcome: str
    errno_name: str | None = None
    uncertainty_flag: bool = False
    operation_id: str | None = None
    correlation_status: str = "uncorrelated"
    correlation_reason: str = "not_correlated"
    extra: dict[str, Any] = field(default_factory=dict)


def record_file_access(
    *,
    operation: str,
    raw_path: str,
    outcome: str,
    pid: int | None = None,
    ppid: int | None = None,
    process_identity: tuple[int, int] | None = None,
    errno_code: int | None = None,
    workspace_dir: str | None = None,
    protected_paths: list[str] | None = None,
    canary_paths: list[str] | None = None,
    uncertain: bool = False,
) -> FileTelemetryEvent:
    path_info = classify_path(raw_path, workspace_dir, protected_paths, canary_paths)
    errno_name = errno.errorcode.get(errno_code) if errno_code is not None else path_info["resolve_error"]
    uncertainty_flag = bool(uncertain or process_identity is None or path_info["resolve_error"] is not None)

    return FileTelemetryEvent(
        timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        monotonic_ts=time.monotonic(),
        pid=pid,
        ppid=ppid,
        process_identity=process_identity,
        operation=operation,
        raw_path=path_info["raw_path"],
        normalized_path=path_info["normalized_path"],
        resolved_path=path_info["resolved_path"],
        zone=path_info["zone"],
        outcome=outcome,
        errno_name=errno_name,
        uncertainty_flag=uncertainty_flag,
    )