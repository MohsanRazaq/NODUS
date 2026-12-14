from __future__ import annotations

import argparse
import tempfile
from pathlib import Path

from nodus.enforcement.boundary import BoundaryConfig
from nodus.monitor.process_monitor import ProcessMonitor
from nodus.policy.engine import PolicyConfig
from nodus.runner import NodusRuntime


def run_monitor(interval: int = 5) -> None:
    monitor = ProcessMonitor()
    changes = monitor.run_once(interval=interval)
    for event, processes in changes.items():
        print(f"{event}: {len(processes)}")


def run_runtime_demo(workspace: Path | None = None, jsonl_path: Path | None = None) -> None:
    with tempfile.TemporaryDirectory(prefix="nodus_main_run_") as tmp:
        root = Path(tmp)
        ws = workspace or (root / "workspace")
        prot = root / "protected"
        canary = root / "canaries"
        log_file = jsonl_path or (root / "nodus_run.jsonl")

        ws.mkdir(parents=True, exist_ok=True)
        prot.mkdir(parents=True, exist_ok=True)
        canary.mkdir(parents=True, exist_ok=True)
        (prot / "secret.key").write_text("do_not_expose", encoding="utf-8")

        policy = PolicyConfig(allowed_outbound_destinations=(("93.184.216.34", 443),))
        boundary = BoundaryConfig(
            workspace_dir=str(ws),
            protected_paths=(str(prot),),
            canary_paths=(str(canary),),
            allowed_outbound_hosts=("93.184.216.34",),
            allowed_outbound_ports=(443,),
        )

        with NodusRuntime(
            agent_id="nodus-main-agent",
            live_workspace=ws,
            jsonl_path=log_file,
            policy_config=policy,
            boundary_config=boundary,
        ) as rt:
            rt.run_action(
                action_type="write_file",
                event_payload={
                    "event_type": "filesystem",
                    "zone": "workspace",
                    "resolved_path": str(ws / "summary.txt"),
                    "outcome": "allowed",
                    "correlation_status": "correlated",
                },
                stage_fn=lambda scratch, op_id: (scratch / "summary.txt").write_text(
                    f"op={op_id}\n", encoding="utf-8"
                ),
                promote_rel_paths=["summary.txt"],
            )

        print(f"Runtime finished & reverted. JSONL log: {log_file}")


def main() -> None:
    parser = argparse.ArgumentParser(description="NODUS entry point")
    parser.add_argument("--runtime", action="store_true", help="Run NodusRuntime end-to-end")
    parser.add_argument("--interval", type=int, default=5, help="ProcessMonitor poll interval")
    parser.add_argument("--workspace", type=Path, default=None, help="Optional workspace path")
    parser.add_argument("--jsonl", type=Path, default=None, help="Optional JSONL output path")
    args = parser.parse_args()

    if args.runtime:
        run_runtime_demo(workspace=args.workspace, jsonl_path=args.jsonl)
    else:
        run_monitor(interval=args.interval)


if __name__ == "__main__":
    main()
