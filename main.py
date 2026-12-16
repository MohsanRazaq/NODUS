from __future__ import annotations

import argparse
import json
import signal
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from nodus.monitor.proc_reader import redact_cmdline
from nodus.monitor.process_monitor import ProcessMonitor

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    console: Console | None = Console()
except ImportError:  # pragma: no cover
    console = None
    Panel = None
    Table = None

DEFAULT_NOISE_EXES: tuple[str, ...] = (
    "systemd",
    "dbus",
    "gvfs",
    "pipewire",
    "wireplumber",
    "polkit",
    "xdg-",
)

SUSPICIOUS_PATTERNS: tuple[str, ...] = (
    "/tmp/",
    "/dev/shm/",
    "curl",
    "wget",
    "nc ",
    "ncat",
    "base64",
    "chmod +x",
    "eval ",
    "exec ",
)


def _now_ts() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _print_msg(markup: str, plain: str | None = None) -> None:
    if console is not None and Table is not None:
        console.print(markup)
    else:
        print(plain if plain is not None else markup)


def _append_jsonl(out_file: Path, records: list[dict[str, Any]]) -> None:
    if not records:
        return
    with out_file.open("a", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")


def _render_snapshot_diff(changes: dict[str, list[dict[str, Any]]], interval: int) -> None:
    if console is not None and Table is not None:
        table = Table(title=f"NODUS Live Process Snapshot Diff (interval={interval}s)")
        table.add_column("Event", style="bold cyan")
        table.add_column("Count", justify="right", style="bold green")
        for event, processes in changes.items():
            table.add_row(str(event), str(len(processes)))
        console.print(table)
    else:
        print(f"--- NODUS Live Snapshot Diff (interval={interval}s) ---")
        for event, processes in changes.items():
            print(f"{event}: {len(processes)}")


def run_monitor(
    *,
    interval: int = 5,
    jsonl_path: Path | None = None,
    continuous: bool = False,
) -> None:
    monitor = ProcessMonitor(output_file=jsonl_path) if jsonl_path else ProcessMonitor()
    stop_requested = False

    def _handle_stop(signum: int, frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    try:
        while True:
            changes = monitor.run_once(interval=interval)
            _render_snapshot_diff(changes, interval=interval)
            if not continuous or stop_requested:
                break
    finally:
        if continuous:
            _print_msg("\n[bold]Stopped live snapshot monitoring.[/bold]", "\nStopped live snapshot monitoring.")


def _collect_lineage_tree(
    processes: list[dict[str, Any]],
    root_pid: int,
) -> set[int]:
    children_map: dict[int, list[int]] = {}
    for proc in processes:
        pid = proc.get("PID")
        ppid = proc.get("PPID")
        if isinstance(pid, int) and isinstance(ppid, int):
            children_map.setdefault(ppid, []).append(pid)

    descendants: set[int] = set()
    stack: list[int] = [root_pid]
    while stack:
        cur = stack.pop()
        for child_pid in children_map.get(cur, []):
            if child_pid not in descendants:
                descendants.add(child_pid)
                stack.append(child_pid)
    return descendants


def _evaluate_birth_record(
    *,
    ident: tuple[int, int],
    pid: int | None,
    ppid: int | None,
    exe_path: str | None,
    safe_cmd: list[str],
    match_exe: tuple[str, ...],
    match_cmd: tuple[str, ...],
    ignore_exe: tuple[str, ...],
    filter_ppid: int | None,
    descendant_pids: set[int] | None,
    flagged_only: bool,
) -> dict[str, Any] | None:
    if pid is None:
        return None

    exe_str = (exe_path or "").lower()
    cmd_str = " ".join(safe_cmd).lower()
    combined = f"{exe_str} {cmd_str}".strip()

    if filter_ppid is not None and ppid != filter_ppid:
        return None

    if descendant_pids is not None and pid not in descendant_pids:
        return None

    if ignore_exe and any(pat.lower() in exe_str for pat in ignore_exe):
        return None

    if match_exe and not any(pat.lower() in exe_str for pat in match_exe):
        return None

    if match_cmd and not any(pat.lower() in cmd_str for pat in match_cmd):
        return None

    reasons: list[str] = []
    for pat in SUSPICIOUS_PATTERNS:
        if pat.lower() in combined:
            reasons.append(f"pattern:{pat.strip()}")

    if exe_path is None:
        reasons.append("missing_exe_path")

    flagged = len(reasons) > 0
    if flagged_only and not flagged:
        return None

    return {
        "timestamp": _now_ts(),
        "event": "born",
        "process_identity": [ident[0], ident[1]],
        "pid": pid,
        "ppid": ppid,
        "exe_path": exe_path,
        "cmdline": safe_cmd,
        "flagged": flagged,
        "flag_reasons": reasons,
    }


def _render_birth_event(rec: dict[str, Any], ident: tuple[int, int]) -> None:
    cmd_preview = " ".join(str(x) for x in rec["cmdline"])
    if rec["flagged"]:
        reasons_txt = ", ".join(rec["flag_reasons"])
        _print_msg(
            f"[bold red][FLAGGED][/bold red] [dim]{rec['timestamp']}[/dim] "
            f"id=[cyan]({ident[0]}, {ident[1]})[/cyan] pid=[bold]{rec['pid']}[/bold] "
            f"ppid={rec['ppid']} exe=[yellow]{rec['exe_path']}[/yellow] "
            f"cmd=[white]{cmd_preview}[/white] [bold red]({reasons_txt})[/bold red]",
            plain=(
                f"[FLAGGED] {rec['timestamp']} id=({ident[0]}, {ident[1]}) "
                f"pid={rec['pid']} ppid={rec['ppid']} exe={rec['exe_path']} "
                f"cmd={rec['cmdline']} reasons={rec['flag_reasons']}"
            ),
        )
    else:
        _print_msg(
            f"[bold green][BORN][/bold green] [dim]{rec['timestamp']}[/dim] "
            f"id=[cyan]({ident[0]}, {ident[1]})[/cyan] pid=[bold]{rec['pid']}[/bold] "
            f"ppid={rec['ppid']} exe=[green]{rec['exe_path']}[/green] "
            f"cmd=[white]{cmd_preview}[/white]",
            plain=(
                f"[BORN] {rec['timestamp']} id=({ident[0]}, {ident[1]}) "
                f"pid={rec['pid']} ppid={rec['ppid']} exe={rec['exe_path']} "
                f"cmd={rec['cmdline']}"
            ),
        )


def watch_born_processes(
    *,
    poll_interval: float = 0.5,
    jsonl_path: Path | None = None,
    match_exe: tuple[str, ...] = (),
    match_cmd: tuple[str, ...] = (),
    ignore_exe: tuple[str, ...] = (),
    filter_ppid: int | None = None,
    tree_root_pid: int | None = None,
    quiet_noise: bool = False,
    flagged_only: bool = False,
    max_events: int | None = None,
) -> None:
    out_file = jsonl_path or Path("/tmp/nodus_born_processes.jsonl")
    out_file.parent.mkdir(parents=True, exist_ok=True)

    effective_ignore = tuple(
        dict.fromkeys((*ignore_exe, *(DEFAULT_NOISE_EXES if quiet_noise else ())))
    )
    monitor = ProcessMonitor(output_file=out_file)
    seen_identities: set[tuple[int, int]] = set()
    stop_requested = False

    def _handle_stop(signum: int, frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    initial = monitor.get_snapshot()
    for proc in initial.get("processes", []):
        ident = proc.get("process_identity")
        if ident is not None:
            seen_identities.add((int(ident[0]), int(ident[1])))

    emitted_count = 0
    flagged_count = 0
    _append_jsonl(
        out_file,
        [
            {
                "timestamp": _now_ts(),
                "event": "watch_start",
                "poll_interval": poll_interval,
                "filter_ppid": filter_ppid,
                "tree_root_pid": tree_root_pid,
                "match_exe": list(match_exe),
                "match_cmd": list(match_cmd),
                "ignore_exe": list(effective_ignore),
                "flagged_only": flagged_only,
            }
        ],
    )

    header_lines = [
        f"[bold cyan]Log file:[/bold cyan] {out_file}",
        f"[bold cyan]Poll interval:[/bold cyan] {poll_interval}s",
    ]
    if effective_ignore:
        header_lines.append(f"[bold cyan]Ignore exe:[/bold cyan] {', '.join(effective_ignore)}")
    if match_exe:
        header_lines.append(f"[bold cyan]Match exe:[/bold cyan] {', '.join(match_exe)}")
    if match_cmd:
        header_lines.append(f"[bold cyan]Match cmd:[/bold cyan] {', '.join(match_cmd)}")
    if filter_ppid is not None:
        header_lines.append(f"[bold cyan]Direct PPID:[/bold cyan] {filter_ppid}")
    if tree_root_pid is not None:
        header_lines.append(f"[bold cyan]Descendant tree root PID:[/bold cyan] {tree_root_pid}")
    if flagged_only:
        header_lines.append("[bold yellow]Mode:[/bold yellow] Flagged events only")

    if console is not None and Panel is not None:
        console.print(
            Panel("\n".join(header_lines), title="NODUS Real-Time Process Watcher (Ctrl+C to stop)")
        )
    else:
        for line in header_lines:
            print(line)
        print("Press Ctrl+C to stop.\n")

    try:
        while not stop_requested:
            snap = monitor.get_snapshot()
            procs = snap.get("processes", [])
            desc_pids = (
                _collect_lineage_tree(procs, tree_root_pid)
                if tree_root_pid is not None
                else None
            )

            batch: list[dict[str, Any]] = []
            for proc in procs:
                raw_ident = proc.get("process_identity")
                if raw_ident is None:
                    continue
                ident = (int(raw_ident[0]), int(raw_ident[1]))
                if ident in seen_identities:
                    continue

                seen_identities.add(ident)
                safe_cmd = redact_cmdline(proc.get("cmdline", []))
                rec = _evaluate_birth_record(
                    ident=ident,
                    pid=proc.get("PID"),
                    ppid=proc.get("PPID"),
                    exe_path=proc.get("exe_path"),
                    safe_cmd=safe_cmd,
                    match_exe=match_exe,
                    match_cmd=match_cmd,
                    ignore_exe=effective_ignore,
                    filter_ppid=filter_ppid,
                    descendant_pids=desc_pids,
                    flagged_only=flagged_only,
                )
                if rec is not None:
                    batch.append(rec)
                    emitted_count += 1
                    if rec["flagged"]:
                        flagged_count += 1
                    _render_birth_event(rec, ident)
                    if max_events is not None and emitted_count >= max_events:
                        stop_requested = True
                        break

            _append_jsonl(out_file, batch)
            if stop_requested:
                break
            time.sleep(poll_interval)
    finally:
        _append_jsonl(
            out_file,
            [
                {
                    "timestamp": _now_ts(),
                    "event": "watch_stop",
                    "tracked_identities_total": len(seen_identities),
                    "emitted_events": emitted_count,
                    "flagged_events": flagged_count,
                }
            ],
        )
        _print_msg(
            f"\n[bold]Stopped watching.[/bold] Emitted [green]{emitted_count}[/green] "
            f"event(s) ([red]{flagged_count} flagged[/red]) -> [cyan]{out_file}[/cyan]",
            plain=(
                f"\nStopped watching. Emitted {emitted_count} event(s) "
                f"({flagged_count} flagged) -> {out_file}"
            ),
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="NODUS real-time Linux process monitor")
    parser.add_argument(
        "--watch",
        action="store_true",
        help="Continuously watch newly born processes in real time",
    )
    parser.add_argument(
        "--continuous",
        action="store_true",
        help="Continuously run snapshot diff cycles until interrupted",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=5,
        help="ProcessMonitor snapshot comparison interval in seconds",
    )
    parser.add_argument(
        "--poll",
        type=float,
        default=0.5,
        help="Birth watch poll interval in seconds",
    )
    parser.add_argument(
        "--jsonl",
        type=Path,
        default=None,
        help="Optional JSONL output path",
    )
    parser.add_argument(
        "--match-exe",
        action="append",
        default=[],
        help="Keep only born processes whose exe_path contains substring (repeatable)",
    )
    parser.add_argument(
        "--match-cmd",
        action="append",
        default=[],
        help="Keep only born processes whose cmdline contains substring (repeatable)",
    )
    parser.add_argument(
        "--ignore-exe",
        action="append",
        default=[],
        help="Drop born processes whose exe_path contains substring (repeatable)",
    )
    parser.add_argument(
        "--ppid",
        type=int,
        default=None,
        help="Keep only born processes with this direct parent PID",
    )
    parser.add_argument(
        "--tree-root-pid",
        type=int,
        default=None,
        help="Keep only born processes anywhere inside this ancestor PID's descendant tree",
    )
    parser.add_argument(
        "--quiet-noise",
        action="store_true",
        help="Exclude common desktop/service noise daemons (systemd, dbus, gvfs, pipewire, etc.)",
    )
    parser.add_argument(
        "--flagged-only",
        action="store_true",
        help="Emit only processes matching suspicious command/path heuristics or missing exe_path",
    )
    parser.add_argument(
        "--max-events",
        type=int,
        default=None,
        help="Stop automatically after emitting N matching birth events",
    )

    args = parser.parse_args()

    if args.watch:
        watch_born_processes(
            poll_interval=args.poll,
            jsonl_path=args.jsonl,
            match_exe=tuple(args.match_exe),
            match_cmd=tuple(args.match_cmd),
            ignore_exe=tuple(args.ignore_exe),
            filter_ppid=args.ppid,
            tree_root_pid=args.tree_root_pid,
            quiet_noise=args.quiet_noise,
            flagged_only=args.flagged_only,
            max_events=args.max_events,
        )
    else:
        run_monitor(
            interval=args.interval,
            jsonl_path=args.jsonl,
            continuous=args.continuous,
        )


if __name__ == "__main__":
    main()