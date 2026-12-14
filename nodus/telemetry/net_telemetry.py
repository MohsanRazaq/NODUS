from __future__ import annotations

import ipaddress
import os
import socket
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}


def decode_proc_addr(hex_addr: str, is_ipv6: bool = False) -> tuple[str | None, int | None]:
    if ":" not in hex_addr:
        return None, None
    ip_hex, port_hex = hex_addr.split(":", 1)
    try:
        port = int(port_hex, 16)
        raw_bytes = bytes.fromhex(ip_hex)
        if not is_ipv6 and len(raw_bytes) == 4:
            # Linux /proc/net/tcp stores little-endian 32-bit IPv4 words
            ip_str = socket.inet_ntop(socket.AF_INET, raw_bytes[::-1])
        elif is_ipv6 and len(raw_bytes) == 16:
            # Four little endian 32-bit words in /proc/net/tcp6
            words = [raw_bytes[i : i + 4][::-1] for i in range(0, 16, 4)]
            ip_str = str(ipaddress.IPv6Address(b"".join(words)))
        else:
            return None, port
        return ip_str, port
    except (ValueError, OSError):
        return None, None


def collect_pid_socket_inodes(pid: int) -> set[str]:
    inodes: set[str] = set()
    fd_dir = f"/proc/{pid}/fd"
    try:
        entries = os.listdir(fd_dir)
    except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
        return inodes

    for fd in entries:
        try:
            target = os.readlink(f"{fd_dir}/{fd}")
        except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            inodes.add(target[8:-1])
    return inodes


@dataclass
class NetworkTelemetryEvent:
    timestamp: str
    monotonic_ts: float
    pid: int | None
    ppid: int | None
    process_identity: tuple[int, int] | None
    protocol: str
    remote_ip: str | None
    remote_port: int | None
    state: str
    outcome: str
    inode: str | None = None
    uncertainty_flag: bool = False
    operation_id: str | None = None
    correlation_status: str = "uncorrelated"
    correlation_reason: str = "not_correlated"


def _parse_proc_net_file(path: str, protocol: str, is_ipv6: bool) -> dict[str, dict[str, Any]]:
    by_inode: dict[str, dict[str, Any]] = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()[1:]
    except OSError:
        return by_inode

    for line in lines:
        parts = line.split()
        if len(parts) < 10:
            continue
        remote_ip, remote_port = decode_proc_addr(parts[2], is_ipv6=is_ipv6)
        state = TCP_STATES.get(parts[3].upper(), f"STATE_{parts[3].upper()}")
        inode = parts[9]
        if not remote_ip or remote_ip in ("0.0.0.0", "::") or remote_port == 0:
            continue
        by_inode[inode] = {
            "protocol": protocol,
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "state": state,
        }
    return by_inode


def scan_outbound_sockets(tracked_processes: list[dict[str, Any]]) -> list[NetworkTelemetryEvent]:
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    now_mono = time.monotonic()

    socket_map: dict[str, dict[str, Any]] = {}
    socket_map.update(_parse_proc_net_file("/proc/net/tcp", "tcp", False))
    socket_map.update(_parse_proc_net_file("/proc/net/tcp6", "tcp6", True))

    events: list[NetworkTelemetryEvent] = []
    for proc in tracked_processes:
        pid = proc.get("PID") or proc.get("pid")
        if not isinstance(pid, int):
            continue
        inodes = collect_pid_socket_inodes(pid)
        for inode in inodes:
            sock_info = socket_map.get(inode)
            if not sock_info:
                continue
            state = sock_info["state"]
            outcome = "connected" if state == "ESTABLISHED" else ("attempting" if state == "SYN_SENT" else "observed")
            events.append(
                NetworkTelemetryEvent(
                    timestamp=now_str,
                    monotonic_ts=now_mono,
                    pid=pid,
                    ppid=proc.get("PPID") or proc.get("ppid"),
                    process_identity=proc.get("process_identity"),
                    protocol=sock_info["protocol"],
                    remote_ip=sock_info["remote_ip"],
                    remote_port=sock_info["remote_port"],
                    state=state,
                    outcome=outcome,
                    inode=inode,
                    uncertainty_flag=proc.get("process_identity") is None,
                )
            )
    return events