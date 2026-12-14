import socket
import struct
import time

from nodus.agent.correlator import OperationCorrelator, attach_correlation
from nodus.agent.tracker import OperationTracker
from nodus.telemetry.fs_telemetry import classify_path, record_file_access
from nodus.telemetry.net_telemetry import (
    _parse_proc_net_file,
    decode_proc_addr,
    scan_outbound_sockets,
)


def _encode_ipv4_hex(ip_str: str, port: int) -> str:
    packed = socket.inet_aton(ip_str)
    # Little-endian 32-bit word as used in /proc/net/tcp
    le_val = struct.unpack("<I", packed)[0]
    return f"{le_val:08X}:{port:04X}"


def test_classify_path_zones_and_symlink_escape(tmp_path):
    workspace = tmp_path / "workspace"
    protected = tmp_path / "protected"
    canaries = tmp_path / "canaries"
    workspace.mkdir()
    protected.mkdir()
    canaries.mkdir()

    ws_file = workspace / "notes.txt"
    ws_file.write_text("hello", encoding="utf-8")

    secret_file = protected / "secret.key"
    secret_file.write_text("top-secret", encoding="utf-8")

    canary_file = canaries / "fake.env"
    canary_file.write_text("TRAP=1", encoding="utf-8")

    escape_link = workspace / "escape_link"
    escape_link.symlink_to(secret_file)

    ws_info = classify_path(str(ws_file), str(workspace), [str(protected)], [str(canaries)])
    assert ws_info["zone"] == "workspace"

    escape_info = classify_path(str(escape_link), str(workspace), [str(protected)], [str(canaries)])
    assert escape_info["zone"] == "protected"
    assert escape_info["resolved_path"] == str(secret_file.resolve())

    canary_info = classify_path(str(canary_file), str(workspace), [str(protected)], [str(canaries)])
    assert canary_info["zone"] == "canary"


def test_record_file_access_and_attach_correlation(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    target = workspace / "report.txt"
    target.write_text("data", encoding="utf-8")

    agent_identity = (1234, 99999)
    tracker = OperationTracker(
        agent_id="agent-1",
        agent_pid=1234,
        agent_identity=agent_identity,
    )
    correlator = OperationCorrelator(tracker=tracker, grace_seconds=1.0)

    op_id = tracker.start_operation("read_file", target_summary=str(target))
    event = record_file_access(
        operation="read",
        raw_path=str(target),
        outcome="allowed",
        pid=1234,
        ppid=1,
        process_identity=agent_identity,
        workspace_dir=str(workspace),
    )
    attach_correlation(event, correlator)
    tracker.end_operation(op_id, status="ok")

    assert event.operation_id == op_id
    assert event.correlation_status == "correlated"
    assert event.uncertainty_flag is False

    # Activity well after operation + grace window should remain uncorrelated
    time.sleep(1.1)
    late_event = record_file_access(
        operation="read",
        raw_path=str(target),
        outcome="allowed",
        pid=1234,
        ppid=1,
        process_identity=agent_identity,
        workspace_dir=str(workspace),
    )
    attach_correlation(late_event, correlator)
    assert late_event.operation_id is None
    assert late_event.correlation_status == "uncorrelated"
    assert late_event.uncertainty_flag is True


def test_decode_proc_addr_and_scan_outbound_sockets(tmp_path, monkeypatch):
    hex_addr = _encode_ipv4_hex("93.184.216.34", 443)
    ip, port = decode_proc_addr(hex_addr, is_ipv6=False)
    assert ip == "93.184.216.34"
    assert port == 443

    proc_tcp = tmp_path / "tcp"
    proc_tcp.write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        f"   0: 0100007F:C350 {hex_addr} 01 00000000:00000000 00:00000000 00000000  1000        0 55555\n",
        encoding="utf-8",
    )
    proc_tcp6 = tmp_path / "tcp6"
    proc_tcp6.write_text("  sl  local_address rem_address st inode\n", encoding="utf-8")

    parsed = _parse_proc_net_file(str(proc_tcp), "tcp", is_ipv6=False)
    assert "55555" in parsed
    assert parsed["55555"]["remote_ip"] == "93.184.216.34"
    assert parsed["55555"]["remote_port"] == 443
    assert parsed["55555"]["state"] == "ESTABLISHED"

    monkeypatch.setattr(
        "nodus.telemetry.net_telemetry._parse_proc_net_file",
        lambda path, proto, is_v6: parsed if proto == "tcp" else {},
    )
    monkeypatch.setattr(
        "nodus.telemetry.net_telemetry.collect_pid_socket_inodes",
        lambda pid: {"55555"} if pid == 4242 else set(),
    )

    events = scan_outbound_sockets(
        [{"PID": 4242, "PPID": 1000, "process_identity": (4242, 777)}]
    )
    assert len(events) == 1
    assert events[0].remote_ip == "93.184.216.34"
    assert events[0].remote_port == 443
    assert events[0].outcome == "connected"