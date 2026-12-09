import time
from pathlib import Path

from nodus.agent.correlator import OperationCorrelator
from nodus.agent.tracker import OperationTracker
from nodus.monitor.process_monitor import ProcessMonitor


def test_correlates_active_agent_and_descendant_process():
    agent_identity = (1000, 12345)
    child_identity = (1001, 12350)

    tracker = OperationTracker(
        agent_id="agent-1",
        agent_pid=1000,
        agent_identity=agent_identity,
    )
    correlator = OperationCorrelator(
        tracker=tracker,
        grace_seconds=0.5,
        descendant_identities={child_identity},
    )

    op_id = tracker.start_operation("run_command", target_summary="ls -la")
    op = tracker.operations[op_id]
    event_mono = op.started_at_monotonic + 0.05

    child_proc = {
        "timestamp": 1700000000.0,
        "PID": 1001,
        "PPID": 1000,
        "process_identity": child_identity,
        "exe_path": "/bin/ls",
        "cmdline": ["ls", "-la"],
    }

    res = correlator.correlate(child_proc, event_monotonic=event_mono)
    assert res.operation_id == op_id
    assert res.status == "correlated"

    tracker.end_operation(op_id, status="ok", result_summary="exit=0")


def test_uncorrelated_when_outside_window_or_unrelated_process():
    agent_identity = (1000, 12345)
    unrelated_identity = (2000, 99999)

    tracker = OperationTracker(
        agent_id="agent-1",
        agent_pid=1000,
        agent_identity=agent_identity,
    )
    correlator = OperationCorrelator(
        tracker=tracker,
        grace_seconds=0.2,
        descendant_identities=set(),
    )

    op_id = tracker.start_operation("read_file", target_summary="notes.txt")
    op = tracker.operations[op_id]
    tracker.end_operation(op_id, status="ok")

    # Unrelated process during operation window -> uncorrelated
    unrelated_proc = {
        "timestamp": 1700000000.0,
        "PID": 2000,
        "PPID": 1,
        "process_identity": unrelated_identity,
        "exe_path": "/usr/bin/python3",
        "cmdline": ["python3", "worker.py"],
    }
    res_unrelated = correlator.correlate(
        unrelated_proc,
        event_monotonic=op.started_at_monotonic + 0.01,
    )
    assert res_unrelated.operation_id is None
    assert res_unrelated.status == "uncorrelated"

    # Agent process well after operation + grace window -> uncorrelated
    agent_proc = {
        "timestamp": 1700000005.0,
        "PID": 1000,
        "PPID": 1,
        "process_identity": agent_identity,
        "exe_path": "/usr/bin/python3",
        "cmdline": ["python3", "agent.py"],
    }
    after_mono = (op.ended_at_monotonic or op.started_at_monotonic) + 5.0
    res_after = correlator.correlate(agent_proc, event_monotonic=after_mono)
    assert res_after.operation_id is None
    assert res_after.status == "uncorrelated"


def test_process_monitor_records_correlation_in_history(tmp_path: Path):
    agent_identity = (5555, 77777)
    tracker = OperationTracker(
        agent_id="agent-1",
        agent_pid=5555,
        agent_identity=agent_identity,
    )
    correlator = OperationCorrelator(tracker=tracker, grace_seconds=0.5)
    monitor = ProcessMonitor(
        output_file=tmp_path / "events.jsonl",
        correlator=correlator,
    )

    op_id = tracker.start_operation("exec", target_summary="echo hi")
    mono = tracker.operations[op_id].started_at_monotonic + 0.01

    processes = [
        {
            "timestamp": time.time(),
            "PID": 5555,
            "PPID": 1,
            "process_identity": agent_identity,
            "exe_path": "/usr/bin/python3",
            "cmdline": ["python3", "--token", "secret123"],
        }
    ]

    monitor.record_execution_history(processes, event_monotonic=mono)
    history = monitor.execution_history[agent_identity]
    assert len(history) == 1
    assert history[0]["PID"] == 5555
    assert history[0]["operation_id"] == op_id
    assert history[0]["correlation_status"] == "correlated"
    assert "secret123" not in str(history[0]["cmdline"])