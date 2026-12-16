# NODUS

**Linux Runtime Security Monitoring, Correlation & Enforcement for Autonomous AI Agents**

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux%20(%2Fproc)-lightgrey.svg)](https://www.kernel.org/)
[![Tests: 26 Passing](https://img.shields.io/badge/tests-26%20passed-brightgreen.svg)](#automated-verification--os-boundary-checks)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Autonomous AI agents execute shell commands, spawn subprocesses, access files, and make outbound network requests. When an agent is prompt-injected or misbehaves, standard application logs cannot reliably link spawned OS processes back to the tool call that triggered them—or block out-of-bounds actions at the operating-system layer.

**NODUS** solves this by pairing Linux `/proc` lineage telemetry, operation-level causal correlation, deterministic policy evaluation, disposable Copy-on-Write (COW) staging, and Linux OS boundary enforcement into a single lightweight runtime.

---

## Visual Proof & Live Captures

> **Setup note:** Place your captured PNG screenshots inside `docs/screenshots/` using the filenames below so they render automatically on GitHub.

### 1. End-to-End Runtime Session & Automatic Revert (`main.py --runtime`)
![NODUS Runtime Session](docs/screenshots/runtime_demo.png)
*Shows `NodusRuntime` staging a workspace action, correlating it to an active `operation_id`, writing redacted forensic JSONL events, and automatically reverting the session state on exit.*

### 2. Real-Time Process Birth Watcher (`main.py --watch`)
![NODUS Born Process Watcher](docs/screenshots/born_watcher.png)
*Shows `rich`-formatted real-time detection of newly born `(PID, starttime_ticks)` process identities, parent lineage (`PPID`), executable paths, and `[FLAGGED]` heuristic alerts.*

### 3. Automated Test & Edge-Case Verification (`scripts/run_nodus_checks.sh`)
![NODUS Verification Suite](docs/screenshots/checks_passed.png)
*Shows all 26 `pytest` unit/integration tests passing alongside the 5-step end-to-end edge-case and `policy_vs_os_mismatch` verification.*

---

## System Architecture

```mermaid
flowchart LR
    Agent["Autonomous Agent / Tool Call"] --> Tracker["OperationTracker<br/>(operation_id & window)"]
    Agent --> Gate["ExecutionGate & Policy Engine<br/>(allow / deny / alert)"]

    Gate -->|Allowed| Staging["COW Scratch Staging<br/>(promote clean paths)"]
    Gate -->|Denied| Discard["Discard Scratch & Block"]

    Staging --> OS["Linux OS Boundary<br/>(unprivileged user, permissions, egress)"]
    OS --> Proc["/proc & Socket Telemetry<br/>(PID, starttime_ticks, exe, cmdline)"]

    Tracker --> Correlator["OperationCorrelator<br/>(lineage + time window)"]
    Proc --> Correlator
    OS --> Correlator

    Correlator --> Log["Forensic JSONL Writer<br/>(redacted, mismatch & uncertainty flags)"]
    Gate -.->|Session Stop / Exit| Revert["Auto-Revert Session State"]
```

---

## Core Engineering Guarantees

| Guarantee | How NODUS Enforces It |
| :--- | :--- |
| **Agent is Untrusted** | Agent instrumentation provides operation context (`operation_id`), never the security boundary itself. |
| **Observation $\neq$ Enforcement** | Protected files (`0700`/`0600`), unprivileged user separation (`nodus-agent`), and egress rules remain enforced by Linux even if NODUS stops. |
| **PID Reuse & `execve()` Resilience** | Processes are tracked by `(PID, starttime_ticks)` rather than raw PIDs, catching binary replacements (`exec_changed`) and reparented/detached descendants. |
| **Honest Attribution & Uncertainty** | Activity outside an active operation window or lineage stays `uncorrelated` (`operation_id=None`) with explicit `uncertainty_flag` markers rather than guessed attribution. |
| **Policy vs. OS Mismatch Detection** | Separates deterministic policy intent (`allow`/`deny`) from observed OS outcomes (`policy_vs_os_mismatch=True` when they diverge). |
| **Zero-Leak Secret Redaction** | Masks sensitive CLI flags (`--password`, `--token`, `--api-key`, `Bearer`) before writing JSONL records and avoids dumping raw file contents. |

---

## Threat Model & Scope

### In Scope
- Unauthorized reads/writes or symlink/traversal escapes targeting protected or canary files outside the agent workspace.
- Outbound network connections to non-allowlisted destinations.
- Unexpected child process creation, `execve()` binary replacement, or detached/reparented descendant processes.
- Divergences between deterministic policy decisions and observed OS outcomes (`policy_vs_os_mismatch`).

### Out of Scope (Current Baseline)
- Compromised Linux kernel rootkits, ring-0 exploits, or physical/hardware side-channel attacks.
- Relying on the agent process itself to enforce permissions or report honest telemetry.

---

## Forensic JSONL Event Schema

NODUS writes structured, append-only JSONL records (no SQLite dependency) so every event can be audited or streamed cleanly:

| Field | Type / Format | Meaning |
| :--- | :--- | :--- |
| `timestamp` | `YYYY-MM-DD HH:MM:SS` | Local event capture timestamp. |
| `event_type` | `string` | Category (`run_lifecycle`, `filesystem`, `network`, `process`, `enforcement_deny`, `telemetry_anomaly`). |
| `agent_id` | `string` | Identifier of the monitored agent or runtime session. |
| `operation_id` | `string \| null` | Correlated tool/operation ID, or `null` when uncorrelated. |
| `correlation_status` | `string` | `correlated` or `uncorrelated` (paired with `correlation_reason`). |
| `process_identity` | `[pid, starttime_ticks]` | Unique process identity pair that prevents PID-reuse collisions. |
| `policy_decision` | `string \| null` | Deterministic rule outcome (`allow`, `deny`, `alert`) plus `rule_id`. |
| `os_outcome` | `string` | Observed operating-system outcome (`allowed`, `denied`, `active`, `reverted`). |
| `policy_vs_os_mismatch` | `boolean` | `true` when policy intent disagrees with the observed OS outcome. |
| `uncertainty_flag` | `boolean` | `true` for incomplete `/proc` reads, race windows, or lifecycle markers. |

---

## Project Structure

```text
NODUS/
├── docs/
│   └── screenshots/                     # PNG captures for README & committee review
├── nodus/
│   ├── __init__.py
│   ├── runner.py                        # NodusRuntime end-to-end session orchestrator
│   ├── agent/
│   │   ├── tracker.py                   # OperationTracker (operation_id & timing windows)
│   │   └── correlator.py                # OperationCorrelator (lineage & window attribution)
│   ├── enforcement/
│   │   ├── boundary.py                  # Workspace, protected, canary & egress checks
│   │   ├── dmz.py                       # Active-only DMZ zone state & auto-revert
│   │   ├── gate.py                      # Fail-closed pre-action execution gate
│   │   ├── kernel_confinement.py        # Landlock/no_new_privs capability & confinement hook
│   │   └── staging.py                   # Disposable COW scratch staging & promotion
│   ├── monitor/
│   │   ├── agent_comparator.py          # Agent descendant & detached/reparented tracking
│   │   ├── proc_reader.py               # /proc reader, (PID, starttime_ticks), CLI redaction
│   │   ├── process_monitor.py           # Continuous monitor & execution history
│   │   ├── process_tree.py              # Parent/child & BFS descendant reconstruction
│   │   └── snapshot_comparator.py       # Lifecycle diff & execve() replacement detection
│   ├── policy/
│   │   └── engine.py                    # Deterministic rules & policy-vs-OS mismatch checks
│   └── telemetry/
│       ├── forensic_log.py              # Direct JSONL + in-memory forensic event writer
│       ├── fs_telemetry.py              # Path normalization & symlink escape classification
│       └── net_telemetry.py             # Outbound socket inode & destination telemetry
├── scripts/
│   ├── nodus.service                    # Hardened systemd unit template
│   ├── run_nodus_checks.sh              # One-command pytest + E2E edge-case verification
│   ├── setup_phase4_boundary.sh         # Provisions unprivileged nodus-agent & locked paths
│   └── verify_phase4_enforcement.sh     # Verifies OS-level denials & monitor-stop resilience
├── tests/
│   ├── manual_e2e_edge_cases.py         # Full E2E edge-case & mismatch verification script
│   ├── test_agent_comparator.py
│   ├── test_agent_monitor_integration.py
│   ├── test_correlation.py
│   ├── test_phase3_telemetry.py
│   ├── test_phase4_boundary.py
│   └── test_phase5_policy.py
├── main.py                              # Unified CLI (Monitor, Runtime & Born-Process Watcher)
├── pyproject.toml
├── requirements.txt
├── road.md
├── README.md
└── LICENSE
```

---

## Quickstart & CLI Modes

### 1. Installation

```bash
git clone [https://github.com/MohsanRazaq/NODUS.git](https://github.com/MohsanRazaq/NODUS.git)
cd NODUS
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install rich   # Optional: color-coded tables, panels & live birth stream
```

### 2. Unified CLI (`main.py`)

- **End-to-End Runtime Mode** (staging, policy evaluation, JSONL forensic logging, and auto-revert):
  ```bash
  PYTHONPATH=. python3 main.py --runtime --jsonl /tmp/nodus_persistent.jsonl
  ```
- **Live Born-Process Watcher** (tracks new `(PID, starttime_ticks)` identities with noise/lineage/suspicious-pattern filters):
  ```bash
  PYTHONPATH=. python3 main.py --watch --quiet-noise --jsonl /tmp/nodus_born_processes.jsonl
  ```
  *Supported filters:* `--match-exe`, `--match-cmd`, `--ignore-exe`, `--ppid`, `--tree-root-pid`, `--flagged-only`, `--max-events`.
- **Snapshot Diff Mode** (single `ProcessMonitor` comparison interval):
  ```bash
  PYTHONPATH=. python3 main.py --interval 5
  ```

---

## Automated Verification & OS Boundary Checks

### 1. Automated Test & Edge-Case Suite

Run all unit/integration tests (`26` passing), the 5-step end-to-end edge-case script, and JSONL record audit:

```bash
bash scripts/run_nodus_checks.sh
```

Or run `pytest` directly:

```bash
python -m pytest -v
```

### 2. Real Linux OS Boundary Testing (Use an Isolated VM or Container)

Because `setup_phase4_boundary.sh` and `verify_phase4_enforcement.sh` create system users, lock `/var/lib/nodus` paths, and interact with `systemd`, run them inside a dedicated Linux VM or container rather than an active workstation:

```bash
sudo bash scripts/setup_phase4_boundary.sh
sudo bash scripts/verify_phase4_enforcement.sh
```

`scripts/nodus.service` provides a hardened `systemd` unit template (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `CapabilityBoundingSet=`, `Restart=always`) to isolate the monitor from the agent user.

---

## Development Roadmap

- [x] Linux `/proc` process collection & `(PID, starttime_ticks)` identity tracking
- [x] Executable path (`exe_path`), `cmdline` telemetry & pre-logging secret redaction
- [x] Persistent `execve()` change detection & snapshot uncertainty tracking
- [x] Process tree reconstruction, BFS descendant discovery & detached/reparented detection
- [x] CPU utilization telemetry & execution history retention
- [x] Agent operation instrumentation (`OperationTracker`) & causal correlation (`OperationCorrelator`)
- [x] Filesystem zone classification, symlink escape checks & network socket telemetry
- [x] Deterministic policy engine & policy-vs-OS mismatch detection
- [x] Disposable COW scratch staging, boundary gating & `NodusRuntime` auto-revert
- [x] Unified `main.py` CLI (`--runtime`, `--watch`, snapshot monitor) with `rich` terminal output
- [ ] Full real-host OS boundary & `systemd` validation in an isolated Linux environment
- [ ] Longer-term extensions (eBPF kernel telemetry, multi-agent adapters & deeper behavioral analysis)

---

## License

See [LICENSE](LICENSE)
