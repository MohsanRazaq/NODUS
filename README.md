# NODUS

**Linux runtime security monitoring and OS-level containment for autonomous AI agents.**

NODUS is a Python runtime-security project that connects agent operations with Linux process activity, evaluates deterministic security policies, records forensic events, and launches untrusted agent workloads inside an OS-managed containment boundary.

The design does not trust an agent to enforce its own restrictions. Agent instrumentation supplies context; Linux controls provide the enforcement boundary.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux-lightgrey.svg)](https://www.kernel.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

---

## What NODUS currently does

- **Process monitoring:** Reads Linux `/proc`, tracks process identities using `(PID, starttime_ticks)`, and detects process creation, exit, replacement, and changes in process ancestry.
- **Agent/process correlation:** Associates agent operation context with process lineage and time windows. Events that cannot be attributed confidently remain explicitly uncorrelated.
- **Deterministic policy evaluation:** Evaluates operations through a policy gate and records policy decisions separately from observed operating-system outcomes.
- **Workspace staging and reversion:** Stages supported workspace actions and reverts temporary session state when the runtime stops.
- **Agent isolation:** Launches agent commands through transient systemd service units under a dedicated, unprivileged `nodus-agent` account.
- **Kernel-enforced restrictions:** Applies `NoNewPrivs`, Landlock filesystem rules, systemd network denial, and cgroup process limits. The launcher verifies key runtime properties rather than assuming requested settings were applied.
- **Forensic records:** Writes structured JSONL events, including process identity, policy decision, enforcement outcome, correlation status, and uncertainty indicators.

NODUS is an actively developed prototype. These capabilities do not guarantee that every malicious action or prompt injection can be detected or prevented.

## Architecture

```mermaid
flowchart TD
    App["Embedding application"] --> Runtime["NodusRuntime"]
    Runtime --> Gate["Deterministic policy gate"]
    Runtime --> Stage["Workspace staging and revert"]
    Runtime --> Launcher["AgentLauncher"]
    Launcher --> Systemd["Transient systemd service"]
    Systemd --> Agent["Unprivileged agent process"]
    Systemd --> Controls["NoNewPrivs · Landlock · cgroup · network restriction"]
    Agent --> Proc["Linux /proc process telemetry"]
    Runtime --> Correlation["Operation and process correlation"]
    Proc --> Correlation
    Gate --> Events["Forensic JSONL events"]
    Correlation --> Events
```

### Important enforcement details

| Control | Current implementation |
|---|---|
| Privilege separation | Dedicated non-root `nodus-agent` account; supplementary groups cleared |
| Privilege escalation reduction | `setpriv --no-new-privs`; resulting process state is verified |
| Filesystem confinement | Landlock rules applied by the trusted host bootstrap |
| Network restriction | systemd `IPAddressDeny=any` for the isolated agent service |
| Process containment | systemd service cgroup, `TasksMax`, and verified cgroup `pids.max` |
| Lifecycle cleanup | Stops the service cgroup, including remaining descendants, when the managed agent is terminated |

The current isolated-agent launch profile denies outbound network traffic. It is not a configurable per-destination network allowlist.

Landlock rules allow the agent to read required runtime paths and constrain filesystem access to the configured workspace and approved executable. Review the implementation and host requirements before using workloads that need additional filesystem or network access.

## Requirements and platform support

The isolated agent launcher currently requires:

- Linux.
- Python 3.10 or newer.
- systemd system manager version 243 or newer.
- Unified cgroup v2 with the `pids` controller.
- Landlock ABI 1 or newer.
- `systemd-run`, `systemctl`, and util-linux `setpriv`.
- Root privileges for the NODUS launcher to configure and verify the unprivileged agent process.
- A dedicated non-root `nodus-agent` account (the installer can create it).

**Platform status:** Ubuntu is the current development and tested installation environment. Debian, Fedora, Arch Linux, and other systemd-based distributions are candidate targets, not certified platforms.

A successful preflight checks required capabilities; it does not replace CI and real-host validation on each distribution.

The `/proc` monitoring components may work on Linux systems where the isolated agent launcher is unsupported. Monitoring portability and enforcement portability are not the same thing.

## Installation

Clone the repository:

```bash
git clone https://github.com/MohsanRazaq/NODUS.git
cd NODUS
```

Run the installer on a test VM or a Linux host you administer:

```bash
sudo ./scripts/install_nodus.sh
```

The installer:

- Installs the Python package into `/opt/nodus/venv`.
- Installs the trusted Landlock bootstrap at `/usr/local/lib/nodus/landlock_bootstrap.py`.
- Creates the `nodus-agent` system account if it does not exist.
- Creates baseline runtime directories under `/var/lib/nodus`.
- Installs the `nodus` command at `/usr/local/bin/nodus`.

It does not install or upgrade operating-system packages, change systemd configuration, enable cgroup controllers, or create a persistent NODUS daemon. The application embedding NODUS owns the `NodusRuntime` lifecycle.

### Verify the installation

```bash
nodus version
sudo nodus preflight --require-runtime
```

Machine-readable preflight output:

```bash
sudo nodus preflight --json --require-runtime
```

The preflight reports detected host capabilities and returns a non-zero status when a required runtime capability is missing.

### Install for development

For an application-managed Python environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

The editable package installation does not replace the privileged host installation. The trusted Landlock bootstrap must be installed at the fixed system path used by `AgentLauncher`.

See [docs/INSTALLATION.md](docs/INSTALLATION.md) for the complete installation model.

## Using NODUS

NODUS is a library, not a standalone agent runner or always-on daemon. An embedding application creates and manages a `NodusRuntime`, supplies its agent command, and controls the runtime lifecycle.

The primary runtime implementation is in [nodus/runner.py](nodus/runner.py).

The administrative `nodus` command is for installation diagnostics; it does not start an agent by itself.

The repository also includes a standalone process-monitor CLI:

```bash
python main.py --interval 5
python main.py --watch --quiet-noise --jsonl /tmp/nodus-processes.jsonl
```

Use `python main.py --help` to see available monitoring filters and options.

## Tests

Run the project test suite from the repository root:

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
```

Some runtime security tests are environment-dependent and may be skipped when required privileges, systemd features, or kernel capabilities are unavailable.

A passing unit-test run alone does not certify the host's OS-level enforcement.

For host-level validation, use an isolated Linux VM and follow [docs/PHASE3_COMPATIBILITY.md](docs/PHASE3_COMPATIBILITY.md).

## Repository layout

```text
NODUS/
├── docs/
│   ├── INSTALLATION.md
│   ├── PHASE3_COMPATIBILITY.md
│   ├── architecture.md
│   └── threat-model.md
├── nodus/
│   ├── agent/          # Tracking, correlation, launcher, Landlock bootstrap
│   ├── enforcement/    # Policy gate, boundary, staging, kernel confinement
│   ├── monitor/        # /proc reader, process monitor and process-tree analysis
│   ├── platform/       # Linux capability preflight
│   ├── policy/         # Deterministic policy evaluation
│   ├── telemetry/      # Filesystem, network and forensic JSONL events
│   └── runner.py       # NodusRuntime lifecycle and integration
├── scripts/
│   └── install_nodus.sh
├── tests/
├── main.py             # Standalone process-monitor CLI
└── pyproject.toml
```

## Current limitations

- Linux kernel compromise and an attacker with unrestricted root control are outside the current threat model.
- NODUS does not eliminate prompt injection or vulnerabilities in an underlying AI model.
- The current isolated-agent systemd profile denies all outbound network traffic rather than implementing destination-specific egress policy.
- Distribution support beyond the tested Ubuntu environment remains unverified.
- NODUS is not a drop-in security layer for arbitrary agents; applications must integrate its runtime and supply appropriate policies, workspaces, and agent commands.
- eBPF telemetry and ML-based anomaly detection are future extensions, not prerequisites for the deterministic enforcement path.

See [docs/threat-model.md](docs/threat-model.md), [docs/architecture.md](docs/architecture.md), and [docs/PHASE3_COMPATIBILITY.md](docs/PHASE3_COMPATIBILITY.md).

## Roadmap

- [x] Linux process monitoring and process identity tracking.
- [x] Process-tree reconstruction and detached/reparented process detection.
- [x] Agent operation tracking and process correlation components.
- [x] Deterministic policy evaluation and forensic JSONL logging.
- [x] Workspace staging and runtime reversion.
- [x] Isolated agent launch with privilege dropping, NoNewPrivs, Landlock, systemd cgroup limits, and cleanup.
- [x] Linux capability preflight, package CLI, and installation tooling.
- [ ] GitHub Actions CI for supported Python versions and Linux capability checks.
- [ ] CI and real-host integration validation across additional Linux distributions.
- [ ] Broader agent-framework adapters and additional runtime telemetry.
- [ ] Optional eBPF and local ML extensions.

## License

NODUS is licensed under the MIT License. See [LICENSE](LICENSE).
