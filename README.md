# NODUS

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=700&size=25&duration=2800&pause=900&color=38BDF8&center=true&vCenter=true&width=850&lines=Linux+Runtime+Security;Autonomous+AI+Agent+Containment;Deterministic+Security+Enforcement;Connecting+AI+Operations+to+OS+Security" alt="NODUS animated introduction" />

### Linux Runtime Security & OS-Level Containment for Autonomous AI Agents

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Linux](https://img.shields.io/badge/Platform-Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)](https://www.kernel.org/)
[![Security](https://img.shields.io/badge/Focus-AI%20Agent%20Security-red?style=for-the-badge)](#)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

[![GitHub Stars](https://img.shields.io/github/stars/MohsanRazaq/NODUS?style=social)](https://github.com/MohsanRazaq/NODUS/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/MohsanRazaq/NODUS?style=social)](https://github.com/MohsanRazaq/NODUS/network/members)
[![GitHub Issues](https://img.shields.io/github/issues/MohsanRazaq/NODUS)](https://github.com/MohsanRazaq/NODUS/issues)

**Independent security enforcement for autonomous AI workloads.**

</div>

---

## What is NODUS?

NODUS is a Linux-based runtime security system designed to monitor, control and contain autonomous AI agents at the operating-system level.

As AI agents gain the ability to execute terminal commands, create processes, access files and interact with system resources, application-level restrictions alone are not sufficient.

NODUS introduces an independent security layer between AI agents and the operating system.

> **Core principle: Never trust an AI agent to enforce its own security boundaries.**

Agent instrumentation provides operational context. Deterministic policies make security decisions. Linux kernel and system-level controls provide enforcement.

## Why NODUS?

Traditional agent frameworks primarily rely on application-level permissions, tool restrictions and instructions given to the model.

NODUS takes a different approach.

It connects agent operations to actual Linux process activity and uses operating-system mechanisms to establish runtime boundaries.

<div align="center">

| Security layer | NODUS capability |
|:---:|---|
| **Visibility** | Linux `/proc` process monitoring |
| **Attribution** | Agent-to-process correlation |
| **Decision** | Deterministic security policies |
| **Isolation** | Dedicated unprivileged agent execution |
| **Filesystem** | Landlock restrictions |
| **Network** | systemd network denial |
| **Containment** | cgroup process limits |
| **Forensics** | Structured JSONL security events |

</div>

## Key capabilities

### 1. Process Intelligence

- Tracks Linux process identities using `(PID, starttime_ticks)`.
- Detects process creation and termination.
- Detects PID replacement and reuse.
- Reconstructs process ancestry.
- Identifies detached and reparented processes.

### 2. Agent-to-OS Correlation

- Tracks agent operation context.
- Associates operations with process identities and execution timelines.
- Uses process lineage to improve attribution.
- Preserves uncertainty when attribution is not reliable.

### 3. Deterministic Security Engine

- Evaluates operations through explicit security policies.
- Separates policy decisions from observed OS outcomes.
- Records enforcement results.
- Does not depend on an AI model to make the final security decision.

### 4. OS-Level Containment

- Dedicated unprivileged `nodus-agent` account.
- `NoNewPrivs` enforcement.
- Landlock filesystem restrictions.
- systemd network denial.
- cgroup-based process containment.
- Managed process lifecycle and descendant cleanup.

### 5. Forensic Event Recording

Structured JSONL records preserve relevant runtime information, including:

- Process identity.
- Agent operation context.
- Policy decisions.
- Enforcement outcomes.
- Correlation status.
- Attribution uncertainty.

---

## Architecture

NODUS follows a layered runtime-security architecture.

```mermaid
flowchart TD
    App["Embedding Application"]
    Runtime["NodusRuntime"]
    Policy["Deterministic Policy Engine"]
    Stage["Workspace Staging"]
    Launcher["Agent Launcher"]
    Systemd["Transient systemd Service"]
    Agent["Unprivileged AI Agent"]
    Landlock["Landlock Filesystem Rules"]
    Network["Network Restrictions"]
    Cgroup["cgroup Process Containment"]
    Proc["Linux /proc Monitoring"]
    Correlation["Agent / Process Correlation"]
    Events["Forensic JSONL Events"]

    App --> Runtime
    Runtime --> Policy
    Runtime --> Stage
    Runtime --> Launcher
    Launcher --> Systemd
    Systemd --> Agent
    Systemd --> Landlock
    Systemd --> Network
    Systemd --> Cgroup
    Agent --> Proc
    Proc --> Correlation
    Runtime --> Correlation
    Policy --> Events
    Correlation --> Events
```

### Security enforcement model

| Control | Implementation |
|---|---|
| Privilege separation | Dedicated non-root account |
| Privilege escalation reduction | `setpriv --no-new-privs` |
| Filesystem confinement | Landlock |
| Network restriction | systemd `IPAddressDeny=any` |
| Process containment | systemd service cgroup |
| Process limits | `TasksMax` and cgroup `pids.max` |
| Lifecycle cleanup | Managed service and descendant cleanup |

> [!IMPORTANT]
> Strict executable allowlisting is not yet implemented. Runtime directories currently receive Landlock execution permission. The approved-executable rule therefore does not prevent all other executables from running. The systemd profile separately blocks Bash, but this is not a general child-process execution restriction.

---

## Project Status & Verification

<div align="center">

| Project metric | Current recorded status |
|:---|:---:|
| Development stage | Active prototype |
| Primary platform | Ubuntu Linux |
| Python CI matrix | 3.10 – 3.13 |
| Previous automated test baseline | **85 passed** |
| Previously verified CI jobs | **4 passed** |
| Process monitoring | Implemented |
| Agent/process correlation | Implemented |
| Deterministic policy engine | Implemented |
| Landlock integration | Implemented |
| systemd network restrictions | Implemented |
| cgroup containment | Implemented |
| Strict executable allowlisting | In progress |
| Privileged host-level CI | Outstanding |

</div>

**Test-count note:** 85 passed is a previously recorded local baseline, not a claim about the latest test run. Check the current GitHub Actions results and rerun the local suite before publishing a new test count.

[![View GitHub Actions](https://img.shields.io/badge/View-GitHub%20Actions-2088FF?style=for-the-badge&logo=githubactions&logoColor=white)](https://github.com/MohsanRazaq/NODUS/actions)

### Implementation status

<details>
<summary><strong>Implemented components</strong></summary>

- Linux process monitoring and identity tracking.
- Process-tree reconstruction.
- Detached and reparented process detection.
- Agent operation tracking and correlation.
- Deterministic policy evaluation.
- Forensic JSONL logging.
- Workspace staging and runtime reversion.
- Isolated agent launch through transient systemd services.
- Dedicated unprivileged agent account.
- `NoNewPrivs` enforcement and verification.
- Landlock filesystem restrictions.
- systemd network denial.
- cgroup process limits and descendant cleanup.
- Linux capability preflight.
- Installation tooling.
- GitHub Actions Python-version CI.

</details>

<details>
<summary><strong>Active development</strong></summary>

- Strict executable confinement.
- General child-process execution policy.
- Privileged host-level enforcement validation.
- Additional Linux distribution compatibility.
- Broader terminal-based AI tool integration.
- Additional runtime telemetry.
- Optional eBPF monitoring.
- Optional local ML anomaly detection.

</details>

## Runtime Requirements

| Component | Requirement |
|---|---|
| Operating system | Linux |
| Python | 3.10+ |
| systemd | 243+ |
| cgroup | Unified cgroup v2 |
| cgroup controller | `pids` |
| Landlock | ABI 1+ |
| System utilities | `systemd-run`, `systemctl`, `setpriv` |
| Privilege separation | Dedicated `nodus-agent` account |
| Launcher setup | Root privileges |

**Platform status:** Ubuntu is the current development and tested environment. Other distributions are not yet certified.

---

## Installation

Clone the repository:

```bash
git clone https://github.com/MohsanRazaq/NODUS.git
cd NODUS
```

Run the installer on a test VM or Linux host you administer:

```bash
sudo ./scripts/install_nodus.sh
```

### Verify installation

```bash
nodus version
sudo nodus preflight --require-runtime
```

Machine-readable preflight:

```bash
sudo nodus preflight --json --require-runtime
```

The installer:

- Installs the Python package into `/opt/nodus/venv`.
- Installs the trusted Landlock bootstrap.
- Creates the `nodus-agent` account if necessary.
- Creates baseline runtime directories.
- Installs the `nodus` administrative command.

See [Installation Guide](docs/INSTALLATION.md).

## Development Setup

Create a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Run tests:

```bash
python -m pytest -q
```

For privileged runtime validation, use an isolated Linux VM and follow [Phase 3 Compatibility](docs/PHASE3_COMPATIBILITY.md).

> [!NOTE]
> A passing automated test suite does not independently certify privileged kernel-level enforcement on every host.

## Process Monitoring

NODUS also includes a standalone process-monitor CLI.

Basic monitoring:

```bash
python main.py --interval 5
```

Continuous monitoring with JSONL output:

```bash
python main.py --watch --quiet-noise --jsonl /tmp/nodus-processes.jsonl
```

See available options:

```bash
python main.py --help
```

## Repository Structure

```text
NODUS/
├── docs/
│   ├── INSTALLATION.md
│   ├── PHASE3_COMPATIBILITY.md
│   ├── architecture.md
│   └── threat-model.md
├── nodus/
│   ├── agent/
│   ├── enforcement/
│   ├── monitor/
│   ├── platform/
│   ├── policy/
│   ├── telemetry/
│   └── runner.py
├── scripts/
│   └── install_nodus.sh
├── tests/
├── main.py
└── pyproject.toml
```

## Security Model & Limitations

NODUS is an actively developed security prototype, not a guarantee against every attack.

- It does not eliminate prompt injection or vulnerabilities in underlying AI models.
- Kernel compromise and unrestricted root-level attackers are outside the current threat model.
- Strict executable allowlisting remains outstanding.
- Network enforcement currently denies outbound traffic rather than implementing destination-specific allowlists.
- Compatibility beyond the Ubuntu development environment remains unverified.
- Applications must integrate the runtime and provide appropriate policies, workspaces and agent commands.

Further reading:

- [Threat Model](docs/threat-model.md)
- [Architecture](docs/architecture.md)
- [Installation](docs/INSTALLATION.md)
- [Compatibility](docs/PHASE3_COMPATIBILITY.md)

## Roadmap

- [x] Linux process monitoring and process identity tracking.
- [x] Process-tree reconstruction and detached process detection.
- [x] Agent operation tracking and process correlation.
- [x] Deterministic policy engine.
- [x] Forensic JSONL logging.
- [x] Workspace staging and runtime reversion.
- [x] Isolated agent execution and OS-level containment.
- [x] Linux capability preflight and installation tooling.
- [x] GitHub Actions CI across supported Python versions.
- [ ] Strict executable confinement.
- [ ] General child-process execution restrictions.
- [ ] Privileged host-level enforcement validation.
- [ ] Additional Linux distribution compatibility.
- [ ] Broader agent-framework adapters.
- [ ] Optional eBPF telemetry.
- [ ] Optional local ML extensions.

---

## License

NODUS is licensed under the MIT License.

See [LICENSE](LICENSE).

<div align="center">

**NODUS — Independent Runtime Security for Autonomous AI Agents**

[Repository](https://github.com/MohsanRazaq/NODUS) · [Issues](https://github.com/MohsanRazaq/NODUS/issues) · [Actions](https://github.com/MohsanRazaq/NODUS/actions)

</div>
