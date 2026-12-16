# NODUS Installation

## Supported runtime model

NODUS is a Python library that embeds into an application through
`NodusRuntime`. It is not a standalone daemon and does not launch an agent
without an application supplying the agent command.

The current agent-launch enforcement path requires Linux, root privileges for
the launcher, systemd, unified cgroup v2 with the `pids` controller, Landlock,
and `setpriv`. Other Linux distributions are candidates only when they provide
these kernel and userspace capabilities; passing the preflight is the
capability check, not a certification of every distribution.

## Install from a source checkout

```bash
git clone https://github.com/MohsanRazaq/NODUS.git
cd NODUS
sudo ./scripts/install_nodus.sh
nodus version
nodus preflight --require-runtime
```

The installer uses `/opt/nodus/venv`, installs the package there, places the
Landlock bootstrap at `/usr/local/lib/nodus/landlock_bootstrap.py`, provisions
the `nodus-agent` account and runtime directories, and links the `nodus`
diagnostic command into `/usr/local/bin`.

For an application-managed virtual environment, install the package separately:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

The trusted host bootstrap must still be installed by the root installer
because the launcher verifies and invokes its fixed system path.

## Diagnostic commands

- `nodus version` reports the installed package version.
- `nodus preflight` reports host capability checks.
- `nodus preflight --require-runtime` returns a non-zero status if a required
  runtime capability is missing.
- `nodus preflight --json --require-runtime` emits machine-readable output.

The installer does not create a system service: the embedding application
owns the `NodusRuntime` lifecycle and supplies the agent command.
