# Phase 3 — Linux compatibility and installation readiness

## Scope of this increment

This increment adds a read-only host preflight and a conservative bootstrap installer.
It does not claim that NODUS runs on every Linux distribution. The current agent
launcher requires a Linux host with:

- systemd system manager version 243 or newer (the launcher uses `NoExecPaths=`);
- unified cgroup v2 with the `pids` controller;
- Landlock ABI 1 or newer;
- `systemd-run`, `systemctl`, and util-linux `setpriv`;
- root privileges for the NODUS launcher and a non-root `nodus-agent` account.

The preflight reports the detected distribution but does not use distribution names
as a compatibility guarantee. Distros that meet the actual kernel and systemd
requirements may work; each supported distro still needs CI and real-host validation.

## Check a host

From the repository root:

```bash
python3 -m nodus.platform.compat
python3 -m nodus.platform.compat --json
```

The preflight is read-only. A missing `nodus-agent` account is a warning because the
installer can create it. Missing required runtime controls cause `--require-runtime`
to return a non-zero status.

## Bootstrap installation

On a disposable test VM first:

```bash
sudo bash scripts/install_nodus.sh
```

The installer checks required host capabilities before making changes. It then
creates the dedicated service account and baseline directories, and installs the
Landlock bootstrap at the exact path used by `AgentLauncher`.

The installer does not install or upgrade system packages, change the systemd
manager, enable cgroup controllers, or weaken security controls. Resolve those
host-level prerequisites with the distribution's package manager or administrator.

## Current support status

- Ubuntu: development host; tested configuration only.
- Debian, Fedora, Arch Linux, and other systemd distributions: candidate targets,
  not yet certified.
- Non-systemd distributions, cgroup v1-only hosts, unsupported Landlock kernels,
  and non-Linux systems: agent runtime unsupported.
- The `/proc` monitoring components may run on a broader set of Linux systems than
  the isolated agent launcher. Do not confuse monitor portability with enforcement
  portability.

## Release gate

A distribution is not marked supported until its CI job and a real-host integration
run verify: preflight, installation, privilege drop, `NoNewPrivs`, Landlock,
network denial, `TasksMax`/`pids.max`, cgroup descendant cleanup, and uninstall/recovery.
