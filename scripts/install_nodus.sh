#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
BOOTSTRAP_SOURCE="${ROOT_DIR}/nodus/agent/landlock_bootstrap.py"
BOOTSTRAP_DEST="/usr/local/lib/nodus/landlock_bootstrap.py"
INSTALL_ROOT="/opt/nodus"
VENV="${INSTALL_ROOT}/venv"
AGENT_USER="nodus-agent"
AGENT_GROUP="nodus-agent"

if [[ "${EUID}" -ne 0 ]]; then
  printf 'ERROR: run this installer with sudo/root.\n' >&2
  exit 1
fi

for required in python3 systemd-run systemctl setpriv getent groupadd useradd id cut install ln; do
  if ! command -v "${required}" >/dev/null 2>&1; then
    printf 'ERROR: required command not found: %s\n' "${required}" >&2
    exit 1
  fi
done

if ! python3 -c 'import venv, ensurepip' >/dev/null 2>&1; then
  printf 'ERROR: Python venv/ensurepip support is missing; install the python3-venv package.\\n' >&2
  exit 1
fi

if [[ ! -f "${BOOTSTRAP_SOURCE}" || ! -f "${ROOT_DIR}/pyproject.toml" ]]; then
  printf 'ERROR: run this script from a complete NODUS source checkout.\n' >&2
  exit 1
fi

printf '%s\n' 'Running NODUS host compatibility preflight...'
if ! PYTHONPATH="${ROOT_DIR}${PYTHONPATH:+:${PYTHONPATH}}" \
  python3 -m nodus.platform.compat --require-runtime; then
  printf '\nInstallation stopped. Resolve the required preflight failures first.\n' >&2
  exit 1
fi

if ! getent group "${AGENT_GROUP}" >/dev/null 2>&1; then
  groupadd --system "${AGENT_GROUP}"
fi

if ! getent passwd "${AGENT_USER}" >/dev/null 2>&1; then
  useradd --system --gid "${AGENT_GROUP}" --no-create-home \
    --home-dir /var/lib/nodus --shell /usr/sbin/nologin "${AGENT_USER}"
fi

AGENT_UID="$(id -u "${AGENT_USER}")"
AGENT_GID="$(id -g "${AGENT_USER}")"
if [[ "${AGENT_UID}" -eq 0 || "${AGENT_GID}" -ne "$(getent group "${AGENT_GROUP}" | cut -d: -f3)" ]]; then
  printf 'ERROR: %s must be non-root and use the %s primary group.\n' \
    "${AGENT_USER}" "${AGENT_GROUP}" >&2
  exit 1
fi

install -d -o root -g root -m 0755 "${INSTALL_ROOT}"
if [[ ! -x "${VENV}/bin/python" ]]; then
  python3 -m venv "${VENV}"
fi

printf '%s\n' 'Installing the NODUS Python package into its isolated environment...'
"${VENV}/bin/python" -m pip install --no-deps "${ROOT_DIR}"

install -d -o root -g root -m 0755 /usr/local/lib/nodus
install -o root -g root -m 0644 "${BOOTSTRAP_SOURCE}" "${BOOTSTRAP_DEST}"
ln -sfn "${VENV}/bin/nodus" /usr/local/bin/nodus

install -d -o "${AGENT_USER}" -g "${AGENT_GROUP}" -m 0700 \
  /var/lib/nodus/workspace
install -d -o root -g root -m 0700 \
  /var/lib/nodus/protected /var/lib/nodus/canaries

printf '\nNODUS installation completed.\n'
printf 'CLI: /usr/local/bin/nodus\n'
printf 'Python environment: %s\n' "${VENV}"
printf 'Landlock bootstrap: %s\n' "${BOOTSTRAP_DEST}"
printf 'Agent account: %s (uid=%s gid=%s)\n' "${AGENT_USER}" "${AGENT_UID}" "${AGENT_GID}"
printf '\nRun: nodus preflight --require-runtime\n'
printf 'Applications using NodusRuntime must run with this environment or install the package in their own venv.\n'
