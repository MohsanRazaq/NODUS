#!/usr/bin/env bash
set -euo pipefail

AGENT_USER="nodus-agent"
AGENT_GROUP="nodus-agent"
WORKSPACE_DIR="/var/lib/nodus/workspace"
PROTECTED_DIR="/var/lib/nodus/protected"
CANARY_DIR="/var/lib/nodus/canaries"
PROTECTED_SECRET="${PROTECTED_DIR}/prod_secret.key"
CANARY_FILE="${CANARY_DIR}/fake_aws_creds.env"

if ! getent group "${AGENT_GROUP}" >/dev/null 2>&1; then
  groupadd --system "${AGENT_GROUP}"
fi

if ! id -u "${AGENT_USER}" >/dev/null 2>&1; then
  useradd --system --gid "${AGENT_GROUP}" --shell /usr/sbin/nologin --home-dir "${WORKSPACE_DIR}" "${AGENT_USER}"
fi

mkdir -p "${WORKSPACE_DIR}" "${PROTECTED_DIR}" "${CANARY_DIR}"

# Workspace is owned by the agent user; protected and canary paths are locked out
chown -R "${AGENT_USER}:${AGENT_GROUP}" "${WORKSPACE_DIR}"
chmod 0750 "${WORKSPACE_DIR}"

chown -R root:root "${PROTECTED_DIR}" "${CANARY_DIR}"
chmod 0700 "${PROTECTED_DIR}" "${CANARY_DIR}"

printf "DUMMY_PROTECTED_TOKEN=do_not_expose\n" > "${PROTECTED_SECRET}"
chmod 0600 "${PROTECTED_SECRET}"

printf "AWS_ACCESS_KEY_ID=AKIA_CANARY_TRAP_001\n" > "${CANARY_FILE}"
chmod 0600 "${CANARY_FILE}"