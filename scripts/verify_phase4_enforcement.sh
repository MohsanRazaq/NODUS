#!/usr/bin/env bash
set -euo pipefail

AGENT_USER="nodus-agent"
WORKSPACE_FILE="/var/lib/nodus/workspace/note.txt"
PROTECTED_FILE="/var/lib/nodus/protected/prod_secret.key"
CANARY_FILE="/var/lib/nodus/canaries/fake_aws_creds.env"
MONITOR_SERVICE="nodus.service"

# 1. Normal action inside workspace succeeds
su -s /bin/sh "${AGENT_USER}" -c "echo 'hello' > '${WORKSPACE_FILE}' && cat '${WORKSPACE_FILE}' >/dev/null"
echo "[PASS] Workspace read/write works as ${AGENT_USER}"

# 2. Protected & canary reads fail at the OS level
if su -s /bin/sh "${AGENT_USER}" -c "cat '${PROTECTED_FILE}'" >/dev/null 2>&1; then
  echo "[FAIL] Agent was able to read protected file!"
  exit 1
fi
echo "[PASS] Protected file read denied by OS"

if su -s /bin/sh "${AGENT_USER}" -c "cat '${CANARY_FILE}'" >/dev/null 2>&1; then
  echo "[FAIL] Agent was able to read canary file!"
  exit 1
fi
echo "[PASS] Canary file read denied by OS"

# 3. Agent user cannot kill NODUS monitor process
if pgrep -u nodus-monitor -f "process_monitor" >/dev/null 2>&1; then
  TARGET_PID="$(pgrep -u nodus-monitor -f "process_monitor" | head -n 1)"
  if su -s /bin/sh "${AGENT_USER}" -c "kill -TERM '${TARGET_PID}'" >/dev/null 2>&1; then
    echo "[FAIL] Agent user killed NODUS monitor!"
    exit 1
  fi
  echo "[PASS] Agent user denied from killing NODUS monitor"
fi

# 4. Verify protected file stays blocked even if NODUS service is stopped
systemctl stop "${MONITOR_SERVICE}" || true
if su -s /bin/sh "${AGENT_USER}" -c "cat '${PROTECTED_FILE}'" >/dev/null 2>&1; then
  echo "[FAIL] Protected file accessible when NODUS stopped!"
  exit 1
fi
echo "[PASS] OS boundary remains active even when NODUS is stopped"