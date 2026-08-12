#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run with sudo on the owned Linux lab endpoint." >&2
  exit 1
fi

log_owner="${SUDO_USER:-root}"
install -d -o "${log_owner}" -g root -m 0750 /var/log/glassbox
if [[ ! -e /var/log/glassbox/events.jsonl ]]; then
  install -o "${log_owner}" -g root -m 0640 /dev/null /var/log/glassbox/events.jsonl
else
  chown "${log_owner}":root /var/log/glassbox/events.jsonl
  chmod 0640 /var/log/glassbox/events.jsonl
fi
echo "Prepared /var/log/glassbox/events.jsonl"
echo "Next: add wazuh/ossec-agent-snippet.xml inside /var/ossec/etc/ossec.conf and restart wazuh-agent."
