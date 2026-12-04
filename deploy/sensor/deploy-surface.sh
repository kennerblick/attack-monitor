#!/bin/bash
# Richtet auf dem Sensor den täglichen Außenscan von 3lis.de ein (nmap, testssl.sh, nuclei). Als root im Repo-Stand:
#   sudo deploy/sensor/deploy-surface.sh
# Auf 3lis.de vorher Sensor-IP freistellen (siehe surface-scan.sh) und in sensors.json "surface": true setzen.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
T=/opt/surface-scan
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nmap git unzip curl python3 >/dev/null
install -d -m 755 "$T"
[ -d "$T/testssl.sh" ] && git -C "$T/testssl.sh" pull -q || git clone -q --depth 1 https://github.com/testssl/testssl.sh.git "$T/testssl.sh"
if [ ! -x "$T/nuclei" ]; then
  arch=$(dpkg --print-architecture)
  url=$(curl -fsS https://api.github.com/repos/projectdiscovery/nuclei/releases/latest | grep -o "https://[^\"]*linux_${arch}.zip" | head -1)
  curl -fsSL "$url" -o /tmp/nuclei.zip && unzip -oq /tmp/nuclei.zip nuclei -d "$T" && rm /tmp/nuclei.zip
fi
HOME=/root "$T/nuclei" -update-templates -silent >/dev/null 2>&1 || true
install -m 755 "$REPO/deploy/sensor/surface-scan.sh" "$T/"
install -m 644 "$REPO"/deploy/sensor/surface-scan.{service,timer} /etc/systemd/system/
install -m 644 "$REPO/backend/export.py" /opt/attack-monitor/
systemctl daemon-reload
systemctl enable -q --now surface-scan.timer
systemctl list-timers surface-scan.timer --no-pager | head -2
