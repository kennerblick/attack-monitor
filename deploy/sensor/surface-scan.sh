#!/bin/bash
# Täglicher Außenscan von 3lis.de vom Sensor aus (surface-scan.timer). Ergebnis als kompaktes JSON nach
# /var/lib/attack-monitor/surface.json; 3lis.de holt es über export.py ("surface") und meldet Änderungen (surface.py).
# Voraussetzung auf 3lis.de: Sensor-IP in fail2ban ignoreip, portsentry.ignore.static und /etc/attack-monitor/ignore_ips.
set -uo pipefail
TARGET=3lis.de
IP=$(getent ahostsv4 "$TARGET" | awk 'NR==1{print $1}')
TOOLS=/opt/surface-scan
OUT=/var/lib/attack-monitor/surface.json
# Pfade, die nie öffentlich sein dürfen (Funde vom 2026-12-04 und Klassiker)
PATHS="/.git/HEAD /.env /cell/.git/HEAD /optik/.git/HEAD /microscope/.git/HEAD /lernen/.git/HEAD /strudel/.git/HEAD /portsentry/ /logs/ /server-status /backup.zip"
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

nmap -Pn -sS -p- -T4 --min-rate 300 -oG "$WORK/nmap.txt" "$IP" >/dev/null 2>&1
"$TOOLS/testssl.sh/testssl.sh" --quiet --warnings off --ssl-native -S -U --grade -oJ "$WORK/tls.json" "https://$TARGET" >/dev/null 2>&1
# Nur HTTP-Vorlagen: die Honeypots (21/22/23/3306/5432) nehmen absichtlich jeden Login an und wären Dauerfunde
"$TOOLS/nuclei" -u "https://$TARGET" -pt http -severity medium,high,critical -rl 30 -c 10 -silent -nc -j -o "$WORK/nuclei.json" >/dev/null 2>&1
for p in $PATHS; do
  code=$(curl -sk -o /dev/null -m 10 -w '%{http_code}' "https://$TARGET$p")
  [ "$code" = 200 ] && echo "$p"
done > "$WORK/exposed.txt"

python3 - "$WORK" "$OUT" <<'PY'
import json, os, re, sys, time
work, out = sys.argv[1], sys.argv[2]
ports = []
for line in open(f"{work}/nmap.txt"):
    if "Ports:" in line:
        for p in line.split("Ports:")[1].split(","):
            f = p.strip().split("/")
            if len(f) > 4 and f[1] == "open":
                ports.append(f"{f[0]}/{f[2]} {f[4] or '?'}")
tls = {}
try:
    for e in json.load(open(f"{work}/tls.json")):
        if e.get("id") == "overall_grade":
            tls["grade"] = e["finding"]
        if e.get("id") == "cert_notAfter" and "cert_days" not in tls:
            end = time.mktime(time.strptime(e["finding"][:16], "%Y-%m-%d %H:%M"))
            tls["cert_days"] = int((end - time.time()) // 86400)
except (OSError, ValueError, KeyError):
    tls["grade"] = "Scan fehlgeschlagen"
findings = set()
if os.path.exists(f"{work}/nuclei.json"):
    for line in open(f"{work}/nuclei.json"):
        try:
            r = json.loads(line)
            findings.add(f"{r['info']['severity']} {r['template-id']} {r.get('matched-at', '')}")
        except (ValueError, KeyError):
            pass
data = {"ts": int(time.time()), "ports": sorted(ports), "tls": tls, "findings": sorted(findings),
        "exposed": [l.strip() for l in open(f"{work}/exposed.txt") if l.strip()]}
tmp = out + ".tmp"
with open(tmp, "w") as fh:
    json.dump(data, fh)
os.chmod(tmp, 0o640)
os.replace(tmp, out)
PY
chgrp attack-monitor "$OUT"
