"""Täglicher Außenscan von 3lis.de (deploy/sensor/surface-scan.sh auf dem Sensor) auswerten und Änderungen melden.

Der Sensor legt surface.json ab: {"ts", "ports": ["22/tcp ssh", …], "tls": {"grade", "cert_days"},
"findings": [nuclei-Treffer], "exposed": [öffentlich erreichbare Pfade, die es nicht sein sollten]}.
3lis.de holt es stündlich (export.py "surface"), vergleicht mit dem zuletzt gesehenen Stand (insights kind
"surface") und meldet über alerts.send: neue/geschlossene Ports, neue Funde, Notenwechsel, Zertifikat < 21 Tage.
Beim ersten Stand werden nur offene Funde gemeldet; ohne Alarmkanal bleibt der Stand ungemeldet und unvermerkt.
"""
import json
import time

import alerts

INTERVAL = 3600
CERT_WARN_DAYS = 21


def changes(old, new):
    out = []
    for key, label in (("ports", "Port"), ("findings", "Fund"), ("exposed", "Öffentlich erreichbar")):
        before, after = set(old.get(key, [])), set(new.get(key, []))
        out += [f"NEU {label}: {x}" for x in sorted(after - before)]
        out += [f"weg {label}: {x}" for x in sorted(before - after)]
    grade_old, grade_new = old.get("tls", {}).get("grade"), new.get("tls", {}).get("grade")
    if grade_old != grade_new:
        out.append(f"TLS-Note: {grade_old} → {grade_new}")
    days = new.get("tls", {}).get("cert_days")
    if days is not None and days < CERT_WARN_DAYS and old.get("tls", {}).get("cert_days", 99) >= CERT_WARN_DAYS:
        out.append(f"Zertifikat läuft in {days} Tagen ab")
    return out


def check(store, sensor, fetch, now=None, sender=alerts.send):
    """fetch(sensor) liefert den JSON-Text; gibt die gemeldeten Änderungen zurück."""
    now = now or time.time()
    new = json.loads(fetch(sensor))
    seen = store.insights("surface", limit=1)
    old = seen[0]["data"] if seen else {}
    if seen and old.get("ts") == new.get("ts"):
        return []
    found = changes(old, new) if seen else [f"Erster Stand: {x}" for x in new.get("findings", []) + new.get("exposed", [])]
    cfg = alerts.load()
    if found and not cfg:
        return found  # Stand nicht vermerken: kommt mit der ersten Meldung, sobald ein Alarmkanal eingetragen ist
    if found:
        sender(cfg, "Außenscan 3lis.de (" + sensor["name"] + "):\n\n" + "\n".join(found), "Außenscan: Änderungen")
    store.put_insight("surface", sensor["name"], now, new)
    return found
