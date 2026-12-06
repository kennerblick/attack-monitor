"""Alarm (Telegram oder E-Mail) bei neuer Kampagne, neuer ASN-Welle oder einer Angreifer-Sitzung, die das LLM als „high“ einstuft.

Konfiguration /etc/attack-monitor/alert.json: {"telegram_token": "<SECRET>", "chat_id": "<id>"} oder
{"email_to": "<adresse>", "smtp_host": "<MX des Empfängers>", "smtp_port": 25, "email_from": "attack-monitor@3lis.de"}
(direkt an den Mailserver des Empfängers, STARTTLS mit Zertifikatsprüfung gegen smtp_host). Fehlt sie, ist der
Alarm aus. Läuft am Ende jeder insights-Runde (alle 15 min); neue Funde werden gesammelt und höchstens alle
"digest_hours" (Standard 24) als eine Sammelmeldung verschickt – vorher kam bis zu alle 15 min eine Mail.
Gesehene Schlüssel stehen in insights (kind "alert", data {"sent": false} solange ungemeldet) und verfallen mit
RETENTION (8 Tage); eine Welle hat je ASN und Tag einen eigenen Schlüssel. Der erste Lauf vermerkt nur den Bestand, damit nach dem Einschalten kein Schwall kommt.
Klartext ohne parse_mode: Kampagnennamen und Befehle stammen (über das LLM) von Angreifern.
"""
import json
import os
import smtplib
import ssl
from email.message import EmailMessage
import urllib.parse
import urllib.request

from intel import mask

CONFIG = os.environ.get("ATTACK_ALERT", "/etc/attack-monitor/alert.json")
MAX_ITEMS = 8
SEEDED = "_seeded"
LAST_MAIL = "_last_mail"
DIGEST_HOURS = 24


def load():
    try:
        with open(CONFIG) as fh:
            cfg = json.load(fh)
    except (OSError, ValueError):
        return None
    telegram = cfg.get("telegram_token") and cfg.get("chat_id")
    return cfg if telegram or (cfg.get("email_to") and cfg.get("smtp_host")) else None


def _short(text, limit=90):
    text = " ".join(mask(str(text)).split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def campaign_text(c):
    if c["kind"] == "wave":
        asn, isp, _ = c["asns"][0]
        factor = f" ×{c['factor']}" if c.get("factor") else ""
        return f"Attack wave{factor} from {_short(isp, 40)} ({asn}): {c['events']} events from {c['ips']} IPs in the last hour"
    name = c["label"]["name"] if c.get("label") else (
        "Command sequence" if c["kind"] == "commands" else "Password list")
    sample = f"\n  {_short(' ; '.join(c['sample'][:3]))}" if c["sample"] else ""
    return f"New campaign: {_short(name, 60)} – {c['ips']} IPs, {c['events']} events{sample}"


def high_risk_sessions(store, now):
    for row in store.insights("session", since=now - 86400, limit=500):
        analysis = json.loads(row["text"]) if row["text"] else {}
        if analysis.get("risk") == "high":
            commands = row["data"]["commands"]
            yield f"session:{row['key']}", (
                f"High-risk session ({row['data']['ips']} IPs): {_short(analysis.get('summary', ''), 160)}"
                f"\n  {_short(' ; '.join(commands[:3]))}")


def findings(store, now, campaigns):
    """(Schlüssel, Text) aller aktuell meldewürdigen Funde."""
    found = [(f"{'wave' if c['kind'] == 'wave' else 'campaign'}:{c['key']}", campaign_text(c)) for c in campaigns]
    return found + list(high_risk_sessions(store, now))


def message(items):
    lines = [f"• {text}" for _, text in items[:MAX_ITEMS]]
    if len(items) > MAX_ITEMS:
        lines.append(f"… and {len(items) - MAX_ITEMS} more")
    return "3lis.de threat monitor\n\n" + "\n\n".join(lines) + "\n\nhttps://3lis.de/"


def send(cfg, text, subject="3lis.de threat monitor"):
    if not cfg.get("telegram_token"):
        return send_email(cfg, text, subject)
    data = urllib.parse.urlencode({"chat_id": cfg["chat_id"], "text": text,
                                   "disable_web_page_preview": "true"}).encode()
    url = f"https://api.telegram.org/bot{str(cfg['telegram_token']).strip()}/sendMessage"
    with urllib.request.urlopen(url, data, timeout=15) as resp:
        resp.read()


def send_email(cfg, text, subject):
    msg = EmailMessage()
    msg["From"] = cfg.get("email_from", "attack-monitor@3lis.de")
    msg["To"] = cfg["email_to"]
    msg["Subject"] = f"[3lis.de] {subject}"
    msg.set_content(text)
    with smtplib.SMTP(cfg["smtp_host"], int(cfg.get("smtp_port", 25)), local_hostname="3lis.de", timeout=30) as smtp:
        smtp.starttls(context=ssl.create_default_context())
        smtp.send_message(msg)


def run(store, cfg, now, campaigns, sender=send):
    rows = store.insights("alert", limit=100000)
    seen = {r["key"]: r for r in rows}
    seeded = SEEDED in seen
    for key, text in findings(store, now, campaigns):
        if key not in seen:  # vor dem ersten Lauf Vorhandenes gilt als gemeldet
            store.put_insight("alert", key, now, {"sent": False} if seeded else None, text)
    if not seeded:
        store.put_insight("alert", SEEDED, now, None)
        return
    last = seen[LAST_MAIL]["ts"] if LAST_MAIL in seen else 0
    if now - last < float(cfg.get("digest_hours", DIGEST_HOURS)) * 3600:
        return
    pending = sorted((r for r in store.insights("alert", limit=100000) if (r["data"] or {}).get("sent") is False),
                     key=lambda r: r["ts"])
    if not pending:
        return
    try:
        sender(cfg, message([(r["key"], r["text"]) for r in pending]))
    except Exception as exc:  # nur Typ und HTTP-Code loggen: InvalidURL u. Ä. enthalten die URL samt Token
        print(f"alerts: Senden fehlgeschlagen ({type(exc).__name__} {getattr(exc, 'code', '')})", flush=True)
        return  # bleibt ungemeldet, nächste Runde erneut
    for r in pending:
        store.put_insight("alert", r["key"], r["ts"], {"sent": True})
    store.put_insight("alert", LAST_MAIL, now, None)
