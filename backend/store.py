"""SQLite-Ablage für Events, Geo-Daten und Lese-Offsets der Logdateien.

Persistenz statt RAM-Deque: Statistiken über 7 Tage überleben so jeden
Neustart, und Geo-Lookups werden pro IP nur einmal bei ip-api.com angefragt.
"""
import json
import sqlite3
import threading
import os
import time

RETENTION = 8 * 86400

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, ip TEXT NOT NULL, type TEXT NOT NULL,
    sev TEXT, src TEXT, port INTEGER, detail TEXT, jail TEXT, sensor TEXT);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_ip ON events(ip);
CREATE TABLE IF NOT EXISTS geo (
    ip TEXT PRIMARY KEY, lat REAL, lon REAL, cc TEXT, country TEXT,
    city TEXT, isp TEXT, asn TEXT, fetched REAL, org TEXT, hosting INTEGER, proxy INTEGER, mobile INTEGER);
CREATE TABLE IF NOT EXISTS offsets (path TEXT PRIMARY KEY, inode INTEGER, pos INTEGER);
CREATE TABLE IF NOT EXISTS insights (
    kind TEXT NOT NULL, key TEXT NOT NULL, ts REAL NOT NULL, data TEXT, text TEXT, model TEXT,
    PRIMARY KEY (kind, key));
"""

IGNORE_FILE = os.environ.get("ATTACK_IGNORE", "/etc/attack-monitor/ignore_ips")


def load_ignored(path=IGNORE_FILE):
    """Eigene Scanner (z. B. der tägliche Außenscan vom oci-worker) nicht als Angriff zählen; eine IP je Zeile."""
    try:
        with open(path) as fh:
            return {line.split("#")[0].strip() for line in fh} - {""}
    except OSError:
        return set()


EVENT_COLUMNS = ("ts", "ip", "type", "sev", "src", "port", "detail", "jail", "sensor")

# Deutsches Detail-Format bis 2026-11-10 -> Englisch. Gilt für Altdaten (einmalige Migration, user_version 1) und für
# Events von Außensensoren, die noch alten Code fahren. „ kommt im neuen Format nicht vor (honeypot.clean).
LEGACY_TEXT = (
    ("Login-Versuch als „", "Login attempt as „"), ("· Passwort „", "· password „"), ("· Schlüssel ", "· key "),
    ("„(leer)“", "„(empty)“"), ("Befehl „", "Command „"),
    ("Verbindung ohne Login (Server-Erkennung)", "Connection without login (service detection)"),
    (" · nicht gespeichert (Speicher voll)", " · not stored (storage full)"),
    (" · Skript · ", " · script · "), (" · Daten · ", " · data · "), ("Request-Limit überschritten", "Request limit exceeded"),
    ("TLS-Handshake: fehlgeschlagen", "TLS handshake: failed"), ("TLS-Handshake: ", "TLS handshake: "),
    ("Gebannt durch Jail ", "Banned by jail "),
)
# „x“ -> “x”; ein ” im Angreifer-Text wird vorher zu ", damit es nicht als Trennzeichen gilt
LEGACY_QUOTES = (("”", '"'), ("“", "”"), ("„", "“"))


def modernize(detail):
    if not detail:
        return detail
    for old, new in LEGACY_TEXT:
        detail = detail.replace(old, new)
    if "„" in detail:
        for old, new in LEGACY_QUOTES:
            detail = detail.replace(old, new)
    return detail
FEED_COLUMNS = ("id",) + EVENT_COLUMNS + ("lat", "lon", "cc", "country", "city", "isp", "asn")
FEED_SELECT = (f"SELECT e.{', e.'.join(FEED_COLUMNS[:10])}, g.lat, g.lon, g.cc, g.country, g.city, g.isp, g.asn "
               "FROM events e LEFT JOIN geo g ON g.ip=e.ip ")
LOCAL_SENSOR = "3lis"  # sensor=NULL: Event von 3lis.de selbst; sonst Name des Außensensors (sensors.py)
SENSOR = f"COALESCE(e.sensor,'{LOCAL_SENSOR}')"
GEO_EXTRA = ("org", "hosting", "proxy", "mobile")  # später ergänzte Spalten -> Migration in __init__

# Login-Versuche (sshd und Honeypots), Detail jeweils "Login attempt as “name” …" (honeypot.attempt)
LOGIN_TYPES = "('SSH-Brute','MySQL-Probe','SSH-Probe','FTP-Probe','Telnet-Probe','Postgres-Probe','PHP-Probe')"
LOGINS = f"type IN {LOGIN_TYPES} AND detail LIKE 'Login attempt as “%'"
LOGIN_USER = "substr(detail, instr(detail, '“') + 1, instr(detail, '”') - instr(detail, '“') - 1)"
# SSH-/FTP-/Telnet-/Postgres-/PHP-Honeypot hängen " · password “pw”" als letzten Teil an; 12 = len('· password “')
PASSWORDS = "type IN ('SSH-Probe','FTP-Probe','Telnet-Probe','Postgres-Probe','PHP-Probe') AND detail LIKE '%· password “%'"
LOGIN_PW = "substr(detail, instr(detail, '· password “') + 12, length(detail) - instr(detail, '· password “') - 12)"
# Fake-Shell von SSH-/Telnet-Honeypot, SQL der Datenbank-Honeypots und PHP-Payloads: Detail "Command “…”" (Honeypot.command); 9 = len('Command “')
COMMANDS = "type IN ('SSH-Probe','Telnet-Probe','MySQL-Probe','Postgres-Probe','PHP-Probe') AND detail LIKE 'Command “%'"
COMMAND = "substr(detail, 10, length(detail) - 10)"
# Malware-Samples (Honeypot.sample): Detail "Sample “sha256” · Größe · Art · Quelle"
SAMPLES = "type='Malware-Sample'"
SAMPLE_HASH = "substr(detail, 9, 64)"  # 8 = len('Sample “')

# Drilldown aus den Top-Listen: Art -> WHERE-Bedingung (Werte immer als Parameter)
FILTERS = {
    "type": "e.type=?", "cc": "g.cc=?", "asn": "g.asn=?", "jail": "e.jail=?",
    "port": "e.type='Port-Scan' AND e.port=?",
    "user": f"e.type IN {LOGIN_TYPES} AND e.detail LIKE 'Login attempt as “' || ? || '”%'",
    "login": f"e.type IN {LOGIN_TYPES} AND e.detail LIKE ? || '%'",
    "password": f"{PASSWORDS} AND {LOGIN_PW}=?",
    "command": f"{COMMANDS} AND {COMMAND}=?",
    "command_like": f"{COMMANDS} AND {COMMAND} LIKE ? ESCAPE '\\'",
    "path": "e.type IN ('Web-Probe','SQLi/RCE') AND e.detail LIKE ? || ' → %'",
    "sensor": f"{SENSOR}=?",
    "sample": "e.type='Malware-Sample' AND e.detail LIKE 'Sample “' || ? || '”%'",
}


class Store:
    def __init__(self, path):
        self.ignored = load_ignored()
        # Zwei Prozesse schreiben (server.py, honeypots.py): bei Sperre bis 10 s warten statt Fehler
        self.db = sqlite3.connect(path, timeout=10, check_same_thread=False)
        self.db.executescript(SCHEMA)
        self.db.execute("PRAGMA journal_mode=WAL")
        have = {r[1] for r in self.db.execute("PRAGMA table_info(geo)")}
        for col in GEO_EXTRA:
            if col not in have:
                self.db.execute(f"ALTER TABLE geo ADD COLUMN {col} {'TEXT' if col == 'org' else 'INTEGER'}")
        if "sensor" not in {r[1] for r in self.db.execute("PRAGMA table_info(events)")}:
            self.db.execute("ALTER TABLE events ADD COLUMN sensor TEXT")
        self._migrate_english()
        self.lock = threading.Lock()

    def _migrate_english(self):
        """Einmalig: Detail-Texte ins englische Format (siehe LEGACY_TEXT). IMMEDIATE, weil beide Prozesse starten."""
        if self.db.execute("PRAGMA user_version").fetchone()[0] >= 1:
            return
        self.db.execute("BEGIN IMMEDIATE")
        if self.db.execute("PRAGMA user_version").fetchone()[0] < 1:
            for old, new in LEGACY_TEXT:
                self.db.execute("UPDATE events SET detail=replace(detail, ?, ?) WHERE instr(detail, ?)", (old, new, old))
            quoted = "detail"
            for old, new in LEGACY_QUOTES:
                quoted = f"replace({quoted}, '{old}', '{new}')"
            self.db.execute(f"UPDATE events SET detail={quoted} WHERE instr(detail, '„')")
            self.db.execute("PRAGMA user_version=1")
        self.db.execute("COMMIT")

    def query(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def is_empty(self):
        return self.query("SELECT COUNT(*) FROM events")[0][0] == 0

    def add_events(self, events):
        events = [e for e in events if e.get("ip") not in self.ignored]
        if not events:
            return
        rows = [tuple(modernize(e.get(c)) if c == "detail" else e.get(c) for c in EVENT_COLUMNS) for e in events]
        with self.lock, self.db:
            self.db.executemany(
                f"INSERT INTO events({','.join(EVENT_COLUMNS)}) VALUES ({','.join('?' * len(EVENT_COLUMNS))})", rows)

    def events_after(self, last_id, limit=5000):
        """Für den Export eines Außensensors: (id, Event-Dict) aufsteigend nach id."""
        rows = self.query(f"SELECT id, {','.join(EVENT_COLUMNS)} FROM events WHERE id>? ORDER BY id LIMIT ?",
                          (last_id, limit))
        return [(r[0], dict(zip(EVENT_COLUMNS, r[1:]))) for r in rows]

    # --- Offsets der Logdateien (Fortsetzen nach Neustart ohne Duplikate) ---
    def get_offset(self, path):
        row = self.query("SELECT inode, pos FROM offsets WHERE path=?", (path,))
        return row[0] if row else (None, 0)

    def set_offset(self, path, inode, pos):
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO offsets VALUES (?,?,?)", (path, inode, pos))

    # --- Geo ---
    def ips_without_geo(self, limit=100):
        # auch alte Einträge ohne hosting-Feld (vor der Erweiterung geholt) einmal nachladen
        return [r[0] for r in self.query(
            "SELECT e.ip FROM events e LEFT JOIN geo g ON g.ip=e.ip "
            "WHERE g.ip IS NULL OR (g.cc IS NOT NULL AND g.hosting IS NULL) "
            "GROUP BY e.ip ORDER BY MAX(e.id) DESC LIMIT ?", (limit,))]

    def save_geo(self, rows):
        with self.lock, self.db:
            self.db.executemany(
                "INSERT OR REPLACE INTO geo(ip,lat,lon,cc,country,city,isp,asn,fetched,org,hosting,proxy,mobile) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", [tuple(r) + (None,) * (13 - len(r)) for r in rows])

    # --- Insights (insights.py): data = JSON der Kennzahlen, text/model = LLM-Ergebnis ---
    def put_insight(self, kind, key, ts, data, text=None, model=None):
        """Kennzahlen ersetzen; ein vorhandener LLM-Text bleibt erhalten, wenn keiner übergeben wird."""
        with self.lock, self.db:
            self.db.execute(
                "INSERT INTO insights VALUES (?,?,?,?,?,?) ON CONFLICT(kind, key) DO UPDATE SET ts=excluded.ts, "
                "data=excluded.data, text=COALESCE(excluded.text, text), model=COALESCE(excluded.model, model)",
                (kind, key, ts, json.dumps(data, ensure_ascii=False), text, model))

    def insights(self, kind, since=0, limit=50):
        rows = self.query("SELECT key, ts, data, text, model FROM insights WHERE kind=? AND ts>=? ORDER BY ts DESC LIMIT ?",
                          (kind, since, limit))
        return [{"key": k, "ts": ts, "data": json.loads(d) if d else None, "text": t, "model": m} for k, ts, d, t, m in rows]

    # --- Lesen ---
    def feed(self, since_id=0, limit=80):
        rows = self.query(FEED_SELECT + "WHERE e.id>? ORDER BY e.ts DESC, e.id DESC LIMIT ?", (since_id, limit))
        return [dict(zip(FEED_COLUMNS, r)) for r in rows]

    def events_where(self, kind, value, since, limit=200):
        """Einzelne Vorgänge zu einem Eintrag der Top-Listen; kind="ip" erwartet eine Event-ID."""
        if kind == "ip":
            cond, value = "e.ip=(SELECT ip FROM events WHERE id=?)", int(value)
        else:
            cond = FILTERS[kind]  # KeyError -> 400
        total = self.query(f"SELECT COUNT(*) FROM events e LEFT JOIN geo g ON g.ip=e.ip WHERE e.ts>=? AND {cond}",
                           (since, value))[0][0]
        rows = self.query(FEED_SELECT + f"WHERE e.ts>=? AND {cond} ORDER BY e.ts DESC, e.id DESC LIMIT ?",
                          (since, value, limit))
        return total, [dict(zip(FEED_COLUMNS, r)) for r in rows]

    def ip_profile(self, event_id):
        """Verhalten der IP hinter einem Event über die ganze Aufbewahrungszeit (ohne die IP selbst)."""
        row = self.query("SELECT ip FROM events WHERE id=?", (event_id,))
        if not row:
            return None
        ip = row[0][0]
        n, first, last, days = self.query(
            "SELECT COUNT(*), MIN(ts), MAX(ts), COUNT(DISTINCT date(ts, 'unixepoch')) FROM events WHERE ip=?", (ip,))[0]
        top = lambda sql: self.query(sql + " ORDER BY n DESC LIMIT 8", (ip,))
        geo = self.query("SELECT cc, country, city, isp, asn, org, hosting, proxy, mobile FROM geo WHERE ip=?", (ip,))
        net = ".".join(ip.split(".")[:3]) + ".%"
        return ip, {
            "n": n, "first": first, "last": last, "days": days,
            "types": dict(top("SELECT type, COUNT(*) n FROM events WHERE ip=? GROUP BY type")),
            "ports": top("SELECT port, COUNT(*) n FROM events WHERE ip=? AND type='Port-Scan' GROUP BY port"),
            "users": top(f"SELECT {LOGIN_USER} u, COUNT(*) n FROM events WHERE ip=? AND {LOGINS} GROUP BY u"),
            "passwords": top(f"SELECT {LOGIN_PW} p, COUNT(*) n FROM events WHERE ip=? AND {PASSWORDS} GROUP BY p"),
            "commands": top(f"SELECT {COMMAND} c, COUNT(*) n FROM events WHERE ip=? AND {COMMANDS} GROUP BY c"),
            "paths": [(d.split(" → ")[0], c) for d, c in top(
                "SELECT detail, COUNT(*) n FROM events WHERE ip=? AND type IN ('Web-Probe','SQLi/RCE') "
                "GROUP BY substr(detail, 1, instr(detail, ' → '))")],
            "jails": top("SELECT jail, COUNT(*) n FROM events WHERE ip=? AND jail IS NOT NULL GROUP BY jail"),
            # Nachbarn im selben /24: viele Absender aus einem Netz deuten auf Scan-Farmen hin
            "subnetIps": self.query("SELECT COUNT(DISTINCT ip) FROM events WHERE ip LIKE ?", (net,))[0][0],
            "geo": dict(zip(("cc", "country", "city", "isp", "asn", "org", "hosting", "proxy", "mobile"), geo[0]))
            if geo else {},
        }
    def prune(self):
        with self.lock, self.db:
            self.db.execute("DELETE FROM events WHERE ts<?", (time.time() - RETENTION,))
            self.db.execute("DELETE FROM geo WHERE ip NOT IN (SELECT DISTINCT ip FROM events)")
            self.db.execute("DELETE FROM insights WHERE ts<?", (time.time() - RETENTION,))
