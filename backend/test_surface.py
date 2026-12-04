import json
import os
import tempfile
import unittest

import alerts
import surface
from store import Store, load_ignored

BASE = {"ts": 1, "ports": ["22/tcp ssh", "443/tcp https"], "tls": {"grade": "A-", "cert_days": 40},
        "findings": [], "exposed": []}


class SurfaceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(os.path.join(self.tmp.name, "db"))
        self.sent = []
        self.load = alerts.load

    def tearDown(self):
        alerts.load = self.load
        self.tmp.cleanup()

    def check(self, data):
        alerts.load = lambda: {"email_to": "x@example.org", "smtp_host": "mx"}
        return surface.check(self.store, {"name": "oci"}, lambda s: json.dumps(data), now=data["ts"],
                             sender=lambda cfg, text, subject: self.sent.append(text))

    def test_first_run_reports_only_open_findings_then_diffs(self):
        self.assertEqual(self.check(BASE), [])
        self.assertEqual(self.sent, [])
        new = {**BASE, "ts": 2, "ports": BASE["ports"] + ["8080/tcp http"], "exposed": ["/cell/.git/HEAD"],
               "tls": {"grade": "B", "cert_days": 10}}
        found = self.check(new)
        self.assertIn("NEU Port: 8080/tcp http", found)
        self.assertIn("NEU Öffentlich erreichbar: /cell/.git/HEAD", found)
        self.assertIn("TLS-Note: A- → B", found)
        self.assertIn("Zertifikat läuft in 10 Tagen ab", found)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.check(new), [])  # gleicher Stand: nichts erneut melden

    def test_without_alert_channel_nothing_is_marked_seen(self):
        alerts.load = lambda: None
        data = {**BASE, "exposed": ["/cell/.git/HEAD"]}
        found = surface.check(self.store, {"name": "oci"}, lambda s: json.dumps(data), now=1)
        self.assertEqual(found, ["Erster Stand: /cell/.git/HEAD"])
        self.assertEqual(self.store.insights("surface"), [])

    def test_ignored_ips_are_not_stored(self):
        path = os.path.join(self.tmp.name, "ignore")
        with open(path, "w") as fh:
            fh.write("# Außenscan\n150.230.152.179  # oci-worker\n")
        self.assertEqual(load_ignored(path), {"150.230.152.179"})
        self.store.ignored = load_ignored(path)
        self.store.add_events([{"ts": 1, "ip": "150.230.152.179", "type": "Web-Probe"},
                               {"ts": 1, "ip": "198.51.100.7", "type": "Web-Probe"}])
        self.assertEqual([r[0] for r in self.store.query("SELECT ip FROM events")], ["198.51.100.7"])

    def test_alert_config_accepts_email(self):
        path = os.path.join(self.tmp.name, "alert.json")
        with open(path, "w") as fh:
            json.dump({"telegram_token": "", "chat_id": "", "email_to": "x@example.org", "smtp_host": "mx"}, fh)
        old, alerts.CONFIG = alerts.CONFIG, path
        try:
            self.assertEqual(alerts.load()["email_to"], "x@example.org")
        finally:
            alerts.CONFIG = old


if __name__ == "__main__":
    unittest.main()
