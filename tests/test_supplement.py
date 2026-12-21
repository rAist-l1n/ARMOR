import json
import re
import time
import unittest
from unittest.mock import patch

from app import create_app
from armor.collector import DEMO
from armor.rules import assess
from armor.supplement import merge, parse


class SupplementTests(unittest.TestCase):
    def setUp(self):
        self.sample = dict(machine="LAB", timestamp=int(time.time()), issues={},
                           disk={"Volume": "FullyEncrypted", "Protection": "On"},
                           boot=True, audit=3)

    def test_wrong_host_age_and_types(self):
        for change in [dict(machine="other"), dict(timestamp=1), dict(timestamp=int(time.time())+500),
                       dict(audit=True), dict(boot=1), dict(disk={}), dict(issues={"boot": "bad"}),
                       dict(password={})]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                parse(json.dumps(dict(self.sample, **change)), "LAB")

    def test_preserve_false_and_zero(self):
        facts, used = merge(dict(boot=False, audit=0), self.sample)
        self.assertIs(facts["boot"], False)
        self.assertEqual(facts["audit"], 0)
        self.assertEqual(used, ["BitLocker"])

    def test_error_labels(self):
        for reason, label in [("denied", "Insufficient privileges"), ("unavailable", "Feature unavailable"),
                              ("unsupported", "Unsupported platform"), ("failed", "Collection error")]:
            row = next(r for r in assess({"issues": {"boot": reason}}) if r.title == "Secure Boot")
            self.assertEqual((row.status, row.evidence), ("Unknown", label))

    @patch("app.elevated", return_value=True)
    def test_refuse_elevated_server(self, _):
        with self.assertRaises(RuntimeError):
            create_app()

    @patch.dict("os.environ", {"COMPUTERNAME": "LAB"})
    @patch("app.elevated", return_value=False)
    @patch("app.collect", return_value=dict(DEMO, boot=None, audit=None))
    def test_coverage_and_provenance(self, collector, _):
        client = create_app().test_client()
        token = re.search('name="token" value="(.*?)"', client.get("/").text)[1]

        def run(raw):
            return client.post("/scan", data={"token": token, "supplement": raw}, follow_redirects=True)

        self.assertEqual(run("invalid").status_code, 400)
        collector.assert_not_called()
        self.assertIn("75%", run("").text)
        self.assertIn("100%", run(json.dumps(self.sample)).text)
        report = client.get("/report").text
        self.assertIn("16 of 16", report)
        self.assertIn("User-supplied evidence", report)
        self.assertNotIn("textarea name=", report)
        self.assertIn("75%", run("").text)

    def test_complete_workstation_assessment(self):
        # Synthetic reproduction of a standard scan followed by a supplement.
        from collections import Counter
        facts = dict(DEMO, boot=None, disk=None, audit=None,
                     defender={"AntivirusEnabled": True, "RealTimeProtectionEnabled": True},
                     smb={"EnableSMB1Protocol": False, "RequireSecuritySignature": True},
                     issues=dict(boot="denied", disk="denied", audit="denied"))
        self.assertEqual(sum(r.status != "Unknown" for r in assess(facts)), 12)
        combined, sources = merge(facts, parse(json.dumps(self.sample), "LAB"))
        rows = assess(combined)
        self.assertEqual(set(sources), {"BitLocker", "Secure Boot", "Audit Logon"})
        self.assertEqual(Counter(r.status for r in rows), {"Pass": 13, "Review": 1, "Medium": 2})
        self.assertEqual(next(r.evidence for r in rows if r.title == "Audit Logon"), "Success and failure")
        self.assertIsNone(facts["audit"])
