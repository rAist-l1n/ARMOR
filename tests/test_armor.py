import os
import re
import unittest
from unittest.mock import patch
from app import create_app
from armor.collector import DEMO, collect
from armor.rules import assess


class PolicyTests(unittest.TestCase):
    def test_missing(self):
        self.assertEqual([r.status for r in assess({})], ["Unknown"] * 16)

    def test_partial_and_types(self):
        rows = assess({"guest": 0, "boot": False, "firewall": {"Public": "False"}})
        self.assertEqual([r.status for r in rows], ["High", "Medium"] + ["Unknown"] * 14)

    def test_password_boundary(self):
        for length, expected in [(13, "Medium"), (14, "Pass"), (15, "Pass"), ("14", "Unknown")]:
            rows = assess({"password": {"Minimum length": length}})
            self.assertEqual(next(r.status for r in rows if "length" in r.title), expected)

    def test_priority(self):
        self.assertEqual([r.status for r in assess(DEMO)],
                         ["High"] + ["Medium"]*3 + ["Review"] + ["Unknown"]*2 + ["Pass"]*9)

    def test_unrecognized_values(self):
        facts = dict(audit=4, rdp=False, disk={"Volume": "Unknown"}, firewall={"Domain": "NotConfigured"})
        self.assertTrue(all(r.status == "Unknown" for r in assess(facts)))

    @unittest.skipUnless(os.name == "nt", "Requires Windows PowerShell")
    def test_windows_adapter(self):
        facts = collect()
        self.assertEqual(set(facts), set(DEMO))
        self.assertIsInstance(facts["rdp"], int)
        self.assertIsInstance(facts["password"]["History"], int)


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("app.elevated", return_value=False))
        self.client = create_app().test_client()
        self.token = re.search('name="token" value="(.*?)"', self.client.get("/").text)[1]

    def scan(self):
        return self.client.post("/scan", data={"token": self.token})

    def test_access(self):
        self.assertEqual(self.client.get("/report").status_code, 404)
        self.assertEqual(self.client.post("/scan").status_code, 403)
        self.assertEqual(self.client.get("/", headers={"Host": "invalid.example"}).status_code, 400)

    @patch("app.collect", return_value={"admins": {"Members": ["<script>bad()</script>"]}})
    def test_snapshot(self, adapter):
        self.assertEqual(self.scan().status_code, 303)
        report = self.client.get("/report")
        self.assertIn("attachment", report.headers["Content-Disposition"])
        self.assertIn("&lt;script&gt;", report.text)
        self.assertNotIn("<script", report.text)
        self.assertNotIn(self.token, report.text)
        adapter.assert_called_once()

    @patch("app.collect", side_effect=[DEMO, RuntimeError("failed")])
    def test_failed_rescan_discards_snapshot(self, adapter):
        self.scan()
        self.assertEqual(self.scan().status_code, 503)
        self.assertEqual(self.client.get("/report").status_code, 404)

    @patch("app.collect")
    def test_demo_isolated(self, adapter):
        self.client = create_app(True).test_client()
        self.token = re.search('name="token" value="(.*?)"', self.client.get("/").text)[1]
        self.scan()
        self.assertIn("SYNTHETIC DATA", self.client.get("/report").text)
        adapter.assert_not_called()
