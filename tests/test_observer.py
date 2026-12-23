import http.client
import json
import tempfile
import threading
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs

from canary.model import POLICY, SPL, Pair, diagnose, job_key
from canary.splunk import Client, observe


class Observer(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        (self.directory / "login").write_text("service:local")
        (self.directory / "hec").write_text("local")
        self.sid = "scheduler_dispatch_sample"
        self.pair = Pair(123, "a" * 32, "b" * 32)
        self.events = [
            {**entry["event"], "_indextime": "127", "event_epoch": "123"}
            for entry in self.pair.events()
        ]
        self.job = dict(
            dispatchState="DONE",
            isFinalized=False,
            isFailed=False,
            isSavedSearch=True,
            sid=self.sid,
            search=SPL,
            earliestTime="1970-01-01T00:02:00+00:00",
            latestTime="1970-01-01T00:03:00+00:00",
            scanCount=6,
            runDuration=0.25,
            resultCount=1,
        )
        self.policy = POLICY.copy()
        self.scheduler = [
            dict(sid=self.sid, status="success", dispatch_time="241", alert_actions="webhook")
        ]
        self.team = "c" * 32
        self.members = self.pair.positive + "," + self.team
        self.results = [{"manifest": self.members, "matched": "2"}]
        self.receipts = [[job_key(self.sid), 246, self.members]]
        self.sent = []
        self.queries = []
        self.launches = []
        self.code = 0
        self.warn = False
        fixture = self

        class Provider(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, payload):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(payload).encode())

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                if self.path == "/services/collector/event":
                    fixture.sent.append(body)
                    self.reply({"code": fixture.code})
                    return
                query = parse_qs(body.decode())["search"][0]
                fixture.queries.append(query)
                if "component=sendmodalert" in query:
                    self.reply({"results": fixture.launches})
                elif query.startswith("search index=_internal"):
                    self.reply({"results": fixture.scheduler})
                else:
                    self.reply(
                        {
                            "results": fixture.events,
                            "messages": [{"type": "WARN"}] if fixture.warn else [],
                        }
                    )

            def do_GET(self):
                if self.path.startswith("/servicesNS/"):
                    self.reply({"entry": [{"content": fixture.policy}]})
                elif self.path.startswith("/services/search/jobs/"):
                    self.reply({"entry": [{"content": fixture.job}]})
                elif self.path.startswith("/services/search/v2/jobs/"):
                    self.reply({"results": fixture.results})
                elif self.path == "/health":
                    self.reply({"time": 300})
                elif self.path == "/receipt/" + fixture.pair.positive:
                    self.reply({"receipts": fixture.receipts})
                elif self.path == "/receipt/" + fixture.pair.control:
                    self.reply({"receipts": []})
                else:
                    self.send_error(404)

        self.server = HTTPServer(("127.0.0.1", 0), Provider)
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)
        profile = {
            "hec": "https://events.test:8088",
            "rest": "https://query.test:8089",
            "receiver": "https://receipt.test",
        }
        self.profile = self.directory / "endpoints.json"
        self.profile.write_text(json.dumps(profile))
        self.policy["action.webhook.param.url"] = profile["receiver"] + "/alert"
        with patch("ssl.create_default_context"):
            self.client = Client(self.directory)
        self.pair = replace(self.pair, version=self.client.expected)
        self.client._conn = lambda _: http.client.HTTPConnection(
            *self.server.server_address, timeout=2
        )

    def verify(self):
        with patch("canary.splunk.time.time", return_value=300):
            facts = observe(self.client, self.pair, 124)
        return diagnose(self.pair, facts, 300)["result"]

    def test_ordinary_match_shares_manifest(self):
        self.assertEqual(self.verify(), "shadow_pass")

    def test_scalar_extraction_contract(self):
        self.verify()
        for query in (SPL, self.queries[0]):
            self.assertIn("| fields _raw _time _indextime | spath", query)
        self.events[0]["attempt"] = ["1", "1"]
        self.assertEqual(self.verify(), "unknown")

    def test_empty_scheduler_field_can_follow_a_failed_webhook(self):
        self.scheduler[0]["alert_actions"] = ""
        self.receipts = []
        self.assertEqual(self.verify(), "action_or_delivery")
        record = {"sid": self.sid, "component": "sendmodalert", "action": "webhook"}
        for change in ({"sid": "scheduler_other"}, {"action": "mail"}, {"component": "other"}):
            self.launches = [{**record, **change}]
            self.assertEqual(self.verify(), "action_or_delivery")
        self.launches = [record]
        self.assertEqual(self.verify(), "delivery")
        self.assertIn(f'sid="{self.sid}"', self.queries[-1])
        self.assertIn('"Invoking modular alert"', self.queries[-1])

    def test_another_sid_cannot_confirm(self):
        self.receipts[0][0] = job_key("scheduler_other")
        self.assertNotEqual(self.verify(), "shadow_pass")

    def test_first_row_cannot_confirm_entire_job(self):
        self.receipts[0][2] = self.pair.positive
        self.assertNotEqual(self.verify(), "shadow_pass")
        self.job["resultCount"] = 2
        self.assertNotEqual(self.verify(), "shadow_pass")

    def test_rejects_partial_or_changed_job(self):
        self.job["isFinalized"] = True
        self.assertNotEqual(self.verify(), "shadow_pass")
        self.job["isFinalized"] = False
        self.job["search"] += ' | where parcel!="ordinary"'
        self.assertNotEqual(self.verify(), "shadow_pass")

    def test_drift(self):
        self.policy["alert.suppress"] = True
        self.assertEqual(self.verify(), "configuration")

    def test_warned_search_not_empty(self):
        self.warn = True
        self.assertEqual(self.verify(), "unknown")

    def test_missing_and_duplicate_events(self):
        removed = self.events.pop()
        self.assertNotEqual(self.verify(), "shadow_pass")
        self.events.extend([removed, removed])
        self.assertNotEqual(self.verify(), "shadow_pass")

    def test_no_blind_retries(self):
        self.code = 5
        with self.assertRaises(ValueError):
            self.client.send(b"body")
        self.assertEqual(self.sent, [b"body"])

    def test_private_profile_rejects_unsafe_urls(self):
        for url in (
            "http://example.test",
            "https://secret@example.test",
            "https://example.test/?x=1",
        ):
            self.profile.write_text(json.dumps({**self.client.urls, "hec": url}))
            with patch("ssl.create_default_context"), self.assertRaises(ValueError):
                Client(self.directory)
