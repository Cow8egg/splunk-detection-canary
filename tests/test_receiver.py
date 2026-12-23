import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from canary.model import APP, RULE, job_key
from canary.receiver import serve


class Receiver(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "receipt"
        self.server = serve(self.path, "127.0.0.1", 0)
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)
        self.a = "a" * 32
        self.b = "b" * 32
        self.event = {
            "sid": "scheduler_opaque",
            "app": APP,
            "search_name": RULE,
            "owner": "discard_this",
            "results_link": "discard_this",
            "result": {"manifest": self.a + "," + self.b, "matched": "2"},
        }

    def call(self, path, body=None):
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=2)
        connection.request("POST" if body else "GET", path, json.dumps(body) if body else None)
        response = connection.getresponse()
        data = json.loads(response.read())
        connection.close()
        return response.status, data

    def test_duplicate_delivery_and_privacy(self):
        self.assertEqual(self.call("/health")[0], 200)
        for _ in range(2):
            self.assertEqual(self.call("/alert", self.event)[0], 200)
        for member in [self.a, self.b]:
            rows = self.call("/receipt/" + member)[1]["receipts"]
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0][0], job_key("scheduler_opaque"))
        self.assertNotIn(b"discard_this", self.path.read_bytes())
        self.assertNotIn(b"scheduler_opaque", self.path.read_bytes())

    def test_rejects_bad_receipts(self):
        for changes in [
            {"app": "other"},
            {"search_name": "unrelated"},
            {"sid": "made_up"},
            {"result": {"manifest": self.a, "matched": 2}},
            {"owner": "x" * 16400},
        ]:
            with self.subTest(field=next(iter(changes))):
                self.assertEqual(self.call("/alert", {**self.event, **changes})[0], 400)
        self.assertEqual(self.call("/receipt/" + self.a)[1]["receipts"], [])
        self.assertEqual(self.call("/receipt/all")[0], 404)
