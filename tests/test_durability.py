import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from canary.ledger import connect, emit, latest, liveness, overdue, record
from canary.model import Facts


class Durability(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "state"
        self.db = connect(self.path)
        self.addCleanup(self.db.close)

    @patch("canary.ledger.time.time", return_value=600)
    def test_committed_before_send(self, clock):
        attempts = []

        def send(body):
            attempts.append(body)
            with closing(sqlite3.connect(self.path)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM expected").fetchone()[0], 1)
                pair, source, size = latest(db)
                self.assertEqual(size, len(body))
                self.assertIsNone(source)
                self.assertEqual(
                    pair.events(), [json.loads(line) for line in body.splitlines()]
                )

        emit(self.db, send)
        self.assertEqual(len(attempts), 1)
        self.assertEqual(latest(self.db)[1], 600)
        self.assertNotIn(b"deferred", self.path.read_bytes())

    @patch("canary.ledger.time.time", return_value=605)
    def test_ambiguous_send_not_replayed(self, clock):
        def fail(_):
            raise TimeoutError

        with self.assertRaises(TimeoutError):
            emit(self.db, fail)
        with closing(connect(self.path)) as other:
            self.assertIsNone(latest(other)[1])
            with self.assertRaises(sqlite3.IntegrityError):
                emit(other, lambda _: self.fail("duplicate send"))

    @patch("canary.ledger.time.time")
    def test_restart_sweeps_oldest_due_first(self, clock):
        keys = []
        for minute in range(10, 18):
            clock.return_value = minute * 60
            keys.append(emit(self.db, lambda _: None).positive)
        self.assertFalse(liveness(self.db, 1021, 150)["alive"])
        self.assertTrue(liveness(self.db, 1021, 150)["observer_stalled"])
        with closing(connect(self.path)) as restarted:
            self.assertEqual(overdue(restarted, 1021), keys[:5])
            first, _, size = latest(restarted, keys[0])
            record(restarted, first, size, Facts(), 730)
            self.assertEqual(overdue(restarted, 1021), keys[:5])
            for key in keys[:5]:
                pair, _, size = latest(restarted, key)
                record(restarted, pair, size, Facts(), 1021)
            self.assertEqual(overdue(restarted, 1021), [])
            self.assertTrue(liveness(restarted, 1021, 150)["alive"])
            self.assertFalse(liveness(restarted, 1200, 150)["alive"])

    def test_empty_ledger_is_not_a_heartbeat(self):
        with self.assertRaises(ValueError):
            liveness(self.db, 570, 150)
