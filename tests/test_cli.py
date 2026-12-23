import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from canary.__main__ import main
from canary.ledger import connect, emit, overdue
from canary.model import Facts


class CommandLine(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "two roles"
        self.common = ["--db", str(self.path)]

    def invoke(self, *args):
        with patch("sys.argv", ["canary", *args]), redirect_stdout(io.StringIO()) as output:
            result = main()
        return result, [json.loads(row) for row in output.getvalue().splitlines()]

    def test_watch_does_not_create_state(self):
        with self.assertRaises(sqlite3.OperationalError):
            self.invoke("watch", *self.common)
        self.assertFalse(self.path.exists())

    def test_sweep_ignores_newest_immature_pair(self):
        with closing(connect(self.path)) as db:
            with patch("time.time", return_value=605):
                first = emit(db, lambda _: None)
            with patch("time.time", return_value=840):
                emit(db, lambda _: None)
            with (
                patch("time.time", return_value=841),
                patch("canary.__main__.Client"),
                patch("canary.__main__.observe", return_value=Facts(gaps=["index"])),
            ):
                code, rows = self.invoke(
                    "sweep", *self.common, "--secrets", str(self.path.parent)
                )
                self.assertEqual(code, 1)
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["expected"]["positive"], first.positive)
                self.assertEqual(rows[0]["result"], "unknown")
                self.assertEqual(overdue(db, 841), [])
                self.assertEqual(self.invoke("watch", *self.common)[0], 0)

    def test_continuous_emitter_follows_wall_clock(self):
        with (
            patch("time.time", return_value=635),
            patch("canary.__main__.Client") as client,
            patch("time.sleep", side_effect=KeyboardInterrupt) as sleep,
        ):
            client.return_value.expected = "v1"
            with self.assertRaises(KeyboardInterrupt):
                self.invoke(
                    "emit", *self.common, "--secrets", str(self.path.parent), "--continuous"
                )
            sleep.assert_called_once_with(25)
            client.return_value.send.assert_called_once()
