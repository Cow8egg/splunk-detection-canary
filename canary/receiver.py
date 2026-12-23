"""Private-network receiver. Never persist webhook bodies, links, owners or headers."""

import json
import sqlite3
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from .model import APP, ID, RULE, job_key, manifest


def serve(path: Path, bind: str, port: int) -> HTTPServer:
    """Open the receipt ledger and bind a bounded, single-request-at-a-time listener."""
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS receipt (
                id INTEGER PRIMARY KEY, sid TEXT, at INTEGER, members TEXT
            );
            CREATE TABLE IF NOT EXISTS member (parcel TEXT, receipt_id INTEGER);
            CREATE INDEX IF NOT EXISTS lookup ON member(parcel);
        """)

    class Handler(BaseHTTPRequestHandler):
        timeout = 5

        def log_message(self, format: str, *args: Any) -> None:
            # Even an invalid request line can contain sensitive data.
            return

        def reply(self, code: int, data: object) -> None:
            body = json.dumps(data).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            if self.path != "/alert":
                self.reply(404, {})
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 16384 or self.headers.get("Transfer-Encoding"):
                    raise ValueError
                row = json.loads(self.rfile.read(size))
                sid = job_key(row["sid"])
                if row["app"] != APP or row.get("search_name") not in {None, RULE}:
                    raise ValueError
                ids = manifest([row["result"]])
                with closing(sqlite3.connect(path)) as db, db:
                    rid = db.execute(
                        "INSERT INTO receipt(sid,at,members) VALUES(?,?,?)",
                        (sid, int(time.time()), ",".join(ids)),
                    ).lastrowid
                    db.executemany(
                        "INSERT INTO member VALUES(?,?)", [(key, rid) for key in ids]
                    )
            except (
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
                OverflowError,
                RecursionError,
            ):
                self.reply(400, {})
                return
            except sqlite3.Error:
                self.reply(503, {})
                return
            self.reply(200, {"accepted": True})

        def do_GET(self) -> None:
            try:
                with closing(sqlite3.connect(path)) as db:
                    if self.path == "/health":
                        db.execute("BEGIN IMMEDIATE")
                        db.execute("SELECT id FROM receipt LIMIT 1")
                        self.reply(200, {"time": int(time.time())})
                        return
                    key = self.path.removeprefix("/receipt/")
                    if key == self.path or not ID.fullmatch(key):
                        self.reply(404, {})
                        return
                    rows = db.execute(
                        """SELECT sid, at, members FROM member JOIN receipt ON receipt.id=member.receipt_id
                           WHERE parcel=? ORDER BY receipt.id LIMIT 101""",
                        (key,),
                    ).fetchall()
                    self.reply(200, {"receipts": rows})
            except sqlite3.Error:
                self.reply(503, {})

    return HTTPServer((bind, port), Handler)
