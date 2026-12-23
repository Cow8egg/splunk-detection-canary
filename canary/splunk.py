"""Read-only Splunk observer and single-pass HEC sender for the isolated tenant."""

import base64
import hashlib
import http.client
import json
import re
import ssl
import time
from collections import Counter
from collections.abc import Callable
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

from .model import (
    ALERT,
    APP,
    GRACE,
    ID,
    POLICY,
    RULE,
    SKEW,
    SPL,
    Facts,
    Pair,
    job_key,
    manifest,
    revision,
)

type Row = dict[str, Any]
ERRORS = (
    OSError,
    KeyError,
    TypeError,
    ValueError,
    IndexError,
    AttributeError,
    OverflowError,
    http.client.HTTPException,
    RecursionError,
)


def request(
    conn: http.client.HTTPConnection,
    path: str,
    data: bytes | None = None,
    auth: str | None = None,
    mime: str = "application/json",
) -> Row:
    """Issue a bounded request without redirects, retries, proxies or error-body logging."""
    headers = {"Content-Type": mime}
    if auth:
        headers["Authorization"] = auth
    with closing(conn):
        conn.request("GET" if data is None else "POST", path, data, headers)
        response = conn.getresponse()
        if response.status != 200:
            raise OSError("endpoint rejected request")
        raw = response.read(2_000_001)
    if len(raw) > 2_000_000:
        raise ValueError("response too large")
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError("expected an object")
    return obj


def _warnings(payload: Row) -> bool:
    return any(
        m["type"].upper() in {"WARN", "WARNING", "FATAL", "ERROR"}
        for m in payload.get("messages", [])
    )


class Client:
    """Use a private endpoint profile, defaulting to the isolated container lab."""

    def __init__(self, directory: Path) -> None:
        """Load the isolated CA. Each role reads its credential only on demand."""
        self.directory = directory
        self.context = ssl.create_default_context(cafile=str(directory / "ca.crt"))

        profile = directory / "endpoints.json"
        self.urls = {
            "hec": "https://splunk:8088",
            "rest": "https://splunk:8089",
            "receiver": ALERT.removesuffix("/alert"),
        }
        if profile.exists():
            urls = json.loads(profile.read_bytes())
            if not isinstance(urls, dict) or set(urls) != set(self.urls):
                raise ValueError("invalid endpoint profile")
            for url in urls.values():
                if (
                    not re.fullmatch(r"https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?", url)
                    or urlsplit(url).port == 0
                ):
                    raise ValueError("HTTPS origins required")
            self.urls = urls
        self.policy = {**POLICY, "action.webhook.param.url": self.urls["receiver"] + "/alert"}
        self.expected = self.fingerprint(self.policy)

    def fingerprint(self, settings: Row) -> str:
        """Bind expectations to the effective rule and endpoint origins."""
        raw = revision(settings) + json.dumps(self.urls, sort_keys=True)
        return hashlib.sha256(raw.encode()).hexdigest()

    def _conn(self, name: str) -> http.client.HTTPSConnection:
        return http.client.HTTPSConnection(
            urlsplit(self.urls[name]).netloc, timeout=15, context=self.context
        )

    def send(self, body: bytes) -> None:
        """Accept only explicit HEC success. A lost response is ambiguous."""
        token = (self.directory / "hec").read_text().strip()
        answer = request(
            self._conn("hec"), "/services/collector/event", body, "Splunk " + token
        )
        if answer.get("code") != 0:
            raise ValueError("ingest not acknowledged")

    def get(self, path: str, query: str | None = None) -> Row:
        """Read an entity or execute a fixed, bounded observation search."""
        login = (self.directory / "login").read_bytes().strip()
        auth = "Basic " + base64.b64encode(login).decode()
        data = None
        if query is not None:
            data = urlencode(
                {
                    "search": "search " + query,
                    "exec_mode": "oneshot",
                    "output_mode": "json",
                    "count": 200,
                }
            ).encode()
        response = request(
            self._conn("rest"),
            path + "?output_mode=json",
            data,
            auth,
            "application/x-www-form-urlencoded",
        )
        if _warnings(response) or response.get("preview"):
            raise ValueError("incomplete observer search")
        return response

    def search(self, query: str) -> list[Row]:
        """Run an observation search with a cap that fails closed on truncation."""
        rows: list[Row] = self.get("/services/search/jobs", query)["results"]
        if len(rows) >= 200:
            raise ValueError("observer limit")
        return rows

    def sink(self, path: str) -> Row:
        """Contact the isolated receipt service through its internal network only."""
        if self.urls["receiver"].startswith("https://"):
            return request(self._conn("receiver"), path)
        return request(http.client.HTTPConnection("receipt", 8787, timeout=6), path)

    def config(self, facts: Facts) -> list[str]:
        """Fingerprint the effective saved search settings."""
        settings = self.get(f"/servicesNS/nobody/{APP}/saved/searches/{RULE}")["entry"][0][
            "content"
        ]
        facts.version = self.fingerprint(settings)
        return [
            key
            for key in self.policy
            if self.fingerprint({**self.policy, key: settings.get(key, "")}) != self.expected
        ]

    def index(self, pair: Pair, facts: Facts) -> None:
        """Demand all six expected records, checking content and multiplicity."""
        rows = self.search(
            f"index=dispatch_lab sourcetype=dispatch:json earliest={pair.sent - 60} latest={pair.sent + 61} "
            f'("{pair.positive}" OR "{pair.control}") | fields _raw _time _indextime | spath '
            "| eval event_epoch=floor(_time) | table parcel attempt status _indextime event_epoch"
        )
        expected = Counter(
            (e["event"]["parcel"], e["event"]["attempt"], e["event"]["status"], pair.sent)
            for e in pair.events()
        )
        actual = Counter(
            (r.get("parcel"), int(r.get("attempt", -1)), r.get("status"), int(r["event_epoch"]))
            for r in rows
        )
        facts.ingest_checked = True
        if actual - expected:
            facts.malformed_events = True
        if actual == expected:
            times = [int(r["_indextime"]) for r in rows]
            facts.indexed = max(times)
            if min(times) < pair.sent - SKEW or max(times) > time.time() + SKEW:
                facts.skew = True

    def execution(self, pair: Pair, facts: Facts) -> None:
        """Join scheduler history to the dispatched job and its original final results."""
        rows = self.search(
            f"index=_internal sourcetype=scheduler earliest={pair.due - 60} latest=now "
            f'savedsearch_name="{RULE}" app="{APP}" | where scheduled_time={pair.due} '
            "| table sid status dispatch_time alert_actions"
        )
        if len(rows) != 1:
            facts.gaps.append("scheduler_history")
            return
        row = rows[0]
        if row["status"] == "skipped":
            facts.job = "skipped"
            return
        if row["status"] != "success":
            facts.job = "failed"
            return
        sid = row["sid"]
        facts.sid = job_key(sid)
        facts.dispatched = int(float(row["dispatch_time"]))
        if facts.dispatched < pair.due - SKEW or facts.dispatched > time.time() + SKEW:
            facts.skew = True
        job = self.get("/services/search/jobs/" + sid)["entry"][0]["content"]
        if (
            job["dispatchState"] != "DONE"
            or job["isFinalized"]
            or job["isFailed"]
            or _warnings(job)
        ):
            facts.job = "partial"
            return
        if (
            not job["isSavedSearch"]
            or job["sid"] != sid
            or job["search"].strip().removeprefix("search ") != SPL
        ):
            facts.inconsistent = True
            return
        start = int(datetime.fromisoformat(job["earliestTime"]).timestamp())
        end = int(datetime.fromisoformat(job["latestTime"]).timestamp())
        facts.window = (start, end)
        if start <= pair.sent < end and (start, end) != (pair.due - 120, pair.due - 60):
            facts.inconsistent = True
        facts.scan_count = int(job["scanCount"])
        facts.search_ms = round(float(job["runDuration"]) * 1000)
        facts.job = "complete"
        results = self.get(f"/services/search/v2/jobs/{sid}/results")["results"]
        if len(results) != int(job["resultCount"]):
            facts.inconsistent = True
            return
        facts.matches = manifest(results)
        if "webhook" in row.get("alert_actions", "").split(","):
            facts.action = True
            facts.action_source = "scheduler"
        elif pair.positive in facts.matches:
            # Failed webhooks can leave alert_actions empty even after launch.
            # Only an invocation for this validated scheduler SID resolves the gap.
            launches = self.search(
                f"index=_internal earliest={pair.due - SKEW} latest={pair.due + GRACE + 1} "
                "source=*splunkd.log* component=sendmodalert action=webhook "
                f'"Invoking modular alert" sid="{sid}" | table sid action component'
            )
            if any(
                entry.get("sid") == sid
                and entry.get("action") == "webhook"
                and entry.get("component") == "sendmodalert"
                for entry in launches
            ):
                facts.action = True
                facts.action_source = "sendmodalert"

    def receipts(self, pair: Pair, facts: Facts) -> None:
        """Check health independently and correlate exact SID, manifest and delivery time."""
        before = int(time.time())
        try:
            now = int(self.sink("/health")["time"])
            facts.receiver_up = True
            if now < before - SKEW or now > time.time() + SKEW:
                facts.skew = True
        except ERRORS:
            facts.receiver_up = False
            return
        positives = self.sink("/receipt/" + pair.positive)["receipts"]
        controls = self.sink("/receipt/" + pair.control)["receipts"]
        if controls or len(positives) > 100:
            facts.inconsistent = True
        for sid, at, members in positives:
            if (
                sid != facts.sid
                or tuple(members.split(",")) != facts.matches
                or pair.positive not in members.split(",")
            ):
                facts.inconsistent = True
                continue
            if int(at) < (facts.dispatched or pair.sent) - SKEW or int(at) > time.time() + SKEW:
                facts.skew = True
            facts.received.append(int(at))


def observe(client: Client, pair: Pair, source: int | None) -> Facts:
    """Collect independent handoffs despite a failed collector or absent telemetry."""
    if (
        not ID.fullmatch(pair.positive)
        or not ID.fullmatch(pair.control)
        or pair.control == pair.positive
    ):
        raise ValueError("invalid correlation keys")
    facts = Facts(source=source)
    if source is not None and (source < pair.sent - SKEW or source > time.time() + SKEW):
        facts.skew = True
    checks: dict[str, Callable[[], object]] = {
        "saved_search": lambda: client.config(facts),
        "index": lambda: client.index(pair, facts),
    }
    if time.time() >= pair.due:
        checks["job"] = lambda: client.execution(pair, facts)
        checks["receiver"] = lambda: client.receipts(pair, facts)
    for name, check in checks.items():
        try:
            check()
        except ERRORS:
            facts.gaps.append(name)
    return facts
