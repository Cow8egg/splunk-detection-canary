import random
import unittest
from dataclasses import replace

from canary.model import GRACE, VERSION, Pair, diagnose, manifest
from canary.replay import inject, report


class Detection(unittest.TestCase):
    def setUp(self):
        self.pair = Pair(123, "a" * 32, "b" * 32)
        self.good = inject(self.pair, "nominal", random.Random(1))

    def result(self, **changes):
        return diagnose(self.pair, replace(self.good, **changes), 300)["result"]

    def test_role_neutral_events(self):
        events = self.pair.events()
        self.assertEqual(len(events), 6)
        for event in events:
            self.assertEqual(set(event), {"time", "index", "sourcetype", "event"})
            self.assertEqual(set(event["event"]), {"parcel", "attempt", "status"})
        self.assertEqual(
            [e["event"]["status"] for e in events], ["deferred"] * 5 + ["accepted"]
        )
        self.assertEqual([e["event"]["attempt"] for e in events], [1, 1, 2, 2, 3, 3])

    def test_reviewed_rule_contract(self):
        # Independent review gate for changes to source, predicate, schedule and destination.
        self.assertEqual(
            VERSION, "131a2f469b7b46c08b51f2a7e667b6e85e9793fa2eaf747d3d430e74fdac096c"
        )

    def test_manifest(self):
        a, b = self.pair.positive, self.pair.control
        self.assertEqual(manifest([{"manifest": b + "," + a, "matched": "2"}]), (a, b))
        for rows in [
            [{"manifest": a, "matched": "2"}],
            [{"manifest": a + "," + a, "matched": 2}],
            [{"manifest": a, "matched": 1}, {"manifest": b, "matched": 1}],
            [{"manifest": "parcel", "matched": "1"}],
            [{"manifest": a, "matched": 1.1}],
        ]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                manifest(rows)

    def test_requires_positive(self):
        self.assertEqual(self.result(matches=(), received=[], action=False), "rule")

    def test_negative_control(self):
        self.assertEqual(
            self.result(matches=(self.pair.positive, self.pair.control)), "control_matched"
        )

    def test_eligible_window_excludes_upper_bound(self):
        self.assertEqual(self.result(window=(0, self.pair.sent)), "window")
        self.assertEqual(self.result(indexed=self.good.dispatched), "ingestion")

    def test_no_pass_before_deadline(self):
        self.assertEqual(
            diagnose(self.pair, self.good, self.pair.due + GRACE - 1)["result"], "pending"
        )

    def test_scope_and_ambiguity(self):
        verdict = diagnose(self.pair, self.good, 300)
        self.assertEqual(verdict["result"], "shadow_pass")
        self.assertEqual(verdict["production"], "unverified")
        self.assertFalse(verdict["scope"]["near_miss"]["delivery_expected"])
        self.assertEqual(self.result(skew=True), "unknown")
        self.assertEqual(self.result(gaps=["index"]), "unknown")
        faults = diagnose(self.pair, replace(self.good, source=None, version="old"), 300)
        self.assertEqual(faults["result"], "unknown")
        self.assertEqual(set(faults["findings"]), {"source", "configuration"})

    def test_action_and_delivery(self):
        self.assertEqual(self.result(received=[], action=False), "action_policy")
        self.assertEqual(self.result(received=[], action=None), "action_or_delivery")
        self.assertEqual(self.result(received=[], receiver_up=False), "delivery_or_receiver")
        self.assertEqual(self.result(received=[]), "delivery")
        self.assertEqual(self.result(received=[270, 271]), "duplicate")

    def test_canary_cannot_detect_production_only_outage(self):
        # A broken production forwarder and a clean production path yield identical shadow evidence.
        for production_forwarder in ("down", "up"):
            with self.subTest(production_forwarder=production_forwarder):
                self.assertEqual(
                    diagnose(self.pair, self.good, 300)["production"], "unverified"
                )

    def test_fault_grid(self):
        summary = report()
        self.assertEqual(summary["false_healthy"]["full_path"], 0)
        self.assertEqual(summary["stage_matrix"]["nominal"], {"shadow_pass": 25})
        self.assertEqual(summary["stage_matrix"]["loss_and_skip"], {"unknown": 25})
        self.assertEqual(summary["stage_matrix"]["collector_gap"], {"unknown": 25})
