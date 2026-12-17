"""Check valid-time corrections independently of the optimizer."""
import json
import unittest
from unittest.mock import patch

from app.storage import Journal, Projection, encode, unpack


class Timeline(unittest.TestCase):
    def setUp(self):
        initial = dict(teams=[dict(team_id="t", token="t")], feed_token="f",
                       scanner_token="s", ops_token="o",
                       deployments=[dict(deployment_id="d", team_id="t",
                                         windows=list(range(7)), criticality=2)])
        self.store = Journal(":memory:")
        self.addCleanup(self.store.db.close)
        self.store.replace(Projection(initial), [encode(initial)])
        self.fleet = self.store.state.fleet
        self.first = dict(package="lib", version="1.0.0")
        self.fixed = dict(package="lib", version="2.0.0")
        for pkg in (self.first, self.fixed):
            self.send("feed", "/releases", 0, **pkg)
        self.ranges = [dict(introduced=None, fixed="2.0.0")]
        self.send("feed", "/advisories", 1, advisory_id="a", package="lib",
                  severity=40, likelihood=1, ranges=self.ranges)

    def send(self, role, path, day, key=None, **body):
        parts = path.split("/")
        status, payload = self.store.write((role, None), key or str(self.fleet.seq),
                                           path, parts[-1], parts[2] if len(parts) == 4 else None,
                                           dict(body, day=day))
        self.assertIn(status, (200, 201))
        return json.loads(payload if isinstance(payload, bytes) else payload.wire())

    def scan(self, day, package, key=None):
        return self.send("scanner", "/deployments/d/scans", day, key,
                         packages=[package])["deployment"]

    def read(self, day, known):
        cut = self.fleet.history.boundary(known)
        return self.fleet.exposures(None, None, 10, ("", ""), None, day, cut)["exposures"]

    def test_retroactive_gap_and_same_day_reopening(self):
        self.scan(3, self.first)
        self.scan(7, self.first)
        self.send("feed", "/advisories/a/amendments", 8, severity=99)
        self.send("feed", "/advisories/a/exploited", 12, since=4)
        reply = self.scan(6, self.fixed, key="late")
        self.assertEqual(reply["last_scan_day"], 7)
        self.assertEqual(reply["packages"][0]["version"], "1.0.0")
        self.send("ops", "/deployments/d/changes", 13, criticality=4)
        self.scan(6, self.first)
        self.assertEqual(self.read(6, 12), [])
        self.assertEqual(self.read(7, 12)[0]["opened_day"], 7)
        self.assertEqual(self.read(7, 13)[0]["opened_day"], 6)
        self.assertEqual(self.read(7, 11)[0]["fix_by"], 93)
        self.assertFalse(self.read(7, 11)[0]["exploited"])
        self.assertTrue(self.read(7, 12)[0]["exploited"])
        self.assertEqual(self.read(8, 13)[0]["fix_by"], 13)
        self.scan(14, self.fixed)
        projection, records = unpack(self.store.state.export())
        self.store.replace(projection, records)
        self.assertEqual(self.scan(6, self.fixed, key="late"), reply)
        self.assertEqual(self.store.load().keys[("scanner", None), "late"][2].wire(),
                         encode(dict(deployment=reply)))

    def test_revision_breaks_continuity_during_replay(self):
        self.scan(2, self.first)
        self.send("feed", "/advisories/a/amendments", 5,
                  ranges=[dict(introduced="2.0.0", fixed=None)])
        self.send("feed", "/advisories/a/amendments", 5, ranges=self.ranges)
        self.send("ops", "/acceptances", 6, deployment_id="d", advisory_id="a", until=9)
        self.send("ops", "/acceptances", 6, deployment_id="d", advisory_id="a", until=7)
        self.scan(3, self.first)
        self.assertEqual(self.read(6, 6)[0]["opened_day"], 5)
        self.assertEqual(self.fleet.summary()["risk"], 0)
        # Isolate the rule 4 guard. The optimizer can upgrade proactively.
        with patch("app.domain.planner.plan", return_value=[]):
            self.assertEqual(self.send("ops", "/plans", 9, slots=1)["plan"]["upgrades"], [])
            self.assertEqual(len(self.send("ops", "/plans", 10, slots=1)["plan"]["upgrades"]), 1)
        self.assertFalse(self.fleet._outcomes(11)[0]["confirmed"])
        self.scan(10, self.fixed)
        self.assertTrue(self.fleet._outcomes(11)[0]["confirmed"])
        restored, _ = unpack(self.store.state.export())
        self.assertEqual(restored.fleet.summary(9), self.fleet.summary(9))
        self.assertEqual(restored.fleet._outcomes(11), self.fleet._outcomes(11))
