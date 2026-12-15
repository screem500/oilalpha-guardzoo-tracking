"""Offline tests for tools/dns_watch.py (no network)."""
import csv
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import dns_watch as W  # noqa: E402


class Classify(unittest.TestCase):
    def test_statuses(self):
        self.assertEqual(W.classify({"Status": 3}), ("NXDOMAIN", "", ""))
        self.assertEqual(W.classify({"Status": 0}), ("NO_RECORD", "", ""))
        self.assertEqual(W.classify({"Status": 2}), ("ERROR", "rcode 2", ""))
        self.assertEqual(W.classify({}), ("ERROR", "missing status", ""))
        null = {"Status": 0, "Answer": [{"type": 1, "data": "0.0.0.0", "TTL": 360}]}
        self.assertEqual(W.classify(null), ("NULL_ROUTED", "0.0.0.0", "360"))
        live = {"Status": 0, "Answer": [{"type": 5, "data": "x."}, {"type": 1, "data": "203.0.113.9", "TTL": 60},
                                        {"type": 1, "data": "198.51.100.7", "TTL": 60}]}
        self.assertEqual(W.classify(live), ("RESOLVING", "198.51.100.7,203.0.113.9", "60"))


class Run(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.log = self.tmp / "log.csv"
        self.clock = lambda: "2026-12-12T00:00:00+00:00"

    def resolver(self, table):
        def r(h):
            v = table[h]
            if isinstance(v, Exception):
                raise v
            return v
        return r

    def test_changes_and_errors(self):
        first = {"a.ddns.net": ("NULL_ROUTED", "0.0.0.0", "360"), "b.ddns.net": ("NO_RECORD", "", ""),
                 "c.ddns.net": ("RESOLVING", "203.0.113.9", "60")}
        ev = W.run(list(first), self.log, pause=0, resolver=self.resolver(first), clock=self.clock)
        self.assertEqual([(h, k) for h, k, *_ in ev], [("c.ddns.net", "new_resolving")])
        second = {"a.ddns.net": ("RESOLVING", "198.51.100.7", "60"), "b.ddns.net": OSError("timeout"),
                  "c.ddns.net": ("RESOLVING", "203.0.113.9", "60")}
        ev = W.run(list(second), self.log, pause=0, resolver=self.resolver(second), clock=self.clock)
        self.assertEqual([(h, k) for h, k, *_ in ev], [("a.ddns.net", "changed"), ("b.ddns.net", "error")])
        # an error is never the baseline: b compares with its last good result
        third = {"b.ddns.net": ("NO_RECORD", "", "")}
        ev = W.run(list(third), self.log, pause=0, resolver=self.resolver(third), clock=self.clock)
        self.assertEqual(ev, [])
        with open(self.log, encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 7)
        self.assertEqual([r["changed"] for r in rows], ["no", "no", "yes", "yes", "no", "no", "no"])

    def test_summary_and_hosts(self):
        f = self.tmp / "hosts.txt"
        f.write_text("# comment\nA.ddns.net\n\na.ddns.net\nb.sytes.net\n", encoding="utf-8")
        self.assertEqual(W.read_hosts([f]), ["a.ddns.net", "b.sytes.net"])
        md = W.summary_md([("a.ddns.net", "changed", ("NULL_ROUTED", "0.0.0.0"), ("RESOLVING", "198.51.100.7"))],
                          2, "2026-12-12 00:00 UTC")
        self.assertIn("| `a.ddns.net` | changed | NULL_ROUTED 0.0.0.0 | RESOLVING 198.51.100.7 |", md)
        self.assertIn("Changes: 1. Errors: 0.", md)


if __name__ == "__main__":
    unittest.main()
