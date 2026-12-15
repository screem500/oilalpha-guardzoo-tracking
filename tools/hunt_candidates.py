#!/usr/bin/env python3
"""Print candidate OilAlpha hostnames from the 2024 naming pattern.

Recorded Future's 2024 list pairs an organisation code with a fixed suffix:
    <code>version.ddns.net      (ksrversion, nrcversion, carversion, unsversion)
    <code>versionhid.sytes.net  (ksrversionhid, nrcversionhid, ...)

The organisation codes and patterns live in tools/data.py (HUNT_ORGS,
HUNT_PATTERNS); tools/build.py writes them to hunting/candidates.txt and the
first results to observations/candidates_2026-12-12.csv. Use this script to
try extra codes without editing the dataset:

    python3 tools/hunt_candidates.py                      # the dataset's candidates
    python3 tools/hunt_candidates.py --code mercy --code yrc > /tmp/extra.txt
    python3 tools/dns_watch.py --hosts /tmp/extra.txt --log /tmp/extra_log.csv

A candidate that resolves is a lead, not proof. Verify it as described in
takedowns/README.md before reporting it.
"""
import argparse
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import data as D  # noqa: E402

CODE_RE = re.compile(r"^[a-z0-9]{2,20}$")


def candidates(codes):
    for code in codes:
        for p in D.HUNT_PATTERNS:
            yield p.format(code=code)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Print OilAlpha naming-pattern candidates, one per line.")
    ap.add_argument("--code", action="append", default=[], help="extra organisation code (a-z, 0-9); repeatable")
    a = ap.parse_args(argv)
    bad = [c for c in a.code if not CODE_RE.match(c)]
    if bad:
        ap.error("codes must be 2-20 lowercase letters or digits: " + ", ".join(bad))
    codes = a.code or list(D.HUNT_ORGS)
    for h in candidates(codes):
        print(h)
    return 0


if __name__ == "__main__":
    sys.exit(main())
