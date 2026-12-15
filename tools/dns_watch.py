#!/usr/bin/env python3
"""Passive DNS watcher for the OilAlpha and GuardZoo hostnames.

Resolves each hostname through Google Public DNS (JSON API) and appends the
result to a CSV log, so the repository builds its own resolution history.
It never connects to the addresses it learns.

Usage:
    python3 tools/dns_watch.py
        tracked hostnames (detection/blocklists/domains.txt), log to dns_watch_log.csv
    python3 tools/dns_watch.py --hosts detection/blocklists/domains.txt \\
        --hosts hunting/candidates.txt --log monitoring/dns_watch_log.csv \\
        --summary monitoring/last_run.md
    python3 tools/dns_watch.py hosts.txt my_log.csv      (older positional form)

Statuses: RESOLVING, NULL_ROUTED (0.0.0.0), NO_RECORD (NOERROR, empty
answer), NXDOMAIN, ERROR.

Events:
    changed        status or answer differs from the last good result
    new_resolving  a hostname seen for the first time already resolves
    error          the query failed; never compared, never raises an alert
When run inside GitHub Actions the script writes changed=true or
changed=false to $GITHUB_OUTPUT, which the dns-watch workflow uses to open
an issue.

Cron example, every 6 hours:
    0 */6 * * * cd /path/to/repo && /usr/bin/python3 tools/dns_watch.py >> watch.out 2>&1
"""
import argparse
import csv
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_HOSTS = REPO / "detection" / "blocklists" / "domains.txt"
DEFAULT_LOG = Path("dns_watch_log.csv")
DOH = "https://dns.google/resolve?"
LOG_HEADER = ["utc_time", "hostname", "status", "answer", "ttl", "changed"]


def classify(j):
    """Map a dns.google JSON reply to (status, answer, ttl)."""
    rcode = j.get("Status")
    if rcode == 3:
        return "NXDOMAIN", "", ""
    if rcode is None:
        return "ERROR", "missing status", ""
    if rcode != 0:
        return "ERROR", f"rcode {rcode}", ""
    answers = [a for a in j.get("Answer", []) if a.get("type") == 1]
    if not answers:
        return "NO_RECORD", "", ""
    ips = sorted(a["data"] for a in answers)
    ttl = str(answers[0].get("TTL", ""))
    if ips == ["0.0.0.0"]:
        return "NULL_ROUTED", "0.0.0.0", ttl
    return "RESOLVING", ",".join(ips), ttl


def resolve(name):
    url = DOH + urllib.parse.urlencode({"name": name, "type": "A"})
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json",
                                               "User-Agent": "oilalpha-guardzoo-dns-watch/1.1"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return classify(json.load(r))


def read_hosts(paths):
    seen, hosts = set(), []
    for p in paths:
        for line in Path(p).read_text(encoding="utf-8").splitlines():
            h = line.strip().lower()
            if h and not h.startswith("#") and h not in seen:
                seen.add(h)
                hosts.append(h)
    return hosts


def previous(log):
    """Last non-error (status, answer) per hostname."""
    last = {}
    if log.exists():
        with open(log, encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                if row["status"] != "ERROR":
                    last[row["hostname"]] = (row["status"], row["answer"])
    return last


def run(hosts, log, pause=1.5, resolver=resolve, clock=None):
    """Resolve every host, append one row per host to the log, return events."""
    clock = clock or (lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    last = previous(log)
    log.parent.mkdir(parents=True, exist_ok=True)
    new_file = not log.exists()
    events = []
    with open(log, "a", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        if new_file:
            w.writerow(LOG_HEADER)
        for i, h in enumerate(hosts):
            try:
                status, answer, ttl = resolver(h)
            except Exception as e:  # network problems are logged, not fatal
                status, answer, ttl = "ERROR", type(e).__name__, ""
            changed = False
            if status == "ERROR":
                events.append((h, "error", last.get(h), (status, answer)))
            elif h in last and last[h] != (status, answer):
                changed = True
                events.append((h, "changed", last[h], (status, answer)))
            elif h not in last and status == "RESOLVING":
                changed = True
                events.append((h, "new_resolving", None, (status, answer)))
            w.writerow([clock(), h, status, answer, ttl, "yes" if changed else "no"])
            if pause and i < len(hosts) - 1:
                time.sleep(pause)
    return events


def summary_md(events, n_hosts, when):
    alerts = [e for e in events if e[1] in ("changed", "new_resolving")]
    errors = [e for e in events if e[1] == "error"]
    out = [f"# dns-watch run, {when}", "",
           f"Hostnames resolved: {n_hosts}. Changes: {len(alerts)}. Errors: {len(errors)}.", ""]
    if alerts:
        out += ["| hostname | event | before | after |", "|---|---|---|---|"]
        for h, kind, before, after in alerts:
            b = f"{before[0]} {before[1]}".strip() if before else "first seen"
            out.append(f"| `{h}` | {kind} | {b} | {after[0]} {after[1]}".rstrip() + " |")
        out += ["", "Verify before acting: see takedowns/README.md. A change is a lead, not proof."]
    if errors:
        out += ["", "Errors (not compared): " + ", ".join(f"`{h}`" for h, *_ in errors)]
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("positional", nargs="*", help="[hosts_file [log_file]] (older form)")
    ap.add_argument("--hosts", action="append", help="file with one hostname per line; repeatable")
    ap.add_argument("--log", help="CSV log to append to")
    ap.add_argument("--summary", help="write a Markdown summary of this run")
    ap.add_argument("--pause", type=float, default=1.5, help="seconds between queries (default 1.5)")
    a = ap.parse_args(argv)
    host_files = a.hosts or ([a.positional[0]] if a.positional else [DEFAULT_HOSTS])
    log = Path(a.log or (a.positional[1] if len(a.positional) > 1 else DEFAULT_LOG))
    hosts = read_hosts(host_files)
    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    events = run(hosts, log, pause=a.pause)
    alerts = [e for e in events if e[1] in ("changed", "new_resolving")]
    for h, kind, before, after in events:
        b = f"{before[0]} {before[1]}".strip() if before else "-"
        print(f"[{kind}] {h}: {b} -> {after[0]} {after[1]}".rstrip())
    print(f"{len(hosts)} hostnames, {len(alerts)} change(s), {sum(e[1] == 'error' for e in events)} error(s)")
    if a.summary:
        Path(a.summary).parent.mkdir(parents=True, exist_ok=True)
        Path(a.summary).write_text(summary_md(events, len(hosts), when), encoding="utf-8")
    gh = os.environ.get("GITHUB_OUTPUT")
    if gh:
        with open(gh, "a", encoding="utf-8") as f:
            f.write(f"changed={'true' if alerts else 'false'}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
