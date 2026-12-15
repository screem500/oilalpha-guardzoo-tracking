#!/usr/bin/env python3
"""Look for recent OilAlpha samples on VirusTotal by pivoting on known C2 hostnames.

For every hostname the script asks VirusTotal for three lists: the files that
contacted it (communicating_files), the files that contain it (referrer_files)
and its DNS history (resolutions). Every IP address that a hostname resolved to
on or after --since is then checked the same way, which also lists the other
hostnames seen on that address.

Nothing is downloaded and nothing contacts the actor's servers: the script only
reads VirusTotal metadata with your API key.

This is the tool behind the 2024-2026 findings of this repository; run it
with your own key to reproduce them or to look further.

Usage:
    export VT_API_KEY=...        # Windows PowerShell:  $env:VT_API_KEY="..."
    python3 tools/vt_hunt.py     # the 18 OilAlpha hostnames of 2024

    python3 tools/vt_hunt.py --since 2026-01-01
    python3 tools/vt_hunt.py --domains-file iocs/oilalpha/domains_c2_2026.txt
    python3 tools/vt_hunt.py --domains cqjtzqjtsrtjcqbv.dynns.com --ips 167.71.7.125
    python3 tools/vt_hunt.py --files <sha256> [<sha256> ...] --out vt_files

With --files the script skips the hostname hunt and, for each file, saves the
sandbox behaviour summary (DNS lookups, IP traffic with ports, files written)
and the contacted domains, IPs and URLs, the files bundled inside the APK, the
dropped files, the archives and APKs that contain the file (compressed_parents),
the files that ran it (execution_parents) and the in-the-wild download URLs,
where your key allows them. A DEX hash also works: its compressed_parents are
the APKs that carry the same DEX.
Results go to <out>/files/<sha256>.json and <out>/files_summary.txt.

If VT_API_KEY is not set the script asks for the key without showing it.
A free key allows 4 requests a minute and 500 a day. The default pause of
15.5 seconds stays under that; a default run sends about 60 to 90 requests.
Answers are kept in <out>/cache, so running it again only fetches what is new.

Output in <out>/ (default vt_hunt_results/):
    summary.txt         read this first
    files.csv           every file found, the most likely candidates first
    resolutions.csv     DNS history of the hostnames and of the checked IPs
    new_hostnames.csv   hostnames seen on the checked IPs that are not in the list
"""
import argparse
import csv
import datetime as dt
import getpass
import hashlib
import ipaddress
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

API = "https://www.virustotal.com/api/v3"

# OilAlpha hostnames from Recorded Future's July 2024 report. FalconFeeds reported
# that this set was moved to a new server between December 2025 and February 2026.
DEFAULT_DOMAINS = [
    "ksrversion.ddns.net", "ksrversionhid.sytes.net",
    "ho1hm2.ddns.net", "ho2hm1.ddns.net",
    "nrcversion.ddns.net", "nrcversionhid.sytes.net",
    "carversion.ddns.net", "carversionhid.sytes.net",
    "unsversion.ddns.net", "unsversionhid.sytes.net",
    "midrmversion.ddns.net", "coldrmversion.ddns.net", "hotrmversion.ddns.net",
    "reportss.serveftp.com", "sh1177.ddns.net",
    "ufufw.dynns.com", "golom.dynns.com", "euseus.dynns.com",
]

# Words from the May 2026 KSrelief lure ("Inquiry", app label MINCOINAC) ...
KSR_TERMS = ["استعلام", "إستعلام", "ksr", "mincoinac", "ksrelief", "سلمان"]
# ... and from earlier OilAlpha aid lures, which count only for new files.
AID_TERMS = ["مساعدات", "اغاثة", "إغاثة", "الاغاثه", "نقديه", "نقدية"]
# The May 2026 lure was a ZIP of about 13 MB; the largest 2026 build was 12.48 MB.
SIZE_MIN, SIZE_MAX = 11_000_000, 15_500_000

DDNS_ZONES = ("ddns.net", "sytes.net", "dynns.com", "serveftp.com", "zapto.org",
              "hopto.org", "servegame.com", "mypsx.net", "ddns.me", "access.ly",
              "no-ip.org", "no-ip.biz", "no-ip.info", "myftp.org", "redirectme.net",
              "servebeer.com", "serveblog.net", "servehttp.com", "duckdns.org")

FILE_FIELDS = ["priority", "sha256", "first_seen_utc", "last_seen_utc", "size_mb", "type",
               "names", "package", "package_match", "detections", "threat_label", "name_match",
               "size_match", "recent", "in_dataset", "found_via"]

# Package names reported for the 2026 KSrelief builds (second-hand, still to be confirmed).
DEFAULT_PACKAGES = ["com.eevx.smhhcsmu.api"]


class VTError(Exception):
    pass


def utc(ts):
    if not ts:
        return ""
    return dt.datetime.fromtimestamp(int(ts), dt.timezone.utc).strftime("%Y-%m-%d %H:%M")


def parse_day(text):
    try:
        day = dt.datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        raise argparse.ArgumentTypeError("use YYYY-MM-DD, for example 2025-12-01")
    return int(day.timestamp())


class Client:
    """Small VirusTotal v3 client with pacing, retries and an on-disk cache."""

    def __init__(self, key, delay, cache_dir, retries=5, sleep=time.sleep):
        self.key = key
        self.delay = delay
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.retries = retries
        self.sleep = sleep
        self.sent = 0
        self.cached = 0
        self._last = None

    def _fetch(self, url):
        req = urllib.request.Request(url, headers={
            "x-apikey": self.key, "accept": "application/json",
            "User-Agent": "oilalpha-vt-hunt/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def _pace(self):
        if self._last is not None:
            wait = self.delay - (time.monotonic() - self._last)
            if wait > 0:
                self.sleep(wait)
        self._last = time.monotonic()

    def get(self, url):
        path = self.cache_dir / (hashlib.sha1(url.encode("utf-8")).hexdigest() + ".json")
        if path.exists():
            self.cached += 1
            return json.loads(path.read_text(encoding="utf-8"))
        for attempt in range(self.retries + 1):
            self._pace()
            self.sent += 1
            try:
                status, body = self._fetch(url)
            except (urllib.error.URLError, socket.timeout, ConnectionError) as e:
                reason = str(getattr(e, "reason", e))
                if "CERTIFICATE_VERIFY_FAILED" in reason:
                    raise VTError("TLS certificate check failed. On macOS run "
                                  "'Install Certificates.command' from your Python folder.")
                if attempt == self.retries:
                    raise VTError("network error: %s" % reason)
                self.sleep(20)
                continue
            if status == 200:
                data = json.loads(body.decode("utf-8"))
                path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
                return data
            if status == 404:
                data = {"_status": "not_found"}
                path.write_text(json.dumps(data), encoding="utf-8")
                return data
            if status == 401:
                raise VTError("VirusTotal rejected the API key (401). Check VT_API_KEY.")
            if status == 403:
                data = {"_status": "forbidden"}
                path.write_text(json.dumps(data), encoding="utf-8")
                return data
            if status == 429:
                if attempt == self.retries:
                    raise VTError("VirusTotal quota exceeded (429). The daily limit may be used "
                                  "up; run again later. Answers fetched so far are cached.")
                self.sleep(65 * (attempt + 1))
                continue
            if attempt == self.retries:
                raise VTError("VirusTotal answered HTTP %s for %s" % (status, url))
            self.sleep(20)
        raise VTError("no answer for %s" % url)


def relation(client, kind, ident, rel, max_pages):
    """Return (items, status) for one relationship, following pagination."""
    url = "%s/%s/%s/%s?limit=40" % (API, kind, urllib.parse.quote(ident, safe=""), rel)
    items = []
    for _ in range(max_pages):
        data = client.get(url)
        status = data.get("_status")
        if status:
            return items, status
        items.extend(data.get("data") or [])
        nxt = (data.get("links") or {}).get("next")
        if not nxt or nxt == url:
            break
        url = nxt
    return items, "ok"


def usable_ip(text):
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_reserved
                or ip.is_multicast or ip.is_link_local)


def zone_of(host):
    host = host.lower().rstrip(".")
    for z in DDNS_ZONES:
        if host == z or host.endswith("." + z):
            return z
    return ""


def name_match(names, terms):
    joined = " ".join(names).casefold()
    return sorted({t for t in terms if t.casefold() in joined})


def find_dataset_hashes():
    """Hashes already in the oilalpha-guardzoo-tracking dataset, if it is nearby."""
    starts = [Path.cwd(), Path(__file__).resolve().parent]
    seen = set()
    for start in starts:
        for base in [start, *start.parents][:4]:
            for rel in ("iocs/oilalpha/sha256.txt", "iocs/guardzoo/sha256.txt"):
                p = base / rel
                if p.is_file() and p not in seen:
                    seen.add(p)
    hashes = set()
    for p in seen:
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip().lower()
            if len(line) == 64 and not line.startswith("#"):
                hashes.add(line)
    return hashes, sorted(str(p) for p in seen)


class Collector:
    def __init__(self, since, known_hashes, packages=()):
        self.since = since
        self.known = known_hashes
        self.packages = {p.lower() for p in packages}
        self.files = {}
        self.resolutions = []
        self.statuses = []

    def add_file(self, item, via):
        a = item.get("attributes") or {}
        sha = (a.get("sha256") or item.get("id") or "").lower()
        if not sha:
            return
        row = self.files.get(sha)
        if row is None:
            names = list(dict.fromkeys([n for n in (a.get("names") or []) if n] +
                                       ([a["meaningful_name"]] if a.get("meaningful_name") else [])))
            andro = a.get("androguard") or {}
            stats = a.get("last_analysis_stats") or {}
            ptc = a.get("popular_threat_classification") or {}
            first = a.get("first_submission_date") or 0
            size = a.get("size") or 0
            ftype = a.get("type_description") or a.get("type_tag") or ""
            strong = name_match(names, KSR_TERMS)
            weak = name_match(names, AID_TERMS)
            nm = strong + weak
            size_ok = SIZE_MIN <= size <= SIZE_MAX
            recent = bool(first) and first >= self.since
            known = sha in self.known
            fits_type = any(k in ftype.lower() for k in ("android", "apk", "zip", "dex"))
            package = andro.get("Package") or andro.get("package") or ""
            pkg_hit = package.lower() in self.packages if package else False
            if pkg_hit or (strong and not known) or (recent and (weak or (size_ok and fits_type))):
                prio = "HIGH"
            elif recent:
                prio = "RECENT"
            else:
                prio = ""
            row = {
                "priority": prio, "sha256": sha, "_first": first,
                "first_seen_utc": utc(first), "last_seen_utc": utc(a.get("last_submission_date")),
                "size_mb": "%.2f" % (size / 1_000_000) if size else "",
                "type": ftype, "names": " | ".join(names[:15]),
                "package": package, "package_match": "yes" if pkg_hit else "",
                "detections": "%s/%s" % (stats.get("malicious", 0),
                                         sum(v for v in stats.values() if isinstance(v, int))) if stats else "",
                "threat_label": ptc.get("suggested_threat_label", ""),
                "name_match": ", ".join(nm), "size_match": "yes" if size_ok else "",
                "recent": "yes" if recent else "", "in_dataset": "yes" if known else "",
                "_via": [],
            }
            self.files[sha] = row
        if via not in row["_via"]:
            row["_via"].append(via)

    def add_resolution(self, source, other, ts, relation_of):
        self.resolutions.append({
            "source": source, "resolved": other, "date_utc": utc(ts),
            "recent": "yes" if ts and ts >= self.since else "", "kind": relation_of, "_ts": ts or 0})

    def sorted_files(self):
        order = {"HIGH": 0, "RECENT": 1, "": 2}
        rows = sorted(self.files.values(), key=lambda r: (order[r["priority"]], -r["_first"]))
        for r in rows:
            r["found_via"] = "; ".join(r["_via"])
        return rows


FILE_RELATIONS = ["contacted_domains", "contacted_ips", "contacted_urls",
                  "bundled_files", "dropped_files", "compressed_parents",
                  "execution_parents", "itw_urls"]


def compact(item):
    a = item.get("attributes") or {}
    t = item.get("type")
    if t == "file":
        return {"sha256": item.get("id"), "names": (a.get("names") or [])[:3],
                "type": a.get("type_description") or a.get("type_tag"), "size": a.get("size"),
                "malicious": (a.get("last_analysis_stats") or {}).get("malicious")}
    if t == "url":
        return {"url": a.get("url") or a.get("last_final_url") or item.get("id"),
                "malicious": (a.get("last_analysis_stats") or {}).get("malicious")}
    if t == "ip_address":
        return {"ip": item.get("id"), "as_owner": a.get("as_owner"), "country": a.get("country"),
                "malicious": (a.get("last_analysis_stats") or {}).get("malicious")}
    return {"id": item.get("id"), "type": t,
            "malicious": (a.get("last_analysis_stats") or {}).get("malicious")}


def file_mode(args, client, log=print):
    out = Path(args.out)
    (out / "files").mkdir(parents=True, exist_ok=True)
    hashes = list(dict.fromkeys(h.strip().lower() for h in args.files if h.strip()))
    log("Files: %d. About %d requests, roughly %d minutes at %.1f s each." % (
        len(hashes), len(hashes) * (1 + len(FILE_RELATIONS)),
        max(1, round(len(hashes) * (1 + len(FILE_RELATIONS)) * args.delay / 60)), args.delay))
    lines = ["VirusTotal file details, %s UTC" % dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M"), ""]
    for i, h in enumerate(hashes, 1):
        log("[%d/%d] %s" % (i, len(hashes), h))
        rec = {"sha256": h}
        bs = client.get("%s/files/%s/behaviour_summary" % (API, h))
        rec["behaviour_summary"] = bs.get("_status") or bs.get("data") or {}
        for rel in FILE_RELATIONS:
            items, status = relation(client, "files", h, rel, args.max_pages)
            rec[rel] = {"status": status, "items": [compact(it) for it in items]}
        (out / "files" / ("%s.json" % h)).write_text(json.dumps(rec, ensure_ascii=False, indent=1), encoding="utf-8")

        b = rec["behaviour_summary"] if isinstance(rec["behaviour_summary"], dict) else {}
        lines.append("=" * 72)
        lines.append(h)
        if not b:
            lines.append("  behaviour summary: %s" % (rec["behaviour_summary"] or "none"))
        dns = b.get("dns_lookups") or []
        if dns:
            lines.append("  DNS lookups:")
            for d in dns[:40]:
                lines.append("    %s -> %s" % (d.get("hostname"), ", ".join(d.get("resolved_ips") or []) or "-"))
        traffic = b.get("ip_traffic") or []
        if traffic:
            lines.append("  IP traffic:")
            seen = set()
            for t in traffic:
                key = (t.get("destination_ip"), t.get("destination_port"), t.get("transport_layer_protocol"))
                if key in seen:
                    continue
                seen.add(key)
                lines.append("    %s:%s %s" % key)
        http = b.get("http_conversations") or []
        if http:
            lines.append("  HTTP:")
            for c in http[:20]:
                lines.append("    %s %s" % (c.get("request_method", ""), c.get("url", "")))
        for label, key in (("Files written", "files_written"), ("Files dropped", "files_dropped"),
                           ("Processes created", "processes_created"), ("Services started", "services_started"),
                           ("Activities started", "activities_started"), ("Permissions checked", "permissions_checked")):
            vals = b.get(key) or []
            if vals:
                shown = [v if isinstance(v, str) else (v.get("path") or v.get("sha256") or json.dumps(v)) for v in vals[:15]]
                lines.append("  %s (%d): %s" % (label, len(vals), " | ".join(shown)))
        techniques = sorted({m.get("id") for m in (b.get("mitre_attack_techniques") or []) if m.get("id")})
        if techniques:
            lines.append("  ATT&CK: " + ", ".join(techniques))
        if b.get("tags"):
            lines.append("  Tags: " + ", ".join(b["tags"]))
        for rel in FILE_RELATIONS:
            r = rec[rel]
            if r["status"] != "ok":
                lines.append("  %s: %s" % (rel, r["status"]))
                continue
            if not r["items"]:
                continue
            lines.append("  %s (%d):" % (rel, len(r["items"])))
            for it in r["items"][:25]:
                if "sha256" in it:
                    lines.append("    %s  %s  %s  %s" % (it["sha256"], it.get("type") or "?", it.get("size") or "?",
                                                         " | ".join(it.get("names") or [])))
                else:
                    lines.append("    %s" % (it.get("url") or it.get("ip") or it.get("id")))
        lines.append("")
    lines.append("Requests sent: %d, answered from cache: %d" % (client.sent, client.cached))
    (out / "files_summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return lines


def check_entity(client, col, kind, ident, max_pages, log):
    counts = {}
    for rel in ("communicating_files", "referrer_files", "resolutions"):
        items, status = relation(client, kind, ident, rel, max_pages)
        col.statuses.append((kind, ident, rel, status, len(items)))
        counts[rel] = len(items) if status == "ok" else status
        for it in items:
            if rel == "resolutions":
                a = it.get("attributes") or {}
                other = a.get("ip_address") if kind == "domains" else a.get("host_name")
                if other:
                    col.add_resolution(ident, other, a.get("date"), kind[:-1] if kind != "ip_addresses" else "ip")
            else:
                col.add_file(it, "%s:%s" % (rel.split("_")[0], ident))
        if status == "not_found":
            break
    log("  %-28s communicating=%s referrer=%s resolutions=%s" % (
        ident, counts.get("communicating_files", "-"), counts.get("referrer_files", "-"),
        counts.get("resolutions", "-")))
    return counts


def write_csv(path, rows, fields):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow(r)


def run(args, client, log=print):
    domains = list(DEFAULT_DOMAINS)
    if args.domains_file:
        extra = [l.strip().lower() for l in Path(args.domains_file).read_text(encoding="utf-8").splitlines()
                 if l.strip() and not l.lstrip().startswith("#")]
        domains = extra if args.replace else list(dict.fromkeys(domains + extra))
    if args.domains:
        domains = list(dict.fromkeys(domains + [d.lower() for d in args.domains]))
    known, dataset_files = find_dataset_hashes()
    col = Collector(args.since, known, args.packages or [])
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    est = len(domains) * 3 + (0 if args.no_ip_pivot else 6) + 3 * len(args.ips or [])
    log("Hostnames: %d. Since: %s. About %d requests, roughly %d minutes at %.1f s each."
        % (len(domains), utc(args.since)[:10], est, max(1, round(est * args.delay / 60)), args.delay))
    if dataset_files:
        log("Comparing with the dataset: %s" % ", ".join(dataset_files))

    for i, d in enumerate(domains, 1):
        log("[%d/%d] %s" % (i, len(domains), d))
        check_entity(client, col, "domains", d, args.max_pages, log)

    # Pivot on IP addresses the hostnames resolved to since --since.
    recent_ips = {}
    for r in col.resolutions:
        if r["kind"] == "domain" and r["_ts"] >= args.since and usable_ip(r["resolved"]):
            ip = r["resolved"]
            recent_ips[ip] = max(recent_ips.get(ip, 0), r["_ts"])
    ips = ([] if args.no_ip_pivot else
           sorted(recent_ips, key=lambda ip: -recent_ips[ip])[:args.max_ips])
    given = [ip for ip in (args.ips or []) if usable_ip(ip)]
    ips = list(dict.fromkeys(given + ips))
    new_hosts = []
    if ips and (not args.no_ip_pivot or given):
        log("IP addresses seen since %s: %s" % (utc(args.since)[:10], ", ".join(ips)))
        for i, ip in enumerate(ips, 1):
            log("[IP %d/%d] %s" % (i, len(ips), ip))
            check_entity(client, col, "ip_addresses", ip, args.max_pages, log)
        dom_set = set(domains)
        for r in col.resolutions:
            if r["kind"] == "ip" and r["resolved"].lower() not in dom_set:
                new_hosts.append({"hostname": r["resolved"].lower(), "ip": r["source"],
                                  "date_utc": r["date_utc"], "recent": r["recent"],
                                  "ddns_zone": zone_of(r["resolved"]), "_ts": r["_ts"]})
    elif not args.no_ip_pivot:
        log("No usable IP address since %s to pivot on." % utc(args.since)[:10])

    files = col.sorted_files()
    write_csv(out / "files.csv", files, FILE_FIELDS)
    res_rows = sorted(col.resolutions, key=lambda r: -r["_ts"])
    write_csv(out / "resolutions.csv", res_rows, ["source", "resolved", "date_utc", "recent", "kind"])
    new_hosts.sort(key=lambda r: (r["recent"] != "yes", r["ddns_zone"] == "", -r["_ts"]))
    write_csv(out / "new_hostnames.csv", new_hosts, ["hostname", "ip", "date_utc", "recent", "ddns_zone"])

    high = [r for r in files if r["priority"] == "HIGH"]
    recent = [r for r in files if r["priority"] == "RECENT"]
    missing = sorted({s[1] for s in col.statuses if s[3] == "not_found"})
    forbidden = sorted({"%s %s" % (s[1], s[2]) for s in col.statuses if s[3] == "forbidden"})
    lines = [
        "OilAlpha VirusTotal hunt, %s UTC" % dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M"),
        "Hostnames checked: %d (not in VirusTotal: %d)" % (len(domains), len(missing)),
        "IP addresses checked: %d" % (len(ips) if (not args.no_ip_pivot or given) else 0),
        "Files found: %d (already in the dataset: %d)" % (len(files), sum(1 for r in files if r["in_dataset"])),
        "Requests sent: %d, answered from cache: %d" % (client.sent, client.cached),
        "",
        "HIGH, look at these first (known package, KSR lure words in the name, or new with an aid word or 11-15.5 MB): %d" % len(high),
    ]
    for r in high:
        lines.append("  %s  first seen %s  %s MB  %s" % (r["sha256"], r["first_seen_utc"] or "?",
                                                       r["size_mb"] or "?", r["type"]))
        lines.append("      names: %s" % (r["names"] or "-"))
        if r["package"]:
            lines.append("      package: %s%s" % (r["package"], "  (matches)" if r["package_match"] else ""))
        lines.append("      via: %s" % r["found_via"])
    lines += ["", "RECENT, first seen since %s: %d" % (utc(args.since)[:10], len(recent))]
    for r in recent:
        lines.append("  %s  first seen %s  %s MB  %s  names: %s" % (
            r["sha256"], r["first_seen_utc"], r["size_mb"] or "?", r["type"], r["names"] or "-"))
    recent_new = [h for h in new_hosts if h["recent"] == "yes"]
    lines += ["", "Other hostnames on the checked IPs since %s: %d (all of them in new_hostnames.csv)"
              % (utc(args.since)[:10], len(recent_new))]
    for h in recent_new[:30]:
        lines.append("  %s  on %s  %s%s" % (h["hostname"], h["ip"], h["date_utc"],
                                           "  [%s]" % h["ddns_zone"] if h["ddns_zone"] else ""))
    if missing:
        lines += ["", "Not in VirusTotal: " + ", ".join(missing)]
    if forbidden:
        lines += ["", "Needed a premium key (skipped): " + ", ".join(forbidden)]
    lines += ["", "Shared hosting can put unrelated sites on the same IP address, so treat",
              "hostnames found only through an IP as leads, not as OilAlpha indicators."]
    (out / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return lines, files, new_hosts


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="Pivot on OilAlpha hostnames in VirusTotal (metadata only).")
    ap.add_argument("--since", type=parse_day, default=parse_day("2025-12-01"),
                    help="files and DNS records on or after this day count as recent (default 2025-12-01)")
    ap.add_argument("--domains-file", help="extra hostnames, one per line")
    ap.add_argument("--replace", action="store_true", help="use only --domains-file, not the built-in list")
    ap.add_argument("--domains", nargs="*", help="extra hostnames on the command line")
    ap.add_argument("--ips", nargs="*", help="IP addresses to check directly")
    ap.add_argument("--files", nargs="*", help="SHA-256 hashes: fetch behaviour and relations instead of hunting")
    ap.add_argument("--packages", nargs="*", default=DEFAULT_PACKAGES,
                    help="package names that mark a file HIGH (default: %(default)s)")
    ap.add_argument("--out", default="vt_hunt_results", help="output folder (default vt_hunt_results)")
    ap.add_argument("--delay", type=float, default=15.5, help="seconds between requests (default 15.5)")
    ap.add_argument("--premium", action="store_true", help="premium key: 0.5 s between requests")
    ap.add_argument("--max-pages", type=int, default=2, help="pages of 40 per relationship (default 2)")
    ap.add_argument("--max-ips", type=int, default=8, help="IP addresses to pivot on (default 8)")
    ap.add_argument("--no-ip-pivot", action="store_true", help="skip the IP address step")
    args = ap.parse_args(argv)
    if args.premium:
        args.delay = 0.5

    key = os.environ.get("VT_API_KEY", "").strip()
    if not key:
        if not sys.stdin.isatty():
            sys.exit("Set VT_API_KEY first.")
        key = getpass.getpass("VirusTotal API key (not shown): ").strip()
    if not key:
        sys.exit("No API key.")

    client = Client(key, args.delay, Path(args.out) / "cache")
    try:
        if args.files:
            lines = file_mode(args, client)
            print()
            print("\n".join(lines))
            print("\nResults in %s/ (files_summary.txt and files/<sha256>.json)" % args.out)
            return
        lines, _, _ = run(args, client)
    except VTError as e:
        sys.exit("Stopped: %s" % e)
    except KeyboardInterrupt:
        sys.exit("\nStopped. Run the same command again; cached answers are reused.")
    print()
    print("\n".join(lines))
    print("\nResults in %s/ (summary.txt, files.csv, resolutions.csv, new_hostnames.csv)" % args.out)


if __name__ == "__main__":
    main()
