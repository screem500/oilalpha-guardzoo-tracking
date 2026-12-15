#!/usr/bin/env python3
"""Validate the dataset: formats, counts, cross-file consistency, STIX and
MISP structure, detection rule hygiene and documentation links.

Usage: python3 tools/validate.py
Needs PyYAML for the Sigma checks. Exits non-zero on the first failed group.
"""
import csv
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import data as D  # noqa: E402

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

REPO = Path(__file__).resolve().parent.parent
DATE = D.META["date"]
ERRORS = []

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
STIX_ID_RE = re.compile(r"^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")
TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
MD5_RE = re.compile(r"^[0-9a-f]{32}$")
PKG_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$")
UTC_MIN_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$")
N_NEW = len(D.OA_2026_DOMAINS)                  # hostnames found through VirusTotal that are blocked
N_LEADS = len(D.OA_2026_LEADS)
N_NEW_SAMPLES = sum(x["set"] == "new" for x in D.OA_VT_SAMPLES)


def check(cond, msg):
    if not cond:
        ERRORS.append(msg)


def lines(rel):
    return [l for l in (REPO / rel).read_text(encoding="utf-8").splitlines() if l and not l.startswith("#")]


# ---------------------------------------------------------------------------
def check_source_data():
    oa_c2 = list(D.OA_2023_DOMAINS) + list(D.OA_2024_DOMAINS)
    check(len(D.OA_2023_DOMAINS) == 32, "RF 2023 appendix has 32 domains")
    check(len(D.OA_2024_DOMAINS) == 18, "RF 2024 appendix has 18 C2 domains")
    check(len(oa_c2) + len(D.OA_2024_PHISHING) == 51, "OilAlpha public set totals 51 domains")
    check(len(set(oa_c2)) == len(oa_c2), "OilAlpha domains are unique")
    allv = {**D.OA_2023_DOMAINS, **D.OA_2024_DOMAINS, **D.OA_2024_PHISHING, **D.GZ_DOMAINS}
    for h, (status, ans, ttl, win) in allv.items():
        check(DOMAIN_RE.match(h) is not None, f"domain format: {h}")
        if status == D.NULL_ROUTED:
            check(ans == "0.0.0.0" and ttl == 360, f"null-routed record shape: {h}")
        if status == D.RESOLVING:
            check(ipaddress.ip_address(ans).is_global, f"resolving answer is a public address: {h}")
        if status in (D.NO_RECORD, D.NXDOMAIN):
            check(ans == "" and ttl is None, f"no answer recorded for {h}")
    statuses = [v[0] for k, v in allv.items() if k not in D.GZ_DOMAINS]
    check(statuses.count(D.NULL_ROUTED) == 47, "47 OilAlpha domains null-routed")
    check(statuses.count(D.NO_RECORD) == 3, "3 OilAlpha domains without record")
    check(statuses.count(D.NXDOMAIN) == 1, "1 OilAlpha domain NXDOMAIN")
    check(all(v[0] == D.RESOLVING for v in D.GZ_DOMAINS.values()), "GuardZoo domains resolving")
    ddns = [h for h in allv if h not in D.OA_2024_PHISHING]
    check(len(ddns) == 52, "52 dynamic-DNS hostnames")
    for h in ddns:
        z = ".".join(h.split(".")[-2:])
        check(z in D.ZONE_SOA, f"zone operator known for {h}")
    for ip in D.IPS:
        check(ipaddress.ip_address(ip).version == 4, f"IPv4: {ip}")
        net = ipaddress.ip_network(D.IPS[ip][4])
        check(ipaddress.ip_address(ip) in net, f"{ip} inside its RDAP netblock {net}")
    hashes = D.OA_2023_SHA256 + D.OA_2024_SHA256 + D.GZ_SHA256
    check(len(D.OA_2023_SHA256) == 21 and len(D.OA_2024_SHA256) == 3 and len(D.GZ_SHA256) == 21, "hash counts 21/3/21")
    for h in hashes:
        check(SHA256_RE.match(h) is not None, f"sha256 lowercase hex: {h}")
    check(len(set(hashes)) == len(hashes), "hashes unique")
    check(SHA1_RE.match(D.GZ_CERT_SHA1) is not None, "certificate sha1 format")
    for tid, *_ in D.ATTACK:
        check(TECH_RE.match(tid) is not None, f"technique id format: {tid}")
    srcs = set(D.SOURCES) | {"THIS"}
    for ev in D.TIMELINE:
        check(ev[6] in srcs, f"timeline source known: {ev[6]}")
    for t in D.ATTACK + D.ATTACK_NOTES:
        for s in t[4].split(";"):
            check(s in srcs, f"attack source known: {s}")


def check_vt():
    """VirusTotal-derived data (research of 14 December)"""
    published = set(D.OA_2023_DOMAINS) | set(D.OA_2024_DOMAINS) | set(D.OA_2024_PHISHING) | set(D.GZ_DOMAINS)
    new = set(D.OA_2026_DOMAINS) | set(D.OA_2026_LEADS)
    check(not new & published, "new hostnames are not already published")
    check(not set(D.OA_2026_DOMAINS) & set(D.OA_2026_LEADS), "a hostname is either new or a lead")
    zones = {**D.ZONE_SOA, **D.ZONE_SOA_2026}
    for h, (conf, basis) in {**D.OA_2026_DOMAINS, **D.OA_2026_LEADS}.items():
        check(DOMAIN_RE.match(h) is not None, f"new hostname syntax: {h}")
        check(".".join(h.split(".")[-2:]) in zones, f"zone operator known for {h}")
        check(conf in ("high", "medium", "low") and basis, f"confidence and basis: {h}")
        check((conf == "low") == (h in D.OA_2026_LEADS), f"leads and only leads are low confidence: {h}")
    check(set(D.CHECK_2026) == new, "the 2026-12-14 check covers every new hostname and lead")
    for h, (st, ans, ttl) in D.CHECK_2026.items():
        check(st in (D.NULL_ROUTED, D.NO_RECORD, D.NXDOMAIN, D.RESOLVING), f"check status: {h}")
        check((st == D.NULL_ROUTED) == (ans == "0.0.0.0" and ttl == 360), f"check answer shape: {h}")
    # resolution history
    seen = set()
    for h, a, when in D.VT_RESOLUTIONS:
        check(UTC_MIN_RE.match(when) is not None, f"VT time format: {h} {when}")
        check(ipaddress.ip_address(a).version == 4, f"VT address: {a}")
        check((h, a, when) not in seen, f"VT row unique: {h} {a}")
        seen.add((h, a, when))
        check(h in published or h in new, f"VT hostname is tracked: {h}")
    hosts = {h for h, *_ in D.VT_RESOLUTIONS}
    check(new <= hosts, "every new hostname has VirusTotal history")
    real = [w for h, a, w in D.VT_RESOLUTIONS if a != "0.0.0.0" and w < "2026-10-15"]
    nulls = [w for h, a, w in D.VT_RESOLUTIONS if a == "0.0.0.0"]
    check(D.NULL_ROUTE_WINDOW == (max(real), min(nulls)), f"null-route window {max(real)} -> {min(nulls)}")
    # servers
    for ip, o in D.OA_SERVERS.items():
        check(ip in D.IPS and D.IPS[ip][0] == "OilAlpha", f"server registered in IPS: {ip}")
        check(o["first"] <= o["last"] < o["valid_until"], f"server dates in order: {ip}")
        check(o["action"] in {"block", "block_short_term", "alert", "hunt", "context_only"}, f"server action: {ip}")
        check(any(a == ip for _, a, _ in D.VT_RESOLUTIONS), f"server seen in VirusTotal history: {ip}")
    for ip, v in D.IPS.items():
        if v[2] == "VT2026":
            check(ip in D.OA_SERVERS, f"VirusTotal address described in OA_SERVERS: {ip}")
    for ip in D.VT_PIVOTED:
        check(ip in D.OA_SERVERS, f"pivoted address is a server: {ip}")
    for ip in D.VT_UNRELATED:
        check(ip in D.VT_PIVOTED, f"unrelated names counted only for pivoted addresses: {ip}")
    for net in D.ROTATING_NETBLOCKS:
        check(any(ipaddress.ip_address(a) in ipaddress.ip_network(net) for _, a, _ in D.VT_RESOLUTIONS),
              f"rotating netblock used: {net}")
    # samples
    shas = []
    for x in D.OA_VT_SAMPLES:
        check(SHA256_RE.match(x["sha256"]) and MD5_RE.match(x["md5"]) and SHA1_RE.match(x["sha1"]), f"sample hashes: {x['sha256']}")
        check(SHA1_RE.match(x["cert_sha1"]) is not None, f"certificate sha1: {x['sha256'][:8]}")
        check(PKG_RE.match(x["package"]) is not None, f"package name: {x['package']}")
        check(x["set"] in ("new", "published"), f"sample set: {x['sha256'][:8]}")
        check((x["set"] == "published") == (x["sha256"] in D.OA_2024_SHA256), f"published flag: {x['sha256'][:8]}")
        check(UTC_MIN_RE.match(x["first_seen"]) is not None and x["size"] > 0, f"sample facts: {x['sha256'][:8]}")
        for h, ip, port in x["c2"]:
            check(ip in D.OA_SERVERS and 1 <= port <= 65535, f"C2 endpoint on a known server: {ip}:{port}")
            check(not h or h in D.OA_2024_DOMAINS or h in D.OA_2026_DOMAINS, f"C2 hostname tracked: {h}")
        for d in x["dex"]:
            check(SHA256_RE.match(d) is not None, f"dex hash: {d}")
        shas.append(x["sha256"])
    check(N_NEW_SAMPLES == 6, "six new builds")
    for h in list(D.DROPPED_MODULES) + [r[0] for r in D.RELATED_WINDOWS]:
        check(SHA256_RE.match(h) is not None, f"sha256 format: {h}")
        shas.append(h)
    for h, (n, dex) in D.DROPPED_MODULES.items():
        # thousands of unrelated parents: a family module, never an OilAlpha indicator
        check(n > 1000 and dex > 0, f"dropped module prevalence recorded: {h}")
    check(len(shas) == len(set(shas)), "VirusTotal hashes unique")
    check(not set(D.DROPPED_MODULES) & set(lines("iocs/oilalpha/sha256.txt")), "dropped modules stay out of the block lists")
    check(set(D.OA_PORTS_VT) == {11775, 11776, 44415, 44433, 44455}, "sandbox ports")


def check_iocs():
    with open(REPO / "iocs/iocs.csv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    js = json.loads((REPO / "iocs/iocs.json").read_text(encoding="utf-8"))
    check(js["count"] == len(rows) == len(js["indicators"]), "iocs.csv and iocs.json agree on count")
    vals = [r["indicator"] for r in rows]
    check(len(vals) == len(set(vals)), "no duplicate indicators")
    by_type = {}
    for r in rows:
        by_type.setdefault(r["type"], []).append(r["indicator"])
        check(r["recommended_action"] in {"block", "block_and_alert", "block_short_term", "alert", "hunt", "context_only"},
              f"action vocabulary: {r['indicator']}")
    check(len(by_type["domain"]) == 53 + N_NEW + N_LEADS, "domain indicators: 53 published, new and leads")
    check(len(by_type["ipv4"]) == len(D.IPS), "all IPs present")
    check(len(by_type["sha256"]) == 45 + N_NEW_SAMPLES + len(D.RELATED_WINDOWS), "sha256 indicators")
    check(len(by_type["app_id"]) == len(D.OA_VT_SAMPLES), "one app_id per known build")
    check(all(r["check_2026_12_14"] for r in rows if r["indicator"] in D.CHECK_2026), "2026-12-14 check in the CSV")
    gz_live = [r for r in rows if r["cluster"] == "GuardZoo" and r["type"] == "domain"]
    check(all(r["status_2026_12_11"] == D.RESOLVING for r in gz_live), "GuardZoo live status in CSV")
    # per-cluster text files
    check(set(lines("iocs/oilalpha/domains_c2.txt")) == set(D.OA_2023_DOMAINS) | set(D.OA_2024_DOMAINS), "oilalpha domains_c2.txt")
    check(set(lines("iocs/guardzoo/domains_c2.txt")) == set(D.GZ_DOMAINS), "guardzoo domains_c2.txt")
    check(len(lines("iocs/oilalpha/sha256.txt")) == 24 + N_NEW_SAMPLES and len(lines("iocs/guardzoo/sha256.txt")) == 21, "hash files")
    check(set(lines("iocs/oilalpha/domains_c2_2026.txt")) == set(D.OA_2026_DOMAINS), "oilalpha domains_c2_2026.txt")
    check(all(PKG_RE.match(x) for x in lines("iocs/oilalpha/app_ids.txt")), "app_ids.txt")
    check(all(re.match(r"^\d+\.\d+\.\d+\.\d+:\d+$", x) for x in lines("iocs/oilalpha/c2_endpoints.txt")), "c2_endpoints.txt")
    check(set(lines("hunting/leads.txt")) == set(D.OA_2026_LEADS), "hunting/leads.txt")


def check_observations():
    with open(REPO / f"observations/dns_{DATE}.csv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    check(len(rows) == 53, "53 hostnames in the DNS observation file")
    counts = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    check(counts == {D.NULL_ROUTED: 47, D.NO_RECORD: 3, D.NXDOMAIN: 1, D.RESOLVING: 2}, f"status counts {counts}")
    with open(REPO / f"observations/dns_zone_controls_{DATE}.csv", encoding="utf-8", newline="") as f:
        ctl = list(csv.DictReader(f))
    check(len(ctl) == 9 and all(r["soa_primary"] == "nf1.no-ip.com" for r in ctl), "nine No-IP zone controls")
    with open(REPO / "observations/dns_2026-12-12_followup.csv", encoding="utf-8", newline="") as f:
        fu = list(csv.DictReader(f))
    check(len(fu) == len(D.FOLLOWUP), "follow-up rows")
    gz = [r for r in fu if r["cluster"] == "GuardZoo"]
    check(len(gz) == 2 and all(r["status_2026_12_11"] == D.RESOLVING and r["status_2026_12_12"] == D.NULL_ROUTED
                               and r["ttl_2026_12_12"] == "360" for r in gz), "GuardZoo suspended in follow-up")
    oa = [r for r in fu if r["cluster"] == "OilAlpha"]
    check(all(r["status_2026_12_11"] == r["status_2026_12_12"] == D.NULL_ROUTED for r in oa), "OilAlpha sample unchanged")
    # 14 December
    with open(REPO / "observations/dns_2026-12-14.csv", encoding="utf-8", newline="") as f:
        d14 = list(csv.DictReader(f))
    check(len(d14) == N_NEW + N_LEADS and all(r["zone_operator"] == "No-IP" for r in d14), "2026-12-14 DNS rows")
    with open(REPO / "observations/dns_zone_controls_2026-12-14.csv", encoding="utf-8", newline="") as f:
        z14 = list(csv.DictReader(f))
    check(len(z14) == len(D.ZONE_SOA_2026) and all(r["soa_primary"] == "nf1.no-ip.com" for r in z14), "2026-12-14 zone controls")
    with open(REPO / "observations/vt_resolutions_2026-12-14.csv", encoding="utf-8", newline="") as f:
        vr = list(csv.DictReader(f))
    check(len(vr) == len(D.VT_RESOLUTIONS) and all(r["holder_kind"] for r in vr), "every VirusTotal row has a holder")
    check(not any(r["set"] == "other" for r in vr), "every VirusTotal row is a tracked hostname")
    with open(REPO / "observations/vt_samples_2026-12-14.csv", encoding="utf-8", newline="") as f:
        vs = list(csv.DictReader(f))
    check(len(vs) == len(D.OA_VT_SAMPLES) + len(D.RELATED_WINDOWS), "VirusTotal sample rows")
    with open(REPO / "observations/vt_servers_2026-12-14.csv", encoding="utf-8", newline="") as f:
        sv = list(csv.DictReader(f))
    check(len(sv) == len(D.OA_SERVERS), "server rows")


def check_takedowns():
    with open(REPO / "takedowns/ledger.csv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    check(len(rows) == len(D.TAKEDOWNS) and len(rows) >= 1, "takedown ledger rows")
    for r in rows:
        check(re.match(r"^TD-\d{4}-\d{3}$", r["id"]) is not None, f"takedown id format: {r['id']}")
        for k in ("reported_utc", "response_utc", "verified_utc"):
            check(TS_RE.match(r[k]) is not None, f"takedown {k} timestamp: {r['id']}")
        check(r["reported_utc"] < r["response_utc"] <= r["verified_utc"], f"takedown timeline order: {r['id']}")
        check(float(r["hours_to_action"]) > 0, f"takedown duration: {r['id']}")
        if r.get("rechecked_utc"):
            check(TS_RE.match(r["rechecked_utc"]) is not None and r["rechecked_utc"] >= r["verified_utc"],
                  f"takedown re-check after verification: {r['id']}")
        if r["ticket"] == D.NOIP_TICKET:
            evidence = REPO / D.NOIP_EVIDENCE
            check(evidence.is_file(), "No-IP provider-confirmation screenshot present")
            if evidence.is_file():
                digest = hashlib.sha256(evidence.read_bytes()).hexdigest()
                check(digest == D.NOIP_EVIDENCE_SHA256, "No-IP evidence screenshot SHA-256")
                check(evidence.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"), "No-IP evidence is PNG")
            check(r["hours_to_action"] == "12.2", "No-IP report-to-response interval is 12.2 hours")


def check_blocklists():
    n = 53 + N_NEW
    doms = lines("detection/blocklists/domains.txt")
    check(len(doms) == n, f"{n} domains in blocklist")
    check(not set(doms) & set(D.OA_2026_LEADS), "leads are not blocked")
    hosts = lines("detection/blocklists/hosts.txt")
    check(all(l.startswith("0.0.0.0 ") for l in hosts) and len(hosts) == n, "hosts file format")
    rpz = (REPO / "detection/blocklists/rpz.zone").read_text(encoding="utf-8")
    check(all(f"\n{d} CNAME ." in rpz for d in doms), "every domain in RPZ")
    unb = (REPO / "detection/blocklists/unbound.conf").read_text(encoding="utf-8")
    check(unb.count("always_nxdomain") == n, "unbound entries")


def check_yara():
    text = (REPO / "detection/yara/oilalpha_guardzoo.yar").read_text(encoding="utf-8")
    body = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    rules = re.findall(r"rule\s+(\w+)\s*\{(.*?)\n\}", body, flags=re.S)
    check(len(rules) == 2, "two YARA rules")
    check(body.count("{") == body.count("}"), "YARA braces balanced")
    for name, content in rules:
        for section in ("meta:", "strings:", "condition:"):
            check(section in content, f"YARA {name} has {section}")
        ids = re.findall(r"^\s*(\$\w+)\s*=", content, flags=re.M)
        check(len(ids) == len(set(ids)), f"YARA {name} string ids unique")
        for m in re.finditer(r'=\s*"((?:[^"\\]|\\.)*)"', content):
            check("\n" not in m.group(1), f"YARA {name} single-line strings")
    check(all(d in text for d in list(D.OA_2023_DOMAINS) + list(D.OA_2024_DOMAINS) + list(D.OA_2026_DOMAINS) +
              list(D.GZ_DOMAINS)), "YARA covers every C2 hostname")


def check_sigma():
    if yaml is None:
        ERRORS.append("PyYAML is required for the Sigma checks (pip install pyyaml)")
        return
    ids = set()
    for p in sorted((REPO / "detection/sigma").glob("*.yml")):
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        for k in ("title", "id", "status", "description", "author", "date", "logsource", "detection", "level"):
            check(k in doc, f"Sigma {p.name} has {k}")
        check(str(doc.get("date")) == DATE, f"Sigma {p.name} date")
        check(doc["id"] not in ids, f"Sigma id unique: {p.name}")
        ids.add(doc["id"])
        check("condition" in doc["detection"], f"Sigma {p.name} condition")
        check(doc["level"] in {"informational", "low", "medium", "high", "critical"}, f"Sigma {p.name} level")


def check_suricata():
    rules = [l for l in lines("detection/suricata/oilalpha_guardzoo.rules")]
    sids = []
    for r in rules:
        check(re.match(r'^alert (dns|tls|tcp) \S+ any -> \S+ (any|\d+) \(msg:"[^"]+";.*sid:\d+; rev:\d+;.*\)$', r) is not None,
              f"Suricata rule shape: {r[:80]}")
        if r.startswith("alert tcp"):
            dst = r.split(" -> ")[1].split()[0]
            check(dst in D.OA_SERVERS and D.OA_SERVERS[dst]["status"] == "RECENT", f"TCP rule targets a recent server: {dst}")
        sids.append(int(re.search(r"sid:(\d+);", r).group(1)))
    check(len(sids) == len(set(sids)), "Suricata SIDs unique")
    check(all(1960001 <= s <= 1960099 for s in sids), "Suricata SIDs in the documented range")
    n_tcp = sum(1 for (ip, _) in {(ip, p) for x in D.OA_VT_SAMPLES for _, ip, p in x["c2"]}
                if D.OA_SERVERS[ip]["status"] == "RECENT")
    check(len(rules) == 54 + N_NEW + n_tcp, "domain rules, 1 certificate rule and the recent C2 endpoints")


REQUIRED = {
    "identity": ["name", "identity_class"],
    "intrusion-set": ["name"],
    "malware": ["name", "is_family"],
    "indicator": ["pattern", "pattern_type", "valid_from"],
    "attack-pattern": ["name"],
    "infrastructure": ["name"],
    "relationship": ["relationship_type", "source_ref", "target_ref"],
    "report": ["name", "published", "object_refs"],
    "note": ["content", "object_refs"],
    "marking-definition": ["definition_type", "definition"],
    "domain-name": ["value"],
    "ipv4-addr": ["value"],
}
SCO = {"domain-name", "ipv4-addr"}


def check_stix():
    b = json.loads((REPO / f"stix/oilalpha_guardzoo_{DATE}.json").read_text(encoding="utf-8"))
    check(b.get("type") == "bundle" and STIX_ID_RE.match(b["id"]), "STIX bundle header")
    ids = {}
    for o in b["objects"]:
        t = o.get("type")
        check(t in REQUIRED, f"STIX type supported: {t}")
        check(STIX_ID_RE.match(o.get("id", "")) is not None and o["id"].startswith(t + "--"), f"STIX id: {o.get('id')}")
        check(o["id"] not in ids, f"STIX id unique: {o['id']}")
        ids[o["id"]] = o
        check(o.get("spec_version") == "2.1", f"STIX spec_version: {o['id']}")
        for k in REQUIRED.get(t, []):
            check(k in o, f"STIX {t} has {k}: {o['id']}")
        if t not in SCO:
            # marking definitions are not versioned: they carry 'created' only
            for k in (("created",) if t == "marking-definition" else ("created", "modified")):
                check(TS_RE.match(o.get(k, "")) is not None, f"STIX {k} timestamp: {o['id']}")
        if t == "indicator":
            check(o["pattern"].startswith("[") and o["pattern"].endswith("]"), f"pattern brackets: {o['id']}")
            if "valid_until" in o:
                check(o["valid_until"] > o["valid_from"], f"valid_until after valid_from: {o['id']}")
    for o in b["objects"]:
        for k, v in o.items():
            if k.endswith("_ref") and k != "created_by_ref":
                check(v in ids, f"STIX dangling {k} in {o['id']}")
            if k.endswith("_refs") and k != "object_marking_refs":
                for r in v:
                    check(r in ids, f"STIX dangling ref {r} in {o['id']}")
            if k in ("created_by_ref",):
                check(v in ids, f"STIX author ref in {o['id']}")
            if k == "object_marking_refs":
                for r in v:
                    check(r in ids, f"STIX marking ref in {o['id']}")
    rep = [o for o in b["objects"] if o["type"] == "report"]
    check(len(rep) == 1, "one STIX report")


MISP_TYPES = {"domain", "ip-dst", "sha256", "x509-fingerprint-sha1", "uri", "filename", "link",
              "mobile-application-id", "ip-dst|port"}


def check_misp():
    e = json.loads((REPO / f"misp/oilalpha_guardzoo_{DATE}.json").read_text(encoding="utf-8"))["Event"]
    for k in ("uuid", "info", "date", "threat_level_id", "analysis", "distribution", "Attribute"):
        check(k in e, f"MISP event has {k}")
    seen = set()
    for a in e["Attribute"]:
        check(a["type"] in MISP_TYPES, f"MISP type: {a['type']}")
        key = (a["type"], a["value"])
        check(key not in seen, f"MISP duplicate attribute {key}")
        seen.add(key)
        check(isinstance(a["to_ids"], bool), f"MISP to_ids bool: {a['value']}")
    check(sum(a["type"] == "domain" for a in e["Attribute"]) == 53 + N_NEW + N_LEADS, "MISP domain attributes")
    for a in e["Attribute"]:
        if a["type"] == "ip-dst|port":
            ip, port = a["value"].split("|")
            check(ipaddress.ip_address(ip) and port.isdigit(), f"MISP ip-dst|port value: {a['value']}")
        if a["value"] in D.OA_2026_LEADS:
            check(a["to_ids"] is False, f"MISP lead not for IDS: {a['value']}")


def check_attack():
    layer = json.loads((REPO / "attack/navigator_layer.json").read_text(encoding="utf-8"))
    check(layer["domain"] == "mobile-attack", "Navigator domain")
    tids = [t["techniqueID"] for t in layer["techniques"]]
    check(all(TECH_RE.match(t) for t in tids), "Navigator technique ids")
    check(len(set(t for t in tids if "color" in next(x for x in layer["techniques"] if x["techniqueID"] == t)))
          == len(D.ATTACK), "every mapped technique coloured once")


def check_pdns():
    with open(REPO / "observations/pdns_mnemonic_2026-12-12.csv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    check(len(rows) == len(D.PDNS) + len(D.PDNS_NOT_FOUND), "passive DNS rows")
    ts = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
    for q, c, rr, a, first, last, n in D.PDNS:
        check(ts.match(first) and ts.match(last) and first <= last, f"pDNS times: {q} {a}")
        check(rr in ("A", "AAAA", "CNAME") and n >= 1, f"pDNS record type and count: {q} {a}")
        check(c in ("OilAlpha", "GuardZoo"), f"pDNS cluster: {q}")
        if rr == "A":
            check(str(ipaddress.ip_address(a)) == a, f"pDNS IPv4: {a}")
            check(a in D.IPS or a in D.PDNS_HOLDERS, f"pDNS answer registered: {a}")
    answers = {a for _, _, _, a, *_ in D.PDNS}
    for ip, v in D.IPS.items():
        if v[2] == "MNEMONIC":
            check(ip in answers, f"MNEMONIC address backed by a pDNS record: {ip}")
    all_hosts = set(D.OA_2023_DOMAINS) | set(D.OA_2024_DOMAINS) | set(D.OA_2024_PHISHING) | set(D.GZ_DOMAINS)
    for q in D.PDNS_NOT_FOUND:
        check(q in all_hosts, f"pDNS not-found query is a tracked hostname: {q}")
    for q, *_ in D.PDNS:
        check(q in all_hosts or q.split(".", 1)[1] in all_hosts, f"pDNS query is tracked: {q}")
    with open(REPO / "observations/pdns_reverse_2026-12-12.csv", encoding="utf-8", newline="") as f:
        rev = list(csv.DictReader(f))
    check(len(rev) == len(D.PDNS_REVERSE), "reverse pDNS rows")
    with open(REPO / "observations/ripe_history_2026-12-12.csv", encoding="utf-8", newline="") as f:
        hist = list(csv.DictReader(f))
    check(len(hist) == len(D.NETBLOCK_HISTORY), "RIPE history rows")
    for net in D.NETBLOCK_HISTORY:
        check(any(v[4] == net for v in D.IPS.values()), f"history netblock used by an address: {net}")
    with open(REPO / "observations/internetdb_2026-12-12.csv", encoding="utf-8", newline="") as f:
        idb = list(csv.DictReader(f))
    check(any(r["cluster"] == "control" for r in idb), "InternetDB control query recorded")


def check_recheck():
    tracked = set(D.OA_2023_DOMAINS) | set(D.OA_2024_DOMAINS) | set(D.OA_2024_PHISHING) | set(D.GZ_DOMAINS)
    cands = set(lines("hunting/candidates.txt"))
    check(set(D.RECHECK) == tracked | cands, "re-check of 13 December covers every hostname and candidate tracked then")
    check(set(lines("detection/blocklists/domains.txt")) == tracked | set(D.OA_2026_DOMAINS), "blocklist = hostnames of 13 December + those found on 14 December")
    valid = {"RESOLVING", "NULL_ROUTED", "NO_RECORD", "NXDOMAIN"}
    for h, (st, ans, ttl) in D.RECHECK.items():
        check(st in valid, f"re-check status: {h}")
        check((st == "NULL_ROUTED") == (ans == "0.0.0.0"), f"re-check answer matches status: {h}")
    with open(REPO / "observations/dns_2026-12-13_recheck.csv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    check(len(rows) == len(D.RECHECK), "re-check rows")
    for r in rows:
        check(r["changed"] == ("yes" if r["status_before"] != r["status_2026_12_13"] else "no"),
              f"re-check changed flag: {r['hostname']}")
        check(r["set"] in ("tracked", "candidate"), f"re-check set: {r['hostname']}")


def check_hunting():
    cands = lines("hunting/candidates.txt")
    expect = [p.format(code=c) for c in D.HUNT_ORGS for p in D.HUNT_PATTERNS]
    check(cands == expect, "candidates.txt matches HUNT_ORGS x HUNT_PATTERNS")
    check(not set(cands) & (set(D.OA_2023_DOMAINS) | set(D.OA_2024_DOMAINS)), "candidates are not already published")
    check(all(DOMAIN_RE.match(c) for c in cands), "candidate hostname syntax")
    with open(REPO / "observations/candidates_2026-12-12.csv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    check(len(rows) == len(expect) and all(r["status"] == D.HUNT_RESULT[0] for r in rows), "candidate results")
    lex = json.loads((REPO / "hunting/lure_lexicon.json").read_text(encoding="utf-8"))
    srcs = set(lex["sources"])
    for name, cat in lex["categories"].items():
        check(isinstance(cat["weight"], int) and cat["weight"] > 0 and cat["terms"], f"lexicon category {name}")
        for t in cat["terms"]:
            check(t["term"].strip() == t["term"] and t["term"], f"lexicon term spacing: {t['term']!r}")
            check(all(x in srcs for x in t["source"].split(";")), f"lexicon source known: {t['term']}")
    check(lex["levels"]["low"] < lex["levels"]["medium"] < lex["levels"]["high"], "lexicon level order")


MVT_KEYS = {"domain-name:value", "ipv4-addr:value", "process:name", "email-addr:value", "file:name", "file:path",
            "file:hashes.md5", "file:hashes.sha1", "file:hashes.sha256", "app:cert.md5", "app:cert.sha1",
            "app:cert.sha256", "app:id", "configuration-profile:id", "android-property:name", "url:value"}


def check_mvt():
    b = json.loads((REPO / "stix/mvt/oilalpha_guardzoo.stix2").read_text(encoding="utf-8"))
    objs = b["objects"]
    malware = {o["id"] for o in objs if o["type"] == "malware"}
    check(len(malware) == 2, "MVT: two malware collections")
    inds = [o for o in objs if o["type"] == "indicator"]
    rels = {o["source_ref"]: o["target_ref"] for o in objs if o["type"] == "relationship"
            and o["relationship_type"] == "indicates"}
    for i in inds:
        parts = i["pattern"].strip("[]").split("=")      # the way MVT parses a pattern
        check(len(parts) == 2, f"MVT pattern splits in two: {i['pattern']}")
        if len(parts) != 2:
            continue
        key, value = parts[0].strip(), parts[1].replace("'", "").strip()
        check(key in MVT_KEYS, f"MVT key supported: {key}")
        if key == "domain-name:value":
            check(DOMAIN_RE.match(value) is not None, f"MVT domain value: {value}")
        if key == "file:hashes.sha256":
            check(SHA256_RE.match(value) is not None, f"MVT sha256 value: {value}")
        check(rels.get(i["id"]) in malware, f"MVT indicator tied to a malware collection: {i['id']}")
    check(sum(i["pattern"].startswith("[domain-name") for i in inds) == 53 + N_NEW, "MVT: published and new domains")
    expected_hashes = set(D.OA_2023_SHA256 + D.OA_2024_SHA256 + D.GZ_SHA256) | {x["sha256"] for x in D.OA_VT_SAMPLES}
    hashes = [i["pattern"].split("'")[1] for i in inds if i["pattern"].startswith("[file:hashes.sha256")]
    check(set(hashes) == expected_hashes and len(hashes) == 45 + N_NEW_SAMPLES,
          "MVT: all 51 published and newly documented sample hashes")
    apps = [i["pattern"].split("'")[1] for i in inds if i["pattern"].startswith("[app:id")]
    check(sorted(apps) == sorted(x["package"] for x in D.OA_VT_SAMPLES), "MVT: one app:id per known build")
    check(not any(l in i["pattern"] for i in inds for l in D.OA_2026_LEADS), "MVT: no leads")
    check(not any("ipv4-addr" in i["pattern"] for i in inds), "MVT: no addresses (false-positive risk)")


def check_metadata():
    cff = (REPO / "CITATION.cff").read_text(encoding="utf-8")
    check(f"version: {D.META['version']}\n" in cff, "CITATION.cff version matches data.py")
    check(f"date-released: {D.META['updated']}\n" in cff, "CITATION.cff date matches data.py")
    z = json.loads((REPO / ".zenodo.json").read_text(encoding="utf-8"))
    check(z["version"] == D.META["version"] and z["upload_type"] == "dataset", ".zenodo.json version and type")
    check(z["license"] == "cc-by-4.0" and z["creators"], ".zenodo.json license and creators")
    ch = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    check(f"## {D.META['version']} " in ch, "CHANGELOG has an entry for this version")
    for md in ("README.md", "README.ar.md"):
        check(f"Version {D.META['version']}" in (REPO / md).read_text(encoding="utf-8"), f"{md} cites this version")
    for md in ("docs/report.en.md", "docs/report.ar.md"):
        text = (REPO / md).read_text(encoding="utf-8")
        check(f"Version {D.META['version']}" in text or f"الإصدار {D.META['version']}" in text, f"{md} cites this version")
    for md in ("takedowns/evidence/README.md", "takedowns/evidence/README.ar.md"):
        check(D.NOIP_EVIDENCE_SHA256 in (REPO / md).read_text(encoding="utf-8"),
              f"{md} contains the screenshot SHA-256")
    for md in ("README.md", "docs/report.en.md"):
        check("within 12 hours" not in (REPO / md).read_text(encoding="utf-8"), f"{md} uses measured No-IP interval")
    for md in ("README.ar.md", "docs/report.ar.md"):
        check("خلال 12 ساعة" not in (REPO / md).read_text(encoding="utf-8"), f"{md} uses measured No-IP interval")


def check_docs():
    for md in ("docs/analysis.md", "docs/analysis.ar.md"):
        text = (REPO / md).read_text(encoding="utf-8")
        package_count = str(len(D.OA_VT_SAMPLES)) if md.endswith("analysis.md") else "التسعة"
        for expected in (str(45 + N_NEW_SAMPLES), str(53 + N_NEW), package_count):
            check(expected in text, f"{md} contains current dataset count {expected}")
        check("45 SHA-256 hashes: 24 OilAlpha" not in text and "45 بصمة SHA-256: 24" not in text,
              f"{md} has no stale pre-2026 counts")
    ignore = (REPO / ".gitignore").read_text(encoding="utf-8").splitlines()
    check("/dns_watch_log.csv" in ignore and "dns_watch_log.csv" not in ignore,
          "root scratch DNS log ignored without ignoring monitoring/dns_watch_log.csv")
    link_re = re.compile(r"\]\((?!https?://|#|mailto:)([^)\s]+)\)|src=\"(?!https?://)([^\"]+)\"")
    for md in sorted(p for p in REPO.rglob("*.md") if ".git" not in p.parts):
        text = md.read_text(encoding="utf-8")
        for m in link_re.finditer(text):
            target = (m.group(1) or m.group(2)).split("#")[0]
            if target:
                check((md.parent / target).resolve().exists(), f"{md.relative_to(REPO)} links to missing {target}")


def main():
    groups = [check_source_data, check_vt, check_iocs, check_observations, check_pdns, check_recheck, check_hunting, check_takedowns,
              check_blocklists, check_yara, check_sigma, check_suricata, check_stix, check_mvt, check_misp,
              check_attack, check_metadata, check_docs]
    for g in groups:
        before = len(ERRORS)
        g()
        status = "ok" if len(ERRORS) == before else f"{len(ERRORS) - before} problem(s)"
        print(f"{g.__name__[6:]:<14} {status}")
    if ERRORS:
        print()
        for e in ERRORS:
            print("FAIL:", e)
        sys.exit(1)
    print("\nAll checks passed")


if __name__ == "__main__":
    main()
