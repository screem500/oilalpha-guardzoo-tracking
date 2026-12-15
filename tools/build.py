#!/usr/bin/env python3
"""Build every generated artefact of the repository from tools/data.py.

Usage:
    python3 tools/build.py            write all generated files
    python3 tools/build.py --check    rebuild in a temporary folder and fail
                                      if any committed file is out of date

Standard library only. Output is deterministic: no clock, no randomness.
"""
import calendar
import csv
import io
import ipaddress
import json
import shutil
import sys
import tempfile
import uuid
from pathlib import Path
from xml.sax.saxutils import escape

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.dont_write_bytecode = True
import data as D  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
NS = uuid.UUID("3d6b1f0e-8c2a-4b7e-9f31-5a0c7e2d4b18")          # this dataset
NS_SCO = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")      # STIX 2.1 SCO namespace
DATE = D.META["date"]
TS = f"{DATE}T00:00:00.000Z"
UPDATED = D.META["updated"]
_REV = D.META["revised_utc"]                   # revision time, "YYYY-MM-DD HH:MM:SS"
TS_MOD = _REV.replace(" ", "T") + ".000Z"
TS_DEC13 = "2026-12-13T21:30:00.000Z"         # objects from the passive DNS research of 12-13 December
TS_DEC14 = "2026-12-14T21:00:00.000Z"         # objects from the VirusTotal research of 14 December
EPOCH = str(calendar.timegm(tuple(int(x) for x in _REV.replace("-", " ").replace(":", " ").split())))
AUTHOR = f'{D.META["author_en"]} ({D.META["x_handle"]})'
REPO_URL = D.META["repo_url"]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def det(kind, value):
    return str(uuid.uuid5(NS, f"{kind}:{value}"))


def zone_of(host):
    parts = host.split(".")
    return ".".join(parts[-2:])


ALL_ZONES = {**D.ZONE_SOA, **D.ZONE_SOA_2026}


def zone_operator(host):
    return "No-IP" if zone_of(host) in ALL_ZONES else "registrar (non-DDNS)"


def src_url(key):
    if key == "THIS":
        return REPO_URL
    return D.SOURCES[key]["url"]


def src_name(key):
    if key == "THIS":
        return "This repository (2026-12-11 observation)"
    s = D.SOURCES[key]
    return f'{s["publisher"]}, {s["date"]}'


def span_text(first, last):
    a, b = first[:10], last[:10]
    return a if a == b else f"{a} to {b}"


def pdns_rows_for(addr):
    return [r for r in D.PDNS if r[3] == addr and r[2] in ("A", "AAAA")]


def pdns_names(addr):
    return sorted({r[0] for r in pdns_rows_for(addr)})


def pdns_span(addr):
    rows = pdns_rows_for(addr)
    if not rows:
        return None
    return min(r[4] for r in rows), max(r[5] for r in rows)


def holder_at_time(addr):
    if addr in D.IPS:
        net, org = D.IPS[addr][4], D.IPS[addr][6]
        hist = D.NETBLOCK_HISTORY.get(net)
        if hist:
            return f'{hist["holder"]} ({hist["netname"]}, {hist["descr"]})'
        return org
    return D.PDNS_HOLDERS.get(addr, "")


def ip_profile(ip):
    """role, status, recommended action, confidence and comment for an address in D.IPS"""
    if ip in D.OA_SERVERS:
        o = D.OA_SERVERS[ip]
        return dict(kind="server", role=o["role"], status=o["status"], action=o["action"], conf=o["conf"],
                    comment=o["comment"])
    cluster, period, key, reg, net, netname, org, cc = D.IPS[ip]
    hist = D.NETBLOCK_HISTORY.get(net)
    names, span = pdns_names(ip), pdns_span(ip)
    lead = f"Passive DNS: {', '.join(names)} ({span_text(*span)}). " if names else ""
    if key == "GZEE":
        lead = "Listed in guardzoo-early-evidence from VirusTotal relations, undated. " + lead
    if ip == D.GZ_CURRENT_IP:
        return dict(kind="current", role="c2_current", status="OBSERVED", action="block_short_term", conf="medium",
                    comment=(f"A record of both GuardZoo C2 hostnames on 2026-12-11, before No-IP suspended the account; "
                             f"dynamic residential address ({netname}); short-lived"))
    if hist and hist["holder"] in D.VPN_HOLDERS:
        later = "" if hist["now"] == "unchanged" else f"; registered to {org} since {hist['valid_to']}"
        return dict(kind="vpn", role="vpn_exit_historical", status="HISTORICAL", action="context_only", conf="low",
                    comment=(f"{lead}Exit address of the {hist['holder']} VPN at the time ({hist['netname']}, "
                             f"'{hist['descr']}'), shared by the VPN's customers{later}; do not block"))
    if ip in D.SHARED_HOSTING:
        return dict(kind="shared", role="phishing_host_historical", status="HISTORICAL", action="context_only", conf="low",
                    comment=f"{lead}Shared web hosting ({org}, {cc}): {D.SHARED_HOSTING[ip]}; high collateral risk if blocked")
    if org.startswith("Public Telecommunication"):
        return dict(kind="yemennet", role="c2_historical", status="HISTORICAL", action="context_only", conf="low",
                    comment=f"{lead}Historical dynamic address in a shared YemenNet pool ({netname}); high collateral risk if blocked")
    return dict(kind="hosting", role="c2_historical", status="HISTORICAL", action="context_only", conf="low",
                comment=f"{lead}Historical hosting address ({org}, {cc}); likely reassigned since {period.split(' to ')[-1]}")


def vt_holder(addr):
    """(holder, kind) of an address in VirusTotal's resolution history"""
    if addr == "0.0.0.0":
        return "null route", "null"
    a = ipaddress.ip_address(addr)
    for net, (netname, org, cc) in D.ROTATING_NETBLOCKS.items():
        if a in ipaddress.ip_network(net):
            return f"{org} ({netname}, {cc})", "vpn_like"
    cands = [addr] if addr in D.IPS else [ip for ip, v in D.IPS.items() if a in ipaddress.ip_network(v[4])]
    if not cands:
        return "", ""
    v = D.IPS[cands[0]]
    hist = D.NETBLOCK_HISTORY.get(v[4])
    if hist:
        return f'{hist["holder"]} ({hist["netname"]}, {hist["descr"]})', ("vpn" if hist["holder"] in D.VPN_HOLDERS else "hosting")
    if v[6].startswith("Public Telecommunication"):
        return f"{v[6]} ({v[5]})", "yemennet"
    return f"{v[6]} ({v[5]})", "hosting"


def vt_set(host):
    if host in D.OA_2023_DOMAINS:
        return "published_2023"
    if host in D.OA_2024_DOMAINS:
        return "published_2024"
    if host in D.OA_2026_DOMAINS:
        return "new_2026"
    if host in D.OA_2026_LEADS:
        return "lead"
    return "other"


def vt_real(host):
    """VirusTotal rows of a hostname with a routable answer, oldest first"""
    return sorted((r for r in D.VT_RESOLUTIONS if r[0] == host and r[1] != "0.0.0.0"), key=lambda r: r[2])


def new_domain_rows():
    """(host, confidence, basis, is_lead) for the hostnames found through VirusTotal"""
    return ([(h, c, b, False) for h, (c, b) in D.OA_2026_DOMAINS.items()] +
            [(h, c, b, True) for h, (c, b) in D.OA_2026_LEADS.items()])


def new_samples():
    return [x for x in D.OA_VT_SAMPLES if x["set"] == "new"]


def endpoints():
    """{(address, port): [(sample, first_seen, hostname)]} from the sandbox runs"""
    out = {}
    for x in new_samples():
        for h, ip, port in x["c2"]:
            out.setdefault((ip, port), []).append((x["sha256"], x["first_seen"], h))
    return out


def years(dates):
    ys = sorted({d[:4] for d in dates})
    return ys[0] if len(ys) == 1 else f"{ys[0]}-{ys[-1]}"


def hunt_candidates():
    """(hostname, code, organisation, pattern) in a stable order"""
    return [(p.format(code=c), c, org, p) for c, org in D.HUNT_ORGS.items() for p in D.HUNT_PATTERNS]


class Writer:
    def __init__(self, root):
        self.root = Path(root)
        self.files = []

    def text(self, rel, content):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if not content.endswith("\n"):
            content += "\n"
        p.write_text(content, encoding="utf-8", newline="\n")
        self.files.append(rel)

    def json(self, rel, obj):
        self.text(rel, json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=False))

    def csv(self, rel, header, rows):
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)
        self.text(rel, buf.getvalue())


# ---------------------------------------------------------------------------
# domain inventory
# ---------------------------------------------------------------------------
def domain_rows():
    """(host, cluster, role, list_key, status, answer, ttl, window)"""
    rows = []
    for h, v in D.OA_2023_DOMAINS.items():
        rows.append((h, "OilAlpha", "c2", "RF2023", *v))
    for h, v in D.OA_2024_DOMAINS.items():
        rows.append((h, "OilAlpha", "c2", "RF2024", *v))
    for h, v in D.OA_2024_PHISHING.items():
        rows.append((h, "OilAlpha", "phishing", "RF2024", *v))
    for h, v in D.GZ_DOMAINS.items():
        rows.append((h, "GuardZoo", "c2", "LOOKOUT2024", *v))
    return rows


def window_text(w):
    if w == "1+2":
        return D.META["gz_snapshots"]
    return D.META["window_1"] if w == 1 else D.META["window_2"]


# ---------------------------------------------------------------------------
# unified IOC records
# ---------------------------------------------------------------------------
IOC_HEADER = ["indicator", "type", "cluster", "role", "period", "source", "source_url",
              "status_2026_12_11", "answer_2026_12_11", "followup_2026_12_12", "check_2026_12_14",
              "recommended_action", "confidence", "comment"]


def ioc_records():
    recs = []
    for host, cluster, role, key, status, ans, ttl, win in domain_rows():
        if cluster == "GuardZoo":
            action, conf = "block_and_alert", "high"
            comment = (f"Resolved to a YemenNet ADSL address on 2026-12-11 (TTL 60). No-IP suspended the account the same day "
                       f"after a report (ticket {D.NOIP_TICKET}); 0.0.0.0 on 2026-12-12. A lookup suggests an infected device")
            period = "2022-2026"
        elif role == "phishing":
            action, conf = "block", "high"
            comment = "Credential phishing portal impersonating aid organisations; NXDOMAIN on 2026-12-11"
            period = "2024"
        else:
            action, conf = "block", "high"
            comment = ("Record kept but null-routed to 0.0.0.0 on 2026-12-11; it can be re-pointed while the record exists"
                       if status == D.NULL_ROUTED else
                       "Record removed (NOERROR, empty answer) on 2026-12-11")
            period = "2022-2023" if key == "RF2023" else "2024"
        recs.append([host, "domain", cluster, role, period, src_name(key), src_url(key),
                     status, ans, action, conf, comment])

    for ip, (cluster, period, key, reg, net, netname, org, cc) in D.IPS.items():
        p = ip_profile(ip)
        recs.append([ip, "ipv4", cluster, p["role"], period, src_name(key), src_url(key),
                     p["status"], "", p["action"], p["conf"], p["comment"]])

    for h in D.OA_2023_SHA256:
        recs.append([h, "sha256", "OilAlpha", "sample", "2022-2023", src_name("RF2023"), src_url("RF2023"),
                     "", "", "block", "high", "SpyNote/SpyMax-based sample or related Windows RAT (Recorded Future)"])
    for h in D.OA_2024_SHA256:
        recs.append([h, "sha256", "OilAlpha", "sample", "2024", src_name("RF2024"), src_url("RF2024"),
                     "", "", "block", "high", "SpyMax/SpyNote-based sample (Recorded Future)"])
    for h in D.GZ_SHA256:
        recs.append([h, "sha256", "GuardZoo", "sample", "2019-2024", src_name("LOOKOUT2024"), src_url("LOOKOUT2024"),
                     "", "", "block", "high", "GuardZoo sample (Lookout)"])

    recs.append([D.GZ_CERT_SHA1, "x509_sha1", "GuardZoo", "c2_certificate", "2022-2024", src_name("LOOKOUT2024"),
                 src_url("LOOKOUT2024"), "", "", "alert", "medium", "Self-signed TLS certificate of the GuardZoo C2"])
    recs.append([D.GZ_URI, "uri_path", "GuardZoo", "c2_path", "2019-2023", src_name("LOOKOUT2024"),
                 src_url("LOOKOUT2024"), "", "", "hunt", "medium", "DEX update request; Lookout reports the feature was deprecated in April 2023"])

    for f in D.OA_2023_FILENAMES:
        recs.append([f, "filename", "OilAlpha", "lure", "2022-2023", src_name("RF2023"), src_url("RF2023"),
                     "", "", "context_only", "medium", "Lure file name"])
    for f in D.OA_2024_FILENAMES:
        recs.append([f, "filename", "OilAlpha", "lure", "2024", src_name("RF2024"), src_url("RF2024"),
                     "", "", "context_only", "medium", "Lure file name"])

    # 2024-2026 activity from VirusTotal
    vt = (src_name("VT2026"), src_url("VT2026"))
    for host, conf, basis, lead in new_domain_rows():
        real = vt_real(host)
        recs.append([host, "domain", "OilAlpha", "c2_lead" if lead else "c2", years([r[2] for r in real]), *vt,
                     "", "", "hunt" if lead else "block", conf,
                     f"{basis}. VirusTotal last saw a routable answer on {real[-1][2][:10]}"])
    for x in new_samples():
        c2 = "; ".join(f"{h + ' -> ' if h else ''}{ip}:{port}" for h, ip, port in x["c2"])
        recs.append([x["sha256"], "sha256", "OilAlpha", "sample", x["first_seen"][:4], *vt, "", "", "block", x["confidence"],
                     f"SpyNote/SpyMax build {x['package']} {x['version']}, first seen on VirusTotal {x['first_seen']} UTC; "
                     f"C2 {c2}. {x['basis']}"])
    for sha, first, names, ftype in D.RELATED_WINDOWS:
        recs.append([sha, "sha256", "OilAlpha", "related_windows_file", first[:4], *vt, "", "", "hunt", "low",
                     f"{ftype} ({names}); its sandbox run looked up wineversion.pointto.us on {first[:10]}, when that "
                     "hostname pointed to an OilAlpha server; link not confirmed"])
    certs = {}
    for x in new_samples():
        certs.setdefault(x["cert_sha1"], []).append(x)
    for c, xs in certs.items():
        recs.append([c, "x509_sha1", "OilAlpha", "apk_signing_certificate", years([x["first_seen"] for x in xs]), *vt,
                     "", "", "hunt", "low",
                     "APK signing certificate of " + ", ".join(x["sha256"][:8] for x in xs) +
                     "; how common it is outside OilAlpha has not been checked"])
    for x in D.OA_VT_SAMPLES:
        recs.append([x["package"], "app_id", "OilAlpha", "android_package", x["first_seen"][:4], *vt, "", "", "alert", "high",
                     f"Package name of {'the new build' if x['set'] == 'new' else 'the published sample'} {x['sha256'][:8]}"
                     + (f" ({x['label']})" if x["label"] else "") + "; flag it on any phone"])
    for (ip, port), uses in endpoints().items():
        recent = D.OA_SERVERS[ip]["status"] == "RECENT"
        recs.append([f"{ip}:{port}", "ipv4_port", "OilAlpha", "c2_endpoint", years([u[1] for u in uses]), *vt, "", "",
                     "block_short_term" if recent else "context_only", "high" if recent else "medium",
                     ("TCP C2 in the sandbox runs of " if len(uses) > 1 else "TCP C2 in the sandbox run of ") + ", ".join(
                         f"{sha[:8]} ({first[:10]}{', via ' + h if h else ', no DNS lookup'})" for sha, first, h in uses)])
    for name, key, period in D.OA_2026_FILENAMES:
        recs.append([name, "filename", "OilAlpha", "lure", period, src_name(key), src_url(key), "", "", "context_only", "medium",
                     "Lure file name" if key != "VT2026" else "File name of a sample on VirusTotal"])
    for r in recs:
        fu = D.FOLLOWUP.get(r[0])
        r.insert(9, f"{fu[0]} {fu[1]} (TTL {fu[2]})" if fu else "")
        ck = D.CHECK_2026.get(r[0])
        r.insert(10, "" if not ck else (f"{ck[0]} {ck[1]} (TTL {ck[2]})" if ck[1] else ck[0]))
    return recs


# ---------------------------------------------------------------------------
# writers: IOCs and observations
# ---------------------------------------------------------------------------
def write_iocs(w):
    recs = ioc_records()
    w.csv("iocs/iocs.csv", IOC_HEADER, recs)
    w.json("iocs/iocs.json", {
        "title": D.META["title_en"],
        "author": AUTHOR,
        "tlp": D.META["tlp"],
        "date": DATE,
        "updated": UPDATED,
        "version": D.META["version"],
        "count": len(recs),
        "indicators": [dict(zip(IOC_HEADER, r)) for r in recs],
    })
    oa_c2 = [h for h in D.OA_2023_DOMAINS] + [h for h in D.OA_2024_DOMAINS]
    w.text("iocs/oilalpha/domains_c2.txt", "\n".join(oa_c2))
    w.text("iocs/oilalpha/domains_c2_2026.txt", "\n".join(D.OA_2026_DOMAINS))
    w.text("iocs/oilalpha/domains_phishing.txt", "\n".join(D.OA_2024_PHISHING))
    w.text("iocs/oilalpha/ipv4_historical.txt", "\n".join(ip for ip, v in D.IPS.items() if v[0] == "OilAlpha"))
    w.text("iocs/oilalpha/c2_endpoints.txt", "\n".join(f"{ip}:{port}" for ip, port in endpoints()))
    w.text("iocs/oilalpha/sha256.txt", "\n".join(D.OA_2023_SHA256 + D.OA_2024_SHA256 + [x["sha256"] for x in new_samples()]))
    w.text("iocs/oilalpha/app_ids.txt", "\n".join(x["package"] for x in D.OA_VT_SAMPLES))
    w.text("iocs/oilalpha/lure_filenames.txt", "\n".join(D.OA_2023_FILENAMES + D.OA_2024_FILENAMES +
                                                         [n for n, *_ in D.OA_2026_FILENAMES]))
    w.text("hunting/leads.txt", "\n".join(
        ["# OilAlpha leads (one weak link): watched daily, not blocked. Generated by tools/build.py from tools/data.py"] +
        list(D.OA_2026_LEADS)))
    w.text("iocs/guardzoo/domains_c2.txt", "\n".join(D.GZ_DOMAINS))
    w.text("iocs/guardzoo/ipv4.txt", "\n".join(ip for ip, v in D.IPS.items() if v[0] == "GuardZoo"))
    w.text("iocs/guardzoo/sha256.txt", "\n".join(D.GZ_SHA256))
    w.text("iocs/guardzoo/x509_sha1.txt", D.GZ_CERT_SHA1)
    w.text("iocs/guardzoo/uri_paths.txt", D.GZ_URI)


def write_observations(w):
    rows = []
    for host, cluster, role, key, status, ans, ttl, win in domain_rows():
        z = zone_of(host)
        rows.append([host, cluster, role, D.SOURCES[key]["publisher"] + " " + D.SOURCES[key]["date"][:4],
                     z, "No-IP" if z in D.ZONE_SOA else "registrar (non-DDNS)",
                     status, ans, "" if ttl is None else ttl, window_text(win), D.META["resolver"]])
    w.csv("observations/dns_2026-12-11.csv",
          ["hostname", "cluster", "role", "published_in", "zone", "zone_operator", "status",
           "answer", "ttl", "observed_utc", "resolver"], rows)

    ctl = [[z, f"{D.CONTROL_LABEL}.{z}", "NOERROR (empty answer)", soa, f"hostmaster.{soa.split('.', 1)[1]}",
            D.META["window_2"]] for z, soa in D.ZONE_SOA.items()]
    w.csv("observations/dns_zone_controls_2026-12-11.csv",
          ["zone", "control_query", "result", "soa_primary", "soa_hostmaster", "observed_utc"], ctl)

    allv = {**D.OA_2023_DOMAINS, **D.OA_2024_DOMAINS, **D.GZ_DOMAINS}
    fu = []
    for host, (status, ans, ttl) in D.FOLLOWUP.items():
        s0, a0, t0, _ = allv[host]
        fu.append([host, "GuardZoo" if host in D.GZ_DOMAINS else "OilAlpha", s0, a0, t0, status, ans, ttl,
                   D.META["followup"], D.META["resolver"], "unique random_padding value per query, no cached copy"])
    w.csv("observations/dns_2026-12-12_followup.csv",
          ["hostname", "cluster", "status_2026_12_11", "answer_2026_12_11", "ttl_2026_12_11",
           "status_2026_12_12", "answer_2026_12_12", "ttl_2026_12_12", "observed_utc", "resolver", "note"], fu)

    rd = [[ip, v[0], v[1], src_name(v[2]), v[3], v[4], v[5], v[6], v[7], holder_at_time(ip),
           "2026-12-12" if v[2] == "MNEMONIC" else "2026-12-11"] for ip, v in D.IPS.items()]
    w.csv("observations/rdap_2026-12-11.csv",
          ["ip", "cluster", "period_used", "reported_by", "registry", "netblock", "netname", "organisation", "country",
           "holder_at_time_of_use", "rdap_checked"], rd)

    # passive DNS history (mnemonic)
    pd = [[q, c, rr, a, f, l, n, "record", holder_at_time(a)] for q, c, rr, a, f, l, n in D.PDNS]
    pd += [[q, "OilAlpha", "", "", "", "", 0, "not found", ""] for q in D.PDNS_NOT_FOUND]
    w.csv("observations/pdns_mnemonic_2026-12-12.csv",
          ["query", "cluster", "rrtype", "answer", "first_seen_utc", "last_seen_utc", "times_seen", "result",
           "answer_holder_at_time"], pd)
    w.csv("observations/pdns_reverse_2026-12-12.csv", ["address", "cluster", "records", "finding"],
          [list(r) for r in D.PDNS_REVERSE])
    w.csv("observations/ripe_history_2026-12-12.csv",
          ["netblock", "holder", "org_handle", "netname", "descr", "valid_from", "valid_to", "ripe_version", "registration_now"],
          [[n, h["holder"], h["org_handle"], h["netname"], h["descr"], h["valid_from"], h["valid_to"], h["ripe_version"], h["now"]]
           for n, h in D.NETBLOCK_HISTORY.items()])
    w.csv("observations/internetdb_2026-12-12.csv", ["ip", "cluster", "result", "note"], [list(r) for r in D.INTERNETDB])

    # full re-check of 13 December
    before = {}
    for h, (st, *_rest) in {**D.OA_2023_DOMAINS, **D.OA_2024_DOMAINS}.items():
        before[h] = ("OilAlpha", "tracked", st if isinstance(st, str) else st[0])
    for h in D.OA_2024_PHISHING:
        before[h] = ("OilAlpha", "tracked", D.NXDOMAIN)
    for h in D.GZ_DOMAINS:
        before[h] = ("GuardZoo", "tracked", D.FOLLOWUP[h][0])
    for h, *_ in hunt_candidates():
        before[h] = ("candidate", "candidate", D.HUNT_RESULT[0])
    rc = []
    for h, (st, ans, ttl) in D.RECHECK.items():
        cl, kind, prev = before[h]
        rc.append([h, cl, kind, prev, st, ans, "" if ttl is None else ttl, "yes" if st != prev else "no",
                   D.META["recheck"], D.META["resolver"]])
    w.csv("observations/dns_2026-12-13_recheck.csv",
          ["hostname", "cluster", "set", "status_before", "status_2026_12_13", "answer", "ttl", "changed",
           "observed_utc", "resolver"], rc)

    # naming-pattern hunt
    st, ans, ttl = D.HUNT_RESULT
    w.csv("observations/candidates_2026-12-12.csv",
          ["hostname", "org_code", "organisation", "pattern", "zone", "status", "answer", "observed_utc", "resolver"],
          [[h, c, org, p, zone_of(h), st, ans, D.META["research_window"], D.META["resolver"]]
           for h, c, org, p in hunt_candidates()])
    w.text("hunting/candidates.txt", "\n".join(
        ["# OilAlpha naming-pattern candidates, generated by tools/build.py from tools/data.py"] +
        [h for h, *_ in hunt_candidates()]))

    # DNS check of the new hostnames and their zones
    w.csv("observations/dns_2026-12-14.csv",
          ["hostname", "cluster", "set", "confidence", "zone", "zone_operator", "status", "answer", "ttl",
           "observed_utc", "resolver"],
          [[h, "OilAlpha", "lead" if lead else "new_2026", conf, zone_of(h), zone_operator(h), *D.CHECK_2026[h][:2],
            "" if D.CHECK_2026[h][2] is None else D.CHECK_2026[h][2], D.META["check_2026"], D.META["resolver"]]
           for h, conf, _, lead in new_domain_rows()])
    w.csv("observations/dns_zone_controls_2026-12-14.csv",
          ["zone", "control_query", "result", "soa_primary", "soa_hostmaster", "observed_utc"],
          [[z, f"{D.CONTROL_LABEL}.{z}", "NOERROR (empty answer)", soa, f"hostmaster.{soa.split('.', 1)[1]}",
            D.META["check_2026"]] for z, soa in D.ZONE_SOA_2026.items()])

    # VirusTotal resolution history, servers, samples and dropped modules
    w.csv("observations/vt_resolutions_2026-12-14.csv",
          ["hostname", "set", "address", "last_seen_utc", "address_holder", "holder_kind"],
          [[h, vt_set(h), a, d, *vt_holder(a)] for h, a, d in D.VT_RESOLUTIONS])
    srv = []
    for ip, o in D.OA_SERVERS.items():
        rows = [r for r in D.VT_RESOLUTIONS if r[1] == ip]
        pub = sorted({r[0] for r in rows if vt_set(r[0]).startswith("published")})
        new = sorted({r[0] for r in rows if vt_set(r[0]) in ("new_2026", "lead")})
        ports = sorted({port for (a, port) in endpoints() if a == ip})
        un = D.VT_UNRELATED.get(ip)
        srv.append([ip, D.IPS[ip][6], D.IPS[ip][4], D.IPS[ip][5], o["first"], o["last"], len(pub), len(new),
                    " ".join(new), " ".join(str(x) for x in ports),
                    (f"{un[0]} ({un[1]} to {un[2]})" if un else "0") if ip in D.VT_PIVOTED else "not queried",
                    o["status"], o["action"]])
    w.csv("observations/vt_servers_2026-12-14.csv",
          ["address", "organisation", "netblock", "netname", "first_evidence", "last_evidence", "published_hostnames",
           "new_hostnames", "new_hostname_list", "sandbox_tcp_ports", "unrelated_names_before", "status", "recommended_action"],
          srv)
    sm = []
    for x in D.OA_VT_SAMPLES:
        sm.append([x["sha256"], x["md5"], x["sha1"], x["set"], "Android", x["first_seen"], x["size"], x["package"],
                   x["version"], x["label"], "; ".join(x["names"]), x["cert_sha1"],
                   "; ".join(f"{h + ' -> ' if h else ''}{ip}:{port}" for h, ip, port in x["c2"]),
                   "; ".join(x["artefacts"]), " ".join(x["dex"]), x["confidence"], x["basis"]])
    for sha, first, names, ftype in D.RELATED_WINDOWS:
        sm.append([sha, "", "", "related", "Windows", first, "", "", "", "", names, "", "wineversion.pointto.us", "", "",
                   "low", "Looked up wineversion.pointto.us when it pointed to an OilAlpha server"])
    w.csv("observations/vt_samples_2026-12-14.csv",
          ["sha256", "md5", "sha1", "set", "platform", "first_seen_utc", "size_bytes", "package", "version", "app_label",
           "file_names", "signing_cert_sha1", "c2_in_sandbox", "files_written_to_shared_storage", "bundled_dex_sha256",
           "confidence", "basis"], sm)
    w.csv("observations/vt_dropped_modules_2026-12-14.csv",
          ["sha256", "dropped_by_oilalpha_builds", "files_that_dropped_it_on_virustotal", "classes_dex_bytes", "checked_utc", "status"],
          [[h, " ".join(x["sha256"][:8] for x in new_samples()), n, dex, D.DROPPED_CHECKED,
            "SpyNote/SpyMax runtime module: identifies the family, not OilAlpha; not an indicator"]
           for h, (n, dex) in D.DROPPED_MODULES.items()])
    w.csv("hunting/device_artifacts.csv", ["path", "seen_in", "scope"], [list(r) for r in D.DEVICE_ARTEFACTS])


def write_takedowns(w):
    from datetime import datetime
    rows = []
    for t in D.TAKEDOWNS:
        fmt = "%Y-%m-%dT%H:%M:%SZ"
        hours = (datetime.strptime(t["response_utc"], fmt) - datetime.strptime(t["reported_utc"], fmt)).total_seconds() / 3600
        rows.append([t["id"], t["cluster"], t["targets"], t["provider"], t["channel"], t["ticket"], t["evidence"],
                     t["reported_utc"], t["response_utc"], f"{hours:.1f}", t["outcome"], t["verified_utc"],
                     t["verification"], t["notes"], t.get("rechecked_utc", ""), t.get("recheck", "")])
    w.csv("takedowns/ledger.csv",
          ["id", "cluster", "targets", "provider", "channel", "ticket", "evidence", "reported_utc", "response_utc",
           "hours_to_action", "outcome", "verified_utc", "verification", "notes", "rechecked_utc", "recheck"], rows)


# ---------------------------------------------------------------------------
# detection content
# ---------------------------------------------------------------------------
def all_block_domains():
    return sorted(set(list(D.OA_2023_DOMAINS) + list(D.OA_2024_DOMAINS) + list(D.OA_2026_DOMAINS) +
                      list(D.OA_2024_PHISHING) + list(D.GZ_DOMAINS)))


def write_blocklists(w):
    doms = all_block_domains()
    head = [f"# OilAlpha and GuardZoo domains, {DATE}, TLP:CLEAR",
            f"# {REPO_URL}", f"# {len(doms)} domains"]
    w.text("detection/blocklists/domains.txt", "\n".join(head + doms))
    w.text("detection/blocklists/hosts.txt", "\n".join(head + [f"0.0.0.0 {d}" for d in doms]))
    rpz = ["; OilAlpha and GuardZoo response policy zone, TLP:CLEAR", f"; {REPO_URL}",
           "$TTL 300",
           f"@ IN SOA localhost. hostmaster.localhost. {UPDATED.replace('-', '')}01 3600 600 86400 300",
           "@ IN NS localhost."]
    for d in doms:
        rpz.append(f"{d} CNAME .")
        rpz.append(f"*.{d} CNAME .")
    w.text("detection/blocklists/rpz.zone", "\n".join(rpz))
    unb = ["# OilAlpha and GuardZoo, unbound local-zone entries, TLP:CLEAR", "server:"]
    unb += [f'    local-zone: "{d}." always_nxdomain' for d in doms]
    w.text("detection/blocklists/unbound.conf", "\n".join(unb))


def write_yara(w):
    oa = list(D.OA_2023_DOMAINS) + list(D.OA_2024_DOMAINS) + list(D.OA_2026_DOMAINS)
    oa_strings = "\n".join(f'        $h{i:02d} = "{h}" ascii wide nocase' for i, h in enumerate(oa, 1))
    gz_strings = "\n".join(f'        $h{i} = "{h}" ascii wide nocase' for i, h in enumerate(D.GZ_DOMAINS, 1))
    magic = ("(uint32(0) == 0x04034b50 or uint32(0) == 0x0a786564 or uint32(0) == 0x000c0002)")
    rules = f'''/*
    OilAlpha and GuardZoo: C2 hostname strings
    Author : {AUTHOR}
    Date   : {DATE}
    TLP    : CLEAR
    License: CC BY 4.0
    Repo   : {REPO_URL}

    Scope. The rules match published C2 hostnames inside Android packages
    (ZIP), DEX files and compiled resource tables (resources.arsc).
    Strings inside DEX files are compressed in the APK, so scan unpacked
    content as well as the APK:

        unzip -o sample.apk -d sample_unpacked
        yara -r oilalpha_guardzoo.yar sample.apk sample_unpacked

    Builds that encode or download their C2 host at runtime will not
    match. Use the DNS rules and behaviour detection alongside.
*/

rule OilAlpha_SpyNote_C2_Hostnames
{{
    meta:
        description = "Android package, DEX or resource table containing an OilAlpha C2 hostname (published in 2023 and 2024, or linked to the 2025-2026 servers)"
        author = "{AUTHOR}"
        date = "{DATE}"
        reference = "{D.SOURCES["RF2023"]["url"]}"
        reference2 = "{D.SOURCES["RF2024"]["url"]}"
        tlp = "CLEAR"
        license = "CC BY 4.0"
    strings:
{oa_strings}
    condition:
        filesize < 50MB and {magic} and any of ($h*)
}}

rule GuardZoo_C2_Hostnames
{{
    meta:
        description = "Android package, DEX or resource table containing a GuardZoo C2 hostname or its DEX update path"
        author = "{AUTHOR}"
        date = "{DATE}"
        reference = "{D.SOURCES["LOOKOUT2024"]["url"]}"
        reference2 = "{D.SOURCES["GZEE"]["url"]}"
        tlp = "CLEAR"
        license = "CC BY 4.0"
    strings:
{gz_strings}
        $p1 = "updateApp?dexfile=" ascii wide
    condition:
        filesize < 50MB and {magic} and any of them
}}
'''
    w.text("detection/yara/oilalpha_guardzoo.yar", rules)


def sigma_rule(title, rid, desc, logsource, selection_key, values, refs, level, fps):
    desc = desc.replace("'", "''")
    vals = "\n".join(f"            - '{v}'" for v in values)
    refs_s = "\n".join(f"    - {r}" for r in refs)
    ls = "\n".join(f"    {k}: {v}" for k, v in logsource.items())
    fp = "\n".join(f"    - {f}" for f in fps)
    return f"""title: {title}
id: {rid}
status: experimental
description: '{desc}'
references:
{refs_s}
author: {AUTHOR}
date: {DATE}
tags:
    - attack.command-and-control
    - attack.t1568
    - detection.emerging-threats
logsource:
{ls}
detection:
    selection:
        {selection_key}:
{vals}
    condition: selection
falsepositives:
{fp}
level: {level}
"""


def write_sigma(w):
    refs_oa = [D.SOURCES["RF2023"]["url"], D.SOURCES["RF2024"]["url"], REPO_URL]
    refs_gz = [D.SOURCES["LOOKOUT2024"]["url"], D.SOURCES["GZEE"]["url"], REPO_URL]
    oa = list(D.OA_2023_DOMAINS) + list(D.OA_2024_DOMAINS) + list(D.OA_2026_DOMAINS) + list(D.OA_2024_PHISHING)
    w.text("detection/sigma/dns_query_oilalpha_domains.yml", sigma_rule(
        "DNS Query for OilAlpha C2 or Phishing Domain", det("sigma", "oilalpha-dns"),
        "Detects DNS resolution of command-and-control or phishing domains attributed to OilAlpha (TAG-62) by Recorded Future in 2023 and 2024, and of hostnames this dataset links to OilAlpha servers of 2025 and 2026. The records were null-routed in October 2026, but they can be re-pointed while they exist.",
        {"category": "dns"}, "query|endswith", oa, refs_oa, "high",
        ["Security researchers and threat intelligence tooling resolving the indicators"]))
    w.text("detection/sigma/dns_query_guardzoo_domains.yml", sigma_rule(
        "DNS Query for GuardZoo C2 Domain", det("sigma", "guardzoo-dns"),
        "Detects DNS resolution of the GuardZoo command-and-control hostnames published by Lookout in July 2024. Both hostnames still resolved to a YemenNet ADSL address on 11 December 2026.",
        {"category": "dns"}, "query|endswith", list(D.GZ_DOMAINS), refs_gz, "critical",
        ["Security researchers and threat intelligence tooling resolving the indicators"]))
    w.text("detection/sigma/proxy_guardzoo_dex_update.yml", sigma_rule(
        "GuardZoo DEX Update Request", det("sigma", "guardzoo-proxy"),
        "Detects the HTTP request GuardZoo used to download additional DEX code from its command-and-control server, visible on TLS-inspecting proxies. Lookout reports the feature was deprecated in April 2023 but the code remains in the base app.",
        {"category": "proxy"}, "c-uri|contains", ["/updateApp?dexfile=classes.dex"], refs_gz, "high",
        ["Unlikely"]))


def write_suricata(w):
    lines = [f"# OilAlpha and GuardZoo Suricata rules, {DATE}, TLP:CLEAR",
             f"# Author: {AUTHOR}", f"# {REPO_URL}",
             "# Requires Suricata 6 or later (dotprefix transform). SID range 1960001-1960099.", ""]
    sid = 1960001
    ref = REPO_URL.replace("https://", "")
    for host in D.GZ_DOMAINS:
        lines.append(f'alert dns $HOME_NET any -> any any (msg:"GuardZoo C2 domain lookup ({host})"; '
                     f'dns.query; dotprefix; content:".{host}"; nocase; endswith; reference:url,{ref}; '
                     f'classtype:trojan-activity; priority:1; sid:{sid}; rev:1; '
                     f'metadata:created_at 2026_12_11, malware_family GuardZoo, status live_2026_12_11;)')
        sid += 1
    lines.append(f'alert tls $EXTERNAL_NET any -> $HOME_NET any (msg:"GuardZoo C2 self-signed certificate"; '
                 f'tls.cert_fingerprint; content:"{":".join(D.GZ_CERT_SHA1[i:i+2] for i in range(0, 40, 2))}"; '
                 f'reference:url,{ref}; classtype:trojan-activity; priority:1; sid:{sid}; rev:1; '
                 f'metadata:created_at 2026_12_11, malware_family GuardZoo;)')
    sid += 1
    for host in list(D.OA_2023_DOMAINS) + list(D.OA_2024_DOMAINS):
        lines.append(f'alert dns $HOME_NET any -> any any (msg:"OilAlpha C2 domain lookup ({host})"; '
                     f'dns.query; dotprefix; content:".{host}"; nocase; endswith; reference:url,{ref}; '
                     f'classtype:trojan-activity; sid:{sid}; rev:1; '
                     f'metadata:created_at 2026_12_11, malware_family SpyNote, threat_actor OilAlpha;)')
        sid += 1
    for host in D.OA_2024_PHISHING:
        lines.append(f'alert dns $HOME_NET any -> any any (msg:"OilAlpha credential phishing domain lookup ({host})"; '
                     f'dns.query; dotprefix; content:".{host}"; nocase; endswith; reference:url,{ref}; '
                     f'classtype:bad-unknown; sid:{sid}; rev:1; '
                     f'metadata:created_at 2026_12_11, threat_actor OilAlpha;)')
        sid += 1
    # hostnames and C2 endpoints of 2026
    for host, (conf, _) in D.OA_2026_DOMAINS.items():
        lines.append(f'alert dns $HOME_NET any -> any any (msg:"OilAlpha C2 domain lookup, 2026 ({host})"; '
                     f'dns.query; dotprefix; content:".{host}"; nocase; endswith; reference:url,{ref}; '
                     f'classtype:trojan-activity; sid:{sid}; rev:1; '
                     f'metadata:created_at 2026_12_14, malware_family SpyNote, threat_actor OilAlpha, confidence {conf.capitalize()};)')
        sid += 1
    for (ip, port), uses in endpoints().items():
        if D.OA_SERVERS[ip]["status"] != "RECENT":
            continue
        lines.append(f'alert tcp $HOME_NET any -> {ip} {port} (msg:"OilAlpha SpyNote C2 connection attempt ({ip}:{port})"; '
                     f'flags:S,12; reference:url,{ref}; classtype:trojan-activity; sid:{sid}; rev:1; '
                     f'metadata:created_at 2026_12_14, malware_family SpyNote, threat_actor OilAlpha;)')
        sid += 1
    w.text("detection/suricata/oilalpha_guardzoo.rules", "\n".join(lines))


# ---------------------------------------------------------------------------
# STIX 2.1
# ---------------------------------------------------------------------------
def sco_id(kind, value):
    contrib = json.dumps({"value": value}, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    return f"{kind}--{uuid.uuid5(NS_SCO, contrib)}"


def write_stix(w):
    tlp = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
    ident_id = f"identity--{det('identity', 'mijlad')}"
    base = {"spec_version": "2.1", "created": TS, "modified": TS_MOD,
            "created_by_ref": ident_id, "object_marking_refs": [tlp]}
    new = {**base, "created": TS_DEC13}        # objects from the research of 12-13 December
    m14 = {**base, "created": TS_DEC14}        # objects from the research of 14 December
    objs = [
        {"type": "marking-definition", "spec_version": "2.1", "id": tlp,
         "created": "2017-01-20T00:00:00.000Z", "definition_type": "tlp",
         "name": "TLP:WHITE", "definition": {"tlp": "white"}},
        {"type": "identity", "spec_version": "2.1", "id": ident_id, "created": TS, "modified": TS_MOD,
         "name": D.META["author_en"], "identity_class": "individual",
         "contact_information": D.META["x_url"]},
    ]

    def sdo(kind, key, _meta=None, **props):
        o = {"type": kind, "id": f"{kind}--{det(kind, key)}", **(_meta or base), **props}
        objs.append(o)
        return o["id"]

    def rel(src, rtype, tgt, _meta=None, **props):
        return sdo("relationship", f"{src}|{rtype}|{tgt}", _meta, relationship_type=rtype,
                   source_ref=src, target_ref=tgt, **props)

    def stix_ts(t, plus_seconds=0):
        from datetime import datetime, timedelta
        d = datetime.strptime(t, "%Y-%m-%d %H:%M:%S") + timedelta(seconds=plus_seconds)
        return d.strftime("%Y-%m-%dT%H:%M:%S.000Z")

    sco_seen = set()

    def sco(kind, value):
        i = sco_id(kind, value)
        if i not in sco_seen:
            sco_seen.add(i)
            objs.append({"type": kind, "spec_version": "2.1", "id": i, "value": value})
        return i

    oa = sdo("intrusion-set", "OilAlpha", name="OilAlpha", aliases=["TAG-62", "TAG-41"],
             description="Likely pro-Houthi mobile espionage group targeting humanitarian, media and political entities connected to Yemen (Recorded Future, 2023). Reported active in 2026 by FalconFeeds.",
             first_seen="2022-04-01T00:00:00.000Z")
    gz = sdo("intrusion-set", "GuardZoo-operator", name="GuardZoo operator",
             description="Unnamed Houthi-aligned actor operating GuardZoo against military personnel in the Middle East (Lookout, 2024).",
             first_seen="2019-10-01T00:00:00.000Z")
    spy = sdo("malware", "SpyNote", name="SpyNote", aliases=["SpyMax"], is_family=True,
              malware_types=["remote-access-trojan", "spyware"],
              description="Commodity Android remote access trojan used by OilAlpha.")
    gzm = sdo("malware", "GuardZoo", name="GuardZoo", is_family=True, malware_types=["spyware"],
              description="Android surveillanceware built on the leaked Dendroid RAT with substantial changes (Lookout, 2024).")
    den = sdo("malware", "Dendroid", name="Dendroid", is_family=True, malware_types=["remote-access-trojan"],
              description="Commodity Android RAT whose source code leaked publicly.")
    rel(oa, "uses", spy)
    rel(gz, "uses", gzm)
    rel(gzm, "variant-of", den)

    gz_infra = sdo("infrastructure", "GuardZoo-C2", name="GuardZoo C2 on No-IP dynamic DNS",
                   infrastructure_types=["command-and-control"],
                   description=f"Both C2 hostnames published by Lookout resolved to 78.137.67.222 (YEMEN-NET-ADSL-POOL26_1, Public Telecommunication Corporation) on 2026-12-11. After a report the same day, No-IP suspended the account (ticket {D.NOIP_TICKET}); both hostnames answered 0.0.0.0 (TTL 360) on 2026-12-12.")
    oa_infra = sdo("infrastructure", "OilAlpha-C2", name="OilAlpha historical C2 on No-IP dynamic DNS",
                   infrastructure_types=["command-and-control"],
                   description="50 C2 hostnames published by Recorded Future in 2023 and 2024. On 2026-12-11, 47 answered 0.0.0.0 (TTL 360) and 3 had no record. The 0.0.0.0, TTL 360 answer matches what No-IP returned for the GuardZoo hostnames once it suspended that account.")
    rel(gz, "uses", gz_infra)
    rel(oa, "uses", oa_infra)

    ip_sco = sco("ipv4-addr", D.GZ_CURRENT_IP)
    for host in D.GZ_DOMAINS:
        dom = sco("domain-name", host)
        rel(gz_infra, "consists-of", dom)
        rel(dom, "resolves-to", ip_sco, start_time="2026-12-11T01:32:00.000Z",
            stop_time="2026-12-11T03:13:00.000Z",
            description="Observed through Google Public DNS at 01:32 and 03:13 UTC, TTL 60.")
    rel(gz_infra, "consists-of", ip_sco)
    gz_dom_ids = [sco_id("domain-name", h) for h in D.GZ_DOMAINS]
    objs.append({"type": "note", "id": f"note--{det('note', 'noip-takedown')}", **{**base, "created": "2026-12-12T01:51:00.000Z",
                 "modified": "2026-12-12T01:51:00.000Z"},
                 "abstract": "No-IP suspended the GuardZoo dynamic-DNS account",
                 "content": (f"Reported to No-IP abuse on 2026-12-11 03:00 UTC (ticket {D.NOIP_TICKET}). No-IP replied at 15:09 UTC "
                             "that the offending account(s) were suspended. On 2026-12-12 01:51 UTC both hostnames answered 0.0.0.0 with TTL 360."),
                 "authors": [D.META["author_en"]],
                 "object_refs": [gz_infra] + gz_dom_ids})

    # OilAlpha C2 server on DigitalOcean, 2024-2025 (passive DNS and VirusTotal)
    do_ip = "142.93.238.243"
    do_rows = [r for r in D.PDNS if r[3] == do_ip]
    first, last = pdns_span(do_ip)
    o24 = D.OA_SERVERS[do_ip]
    do_infra = sdo("infrastructure", "OilAlpha-DO-2024", new, name="OilAlpha C2 server on DigitalOcean, 2024-2025",
                   infrastructure_types=["command-and-control"],
                   first_seen=o24["first"] + "T00:00:00.000Z", last_seen=o24["last"] + "T23:59:59.000Z",
                   description=("Passive DNS (mnemonic) shows three hostnames from Recorded Future's 2024 list on one DigitalOcean "
                                f"address, {do_ip}, between {first[:10]} and {last[:10]}: "
                                + ", ".join(sorted({r[0] for r in do_rows})) +
                                ". VirusTotal widens this: " + o24["comment"] +
                                ". It is a historical indicator only."))
    rel(oa, "uses", do_infra, new)
    do_sco = sco("ipv4-addr", do_ip)
    rel(do_infra, "consists-of", do_sco, new)
    for q, c, rr, a, f, l, n in do_rows:
        d = sco("domain-name", q)
        rel(do_infra, "consists-of", d, new)
        rel(d, "resolves-to", do_sco, new, start_time=stix_ts(f), stop_time=stix_ts(l, 1),
            description=f"Passive DNS (mnemonic): seen {n} time(s), first {f} UTC, last {l} UTC.")
    rc_counts = {}
    for st, *_ in D.RECHECK.values():
        rc_counts[st] = rc_counts.get(st, 0) + 1
    objs.append({"type": "note", "id": f"note--{det('note', 'recheck-2026-12-13')}",
                 **{**base, "created": "2026-12-13T21:04:00.000Z", "modified": "2026-12-13T21:04:00.000Z"},
                 "abstract": "Re-check before publication: the GuardZoo account is still suspended",
                 "content": (f"On 2026-12-13 between 20:58 and 21:04 UTC all {len(D.RECHECK)} tracked hostnames and "
                             "naming-pattern candidates were resolved again through Google Public DNS. Both GuardZoo "
                             "hostnames still answered 0.0.0.0 (TTL 360). Totals: "
                             f"{rc_counts.get(D.NULL_ROUTED, 0)} null-routed, {rc_counts.get(D.NO_RECORD, 0)} with no record, "
                             f"{rc_counts.get(D.NXDOMAIN, 0)} NXDOMAIN, none resolving. Nothing had changed since the checks of 11 and 12 December."),
                 "authors": [D.META["author_en"]],
                 "object_refs": [gz_infra, oa_infra]})
    vpn_ips = [ip for ip, v in D.IPS.items() if D.NETBLOCK_HISTORY.get(v[4], {}).get("holder") in D.VPN_HOLDERS]
    objs.append({"type": "note", "id": f"note--{det('note', 'oilalpha-vpn-exits')}", **new,
                 "abstract": "OilAlpha updated its dynamic-DNS records from VPN exit addresses",
                 "content": (f"{len(vpn_ips)} French addresses linked to OilAlpha (two in Recorded Future's 2024 list, the rest "
                             "seen for hilan77112.ddns.net in passive DNS in 2023) sit in netblocks that the RIPE Database "
                             "recorded as IPjetable 'Dynamic IP Pool' at the time. IPjetable was a commercial VPN service, so "
                             "these are VPN exit addresses shared by its customers, not rented servers. On 2023-05-18 and "
                             "2023-05-19 hilan77112.ddns.net pointed to two IPjetable exits; from 17:48 UTC on 2023-05-19 to at "
                             "least 00:48 UTC on 2023-05-20 it pointed to a YemenNet broadband address (134.35.8.23). That is "
                             "consistent with the VPN dropping and the operator's own line being exposed. Later records, "
                             "November and December 2023, are IPjetable exits again."),
                 "authors": [D.META["author_en"]],
                 "object_refs": [oa_infra] + [sco("ipv4-addr", ip) for ip in vpn_ips]})

    # servers of 2025-2026 and the new hostnames (VirusTotal)
    new_ips = [ip for ip in D.OA_SERVERS if ip != do_ip]
    firsts = sorted(D.OA_SERVERS[ip]["first"] for ip in new_ips)
    lasts = sorted(D.OA_SERVERS[ip]["last"] for ip in new_ips)
    infra26 = sdo("infrastructure", "OilAlpha-DO-2025-2026", m14, name="OilAlpha C2 servers on DigitalOcean, 2025-2026",
                  infrastructure_types=["command-and-control"],
                  first_seen=firsts[0] + "T00:00:00.000Z", last_seen=lasts[-1] + "T23:59:59.000Z",
                  description=(f"{len(new_ips)} DigitalOcean addresses that carried OilAlpha's published hostnames and "
                               f"{len(D.OA_2026_DOMAINS)} new ones in VirusTotal's resolution history, two of them confirmed by "
                               "sandbox runs of new builds: " + "; ".join(
                                   f"{ip} ({D.OA_SERVERS[ip]['first']} to {D.OA_SERVERS[ip]['last']})" for ip in new_ips) +
                               ". VirusTotal dates are last-seen times."))
    rel(oa, "uses", infra26, m14)
    for ip in new_ips:
        rel(infra26, "consists-of", sco("ipv4-addr", ip), m14)
    for host in D.OA_2026_DOMAINS:
        d = sco("domain-name", host)
        rel(infra26, "consists-of", d, m14)
        for h, a, when in vt_real(host):
            if a in D.OA_SERVERS:
                rel(d, "resolves-to", sco("ipv4-addr", a), m14,
                    description=f"VirusTotal resolution history: last seen {when} UTC.")
    lo, hi = D.NULL_ROUTE_WINDOW
    objs.append({"type": "note", "id": f"note--{det('note', 'null-route-2026-10')}", **m14,
                 "abstract": "OilAlpha hostnames null-routed in early October 2026",
                 "content": (f"In VirusTotal's resolution history the last routable answer of an OilAlpha hostname is {lo} UTC "
                             f"and the first 0.0.0.0 answer is {hi} UTC, about a week after FalconFeeds' press release of "
                             "29 September 2026. On 14 December 2026 every published and new hostname that still exists "
                             "answered 0.0.0.0 with TTL 360, the answer No-IP gave the GuardZoo hostnames once it suspended "
                             "that account."),
                 "authors": [D.META["author_en"]],
                 "object_refs": [oa_infra, infra26]})

    def indicator(pattern, name, desc, target, valid_from, valid_until=None, _meta=None):
        props = dict(name=name, description=desc, pattern=pattern, pattern_type="stix",
                     pattern_version="2.1", valid_from=valid_from, indicator_types=["malicious-activity"])
        if valid_until:
            props["valid_until"] = valid_until
        i = sdo("indicator", pattern, _meta, **props)
        rel(i, "indicates", target, _meta)

    for host, cluster, role, key, status, ans, ttl, win in domain_rows():
        target = gz if cluster == "GuardZoo" else oa
        vf = "2024-07-09T00:00:00.000Z" if key in ("RF2024", "LOOKOUT2024") else "2023-05-16T00:00:00.000Z"
        desc = f"{cluster} {'phishing' if role == 'phishing' else 'C2'} domain ({src_name(key)}). Status on 2026-12-11: {status}."
        if cluster == "GuardZoo":
            desc += f" Suspended by No-IP on 2026-12-11 after a report (ticket {D.NOIP_TICKET}); 0.0.0.0 on 2026-12-12."
        indicator(f"[domain-name:value = '{host}']", host, desc, target, vf)
    for host, (conf, basis) in D.OA_2026_DOMAINS.items():
        real = vt_real(host)
        indicator(f"[domain-name:value = '{host}']", host,
                  f"OilAlpha C2 hostname, {conf} confidence: {basis}. Null-routed (0.0.0.0, TTL 360) on 2026-12-14.",
                  oa, real[0][2][:10] + "T00:00:00.000Z", _meta=m14)

    for ip, (cluster, period, key, reg, net, netname, org, cc) in D.IPS.items():
        target = gz if cluster == "GuardZoo" else oa
        prof = ip_profile(ip)
        span = pdns_span(ip)
        meta_ip = m14 if key == "VT2026" else None
        if ip == D.GZ_CURRENT_IP:
            vf, vu = "2026-12-11T00:00:00.000Z", "2026-12-18T00:00:00.000Z"
            desc = f"Current A record of both GuardZoo C2 hostnames ({netname}). Dynamic residential address, short validity."
        elif ip in D.OA_SERVERS:
            o = D.OA_SERVERS[ip]
            vf, vu = o["first"] + "T00:00:00.000Z", o["valid_until"] + "T00:00:00.000Z"
            desc = "OilAlpha server. " + o["comment"] + "."
        elif span and key in ("MNEMONIC", "GZEE"):
            vf, vu = span[0][:10] + "T00:00:00.000Z", stix_ts(span[1][:10] + " 00:00:00", 86400)
            desc = f"{cluster} address seen in passive DNS. " + prof["comment"]
        elif period == "undated":
            vf, vu = "2026-06-26T00:00:00.000Z", "2026-06-27T00:00:00.000Z"
            desc = f"{cluster} address published on 2026-06-26 without a date of use. " + prof["comment"]
        elif period == "2024":
            vf, vu = "2024-07-09T00:00:00.000Z", "2024-12-31T00:00:00.000Z"
            desc = f"Historical OilAlpha address reported in 2024. " + prof["comment"]
        else:
            vf, vu = "2023-05-16T00:00:00.000Z", "2023-12-31T00:00:00.000Z"
            desc = f"Historical OilAlpha C2 address in a shared YemenNet pool ({netname})."
        indicator(f"[ipv4-addr:value = '{ip}']", ip, desc, target, vf, vu, _meta=meta_ip)

    for h in D.OA_2023_SHA256 + D.OA_2024_SHA256:
        indicator(f"[file:hashes.'SHA-256' = '{h}']", h, "OilAlpha sample (Recorded Future).", spy,
                  "2023-05-16T00:00:00.000Z" if h in D.OA_2023_SHA256 else "2024-07-09T00:00:00.000Z")
    for x in new_samples():
        indicator(f"[file:hashes.'SHA-256' = '{x['sha256']}']", x["sha256"],
                  f"OilAlpha SpyNote/SpyMax build {x['package']} {x['version']}, first seen on VirusTotal {x['first_seen']} UTC. "
                  + x["basis"] + ".", spy, x["first_seen"][:10] + "T00:00:00.000Z", _meta=m14)
    for h in D.GZ_SHA256:
        indicator(f"[file:hashes.'SHA-256' = '{h}']", h, "GuardZoo sample (Lookout).", gzm, "2024-07-09T00:00:00.000Z")
    indicator(f"[x509-certificate:hashes.'SHA-1' = '{D.GZ_CERT_SHA1}']", "GuardZoo C2 certificate",
              "Self-signed certificate of the GuardZoo C2 (Lookout).", gzm, "2024-07-09T00:00:00.000Z")

    for tid, name, cluster, evidence, srcs, legacy in D.ATTACK:
        ap = sdo("attack-pattern", tid, m14 if srcs == "VT2026" or srcs.startswith("VT2026;") else None,
                 name=name, external_references=[
            {"source_name": "mitre-mobile-attack", "external_id": tid,
             "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"}])
        m = m14 if srcs == "VT2026" or srcs.startswith("VT2026;") else None
        if cluster in ("OilAlpha", "both"):
            rel(oa, "uses", ap, m)
        if cluster in ("GuardZoo", "both"):
            rel(gz, "uses", ap, m)

    refs = [o["id"] for o in objs if o["type"] not in ("marking-definition",)]
    report = {"type": "report", "id": f"report--{det('report', DATE)}", **base,
              "name": D.META["title_en"], "published": TS_MOD, "report_types": ["threat-report"],
              "description": ("Passive infrastructure review of OilAlpha and GuardZoo, 11 to 14 December 2026: the C2 "
                              "hostnames published by Recorded Future, Lookout and FalconFeeds, their DNS and registration "
                              "history, passive DNS, RIPE Database history and a naming-pattern hunt, and OilAlpha's "
                              "2024-2026 activity from VirusTotal: six previously unreported builds, their C2 servers, 14 new "
                              "hostnames and the October 2026 null-routing."),
              "external_references": [{"source_name": "github", "url": REPO_URL}] +
                                     [{"source_name": D.SOURCES[k]["publisher"], "url": D.SOURCES[k]["url"]}
                                      for k in ("RF2023", "RF2024", "LOOKOUT2024", "FF2026", "GZEE", "MNEMONIC",
                                                "VT2026", "KOODOUS", "YW2026", "ADEN2026")],
              "object_refs": refs}
    objs.append(report)
    bundle = {"type": "bundle", "id": f"bundle--{det('bundle', DATE)}", "objects": objs}
    w.json(f"stix/oilalpha_guardzoo_{DATE}.json", bundle)


# ---------------------------------------------------------------------------
# MVT (Mobile Verification Toolkit) indicators
# ---------------------------------------------------------------------------
def write_mvt(w):
    """A lean STIX 2.1 bundle in the shape MVT reads: malware objects name the
    collections, indicators use the pattern keys MVT parses, and 'indicates'
    relationships tie each indicator to its malware. Addresses and lure file
    names are left out: residential and VPN addresses and generic names such as
    WhatsApp.apk would raise false alerts on a victim's phone."""
    base = {"spec_version": "2.1", "created": TS, "modified": TS_MOD}
    objs = []
    fams = {
        "OilAlpha": ("malware--" + det("mvt-malware", "OilAlpha"),
                     "OilAlpha (TAG-62) Android spyware based on SpyNote/SpyMax; C2 hostnames and samples published by Recorded Future in 2023 and 2024, and the 2024-2026 builds, package names and hostnames documented in this dataset."),
        "GuardZoo": ("malware--" + det("mvt-malware", "GuardZoo"),
                     "GuardZoo Android surveillanceware (Houthi-aligned, Dendroid fork); C2 hostnames and samples published by Lookout in July 2024."),
    }
    for name, (mid, desc) in fams.items():
        objs.append({"type": "malware", "id": mid, **base, "name": name, "is_family": True, "description": desc})

    def ind(pattern, cluster, vf):
        iid = "indicator--" + det("mvt-indicator", pattern)
        objs.append({"type": "indicator", "id": iid, **base, "pattern": pattern, "pattern_type": "stix",
                     "pattern_version": "2.1", "valid_from": vf, "indicator_types": ["malicious-activity"]})
        objs.append({"type": "relationship", "id": "relationship--" + det("mvt-rel", iid), **base,
                     "relationship_type": "indicates", "source_ref": iid, "target_ref": fams[cluster][0]})

    for host, cluster, role, key, *_ in domain_rows():
        vf = "2024-07-09T00:00:00.000Z" if key in ("RF2024", "LOOKOUT2024") else "2023-05-16T00:00:00.000Z"
        ind(f"[domain-name:value = '{host}']", cluster, vf)
    for h in D.OA_2023_SHA256:
        ind(f"[file:hashes.sha256 = '{h}']", "OilAlpha", "2023-05-16T00:00:00.000Z")
    for h in D.OA_2024_SHA256:
        ind(f"[file:hashes.sha256 = '{h}']", "OilAlpha", "2024-07-09T00:00:00.000Z")
    for h in D.GZ_SHA256:
        ind(f"[file:hashes.sha256 = '{h}']", "GuardZoo", "2024-07-09T00:00:00.000Z")
    # 2026 hostnames, the new builds and the package names of every known build
    for host in D.OA_2026_DOMAINS:
        ind(f"[domain-name:value = '{host}']", "OilAlpha", vt_real(host)[0][2][:10] + "T00:00:00.000Z")
    for x in new_samples():
        ind(f"[file:hashes.sha256 = '{x['sha256']}']", "OilAlpha", x["first_seen"][:10] + "T00:00:00.000Z")
    for x in D.OA_VT_SAMPLES:
        ind(f"[app:id = '{x['package']}']", "OilAlpha", x["first_seen"][:10] + "T00:00:00.000Z")
    w.json("stix/mvt/oilalpha_guardzoo.stix2",
           {"type": "bundle", "id": "bundle--" + det("mvt-bundle", "oilalpha-guardzoo"), "objects": objs})


# ---------------------------------------------------------------------------
# Zenodo metadata (.zenodo.json replaces CITATION.cff on Zenodo, so it is
# generated here from the same data to keep the two in step)
# ---------------------------------------------------------------------------
def write_zenodo(w):
    desc = ("<p>Passive infrastructure review of the OilAlpha (TAG-62) and GuardZoo Android espionage clusters, "
            "with observations of 11 to 14 December 2026.</p>"
            "<p>Both GuardZoo C2 hostnames published by Lookout in July 2024 still resolved to a YemenNet ADSL address "
            "until this research reported them; No-IP suspended the account 12.2 hours after the report. The 51 domains publicly "
            "attributed to OilAlpha were null-routed or removed. Passive DNS history shows an OilAlpha DigitalOcean server "
            "absent from the cited public reports, used from 2024 to 2025, and commercial VPN exits behind its dynamic-DNS updates.</p>"
            "<p>The dataset also follows OilAlpha after its last public report, from VirusTotal: six previously unreported SpyNote/SpyMax "
            "builds, among them the KSrelief 'Inquiry' app of the May 2026 warnings, their C2 servers on DigitalOcean, "
            "14 new hostnames, the null-routing of October 2026, and a guide to checking a phone.</p>"
            "<p>Contents: DNS observations and zone controls, RDAP and RIPE Database history, passive DNS records, "
            f"{len(ioc_records())} indicators, Suricata, Sigma and YARA rules, a STIX 2.1 bundle, an MVT indicator file, a MISP "
            "event, an ATT&amp;CK for Mobile layer, triage and hunting tools, provider-confirmed takedown evidence, "
            "and a technical report in English and Arabic. Data and documents CC BY 4.0; code MIT.</p>")
    refs = [{"identifier": D.SOURCES[k]["url"], "relation": "references", "scheme": "url"}
            for k in ("RF2023", "RF2024", "LOOKOUT2024", "FF2026", "YW2026", "ADEN2026")]
    refs.append({"identifier": D.SOURCES["GZEE"]["url"], "relation": "isSupplementTo", "scheme": "url"})
    refs.append({"identifier": REPO_URL, "relation": "isIdenticalTo", "scheme": "url"})
    w.json(".zenodo.json", {
        "title": D.META["title_en"],
        "upload_type": "dataset",
        "description": desc,
        "creators": [{"name": "Al-Subaie, Mijlad", "affiliation": "Independent security researcher"}],
        "version": D.META["version"],
        "publication_date": D.META["updated"],
        "license": "cc-by-4.0",
        "access_right": "open",
        "language": "eng",
        "keywords": ["threat intelligence", "OilAlpha", "TAG-62", "GuardZoo", "SpyNote", "SpyMax", "Android",
                     "Yemen", "KSrelief", "dynamic DNS", "passive DNS", "VirusTotal", "STIX", "MISP", "MVT"],
        "related_identifiers": refs,
        "notes": f"Author on X: {D.META['x_handle']}. TLP:CLEAR.",
    })


# ---------------------------------------------------------------------------
# MISP event
# ---------------------------------------------------------------------------
def write_misp(w):
    attrs = []

    def add(atype, cat, value, to_ids, comment):
        attrs.append({"uuid": det("misp-attr", f"{atype}:{value}"), "type": atype, "category": cat,
                      "value": value, "to_ids": to_ids, "distribution": "5",
                      "timestamp": EPOCH, "comment": comment})

    for host, cluster, role, key, status, ans, ttl, win in domain_rows():
        add("domain", "Network activity", host, True,
            f"{cluster} {'phishing' if role == 'phishing' else 'C2'} ({src_name(key)}); status 2026-12-11: {status}"
            + (f" -> {ans}" if ans else "")
            + (f"; suspended by No-IP 2026-12-11 (ticket {D.NOIP_TICKET}), 0.0.0.0 on 2026-12-12" if cluster == "GuardZoo" else ""))
    for ip, (cluster, period, key, reg, net, netname, org, cc) in D.IPS.items():
        current = ip == D.GZ_CURRENT_IP or D.OA_SERVERS.get(ip, {}).get("status") == "RECENT"
        add("ip-dst", "Network activity", ip, current,
            f"{cluster} {'C2 current (2026-12-11)' if ip == D.GZ_CURRENT_IP else ip_profile(ip)['role'] + ' (' + period + ')'}; "
            f"{holder_at_time(ip)}; {src_name(key)}")
    for h in D.OA_2023_SHA256 + D.OA_2024_SHA256:
        add("sha256", "Payload delivery", h, True, "OilAlpha sample (Recorded Future)")
    for h in D.GZ_SHA256:
        add("sha256", "Payload delivery", h, True, "GuardZoo sample (Lookout)")
    add("x509-fingerprint-sha1", "Network activity", D.GZ_CERT_SHA1, True, "GuardZoo C2 self-signed certificate (Lookout)")
    add("uri", "Network activity", D.GZ_URI, False, "GuardZoo DEX update path (Lookout), deprecated April 2023")
    for f in D.OA_2023_FILENAMES + D.OA_2024_FILENAMES:
        add("filename", "Payload delivery", f, False, "OilAlpha lure file name (Recorded Future)")
    # OilAlpha in 2024-2026
    for host, conf, basis, lead in new_domain_rows():
        add("domain", "Network activity", host, not lead,
            f"OilAlpha {'lead' if lead else 'C2'}, {conf} confidence (VirusTotal 2026-12-14): {basis}; "
            f"check 2026-12-14: {D.CHECK_2026[host][0]}" + (f" -> {D.CHECK_2026[host][1]}" if D.CHECK_2026[host][1] else ""))
    for x in new_samples():
        add("sha256", "Payload delivery", x["sha256"], True,
            f"OilAlpha build {x['package']} {x['version']}, first seen {x['first_seen']} UTC (VirusTotal)")
    for sha, first, names, ftype in D.RELATED_WINDOWS:
        add("sha256", "Payload delivery", sha, False, f"{ftype} ({names}) that looked up wineversion.pointto.us; low confidence")
    for c in dict.fromkeys(x["cert_sha1"] for x in new_samples()):
        add("x509-fingerprint-sha1", "Payload delivery", c, False, "APK signing certificate of OilAlpha builds; prevalence not checked")
    for x in D.OA_VT_SAMPLES:
        add("mobile-application-id", "Payload delivery", x["package"], True, f"Package name of OilAlpha sample {x['sha256'][:8]}")
    for (ip, port), uses in endpoints().items():
        add("ip-dst|port", "Network activity", f"{ip}|{port}", D.OA_SERVERS[ip]["status"] == "RECENT",
            ("TCP C2 in the sandbox runs of " if len(uses) > 1 else "TCP C2 in the sandbox run of ")
            + ", ".join(f"{sha[:8]} ({first[:10]})" for sha, first, _ in uses))
    for name, key, period in D.OA_2026_FILENAMES:
        add("filename", "Payload delivery", name, False, f"OilAlpha file name, {period} ({src_name(key)})")
    for k in ("RF2023", "RF2024", "LOOKOUT2024", "FF2026", "GZEE", "MNEMONIC", "YW2026", "ADEN2026"):
        add("link", "External analysis", D.SOURCES[k]["url"], False, D.SOURCES[k]["title"])
    add("link", "External analysis", REPO_URL, False, "This dataset")

    event = {"Event": {
        "uuid": det("misp-event", DATE),
        "info": D.META["title_en"],
        "date": DATE,
        "threat_level_id": "2",
        "analysis": "2",
        "distribution": "3",
        "published": False,
        "timestamp": EPOCH,
        "Tag": [{"name": "tlp:clear"}, {"name": "type:OSINT"},
                {"name": "malware:SpyNote"},
                {"name": "malware:GuardZoo"}, {"name": "actor:OilAlpha"}, {"name": "country:YE"}],
        "Attribute": attrs,
    }}
    w.json(f"misp/oilalpha_guardzoo_{DATE}.json", event)


# ---------------------------------------------------------------------------
# ATT&CK Navigator layer and mapping table
# ---------------------------------------------------------------------------
COLORS = {"OilAlpha": "#f2a65a", "GuardZoo": "#6fa8dc", "both": "#a98bd4"}


def write_attack(w):
    techs = []
    parents = set()
    for tid, name, cluster, evidence, srcs, legacy in D.ATTACK:
        src_txt = "; ".join(src_name(s) for s in srcs.split(";"))
        comment = f"{evidence}. Sources: {src_txt}." + (f" Legacy ID in source: {legacy}." if legacy else "")
        techs.append({"techniqueID": tid, "color": COLORS[cluster], "comment": comment,
                      "enabled": True, "metadata": [{"name": "cluster", "value": cluster}]})
        if "." in tid:
            parents.add(tid.split(".")[0])
    for p in sorted(parents):
        techs.append({"techniqueID": p, "enabled": True, "showSubtechniques": True})
    layer = {
        "name": "OilAlpha and GuardZoo (2022-2026)",
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "domain": "mobile-attack",
        "description": f"Techniques reported for OilAlpha (Recorded Future 2023, 2024; FalconFeeds 2026; VirusTotal and public warnings 2026) and GuardZoo (Lookout 2024). {REPO_URL}",
        "filters": {"platforms": ["Android"]},
        "sorting": 0,
        "layout": {"layout": "side", "showID": True, "showName": True, "aggregateFunction": "average"},
        "hideDisabled": False,
        "techniques": techs,
        "gradient": {"colors": ["#ffffff", "#ffffff"], "minValue": 0, "maxValue": 1},
        "legendItems": [{"label": "OilAlpha", "color": COLORS["OilAlpha"]},
                        {"label": "GuardZoo", "color": COLORS["GuardZoo"]},
                        {"label": "Both clusters", "color": COLORS["both"]}],
        "metadata": [{"name": "author", "value": AUTHOR}, {"name": "date", "value": DATE},
                     {"name": "tlp", "value": "CLEAR"}],
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }
    w.json("attack/navigator_layer.json", layer)
    rows = [[t, n, c, e, "; ".join(src_name(s) for s in s_.split(";")), l]
            for t, n, c, e, s_, l in D.ATTACK + D.ATTACK_NOTES]
    w.csv("attack/mapping.csv", ["technique_id", "technique", "cluster", "evidence", "sources", "legacy_id_in_source"], rows)


# ---------------------------------------------------------------------------
# SVG diagrams
# ---------------------------------------------------------------------------
FONT_EN = "Inter, 'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, 'Helvetica Neue', Arial, sans-serif"
FONT_AR = "'IBM Plex Sans Arabic', 'Noto Sans Arabic', 'Segoe UI', 'Geeza Pro', Tahoma, 'DejaVu Sans', Arial, sans-serif"
FONT_MONO = "'JetBrains Mono', SFMono-Regular, Menlo, Consolas, 'DejaVu Sans Mono', monospace"
INK, MUTED, BORDER, PANEL = "#0b1f33", "#57606a", "#d0d7de", "#f6f8fa"
RED, RED_BG = "#c62828", "#fdecea"
GREEN = "#1a7f37"
BLUE, AMBER = "#1f5fbf", "#b45309"
NULL, NOREC, NX = "#8c959f", "#c4cad0", "#e6e9ec"


class Svg:
    def __init__(self, w, h, rtl=False, title=""):
        self.w, self.h, self.rtl = w, h, rtl
        self.font = FONT_AR if rtl else FONT_EN
        self.parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
                      f'role="img" aria-label="{escape(title)}" font-family="{self.font}">',
                      f'<title>{escape(title)}</title>',
                      f'<rect x="0.5" y="0.5" width="{w-1}" height="{h-1}" rx="18" fill="#ffffff" stroke="{BORDER}"/>']

    def x(self, v):
        """mirror an x coordinate for right-to-left layouts"""
        return self.w - v if self.rtl else v

    def text(self, x, y, s, size=14, weight=400, fill=INK, anchor="start", mono=False, ltr=False):
        fam = FONT_MONO if mono else self.font
        if self.rtl and not ltr:
            # RTL paragraph: anchor 'start' is the right edge of the run
            a = {"start": "start", "end": "end", "middle": "middle"}[anchor]
            attrs = f'direction="rtl" text-anchor="{a}"'
        else:
            if self.rtl and ltr:
                anchor = {"start": "end", "end": "start", "middle": "middle"}[anchor]
            attrs = f'text-anchor="{anchor}"'
        self.parts.append(f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" font-weight="{weight}" '
                          f'fill="{fill}" font-family="{fam}" {attrs}>{escape(s)}</text>')

    def rect(self, x, y, w, h, fill="none", stroke=BORDER, rx=10, sw=1):
        if self.rtl:
            x = self.w - x - w
        self.parts.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="{rx}" '
                          f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>')

    def raw(self, s):
        self.parts.append(s)

    def done(self):
        return "\n".join(self.parts + ["</svg>"])


def infra_svg(lang):
    rtl = lang == "ar"
    T = {
        "en": dict(
            title="Infrastructure status on 11 December 2026",
            sub="Passive resolution of every publicly reported C2 hostname · Google Public DNS · RIPE and ARIN RDAP",
            gz="GuardZoo", gz_sub="Houthi-aligned · Dendroid RAT fork · disclosed by Lookout, July 2024",
            ip_l1="YemenNet ADSL pool · PTC", ip_l2="TTL 60 s",
            chip="RESOLVING ON 11 DEC",
            gz_n1="Same answer at 01:32 and 03:13 UTC, 29 months after disclosure.",
            gz_n2="Reported to No-IP: account suspended 12.2 hours later; now 0.0.0.0.",
            oa="OilAlpha (TAG-62)", oa_sub="Pro-Houthi · SpyNote/SpyMax · Recorded Future lists, 2023 and 2024",
            oa_total="51 published domains: 50 C2 hostnames and 1 phishing domain",
            l1="47 · record kept, answers 0.0.0.0 (null-routed)",
            l2="3 · record removed (NOERROR, empty answer)",
            l3="1 · phishing domain no longer exists (NXDOMAIN)",
            oa_n1="Mirrors FalconFeeds' count of 47 resolving out of 51 (Sep 2026 report).",
            oa_n2="Same 0.0.0.0, TTL 360 answer No-IP gave GuardZoo once suspended.",
            band1="The 52 previously published dynamic-DNS hostnames sit on zones run by No-IP",
            band2="Zones answering with the No-IP SOA (nf1.no-ip.com):",
            band3="One report to No-IP disabled both live GuardZoo hostnames 12.2 hours later.",
            src="Sources: Lookout 2024 · Recorded Future 2023, 2024 · FalconFeeds 2026 · DNS and RDAP, 11–12 Dec 2026",
            credit=f'{D.META["author_en"]} · {D.META["x_handle"]} · TLP:CLEAR'),
        "ar": dict(
            title="حالة البنية التحتية في 11 ديسمبر 2026",
            sub="استعلام سلبي لكل دومينات التحكم المنشورة علنًا · Google Public DNS · سجلات RIPE و ARIN",
            gz="GuardZoo", gz_sub="مرتبط بالحوثيين · مبني على Dendroid RAT · كشفته Lookout في يوليو 2024",
            ip_l1="نطاق ADSL في يمن نت · PTC", ip_l2="TTL 60 ثانية",
            chip="يستجيب في 11 ديسمبر",
            gz_n1="الإجابة نفسها عند 01:32 و03:13 UTC، بعد 29 شهرًا من الكشف.",
            gz_n2="أوقفت No-IP الحساب بعد 12 ساعة و9 دقائق من البلاغ، والإجابة الآن 0.0.0.0.",
            oa="OilAlpha (TAG-62)", oa_sub="موالية للحوثيين · SpyNote/SpyMax · قوائم Recorded Future في 2023 و2024",
            oa_total="51 دومينًا منشورًا: 50 دومين تحكم ودومين تصيّد واحد",
            l1="47 · السجل موجود ويشير إلى 0.0.0.0",
            l2="3 · السجل محذوف (NOERROR بلا إجابة)",
            l3="1 · دومين التصيّد لم يعد موجودًا (NXDOMAIN)",
            oa_n1="يطابق رصد FalconFeeds في تقرير سبتمبر 2026: 47 من 51 كانت تستجيب.",
            oa_n2="والإجابة 0.0.0.0 مع TTL 360 هي نفسها التي ظهرت لـ GuardZoo بعد إيقافه.",
            band1="دومينات DDNS الـ52 المنشورة سابقًا تقع في نطاقات تديرها No-IP",
            band2="النطاقات التي تجيب بخادم SOA التابع لـ No-IP (nf1.no-ip.com):",
            band3="بلاغ واحد إلى No-IP أوقف دوميني GuardZoo النشطين بعد 12 ساعة و9 دقائق.",
            src="المصادر: Lookout 2024 · Recorded Future 2023 و2024 · FalconFeeds 2026 · استعلامات DNS و RDAP في 11 و12 ديسمبر 2026",
            credit=f'{D.META["author_ar"]} · \u200e{D.META["x_handle"]} · TLP:CLEAR'),
    }[lang]
    s = Svg(1200, 640, rtl=rtl, title=T["title"])
    X = s.x
    s.text(X(48), 64, T["title"], 28, 700)
    s.text(X(48), 96, T["sub"], 14.5, 400, MUTED)

    # GuardZoo panel
    s.rect(48, 128, 536, 300, fill=PANEL)
    s.rect(68, 152, 6, 30, fill=BLUE, stroke=BLUE, rx=3)
    s.text(X(86), 175, T["gz"], 22, 700)
    s.text(X(86), 200, T["gz_sub"], 13, 400, MUTED)
    for i, host in enumerate(D.GZ_DOMAINS):
        y = 222 + i * 52
        s.rect(68, y, 236, 40, fill="#ffffff")
        s.text(X(84), y + 25.5, host, 14.5, 500, INK, mono=True, ltr=True)
        y0 = y + 20
        s.raw(f'<path d="M{X(304):.1f} {y0} C{X(330):.1f} {y0} {X(330):.1f} 268 {X(356):.1f} 268" '
              f'fill="none" stroke="{MUTED}" stroke-width="1.5"/>')
    ax = X(356)
    tip = -1 if rtl else 1
    s.raw(f'<path d="M{ax - 9*tip:.1f} 263 L{ax:.1f} 268 L{ax - 9*tip:.1f} 273 Z" fill="{MUTED}"/>')
    s.rect(356, 222, 208, 92, fill="#ffffff", stroke=RED, sw=2)
    s.text(X(460), 257, D.GZ_CURRENT_IP, 19, 700, RED, anchor="middle", mono=True, ltr=True)
    s.text(X(460), 281, T["ip_l1"], 12.5, 400, MUTED, anchor="middle")
    s.text(X(460), 301, T["ip_l2"], 12.5, 400, MUTED, anchor="middle")
    s.rect(68, 336, 196 if not rtl else 176, 30, fill=RED_BG, stroke=RED, rx=15)
    s.raw(f'<circle cx="{X(86):.1f}" cy="351" r="5" fill="{RED}"/>')
    s.text(X(98), 356, T["chip"], 12.5, 700, RED)
    s.text(X(68), 394, T["gz_n1"], 13, 400, INK)
    s.text(X(68), 414, T["gz_n2"], 12.5, 600, GREEN)

    # OilAlpha panel
    s.rect(616, 128, 536, 300, fill=PANEL)
    s.rect(636, 152, 6, 30, fill=AMBER, stroke=AMBER, rx=3)
    s.text(X(654), 175, T["oa"], 22, 700)
    s.text(X(654), 200, T["oa_sub"], 13, 400, MUTED)
    s.text(X(636), 236, T["oa_total"], 14, 500, INK)
    total_w, bx, by, bh = 496, 636, 252, 34
    segs = [(47, NULL), (3, NOREC), (1, NX)]
    cur = bx
    for n, col in segs:
        wseg = total_w * n / 51
        s.rect(cur, by, wseg, bh, fill=col, stroke="#ffffff", rx=4)
        cur += wseg
    s.text(X(bx + 16), by + 23, "47", 15, 700, "#ffffff", ltr=True)
    for i, (txt, col) in enumerate([(T["l1"], NULL), (T["l2"], NOREC), (T["l3"], NX)]):
        y = 314 + i * 26
        s.rect(636, y - 12, 14, 14, fill=col, stroke=BORDER, rx=3)
        s.text(X(658), y, txt, 13, 400, INK)
    s.text(X(636), 398, T["oa_n1"], 12.5, 400, INK)
    s.text(X(636), 416, T["oa_n2"], 12.5, 400, MUTED)

    # No-IP band
    s.rect(48, 452, 1104, 128, fill="#fff8eb", stroke="#f0c36d", rx=14)
    s.text(X(72), 484, T["band1"], 16, 700, INK)
    s.text(X(72), 508, T["band2"], 13, 400, MUTED)
    s.text(X(72), 530, " · ".join(D.ZONE_SOA), 13, 500, INK, mono=True, ltr=True)
    s.text(X(72), 558, T["band3"], 14, 600, INK)

    # footer
    s.text(X(48), 614, T["src"], 12, 400, MUTED)
    s.text(X(1152), 614, T["credit"], 12, 600, INK, anchor="end")
    return s.done()


def timeline_svg(lang):
    rtl = lang == "ar"
    title = {"en": "Timeline: GuardZoo and OilAlpha, 2019–2026",
             "ar": "الخط الزمني: GuardZoo و OilAlpha من 2019 إلى 2026"}[lang]
    sub = {"en": "Milestones from public reporting and from this repository's observations",
           "ar": "محطات من التقارير العامة ومن رصد هذا المستودع"}[lang]
    credit = {"en": f'{D.META["author_en"]} · {D.META["x_handle"]} · TLP:CLEAR',
              "ar": f'{D.META["author_ar"]} · \u200e{D.META["x_handle"]} · TLP:CLEAR'}[lang]
    srcnames = {"en": {"LOOKOUT2024": "Lookout", "GZEE": "guardzoo-early-evidence", "THN2023": "The Hacker News / Recorded Future",
                       "RF2023": "Recorded Future", "RF2024": "Recorded Future", "FF2026": "FalconFeeds", "THIS": "This repository",
                       "MNEMONIC": "mnemonic passive DNS (this repository)", "VT2026": "VirusTotal (this repository)",
                       "YW2026": "Yemen Window", "ADEN2026": "Aden News", "KOODOUS": "Koodous"},
                "ar": {"LOOKOUT2024": "Lookout", "GZEE": "guardzoo-early-evidence", "THN2023": "The Hacker News / Recorded Future",
                       "RF2023": "Recorded Future", "RF2024": "Recorded Future", "FF2026": "FalconFeeds", "THIS": "هذا المستودع",
                       "MNEMONIC": "سجل DNS التاريخي من mnemonic (هذا المستودع)", "VT2026": "VirusTotal (هذا المستودع)",
                       "YW2026": "نافذة اليمن", "ADEN2026": "عدن نيوز", "KOODOUS": "Koodous"}}[lang]
    # group into rows by month key; one event per side per row
    rows = []
    for ev in D.TIMELINE:
        key, d_en, d_ar, cluster, t_en, t_ar, src = ev[:7]
        if rows and rows[-1]["key"] == key and cluster not in rows[-1]:
            rows[-1][cluster] = ev
        else:
            rows.append({"key": key, "date": d_ar if rtl else d_en, cluster: ev})
    row_h, top = 62, 176
    h = top + row_h * len(rows) + 70
    s = Svg(1200, h, rtl=rtl, title=title)
    X = s.x
    s.text(X(48), 64, title, 28, 700)
    s.text(X(48), 96, sub, 14.5, 400, MUTED)
    cx = 600
    ph = 112 if rtl else 94          # half width of the date pill
    # lane headers
    s.text(X(cx - ph - 30), 146, "GuardZoo", 18, 700, BLUE, anchor="end")
    s.text(X(cx + ph + 30), 146, "OilAlpha", 18, 700, AMBER)
    s.raw(f'<line x1="{cx}" y1="160" x2="{cx}" y2="{top + row_h * len(rows) - 20}" stroke="{BORDER}" stroke-width="2"/>')
    for i, r in enumerate(rows):
        y = top + i * row_h
        s.raw(f'<rect x="{cx - ph}" y="{y}" width="{2 * ph}" height="30" rx="15" fill="#ffffff" stroke="{BORDER}"/>')
        s.text(cx, y + 20, r["date"], 13, 600, INK, anchor="middle")
        for cluster, side in (("GuardZoo", -1), ("OilAlpha", 1)):
            ev = r.get(cluster)
            if not ev:
                continue
            key, d_en, d_ar, cl, t_en, t_ar, src = ev[:7]
            good = len(ev) > 7 and ev[7] == "good"
            label = t_ar if rtl else t_en
            ours = src == "THIS"
            col = BLUE if cluster == "GuardZoo" else AMBER
            # side in screen space: GuardZoo left in EN, right in AR
            sx = cx + side * ph
            dot = cx + side * (ph + 16)
            s.raw(f'<line x1="{X(sx):.1f}" y1="{y + 15}" x2="{X(dot):.1f}" y2="{y + 15}" stroke="{col}" stroke-width="1.5"/>')
            dot_col = GREEN if good else (RED if (ours and cluster == "GuardZoo") else col)
            s.raw(f'<circle cx="{X(dot):.1f}" cy="{y + 15}" r="6" fill="{dot_col}"/>')
            tx = cx + side * (ph + 30)
            anchor = "end" if side < 0 else "start"
            s.text(X(tx), y + 13, label, 14, 700 if ours else 500,
                   GREEN if good else (RED if (ours and cluster == "GuardZoo") else INK), anchor=anchor)
            s.text(X(tx), y + 32, srcnames[src], 11.5, 400, MUTED, anchor=anchor)
    srcline = {"en": "Sources: Lookout 2024 · Recorded Future 2023, 2024 · FalconFeeds 2026 · guardzoo-early-evidence · mnemonic · VirusTotal",
               "ar": "المصادر: Lookout 2024 · Recorded Future 2023 و2024 · FalconFeeds 2026 · guardzoo-early-evidence · mnemonic · VirusTotal"}[lang]
    s.text(X(48), h - 28, srcline, 12, 400, MUTED)
    s.text(X(1152), h - 28, credit, 12, 600, INK, anchor="end")
    return s.done()


def write_svgs(w):
    for lang in ("en", "ar"):
        w.text(f"docs/img/infrastructure.{lang}.svg", infra_svg(lang))
        w.text(f"docs/img/timeline.{lang}.svg", timeline_svg(lang))


# ---------------------------------------------------------------------------
def build(root):
    w = Writer(root)
    write_iocs(w)
    write_observations(w)
    write_takedowns(w)
    write_blocklists(w)
    write_yara(w)
    write_sigma(w)
    write_suricata(w)
    write_stix(w)
    write_mvt(w)
    write_zenodo(w)
    write_misp(w)
    write_attack(w)
    write_svgs(w)
    return w.files


def main():
    if "--check" in sys.argv:
        tmp = Path(tempfile.mkdtemp())
        try:
            files = build(tmp)
            stale = [f for f in files
                     if not (REPO / f).exists() or (REPO / f).read_bytes() != (tmp / f).read_bytes()]
            if stale:
                print("Out of date (run python3 tools/build.py):")
                for f in stale:
                    print("  " + f)
                sys.exit(1)
            print(f"OK: {len(files)} generated files are up to date")
        finally:
            shutil.rmtree(tmp)
    else:
        files = build(REPO)
        print(f"Wrote {len(files)} files")


if __name__ == "__main__":
    main()
