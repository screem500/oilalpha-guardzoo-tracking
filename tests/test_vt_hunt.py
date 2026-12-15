"""Offline tests for tools/vt_hunt.py: a fake VirusTotal, no key, no network."""
import csv
import datetime as dt
import json
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import vt_hunt as V  # noqa: E402

API = V.API
OLD = "44cb9a9fe1ec9eb0ad20b2bbd6c4081d5c72f4bcad038077cecb4a1d13de46a6"   # published 2024 sample
KSR, PAGE2, BYSIZE, PKG = "a" * 64, "b" * 64, "c" * 64, "d" * 64


def ts(day):
    return int(dt.datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc).timestamp())


def vt_file(sha, first, size, names, ftype="Android", pkg=""):
    return {"type": "file", "id": sha, "attributes": {
        "sha256": sha, "first_submission_date": ts(first), "last_submission_date": ts(first) + 3600,
        "size": size, "names": names, "type_description": ftype,
        "androguard": {"Package": pkg} if pkg else {},
        "last_analysis_stats": {"malicious": 20, "undetected": 40, "harmless": 0},
        "popular_threat_classification": {"suggested_threat_label": "trojan.spynote/spymax"}}}


def page(items, nxt=None):
    d = {"data": items, "meta": {}}
    if nxt:
        d["links"] = {"next": nxt}
    return d


class FakeVT:
    """Answers the URLs the hunt asks for; everything else is an empty page."""

    def __init__(self):
        self.quota_errors = 0

    def __call__(self, url):
        status, body = self.answer(url)
        return status, body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")

    def answer(self, url):
        if url == f"{API}/domains/ksrversion.ddns.net/communicating_files?limit=40":
            return 200, page([vt_file(OLD, "2024-05-11", 2_940_000, ["المساعدات_النقديه[1].apk"]),
                              vt_file(KSR, "2026-05-10", 12_480_000, ["الاستعلام_KSR_.apk", "الاستعلام KSR.apk.zip"],
                                      pkg="com.rnd.x")],
                             nxt=f"{API}/domains/ksrversion.ddns.net/communicating_files?limit=40&cursor=P2")
        if url.endswith("communicating_files?limit=40&cursor=P2"):
            return 200, page([vt_file(PAGE2, "2026-02-20", 900_000, ["x.apk"])])
        if url == f"{API}/domains/ksrversion.ddns.net/resolutions?limit=40":
            return 200, page([
                {"type": "resolution", "attributes": {"ip_address": "0.0.0.0", "date": ts("2026-12-11")}},
                {"type": "resolution", "attributes": {"ip_address": "64.226.70.10", "date": ts("2026-01-05")}},
                {"type": "resolution", "attributes": {"ip_address": "206.189.98.34", "date": ts("2024-06-01")}}])
        if url.startswith(f"{API}/domains/ho1hm2.ddns.net/"):
            return 404, b'{"error":{"code":"NotFoundError"}}'
        if url == f"{API}/domains/nrcversion.ddns.net/communicating_files?limit=40" and self.quota_errors == 0:
            self.quota_errors += 1
            return 429, b'{"error":{"code":"QuotaExceededError"}}'
        if url == f"{API}/ip_addresses/64.226.70.10/communicating_files?limit=40":
            return 200, page([vt_file(BYSIZE, "2026-05-08", 13_100_000, ["base.apk"])])
        if url == f"{API}/ip_addresses/64.226.70.10/referrer_files?limit=40":
            return 403, b'{"error":{"code":"ForbiddenError"}}'
        if url == f"{API}/ip_addresses/64.226.70.10/resolutions?limit=40":
            return 200, page([
                {"type": "resolution", "attributes": {"host_name": "newksr2026.ddns.net", "date": ts("2026-05-03")}},
                {"type": "resolution", "attributes": {"host_name": "ksrversion.ddns.net", "date": ts("2026-01-05")}},
                {"type": "resolution", "attributes": {"host_name": "unrelated-shop.com", "date": ts("2023-02-01")}}])
        if url == f"{API}/ip_addresses/167.71.7.125/communicating_files?limit=40":
            return 200, page([vt_file(PKG, "2026-02-22", 5_000_000, ["sample.apk"], pkg="com.eevx.smhhcsmu.api")])
        return 200, page([])


def no_network(url):
    raise AssertionError("network used on a cached run: " + url)


class Hunt(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.args = types.SimpleNamespace(
            since=ts("2025-12-01"), domains_file=None, replace=False, domains=None, out=str(self.tmp / "out"),
            delay=0, max_pages=2, max_ips=8, no_ip_pivot=False, ips=None, packages=["com.eevx.smhhcsmu.api"])

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_hunt_priorities_cache_and_quota(self):
        sleeps, fake = [], FakeVT()
        c = V.Client("k", 0, self.tmp / "out" / "cache", sleep=sleeps.append)
        c._fetch = fake
        V.run(self.args, c, log=lambda *a: None)
        out = self.tmp / "out"
        with open(out / "files.csv", encoding="utf-8-sig") as f:
            rows = list(csv.DictReader(f))
        by = {r["sha256"]: r for r in rows}
        self.assertEqual(rows[0]["priority"], "HIGH")
        self.assertEqual(by[KSR]["priority"], "HIGH")
        self.assertIn("استعلام", by[KSR]["name_match"])
        self.assertEqual((by[KSR]["size_match"], by[KSR]["package"], by[KSR]["detections"]), ("yes", "com.rnd.x", "20/60"))
        self.assertEqual((by[BYSIZE]["priority"], by[BYSIZE]["found_via"]), ("HIGH", "communicating:64.226.70.10"))
        self.assertEqual(by[PAGE2]["priority"], "RECENT")
        # the published sample is recognised from iocs/oilalpha/sha256.txt
        self.assertEqual((by[OLD]["priority"], by[OLD]["in_dataset"]), ("", "yes"))
        with open(out / "new_hostnames.csv", encoding="utf-8-sig") as f:
            nh = list(csv.DictReader(f))
        self.assertEqual((nh[0]["hostname"], nh[0]["ddns_zone"], nh[0]["recent"]), ("newksr2026.ddns.net", "ddns.net", "yes"))
        self.assertFalse(any(h["hostname"] == "ksrversion.ddns.net" for h in nh))
        self.assertNotIn("0.0.0.0", [r["ip"] for r in nh])
        self.assertEqual(fake.quota_errors, 1)
        self.assertTrue(any(s >= 65 for s in sleeps), sleeps)
        summary = (out / "summary.txt").read_text(encoding="utf-8")
        self.assertIn("ho1hm2.ddns.net", summary)
        self.assertIn("Needed a premium key", summary)
        self.assertIn("newksr2026.ddns.net", summary)
        # a second run is answered from the cache, 404 and 403 included
        c2 = V.Client("k", 0, out / "cache", sleep=lambda s: None)
        c2._fetch = no_network
        V.run(self.args, c2, log=lambda *a: None)
        self.assertEqual(c2.sent, 0)
        self.assertGreater(c2.cached, 0)

    def test_given_ip_and_package(self):
        args = types.SimpleNamespace(**{**vars(self.args), "ips": ["167.71.7.125", "10.0.0.1"]})
        c = V.Client("k", 0, self.tmp / "out" / "cache", sleep=lambda s: None)
        c._fetch = FakeVT()
        _, files, _ = V.run(args, c, log=lambda *a: None)
        by = {r["sha256"]: r for r in files}
        self.assertEqual((by[PKG]["priority"], by[PKG]["package_match"]), ("HIGH", "yes"))
        self.assertFalse(any("10.0.0.1" in r.get("found_via", "") for r in files))

    def test_given_ip_count_with_no_automatic_pivot(self):
        args = types.SimpleNamespace(**{**vars(self.args), "ips": ["167.71.7.125"], "no_ip_pivot": True})
        c = V.Client("k", 0, self.tmp / "out" / "cache", sleep=lambda s: None)
        c._fetch = FakeVT()
        lines, files, _ = V.run(args, c, log=lambda *a: None)
        self.assertIn("IP addresses checked: 1", lines)
        self.assertNotIn(BYSIZE, {r["sha256"] for r in files})


class FileMode(unittest.TestCase):
    H = "cc0dc4ea42f9df145327750978b8774df7818aa15e6b6a875ef7eea8397f8c03"

    def fake(self, url):
        H = self.H
        if url == f"{API}/files/{H}/behaviour_summary":
            return 200, json.dumps({"data": {
                "dns_lookups": [{"hostname": "cqjtzqjtsrtjcqbv.dynns.com", "resolved_ips": ["167.71.7.125"]}],
                "ip_traffic": [{"destination_ip": "167.71.7.125", "destination_port": 11776, "transport_layer_protocol": "TCP"},
                               {"destination_ip": "167.71.7.125", "destination_port": 11776, "transport_layer_protocol": "TCP"}],
                "files_written": ["/data/user/0/com.eevx.smhhcsmu.api/files/x.dex"],
                "files_dropped": [{"path": "/data/.../payload.dex", "sha256": "e" * 64}],
                "mitre_attack_techniques": [{"id": "T1429"}, {"id": "T1430"}], "tags": ["CHECKS_GPS"]}}).encode()
        if url == f"{API}/files/{H}/contacted_ips?limit=40":
            return 200, json.dumps({"data": [{"type": "ip_address", "id": "167.71.7.125", "attributes": {
                "as_owner": "DIGITALOCEAN-ASN", "country": "DE", "last_analysis_stats": {"malicious": 5}}}]}).encode()
        if url == f"{API}/files/{H}/bundled_files?limit=40":
            return 200, json.dumps({"data": [{"type": "file", "id": "f" * 64, "attributes": {
                "names": ["classes2.dex"], "type_description": "Android DEX", "size": 123}}]}).encode()
        if url == f"{API}/files/{H}/itw_urls?limit=40":
            return 403, b'{"error":{"code":"ForbiddenError"}}'
        return 200, b'{"data": []}'

    def test_behaviour_and_relations(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            out = tmp / "fm"
            args = types.SimpleNamespace(files=[self.H, self.H.upper()], out=str(out), delay=0, max_pages=2)
            c = V.Client("k", 0, out / "cache", sleep=lambda s: None)
            c._fetch = self.fake
            V.file_mode(args, c, log=lambda *a: None)
            txt = (out / "files_summary.txt").read_text(encoding="utf-8")
            self.assertIn("167.71.7.125:11776 TCP", txt)
            self.assertEqual(txt.count("167.71.7.125:11776"), 1)      # duplicates folded
            self.assertIn("cqjtzqjtsrtjcqbv.dynns.com -> 167.71.7.125", txt)
            self.assertIn("itw_urls: forbidden", txt)
            for s in ("classes2.dex", "T1429, T1430", "payload.dex"):
                self.assertIn(s, txt)
            rec = json.loads((out / "files" / f"{self.H}.json").read_text(encoding="utf-8"))
            self.assertEqual(rec["contacted_ips"]["items"][0]["ip"], "167.71.7.125")
            self.assertEqual(c.sent, 1 + len(V.FILE_RELATIONS))        # the upper-case duplicate is not fetched
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
