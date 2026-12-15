"""Offline tests for tools/apk_triage.py with synthetic fixtures."""
import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
sys.path.insert(0, str(HERE))
import android_fixtures as F  # noqa: E402
import apk_triage as T  # noqa: E402
import data as D  # noqa: E402


class Dex(unittest.TestCase):
    def test_strings_roundtrip(self):
        strings = ["Lcom/example/Main;", "مرحبا بالعالم", "nul\x00inside", "emoji 😀 ok", ""]
        self.assertEqual(T.dex_strings(F.make_dex(strings)), strings)

    def test_rejects_other_files(self):
        with self.assertRaises(ValueError):
            T.dex_strings(b"PK\x03\x04" + b"\x00" * 200)


class Manifest(unittest.TestCase):
    def test_package_and_permissions(self):
        m = T.manifest_summary(F.make_axml("com.example.relief", "2.4", ["android.permission.READ_SMS",
                                                                          "android.permission.RECORD_AUDIO"]))
        self.assertEqual(m["package"], "com.example.relief")
        self.assertEqual(m["version_name"], "2.4")
        self.assertEqual(m["permissions"], ["android.permission.READ_SMS", "android.permission.RECORD_AUDIO"])


class Pkcs7(unittest.TestCase):
    def test_certificates(self):
        c1, c2 = F.fake_cert("one"), F.fake_cert("two")
        self.assertEqual(T.pkcs7_certificates(F.make_pkcs7([c1, c2])), [c1, c2])


class Triage(unittest.TestCase):
    def test_apk_matches_dataset(self):
        apk = F.make_apk(["Lcom/example/C2;", "https://somrasdc.ddns.net/updateApp?dexfile=classes.dex",
                          "44414", "unrelated string"], package="com.example.relief", cert_label="sig")
        tmp = Path(tempfile.mkdtemp()) / "fixture.apk"
        tmp.write_bytes(apk)
        rep, strings = T.triage(tmp)
        self.assertEqual(rep["type"], "apk")
        self.assertEqual(rep["manifest"]["package"], "com.example.relief")
        self.assertIn("somrasdc.ddns.net", rep["matches"]["domains"])
        self.assertIn("/updateApp?dexfile=classes.dex", rep["matches"]["uri_paths"])
        self.assertIn("44414", rep["matches"]["ports"])
        self.assertEqual(rep["verdict_hint"], "matches this dataset")
        cert = F.fake_cert("sig")
        self.assertEqual(rep["signing_certificates"][0]["sha1"], hashlib.sha1(cert).hexdigest())
        self.assertFalse(rep["known_sample"])

    def test_clean_dex(self):
        tmp = Path(tempfile.mkdtemp()) / "classes.dex"
        tmp.write_bytes(F.make_dex(["Landroid/app/Activity;", "hello"]))
        rep, _ = T.triage(tmp)
        self.assertEqual(rep["type"], "dex")
        self.assertEqual(rep["verdict_hint"], "no match with this dataset")

    def test_complete_current_dataset_loaded(self):
        ind = T.load_indicators()
        self.assertEqual(len(ind["domains"]), 67)
        self.assertEqual(len(ind["sha256"]), 51)
        self.assertEqual(len(ind["packages"]), 9)
        self.assertEqual(ind["ports"], {str(p) for p in set(D.OA_2024_PORTS) | set(D.OA_PORTS_VT)})
        self.assertTrue({x["cert_sha1"] for x in D.OA_VT_SAMPLES} <= ind["cert_sha1"])

    def test_2026_domain_port_and_package(self):
        sample = D.OA_VT_SAMPLES[0]
        host, _ip, port = sample["c2"][0]
        tmp = Path(tempfile.mkdtemp()) / "new-2026.apk"
        tmp.write_bytes(F.make_apk([host, str(port)], package=sample["package"]))
        rep, _ = T.triage(tmp)
        self.assertIn(host, rep["matches"]["domains"])
        self.assertIn(str(port), rep["matches"]["ports"])
        self.assertEqual(rep["matches"]["packages"], [sample["package"]])
        self.assertEqual(rep["verdict_hint"], "matches this dataset")

    def test_lookalike_domains_do_not_match(self):
        found, _ = T.match_strings(["evil-somrasdc.ddns.net", "somrasdc.ddns.net.evil.example"],
                                   T.load_indicators())
        self.assertEqual(found["domains"], [])

    def test_certificate_only_is_not_overstated(self):
        cert = F.fake_cert("certificate-only")
        ind = T.load_indicators()
        for key in ("domains", "uri_paths", "ips", "ports", "sha256", "packages"):
            ind[key] = set()
        ind["cert_sha1"] = {hashlib.sha1(cert).hexdigest()}
        tmp = Path(tempfile.mkdtemp()) / "certificate-only.apk"
        tmp.write_bytes(F.make_apk([], package="com.example.clean", cert_label="certificate-only"))
        rep, _ = T.triage(tmp, ind)
        self.assertEqual(len(rep["matches"]["cert_sha1"]), 1)
        self.assertEqual(rep["verdict_hint"], "certificate match only; confirm with other indicators")

    def test_historical_ip_only_is_not_overstated(self):
        tmp = Path(tempfile.mkdtemp()) / "network-only.dex"
        tmp.write_bytes(F.make_dex([D.GZ_CURRENT_IP]))
        rep, _ = T.triage(tmp)
        self.assertEqual(rep["matches"]["ips"], [D.GZ_CURRENT_IP])
        self.assertEqual(rep["verdict_hint"], "network indicator match only; confirm with other indicators")

    def test_bad_dex_table_rejected_cleanly(self):
        buf = bytearray(F.make_dex(["x"]))
        struct.pack_into("<I", buf, 0x38, 0xFFFFFFFF)
        with self.assertRaisesRegex(ValueError, "DEX string table"):
            T.dex_strings(bytes(buf))

    def test_input_size_limit(self):
        tmp = Path(tempfile.mkdtemp()) / "oversize.apk"
        tmp.write_bytes(b"01234567890")
        old = T.MAX_INPUT_BYTES
        T.MAX_INPUT_BYTES = 10
        try:
            with self.assertRaisesRegex(ValueError, "limit"):
                T.triage(tmp)
        finally:
            T.MAX_INPUT_BYTES = old


if __name__ == "__main__":
    unittest.main()
