"""Offline tests for tools/yara_from_dex.py with synthetic DEX files."""
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
sys.path.insert(0, str(HERE))
import android_fixtures as F  # noqa: E402
import yara_from_dex as Y  # noqa: E402

SHARED = ["Lcom/fake/svc/UploadWorker;", "cmd=%s&id=%s&ver=%d", "تحديث بيانات المستفيد", "/api/v2/beacon/report"]
FRAMEWORK = ["Landroid/app/Activity;", "Ljava/lang/String;", "<init>", "VLLLLLLLI", "[Ljava/lang/Object;"]
COMMON_WITH_BENIGN = "Lcom/vendor/analytics/Tracker;"


class Select(unittest.TestCase):
    def setUp(self):
        d = Path(tempfile.mkdtemp())
        self.a, self.b, self.clean = d / "a.dex", d / "b.apk", d / "clean.dex"
        self.a.write_bytes(F.make_dex(SHARED + FRAMEWORK + [COMMON_WITH_BENIGN, "only in sample a, long"]))
        self.b.write_bytes(F.make_apk(SHARED + FRAMEWORK + [COMMON_WITH_BENIGN, "only in sample b, long"]))
        self.clean.write_bytes(F.make_dex(FRAMEWORK + [COMMON_WITH_BENIGN, "benign app string"]))

    def test_shared_distinctive_strings_only(self):
        strings, n = Y.select([self.a, self.b], [self.clean])
        self.assertEqual(n, 2)
        self.assertEqual(set(strings), set(SHARED))

    def test_min_share(self):
        strings, _ = Y.select([self.a, self.b], [self.clean], min_share=0.5)
        self.assertIn("only in sample a, long", strings)

    def test_rule_text(self):
        strings, n = Y.select([self.a, self.b], [self.clean])
        rule = Y.render("Fake Cluster-code", strings, n, "tester", 3)
        self.assertTrue(rule.startswith("rule Fake_Cluster_code\n{"))
        self.assertIn("uint32(0) == 0x0a786564 and 3 of ($s*)", rule)
        self.assertEqual(len(re.findall(r"^\s+\$s\d\d = ", rule, re.M)), len(SHARED))
        # non-ASCII text becomes a hex string of its DEX (MUTF-8) bytes
        self.assertIn("{ D8 AA", rule)
        self.assertEqual(rule.count("{"), rule.count("}"))

    @unittest.skipUnless(__import__("importlib").util.find_spec("yara"), "yara-python not installed")
    def test_rule_compiles_and_matches(self):
        import yara
        strings, n = Y.select([self.a, self.b], [self.clean])
        rules = yara.compile(source=Y.render("Fake_cluster", strings, n, "tester", 3))
        self.assertTrue(rules.match(data=self.a.read_bytes()))
        self.assertFalse(rules.match(data=self.clean.read_bytes()))


if __name__ == "__main__":
    unittest.main()
