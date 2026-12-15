"""Offline tests for tools/fetch_samples.py (no network, no key)."""
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import fetch_samples as S  # noqa: E402


class InfoRow(unittest.TestCase):
    def test_found_and_missing(self):
        ok = S.info_row("a" * 64, "guardzoo", {"query_status": "ok", "data": [
            {"file_name": "x.apk", "file_type": "apk", "first_seen": "2024-07-09 10:00:00",
             "signature": "GuardZoo", "tags": ["apk", "GuardZoo"]}]})
        self.assertEqual((ok["status"], ok["signature"], ok["tags"]), ("ok", "GuardZoo", "apk;GuardZoo"))
        miss = S.info_row("b" * 64, "oilalpha", {"query_status": "hash_not_found"})
        self.assertEqual((miss["status"], miss["file_name"]), ("hash_not_found", ""))
        self.assertEqual(list(ok), S.INDEX_HEADER)

    def test_dataset_hashes(self):
        hashes = S.read_hashes(S.DEFAULT_HASH_FILES)
        # 24 published OilAlpha, 21 GuardZoo, and the six previously unreported OilAlpha builds
        self.assertEqual(len(hashes), 51)
        self.assertEqual({c for _, c in hashes}, {"oilalpha", "guardzoo"})


if __name__ == "__main__":
    unittest.main()
