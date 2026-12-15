"""Tests for tools/lure_score.py and hunting/lure_lexicon.json."""
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import data as D  # noqa: E402
import lure_score as L  # noqa: E402


class Normalize(unittest.TestCase):
    def test_arabic_forms(self):
        self.assertEqual(L.normalize("المُساعَداتُ النقديّة"), "المساعدات النقديه")
        self.assertEqual(L.normalize("إستعلام  أرقام‏الحوالات"), "استعلام ارقام الحوالات")
        self.assertEqual(L.normalize("مسـاعدات لشهر ٤"), "مساعدات لشهر 4")
        self.assertEqual(L.normalize("KSrelief.APK"), "ksrelief.apk")


class Score(unittest.TestCase):
    lex = L.Lexicon()

    def test_published_lure_names_score_high(self):
        # every published OilAlpha Arabic lure file name should reach at least "medium"
        arabic = [f for f in D.OA_2023_FILENAMES + D.OA_2024_FILENAMES if any("؀" <= c <= "ۿ" for c in f)]
        self.assertGreater(len(arabic), 5)
        for name in arabic:
            r = self.lex.score(name)
            self.assertIn(r["level"], ("medium", "high"), f"{name}: {r}")

    def test_message(self):
        msg = "مركز الملك سلمان: استعلام عن المساعدات النقدية، حمّل التطبيق من الرابط"
        r = self.lex.score(msg)
        self.assertEqual(r["level"], "high")
        self.assertIn("impersonated_org", r["matches"])
        self.assertIn("delivery", r["matches"])

    def test_benign_and_whole_word(self):
        self.assertEqual(self.lex.score("موعد الاجتماع غدا الساعة العاشرة")["level"], "none")
        # "care" and "nrc" match only as whole words
        self.assertEqual(self.lex.score("scared of encryption")["score"], 0)
        self.assertEqual(self.lex.score("NRC Business .apk")["level"], "medium")

    def test_whole_word_ends_at_underscore_and_digit(self):
        # an underscore or a digit ends a word, so "_KSR_" in the 2026 lure name counts
        r = self.lex.score("الاستعلام_KSR_.apk")
        self.assertEqual((r["score"], r["level"]), (8, "high"))
        self.assertIn("impersonated_org", r["matches"])
        self.assertIn("app_label", self.lex.score("MINCOINAC")["matches"])
        self.assertEqual(self.lex.score("تسهيل2024")["score"], 2)
        self.assertEqual(self.lex.score("التسهيلات")["score"], 0)

    def test_2026_file_names(self):
        for name, *_ in D.OA_2026_FILENAMES:
            if "KSR" in name:
                self.assertEqual(self.lex.score(name)["level"], "high", name)

    def test_cap_per_category(self):
        r = self.lex.score("المستفيدين النازحين احصائيات استعلام")
        self.assertEqual(r["score"], 2 * 2)


if __name__ == "__main__":
    unittest.main()
