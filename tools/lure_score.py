#!/usr/bin/env python3
"""Score Arabic or English text against the OilAlpha / GuardZoo lure lexicon.

Ranks messages, channel posts or file names for human review. It reads text
only: it never opens links, downloads files or contacts anyone.

Usage:
    python3 tools/lure_score.py "اسماء المستفيدين من الحوالات النقدية.apk"
    python3 tools/lure_score.py --file message.txt
    python3 tools/lure_score.py --jsonl posts.jsonl --field text > scored.jsonl
    cat names.txt | python3 tools/lure_score.py --lines

Output is JSON: score, level (none, low, medium, high) and the matched
terms by category. A score is a reason to look, never a verdict.
"""
import argparse
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_LEXICON = REPO / "hunting" / "lure_lexicon.json"

_DIACRITICS = re.compile("[ؐ-ًؚ-ٰٟۖ-ۭـ]")
_TRANS = str.maketrans({
    "أ": "ا", "إ": "ا", "آ": "ا", "ٱ": "ا", "ى": "ي", "ة": "ه", "ؤ": "و", "ئ": "ي",
    **{chr(0x0660 + i): str(i) for i in range(10)},      # Arabic-Indic digits
    **{chr(0x06F0 + i): str(i) for i in range(10)},      # Extended (Persian) digits
    "‏": " ", "‎": " ", "​": "",
})
_SPACE = re.compile(r"\s+")


def normalize(text):
    t = _DIACRITICS.sub("", text).translate(_TRANS).lower()
    return _SPACE.sub(" ", t).strip()


class Lexicon:
    def __init__(self, path=DEFAULT_LEXICON):
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        self.levels = raw["levels"]
        self.cap = raw.get("max_hits_per_category", 2)
        self.categories = {}
        for name, cat in raw["categories"].items():
            terms = []
            for t in cat["terms"]:
                norm = normalize(t["term"])
                if t.get("whole_word"):
                    # a whole word ends at anything that is not a letter, so
                    # "_KSR_" and "KSR2026" match while "scared" does not
                    rx = re.compile(r"(?<![^\W\d_])" + re.escape(norm) + r"(?![^\W\d_])")
                else:
                    rx = re.compile(re.escape(norm))
                terms.append((t["term"], rx, t.get("source", "")))
            self.categories[name] = (cat["weight"], terms)

    def score(self, text):
        norm = normalize(text)
        matches, score = {}, 0
        for name, (weight, terms) in self.categories.items():
            hits = [(term, src) for term, rx, src in terms if rx.search(norm)]
            if hits:
                matches[name] = [{"term": term, "source": src} for term, src in hits]
                score += weight * min(len(hits), self.cap)
        level = "none"
        for lvl in ("low", "medium", "high"):
            if score >= self.levels[lvl]:
                level = lvl
        return {"score": score, "level": level, "matches": matches}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Score text against the lure lexicon.")
    ap.add_argument("text", nargs="*", help="text to score")
    ap.add_argument("--file", help="score the whole file as one text")
    ap.add_argument("--lines", action="store_true", help="score each line of stdin separately")
    ap.add_argument("--jsonl", help="score a JSON Lines file; adds a lure_score field to each record")
    ap.add_argument("--field", default="text", help="field holding the text in --jsonl mode (default: text)")
    ap.add_argument("--lexicon", default=str(DEFAULT_LEXICON))
    a = ap.parse_args(argv)
    lex = Lexicon(a.lexicon)
    out = sys.stdout
    if a.jsonl:
        with open(a.jsonl, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    rec = json.loads(line)
                    rec["lure_score"] = lex.score(str(rec.get(a.field, "")))
                    out.write(json.dumps(rec, ensure_ascii=False) + "\n")
    elif a.lines:
        for line in sys.stdin:
            if line.strip():
                out.write(json.dumps({"text": line.rstrip("\n"), **lex.score(line)}, ensure_ascii=False) + "\n")
    else:
        text = Path(a.file).read_text(encoding="utf-8") if a.file else " ".join(a.text) or sys.stdin.read()
        out.write(json.dumps(lex.score(text), ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
