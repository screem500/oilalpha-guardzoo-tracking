#!/usr/bin/env python3
"""Draft a code-based YARA rule from the DEX strings shared by a set of samples.

Hash and hostname rules break as soon as an operator rebuilds an app or
changes a C2 name. Strings inside the code (class and method names, protocol
keys, format strings) survive much longer. This tool finds the DEX strings
that a cluster's samples share, removes framework strings and anything also
present in a benign reference set, ranks the rest and writes a draft rule:

    python3 -I tools/yara_from_dex.py --name GuardZoo_code \\
        --sample a.apk --sample b.apk --sample c.dex \\
        --benign clean1.apk --benign clean2.apk --out guardzoo_code.yar

Inputs are APK or DEX files (parsed with tools/apk_triage.py, never run).
The rule matches DEX files, so scan extracted classes*.dex files or use a
scanner that unpacks APKs. Treat the output as a draft: review every string,
test against a large benign corpus, then publish.
"""
import argparse
import io
import re
import sys
import zipfile
from datetime import date
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import apk_triage as T  # noqa: E402

FRAMEWORK_PREFIXES = ("Landroid/", "Landroidx/", "Ljava/", "Ljavax/", "Lkotlin/", "Lkotlinx/", "Ldalvik/",
                      "Lcom/google/", "Lorg/json/", "Lorg/apache/", "Lorg/xml/", "Lorg/w3c/", "Lsun/", "Llibcore/",
                      "Lokhttp3/", "Lokio/", "Lcom/squareup/", "Lretrofit2/", "Lio/reactivex/", "Lcom/facebook/")
COMMON = {"<init>", "<clinit>", "toString", "equals", "hashCode", "valueOf", "getInstance", "onCreate", "onDestroy",
          "onResume", "onPause", "onStart", "onStop", "onReceive", "run", "this$0", "TAG", "context", "intent",
          "SourceFile", "value", "length", "append", "close", "content://", "application/json", "UTF-8"}
SHORTY_RE = re.compile(r"^[VZBSCIJFDL]{1,40}$")      # method shorty descriptors such as VLLI


def dex_blobs(path):
    data = T.read_input(path)
    if T.is_dex(data):
        return [data]
    if zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos = [i for i in T.checked_zip_infos(z) if re.fullmatch(r"classes\d*\.dex", i.filename)]
            return [T.read_entry(z, i) for i in infos]
    raise ValueError(f"{path}: neither APK nor DEX")


def strings_of(path):
    out = set()
    for blob in dex_blobs(path):
        out.update(T.dex_strings(blob))
    return out


def eligible(s):
    if not (8 <= len(s) <= 120) or s in COMMON:
        return False
    if s.startswith(FRAMEWORK_PREFIXES) or s.startswith("[") or SHORTY_RE.match(s):
        return False
    if not s.isprintable() or s.strip() != s:
        return False
    return True


def score(s):
    v = min(len(s), 60)
    if s.startswith("L") and s.endswith(";"):
        v += 15                                           # an app-specific class path
    if "/" in s and not s.startswith("L"):
        v += 10                                           # URL path or resource path
    if any(c in s for c in "%{}=&?"):
        v += 10                                           # format string or protocol field
    if any(ord(c) > 0x7F for c in s):
        v += 5                                            # Arabic or other non-ASCII text
    return v


def yara_string(s):
    b = T.mutf8_encode(s)
    if all(0x20 <= ch < 0x7F for ch in b) and '"' not in s and "\\" not in s:
        return f'"{s}" ascii'
    return "{ " + " ".join(f"{ch:02X}" for ch in b) + " }"


def select(samples, benign=(), min_share=1.0, limit=12):
    sets = [strings_of(p) for p in samples]
    need = max(1, round(min_share * len(sets)))
    counts = {}
    for st in sets:
        for s in st:
            counts[s] = counts.get(s, 0) + 1
    bad = set()
    for p in benign:
        bad |= strings_of(p)
    cand = [s for s, c in counts.items() if c >= need and s not in bad and eligible(s)]
    cand.sort(key=lambda s: (-score(s), s))
    return cand[:limit], len(sets)


def render(name, strings, n_samples, author, min_of, notes=""):
    ident = re.sub(r"[^A-Za-z0-9_]", "_", name)
    lines = [f"rule {ident}", "{", "    meta:",
             f'        author = "{author}"',
             f'        date = "{date.today().isoformat()}"',
             f'        description = "Draft code-string rule from {n_samples} sample(s); review before use"',
             '        generator = "tools/yara_from_dex.py"']
    if notes:
        lines.append(f'        notes = "{notes}"')
    lines += ["    strings:"]
    for i, s in enumerate(strings, 1):
        lines.append(f"        $s{i:02d} = {yara_string(s)}")
    k = min(min_of, len(strings))
    lines += ["    condition:", f"        uint32(0) == 0x0a786564 and {k} of ($s*)", "}"]
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Draft a YARA rule from DEX strings shared by samples.")
    ap.add_argument("--name", required=True, help="rule name")
    ap.add_argument("--sample", action="append", required=True, help="APK or DEX of the cluster; repeatable")
    ap.add_argument("--benign", action="append", default=[], help="benign APK or DEX to subtract; repeatable")
    ap.add_argument("--min-share", type=float, default=1.0, help="fraction of samples a string must appear in")
    ap.add_argument("--limit", type=int, default=12, help="most strings to keep")
    ap.add_argument("--min-of", type=int, default=4, help="strings required to match")
    ap.add_argument("--author", default="Mijlad Al-Subaie (@Al7lhh223)")
    ap.add_argument("--out", help="write the rule here instead of stdout")
    a = ap.parse_args(argv)
    if not 0 < a.min_share <= 1:
        ap.error("--min-share must be greater than 0 and at most 1")
    if a.limit < 1 or a.min_of < 1:
        ap.error("--limit and --min-of must be positive integers")
    strings, n = select(a.sample, a.benign, a.min_share, a.limit)
    if not strings:
        print("No shared, distinctive strings found. Add samples or lower --min-share.", file=sys.stderr)
        return 1
    rule = render(a.name, strings, n, a.author, a.min_of)
    if a.out:
        Path(a.out).write_text(rule, encoding="utf-8")
    else:
        sys.stdout.write(rule)
    return 0


if __name__ == "__main__":
    sys.exit(main())
