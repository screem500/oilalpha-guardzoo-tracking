#!/usr/bin/env python3
"""Check which of the dataset's sample hashes MalwareBazaar holds, and
optionally download them for analysis in an isolated lab.

MalwareBazaar needs a free abuse.ch Auth-Key. Put it in the environment,
never in a file inside the repository:

    export MB_AUTH_KEY=...                  # from https://bazaar.abuse.ch/api/
    python3 tools/fetch_samples.py                     # availability only
    python3 tools/fetch_samples.py --download          # also fetch the ZIPs

Writes samples/index.csv (one row per hash). With --download, each sample
is saved as samples/<sha256>.zip exactly as MalwareBazaar serves it: an
AES-encrypted ZIP with the password "infected". The script never unpacks or
opens a sample. samples/ is ignored by git.

Safety: download only inside a virtual machine kept for malware analysis,
never on a personal phone or laptop, and never commit or upload a sample.
"""
import argparse
import csv
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
API = "https://mb-api.abuse.ch/api/v1/"
DEFAULT_HASH_FILES = [REPO / "iocs" / "oilalpha" / "sha256.txt", REPO / "iocs" / "guardzoo" / "sha256.txt"]
INDEX_HEADER = ["sha256", "cluster", "status", "file_name", "file_type", "first_seen", "signature", "tags", "downloaded"]


def post(form, key, timeout=60):
    req = urllib.request.Request(API, data=urllib.parse.urlencode(form).encode(),
                                 headers={"Auth-Key": key, "User-Agent": "oilalpha-guardzoo-tracking/1.1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.headers.get("Content-Type", ""), r.read()


def info_row(sha, cluster, reply):
    """Turn a get_info JSON reply into an index row."""
    status = reply.get("query_status", "unknown")
    row = {"sha256": sha, "cluster": cluster, "status": status, "file_name": "", "file_type": "",
           "first_seen": "", "signature": "", "tags": "", "downloaded": ""}
    if status == "ok" and reply.get("data"):
        d = reply["data"][0]
        row.update(file_name=d.get("file_name") or "", file_type=d.get("file_type") or "",
                   first_seen=d.get("first_seen") or "", signature=d.get("signature") or "",
                   tags=";".join(d.get("tags") or []))
    return row


def read_hashes(files):
    out = []
    for f in files:
        cluster = Path(f).parent.name
        for line in Path(f).read_text(encoding="utf-8").splitlines():
            h = line.strip().lower()
            if len(h) == 64 and all(c in "0123456789abcdef" for c in h):
                out.append((h, cluster))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="MalwareBazaar availability check and download.")
    ap.add_argument("--hashes", action="append", help="file with SHA-256 hashes (default: the dataset's lists)")
    ap.add_argument("--out", default=str(REPO / "samples"), help="output folder (default: samples/)")
    ap.add_argument("--download", action="store_true", help="download available samples as encrypted ZIPs")
    ap.add_argument("--pause", type=float, default=1.0)
    a = ap.parse_args(argv)
    key = os.environ.get("MB_AUTH_KEY", "").strip()
    if not key:
        ap.error("set MB_AUTH_KEY to your abuse.ch Auth-Key (https://bazaar.abuse.ch/api/)")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for sha, cluster in read_hashes(a.hashes or DEFAULT_HASH_FILES):
        try:
            _, body = post({"query": "get_info", "hash": sha}, key)
            row = info_row(sha, cluster, json.loads(body))
        except Exception as e:
            row = info_row(sha, cluster, {"query_status": f"error: {type(e).__name__}"})
        if a.download and row["status"] == "ok":
            target = out / f"{sha}.zip"
            if target.exists():
                row["downloaded"] = "already present"
            else:
                try:
                    ctype, blob = post({"query": "get_file", "sha256_hash": sha}, key, timeout=180)
                    if blob[:2] == b"PK":
                        target.write_bytes(blob)
                        row["downloaded"] = "yes"
                    else:
                        row["downloaded"] = "no: " + json.loads(blob).get("query_status", ctype)
                except Exception as e:
                    row["downloaded"] = f"error: {type(e).__name__}"
        rows.append(row)
        print(f"{sha[:16]}…  {cluster:<9} {row['status']:<16} {row['signature']} {row['downloaded']}".rstrip())
        time.sleep(a.pause)
    with open(out / "index.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=INDEX_HEADER, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    have = sum(r["status"] == "ok" for r in rows)
    print(f"{have} of {len(rows)} hashes available on MalwareBazaar; index written to {out / 'index.csv'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
