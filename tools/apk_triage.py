#!/usr/bin/env python3
"""Static triage of an Android sample (APK or DEX) against this dataset.

Parses the file and never runs it: hashes, ZIP entries, package name and
permissions from the binary AndroidManifest.xml, v1 signing certificate
fingerprints, every DEX string, and matches against the repository's
indicators (C2 hostnames, URI paths, ports and certificate hashes).
Standard library only.

    python3 -I tools/apk_triage.py sample.apk
    python3 -I tools/apk_triage.py sample.apk --strings strings.txt --out report.json

Work on samples inside an isolated virtual machine, from a folder of their
own, and never install them on a phone. Keep samples out of the repository
(samples/ is ignored by git) and never upload them anywhere public.

Limits: APK Signature Scheme v2/v3 blocks are not parsed (only v1
META-INF certificates); packed or encrypted DEX payloads hide their strings.
Input, ZIP-entry and DEX-table limits bound resource use on hostile files.
"""
import argparse
import hashlib
import io
import json
import re
import struct
import sys
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# Defensive limits: samples are untrusted input, even when they are only parsed.
MAX_INPUT_BYTES = 100 * 1024 * 1024
MAX_ENTRY_BYTES = 64 * 1024 * 1024
MAX_TOTAL_ENTRY_BYTES = 256 * 1024 * 1024
MAX_ZIP_ENTRIES = 10_000
MAX_DEX_STRINGS = 1_000_000
MAX_XML_STRINGS = 1_000_000


def read_input(path):
    """Read an input only after checking its on-disk size."""
    p = Path(path)
    size = p.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise ValueError(f"input exceeds {MAX_INPUT_BYTES // (1024 * 1024)} MiB limit")
    return p.read_bytes()


def checked_zip_infos(z):
    """Reject excessive entry counts and advertised decompression sizes."""
    infos = z.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        raise ValueError(f"APK has more than {MAX_ZIP_ENTRIES} ZIP entries")
    total = sum(i.file_size for i in infos)
    if total > MAX_TOTAL_ENTRY_BYTES:
        raise ValueError(f"APK entries exceed {MAX_TOTAL_ENTRY_BYTES // (1024 * 1024)} MiB uncompressed")
    return infos


def read_entry(z, info):
    """Read one ZIP entry if its advertised uncompressed size is reasonable."""
    if info.file_size > MAX_ENTRY_BYTES:
        raise ValueError(f"entry exceeds {MAX_ENTRY_BYTES // (1024 * 1024)} MiB limit")
    return z.read(info)


HOST_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                     r"(?:ddns\.net|ddns\.me|sytes\.net|zapto\.org|access\.ly|mypsx\.net|dynns\.com|serveftp\.com|"
                     r"servegame\.com|no-ip\.[a-z]+|hopto\.org|duckdns\.org|online|com|net|org|info|xyz)\b", re.I)
URL_RE = re.compile(r"\b(?:https?|wss?|tcp)://[^\s\"'<>]{4,200}", re.I)
IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")


# ---------------------------------------------------------------------------
# DEX
# ---------------------------------------------------------------------------
def _uleb128(buf, off):
    result = shift = 0
    # A DEX utf16_size is at most 32 bits; five bytes are sufficient.
    for _ in range(5):
        if off >= len(buf):
            raise ValueError("truncated ULEB128 value")
        b = buf[off]
        off += 1
        result |= (b & 0x7F) << shift
        if b < 0x80:
            return result, off
        shift += 7
    raise ValueError("overlong ULEB128 value")


def mutf8_decode(raw):
    """Decode Modified UTF-8 (DEX string data) to str."""
    s = raw.replace(b"\xc0\x80", b"\x00").decode("utf-8", errors="surrogatepass")
    # join CESU-8 surrogate pairs into real characters
    return s.encode("utf-16", "surrogatepass").decode("utf-16", errors="replace")


def mutf8_encode(s):
    """Encode str as Modified UTF-8, the byte form strings take inside a DEX file."""
    out = bytearray()
    for ch in s:
        cp = ord(ch)
        if cp == 0:
            out += b"\xc0\x80"
        elif cp > 0xFFFF:
            u = cp - 0x10000
            for half in (0xD800 + (u >> 10), 0xDC00 + (u & 0x3FF)):
                out += chr(half).encode("utf-8", "surrogatepass")
        else:
            out += ch.encode("utf-8", "surrogatepass")
    return bytes(out)


def is_dex(buf):
    return len(buf) >= 0x70 and buf[:4] == b"dex\n" and buf[7] == 0


def dex_strings(buf):
    """Every entry of the DEX string table, in order, with structural bounds."""
    if not is_dex(buf):
        raise ValueError("not a DEX file")
    if len(buf) > MAX_ENTRY_BYTES:
        raise ValueError("DEX exceeds the entry-size limit")
    size, off = struct.unpack_from("<II", buf, 0x38)
    if size > MAX_DEX_STRINGS or off < 0x70 or off > len(buf) or size > (len(buf) - off) // 4:
        raise ValueError("invalid or excessive DEX string table")
    out = []
    for i in range(size):
        (data_off,) = struct.unpack_from("<I", buf, off + 4 * i)
        if data_off >= len(buf):
            raise ValueError("DEX string offset outside file")
        _, p = _uleb128(buf, data_off)
        end = buf.find(b"\x00", p)
        if end < 0:
            raise ValueError("unterminated DEX string")
        out.append(mutf8_decode(buf[p:end]))
    return out


# ---------------------------------------------------------------------------
# Binary XML (AndroidManifest.xml)
# ---------------------------------------------------------------------------
def _string_pool(buf, off):
    _, hsize, csize = struct.unpack_from("<HHI", buf, off)
    if csize < 28 or off + csize > len(buf):
        raise ValueError("invalid XML string-pool chunk")
    count, _styles, flags, strings_start, _ = struct.unpack_from("<IIIII", buf, off + 8)
    if count > MAX_XML_STRINGS or hsize > csize or count > (csize - hsize) // 4:
        raise ValueError("invalid or excessive XML string table")
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from(f"<{count}I", buf, off + hsize)
    base = off + strings_start
    pool = []
    for o in offsets:
        p = base + o
        if utf8:
            n = buf[p]
            p += 2 if n & 0x80 else 1          # UTF-16 length, unused
            n = buf[p]
            if n & 0x80:
                n = ((n & 0x7F) << 8) | buf[p + 1]
                p += 2
            else:
                p += 1
            pool.append(buf[p:p + n].decode("utf-8", errors="replace"))
        else:
            (n,) = struct.unpack_from("<H", buf, p)
            p += 2
            if n & 0x8000:
                (lo,) = struct.unpack_from("<H", buf, p)
                n = ((n & 0x7FFF) << 16) | lo
                p += 2
            pool.append(buf[p:p + 2 * n].decode("utf-16-le", errors="replace"))
    return pool, off + csize


def parse_axml(buf):
    """Return (elements, strings): elements are (tag, {attribute: value})."""
    if len(buf) < 8:
        raise ValueError("truncated binary XML file")
    typ, hsize, total = struct.unpack_from("<HHI", buf, 0)
    if typ != 0x0003:
        raise ValueError("not a binary XML file")
    if hsize < 8 or total < hsize or total > len(buf):
        raise ValueError("invalid binary XML size")
    off, strings, elements = hsize, [], []
    while off + 8 <= total:
        ctype, chsize, csize = struct.unpack_from("<HHI", buf, off)
        if csize < 8 or off + csize > total:
            raise ValueError("invalid binary XML chunk size")
        if ctype == 0x0001:
            strings, _ = _string_pool(buf, off)
        elif ctype == 0x0102:                           # start element
            _ns, name, astart, asize, acount = struct.unpack_from("<IIHHH", buf, off + 16)
            if asize < 20 or acount > 4096:
                raise ValueError("invalid binary XML attribute list")
            attrs = {}
            p = off + 16 + astart
            for _ in range(acount):
                _ans, aname, raw, _vsize, _res0, dtype, data = struct.unpack_from("<IIIHBBI", buf, p)
                key = strings[aname] if aname < len(strings) else str(aname)
                if raw != 0xFFFFFFFF and raw < len(strings):
                    val = strings[raw]
                elif dtype == 0x03 and data < len(strings):
                    val = strings[data]
                elif dtype == 0x12:
                    val = bool(data)
                else:
                    val = data
                attrs[key] = val
                p += asize
            elements.append((strings[name] if name < len(strings) else str(name), attrs))
        off += csize
    return elements, strings


def manifest_summary(buf):
    elements, _ = parse_axml(buf)
    out = {"package": None, "version_name": None, "permissions": []}
    for tag, attrs in elements:
        if tag == "manifest":
            out["package"] = attrs.get("package")
            out["version_name"] = attrs.get("versionName")
        elif tag in ("uses-permission", "uses-permission-sdk-23") and "name" in attrs:
            out["permissions"].append(attrs["name"])
    return out


# ---------------------------------------------------------------------------
# v1 signing certificates (PKCS#7 SignedData in META-INF/*.RSA|DSA|EC)
# ---------------------------------------------------------------------------
def _tlv(buf, off):
    if off + 2 > len(buf):
        raise ValueError("truncated DER header")
    tag = buf[off]
    n = buf[off + 1]
    p = off + 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or p + k > len(buf):
            raise ValueError("invalid DER length")
        n = int.from_bytes(buf[p:p + k], "big")
        p += k
    if p + n > len(buf):
        raise ValueError("truncated DER value")
    return tag, p, p + n          # tag, value start, value end


def pkcs7_certificates(der):
    """DER bytes of each certificate in a PKCS#7 SignedData blob."""
    tag, p, _ = _tlv(der, 0)                           # ContentInfo SEQUENCE
    if tag != 0x30:
        raise ValueError("not a PKCS#7 ContentInfo")
    _, _, oid_end = _tlv(der, p)                       # contentType OID
    _, inner, _ = _tlv(der, oid_end)                   # [0] EXPLICIT content
    _, q, qend = _tlv(der, inner)                      # SignedData SEQUENCE
    certs = []
    while q < qend:
        t, vs, ve = _tlv(der, q)
        if t == 0xA0:                                   # [0] IMPLICIT certificates
            c = vs
            while c < ve:
                _, _, cve = _tlv(der, c)
                certs.append(bytes(der[c:cve]))
                c = cve
        q = ve
    return certs


def fingerprints(blob):
    return {"md5": hashlib.md5(blob).hexdigest(), "sha1": hashlib.sha1(blob).hexdigest(),
            "sha256": hashlib.sha256(blob).hexdigest()}


# ---------------------------------------------------------------------------
# Repository indicators
# ---------------------------------------------------------------------------
def load_indicators():
    sys.path.insert(0, str(REPO / "tools"))
    import data as D
    samples = list(D.OA_VT_SAMPLES)
    domains = (set(D.OA_2023_DOMAINS) | set(D.OA_2024_DOMAINS) | set(D.OA_2024_PHISHING) |
               set(D.OA_2026_DOMAINS) | set(D.GZ_DOMAINS))
    return {
        "domains": domains,
        "uri_paths": {D.GZ_URI, D.GZ_URI.split("?")[0]},
        "ports": {str(p) for p in set(D.OA_2024_PORTS) | set(D.OA_PORTS_VT)},
        "ips": set(D.IPS),
        "cert_sha1": {D.GZ_CERT_SHA1} | {x["cert_sha1"] for x in samples if x.get("cert_sha1")},
        "sha256": (set(D.OA_2023_SHA256 + D.OA_2024_SHA256 + D.GZ_SHA256) |
                   {x["sha256"] for x in samples}),
        "packages": {x["package"] for x in samples if x.get("package")},
    }


def match_strings(strings, ind):
    found = {"domains": set(), "uri_paths": set(), "ips": set(), "ports": set()}
    net = {"hosts": set(), "urls": set(), "ipv4": set()}
    for s in strings:
        low = s.lower()
        for d in ind["domains"]:
            # Match the complete hostname, not a longer attacker-controlled name.
            if re.search(rf"(?<![a-z0-9.-]){re.escape(d)}\.?(?![a-z0-9.-])", low):
                found["domains"].add(d)
        for u in ind["uri_paths"]:
            if u in s:
                found["uri_paths"].add(u)
        for ip in IPV4_RE.findall(s):
            net["ipv4"].add(ip)
            if ip in ind["ips"]:
                found["ips"].add(ip)
        if s in ind["ports"]:
            found["ports"].add(s)
        net["hosts"].update(h.lower() for h in HOST_RE.findall(s))
        net["urls"].update(URL_RE.findall(s))
    return ({k: sorted(v) for k, v in found.items()}, {k: sorted(v) for k, v in net.items()})


def triage(path, ind=None):
    ind = ind or load_indicators()
    data = read_input(path)
    rep = {"file": Path(path).name, "size": len(data), "hashes": fingerprints(data), "type": None,
           "known_sample": None, "entries": [], "manifest": None, "signing_certificates": [],
           "dex": [], "matches": {}, "network_strings": {}}
    rep["known_sample"] = rep["hashes"]["sha256"] in ind["sha256"]
    all_strings = []
    if is_dex(data):
        rep["type"] = "dex"
        strings = dex_strings(data)
        rep["dex"].append({"name": Path(path).name, "strings": len(strings)})
        all_strings += strings
    elif zipfile.is_zipfile(io.BytesIO(data)):
        rep["type"] = "apk"
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos = checked_zip_infos(z)
            for info in infos:
                rep["entries"].append({"name": info.filename, "size": info.file_size})
            for info in infos:
                n = info.filename
                try:
                    if re.fullmatch(r"classes\d*\.dex", n):
                        buf = read_entry(z, info)
                        strings = dex_strings(buf)
                        rep["dex"].append({"name": n, "sha256": hashlib.sha256(buf).hexdigest(), "strings": len(strings)})
                        all_strings += strings
                    elif n == "AndroidManifest.xml":
                        rep["manifest"] = manifest_summary(read_entry(z, info))
                    elif re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", n, re.I):
                        for cert in pkcs7_certificates(read_entry(z, info)):
                            fp = fingerprints(cert)
                            fp["entry"] = n
                            fp["matches_dataset"] = fp["sha1"] in ind["cert_sha1"]
                            rep["signing_certificates"].append(fp)
                except Exception as e:   # a malformed part must not stop the triage
                    rep.setdefault("errors", []).append(f"{n}: {type(e).__name__}: {e}")
    else:
        rep["type"] = "unknown"
    rep["matches"], rep["network_strings"] = match_strings(all_strings, ind)
    package = (rep["manifest"] or {}).get("package")
    rep["matches"]["packages"] = [package] if package in ind["packages"] else []
    rep["matches"]["cert_sha1"] = sorted({c["sha1"] for c in rep["signing_certificates"]
                                           if c["matches_dataset"]})
    strong = rep["known_sample"] or any(rep["matches"][k] for k in
                                        ("domains", "uri_paths", "packages"))
    if strong:
        rep["verdict_hint"] = "matches this dataset"
    elif rep["matches"]["cert_sha1"]:
        rep["verdict_hint"] = "certificate match only; confirm with other indicators"
    elif rep["matches"]["ips"] or rep["matches"]["ports"]:
        rep["verdict_hint"] = "network indicator match only; confirm with other indicators"
    else:
        rep["verdict_hint"] = "no match with this dataset"
    return rep, all_strings


def main(argv=None):
    ap = argparse.ArgumentParser(description="Static triage of an APK or DEX file (never executes it).")
    ap.add_argument("sample")
    ap.add_argument("--out", help="write the JSON report here instead of stdout")
    ap.add_argument("--strings", help="also write every DEX string to this file")
    a = ap.parse_args(argv)
    try:
        rep, strings = triage(a.sample)
    except (OSError, ValueError, zipfile.BadZipFile) as e:
        ap.exit(1, f"error: {e}\n")
    text = json.dumps(rep, ensure_ascii=False, indent=2)
    if a.out:
        Path(a.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    if a.strings:
        Path(a.strings).write_text("\n".join(s.replace("\n", "\\n") for s in strings) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
