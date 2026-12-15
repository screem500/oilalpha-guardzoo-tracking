"""Synthetic Android structures for offline tests. Nothing here is malware:
the files only have the layout of a DEX file, a binary manifest and a PKCS#7
signature block, filled with test strings."""
import io
import struct
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from apk_triage import mutf8_encode  # noqa: E402


def uleb128(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def make_dex(strings):
    n = len(strings)
    ids_off = 0x70
    data_off = ids_off + 4 * n
    data, offsets = bytearray(), []
    for s in strings:
        offsets.append(data_off + len(data))
        units = len(s.encode("utf-16-le")) // 2
        data += uleb128(units) + mutf8_encode(s) + b"\x00"
    header = bytearray(0x70)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<II", header, 0x38, n, ids_off)
    return bytes(header) + struct.pack(f"<{n}I", *offsets) + bytes(data)


def _chunk(ctype, header_rest, body):
    hsize = 8 + len(header_rest)
    return struct.pack("<HHI", ctype, hsize, hsize + len(body)) + header_rest + body


def make_axml(package, version_name, permissions):
    strings = ["manifest", "package", "versionName", "uses-permission", "name", package, version_name] + permissions
    idx = {s: i for i, s in enumerate(strings)}
    data, offsets = bytearray(), []
    for s in strings:
        offsets.append(len(data))
        enc = s.encode("utf-16-le")
        data += struct.pack("<H", len(enc) // 2) + enc + b"\x00\x00"
    while len(data) % 4:
        data += b"\x00"
    count = len(strings)
    strings_start = 28 + 4 * count
    pool = _chunk(0x0001, struct.pack("<IIIII", count, 0, 0, strings_start, 0),
                  struct.pack(f"<{count}I", *offsets) + bytes(data))

    def attr(name, value):
        return struct.pack("<IIIHBBI", 0xFFFFFFFF, idx[name], idx[value], 8, 0, 0x03, idx[value])

    def start(tag, attrs):
        ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, idx[tag], 20, 20, len(attrs), 0, 0, 0)
        return _chunk(0x0102, struct.pack("<II", 1, 0xFFFFFFFF), ext + b"".join(attrs))

    nodes = start("manifest", [attr("package", package), attr("versionName", version_name)])
    for p in permissions:
        nodes += start("uses-permission", [attr("name", p)])
    body = pool + nodes
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def der(tag, content):
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + length + content


OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")
OID_DATA = bytes.fromhex("2a864886f70d010701")


def make_pkcs7(certs):
    signed = der(0x30, der(0x02, b"\x01") + der(0x31, b"") + der(0x30, der(0x06, OID_DATA))
                 + der(0xA0, b"".join(certs)) + der(0x31, b""))
    return der(0x30, der(0x06, OID_SIGNED_DATA) + der(0xA0, signed))


def fake_cert(label):
    return der(0x30, der(0x30, der(0x02, b"\x01") + der(0x0C, label.encode())) + der(0x03, b"\x00" + b"\x11" * 64))


def make_apk(dex_strings, package="org.example.test", permissions=("android.permission.READ_SMS",), cert_label="test"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", make_axml(package, "1.0", list(permissions)))
        z.writestr("classes.dex", make_dex(dex_strings))
        z.writestr("META-INF/CERT.RSA", make_pkcs7([fake_cert(cert_label)]))
        z.writestr("res/raw/readme.txt", "test fixture")
    return buf.getvalue()
