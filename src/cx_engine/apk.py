"""Single-pass APK inspection: hashes, manifest (binary XML), signers (v1/v2/v3), dex needles."""
from __future__ import annotations

import hashlib
import re
import struct
import zipfile
from dataclasses import asdict, dataclass, field
from typing import Any

from .config import Config

NEEDLES: dict[str, bytes] = {
    "sms_manager": b"Landroid/telephony/SmsManager;",
    "dex_loader": b"Ldalvik/system/DexClassLoader;",
    "device_admin": b"Landroid/app/admin/DevicePolicyManager;",
    "root_su": b"/system/bin/su",
}
_DEX = re.compile(r"^classes\d*\.dex$")


@dataclass
class ApkFacts:
    sha256: str = ""
    md5: str = ""
    sha1: str = ""
    size: int = 0
    is_apk: bool = False
    manifest_ok: bool = False
    package: str | None = None
    target_sdk: int | None = None
    permissions: list[str] = field(default_factory=list)
    bound: list[str] = field(default_factory=list)       # permissions required by declared components
    signers: list[str] = field(default_factory=list)     # sha256 of signing certificates
    dex_hits: list[str] = field(default_factory=list)
    embedded: list[str] = field(default_factory=list)    # hidden dex/apk payloads

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def hash_file(path: str) -> tuple[str, str, str, int]:
    s256, m, s1, n = hashlib.sha256(), hashlib.md5(), hashlib.sha1(), 0
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            s256.update(chunk); m.update(chunk); s1.update(chunk); n += len(chunk)
    return s256.hexdigest(), m.hexdigest(), s1.hexdigest(), n


# ---- binary AndroidManifest.xml --------------------------------------------------------------
def _string_pool(d: bytes, pos: int) -> list[str]:
    count, _, flags, start = struct.unpack_from("<IIII", d, pos + 8)
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from(f"<{count}I", d, pos + 28)
    out = []
    for o in offsets:
        p = pos + start + o
        try:
            if utf8:
                n = d[p]; p += 2 if n & 0x80 else 1
                bl = d[p]; p += 1
                if bl & 0x80:
                    bl = ((bl & 0x7F) << 8) | d[p]; p += 1
                out.append(d[p:p + bl].decode("utf-8", "replace"))
            else:
                n = struct.unpack_from("<H", d, p)[0]; p += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", d, p)[0]; p += 2
                out.append(d[p:p + n * 2].decode("utf-16le", "replace"))
        except (IndexError, struct.error):
            out.append("")
    return out


def parse_manifest(d: bytes) -> dict[str, Any]:
    if len(d) < 8 or struct.unpack_from("<H", d, 0)[0] != 0x0003:
        return {}
    res: dict[str, Any] = {"permissions": [], "bound": [], "package": None, "target_sdk": None}
    strings: list[str] = []
    pos, end = 8, min(struct.unpack_from("<I", d, 4)[0], len(d))
    try:
        while pos + 8 <= end:
            ctype, _, size = struct.unpack_from("<HHI", d, pos)
            if size < 8:
                break
            if ctype == 0x0001:
                strings = _string_pool(d, pos)
            elif ctype == 0x0102 and strings:
                name_idx = struct.unpack_from("<I", d, pos + 20)[0]
                a_start, a_size, a_count = struct.unpack_from("<HHH", d, pos + 24)
                tag = strings[name_idx] if name_idx < len(strings) else ""
                for i in range(a_count):
                    b = pos + 16 + a_start + i * a_size
                    an, raw = struct.unpack_from("<II", d, b + 4)
                    dtype, data = d[b + 15], struct.unpack_from("<I", d, b + 16)[0]
                    key = strings[an] if an < len(strings) else ""
                    val = strings[raw] if raw != 0xFFFFFFFF and raw < len(strings) else (
                        strings[data] if dtype == 0x03 and data < len(strings) else None)
                    if tag == "uses-permission" and key == "name" and val:
                        res["permissions"].append(val)
                    elif tag == "manifest" and key == "package":
                        res["package"] = val
                    elif tag == "uses-sdk" and key == "targetSdkVersion" and dtype == 0x10:
                        res["target_sdk"] = data
                    elif tag in ("service", "receiver") and key == "permission" and val:
                        res["bound"].append(val)
            pos += size
    except (struct.error, IndexError):
        pass
    return res


# ---- signing certificates --------------------------------------------------------------------
def _u32(b: bytes, p: int) -> int:
    return struct.unpack_from("<I", b, p)[0]


def _signers_from_block(val: bytes) -> list[str]:
    out: list[str] = []
    try:
        p, end = 4, 4 + _u32(val, 0)
        while p < end:
            sl = _u32(val, p); signer = val[p + 4:p + 4 + sl]; p += 4 + sl
            signed = signer[4:4 + _u32(signer, 0)]
            q = 4 + _u32(signed, 0)
            certs = signed[q + 4:q + 4 + _u32(signed, q)]
            r = 0
            while r < len(certs):
                n = _u32(certs, r)
                out.append(hashlib.sha256(certs[r + 4:r + 4 + n]).hexdigest())
                r += 4 + n
    except struct.error:
        pass
    return out


def signers_v2v3(path: str) -> list[str]:
    with open(path, "rb") as f:
        f.seek(0, 2); size = f.tell()
        f.seek(size - min(size, 65557)); buf = f.read()
        i = buf.rfind(b"PK\x05\x06")
        if i < 0:
            return []
        cd = _u32(buf, i + 16)
        if cd < 32:
            return []
        f.seek(cd - 24); foot = f.read(24)
        if foot[8:] != b"APK Sig Block 42":
            return []
        blk = struct.unpack_from("<Q", foot, 0)[0]
        if blk > (32 << 20) or cd - blk - 8 < 0:
            return []
        f.seek(cd - blk - 8); data = f.read(blk + 8)
    fps: list[str] = []
    pos, end = 8, len(data) - 24
    while pos + 12 <= end:
        ln = struct.unpack_from("<Q", data, pos)[0]
        if ln < 4:
            break
        if _u32(data, pos + 8) in (0x7109871A, 0xF05368C0):
            fps += _signers_from_block(data[pos + 12:pos + 8 + ln])
        pos += 8 + ln
    return fps


def signers_v1(zf: zipfile.ZipFile) -> list[str]:
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.serialization import pkcs7
    except ImportError:
        return []
    out = []
    for n in zf.namelist():
        if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC")):
            try:
                out += [c.fingerprint(hashes.SHA256()).hex() for c in pkcs7.load_der_pkcs7_certificates(zf.read(n))]
            except Exception:  # noqa: BLE001, S110  (a bad cert must not abort the scan)
                pass
    return out


# ---- entry point -----------------------------------------------------------------------------
def inspect(path: str, cfg: Config | None = None) -> ApkFacts:
    cfg = cfg or Config()
    f = ApkFacts()
    f.sha256, f.md5, f.sha1, f.size = hash_file(path)
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError):
        return f
    with zf:
        names = zf.namelist()
        if "AndroidManifest.xml" not in names:
            return f
        f.is_apk = True
        m = parse_manifest(zf.read("AndroidManifest.xml"))
        f.manifest_ok = bool(m)
        f.package, f.target_sdk = m.get("package"), m.get("target_sdk")
        f.permissions = sorted(set(m.get("permissions", [])))
        f.bound = sorted(set(m.get("bound", [])))
        f.signers = sorted(set(signers_v2v3(path) or signers_v1(zf)))
        hits: set[str] = set()
        for n in names:
            if _DEX.match(n):
                data = zf.open(n).read(cfg.max_dex_bytes)
                hits |= {k for k, needle in NEEDLES.items() if needle in data}
        f.dex_hits = sorted(hits)
        for n in [x for x in names if x.startswith(("assets/", "res/raw/"))][:300]:
            low = n.lower()
            if low.endswith((".apk", ".dex")):
                f.embedded.append(n)
            elif not low.endswith((".png", ".jpg", ".webp", ".ttf", ".otf", ".json", ".xml", ".txt")):
                with zf.open(n) as fh:
                    if fh.read(4) == b"dex\n":
                        f.embedded.append(n)
    return f
