import hashlib
import struct
import zipfile

import pytest

from cx_engine import Config, Engine, Verdict


def make_axml(package: str, perms: list[str]) -> bytes:
    strings = ["package", "name", "manifest", "uses-permission", package, *perms]
    blobs = b"".join(struct.pack("<H", len(s)) + s.encode("utf-16le") + b"\0\0" for s in strings)
    offs, o = [], 0
    for s in strings:
        offs.append(o)
        o += 2 + len(s) * 2 + 2
    blobs += b"\0" * (-len(blobs) % 4)
    start = 28 + 4 * len(strings)
    pool = struct.pack("<HHIIIIII", 1, 28, start + len(blobs), len(strings), 0, 0, start, 0)
    pool += struct.pack(f"<{len(strings)}I", *offs) + blobs

    def elem(name, attr, val):
        return (struct.pack("<HHIII", 0x102, 16, 56, 0, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, name)
                + struct.pack("<HHHHHH", 20, 20, 1, 0, 0, 0)
                + struct.pack("<IIIHBBI", 0xFFFFFFFF, attr, val, 8, 0, 3, val))

    body = elem(2, 0, 4) + b"".join(elem(3, 1, 5 + i) for i in range(len(perms)))
    return struct.pack("<HHI", 3, 8, 8 + len(pool) + len(body)) + pool + body


def make_apk(tmp_path, name, perms, extra=None):
    p = tmp_path / name
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("AndroidManifest.xml", make_axml("com.example." + name[:-4], perms))
        z.writestr("classes.dex", b"dex\n035\0")
        for k, v in (extra or {}).items():
            z.writestr(k, v)
    return p


@pytest.fixture
def eng(tmp_path):
    return Engine(Config(home=tmp_path / "home"))


def test_clean_app_stays_clean(eng, tmp_path):
    r = eng.scan_path(make_apk(tmp_path, "clean.apk", ["android.permission.INTERNET"]))
    assert r.verdict == Verdict.CLEAN and r.score == 0
    assert r.facts["package"] == "com.example.clean"


def test_store_like_permissions_are_not_flagged(eng, tmp_path):
    perms = ["android.permission." + p for p in ("INTERNET", "REQUEST_INSTALL_PACKAGES", "QUERY_ALL_PACKAGES")]
    assert eng.scan_path(make_apk(tmp_path, "store.apk", perms)).verdict == Verdict.CLEAN


def test_hash_hit_is_malicious(eng, tmp_path):
    p = make_apk(tmp_path, "bad.apk", [])
    eng.db.add_signatures([(hashlib.sha256(p.read_bytes()).hexdigest(), "Andr.Test")], "unit")
    r = eng.scan_path(p)
    assert r.verdict == Verdict.MALICIOUS and r.reputation()["malicious"] == 1


def test_dropper_pattern_is_suspicious_but_not_malicious(eng, tmp_path):
    perms = ["android.permission." + p for p in ("READ_SMS", "SEND_SMS", "INTERNET", "REQUEST_INSTALL_PACKAGES")]
    r = eng.scan_path(make_apk(tmp_path, "drop.apk", perms, {"assets/payload.apk": b"x"}))
    assert r.verdict == Verdict.SUSPICIOUS and r.score < 100


def test_allowlist_beats_heuristics(eng, tmp_path):
    perms = ["android.permission." + p for p in ("READ_SMS", "SEND_SMS", "INTERNET", "REQUEST_INSTALL_PACKAGES")]
    p = make_apk(tmp_path, "good.apk", perms, {"assets/payload.apk": b"x"})
    eng.db.add_good([("file", hashlib.sha256(p.read_bytes()).hexdigest(), "org.example")], "fdroid")
    assert eng.scan_path(p).verdict == Verdict.TRUSTED


def test_scan_hash_validation(eng):
    with pytest.raises(ValueError):
        eng.scan_hash("nothex")
    assert eng.scan_hash("0" * 64).verdict == Verdict.CLEAN
