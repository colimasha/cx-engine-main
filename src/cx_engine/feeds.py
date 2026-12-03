"""Open-source feed updaters. Each runner downloads, parses and loads one source.

Bad-hash feeds:  MalwareBazaar (abuse.ch), ClamAV (hash signatures, PUA excluded)
Known-good feeds: F-Droid and IzzyOnDroid indexes (exact file hashes + signer fingerprints)
"""
from __future__ import annotations

import csv
import json
import os
import shutil
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Iterator
from pathlib import Path

from .hashdb import HashDB

UA = "cx-engine/0.1 (+https://github.com/your-org/cx-engine)"
URLS = {
    "bazaar_recent": "https://bazaar.abuse.ch/export/csv/recent/",
    "bazaar_full": "https://bazaar.abuse.ch/export/csv/full/",
    "clamav_main": "https://database.clamav.net/main.cvd",
    "clamav_daily": "https://database.clamav.net/daily.cvd",
    "fdroid": "https://f-droid.org/repo/index-v2.json",
    "izzyondroid": "https://apt.izzysoft.de/fdroid/repo/index-v2.json",
}


def _download(db: HashDB, url: str, dest: Path, headers: dict | None = None) -> tuple[bool, str | None]:
    """Conditional GET. Returns (changed, validators-json). 304 means nothing to do."""
    h = {"User-Agent": UA, **(headers or {})}
    old = json.loads(db.get_meta(f"http:{url}") or "{}")
    if old.get("etag"):
        h["If-None-Match"] = old["etag"]
    if old.get("lm"):
        h["If-Modified-Since"] = old["lm"]
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=60) as r, open(dest, "wb") as f:
            shutil.copyfileobj(r, f, 1 << 20)
            val = {"etag": r.headers.get("ETag"), "lm": r.headers.get("Last-Modified")}
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return False, None
        raise
    return True, json.dumps(val)


def _bazaar_rows(path: Path, apk_only: bool) -> Iterator[tuple[str, str]]:
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        lines = (ln for ln in f if not ln.startswith("#"))
        for row in csv.reader(lines, skipinitialspace=True):
            if len(row) < 9:
                continue
            sha, ftype, fam = row[1].strip().lower(), row[6].strip().lower(), row[8].strip() or "unknown"
            if apk_only and ftype not in ("apk", "dex"):
                continue
            if len(sha) == 64:
                yield sha, fam


def _clamav_rows(cvd: Path, prefixes: tuple[str, ...]) -> Iterator[tuple[str, str]]:
    with open(cvd, "rb") as f:
        f.seek(512)  # skip the CVD header, the rest is a gzip tarball
        with tarfile.open(fileobj=f, mode="r|gz") as tar:
            for m in tar:
                if not m.name.endswith((".hdb", ".hsb")):  # .hdu/.hsu are PUA, deliberately skipped
                    continue
                stream = tar.extractfile(m)
                for raw in stream or []:
                    parts = raw.decode("utf-8", "replace").strip().split(":")
                    if len(parts) < 3 or len(parts[0]) not in (32, 64):
                        continue
                    if prefixes and not parts[2].startswith(prefixes):
                        continue
                    yield parts[0].lower(), parts[2]


def _fdroid_rows(path: Path) -> Iterator[tuple[str, str, str]]:
    with open(path, "rb") as f:
        idx = json.load(f)
    for pkg, entry in idx.get("packages", {}).items():
        for ver in (entry.get("versions") or {}).values():
            sha = (ver.get("file") or {}).get("sha256")
            if sha:
                yield "file", sha.lower(), pkg
            for s in (((ver.get("manifest") or {}).get("signer") or {}).get("sha256") or []):
                yield "signer", s.lower(), pkg


# ---- runners ----------------------------------------------------------------------------------
def _run_bazaar(db: HashDB, scope: str, full: bool) -> dict:
    headers = {"Auth-Key": os.environ["CX_ABUSECH_KEY"]} if os.environ.get("CX_ABUSECH_KEY") else {}
    with tempfile.TemporaryDirectory() as td:
        dest = Path(td) / "bazaar"
        changed, val = _download(db, URLS["bazaar_full" if full else "bazaar_recent"], dest, headers)
        if not changed:
            return {"status": "unchanged", "count": 0}
        path = dest
        if zipfile.is_zipfile(dest):
            with zipfile.ZipFile(dest) as z:
                name = z.namelist()[0]
                z.extract(name, td)
                path = Path(td) / name
        n = db.add_signatures(_bazaar_rows(path, scope == "android"), "malwarebazaar")
    db.set_meta(f"http:{URLS['bazaar_full' if full else 'bazaar_recent']}", val or "{}")
    return {"status": "updated", "count": n}


def _run_clamav(db: HashDB, scope: str, full: bool) -> dict:
    prefixes = ("Andr.",) if scope == "android" else ()
    total, any_change = 0, False
    for key, source in (("clamav_main", "clamav:main"), ("clamav_daily", "clamav:daily")):
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "db.cvd"
            changed, val = _download(db, URLS[key], dest)
            if not changed:
                continue
            any_change = True
            total += db.add_signatures(_clamav_rows(dest, prefixes), source, replace=True)
        db.set_meta(f"http:{URLS[key]}", val or "{}")
    return {"status": "updated" if any_change else "unchanged", "count": total}


def _run_index(url_key: str, source: str) -> Callable[[HashDB, str, bool], dict]:
    def run(db: HashDB, scope: str, full: bool) -> dict:
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "index.json"
            changed, val = _download(db, URLS[url_key], dest)
            if not changed:
                return {"status": "unchanged", "count": 0}
            n = db.add_good(_fdroid_rows(dest), source, replace=True)
        db.set_meta(f"http:{URLS[url_key]}", val or "{}")
        return {"status": "updated", "count": n}
    return run


RUNNERS: dict[str, Callable[[HashDB, str, bool], dict]] = {
    "malwarebazaar": _run_bazaar,
    "clamav": _run_clamav,
    "fdroid": _run_index("fdroid", "fdroid"),
    "izzyondroid": _run_index("izzyondroid", "izzyondroid"),
}


def update(db: HashDB, names: list[str] | None = None, scope: str = "android", full: bool = False,
           log: Callable[[str, dict], None] | None = None) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for n in names or list(RUNNERS):
        try:
            out[n] = RUNNERS[n](db, scope, full)
        except Exception as e:  # noqa: BLE001  one broken feed must never block the others
            out[n] = {"status": "error", "error": str(e), "count": 0}
        if log:
            log(n, out[n])
    db.refresh_counts()
    return out
