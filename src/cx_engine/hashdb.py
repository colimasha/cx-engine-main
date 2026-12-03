from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import TextIO

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS signatures(
  hash BLOB NOT NULL, source TEXT NOT NULL, family TEXT, added INTEGER,
  PRIMARY KEY(hash, source)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS sig_source ON signatures(source);
CREATE TABLE IF NOT EXISTS good(
  kind TEXT NOT NULL, hash BLOB NOT NULL, label TEXT, source TEXT,
  PRIMARY KEY(kind, hash)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
"""


class HashDB:
    """SQLite-backed hash store. Primary-key lookups on raw bytes: microseconds per hash."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._local = threading.local()
        self._conn().executescript(SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "c", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=30)
            c.execute("PRAGMA synchronous=NORMAL")
            self._local.c = c
        return c

    # ---- writes ---------------------------------------------------------------------------
    def add_signatures(self, rows: Iterable[tuple[str, str | None]], source: str,
                       replace: bool = False, batch: int = 50_000) -> int:
        c, now, n, buf = self._conn(), int(time.time()), 0, []
        if replace:
            c.execute("DELETE FROM signatures WHERE source=?", (source,))
        for h, fam in rows:
            try:
                b = bytes.fromhex(h.strip())
            except ValueError:
                continue
            if len(b) not in (16, 20, 32):
                continue
            buf.append((b, source, (fam or "")[:120] or None, now))
            if len(buf) >= batch:
                c.executemany("INSERT OR IGNORE INTO signatures VALUES(?,?,?,?)", buf)
                n += len(buf)
                buf = []
        if buf:
            c.executemany("INSERT OR IGNORE INTO signatures VALUES(?,?,?,?)", buf)
            n += len(buf)
        c.commit()
        return n

    def add_good(self, rows: Iterable[tuple[str, str, str | None]], source: str, replace: bool = False) -> int:
        c, n, buf = self._conn(), 0, []
        if replace:
            c.execute("DELETE FROM good WHERE source=?", (source,))
        for kind, h, label in rows:
            try:
                buf.append((kind, bytes.fromhex(h), label, source))
            except ValueError:
                continue
            if len(buf) >= 50_000:
                c.executemany("INSERT OR IGNORE INTO good VALUES(?,?,?,?)", buf)
                n += len(buf)
                buf = []
        if buf:
            c.executemany("INSERT OR IGNORE INTO good VALUES(?,?,?,?)", buf)
            n += len(buf)
        c.commit()
        return n

    # ---- reads ----------------------------------------------------------------------------
    def lookup(self, hexhash: str) -> list[tuple[str, str | None]]:
        try:
            b = bytes.fromhex(hexhash)
        except ValueError:
            return []
        return self._conn().execute("SELECT source, family FROM signatures WHERE hash=?", (b,)).fetchall()

    def good_label(self, kind: str, hexhash: str) -> str | None:
        try:
            b = bytes.fromhex(hexhash)
        except ValueError:
            return None
        r = self._conn().execute("SELECT COALESCE(label, source) FROM good WHERE kind=? AND hash=?", (kind, b)).fetchone()
        return r[0] if r else None

    # ---- meta / stats ---------------------------------------------------------------------
    def get_meta(self, key: str) -> str | None:
        r = self._conn().execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return r[0] if r else None

    def set_meta(self, key: str, value: str) -> None:
        c = self._conn()
        c.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (key, value))
        c.commit()

    def refresh_counts(self) -> dict[str, int]:
        c = self._conn()
        counts = dict(c.execute("SELECT source, COUNT(*) FROM signatures GROUP BY source").fetchall())
        counts.update({f"good:{k}": v for k, v in c.execute("SELECT kind, COUNT(*) FROM good GROUP BY kind")})
        self.set_meta("counts", json.dumps(counts))
        return counts

    def counts(self) -> dict[str, int]:
        raw = self.get_meta("counts")
        return json.loads(raw) if raw else {}

    def export_sha256(self, fh: TextIO) -> int:
        n = 0
        for (b,) in self._conn().execute("SELECT DISTINCT hash FROM signatures WHERE length(hash)=32"):
            fh.write(b.hex() + "\n")
            n += 1
        return n
