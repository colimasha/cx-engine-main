from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, feeds
from .engine import Engine
from .models import Verdict

# Plain geometric icons, no emoji. Colour only when attached to a terminal.
ICON = {Verdict.TRUSTED: ("\u25c6", "34"), Verdict.CLEAN: ("\u25cf", "32"),
        Verdict.SUSPICIOUS: ("\u25b2", "33"), Verdict.MALICIOUS: ("\u25a0", "31")}


def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if sys.stdout.isatty() else text


def _expand(paths: list[str]) -> list[Path]:
    out: list[Path] = []
    for p in map(Path, paths):
        out += sorted(p.rglob("*.apk")) if p.is_dir() else [p]
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cx", description="CX Engine")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan APK files or folders")
    s.add_argument("paths", nargs="+")
    s.add_argument("--json", action="store_true")
    s.add_argument("--workers", type=int, default=4)
    u = sub.add_parser("update", help="download open-source feeds")
    u.add_argument("--source", action="append", choices=list(feeds.RUNNERS))
    u.add_argument("--scope", choices=["android", "all"], default="android")
    u.add_argument("--full", action="store_true", help="MalwareBazaar full dump instead of recent")
    sub.add_parser("stats")
    lk = sub.add_parser("lookup", help="reputation lookup by md5/sha1/sha256")
    lk.add_argument("hash")
    ex = sub.add_parser("export", help="write all sha256 blocklist entries, one per line")
    ex.add_argument("--out", required=True)
    im = sub.add_parser("import", help="import your own hash list")
    im.add_argument("file")
    im.add_argument("--source", required=True)
    im.add_argument("--family", default="custom")
    im.add_argument("--good", action="store_true", help="treat entries as known-good file hashes")
    sv = sub.add_parser("serve", help="run the HTTP API")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8787)
    a = ap.parse_args(argv)

    if a.cmd == "serve":
        import uvicorn

        from .server import create_app
        uvicorn.run(create_app(), host=a.host, port=a.port)
        return 0

    eng = Engine()
    if a.cmd == "scan":
        targets = [t for t in _expand(a.paths) if t.is_file()]
        missing = [p for p in a.paths if not Path(p).exists()]
        for m in missing:
            print(f"{_c(ICON[Verdict.SUSPICIOUS][0], '33')} skipped, not found: {m}", file=sys.stderr)
        if not targets:
            return 3
        results = eng.scan_many(targets, a.workers)
        if a.json:
            print(json.dumps([r.to_dict() for r in results], indent=2))
        for r in [] if a.json else results:
            icon, col = ICON[r.verdict]
            print(f"{_c(icon, col)} {r.verdict.value.upper():<10} score {r.score:<3} {r.sha256[:16]}  "
                  f"{r.facts.get('package') or '-'}  ({r.duration_ms} ms)")
            for f in r.findings:
                print(f"    - [{f.kind}] {f.title} ({f.source})")
        worst = max((r.verdict for r in results), key=list(Verdict).index, default=Verdict.CLEAN)
        return {Verdict.MALICIOUS: 2, Verdict.SUSPICIOUS: 1}.get(worst, 0)
    if a.cmd == "update":
        def log(name: str, r: dict) -> None:
            ok = r["status"] != "error"
            print(f"{_c(ICON[Verdict.CLEAN if ok else Verdict.MALICIOUS][0], '32' if ok else '31')} "
                  f"{name:<14} {r['status']:<10} {r.get('count', 0):>9} rows {r.get('error', '')}")
        feeds.update(eng.db, a.source, a.scope, a.full, log)
        return 0
    if a.cmd == "stats":
        for k, v in sorted(eng.db.counts().items()):
            print(f"{k:<20} {v:>10}")
        return 0
    if a.cmd == "lookup":
        print(json.dumps(eng.scan_hash(a.hash).to_dict(), indent=2))
        return 0
    if a.cmd == "export":
        with open(a.out, "w") as fh:
            print(f"{eng.db.export_sha256(fh)} hashes written to {a.out}")
        return 0
    if a.cmd == "import":
        with open(a.file) as fh:
            hashes = [ln.split()[0].lower() for ln in fh if ln.strip() and not ln.startswith("#")]
        if a.good:
            n = eng.db.add_good((("file", h, a.source) for h in hashes), a.source)
        else:
            n = eng.db.add_signatures(((h, a.family) for h in hashes), a.source)
        eng.db.refresh_counts()
        print(f"{n} rows imported")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
