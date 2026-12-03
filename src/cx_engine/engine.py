from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import feeds, rules
from .apk import ApkFacts, inspect
from .config import Config
from .hashdb import HashDB
from .models import Finding, ScanResult, Verdict

Detector = Callable[[ApkFacts], Iterable[Finding]]


class Engine:
    """Pipeline: hashes -> allowlist -> YARA -> heuristics -> custom detectors -> verdict."""

    def __init__(self, config: Config | None = None):
        from . import __version__
        self.version = __version__
        self.cfg = config or Config.from_env()
        self.db = HashDB(self.cfg.db_path)
        self.detectors: list[Detector] = []
        self._yara: list = self._load_yara()
        self._lock = threading.Lock()
        self.updating = False

    # ---- extension points -----------------------------------------------------------------
    def register_detector(self, fn: Detector) -> Detector:
        """Plug in your own checks: fn(facts) -> iterable of Finding."""
        self.detectors.append(fn)
        return fn

    def _load_yara(self) -> list:
        try:
            import yara
        except ImportError:
            return []
        out = []
        for p in sorted(self.cfg.rules_dir.rglob("*.yar*")):
            try:
                out.append(yara.compile(filepath=str(p)))
            except Exception:  # noqa: BLE001, S112  (a broken rule file must not disable the engine)
                continue
        return out

    # ---- scanning -------------------------------------------------------------------------
    def sources_total(self) -> int:
        return len({s.split(":")[0] for s in self.db.counts() if not s.startswith("good:")})

    def _signature_findings(self, hashes: dict[str, str]) -> list[Finding]:
        out = []
        for algo, h in hashes.items():
            for src, fam in (self.db.lookup(h) if h else []):
                out.append(Finding(f"CX-SIG-{algo.upper()}", f"Known malware: {fam or 'unnamed'}", "hash",
                                   "high", 100, src, f"{algo} {h}"))
        return out

    def _yara_findings(self, path: str) -> list[Finding]:
        out = []
        for rs in self._yara:
            try:
                for m in rs.match(path, timeout=20):
                    high = str(m.meta.get("confidence", "medium")).lower() == "high"
                    out.append(Finding(f"CX-YARA-{m.rule}", m.meta.get("description", m.rule), "yara",
                                       "high" if high else "medium", 100 if high else 30, f"yara:{m.namespace}"))
            except Exception:  # noqa: BLE001, S112
                continue
        return out

    def _finish(self, r: ScanResult, findings: list[Finding], exact: str | None, signer: str | None) -> ScanResult:
        confirmed = any(f.weight >= 100 for f in findings)
        if exact is not None:
            if confirmed:  # exact allowlisted file vs. blocklist hit: almost always a list error
                findings = [f for f in findings if f.weight < 100]
                findings.append(Finding("CX-CONFLICT", "Signature hit overridden by exact allowlist match",
                                        "allowlist", "info"))
            findings.append(Finding("CX-TRUST", f"Exact file published by vetted repository ({exact})",
                                    "allowlist", "info", 0, "allowlist"))
            r.verdict, r.score = Verdict.TRUSTED, 0
        elif confirmed:
            r.verdict, r.score = Verdict.MALICIOUS, 100
        elif signer is not None:
            findings.append(Finding("CX-TRUST", f"Signed by a key used by a vetted repository ({signer})",
                                    "allowlist", "info", 0, "allowlist"))
            r.verdict, r.score = Verdict.TRUSTED, 0
        else:
            r.score = min(99, sum(f.weight for f in findings))
            r.verdict = Verdict.SUSPICIOUS if r.score >= self.cfg.suspicious_threshold else Verdict.CLEAN
        r.findings = findings
        r.sources_total = self.sources_total()
        r.engine = f"cx-engine/{self.version}"
        return r

    def scan_path(self, path: str | Path) -> ScanResult:
        t0, path = time.perf_counter(), str(path)
        facts = inspect(path, self.cfg)
        findings = self._signature_findings({"sha256": facts.sha256, "md5": facts.md5, "sha1": facts.sha1})
        findings += self._yara_findings(path)
        exact = self.db.good_label("file", facts.sha256)
        signer = next((lbl for fp in facts.signers if (lbl := self.db.good_label("signer", fp))), None)
        if exact is None and signer is None:
            findings += rules.evaluate(facts)
            for det in self.detectors:
                findings += list(det(facts))
        r = ScanResult(facts.sha256, facts.md5, facts.sha1, facts.size, facts=facts.to_dict())
        r = self._finish(r, findings, exact, signer)
        r.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        return r

    def scan_hash(self, h: str) -> ScanResult:
        """Reputation lookup by hash only. Nothing but the hash needs to leave the device."""
        t0, h = time.perf_counter(), h.strip().lower()
        algo = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(h))
        if not algo or any(c not in "0123456789abcdef" for c in h):
            raise ValueError("expected a hex md5, sha1 or sha256")
        r = ScanResult(**{algo: h})
        exact = self.db.good_label("file", h) if algo == "sha256" else None
        r = self._finish(r, self._signature_findings({algo: h}), exact, None)
        r.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        return r

    def scan_many(self, paths: Iterable[str | Path], workers: int = 4) -> list[ScanResult]:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            return list(ex.map(self.scan_path, paths))

    # ---- feeds ----------------------------------------------------------------------------
    def update(self, sources: list[str] | None = None, scope: str = "android", full: bool = False,
               log: Callable[[str, dict], None] | None = None) -> dict[str, dict]:
        with self._lock:
            self.updating = True
            try:
                return feeds.update(self.db, sources, scope, full, log)
            finally:
                self.updating = False
