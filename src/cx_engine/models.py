from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    TRUSTED = "trusted"        # vouched for by a vetted repository
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"  # heuristics only, needs human judgement
    MALICIOUS = "malicious"    # confirmed by signature or high-confidence YARA


@dataclass
class Finding:
    id: str
    title: str
    kind: str                  # hash | yara | heuristic | allowlist | detector
    severity: str              # info | low | medium | high
    weight: int = 0            # 100 means confirmed
    source: str = "cx-engine"
    detail: str = ""


@dataclass
class ScanResult:
    sha256: str = ""
    md5: str = ""
    sha1: str = ""
    size: int = 0
    verdict: Verdict = Verdict.CLEAN
    score: int = 0
    findings: list[Finding] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    sources_total: int = 0
    duration_ms: float = 0.0
    engine: str = ""

    def reputation(self) -> dict[str, Any]:
        """Shape compatible with cx-store's `Reputation` type."""
        hits = {f.source.split(":")[0] for f in self.findings if f.weight >= 100}
        known = True if (hits or self.verdict == Verdict.TRUSTED) else None
        return {
            "source": "cx-engine",
            "known": known,
            "malicious": len(hits),
            "suspicious": 1 if self.verdict == Verdict.SUSPICIOUS else 0,
            "total": max(self.sources_total, len(hits)),
        }

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["verdict"] = self.verdict.value
        d["reputation"] = self.reputation()
        return d
