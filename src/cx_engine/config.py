from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _home() -> Path:
    return Path(os.environ.get("CX_ENGINE_HOME", Path.home() / ".cx-engine"))


@dataclass
class Config:
    home: Path = field(default_factory=_home)
    # Heuristics alone can only reach "suspicious", never "malicious".
    suspicious_threshold: int = 50
    max_dex_bytes: int = 64 << 20
    max_upload_bytes: int = 512 << 20

    def __post_init__(self) -> None:
        self.home = Path(self.home)
        for d in (self.home, self.rules_dir, self.tmp_dir):
            d.mkdir(parents=True, exist_ok=True)

    @property
    def db_path(self) -> Path:
        return self.home / "signatures.db"

    @property
    def rules_dir(self) -> Path:
        return self.home / "rules"

    @property
    def tmp_dir(self) -> Path:
        return self.home / "tmp"

    @classmethod
    def from_env(cls) -> Config:
        c = cls()
        if os.environ.get("CX_SUSPICIOUS_THRESHOLD"):
            c.suspicious_threshold = int(os.environ["CX_SUSPICIOUS_THRESHOLD"])
        return c
