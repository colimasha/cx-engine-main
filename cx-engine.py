#!/usr/bin/env python3
"""Compatibility shim for the original `cx-engine.py <engine> --target <path>` entry point.

`malware` now runs the real engine. `ad` and `web` were simulated prototypes and live in legacy/.
"""
import sys

sys.path.insert(0, "src")
from cx_engine.cli import main  # noqa: E402

if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "malware" and sys.argv[2] == "--target":
        sys.exit(main(["scan", sys.argv[3]]))
    sys.exit("usage: cx-engine.py malware --target <apk or folder>   (full CLI: `cx --help`)")
