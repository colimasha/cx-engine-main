"""CX Engine: unified open-source malware detection with a low false-positive bias."""
from .config import Config
from .engine import Engine
from .models import Finding, ScanResult, Verdict

__version__ = "0.1.0"
__all__ = ["Config", "Engine", "Finding", "ScanResult", "Verdict", "__version__"]
