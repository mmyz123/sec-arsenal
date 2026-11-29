"""Internal helpers for lazy domain loading.

Each app lives at a different path inside this repo and uses src-layout or
flat-layout differently. These helpers locate the app source root once and
put it on sys.path, so domain facades can import the original implementation
without modifying it.
"""
from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path
from types import ModuleType

# src/secars/_bridge.py -> parents[0]=secars, [1]=src, [2]=repo root
_REPO = Path(__file__).resolve().parents[2]
_APPS = _REPO / "apps"

_LAYOUTS = {
    "reconbot": (_APPS / "reconbot", ""),           # flat: reconbot/
    "vulnshot": (_APPS / "VulnShot" / "src", ""),   # src/: vulnshot/
    "secdroid": (_APPS / "SecDroid" / "src", ""),   # src/: secdroid/
}


def _ensure_path(domain: str) -> Path:
    base, _ = _LAYOUTS[domain]
    p = str(base)
    if os.path.isdir(p) and p not in sys.path:
        sys.path.insert(0, p)
    if not base.is_dir():
        raise ImportError(
            f"secars.{domain}: source not found at {base}. "
            "Install the full sec-arsenal repo (apps/ directory required)."
        )
    return base


def load(domain: str, original: str) -> ModuleType:
    """Import the original domain module, injecting its source root on sys.path."""
    _ensure_path(domain)
    return importlib.import_module(original)
