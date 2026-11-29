"""Canonical filesystem roots (plan §2.3). Frozen-aware for PyInstaller (§5).

ROOT: project root in dev (walks up from this file until pyproject.toml marks it);
      the bundle dir (_MEIPASS) when frozen.
VAR:  writable data dir — <project>/var in dev; <exe_dir>/var when frozen.
      Caches/telemetry route here when frozen (bundle is read-only).
"""
from __future__ import annotations

import os
import sys

FROZEN = bool(getattr(sys, "frozen", False))


def _find_dev_root() -> str:
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.isfile(os.path.join(d, "pyproject.toml")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            raise RuntimeError("VulnShot: project root not found (pyproject.toml)")
        d = parent


if FROZEN:
    ROOT = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(sys.executable)))
    VAR = os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "var")
else:
    ROOT = _find_dev_root()
    VAR = os.path.join(ROOT, "var")

TOOLS_DIR = ROOT
FONTS_DIR = os.path.join(ROOT, "fonts")
PROBE_CACHE_DIR = os.path.join(ROOT if not FROZEN else VAR, ".probe_cache")
TELEMETRY_DIR = os.path.join(ROOT if not FROZEN else VAR, ".telemetry")

_SKILL = os.path.join(ROOT, ".workbuddy", "skills", "VulnShot")
SKILL_DIR = _SKILL if os.path.isdir(_SKILL) else os.path.join(
    os.path.expanduser("~"), ".workbuddy", "skills", "VulnShot")

# ── Portable defaults (P0-2): env-overridable, no hardcoded user paths. ──
# Regression/test fixtures live in-repo so checks pass on a clean checkout.
ASSET_ROOT = os.environ.get(
    "VULNSHOT_ASSET_ROOT", os.path.join(ROOT, "benchmarks", "fixtures", "regression"))

# Evidence dir defaults to <VAR>/evidence; the legacy Documents/_evid/browser is
# only used as a fallback when it actually exists (kept for backward compat).
_LEGACY_EVIDENCE_DIR = r"<USERPROFILE>\Documents\_evid\browser"


def _default_evidence_dir() -> str:
    env = os.environ.get("VULNSHOT_EVIDENCE_DIR")
    if env:
        return env
    if os.path.isdir(_LEGACY_EVIDENCE_DIR):
        return _LEGACY_EVIDENCE_DIR
    return os.path.join(VAR, "evidence")


EVIDENCE_DIR = _default_evidence_dir()
