"""Portable regression assets (P0-1).

Single place that resolves the fixture paths used by every regression check.
Bundled assets live in ``benchmarks/fixtures/regression`` (or the directory named
by ``VULNSHOT_ASSET_ROOT``); legacy absolute paths are only a fallback so older
machines keep working. A clean checkout relies purely on the bundled assets.
"""
from __future__ import annotations

import os

from vulnshot.infra.paths import ASSET_ROOT

# Legacy evidence root (pre-P0-1 layout). Only consulted when the bundled copy is
# missing; nothing in a fresh checkout should ever need it.
_LEGACY_EVID = r"<USERPROFILE>\Documents\_evid"


def _reg_asset(name: str, legacy: str | None = None) -> str:
    """Resolve a bundled regression asset, falling back to a legacy absolute path."""
    bundled = os.path.join(ASSET_ROOT, name)
    if os.path.isfile(bundled):
        return bundled
    if legacy and os.path.isfile(legacy):
        return legacy
    return bundled


_TERMINAL_IMG = _reg_asset(
    "terminal.png", legacy=os.path.join(_LEGACY_EVID, r"lc42130\_final_r22\02_browsable.png"))
_TERMINAL_ANN = _reg_asset(
    "terminal.annotations.json",
    legacy=os.path.join(_LEGACY_EVID, r"lc42130\_final_r22\02_browsable.annotations.json"))
_SOURCE_IMG = _reg_asset(
    "source.png",
    legacy=os.path.join(_LEGACY_EVID, r"lc42130\_spawn_r22\fig2_browsable\max\ps_shot.png"))

# External skill script: overridable via env, not a project asset.
_BAKE_SCRIPT = os.environ.get(
    "VULNSHOT_BAKE_SCRIPT",
    r"<USERPROFILE>\.workbuddy\skills\vulbox-report\scripts\bake_images.py")

# T12: 关键回归基线与稳定资产
_BASELINE_PATH = _reg_asset(
    "baseline_sha.json", legacy=os.path.join(_LEGACY_EVID, "baseline_sha.json"))
_EV_SMOKE = _reg_asset(
    "ev_smoke.png", legacy=os.path.join(_LEGACY_EVID, "browser", "ev_smoke.png"))
_EV_DIR = os.path.dirname(_EV_SMOKE)
_EV_WRAP = _reg_asset(
    "ev_devtools_wrap.png",
    legacy=os.path.join(_LEGACY_EVID, "browser", "ev_devtools_wrap.png"))
_EV_WRAP_ANN = _reg_asset(
    "ev_devtools_wrap_annotated.annotations.json",
    legacy=os.path.join(_LEGACY_EVID, "browser",
                        "ev_devtools_wrap_annotated.annotations.json"))
_ANN_OK = _reg_asset(
    "ann_ok.json", legacy=os.path.join(_LEGACY_EVID, "scratch", "ann_ok.json"))

# AG3 derives the image name by stripping ".probe.json", so the sidecar must keep
# the ".png." infix.
_AG3_SIDECAR = os.path.join(_EV_DIR, "shot_20260927_180850_9f78a130.png.probe.json")

_ANN_SINGLE = {"schema": "1.0",
               "annotations": [{"type": "rect", "bbox": [600, 100, 900, 160], "desc": "T12 single"}]}
_ANN_BADLOCATE = {"schema": "1.0", "annotations": [{"type": "rect", "locate": "coords"}]}

# Checks that legitimately skip on a machine without external dependencies.
# Everything else that skips is a missing *project* asset and fails --strict.
EXTERNAL_SKIP_ALLOWLIST = frozenset({
    "bake_file_input_wait",      # .workbuddy skill script (external)
    "ag3_t4_capture_annotate",   # live secbrowser RPC (external)
})
