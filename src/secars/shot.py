"""Domain facade: Evidence screenshot & annotation (VulnShot).

All original APIs remain available via lazy re-export under secars.shot.*;
the original entry point is untouched. Module list generated from the API
baseline so nothing is lost.
"""
from __future__ import annotations

from secars._bridge import load as _load

_ORIGINAL = "vulnshot"
_MODULES = (
    "_bootstrap",
    "_entry",
    "android_offset",
    "ann_diff",
    "annotate",
    "annotate_pii",
    "annotate_suggest",
    "annotate_validate",
    "assert_shot",
    "batch_render",
    "bench.ag3",
    "bench.assets",
    "bench.baseline",
    "bench.core",
    "bench.link",
    "bench.shell",
    "browser_ingest",
    "capture_annotate",
    "capture_backend",
    "cli.app",
    "collab_level",
    "compose",
    "core.annot_draw",
    "core.annot_layout",
    "core.annot_styling",
    "core.annotator",
    "core.devtools_rects",
    "core.fonts",
    "core.geometry",
    "core.imaging",
    "core.inproc",
    "core.jsonio",
    "core.ocr",
    "core.probecache",
    "core.proc",
    "core.severity",
    "core.structured_block",
    "core.utils",
    "crop",
    "degrade_matrix",
    "doctor",
    "evidence_ledger",
    "gate",
    "infra.log",
    "infra.paths",
    "migrate",
    "models.geometry",
    "multi_frame",
    "perf_cache",
    "pipeline",
    "primitives",
    "probe",
    "project",
    "redact",
    "regression",
    "report",
    "rule_engine",
    "step_binding",
    "stitch",
    "telemetry",
    "tempfile_manager",
    "verify",
    "verify_checks",
    "vs_run",
    "vspj",
)
_SHORT = {m: m for m in _MODULES}
__all__ = sorted(_SHORT)


def __getattr__(name: str):
    if name in _SHORT:
        mod = _load("vulnshot", _ORIGINAL + "." + _SHORT[name])
        globals()[name] = mod
        return mod
    # Fall back to importing a subpackage of the same name (e.g. core, cli).
    try:
        mod = _load("vulnshot", _ORIGINAL + "." + name)
        globals()[name] = mod
        return mod
    except ImportError:
        raise AttributeError("secars.shot has no attribute %r" % name) from None
