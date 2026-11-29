# -*- mode: python ; coding: utf-8 -*-
"""VulnShot PyInstaller spec (plan §5): onedir, no UPX, excludes, frozen-safe resources.

Build (full, with OCR):
    py -3 -m PyInstaller packaging\\vulnshot.spec --noconfirm
Slim build (no OCR; drops rapidocr/onnxruntime/cv2 + models, exe smaller):
    $env:VULNSHOT_SLIM="1"; py -3 -m PyInstaller packaging\\vulnshot.spec --noconfirm
"""
import os

from PyInstaller.utils.hooks import collect_all

SPEC_DIR = SPECPATH
ROOT = os.path.dirname(SPEC_DIR)
SRC = os.path.join(ROOT, "src")

SLIM = os.environ.get("VULNSHOT_SLIM") == "1"

ENTRY_SCRIPTS = [
    "android_offset", "ann_diff", "annotate", "annotate_pii", "annotate_suggest",
    "annotate_validate", "assert_shot", "batch_render", "browser_ingest",
    "capture_annotate", "capture_backend", "collab_level", "compose", "crop",
    "degrade_matrix", "doctor", "evidence_ledger", "gate", "migrate",
    "multi_frame", "perf_cache", "pipeline", "primitives", "probe", "project",
    "redact", "regression", "report", "rule_engine", "step_binding", "stitch", "tempfile_manager",
    "telemetry", "verify", "verify_checks", "vs_run", "vspj", "_entry",
]

hiddenimports = [f"vulnshot.{n}" for n in ENTRY_SCRIPTS] + [
    "vulnshot.cli.app",
    "vulnshot.core.devtools_rects",
    "vulnshot.core.inproc",
    "vulnshot.core.ocr",
    "vulnshot.core.structured_block",
    "vulnshot.core.utils",
    "vulnshot.infra.log",
    "vulnshot.infra.paths",
]

datas = [
    (os.path.join(ROOT, "redact_policy.json"), "."),
    (os.path.join(ROOT, "control_ps.ps1"), "."),
]
_templates = os.path.join(ROOT, "references", "templates.md")
if os.path.isfile(_templates):
    datas.append((_templates, "references"))

binaries = []
excludes = [
    "torch", "torchvision", "matplotlib", "scipy", "IPython", "sphinx",
    "black", "pytest", "tkinter", "test", "pydoc_data",
]

if SLIM:
    excludes += ["rapidocr_onnxruntime", "onnxruntime", "cv2"]
else:
    for pkg in ("rapidocr_onnxruntime", "onnxruntime", "cv2"):
        _d, _b, _h = collect_all(pkg)
        datas += _d
        binaries += _b
        hiddenimports += _h

a = Analysis(
    [os.path.join(SPEC_DIR, "entry.py")],
    pathex=[SRC],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="vulnshot",
    debug=False,
    strip=False,
    upx=False,
    console=True,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="vulnshot",
)
