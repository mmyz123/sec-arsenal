"""Fast unit tests for VulnShot core (S9). Run: py -3 -m pytest tests/test_core.py"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "benchmarks", "fixture.png")


def test_paths_root_has_marker():
    from vulnshot.infra import paths
    assert os.path.isfile(os.path.join(paths.ROOT, "pyproject.toml"))
    assert os.path.isdir(os.path.join(paths.ROOT, "src"))
    assert not paths.FROZEN


def test_paths_cache_dirs_under_root():
    from vulnshot.infra import paths
    assert paths.PROBE_CACHE_DIR.startswith(paths.ROOT)
    assert paths.TELEMETRY_DIR.startswith(paths.ROOT)


def test_utils_clamp_and_hash():
    from vulnshot.core.utils import clamp, content_hash
    assert clamp(5, 0, 3) == 3
    assert clamp(-1, 0, 3) == 0
    assert content_hash("abc", 8) == content_hash("abc", 8)
    assert content_hash("abc", 8) != content_hash("abd", 8)


def test_inproc_help_rc0():
    from vulnshot.core import inproc
    rc, out, err = inproc.run_module("crop", ["--help"])
    assert rc == 0
    assert "crop" in out.lower() or "img" in out.lower()


def test_probe_fixture_structure():
    from vulnshot.core import inproc
    assert os.path.isfile(FIXTURE)
    rc, out, err = inproc.run_module("probe", [FIXTURE])
    assert rc == 0, err[-300:]
    data = json.loads(out)
    assert data["width"] > 0 and data["height"] > 0
    assert len(data["source_hash"]) == 64
    assert isinstance(data["lines"], list)


def test_validate_autofix_locate_and_clear():
    from vulnshot.annotate_validate import AUTO_FIXES, validate_annotations
    del AUTO_FIXES[:]
    errs = validate_annotations([{"type": "rect", "bbox": [1, 2, 3, 4]}])
    assert errs == []
    assert AUTO_FIXES and AUTO_FIXES[0]["to"] == "coord"
    del AUTO_FIXES[:]
    errs = validate_annotations([{"type": "rect"}])
    assert errs and errs[0]["field"] == "locate"
    assert AUTO_FIXES == []


def test_redact_detect_phone_and_ip():
    from vulnshot import redact
    text = "user 13800138000 from 192.168.1.1"
    hits = redact.detect_pii(text)
    assert hits
    blob = json.dumps(hits, ensure_ascii=False)
    assert "13800138000" in blob or "192.168.1.1" in blob


def test_ocr_singleton_identity():
    from vulnshot.core import ocr
    a = ocr.get_ocr_engine()
    b = ocr.get_ocr_engine()
    assert a is b


def test_inproc_same_interpreter():
    from vulnshot.core import inproc
    assert inproc.same_interpreter(sys.executable)
    assert not inproc.same_interpreter("python.exe.missing")
    assert inproc.inproc_module_for("probe.py") == "probe"
    assert inproc.inproc_module_for("nope_not_a_module.py") is None
    assert inproc.inproc_module_for("_private.py") is None
