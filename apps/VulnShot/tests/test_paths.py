"""Portability tests for ``vulnshot.infra.paths`` (P0-2).

Paths must be derivable from the checkout / environment only: no hardcoded
user-specific directories except the documented legacy fallback.
Run: py -3 -m pytest tests/test_paths.py
"""
import importlib
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))


def _reload_paths():
    from vulnshot.infra import paths
    return importlib.reload(paths)


def test_root_is_this_checkout():
    from vulnshot.infra import paths
    assert os.path.abspath(paths.ROOT) == os.path.abspath(ROOT)
    assert os.path.isfile(os.path.join(paths.ROOT, "pyproject.toml"))


def test_var_is_under_root():
    from vulnshot.infra import paths
    assert os.path.abspath(paths.VAR) == os.path.join(os.path.abspath(ROOT), "var")


def test_asset_root_default_is_bundled_fixtures():
    from vulnshot.infra import paths
    assert paths.ASSET_ROOT == os.path.join(paths.ROOT, "benchmarks", "fixtures", "regression")
    assert os.path.isdir(paths.ASSET_ROOT)


def test_asset_root_env_override(monkeypatch, tmp_path):
    monkeypatch.setenv("VULNSHOT_ASSET_ROOT", str(tmp_path))
    assert _reload_paths().ASSET_ROOT == str(tmp_path)
    monkeypatch.delenv("VULNSHOT_ASSET_ROOT")
    _reload_paths()


def test_evidence_dir_env_override(monkeypatch, tmp_path):
    monkeypatch.setenv("VULNSHOT_EVIDENCE_DIR", str(tmp_path))
    assert _reload_paths().EVIDENCE_DIR == str(tmp_path)
    monkeypatch.delenv("VULNSHOT_EVIDENCE_DIR")
    _reload_paths()


def test_evidence_dir_default_is_writable_location(monkeypatch):
    monkeypatch.delenv("VULNSHOT_EVIDENCE_DIR", raising=False)
    paths = _reload_paths()
    assert os.path.isabs(paths.EVIDENCE_DIR)
    # Either the legacy directory (it exists) or <VAR>/evidence.
    legacy = r"<USERPROFILE>\Documents\_evid\browser"
    if os.path.isdir(legacy):
        assert paths.EVIDENCE_DIR == legacy
    else:
        assert paths.EVIDENCE_DIR == os.path.join(paths.VAR, "evidence")


def test_no_hardcoded_evidence_path_outside_fallback():
    """The legacy path may appear once, as the documented fallback constant."""
    src = open(os.path.join(ROOT, "src", "vulnshot", "infra", "paths.py"), encoding="utf-8").read()
    assert src.count(r"<USERPROFILE>") == 1
    assert "_LEGACY_EVIDENCE_DIR" in src


def test_fonts_module_discovers_or_reports_missing():
    from vulnshot.core import fonts
    found = fonts.discover_cjk_font()
    if found is not None:
        assert os.path.isfile(found)
        assert fonts.is_cjk_font_available() is True
    else:
        assert fonts.is_cjk_font_available() is False
    assert isinstance(fonts.candidate_fonts(), list)


def test_load_font_accepts_none_and_is_cached():
    from vulnshot.core.utils import load_font
    a = load_font(None, 16)
    b = load_font(None, 16)
    assert a is b  # lru_cache(64)
    load_font.cache_clear()


@pytest.mark.parametrize("rel", [
    "pyproject.toml",
    os.path.join("benchmarks", "fixture.png"),
])
def test_expected_repo_files_exist(rel):
    assert os.path.isfile(os.path.join(ROOT, rel))
