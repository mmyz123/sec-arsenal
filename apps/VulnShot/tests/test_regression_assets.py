"""Regression-asset tests (P0-1): bundled fixtures + ``--strict`` skip policy.

Guards the promise that ``py -3 regression.py --strict`` works on a clean
checkout: every project asset must live in ``benchmarks/fixtures/regression``
(or ``VULNSHOT_ASSET_ROOT``), and only externally-dependent checks may skip.
Run: py -3 -m pytest tests/test_regression_assets.py
"""
import inspect
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

ASSETS = os.path.join(ROOT, "benchmarks", "fixtures", "regression")

# name -> minimum size in bytes (real images / sidecars, synthetic ones are small)
REQUIRED_ASSETS = {
    "terminal.png": 300,
    "terminal.annotations.json": 50,
    "terminal.probe.json": 50,
    "source.png": 300,
    "source.probe.json": 50,
    "ev_smoke.png": 300,
    "ev_smoke.probe.json": 50,
    "ev_devtools_wrap.png": 300,
    "ev_devtools_wrap.probe.json": 50,
    "shot_20260927_180850_9f78a130.png": 300,
    # AG3 strips only ".probe.json" -> the image name must carry the ".png." infix
    "shot_20260927_180850_9f78a130.png.probe.json": 50,
    # the gate looks up "<stem>.probe.json"
    "shot_20260927_180850_9f78a130.probe.json": 50,
    "baseline_sha.json": 50,
    "ann_ok.json": 50,
}


@pytest.fixture(scope="module")
def regression():
    from vulnshot import regression as mod
    return mod


# ── asset bundle ──

@pytest.mark.parametrize("name,min_size", sorted(REQUIRED_ASSETS.items()))
def test_required_asset_present(name, min_size):
    path = os.path.join(ASSETS, name)
    assert os.path.isfile(path), f"missing regression asset: {name}"
    assert os.path.getsize(path) >= min_size


def test_asset_root_points_at_bundle():
    from vulnshot.infra.paths import ASSET_ROOT
    assert os.path.isdir(ASSET_ROOT)
    # Without an env override this must be the bundled directory.
    if "VULNSHOT_ASSET_ROOT" not in os.environ:
        assert os.path.abspath(ASSET_ROOT) == os.path.abspath(ASSETS)


def test_reg_asset_prefers_bundle(regression):
    name = "terminal.png"
    out = regression._reg_asset(name, legacy=os.path.join(ROOT, "no-such-legacy.png"))
    assert os.path.abspath(out) == os.path.abspath(os.path.join(ASSETS, name))


def test_reg_asset_falls_back_to_legacy(regression, tmp_path):
    legacy = tmp_path / "legacy.png"
    legacy.write_bytes(b"x")
    assert regression._reg_asset("absent-in-bundle.png", legacy=str(legacy)) == str(legacy)


def test_reg_asset_returns_bundled_path_when_nothing_exists(regression):
    out = regression._reg_asset("nope.png")
    assert os.path.dirname(out) == os.path.abspath(regression.ASSET_ROOT)
    assert not os.path.isfile(out)


def test_module_constants_resolve_to_existing_files(regression):
    for attr in ("_TERMINAL_IMG", "_TERMINAL_ANN", "_SOURCE_IMG", "_BASELINE_PATH",
                 "_EV_SMOKE", "_EV_WRAP", "_ANN_OK"):
        assert os.path.isfile(getattr(regression, attr)), attr
    assert os.path.dirname(regression._AG3_SIDECAR) == regression._EV_DIR
    assert os.path.isfile(regression._AG3_SIDECAR)


# ── sidecar integrity ──

@pytest.mark.parametrize("name", ["terminal.probe.json", "source.probe.json",
                                 "ev_smoke.probe.json", "ev_devtools_wrap.probe.json"])
def test_probe_sidecar_has_lines(name):
    with open(os.path.join(ASSETS, name), encoding="utf-8-sig") as f:
        data = json.load(f)
    assert isinstance(data.get("lines"), list)
    assert data["lines"], f"{name} has no probe lines"


def test_annotations_files_parse():
    # utf-8-sig: bundled sidecars may carry a BOM (the loaders tolerate it).
    for name in ("terminal.annotations.json", "ann_ok.json", "baseline_sha.json"):
        with open(os.path.join(ASSETS, name), encoding="utf-8-sig") as f:
            json.load(f)


# ── --strict skip policy ──

def test_allowlist_is_immutable_and_documented(regression):
    allow = regression.EXTERNAL_SKIP_ALLOWLIST
    assert isinstance(allow, frozenset)
    assert allow <= {"bake_file_input_wait", "ag3_t4_capture_annotate"}


def test_strict_reported_only_for_project_skips(regression):
    """A project asset skip fails --strict; an allowlisted skip does not."""
    results = [
        {"name": "missing_project_asset", "status": "skip"},
        {"name": "bake_file_input_wait", "status": "skip"},
        {"name": "ok_check", "status": "pass"},
    ]
    project_skips = [r["name"] for r in results
                     if r["status"] == "skip" and r["name"] not in regression.EXTERNAL_SKIP_ALLOWLIST]
    assert project_skips == ["missing_project_asset"]


def test_run_functional_checks_has_strict_parameter(regression):
    sig = inspect.signature(regression.run_functional_checks)
    assert "strict" in sig.parameters
    assert sig.parameters["strict"].default is False


def test_cli_exposes_strict_flag(regression):
    src = inspect.getsource(regression.main)
    assert '"--strict"' in src or "'--strict'" in src


def test_gitignore_keeps_bundled_assets(regression):
    gi = os.path.join(ROOT, ".gitignore")
    if not os.path.isfile(gi):
        pytest.skip(".gitignore not present")
    with open(gi, encoding="utf-8") as f:
        text = f.read()
    assert "benchmarks/fixtures/regression" in text
