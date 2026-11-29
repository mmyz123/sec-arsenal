"""In-process runner tests (P0-3): ``vulnshot.core.inproc``.

The contract being pinned: an entry script can run in-process with the same
``(rc, stdout, stderr)`` result as a subprocess, and non-runnable modules are
reported as such (callers then fall back to ``subprocess``).
Run: py -3 -m pytest tests/test_inproc.py
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from vulnshot.core import inproc  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ── inproc_module_for ──

def test_module_for_bare_script_name():
    assert inproc.inproc_module_for(os.path.join(ROOT, "probe.py")) == "probe"
    assert inproc.inproc_module_for("crop.py") == "crop"


def test_module_for_rejects_non_python():
    assert inproc.inproc_module_for("probe.txt") is None
    assert inproc.inproc_module_for("probe") is None
    assert inproc.inproc_module_for("") is None


def test_module_for_rejects_private_and_invalid_names():
    assert inproc.inproc_module_for("_private.py") is None
    assert inproc.inproc_module_for("not-a-module.py") is None


def test_module_for_rejects_unknown_module():
    assert inproc.inproc_module_for("definitely_not_a_vulnshot_module.py") is None


def test_module_for_is_basename_based_not_cwd(tmp_path):
    # Same result whatever the caller's cwd is (previously looked up os.getcwd()).
    old = os.getcwd()
    try:
        os.chdir(tmp_path)
        assert inproc.inproc_module_for(os.path.join(ROOT, "probe.py")) == "probe"
    finally:
        os.chdir(old)


# ── same_interpreter ──

def test_same_interpreter_identity_and_case():
    assert inproc.same_interpreter(sys.executable)
    assert inproc.same_interpreter(sys.executable.upper())
    assert not inproc.same_interpreter("python-not-here.exe")
    assert not inproc.same_interpreter("")


# ── run_module ──

def test_run_module_help_matches_subprocess_contract():
    rc, out, err = inproc.run_module("probe", ["--help"])
    assert rc == 0
    assert out.strip()


def test_run_module_restores_argv_and_streams():
    argv_before = list(sys.argv)
    out_before, err_before = sys.stdout, sys.stderr
    inproc.run_module("probe", ["--help"])
    assert sys.argv == argv_before
    assert sys.stdout is out_before and sys.stderr is err_before


def test_run_module_failure_returns_nonzero():
    rc, _out, err = inproc.run_module("probe", ["--definitely-not-a-flag"])
    assert rc != 0
    assert err


def test_run_module_systemexit_int_code():
    # Modules run with run_name="__main__" exit through argparse SystemExit;
    # that must be translated to rc=0 rather than caught as a traceback.
    rc, out, err = inproc.run_module("pipeline", ["--help"])
    assert rc == 0, err[-300:]
    assert out.strip()


def test_run_module_unknown_module_is_error():
    rc, _out, err = inproc.run_module("definitely_not_a_module", [])
    assert rc == 1
    assert err


def test_run_module_stringifies_argv():
    rc, out, _ = inproc.run_module("probe", [os.path.join(ROOT, "benchmarks", "fixture.png")])
    assert rc == 0
    assert json.loads(out)["width"] > 0
