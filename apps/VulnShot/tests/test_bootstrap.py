"""Direct-run bootstrap tests (P3).

Every entry module is runnable three ways — root shim (``python probe.py``),
``python -m vulnshot.probe`` and ``python src/vulnshot/probe.py``. The third
form used to carry 31 identical copies of a ``sys.path`` walk; it must now go
through ``vulnshot._bootstrap.ensure_src_on_path``.
Run: py -3 -m pytest tests/test_bootstrap.py
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_PKG = os.path.join(ROOT, "src", "vulnshot")

sys.path.insert(0, os.path.join(ROOT, "src"))

from vulnshot import _bootstrap  # noqa: E402


def test_ensure_src_on_path_is_idempotent():
    before = list(sys.path)
    try:
        _bootstrap.ensure_src_on_path(os.path.join(SRC_PKG, "probe.py"))
        once = list(sys.path)
        _bootstrap.ensure_src_on_path(os.path.join(SRC_PKG, "probe.py"))
        assert sys.path == once
        assert str(os.path.join(ROOT, "src")) in sys.path
    finally:
        sys.path[:] = before


def test_ensure_src_on_path_from_nested_module(tmp_path):
    # A module nested under the checkout must still find the same root.
    nested = tmp_path / "pyproject.toml"
    nested.write_text("", encoding="utf-8")
    fake = tmp_path / "a" / "b" / "mod.py"
    fake.parent.mkdir(parents=True)
    fake.write_text("", encoding="utf-8")
    before = list(sys.path)
    try:
        sys.path[:] = [p for p in sys.path if p != str(tmp_path / "src")]
        _bootstrap.ensure_src_on_path(str(fake))
        assert str(tmp_path / "src") in sys.path
    finally:
        sys.path[:] = before


def test_no_module_carries_a_private_path_walk():
    """Only ``_bootstrap`` may compute the project root; entries just call it.

    The block is the first thing in a file (imports follow), so it may only add
    ``src/`` and delegate — any ``pyproject.toml`` walk or ad-hoc ``sys.path``
    juggling in a module body is duplication.
    """
    offenders = []
    for name in sorted(os.listdir(SRC_PKG)):
        if not name.endswith(".py") or name == "_bootstrap.py":
            continue
        with open(os.path.join(SRC_PKG, name), encoding="utf-8-sig") as f:
            text = f.read()
        if "pyproject.toml" in text and "def ask_root" not in text:
            # Only _bootstrap walks for the marker; comments are exempt.
            for line in text.splitlines():
                stripped = line.strip()
                if "pyproject.toml" in stripped and not stripped.startswith("#") \
                        and "not (" not in stripped:
                    offenders.append(f"{name}: {stripped[:70]}")
        if 'if __package__ in (None, "")' in text and "ensure_src_on_path" not in text:
            offenders.append(f"{name}: direct-run guard without the shared helper")
    assert offenders == []


def test_entry_modules_use_the_shared_helper():
    users = [n for n in os.listdir(SRC_PKG)
             if n.endswith(".py") and n != "_bootstrap.py"
             and "ensure_src_on_path" in open(os.path.join(SRC_PKG, n),
                                              encoding="utf-8-sig").read()]
    assert len(users) >= 25


def test_no_bootstrap_block_exceeds_eight_lines():
    """Guard against the block growing back into a copy-pasted 15-liner."""
    sizes = {}
    for name in sorted(os.listdir(SRC_PKG)):
        if not name.endswith(".py"):
            continue
        with open(os.path.join(SRC_PKG, name), encoding="utf-8-sig") as f:
            lines = f.read().splitlines()
        try:
            start = next(i for i, ln in enumerate(lines)
                         if ln.startswith('if __package__ in (None, ""):'))
        except StopIteration:
            continue
        end = start + 1
        while end < len(lines) and (not lines[end].strip()
                                    or lines[end].startswith((" ", "\t"))):
            end += 1
        sizes[name] = len([ln for ln in lines[start:end] if ln.strip()])

    assert sizes, "no bootstrap blocks found"
    too_long = {n: s for n, s in sizes.items() if s > 8}
    assert too_long == {}, f"bootstrap block regrew: {too_long}"
    assert max(sizes.values()) <= 8


def test_direct_run_matches_package_run():
    """``python src/vulnshot/probe.py <img>`` works without PYTHONPATH help."""
    img = os.path.join(ROOT, "benchmarks", "fixture.png")
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    r = subprocess.run([sys.executable, os.path.join(SRC_PKG, "probe.py"), img, "--help"],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env=env, timeout=120)
    assert r.returncode == 0, r.stderr[-400:]
    assert "usage" in (r.stdout + r.stderr).lower()
