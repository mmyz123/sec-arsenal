"""Automated equivalents of the two INTERACTIVE capture harnesses (P2-7).

tests/manual/capture_ps_harness.py and tests/manual/spawnwindow_harness.py must stay
manual: they pop real console windows and overwrite `_test_shots/*.png` (golden inputs).
This module covers the same pipelines WITHOUT any window popping and without touching
`_test_shots/`:

  harness step                              | automated equivalent here
  ------------------------------------------|--------------------------------------------
  run_powershell shared channel              | test_run_powershell_channel_hidden
  capture.ps1 window enumeration             | test_capture_list_windows_ok
  capture.ps1 target-not-found path          | test_capture_missing_target_fails_clean
  [shots] png validation                     | test_fixture_png_valid / test_ps_shot_png_valid
  probe.py heuristic gate (harness 1 step 4)| test_probe_heuristic_gate_fixture
  probe.py --ocr gate (harness 2 OCR step)   | test_probe_ocr_gate_on_ps_shot

Safety invariants (do not break):
  - run_powershell() uses subprocess.run(capture_output=True): hidden pipe, no console.
  - capture.ps1 is only OBSERVED (-ListWindows / not-found); it never spawns a window.
  - All capture outputs go to pytest tmp_path, never _test_shots/.
  - Golden fixtures (_test_shots/ps_shot_01.png, benchmarks/fixture.png) are read-only.

Run: py -3 -m pytest tests/test_capture_auto.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

FIXTURE = os.path.join(ROOT, "benchmarks", "fixture.png")
PS_SHOT = os.path.join(ROOT, "_test_shots", "ps_shot_01.png")
CAPTURE_PS1 = os.path.join(ROOT, "capture.ps1")
PROBE_PY = os.path.join(ROOT, "probe.py")


def _run_probe(image: str, *extra: str, timeout: float = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, PROBE_PY, image, *extra],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=ROOT, timeout=timeout,
    )


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell 5.1 仅 Windows 可用")
def test_run_powershell_channel_hidden() -> None:
    from vulnshot.core.utils import run_powershell
    r = run_powershell("Write-Output (40+2)", as_command=True, timeout=30)
    assert r.returncode == 0
    assert "42" in (r.stdout or "")


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell 5.1 仅 Windows 可用")
def test_capture_list_windows_ok() -> None:
    from vulnshot.core.utils import run_powershell
    r = run_powershell(CAPTURE_PS1, "-ListWindows", timeout=30)
    assert r.returncode == 0
    rows = [ln for ln in (r.stdout or "").splitlines() if ln.strip()]
    assert rows, "expected at least one enumerated window row"
    first = rows[0].split("|")
    assert len(first) >= 2 and first[0].strip().isdigit(), f"unexpected row: {rows[0]!r}"


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell 5.1 仅 Windows 可用")
def test_capture_missing_target_fails_clean(tmp_path: Path) -> None:
    from vulnshot.core.utils import run_powershell
    r = run_powershell(
        CAPTURE_PS1, "-Title", "__NO_SUCH_TITLE_VULNSHOT_P27__",
        "-Wait", "1", "-SettleSeconds", "0", "-OutDir", str(tmp_path), timeout=30,
    )
    assert r.returncode != 0
    assert "TARGET=NOT_FOUND" in (r.stdout or "")
    assert not list(tmp_path.glob("*.png")), "no shot must be written on failure"


def test_fixture_png_valid() -> None:
    with Image.open(FIXTURE) as im:
        im.verify()
    with Image.open(FIXTURE) as im:
        assert im.format == "PNG"
        assert im.size[0] > 0 and im.size[1] > 0


def test_ps_shot_png_valid() -> None:
    if not os.path.isfile(PS_SHOT):
        pytest.skip("golden PS shot 未生成：需手动跑 tests/manual/capture_ps_harness.py"
                    "（会弹真实控制台窗口，自动化环境不可复现）")
    with Image.open(PS_SHOT) as im:
        assert im.format == "PNG"
        assert im.size[0] > 0 and im.size[1] > 0


def test_probe_heuristic_gate_fixture() -> None:
    pr = _run_probe(FIXTURE)
    assert pr.returncode == 0, pr.stderr
    data = json.loads(pr.stdout)
    assert data.get("width") and data.get("height")
    lines = data.get("lines")
    assert isinstance(lines, list) and len(lines) >= 1
    line = lines[0]
    assert "x" in line and "y" in line


def test_probe_ocr_gate_on_ps_shot() -> None:
    if not os.path.isfile(PS_SHOT):
        pytest.skip("golden PS shot 未生成：需手动跑 tests/manual/capture_ps_harness.py"
                    "（会弹真实控制台窗口，自动化环境不可复现）")
    pr = _run_probe(PS_SHOT, "--ocr")
    assert pr.returncode == 0, pr.stderr
    data = json.loads(pr.stdout)
    lines = data.get("lines")
    if not lines:
        # OCR backend unavailable in this interpreter -> documented degrade path.
        assert "ocr" in (pr.stdout + pr.stderr).lower() or data.get("hint")
        return
    texts = [ln.get("text", "") for ln in lines]
    assert any(t.strip() for t in texts), "OCR produced lines but no non-empty text"
