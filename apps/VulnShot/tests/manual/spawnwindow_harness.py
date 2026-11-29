"""Manual, INTERACTIVE window-spawn capture harness (NOT an automated test).

⚠️  Spawns a real PowerShell window via control_ps.ps1 -SpawnWindow, screenshots it,
    then OCR-gates the shot. Developer harness for control_ps.ps1, not a pytest case.

Why it lives here and not in tests/:
    It used to be `tests/test_spawnwindow.py`. pytest collects every `test_*.py` and
    this file has module-level side effects — so a plain `pytest` run popped a console
    window open and overwrote `_test_shots/win_shot.png`, a golden regression input.

Run it deliberately:
    py -3 tests/manual/spawnwindow_harness.py
"""
import glob
import json
import os
import subprocess
import sys
from pathlib import Path

# ── portable bootstrap: project root = nearest ancestor with pyproject.toml ──
_HERE = Path(__file__).resolve()
_ROOT = _HERE
while _ROOT != _ROOT.parent and not (_ROOT / "pyproject.toml").exists():
    _ROOT = _ROOT.parent
ROOT = str(_ROOT)
_SRC = os.path.join(ROOT, "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from vulnshot.core.utils import run_powershell  # noqa: E402
from PIL import Image  # noqa: E402

OUT = os.path.join(ROOT, "_test_shots")
PS1 = os.path.join(ROOT, "control_ps.ps1")
PY = sys.executable


def main() -> None:
    os.makedirs(OUT, exist_ok=True)

    # ── 经 run_powershell 调 control_ps.ps1 -SpawnWindow（默认标题 Windows PowerShell）──
    r = run_powershell(PS1, "-SpawnWindow", "-Command", "whoami; Get-Date",
                       "-OutDir", OUT, "-Wait", "15", "-SettleSeconds", "3", timeout=60)
    print("[spawn] rc =", r.returncode)
    print("[spawn] stdout:\n", (r.stdout or "")[:1400])
    if r.stderr:
        print("[spawn] stderr:\n", (r.stderr or "")[:400])

    # ── 校验截图 ──
    shots = sorted(glob.glob(os.path.join(OUT, "*.png")))
    print("[shots] found:", [os.path.basename(s) for s in shots])
    for s in shots:
        with Image.open(s) as im:
            print(f"  {os.path.basename(s)}  size={im.size}  bytes={os.path.getsize(s)}")

    # ── OCR 门控：确认窗口标题 + 输入行 + 输出都在图内 ──
    for s in shots:
        pr = subprocess.run([PY, os.path.join(ROOT, "probe.py"), s, "--ocr"],
                            capture_output=True, text=True, cwd=ROOT)
        d = json.loads(pr.stdout)
        txt = [l.get("text", "") for l in d.get("lines", [])]
        print(f"[ocr] {os.path.basename(s)} 文本行数={len(txt)}")
        for t in txt:
            if t.strip():
                print("   |", t)


if __name__ == "__main__":
    main()
