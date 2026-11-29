"""Manual, INTERACTIVE PowerShell-window capture harness (NOT an automated test).

⚠️  This script opens a real PowerShell console window on your desktop, waits for it
    to settle, screenshots it via capture.ps1, then gates the result through probe.py.
    It is a developer harness for capture.ps1, not a pytest case.

Why it lives here and not in tests/:
    It used to be `tests/test_ps_capture.py`. pytest collects every `test_*.py`, and
    this file has module-level side effects — so a plain `pytest` run would (a) pop
    console windows open on the user's desktop and (b) overwrite
    `_test_shots/ps_shot_01.png`, which the golden regression baseline reads as input.
    Both happened on 2026-10-16 and silently invalidated the baseline.

Run it deliberately:
    py -3 tests/manual/capture_ps_harness.py
"""
import glob
import json
import os
import subprocess
import sys
import time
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
TITLE = "VULNSHOT_PS_TEST"
PS1 = os.path.join(ROOT, "capture.ps1")
PY = sys.executable


def main() -> None:
    os.makedirs(OUT, exist_ok=True)

    # ── Step 1: 打开 PowerShell，设唯一标题，输入命令，保持窗口（-NoExit） ──
    ps_cmd = (
        "$host.UI.RawUI.WindowTitle='{title}'; "
        "Clear-Host; "
        "Write-Host '== VulnShot PowerShell Capture Test ==' -ForegroundColor Cyan; "
        "Get-Date; "
        "Get-Process | Select-Object -First 5 Name,Id,CPU | Format-Table -AutoSize"
    ).format(title=TITLE)

    p = subprocess.Popen(
        ["powershell.exe", "-NoExit", "-Command", ps_cmd],
        creationflags=subprocess.CREATE_NEW_CONSOLE,
    )
    print("[open] powershell pid =", p.pid)
    time.sleep(3)  # 等窗口出现并渲染

    try:
        # ── Step 2: 经 run_powershell 调 capture.ps1 截图 ──
        r = run_powershell(PS1, "-Title", TITLE, "-Wait", "12", "-SettleSeconds", "2",
                           "-OutDir", OUT, "-NoClose", timeout=45)
        print("[capture] rc =", r.returncode)
        print("[capture] stdout:\n", (r.stdout or "")[:900])
        if r.stderr:
            print("[capture] stderr:\n", (r.stderr or "")[:300])

        # ── Step 3: 校验截图 ──
        shots = sorted(glob.glob(os.path.join(OUT, "*.png")))
        print("[shots] found:", [os.path.basename(s) for s in shots])
        for s in shots:
            with Image.open(s) as im:
                print(f"  {os.path.basename(s)}  size={im.size}  bytes={os.path.getsize(s)}")

        # ── Step 4: probe.py 门控（非 OCR，像素启发） ──
        for s in shots:
            pr = subprocess.run([PY, os.path.join(ROOT, "probe.py"), s],
                                capture_output=True, text=True, cwd=ROOT)
            print(f"[probe] {os.path.basename(s)} rc={pr.returncode}")
            print("  ", (pr.stdout or pr.stderr)[:500])
    finally:
        # ── Step 5: 无论如何都要关闭测试窗口 ──
        try:
            p.terminate()
        except Exception as e:
            print("[close] terminate err:", e)
        subprocess.run(["taskkill", "/PID", str(p.pid), "/F"], capture_output=True)
        print("[done] test window closed")


if __name__ == "__main__":
    main()
