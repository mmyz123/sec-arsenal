#!/usr/bin/env python3
"""VulnShot Unified Capture Backend (D1). Abstracts over PS/ADB/screencapture."""
if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import json
import os
import random
import subprocess
from abc import ABC, abstractmethod

from vulnshot.core.utils import (
    run_powershell,
)
from vulnshot.infra.log import get_logger as _get_logger
from vulnshot.infra.paths import ROOT as _PROJECT_ROOT

_log = _get_logger(__name__)


def _pil_diff_ratio(path_a, path_b, sample=10000, channel_tol=10):
    """Return fraction (%) of sampled pixels whose mean channel diff > channel_tol.

    Mirrors control_ps.ps1 Wait-Stable: sample up to `sample` pixels, count those
    whose (|R|+|G|+|B|)/3 exceeds `channel_tol`. Returns None if PIL/IO fails.
    """
    try:
        from PIL import Image
    except ImportError:  # Pillow is optional for capture backends
        return None
    try:
        a = Image.open(path_a).convert("RGB")
        b = Image.open(path_b).convert("RGB")
    except (OSError, ValueError):  # unreadable/truncated/missing image
        return None
    w, h = a.size
    pa = a.load()
    pb = b.load()
    total = min(w * h, sample)
    if total <= 0:
        return 0.0
    rng = random.Random(0)
    diff = 0
    for _ in range(total):
        px = int(rng.random() * w * h)
        x = px % w
        y = px // w
        ca = pa[x, y]
        cb = pb[x, y]
        if (abs(ca[0] - cb[0]) + abs(ca[1] - cb[1]) + abs(ca[2] - cb[2])) / 3 > channel_tol:
            diff += 1
    return diff / total * 100.0


def _safe_replace(src, dst):
    """Rename src -> dst, removing dst first if it already exists (Windows-safe)."""
    src = os.path.abspath(src)
    dst = os.path.abspath(dst)
    if src == dst:
        return
    if os.path.exists(dst):
        os.remove(dst)
    os.rename(src, dst)


def _parse_settle(stdout):
    """Extract 'stable'/'timeout' from a SETTLE= line emitted by control_ps.ps1."""
    if not stdout:
        return None
    for line in stdout.splitlines():
        if line.startswith("SETTLE="):
            s = line[len("SETTLE="):].strip().lower()
            return "stable" if s.startswith("stable") else "timeout"
    return None


class CaptureBackend(ABC):
    """Base class for capture backends."""

    @abstractmethod
    def list_windows(self):
        """Return list of {"title": str, "handle": int, "class": str}."""
        pass

    @abstractmethod
    def capture_window(self, title, out_path, wait=3, settle=False, max_wait=8, threshold=0.5):
        """Capture a window. Returns {"ok": bool, "path": str, "settle": str|None}.

        settle: when True, wait for render stability (D2) instead of a fixed sleep.
        """
        pass

    @abstractmethod
    def capture_screen(self, out_path):
        """Capture full screen. Returns {"ok": bool, "path": str}."""
        pass

    def capture_multi_frame(self, title, out_dir, frames=3, interval=2, settle=False):
        """D3: Capture multiple frames with interval."""
        results = []
        for i in range(frames):
            path = os.path.join(out_dir, f"frame_{i:03d}.png")
            r = self.capture_window(title, path, wait=interval, settle=settle)
            r["frame"] = i
            results.append(r)
        return results


class PSBackend(CaptureBackend):
    """PowerShell capture backend via control_ps.ps1."""
    name = "ps"

    def __init__(self, ps_path: str | None = None) -> None:
        self._ps = ps_path or os.path.join(_PROJECT_ROOT, "control_ps.ps1")

    def list_windows(self):
        r = run_powershell(self._ps, "-ListWindows")
        windows = []
        for line in r.stdout.splitlines():
            if line.startswith("WIN="):
                parts = line[4:].split("|")
                if len(parts) >= 3:
                    windows.append({"title": parts[0], "handle": int(parts[1]), "class": parts[2]})
        return windows

    def capture_window(self, title, out_path, wait=3, settle=False, max_wait=8, threshold=0.5):
        out_dir = os.path.dirname(out_path)
        ps_args = ["-OutDir", out_dir, "-Title", title, "-Wait", str(wait), "-Shots", "1"]
        if settle:
            ps_args.append("-StableWait")
        r = run_powershell(self._ps, *ps_args)
        settle_state = _parse_settle(r.stdout)
        # Find the generated file
        for f in sorted(os.listdir(out_dir)):
            if f.endswith(".png"):
                actual = os.path.join(out_dir, f)
                if os.path.abspath(actual) != os.path.abspath(out_path):
                    _safe_replace(actual, out_path)
                return {"ok": True, "path": out_path, "settle": settle_state}
        return {"ok": False, "error": r.stderr[:200] if r.stderr else "no output",
                "settle": settle_state}

    def capture_screen(self, out_path):
        run_powershell(
            "Add-Type -AssemblyName System.Windows.Forms; "
            "[System.Windows.Forms.Screen]::PrimaryScreen",
            as_command=True)
        # Fallback: use printwindow on desktop
        return {"ok": False, "error": "screen capture not yet implemented for PS backend"}


class ADBBackend(CaptureBackend):
    """Android Debug Bridge capture backend."""
    name = "adb"

    def __init__(self, adb_path: str = "adb") -> None:
        self._adb = adb_path

    def _device_serial(self):
        r = subprocess.run([self._adb, "devices"], capture_output=True, text=True)
        for line in r.stdout.splitlines()[1:]:
            if "\tdevice" in line:
                return line.split("\t")[0]
        return None

    def list_windows(self):
        serial = self._device_serial()
        if not serial:
            return []
        r = subprocess.run(
            [self._adb, "-s", serial, "shell", "dumpsys", "window", "windows"],
            capture_output=True, text=True
        )
        windows = []
        for line in r.stdout.splitlines():
            if "mCurrentFocus" in line or "mFocusedApp" in line:
                windows.append({"title": line.strip(), "handle": 0, "class": "android"})
        return windows

    def _pull(self, serial, out_path):
        """screencap to device then pull (D4: never `screencap -p > file`, which corrupts PNG)."""
        r = subprocess.run(
            [self._adb, "-s", serial, "shell", "screencap", "-p", "/sdcard/vulnshot_cap.png"],
            capture_output=True, text=True
        )
        if r.returncode != 0:
            return False
        subprocess.run(
            [self._adb, "-s", serial, "pull", "/sdcard/vulnshot_cap.png", out_path],
            capture_output=True, text=True
        )
        return os.path.isfile(out_path)

    def capture_window(self, title, out_path, wait=3, settle=False, max_wait=8, threshold=0.5):
        serial = self._device_serial()
        if not serial:
            return {"ok": False, "error": "no device", "settle": None}
        import time
        # first frame
        if not self._pull(serial, out_path):
            return {"ok": False, "error": "capture failed", "settle": None}
        settle_state = "disabled"
        if settle:
            # D2: sample a second frame and compare via PIL; if it still differs
            # beyond threshold the UI is rendering -> report "timeout" (proceed anyway).
            time.sleep(0.5)
            tmp2 = out_path + ".settle2.png"
            if self._pull(serial, tmp2):
                ratio = _pil_diff_ratio(out_path, tmp2, channel_tol=10)
                try:
                    os.remove(tmp2)
                except OSError:
                    _log.debug("临时帧文件删除失败: %s", tmp2, exc_info=True)
                if ratio is None:
                    settle_state = "unknown"
                elif ratio < threshold:
                    settle_state = "stable"
                else:
                    settle_state = "timeout"
            else:
                settle_state = "unknown"
        return {"ok": os.path.isfile(out_path), "path": out_path, "settle": settle_state}

    def capture_screen(self, out_path):
        return self.capture_window("", out_path, wait=0)


BACKENDS = {
    "ps": PSBackend,
    "adb": ADBBackend,
}


def get_backend(name="auto"):
    """Get capture backend by name or auto-detect.

    Auto mode (R11 P0-1): PS first — window capture is the primary forensic path.
    Fall back to ADB only when PS is unavailable or has no windows (R9 semantics),
    and mark fallback_from="ps". Keep the (backend, fallback_from) contract.

    Returns (backend, fallback_from) where fallback_from is None if no fallback occurred.
    """
    if name == "auto":
        ps = None
        try:
            ps = PSBackend()
            if ps.list_windows():
                return ps, None
            # PS works but has no windows → try ADB fallback
        except (OSError, subprocess.SubprocessError, ValueError):
            # PS backend unusable (no powershell / bad script output) → build a
            # bare instance as the last-resort result below.
            if ps is None:
                ps = PSBackend()

        try:
            subprocess.run(["adb", "version"], capture_output=True, timeout=5)
            return ADBBackend(), "ps"
        except (OSError, subprocess.SubprocessError):
            # ADB unavailable too — return PS as last resort (primary intent)
            return ps, None
    cls = BACKENDS.get(name)
    if cls:
        return cls(), None
    raise ValueError(f"Unknown backend: {name}. Available: {list(BACKENDS.keys())}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot Capture Backend")
    parser.add_argument("--backend", default="auto", choices=["auto", "ps", "adb"])
    parser.add_argument("--list", action="store_true", help="List windows")
    parser.add_argument("--capture", help="Capture window by title")
    parser.add_argument("--multi", type=int, default=0, help="D3: Multi-frame capture (N frames)")
    parser.add_argument("--out", default="capture_out", help="Output directory")
    args = parser.parse_args()

    backend, fallback_from = get_backend(args.backend)
    if args.list:
        for w in backend.list_windows():
            print(json.dumps(w, ensure_ascii=False))
    elif args.capture:
        os.makedirs(args.out, exist_ok=True)
        if args.multi > 0:
            results = backend.capture_multi_frame(args.capture, args.out, frames=args.multi)
        else:
            out_path = os.path.join(args.out, "capture.png")
            results = [backend.capture_window(args.capture, out_path)]
        # Add backend metadata to each result
        for r in results:
            if isinstance(r, dict):
                r["backend"] = backend.name
                if fallback_from:
                    r["fallback_from"] = fallback_from
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
