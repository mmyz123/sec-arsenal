#!/usr/bin/env python3
"""doctor.py - VulnShot environment health check.

Usage: python doctor.py [--verbose]

Checks all dependencies and reports OK/WARN/FAIL with fix actions.
"""

if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import json
import os
import shutil
import subprocess
import sys

from vulnshot.infra.paths import ROOT as _PROJECT_ROOT

if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)


def _check(name, level, message, fix=""):
    """Return a check result dict."""
    return {"name": name, "level": level, "message": message, "fix": fix}


def check_python():
    """Check Python version and Pillow."""
    v = sys.version_info
    ok = v >= (3, 8)
    try:
        from PIL import Image
        pillow_ok = True
    except ImportError:
        pillow_ok = False

    if ok and pillow_ok:
        return _check("python+pillow", "OK", f"Python {v.major}.{v.minor}.{v.micro}, Pillow OK")
    elif not ok:
        return _check("python+pillow", "FAIL",
                      f"Python {v.major}.{v.minor} too old (need >= 3.8)",
                      "Install Python 3.8+")
    else:
        return _check("python+pillow", "FAIL", "Pillow not installed", "pip install Pillow")


def check_font():
    """Check for an available CJK font via the centralized discoverer."""
    from vulnshot.core.fonts import discover_cjk_font
    font_path = discover_cjk_font()
    if font_path:
        return _check("font", "OK", f"CJK font found: {os.path.basename(font_path)}")
    return _check("font", "WARN", "no CJK font found, Chinese text may render as boxes",
                  "Install msyh.ttc / NotoSansCJK / PingFang or another CJK font")


def check_ocr():
    """Check RapidOCR availability."""
    try:
        from rapidocr_onnxruntime import RapidOCR
        return _check("ocr", "OK", "rapidocr-onnxruntime available")
    except ImportError:
        return _check("ocr", "WARN", "rapidocr-onnxruntime not installed, OCR mode unavailable",
                       "pip install rapidocr-onnxruntime (optional, heuristic mode still works)")


def check_adb():
    """Check adb availability AND whether an Android device/emulator is actually connected.

    D2-related lesson: a present adb binary is useless if the emulator/VM is not
    running. Detecting "adb ok but no device" up front avoids burning time probing
    dead ports (the exact failure this doctor command was created to prevent).
    """
    adb = shutil.which("adb")
    if not adb:
        return _check("adb", "INFO", "adb not found (Android backend disabled)",
                      "Install Android SDK platform-tools if needed")
    try:
        r = subprocess.run([adb, "version"], capture_output=True, text=True, timeout=5)
        ver = r.stdout.strip().split("\n")[0] if r.stdout else "unknown"
    except Exception:
        return _check("adb", "WARN", "adb found but not responding", "Check adb server and environment")
    try:
        d = subprocess.run([adb, "devices"], capture_output=True, text=True, timeout=5)
        connected = [ln for ln in d.stdout.splitlines()[1:] if "\tdevice" in ln]
    except Exception:
        connected = []
    if connected:
        serials = ", ".join(ln.split("\t")[0] for ln in connected)
        return _check("adb", "OK", f"adb found: {ver}; device connected: {serials}")
    return _check("adb", "FAIL",
                  f"adb present ({ver}) but NO device connected (VM not started?)",
                  "Launch emulator, e.g. MuMuManager control -v 0 launch")


def check_output_dir():
    """Check if default output directory is writable."""
    test_dir = os.path.join(os.environ.get("TEMP", os.environ.get("TMP", ".")), "vulnshot_doctor_test")
    try:
        os.makedirs(test_dir, exist_ok=True)
        test_file = os.path.join(test_dir, "_write_test.tmp")
        with open(test_file, "w") as f:
            f.write("test")
        os.remove(test_file)
        os.rmdir(test_dir)
        return _check("output_dir", "OK", "Temp directory writable")
    except Exception as e:
        return _check("output_dir", "FAIL", f"Cannot write to temp dir: {e}", "Check disk space and permissions")


def check_project_files():
    """Check that core VulnShot files are present."""
    from vulnshot.infra.paths import FROZEN
    if FROZEN:
        # frozen: implementations live inside the bundle as package modules
        import importlib.util
        mods = ["annotate", "verify", "probe", "pipeline", "vspj"]
        missing = [m for m in mods
                   if importlib.util.find_spec("vulnshot." + m) is None]
        if missing:
            return _check("project_files", "FAIL",
                          f"Missing modules: {', '.join(missing)}", "Re-build the bundle")
        return _check("project_files", "OK", f"All {len(mods)} core modules present (frozen)")
    required = ["annotate.py", "verify.py", "probe.py", "pipeline.py", "vspj.py"]
    missing = [f for f in required if not os.path.isfile(os.path.join(_PROJECT_ROOT, f))]
    if missing:
        return _check("project_files", "FAIL", f"Missing files: {', '.join(missing)}", "Re-install VulnShot")
    return _check("project_files", "OK", f"All {len(required)} core files present")


def run_all_checks(verbose=False):
    """Run all health checks and return results."""
    checks = [
        check_python(),
        check_font(),
        check_ocr(),
        check_adb(),
        check_output_dir(),
        check_project_files(),
    ]
    return checks


def format_text(checks):
    """Format checks as human-readable text."""
    lines = []
    for c in checks:
        icon = {"OK": "[OK]", "WARN": "[WARN]", "FAIL": "[FAIL]", "INFO": "[INFO]"}.get(c["level"], "[???]")
        lines.append(f"{icon} {c['name']}: {c['message']}")
        if c["fix"] and c["level"] in ("WARN", "FAIL"):
            lines.append(f"       Fix: {c['fix']}")
    return "\n".join(lines)


def format_json(checks):
    """Format checks as token-friendly JSON."""
    fails = sum(1 for c in checks if c["level"] == "FAIL")
    warns = sum(1 for c in checks if c["level"] == "WARN")
    return {
        "status": "ok" if fails == 0 else "blocked",
        "attention_required": fails > 0 or warns > 0,
        "severity": "block" if fails > 0 else ("warn" if warns > 0 else "info"),
        "checks": checks,
        "summary": f"pass={len(checks)-fails-warns} warn={warns} fail={fails}",
    }


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot environment health check")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show all details")
    args = parser.parse_args()

    checks = run_all_checks(args.verbose)
    result = format_json(checks)

    if args.verbose:
        print(format_text(checks))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    sys.exit(0 if result["status"] == "ok" else 1)


if __name__ == "__main__":
    main()
