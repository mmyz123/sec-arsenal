#!/usr/bin/env python3
"""SecArsenal installation doctor - cross-platform post-install check.

Usage:
    python3 tools/doctor.py
    python3 tools/doctor.py --workbuddy-dir /path/to/.workbuddy
    python3 tools/doctor.py --json
"""
import argparse
import json
import os
import shutil
import sys
from pathlib import Path

CORE_SKILLS = [
    "sec-workflow", "secbrowser-agent", "secdroid", "sec-recon",
    "sec-fingerprint", "sec-toolbox", "sec-report",
    "non-web-targets-methodology", "security-sentinel-skill",
]
EXPERT = "vuln-hunter"
TOOLS = ["python", "python3", "git", "adb", "frida", "nuclei", "sqlmap", "ffuf", "hydra"]


def main():
    ap = argparse.ArgumentParser(description="Check a SecArsenal installation")
    ap.add_argument("--workbuddy-dir", default=os.environ.get("WORKBUDDY_CONFIG_DIR")
                    or str(Path.home() / ".workbuddy"))
    ap.add_argument("--json", action="store_true", help="emit JSON instead of text")
    args = ap.parse_args()

    wb = Path(args.workbuddy_dir)
    results = []

    def add(status, name, detail):
        results.append({"status": status, "check": name, "detail": detail})

    manifest = wb / "sec-arsenal-install.json"
    if manifest.exists():
        try:
            m = json.loads(manifest.read_text(encoding="utf-8"))
            add("OK", "manifest", f"v{m.get('version', '?')} installed {m.get('installedAt', '?')} from {m.get('source', '?')}")
        except Exception as e:
            add("WARN", "manifest", f"unreadable: {e}")
    else:
        add("WARN", "manifest", "not found - installed by an older installer, or not installed")

    skills_dir = wb / "skills"
    if skills_dir.is_dir():
        dirs = [p.name for p in skills_dir.iterdir() if p.is_dir()]
        add("OK", "skills", f"{len(dirs)} directories in {skills_dir}")
        missing = [s for s in CORE_SKILLS if not (skills_dir / s).is_dir()]
        if missing:
            add("FAIL", "core skills", "missing: " + ", ".join(missing))
        else:
            add("OK", "core skills", "all 9 present")
    else:
        add("FAIL", "skills", f"directory missing: {skills_dir}")

    expert_dir = wb / "plugins" / "marketplaces" / "my-experts" / "plugins" / EXPERT
    if (expert_dir / ".codebuddy-plugin" / "plugin.json").is_file():
        add("OK", "expert files", str(expert_dir))
    else:
        add("FAIL", "expert files", f"plugin.json missing under {expert_dir}")

    market = wb / "plugins" / "marketplaces" / "my-experts" / ".codebuddy-plugin" / "marketplace.json"
    if market.is_file():
        try:
            data = json.loads(market.read_text(encoding="utf-8"))
            names = [p.get("name") for p in data.get("plugins", [])]
            if EXPERT in names:
                add("OK", "expert registration", f"registered in {market}")
            else:
                add("FAIL", "expert registration", f"not registered in {market}")
        except Exception as e:
            add("FAIL", "expert registration", f"marketplace.json invalid: {e}")
    else:
        add("FAIL", "expert registration", f"marketplace.json missing: {market}")

    leftovers = []
    for base in (skills_dir, expert_dir):
        if not base.is_dir():
            continue
        for p in base.rglob("*"):
            if p.is_file() and p.suffix.lower() in {".md", ".json", ".py", ".ps1", ".sh", ".txt", ".toml"}:
                try:
                    if "<USERPROFILE>" in p.read_text(encoding="utf-8", errors="ignore"):
                        leftovers.append(str(p))
                except OSError:
                    pass
    if leftovers:
        add("WARN", "placeholders", f"{len(leftovers)} files still contain <USERPROFILE>: {leftovers[0]}")
    else:
        add("OK", "placeholders", "no unresolved <USERPROFILE>")

    bad_json = []
    for base in (skills_dir, expert_dir):
        if not base.is_dir():
            continue
        for p in base.rglob("*.json"):
            try:
                json.loads(p.read_text(encoding="utf-8-sig"))
            except Exception:
                bad_json.append(str(p))
    if bad_json:
        add("FAIL", "json integrity", f"{len(bad_json)} invalid: {bad_json[0]}")
    else:
        add("OK", "json integrity", "all JSON parses")

    present = [t for t in TOOLS if shutil.which(t)]
    missing = [t for t in TOOLS if t not in ("python", "python3") and not shutil.which(t)]
    add("OK" if len(present) >= 2 else "WARN", "external tools", "present: " + ", ".join(present))
    if missing:
        add("WARN", "external tools", "missing (optional): " + ", ".join(missing))

    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        icons = {"OK": "[ OK ]", "WARN": "[WARN]", "FAIL": "[FAIL]"}
        for r in results:
            print(f"{icons[r['status']]} {r['check']:<20} {r['detail']}")

    fails = [r for r in results if r["status"] == "FAIL"]
    warns = [r for r in results if r["status"] == "WARN"]
    if not args.json:
        print(f"\nSummary: {len(results) - len(fails) - len(warns)} OK, {len(warns)} WARN, {len(fails)} FAIL")
        if fails:
            print("Installation is incomplete. Re-run the installer or check the paths above.")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
