#!/usr/bin/env python3
"""Build a release zip with checksums from the SecArsenal package.

Usage:
    python3 tools/pack.py                       # writes dist/sec-arsenal-1.3.0.zip
    python3 tools/pack.py --version 1.3.0
    python3 tools/pack.py --out /path/to/dist
"""
import argparse
import hashlib
import os
import sys
import zipfile
from pathlib import Path

EXCLUDE_DIRS = {
    ".git", "__pycache__", ".venv", "venv", "node_modules", "dist",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "bin", "obj", "publish",
    ".apps_old", "logs", "evidence", "output", "artifacts",
}
EXCLUDE_SUFFIXES = (".pyc", ".bak", ".tmp", ".log")
MAX_BYTES = 2 * 1024 * 1024


def main():
    ap = argparse.ArgumentParser(description="Package SecArsenal for release")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--version", default="1.3.0")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    root = Path(args.root).resolve()
    out = Path(args.out) if args.out else root / "dist"
    out.mkdir(parents=True, exist_ok=True)
    name = f"sec-arsenal-{args.version}.zip"
    zip_path = out / name

    files = []
    skipped = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames
            if d not in EXCLUDE_DIRS
            and not d.startswith(".apps_old")
            and not d.startswith(".src-baseline")
        ]
        for f in filenames:
            p = Path(dirpath) / f
            rel = p.relative_to(root)
            if str(rel).startswith("dist" + os.sep):
                continue
            # Local refactor baselines / hidden scratch files are never distributed.
            if f.startswith(".src-") or ".bak-" in f:
                skipped.append(str(rel)); continue
            if p.suffix.lower().endswith(EXCLUDE_SUFFIXES):
                skipped.append(str(rel)); continue
            try:
                if p.stat().st_size > MAX_BYTES:
                    skipped.append(f"{rel} (too large)"); continue
            except OSError:
                continue
            files.append(p)

    if not any(str(p.relative_to(root)).startswith("skills" + os.sep) for p in files):
        print("ERROR: no skills/ files found under", root, file=sys.stderr); return 1

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for p in sorted(files):
            zf.write(p, Path("sec-arsenal") / p.relative_to(root))

    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    sums = out / "checksums.txt"
    sums.write_text(f"{digest}  {name}\n", encoding="utf-8")

    mb = zip_path.stat().st_size / 1048576
    print(f"zip: {zip_path} ({len(files)} files, {mb:.2f} MB)")
    print(f"sha256: {digest}")
    print(f"checksums: {sums}")
    if skipped:
        print(f"excluded: {len(skipped)} files/dirs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
