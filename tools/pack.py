#!/usr/bin/env python3
"""Build a release zip with checksums from the SecArsenal package.

Usage:
    python3 tools/pack.py                       # writes dist/sec-arsenal-<version>.zip
    python3 tools/pack.py --version 1.5.0       # override (must match source)
    python3 tools/pack.py --out /path/to/dist
    python3 tools/pack.py --check               # validate source version + inputs, no zip

The version is read from src/secars/__init__.py (single source of truth). A
--version override is checked against it and rejected on mismatch, so a stale
installer version cannot silently ship.
"""
import argparse
import hashlib
import os
import re
import sys
import zipfile
from pathlib import Path

EXCLUDE_DIRS = {
    ".git", "__pycache__", ".venv", "venv", "node_modules", "dist",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "bin", "obj", "publish",
    ".apps_old", "logs", "evidence", "output", "artifacts",
}
EXCLUDE_SUFFIXES = (".pyc", ".bak", ".tmp", ".log", ".DS_Store")
MAX_BYTES = 2 * 1024 * 1024


def source_version(root: Path) -> str:
    """Read __version__ from the package init file."""
    init = root / "src" / "secars" / "__init__.py"
    if not init.is_file():
        raise SystemExit(f"ERROR: version source missing: {init}")
    match = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', init.read_text(encoding="utf-8"), re.M)
    if not match:
        raise SystemExit(f"ERROR: no __version__ found in {init}")
    return match.group(1)


def collect_files(root: Path):
    """Return (included, excluded) path lists with reasons."""
    files, skipped = [], []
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
            if f.startswith(".src-") or ".bak-" in f:
                skipped.append((rel, "local baseline")); continue
            if f.startswith("._"):
                skipped.append((rel, "OS metadata")); continue
            if p.suffix.lower().endswith(EXCLUDE_SUFFIXES):
                skipped.append((rel, "excluded suffix")); continue
            try:
                size = p.stat().st_size
            except OSError:
                skipped.append((rel, "unreadable")); continue
            if size > MAX_BYTES:
                skipped.append((rel, f"too large ({size / 1048576:.2f} MB)")); continue
            files.append(p)
    return files, skipped


def main():
    ap = argparse.ArgumentParser(description="Package SecArsenal for release")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--version", default=None, help="override source version (must match if set)")
    ap.add_argument("--out", default=None)
    ap.add_argument("--check", action="store_true", help="validate only; do not write a zip")
    args = ap.parse_args()

    root = Path(args.root).resolve()
    version = source_version(root)
    if args.version and args.version != version:
        print(f"ERROR: --version {args.version} != source __version__ {version}", file=sys.stderr)
        return 1

    files, skipped = collect_files(root)
    if not any(str(p.relative_to(root)).startswith("skills" + os.sep) for p in files):
        print("ERROR: no skills/ files found under", root, file=sys.stderr)
        return 1

    print(f"source version: {version}")
    print(f"input files: {len(files)}")
    print(f"excluded: {len(skipped)}")
    for rel, reason in sorted(skipped, key=lambda x: str(x[0]))[:30]:
        print(f"  skip {rel} ({reason})")
    if len(skipped) > 30:
        print(f"  ... and {len(skipped) - 30} more")

    if args.check:
        print("check: OK")
        return 0

    out = Path(args.out) if args.out else root / "dist"
    out.mkdir(parents=True, exist_ok=True)
    name = f"sec-arsenal-{version}.zip"
    zip_path = out / name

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
    return 0


if __name__ == "__main__":
    sys.exit(main())
