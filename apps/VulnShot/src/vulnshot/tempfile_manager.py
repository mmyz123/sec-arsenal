#!/usr/bin/env python3
"""VulnShot Temp File Lifecycle (E3). Manages temp files with auto-cleanup."""
if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import atexit
import glob
import json
import os
import time

from vulnshot.infra.log import get_logger as _get_logger

_log = _get_logger(__name__)


_registry: list[dict[str, object]] = []


def register_temp(path, ttl_seconds=3600):
    """Register a temp file for auto-cleanup. Returns the path."""
    _registry.append({"path": path, "created": time.time(), "ttl": ttl_seconds})
    return path


def cleanup_expired():
    """Remove temp files older than their TTL."""
    now = time.time()
    removed = []
    for entry in _registry[:]:
        if now - entry["created"] > entry["ttl"]:
            try:
                if os.path.isfile(entry["path"]):
                    os.remove(entry["path"])
                removed.append(entry["path"])
                _registry.remove(entry)
            except OSError:
                _log.debug("过期临时文件删除失败: %s", entry.get("path"), exc_info=True)
    return removed


def cleanup_all():
    """Remove all registered temp files."""
    removed = []
    for entry in _registry[:]:
        try:
            if os.path.isfile(entry["path"]):
                os.remove(entry["path"])
            removed.append(entry["path"])
        except OSError:
            _log.debug("临时文件删除失败: %s", entry.get("path"), exc_info=True)
    _registry.clear()
    return removed


def cleanup_stale(directory, pattern="*.tmp", max_age_seconds=3600):
    """Clean up stale files in a directory matching a pattern."""
    removed = []
    cutoff = time.time() - max_age_seconds
    for f in glob.glob(os.path.join(directory, pattern)):
        try:
            if os.path.getmtime(f) < cutoff:
                os.remove(f)
                removed.append(f)
        except OSError:
            _log.debug("陈旧文件删除失败: %s", f, exc_info=True)
    return removed


def list_registered():
    """List all registered temp files."""
    return [{"path": e["path"], "age_seconds": int(time.time() - e["created"]),
             "ttl": e["ttl"], "expired": time.time() - e["created"] > e["ttl"]}
            for e in _registry]


atexit.register(cleanup_expired)


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot Temp File Manager")
    parser.add_argument("--list", action="store_true", help="List registered temps")
    parser.add_argument("--cleanup", action="store_true", help="Cleanup expired temps")
    parser.add_argument("--cleanup-all", action="store_true", help="Remove all temps")
    parser.add_argument("--cleanup-dir", help="Clean stale files in directory")
    parser.add_argument("--max-age", type=int, default=3600, help="Max age for --cleanup-dir")
    args = parser.parse_args()

    if args.list:
        print(json.dumps(list_registered(), ensure_ascii=False, indent=2))
    elif args.cleanup:
        removed = cleanup_expired()
        print(json.dumps({"removed": removed}))
    elif args.cleanup_all:
        removed = cleanup_all()
        print(json.dumps({"removed": removed}))
    elif args.cleanup_dir:
        removed = cleanup_stale(args.cleanup_dir, max_age_seconds=args.max_age)
        print(json.dumps({"removed": removed}))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
