#!/usr/bin/env python3
"""VulnShot Performance Cache (H1). Caches probe results, OCR, and render metadata."""
if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import json
import os
import time

from vulnshot.core.utils import (
    content_hash,
    dump_json,
    safe_load_json,
)
from vulnshot.infra.log import get_logger as _get_logger
from vulnshot.infra.paths import PROBE_CACHE_DIR as CACHE_DIR

_log = _get_logger(__name__)


def _ensure_cache():
    os.makedirs(CACHE_DIR, exist_ok=True)


def _cache_key(prefix, data_str):
    h = content_hash(data_str, 16)
    return f"{prefix}_{h}.json"


def probe_cache_get(image_path, mode="heuristic"):
    """Get cached probe result for an image."""
    _ensure_cache()
    key = _cache_key("probe", f"{image_path}_{mode}")
    path = os.path.join(CACHE_DIR, key)
    if os.path.isfile(path):
        try:
            data = safe_load_json(path)
            # Check staleness (1 hour)
            if time.time() - data.get("cached_at", 0) < 3600:
                return data.get("result")
        except Exception as _e:
            _log.info('perf 缓存读取失败（按未命中处理）' + ": %r", _e)
    return None


def probe_cache_set(image_path, mode, result):
    """Cache a probe result."""
    _ensure_cache()
    key = _cache_key("probe", f"{image_path}_{mode}")
    path = os.path.join(CACHE_DIR, key)
    try:
        dump_json(path, {"cached_at": time.time(), "image": image_path, "mode": mode, "result": result})
    except Exception as _e:
        _log.info('perf 缓存写入失败' + ": %r", _e)


def ocr_cache_get(image_path):
    """Get cached OCR result."""
    return probe_cache_get(image_path, "ocr")


def ocr_cache_set(image_path, result):
    """Cache OCR result."""
    probe_cache_set(image_path, "ocr", result)


def render_meta_get(image_path, annotations_hash):
    """Get cached render metadata."""
    _ensure_cache()
    key = _cache_key("render", f"{image_path}_{annotations_hash}")
    path = os.path.join(CACHE_DIR, key)
    if os.path.isfile(path):
        try:
            data = safe_load_json(path)
            return data.get("result")
        except Exception as _e:
            _log.info('perf 缓存读取失败（按未命中处理）' + ": %r", _e)
    return None


def render_meta_set(image_path, annotations_hash, result):
    """Cache render metadata."""
    _ensure_cache()
    key = _cache_key("render", f"{image_path}_{annotations_hash}")
    path = os.path.join(CACHE_DIR, key)
    try:
        dump_json(path, {"result": result})
    except Exception as _e:
        _log.info('perf 缓存写入失败' + ": %r", _e)


def cache_stats():
    """Return cache statistics."""
    _ensure_cache()
    files = [f for f in os.listdir(CACHE_DIR) if f.endswith(".json")]
    total_size = sum(os.path.getsize(os.path.join(CACHE_DIR, f)) for f in files)
    return {
        "cache_dir": CACHE_DIR,
        "file_count": len(files),
        "total_size_bytes": total_size,
        "total_size_mb": round(total_size / 1024 / 1024, 2),
    }


def cache_clear():
    """Clear all cache files."""
    _ensure_cache()
    removed = []
    for f in os.listdir(CACHE_DIR):
        if f.endswith(".json"):
            try:
                os.remove(os.path.join(CACHE_DIR, f))
                removed.append(f)
            except Exception:
                _log.debug("缓存文件删除失败: %s", f, exc_info=True)
    return removed


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot Perf Cache")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("stats", help="Cache statistics")
    sub.add_parser("clear", help="Clear cache")
    args = parser.parse_args()

    if args.cmd == "stats":
        print(json.dumps(cache_stats(), indent=2))
    elif args.cmd == "clear":
        removed = cache_clear()
        print(json.dumps({"removed": len(removed)}))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
