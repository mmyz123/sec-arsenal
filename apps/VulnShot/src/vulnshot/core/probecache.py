"""Probe result cache keyed by image content hash."""

from __future__ import annotations

import os
from typing import Any

from vulnshot.core.imaging import compute_image_hash
from vulnshot.core.jsonio import dump_json
from vulnshot.infra.log import get_logger as _get_logger
from vulnshot.infra.paths import PROBE_CACHE_DIR

_log = _get_logger(__name__)
_PROBE_CACHE_DIR = None
_PROBE_CACHE_VERSION = "v2"
def _get_probe_cache_dir() -> object:
    """Return or create the probe cache directory.

    (paths.PROBE_CACHE_DIR: ROOT/.probe_cache in dev, VAR/.probe_cache when frozen.)
    """
    global _PROBE_CACHE_DIR
    if _PROBE_CACHE_DIR is not None:
        return _PROBE_CACHE_DIR
    cache_dir = PROBE_CACHE_DIR
    os.makedirs(cache_dir, exist_ok=True)
    _PROBE_CACHE_DIR = cache_dir
    return cache_dir
def get_probe_cache_path(img_path: str, ocr: bool = False) -> tuple[str | None, str | None]:
    """Return the cache file path for probe results of this image.

    Cache key = SHA-256 of image file + OCR mode flag.
    Returns (cache_path, source_hash) tuple.
    """
    src_hash = compute_image_hash(img_path)
    if not src_hash:
        return None, None
    mode = "ocr" if ocr else "heuristic"
    fname = f"{src_hash}_{mode}_{_PROBE_CACHE_VERSION}.probe.json"
    return os.path.join(_get_probe_cache_dir(), fname), src_hash
def load_probe_cache(img_path: str, ocr: bool = False) -> tuple[dict[str, Any] | None, str | None]:
    """Load cached probe result if available and hash matches.

    Returns (probe_data_dict, source_hash) or (None, source_hash).
    """
    cache_path, src_hash = get_probe_cache_path(img_path, ocr)
    if cache_path and os.path.isfile(cache_path):
        try:
            import json
            with open(cache_path, encoding="utf-8") as f:
                data = json.load(f)
            # Verify the cached data's source_hash matches current image
            cached_hash = data.get("source_hash")
            if cached_hash and cached_hash == src_hash:
                return data, src_hash
        except (OSError, ValueError) as _e:
            _log.info('probe 缓存读取失败（按未命中处理）' + ": %r", _e)
    return None, src_hash
def save_probe_cache(img_path: str, probe_data: dict[str, Any], ocr: bool = False) -> None:
    """Save probe result to content-hash cache."""
    cache_path, src_hash = get_probe_cache_path(img_path, ocr)
    if not cache_path:
        return
    probe_data["source_hash"] = src_hash
    try:
        dump_json(cache_path, probe_data)
    except OSError as _e:
        _log.info('probe 缓存写入失败' + ": %r", _e)
