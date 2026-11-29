"""OCR engine singleton (plan §2.7): RapidOCR init ~1.6s; cache one engine per process."""
from __future__ import annotations

_ENGINE = None
_UNAVAILABLE = "rapidocr-onnxruntime 未安装，pip install rapidocr-onnxruntime"
_UNAVAIL_ERR: str | None = None


def get_ocr_engine() -> object | None:
    """Return the cached RapidOCR engine, or None when unavailable.

    Unavailable/failed init is cached too (negative cache) so repeated calls
    don't retry the expensive import/init.
    """
    global _ENGINE, _UNAVAIL_ERR
    if _ENGINE is not None:
        return _ENGINE
    if _UNAVAIL_ERR is not None:
        return None
    try:
        from rapidocr_onnxruntime import RapidOCR
        _ENGINE = RapidOCR()
    except (ImportError, OSError, RuntimeError, ValueError):
        # optional dependency missing / onnxruntime load failure -> degrade
        _UNAVAIL_ERR = _UNAVAILABLE
        return None
    return _ENGINE


def unavailable_reason() -> str:
    return _UNAVAILABLE
