"""JSON I/O: BOM-tolerant loading, fullwidth-punctuation repair, unified writes."""

from __future__ import annotations

import os
from typing import Any

_FULLWIDTH_MAP = str.maketrans(
    "，。！？；：（）【】",
    ",.!?:;()[]"
)
_FULLWIDTH_CHARS = {chr(k): chr(v) for k, v in _FULLWIDTH_MAP.items()}
def safe_load_json(path_or_str: str) -> object | None:
    """Load JSON with BOM auto-strip. Handles \ufeff prefix gracefully."""
    import json
    if os.path.isfile(path_or_str):
        with open(path_or_str, encoding="utf-8-sig") as f:
            text = f.read()
    else:
        text = path_or_str
    text = text.lstrip("\ufeff").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        fixed = text
        for fw, ascii_ch in _FULLWIDTH_CHARS.items():
            fixed = fixed.replace(fw, ascii_ch)
        try:
            return json.loads(fixed)
        except json.JSONDecodeError:
            raise e from None  # re-raise original error (suppress repair attempt context)
def check_json_health(text: str) -> dict[str, Any]:
    """Check for fullwidth punctuation and encoding issues in JSON text.

    Returns {"ok": bool, "warnings": [str], "fixes_applied": [str]}.
    """
    warnings = []
    fixes = []
    for fw, ascii_ch in _FULLWIDTH_CHARS.items():
        if fw in text:
            warnings.append(f"fullwidth char '{fw}' found (suggest: '{ascii_ch}')")
            fixes.append(f"{fw}->{ascii_ch}")
    if "\ufeff" in text:
        warnings.append("BOM detected")
        fixes.append("strip BOM")
    return {"ok": len(warnings) == 0, "warnings": warnings, "fixes_applied": fixes}
def dump_json(path: str, obj: object, indent: int = 2) -> None:
    """Unified JSON write: UTF-8, ensure_ascii=False."""
    import json
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=indent)
def load_json_arg(s: str) -> object:
    """Load JSON from file path or inline string. BOM-tolerant.

    Distinguishes a *missing* file path from inline JSON: a path-like argument
    that is not an existing file and does not look like an inline JSON object
    or array raises FileNotFoundError with an accurate message, instead of a
    misleading JSONDecodeError from parsing the path text as JSON.
    """
    import json
    if os.path.isfile(s):
        with open(s, encoding="utf-8-sig") as f:
            return json.load(f)
    stripped = s.lstrip("\ufeff").strip()
    if stripped[:1] not in ("{", "["):
        raise FileNotFoundError(f"file not found: {s}")
    return json.loads(stripped)
