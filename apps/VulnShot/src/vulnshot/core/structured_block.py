#!/usr/bin/env python3
"""VulnShot Structured Blocking Returns (I3). Standardized error/block formats."""
from __future__ import annotations

import json
import sys
from typing import Any


def block_ok(data: object=None, message: object="ok") -> dict[str, Any]:
    """Success response."""
    return {"ok": True, "severity": "info", "message": message, "data": data}


def block_warn(message: object, details: object=None, attention_required: object=True) -> dict[str, Any]:
    """Warning response."""
    return {
        "ok": True,
        "severity": "warn",
        "message": message,
        "attention_required": attention_required,
        "details": details or [],
    }


def block_error(message:
                       object, error_code: object=None, details: object=None, fix_hint: object=None) -> dict[str, Any]:
    """Error/block response."""
    return {
        "ok": False,
        "severity": "block",
        "message": message,
        "error_code": error_code or "UNKNOWN",
        "details": details or [],
        "fix_hint": fix_hint,
        "attention_required": True,
    }


def block_json(response: object, out: object=sys.stdout) -> None:
    """Print structured block as JSON."""
    print(json.dumps(response, ensure_ascii=False, indent=2), file=out)


# Common error codes
class ErrorCode:
    FILE_NOT_FOUND = "FILE_NOT_FOUND"
    HASH_MISMATCH = "HASH_MISMATCH"
    OCR_FAILED = "OCR_FAILED"
    FONT_MISSING = "FONT_MISSING"
    ANNOTATION_INVALID = "ANNOTATION_INVALID"
    RENDER_FAILED = "RENDER_FAILED"
    VERIFY_FAILED = "VERIFY_FAILED"
    DEVICE_NOT_FOUND = "DEVICE_NOT_FOUND"
    PROBE_FAILED = "PROBE_FAILED"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    TIMEOUT = "TIMEOUT"
    JSON_PARSE_ERROR = "JSON_PARSE_ERROR"
