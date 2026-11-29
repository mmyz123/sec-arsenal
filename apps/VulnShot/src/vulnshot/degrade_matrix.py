#!/usr/bin/env python3
"""VulnShot Degradation Matrix (E2). Defines fallback behavior when components fail."""
import json

DEGRADE_MATRIX = {
    "ocr_failed": {
        "action": "fallback_heuristic",
        "description": "OCR failed → use heuristic probe (coordinate-based)",
        "user_message": "OCR unavailable, using heuristic detection",
        "severity": "warn",
    },
    "font_missing": {
        "action": "fallback_default_font",
        "description": "Font not found → use system default",
        "user_message": "Font not found, using default",
        "severity": "warn",
    },
    "probe_failed": {
        "action": "skip_probe",
        "description": "Probe failed → skip probe, require manual bbox",
        "user_message": "Probe failed, manual annotation required",
        "severity": "block",
    },
    "capture_failed": {
        "action": "retry_once",
        "description": "Capture failed → retry once with longer wait",
        "user_message": "Capture failed, retrying...",
        "severity": "warn",
    },
    "hash_mismatch": {
        "action": "warn_ignore",
        "description": "Hash mismatch → warn and ignore stale cache",
        "user_message": "Cache stale, re-processing",
        "severity": "warn",
    },
    "json_parse_error": {
        "action": "try_fix",
        "description": "JSON parse error → try BOM strip + fullwidth fix",
        "user_message": "JSON encoding issue, attempting auto-fix",
        "severity": "warn",
    },
    "device_not_found": {
        "action": "fallback_manual",
        "description": "No device → fallback to manual file input",
        "user_message": "No device connected, use manual file",
        "severity": "block",
    },
    "permission_denied": {
        "action": "request_permission",
        "description": "Permission denied → ask user to grant",
        "user_message": "Permission required",
        "severity": "block",
    },
}


def get_fallback(error_type):
    """Get fallback action for a given error type."""
    return DEGRADE_MATRIX.get(error_type, {
        "action": "fail",
        "description": f"Unknown error: {error_type}",
        "user_message": f"Unexpected error: {error_type}",
        "severity": "block",
    })


def apply_degradation(error_type, context=None):
    """Apply degradation and return standardized response."""
    fallback = get_fallback(error_type)
    return {
        "ok": fallback["severity"] != "block",
        "degraded": True,
        "error_type": error_type,
        "action": fallback["action"],
        "severity": fallback["severity"],
        "message": fallback["user_message"],
        "context": context or {},
    }


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot Degradation Matrix")
    parser.add_argument("--list", action="store_true", help="List all degradation rules")
    parser.add_argument("--apply", help="Apply degradation for error type")
    args = parser.parse_args()

    if args.list:
        for k, v in DEGRADE_MATRIX.items():
            print(f"{k}: {v['action']} ({v['severity']}) - {v['description']}")
    elif args.apply:
        result = apply_degradation(args.apply)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
