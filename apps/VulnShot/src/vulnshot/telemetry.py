#!/usr/bin/env python3
"""VulnShot Usage Telemetry & Cost Report (I2). Tracks tool usage for cost estimation."""

if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import json
import os
import time
from datetime import datetime

from vulnshot.infra.log import get_logger as _get_logger
from vulnshot.infra.paths import TELEMETRY_DIR

_log = _get_logger(__name__)
COST_PER_OCR_CALL = 0.001  # estimated cost
COST_PER_RENDER = 0.0005


def _ensure_dir():
    os.makedirs(TELEMETRY_DIR, exist_ok=True)


def _log_file():
    today = datetime.now().strftime("%Y-%m-%d")
    return os.path.join(TELEMETRY_DIR, f"usage_{today}.jsonl")


def log_usage(event_type, details=None):
    """Log a usage event."""
    _ensure_dir()
    entry = {
        "ts": time.time(),
        "type": event_type,
        "details": details or {},
    }
    try:
        with open(_log_file(), "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception as _e:
        _log.info('遥测追加写入失败' + ": %r", _e)


def get_usage_summary(date=None):
    """Get usage summary for a date (default: today)."""
    _ensure_dir()
    date = date or datetime.now().strftime("%Y-%m-%d")
    path = os.path.join(TELEMETRY_DIR, f"usage_{date}.jsonl")
    if not os.path.isfile(path):
        return {"date": date, "events": 0, "by_type": {}, "estimated_cost": 0}

    events = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    _log.debug("跳过损坏的遥测事件行: %r", line[:120])

    by_type = {}
    for e in events:
        t = e.get("type", "unknown")
        by_type[t] = by_type.get(t, 0) + 1

    # Estimate cost
    ocr_count = by_type.get("ocr", 0) + by_type.get("probe", 0)
    render_count = by_type.get("render", 0) + by_type.get("annotate", 0)
    cost = ocr_count * COST_PER_OCR_CALL + render_count * COST_PER_RENDER

    return {
        "date": date,
        "events": len(events),
        "by_type": by_type,
        "ocr_calls": ocr_count,
        "renders": render_count,
        "estimated_cost_usd": round(cost, 6),
    }


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot Telemetry")
    sub = parser.add_subparsers(dest="cmd")

    log_p = sub.add_parser("log", help="Log usage event")
    log_p.add_argument("type", help="Event type")
    log_p.add_argument("--details", help="JSON details")

    summary_p = sub.add_parser("summary", help="Usage summary")
    summary_p.add_argument("--date", help="Date (YYYY-MM-DD)")

    args = parser.parse_args()
    if args.cmd == "log":
        details = json.loads(args.details) if args.details else {}
        log_usage(args.type, details)
        print(json.dumps({"ok": True}))
    elif args.cmd == "summary":
        result = get_usage_summary(args.date if hasattr(args, "date") else None)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
