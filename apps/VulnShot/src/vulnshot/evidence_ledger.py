#!/usr/bin/env python3
"""VulnShot Note → Evidence Ledger (B8). Export annotation notes to structured ledger."""
if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import json
import os
from datetime import datetime

from vulnshot.core.utils import (
    load_json_arg,
)


def build_ledger(image_path, annotations, verify_result=None, probe_data=None):
    """B8: Build structured evidence ledger from annotation data."""
    ledger = {
        "schema": "vulnshot-ledger/1.0",
        "image": os.path.basename(image_path),
        "created_at": datetime.now().isoformat(),
        "entries": [],
    }

    for idx, ann in enumerate(annotations, 1):
        entry = {
            "n": idx,
            "type": ann.get("type", "rect"),
            "desc": ann.get("desc", ""),
            "bbox": ann.get("bbox"),
            "color": ann.get("color", ""),
            "note": ann.get("note", ""),
        }
        # Include locator info
        locate = ann.get("locate")
        if locate:
            entry["locate"] = locate
        ledger["entries"].append(entry)

    # Add verification info
    if verify_result:
        ledger["verification"] = {
            "ok": verify_result.get("ok", False),
            "issues": verify_result.get("issues", []),
            "warnings": verify_result.get("warnings", []),
        }

    # Add probe info
    if probe_data:
        ledger["probe"] = {
            "mode": probe_data.get("role_mode", "unknown"),
            "line_count": len(probe_data.get("lines", [])),
            "source_hash": probe_data.get("source_hash", ""),
        }

    return ledger


def ledger_to_csv(ledger):
    """Export ledger to CSV string."""
    lines = ["n,type,desc,bbox,note"]
    for e in ledger.get("entries", []):
        bbox_str = ""
        if e.get("bbox"):
            bbox_str = ";".join(str(x) for x in e["bbox"])
        lines.append(f'{e["n"]},{e.get("type","")},{e.get("desc","")},"{bbox_str}",{e.get("note","")}')
    return "\n".join(lines)


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot Evidence Ledger")
    parser.add_argument("image", help="Image path")
    parser.add_argument("--annotations", required=True, help="Annotations JSON")
    parser.add_argument("--verify", help="Verification result JSON")
    parser.add_argument("--probe", help="Probe data JSON")
    parser.add_argument("--csv", action="store_true", help="Output CSV format")
    args = parser.parse_args()

    anns = load_json_arg(args.annotations)
    # Unwrap the standard wrapper ({schema, annotations:[...], ...}) to the bare
    # list, matching annotate.py / verify.py. Without this, iterating the dict
    # yields key strings and build_ledger's ann.get(...) crashes.
    if isinstance(anns, dict):
        anns = anns.get("annotations", [])
    verify = load_json_arg(args.verify) if args.verify else None
    probe = load_json_arg(args.probe) if args.probe else None

    ledger = build_ledger(args.image, anns, verify, probe)
    if args.csv:
        print(ledger_to_csv(ledger))
    else:
        print(json.dumps(ledger, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
