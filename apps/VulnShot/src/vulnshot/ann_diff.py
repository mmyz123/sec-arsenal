#!/usr/bin/env python3
"""VulnShot Annotation Diff / Timeline (B2). Compare annotation versions over time."""
if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import json
import os

from vulnshot.core.utils import (
    load_json_arg,
)
from vulnshot.infra.log import get_logger as _get_logger

_log = _get_logger(__name__)


def diff_annotations(old_anns, new_anns):
    """B2: Compute diff between two annotation sets.

    Accepts either a bare list or the standard wrapper
    ({schema, annotations:[...], ...}); unwrap to the list so iterating never
    hits dict keys (matches annotate.py / verify.py).
    Returns {"added": [...], "removed": [...], "modified": [...], "unchanged": [...]}
    """
    if isinstance(old_anns, dict):
        old_anns = old_anns.get("annotations", [])
    if isinstance(new_anns, dict):
        new_anns = new_anns.get("annotations", [])
    old_by_desc = {a.get("desc", str(i)): a for i, a in enumerate(old_anns)}
    new_by_desc = {a.get("desc", str(i)): a for i, a in enumerate(new_anns)}

    added = [new_anns[i] for i, a in enumerate(new_anns) if a.get("desc", str(i)) not in old_by_desc]
    removed = [old_anns[i] for i, a in enumerate(old_anns) if a.get("desc", str(i)) not in new_by_desc]

    modified = []
    unchanged = []
    for desc, new_a in new_by_desc.items():
        old_a = old_by_desc.get(desc)
        if old_a is None:
            continue
        if json.dumps(old_a, sort_keys=True) != json.dumps(new_a, sort_keys=True):
            modified.append({"desc": desc, "old": old_a, "new": new_a})
        else:
            unchanged.append(new_a)

    return {
        "added": added,
        "removed": removed,
        "modified": modified,
        "unchanged": unchanged,
        "summary": f"+{len(added)} -{len(removed)} ~{len(modified)} ={len(unchanged)}",
    }


def build_timeline(image_path):
    """B2: Build annotation timeline from .annotation_history/ sidecar files."""
    history_dir = image_path + ".history"
    if not os.path.isdir(history_dir):
        return {"timeline": [], "versions": 0}

    entries = []
    for f in sorted(os.listdir(history_dir)):
        if f.endswith(".json"):
            path = os.path.join(history_dir, f)
            try:
                with open(path, encoding="utf-8") as fh:
                    data = json.load(fh)
                entries.append({
                    "file": f,
                    "timestamp": data.get("timestamp", ""),
                    "annotations": data.get("annotations", []),
                    "annotation_count": len(data.get("annotations", [])),
                })
            except Exception as _e:
                _log.info('标注清单解析失败' + ": %r", _e)

    # Compute diffs between consecutive versions
    diffs = []
    for i in range(1, len(entries)):
        d = diff_annotations(entries[i-1]["annotations"], entries[i]["annotations"])
        d["version"] = i
        d["from"] = entries[i-1]["file"]
        d["to"] = entries[i]["file"]
        diffs.append(d)

    return {"timeline": entries, "diffs": diffs, "versions": len(entries)}


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot Annotation Diff")
    sub = parser.add_subparsers(dest="cmd")

    d = sub.add_parser("diff", help="Diff two annotation files")
    d.add_argument("old", help="Old annotations JSON")
    d.add_argument("new", help="New annotations JSON")

    t = sub.add_parser("timeline", help="Build timeline from history")
    t.add_argument("image", help="Image path")

    args = parser.parse_args()
    if args.cmd == "diff":
        old = load_json_arg(args.old)
        new = load_json_arg(args.new)
        result = diff_annotations(old, new)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.cmd == "timeline":
        result = build_timeline(args.image)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
