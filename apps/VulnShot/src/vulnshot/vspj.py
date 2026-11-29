#!/usr/bin/env python3
"""vspj.py - VulnShot project file manager.

Manages .vspj.json files that track annotation state per image.
Supports incremental ops (add/update/remove/move/reorder) and revision history.

Usage:
  python vspj.py init <source_image> [--output <vspj_path>]
  python vspj.py add <vspj> --type rect --bbox "50,25,350,60" --desc "highlight"
  python vspj.py update <vspj> --op-id 1 --desc "updated desc"
  python vspj.py remove <vspj> --op-id 1
  python vspj.py move <vspj> --op-id 1 --bbox "100,50,400,80"
  python vspj.py export <vspj> [--output annotations.json]
  python vspj.py log <vspj>
  python vspj.py info <vspj>
"""
if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import argparse
import json
import os
import sys
from datetime import datetime

from vulnshot.core.utils import (
    compute_image_hash,
    dump_json,
    get_image_size,
    safe_load_json,
)

# Schema version
SCHEMA_VERSION = "1.0"

# Project file structure:
# {
#   "schema": "1.0",
#   "source": {"path": "...", "sha256": "...", "w": N, "h": N},
#   "probe_ref": {"sha256": "...", "mode": "heuristic|ocr", "file": "..."},
#   "canvas": {"band_bottom": 0},
#   "layers": [
#     {"id": 1, "rev": 1, "ops": [{"op": "add", "type": "rect", "bbox": [...], "desc": "...", ...}]}
#   ],
#   "revisions": [{"rev": 1, "ts": "...", "op": "add #1", "note": "..."}],
#   "created": "...",
#   "modified": "..."
# }


def _now_iso():
    return datetime.now().strftime("%Y-%m-%dT%H:%M:%S")


def _load(vspj_path):
    """Load project file. Returns dict or None."""
    if not os.path.isfile(vspj_path):
        return None
    try:
        return safe_load_json(vspj_path)
    except Exception:
        return None


def _save(vspj_path, data):
    """Save project file."""
    data["modified"] = _now_iso()
    dump_json(vspj_path, data)


def _next_id(data):
    """Get next annotation ID."""
    existing = [layer["id"] for layer in data.get("layers", [])]
    return max(existing, default=0) + 1


def _next_rev(data):
    """Get next revision number."""
    revisions = data.get("revisions", [])
    if not revisions:
        return 1
    return max(r["rev"] for r in revisions) + 1


def init_project(source_path, output_path=None, band_height=0):
    """Initialize a new project file for a source image."""

    src_hash = compute_image_hash(source_path)
    src_size = get_image_size(source_path)

    if not output_path:
        base = os.path.splitext(source_path)[0]
        output_path = base + ".vspj.json"

    data = {
        "schema": SCHEMA_VERSION,
        "source": {
            "path": os.path.abspath(source_path),
            "sha256": src_hash,
            "w": src_size[0] if src_size else 0,
            "h": src_size[1] if src_size else 0,
        },
        "probe_ref": {},
        "canvas": {"band_bottom": band_height},
        "layers": [],
        "revisions": [],
        "created": _now_iso(),
        "modified": _now_iso(),
    }

    _save(output_path, data)
    return output_path, data


def add_op(vspj_path, ann_type, locate="coord", **kwargs: object):
    """Add an annotation operation to the project."""
    data = _load(vspj_path)
    if not data:
        return None, "project not found"

    op_id = _next_id(data)
    rev = _next_rev(data)

    op = {"op": "add", "type": ann_type, "locate": locate}
    op.update(kwargs)

    layer = {"id": op_id, "rev": rev, "ops": [op]}
    data["layers"].append(layer)

    desc = kwargs.get("desc", ann_type)
    data["revisions"].append({
        "rev": rev,
        "ts": _now_iso(),
        "op": f"add #{op_id} ({ann_type}: {desc})",
    })

    _save(vspj_path, data)
    return op_id, None


def update_op(vspj_path, op_id, **kwargs: object):
    """Update an existing annotation's fields."""
    data = _load(vspj_path)
    if not data:
        return None, "project not found"

    layer = None
    for ln in data["layers"]:
        if ln["id"] == op_id:
            layer = ln
            break
    if not layer:
        return None, f"op #{op_id} not found"

    rev = _next_rev(data)
    layer["rev"] = rev

    # Apply updates to the add op
    for op in layer["ops"]:
        if op["op"] == "add":
            for k, v in kwargs.items():
                if k != "op":
                    op[k] = v

    data["revisions"].append({
        "rev": rev,
        "ts": _now_iso(),
        "op": f"update #{op_id}",
    })

    _save(vspj_path, data)
    return rev, None


def remove_op(vspj_path, op_id):
    """Remove an annotation (mark as removed via op)."""
    data = _load(vspj_path)
    if not data:
        return None, "project not found"

    found = False
    for ln in data["layers"]:
        if ln["id"] == op_id:
            found = True
            break
    if not found:
        return None, f"op #{op_id} not found"

    rev = _next_rev(data)

    # Add a "remove" op to the layer
    layer = {"id": op_id, "rev": rev, "ops": [{"op": "remove"}]}
    data["layers"].append(layer)

    data["revisions"].append({
        "rev": rev,
        "ts": _now_iso(),
        "op": f"remove #{op_id}",
    })

    _save(vspj_path, data)
    return rev, None


def move_op(vspj_path, op_id, **kwargs: object):
    """Move/update coordinates of an annotation."""
    data = _load(vspj_path)
    if not data:
        return None, "project not found"

    found = False
    for ln in data["layers"]:
        if ln["id"] == op_id and any(op["op"] == "add" for op in ln["ops"]):
            found = True
            break
    if not found:
        return None, f"op #{op_id} not found or already removed"

    rev = _next_rev(data)

    # Find the latest add op and clone with new coords
    for ln in reversed(data["layers"]):
        if ln["id"] == op_id:
            for op in ln["ops"]:
                if op["op"] == "add":
                    new_op = dict(op)
                    new_op.update(kwargs)
                    new_layer = {"id": op_id, "rev": rev, "ops": [new_op]}
                    data["layers"].append(new_layer)
                    break
            break

    data["revisions"].append({
        "rev": rev,
        "ts": _now_iso(),
        "op": f"move #{op_id}",
    })

    _save(vspj_path, data)
    return rev, None


def export_annotations(vspj_path):
    """Export current annotation state as a flat annotation list."""
    data = _load(vspj_path)
    if not data:
        return None

    # Build current state by replaying ops
    active = {}  # id -> annotation dict
    removed = set()

    for layer in data.get("layers", []):
        op_id = layer["id"]
        for op in layer["ops"]:
            if op["op"] == "add":
                ann = {k: v for k, v in op.items() if k != "op"}
                active[op_id] = ann
                removed.discard(op_id)
            elif op["op"] == "remove":
                removed.add(op_id)
                active.pop(op_id, None)

    # Return only non-removed, sorted by ID
    annotations = [active[k] for k in sorted(active.keys()) if k not in removed]
    return annotations


def get_info(vspj_path):
    """Get project summary info."""
    data = _load(vspj_path)
    if not data:
        return None

    # Count active annotations
    active = set()
    removed = set()
    for layer in data.get("layers", []):
        for op in layer["ops"]:
            if op["op"] == "add":
                active.add(layer["id"])
                removed.discard(layer["id"])
            elif op["op"] == "remove":
                removed.add(layer["id"])

    return {
        "schema": data.get("schema"),
        "source": data.get("source", {}).get("path"),
        "source_hash": data.get("source", {}).get("sha256", "")[:16],
        "image_size": [data.get("source", {}).get("w"), data.get("source", {}).get("h")],
        "annotations_active": len(active - removed),
        "annotations_total_ops": len(data.get("layers", [])),
        "revisions": len(data.get("revisions", [])),
        "created": data.get("created"),
        "modified": data.get("modified"),
        "band_height": data.get("canvas", {}).get("band_bottom", 0),
    }


def get_log(vspj_path):
    """Get revision log."""
    data = _load(vspj_path)
    if not data:
        return None
    return data.get("revisions", [])


def _build_parser():
    """Build argparse parser with all subcommands."""
    parser = argparse.ArgumentParser(description="VulnShot project file manager")
    sub = parser.add_subparsers(dest="command")

    p_init = sub.add_parser("init", help="Initialize project for a source image")
    p_init.add_argument("source", help="Source image path")
    p_init.add_argument("--output", "-o", help="Output .vspj.json path")
    p_init.add_argument("--band", type=int, default=0, help="Caption band height")

    p_add = sub.add_parser("add", help="Add annotation op")
    p_add.add_argument("vspj", help="Project file path")
    p_add.add_argument("--type", required=True, help="Annotation type")
    p_add.add_argument("--locate", default="coord", help="Locate mode")
    p_add.add_argument("--bbox", help="Bounding box x0,y0,x1,y1")
    p_add.add_argument("--point", help="Point x,y")
    p_add.add_argument("--desc", default="", help="Description")
    p_add.add_argument("--color", help="Color #RRGGBB")
    p_add.add_argument("--note", help="Annotation note")

    p_update = sub.add_parser("update", help="Update annotation fields")
    p_update.add_argument("vspj", help="Project file path")
    p_update.add_argument("--op-id", type=int, required=True, help="Annotation ID")
    p_update.add_argument("--desc", help="New description")
    p_update.add_argument("--bbox", help="New bbox")
    p_update.add_argument("--note", help="New note")

    p_remove = sub.add_parser("remove", help="Remove annotation")
    p_remove.add_argument("vspj", help="Project file path")
    p_remove.add_argument("--op-id", type=int, required=True, help="Annotation ID")

    p_move = sub.add_parser("move", help="Move annotation coordinates")
    p_move.add_argument("vspj", help="Project file path")
    p_move.add_argument("--op-id", type=int, required=True, help="Annotation ID")
    p_move.add_argument("--bbox", help="New bbox x0,y0,x1,y1")
    p_move.add_argument("--point", help="New point x,y")

    p_export = sub.add_parser("export", help="Export flat annotation list")
    p_export.add_argument("vspj", help="Project file path")
    p_export.add_argument("--output", "-o", help="Output JSON path")

    p_log = sub.add_parser("log", help="Show revision log")
    p_log.add_argument("vspj", help="Project file path")

    p_info = sub.add_parser("info", help="Show project info")
    p_info.add_argument("vspj", help="Project file path")
    return parser


def _cmd_init(args):
    """Run init subcommand."""
    path, _ = init_project(args.source, args.output, args.band)
    print(json.dumps({"ok": True, "vspj": path}, ensure_ascii=False))


def _cmd_add(args):
    """Run add subcommand (parse bbox/point/color/note kwargs)."""
    kwargs = {}
    if args.bbox:
        kwargs["bbox"] = [int(x) for x in args.bbox.split(",")]
    if args.point:
        kwargs["point"] = [int(x) for x in args.point.split(",")]
    if args.desc:
        kwargs["desc"] = args.desc
    if args.color:
        kwargs["color"] = args.color
    if args.note:
        kwargs["note"] = args.note
    op_id, err = add_op(args.vspj, args.type, args.locate, **kwargs)
    if err:
        print(json.dumps({"ok": False, "error": err}), file=sys.stderr)
        sys.exit(1)
    print(json.dumps({"ok": True, "op_id": op_id}, ensure_ascii=False))


def _cmd_update(args):
    """Run update subcommand."""
    kwargs = {}
    if args.desc is not None:
        kwargs["desc"] = args.desc
    if args.bbox:
        kwargs["bbox"] = [int(x) for x in args.bbox.split(",")]
    if args.note is not None:
        kwargs["note"] = args.note
    rev, err = update_op(args.vspj, args.op_id, **kwargs)
    if err:
        print(json.dumps({"ok": False, "error": err}), file=sys.stderr)
        sys.exit(1)
    print(json.dumps({"ok": True, "rev": rev}, ensure_ascii=False))


def _cmd_remove(args):
    """Run remove subcommand."""
    rev, err = remove_op(args.vspj, args.op_id)
    if err:
        print(json.dumps({"ok": False, "error": err}), file=sys.stderr)
        sys.exit(1)
    print(json.dumps({"ok": True, "rev": rev}, ensure_ascii=False))


def _cmd_move(args):
    """Run move subcommand."""
    kwargs = {}
    if args.bbox:
        kwargs["bbox"] = [int(x) for x in args.bbox.split(",")]
    if args.point:
        kwargs["point"] = [int(x) for x in args.point.split(",")]
    rev, err = move_op(args.vspj, args.op_id, **kwargs)
    if err:
        print(json.dumps({"ok": False, "error": err}), file=sys.stderr)
        sys.exit(1)
    print(json.dumps({"ok": True, "rev": rev}, ensure_ascii=False))


def _cmd_export(args):
    """Run export subcommand (stdout or --output file)."""
    anns = export_annotations(args.vspj)
    if anns is None:
        print(json.dumps({"error": "project not found"}), file=sys.stderr)
        sys.exit(1)
    output = json.dumps(anns, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output)
        print(json.dumps({"ok": True, "output": args.output, "count": len(anns)}, ensure_ascii=False))
    else:
        print(output)


def _cmd_log(args):
    """Run log subcommand."""
    log = get_log(args.vspj)
    if log is None:
        print(json.dumps({"error": "project not found"}), file=sys.stderr)
        sys.exit(1)
    print(json.dumps(log, ensure_ascii=False, indent=2))


def _cmd_info(args):
    """Run info subcommand."""
    info = get_info(args.vspj)
    if info is None:
        print(json.dumps({"error": "project not found"}), file=sys.stderr)
        sys.exit(1)
    print(json.dumps(info, ensure_ascii=False, indent=2))


def main():
    parser = _build_parser()
    args = parser.parse_args()

    if args.command == "init":
        _cmd_init(args)
    elif args.command == "add":
        _cmd_add(args)
    elif args.command == "update":
        _cmd_update(args)
    elif args.command == "remove":
        _cmd_remove(args)
    elif args.command == "move":
        _cmd_move(args)
    elif args.command == "export":
        _cmd_export(args)
    elif args.command == "log":
        _cmd_log(args)
    elif args.command == "info":
        _cmd_info(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()