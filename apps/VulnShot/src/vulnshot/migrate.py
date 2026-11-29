#!/usr/bin/env python3
"""migrate.py - VulnShot annotation JSON schema versioning + migrator (J1).

Problem: the per-figure annotation JSON (what annotate/verify/pipeline consume)
has no version field. Once the A1 op-model changes its structure, every historical
artifact breaks silently. This tool establishes the version marker NOW and provides
a migrator so old -> new upgrades are explicit, not destructive.

Canonical form (written by this tool):
    {"schema": "1.0", "annotations": [...], "migrated_from": <old|null>}

Legacy forms accepted:
    - bare list [...]                     -> wrapped (migrated_from="list")
    - {"annotations": [...]} (no schema) -> schema stamped (migrated_from=null)
    - {"schema": "1.0", ...}             -> already current (no-op)

Usage:
    python migrate.py <file.json> [--in-place] [--dry-run] [--out <path>]
    python vulnshot.py migrate <file.json> --in-place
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
from collections.abc import Callable

from vulnshot.core.utils import (
    safe_load_json,
)

# Current annotation schema version. Bump when A1 (op-model) lands and add an
# entry to _MIGRATIONS below.
ANNOTATION_SCHEMA_VERSION = "1.0"

# Migration registry: from_version -> fn(doc) -> doc. Add entries as schema grows.
# Example for a future A1 change:
#   def _to_1_0(doc): ...  # reshape old op list -> new op model
#   _MIGRATIONS["0.9"] = _to_1_0
_MIGRATIONS: dict[str, Callable[[dict[str, object]], dict[str, object]]] = {}


def _load(path):
    """BOM-tolerant, error-locating load (reuses J3 safe_load_json when present)."""
    try:
        return safe_load_json(path)
    except Exception:
        with open(path, encoding="utf-8-sig") as f:
            return json.load(f)


def normalize(doc):
    """Return (canonical_dict, migrated_from) where migrated_from is the old version tag or None."""
    if isinstance(doc, list):
        return {
            "schema": ANNOTATION_SCHEMA_VERSION,
            "annotations": doc,
            "migrated_from": "list",
        }, "list"
    if isinstance(doc, dict):
        ver = doc.get("schema")
        if ver == ANNOTATION_SCHEMA_VERSION:
            return doc, ver
        if ver in _MIGRATIONS:
            migrated = _MIGRATIONS[ver](dict(doc))
            migrated["schema"] = ANNOTATION_SCHEMA_VERSION
            migrated["migrated_from"] = ver
            return migrated, ver
        if "annotations" in doc:
            # dict (e.g. {"annotations": [...]}) without a schema field -> stamp it
            out = dict(doc)
            out["schema"] = ANNOTATION_SCHEMA_VERSION
            out.setdefault("migrated_from", None)
            return out, ver
        # single-annotation dict (no "annotations" key, no schema) -> wrap it
        return {
            "schema": ANNOTATION_SCHEMA_VERSION,
            "annotations": [doc],
            "migrated_from": "dict",
        }, "dict"
    raise ValueError("annotation JSON must be a list or dict")


def migrate_file(path, in_place=False, dry_run=False, out=None):
    """Migrate one annotation JSON file. Returns a result dict (token-friendly)."""
    if not os.path.isfile(path):
        return {"ok": False, "error": f"file not found: {path}"}
    doc = _load(path)
    canonical, migrated_from = normalize(doc)
    changed = (
        not isinstance(doc, dict)
        or doc.get("schema") != ANNOTATION_SCHEMA_VERSION
    )
    result = {
        "ok": True,
        "file": path,
        "schema": canonical.get("schema"),
        "migrated_from": migrated_from,
        "annotations": len(canonical.get("annotations", [])),
        "changed": changed,
    }
    payload = json.dumps(canonical, ensure_ascii=False, indent=2)
    if dry_run:
        result["dry_run"] = True
        result["preview"] = payload
    elif in_place:
        with open(path, "w", encoding="utf-8") as f:
            f.write(payload)
        result["written"] = path
    elif out:
        with open(out, "w", encoding="utf-8") as f:
            f.write(payload)
        result["written"] = out
    else:
        # No destination given: emit the migrated JSON to stdout.
        print(payload)
        return result
    return result


def main():
    parser = argparse.ArgumentParser(description="VulnShot annotation JSON migrator (J1)")
    parser.add_argument("file", help="Annotation JSON file")
    parser.add_argument("--in-place", action="store_true", help="Overwrite the file in place")
    parser.add_argument("--dry-run", action="store_true", help="Show what would change, write nothing")
    parser.add_argument("--out", help="Write migrated JSON to this path")
    args = parser.parse_args()

    try:
        result = migrate_file(args.file, args.in_place, args.dry_run, args.out)
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False))
        sys.exit(1)

    # When full JSON was already printed to stdout (no flag), skip the summary.
    if not (args.dry_run or args.in_place or args.out):
        sys.exit(0 if result.get("ok") else 1)

    print(json.dumps(result, ensure_ascii=False))
    sys.exit(0 if result.get("ok") else 1)


if __name__ == "__main__":
    main()
