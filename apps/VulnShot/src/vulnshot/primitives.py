#!/usr/bin/env python3
"""VulnShot Annotation Primitive Expansion (B9). Compound annotation types."""
if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import json

from vulnshot.core.utils import (
    load_json_arg,
)

PRIMITIVES = {
    "redacted_block": {
        "description": "Multiple redaction regions in a single block",
        "template": {
            "type": "rect",
            "style": "mosaic",
            "desc": "redacted block",
        },
    },
    "callout": {
        "description": "Label with arrow pointing to a region",
        "template": {
            "type": "label",
            "style": "callout",
            "arrow_style": "dashed",
        },
    },
    "emphasis_ring": {
        "description": "Ellipse highlight around a region",
        "template": {
            "type": "ellipse",
            "style": "ring",
            "line_width": 3,
            "color": "#e94560",
        },
    },
    "step_number": {
        "description": "Numbered circle badge at a position",
        "template": {
            "type": "label",
            "style": "badge",
            "badge_shape": "circle",
            "badge_size": 24,
        },
    },
    "comparison_arrow": {
        "description": "Double-headed arrow showing before/after",
        "template": {
            "type": "arrow",
            "style": "double",
            "label": "before → after",
        },
    },
}


def expand_primitive(ann):
    """B9: Expand a primitive annotation to its base type + modifiers."""
    primitive = ann.get("primitive")
    if not primitive or primitive not in PRIMITIVES:
        return ann

    template = PRIMITIVES[primitive]["template"]
    expanded = {**template}
    # Override with explicit fields
    for k, v in ann.items():
        if k != "primitive":
            expanded[k] = v
    return expanded


def list_primitives():
    """List all available primitives."""
    return {k: v["description"] for k, v in PRIMITIVES.items()}


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot Primitive Expansion")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("list", help="List primitives")

    exp = sub.add_parser("expand", help="Expand annotation")
    exp.add_argument("annotation", help="Annotation JSON")
    args = parser.parse_args()

    if args.cmd == "list":
        print(json.dumps(list_primitives(), ensure_ascii=False, indent=2))
    elif args.cmd == "expand":
        ann = load_json_arg(args.annotation)
        result = expand_primitive(ann)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
