#!/usr/bin/env python3
"""VulnShot Batch Render (H2). Process multiple images in one run."""
if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import json
import os

from vulnshot.core.utils import DEFAULT_FONT, safe_load_json


def batch_render(image_list, annotations_map, output_dir, font_path=None, band_height=0):
    """H2: Batch render multiple images.

    image_list: list of image paths
    annotations_map: dict {image_path: annotations_list}
    output_dir: output directory
    Returns list of results.
    """
    if not font_path:
        font_path = DEFAULT_FONT
    os.makedirs(output_dir, exist_ok=True)
    results = []

    from vulnshot.annotate import Annotator

    for img_path in image_list:
        anns = annotations_map.get(img_path, [])
        if not anns:
            results.append({"image": img_path, "ok": False, "error": "no annotations"})
            continue
        try:
            out_path = os.path.join(output_dir, os.path.basename(img_path))
            ann = Annotator(img_path, font_path, band_height=band_height)
            resolved = ann.resolve_annotations(anns)
            geo = ann.validate_geometry(resolved)
            if not geo["ok"]:
                results.append({"image": img_path, "ok": False, "errors": geo["issues"]})
                continue
            ann.render_resolved(resolved)
            ann.save(out_path)
            results.append({
                "image": img_path,
                "ok": True,
                "output": out_path,
                "warnings": geo["warnings"],
            })
        except Exception as e:
            results.append({"image": img_path, "ok": False, "error": str(e)})

    return results


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot Batch Render")
    parser.add_argument("--images", nargs="+", required=True, help="Image paths")
    parser.add_argument("--annotations", required=True, help="Annotations JSON (path or inline)")
    parser.add_argument("--out", default="batch_out", help="Output directory")
    parser.add_argument("--font", default=DEFAULT_FONT, help="Font path")
    parser.add_argument("--band", type=int, default=0, help="Band height")
    args = parser.parse_args()

    # Load annotations
    anns_map = (safe_load_json(args.annotations) if os.path.isfile(args.annotations)
                else json.loads(args.annotations))

    results = batch_render(args.images, anns_map, args.out, args.font, args.band)
    print(json.dumps(results, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
