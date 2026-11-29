#!/usr/bin/env python3
"""VulnShot Multi-Image Compose (B3). Compose multiple annotated images into one."""
import json
import os

from PIL import Image, ImageDraw

from vulnshot.core.utils import (
    load_font,
)
from vulnshot.infra.log import get_logger as _get_logger

_log = _get_logger(__name__)


def compose_images(image_paths, output_path, layout="vertical", gap=10, max_width=None, labels=None):
    """B3: Compose multiple images into one.

    layout: "vertical", "horizontal", "grid"
    labels: list of label strings (one per image)
    """
    images = []
    for p in image_paths:
        if os.path.isfile(p):
            img = Image.open(p).convert("RGBA")
            images.append(img)

    if not images:
        return {"ok": False, "error": "no valid images"}

    if max_width:
        for i, img in enumerate(images):
            if img.width > max_width:
                ratio = max_width / img.width
                images[i] = img.resize((max_width, int(img.height * ratio)), Image.LANCZOS)

    font = None
    try:
        font = load_font("", 16)
    except Exception as _e:
        _log.info('字体回退失败' + ": %r", _e)

    if layout == "vertical":
        total_w = max(img.width for img in images)
        total_h = sum(img.height for img in images) + gap * (len(images) - 1)
        if labels:
            total_h += 20 * len(images)
        canvas = Image.new("RGBA", (total_w, total_h), (32, 32, 32, 255))
        y = 0
        for i, img in enumerate(images):
            if labels and i < len(labels):
                draw = ImageDraw.Draw(canvas)
                if font:
                    draw.text((10, y), labels[i], fill=(200, 200, 200, 255), font=font)
                y += 20
            canvas.paste(img, (0, y))
            y += img.height + gap

    elif layout == "horizontal":
        total_w = sum(img.width for img in images) + gap * (len(images) - 1)
        total_h = max(img.height for img in images)
        canvas = Image.new("RGBA", (total_w, total_h), (32, 32, 32, 255))
        x = 0
        for img in images:
            canvas.paste(img, (x, 0))
            x += img.width + gap

    elif layout == "grid":
        import math
        cols = math.ceil(math.sqrt(len(images)))
        rows = math.ceil(len(images) / cols)
        cell_w = max(img.width for img in images) + gap
        cell_h = max(img.height for img in images) + gap
        canvas = Image.new("RGBA", (cols * cell_w, rows * cell_h), (32, 32, 32, 255))
        for i, img in enumerate(images):
            r, c = divmod(i, cols)
            canvas.paste(img, (c * cell_w, r * cell_h))
    else:
        return {"ok": False, "error": f"unknown layout: {layout}"}

    canvas.save(output_path)
    return {"ok": True, "path": output_path, "size": canvas.size, "image_count": len(images)}


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot Multi-Image Compose")
    parser.add_argument("--images", nargs="+", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--layout", default="vertical", choices=["vertical", "horizontal", "grid"])
    parser.add_argument("--gap", type=int, default=10)
    parser.add_argument("--max-width", type=int, default=None)
    parser.add_argument("--labels", nargs="+")
    args = parser.parse_args()

    result = compose_images(args.images, args.out, args.layout, args.gap, args.max_width, args.labels)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
