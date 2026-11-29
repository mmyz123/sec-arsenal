"""core/utils.py - compatibility facade.

The helpers that used to live here have moved into focused modules under
``vulnshot.core``: see ``geometry``, ``imaging``, ``jsonio``, ``proc``,
``severity`` and ``probecache``.  This module keeps re-exporting every
public name so existing imports keep working.
"""
from __future__ import annotations

import functools
from collections.abc import Sequence
from typing import Any

from PIL import ImageDraw, ImageFont

from vulnshot.core.fonts import discover_cjk_font
from vulnshot.infra.log import get_logger as _get_logger

_log = _get_logger(__name__)


# ── Constants ──
DEFAULT_FONT = "C:/Windows/Fonts/msyh.ttc"


def iter_annotations(data: object) -> list[dict[str, Any]]:
    """Normalize annotation input to a list of annotation dicts.

    Handles all common formats:
    - list of dicts (bare list)
    - {"annotations": [...]} (schema format)
    - {"schema": "1.0", "annotations": [...]} (full schema format)
    - single dict (wrapped into list)

    Returns a list of annotation dicts, or empty list if unrecognizable.
    """
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        if "annotations" in data and isinstance(data["annotations"], list):
            return data["annotations"]
        if "type" in data:
            return [data]
    return []


def normalize_ocr(s: object) -> str:
    """Normalize common OCR confusable characters for fuzzy text matching.

    Maps i/l/1 → '1' and o/O → '0' (after casefold) so that patterns like
    ``whoami`` match OCR misreads such as ``whoaml`` / ``whoam1`` / ``wh0ami``.
    Shared by assert_shot and other gates — do not inline a private copy.
    """
    if s is None:
        return ""
    if not isinstance(s, str):
        s = str(s)
    if not s:
        return ""
    t = s.lower()
    return t.translate({
        ord("i"): "1", ord("l"): "1", ord("1"): "1",
        ord("o"): "0", ord("0"): "0",
    })


def overlap_area(box_a: Sequence[float], box_b: Sequence[float]) -> float:
    """Calculate overlap area (px^2) between two bboxes. Returns 0 if no overlap."""
    ox = max(0, min(box_a[2], box_b[2]) - max(box_a[0], box_b[0]))
    oy = max(0, min(box_a[3], box_b[3]) - max(box_a[1], box_b[1]))
    return ox * oy


def clamp(val: float, lo: float, hi: float) -> float:
    """Clamp val to [lo, hi] range."""
    return max(lo, min(hi, val))


def hex_to_rgb(hex_color: str) -> tuple[int, ...]:
    """Convert '#RRGGBB' to (R, G, B) tuple."""
    h = hex_color.lstrip("#")
    return tuple(int(h[i:i+2], 16) for i in (0, 2, 4))


@functools.lru_cache(maxsize=64)
def load_font(font_path: str, size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    """Load font with fallback to discovered CJK font, then to built-in.

    Cached so repeated render calls (one per annotation) reuse the FreeType
    object instead of re-parsing the font file each time.
    """
    candidates = [font_path]
    if font_path != DEFAULT_FONT:
        candidates.append(DEFAULT_FONT)
    discovered = discover_cjk_font()
    if discovered and discovered not in candidates:
        candidates.append(discovered)
    for path in candidates:
        if not path:
            continue
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    return ImageFont.load_default()


def get_text_bbox(draw: ImageDraw.ImageDraw, text: str,
                  font: ImageFont.FreeTypeFont | ImageFont.ImageFont) -> tuple[float, ...]:
    """Get text bounding box (x0, y0, x1, y1)."""
    return draw.textbbox((0, 0), text, font=font)


def check_annotation_coverage(annotations: object, rendered: object, probe_lines: object, img_w: object,
                              img_h: object, gap: object = 8) -> dict[str, Any]:
    """Check if annotations cover probe text lines or overlap each other.

    Uses annotation_render_boxes() as single source of truth for annotation regions,
    consistent with verify.py prove_immutable.

    Args:
        annotations: list of annotation dicts (from JSON)
        rendered: list of rendered info dicts (from Annotator)
        probe_lines: probe line data (from probe.py)
        img_w, img_h: image dimensions
        gap: safety gap in pixels (default 8, matches verify.py)

    Returns:
        dict: {"issues": [str], "warnings": [str]}  (always a dict, never None)
    """
    issues = []
    warnings = []

    # 任务 B（P0）：渲染数对账（不依赖 probe，先于早退执行）
    # 口径：declared = rendered 中无 locate_failed 的项（rendered 与 annotations 1:1）；
    # drawn = 其中带实际几何键的项（draw_* 成功绘制必然写入，失败/静默跳过则为空）。
    # 未用 _rendered_geom 裸条目数：zoom 每标注写 3 条、label 条目混入，直接计数会误报。
    rendered_list = rendered or []
    geom_keys = ("bbox", "zoom_bbox", "point", "tail", "tip", "points")
    declared = [ri for ri in rendered_list if not ri.get("locate_failed")]
    drawn = [ri for ri in declared if any(ri.get(k) for k in geom_keys)]
    if annotations and not rendered_list:
        warnings.append("无渲染结果")
    elif len(drawn) < len(declared):
        issues.append(
            f"有 {len(declared) - len(drawn)} 个标注未渲染"
            f"（声明 {len(declared)} / 实际几何 {len(drawn)}）")

    if not probe_lines or not rendered:
        return {"issues": issues, "warnings": warnings}

    # Use annotation_render_boxes as single source of truth
    ann_boxes = annotation_render_boxes(annotations, (img_w, img_h))

    # Build (n, type, box) tuples from rendered info for overlap checking
    render_boxes = []
    for ri in rendered:
        rb = ri.get("bbox") or ri.get("zoom_bbox")
        if rb:
            render_boxes.append((ri.get("n", "?"), ri.get("type", "?"), rb))

    # Check each annotation exclusion box against probe lines
    for i, (bx0, by0, bx1, by1) in enumerate(ann_boxes):
        n = render_boxes[i][0] if i < len(render_boxes) else "?"
        ann_type = render_boxes[i][1] if i < len(render_boxes) else "?"
        for pl in probe_lines:
            lx0, ly0 = pl["x"][0], pl["y"][0]
            lx1, ly1 = pl["x"][1], pl["y"][1]
            x_clear = (bx1 + gap <= lx0) or (bx0 >= lx1 + gap)
            y_clear = (by1 + gap <= ly0) or (by0 >= ly1 + gap)
            if not (x_clear or y_clear):
                line_text = pl.get("text", "")[:30]
                if ann_type == "zoom":
                    issues.append(f"[#{n}] zoom covers probe line {pl['n']}: '{line_text}'")
                elif ann_type in ("mosaic", "blur", "rect", "ellipse"):
                    warnings.append(
                        f"[#{n}] {ann_type} covers probe line {pl['n']}: '{line_text}'")

    # Check annotation-to-annotation overlap (skip zoom pairs)
    for i in range(len(render_boxes)):
        for j in range(i + 1, len(render_boxes)):
            n1, t1, b1 = render_boxes[i]
            n2, t2, b2 = render_boxes[j]
            if t1 == "zoom" and t2 == "zoom":
                continue
            if overlap_area(b1, b2) > 0:
                warnings.append(f"[#{n1}] overlaps [#{n2}]")

    return {"issues": issues, "warnings": warnings}


# ── Re-exports (moved; import from the new modules directly) ──
from vulnshot.core.geometry import (
    AA_MARGIN,
    DEFAULT_LABEL_POS,
    DEFAULT_PADDING,
    _label_exclusion,
    annotation_render_boxes,
    estimate_text_size,
    label_box_for,
    label_position,
    merge_boxes,
    render_boxes_from_rendered,
    resolve_annotation_geometry,
)
from vulnshot.core.imaging import compute_image_hash, content_hash, get_image_size
from vulnshot.core.jsonio import (
    check_json_health,
    dump_json,
    load_json_arg,
    safe_load_json,
)
from vulnshot.core.probecache import (
    _get_probe_cache_dir,
    get_probe_cache_path,
    load_probe_cache,
    save_probe_cache,
)
from vulnshot.core.proc import child_env, run, run_powershell
from vulnshot.core.severity import compute_severity, make_summary, needs_attention

__all__ = [
    "AA_MARGIN",
    "DEFAULT_FONT",
    "DEFAULT_LABEL_POS",
    "DEFAULT_PADDING",
    "annotation_render_boxes",
    "check_annotation_coverage",
    "check_json_health",
    "child_env",
    "clamp",
    "compute_image_hash",
    "compute_severity",
    "content_hash",
    "dump_json",
    "estimate_text_size",
    "get_image_size",
    "get_probe_cache_path",
    "get_text_bbox",
    "hex_to_rgb",
    "iter_annotations",
    "label_box_for",
    "label_position",
    "load_font",
    "load_json_arg",
    "load_probe_cache",
    "make_summary",
    "merge_boxes",
    "needs_attention",
    "normalize_ocr",
    "overlap_area",
    "render_boxes_from_rendered",
    "resolve_annotation_geometry",
    "run",
    "run_powershell",
    "safe_load_json",
    "save_probe_cache",
    "_label_exclusion",
    "_get_probe_cache_dir",
]
