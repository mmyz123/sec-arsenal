"""Annotation geometry: exclusion boxes for every annotation type."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

AA_MARGIN = 3  # anti-aliasing fringe pixels
DEFAULT_LABEL_POS = "auto"
DEFAULT_PADDING = 6
def label_position(bbox: Sequence[float], img_w: int, img_h: int,
                   label_pos: str, padding: int = DEFAULT_PADDING) -> tuple[float, float]:
    """Compute label text position relative to annotation bbox.

    Single source of truth — annotate.py imports this instead of defining its own.
    """
    x0, y0, x1, y1 = bbox
    label_h = 20  # estimated label height

    if label_pos == "top":
        return (x0, y0 - label_h - padding)
    elif label_pos == "bottom":
        return (x0, y1 + padding)
    elif label_pos == "left":
        return (x0 - 100 - padding, y0)
    elif label_pos == "right":
        return (x1 + padding, y0)
    else:  # auto
        if y0 - label_h - padding > 0:
            return (x0, y0 - label_h - padding)
        elif y1 + label_h + padding < img_h:
            return (x0, y1 + padding)
        elif x1 + 100 + padding < img_w:
            return (x1 + padding, y0)
        else:
            return (max(0, x0 - 100), max(0, y0 - label_h))
def estimate_text_size(text: str, font_size: int) -> tuple[int, int]:
    """Return (width, height) estimate for ``text`` at ``font_size``.

    Used as a conservative fallback when a ``PIL.ImageDraw`` context is not
    available. CJK glyphs are counted full-width; ASCII narrower. Add small
    padding so the exclusion box is never smaller than the true rendered text.
    """
    if not text:
        return (0, 0)
    w = sum(font_size if ord(c) > 127 else int(font_size * 0.6) for c in text)
    h = font_size + 4
    return (w, h)
def label_box_for(ann: dict[str, Any], font_size: int) -> tuple[int, int, int, int]:
    """Conservative label exclusion box (x0, y0, x1, y1) around a label anchor.

    Mirrors the padding/AA margins used by ``annotator._draw_label`` so that
    ``resolve_annotation_geometry`` exclusion zones match the real render.
    """
    content = ann.get("desc") or ann.get("content") or ann.get("text") or ""
    tw, th = estimate_text_size(content, font_size)
    return (-2, -1, tw + 3, th + 2)
def _label_exclusion(ann: dict[str, Any], lx: float, ly: float,
                     w: int, h: int) -> tuple[float, ...]:
    """Conservative exclusion box around a label anchored at (lx, ly).

    Uses ``estimate_text_size`` so all label-box math lives in one place
    (previously duplicated 3× in ``resolve_annotation_geometry``). Padding and
    AA margins mirror ``annotator._draw_label`` so the box covers the real text.
    """
    font_size = ann.get("font_size", 16)
    tw, th = estimate_text_size(ann.get("desc", ""), font_size)
    return (max(0, lx - 2 - AA_MARGIN), max(0, ly - 1 - AA_MARGIN),
            min(w, lx + tw + 3 + AA_MARGIN), min(h, ly + th + 2 + AA_MARGIN))
def _geom_rect(ann: dict[str, Any], w: int, h: int,
               probe_lines: list[dict[str, Any]] | None) -> list[tuple[Any, ...]]:
    boxes = []
    pad = ann.get("padding", 6)
    stroke = ann.get("stroke", 3)
    stroke_half = (stroke + 1) // 2
    outer = pad + stroke_half + AA_MARGIN
    bbox = ann.get("bbox")
    if bbox and isinstance(bbox, list) and len(bbox) == 4:
        x0, y0, x1, y1 = bbox
        boxes.append((max(0, x0 - outer), max(0, y0 - outer),
                      min(w, x1 + outer), min(h, y1 + outer)))
        # Label box (if desc present)
        desc = ann.get("desc", "")
        if desc:
            lx, ly = label_position([x0, y0, x1, y1], w, h,
                                    ann.get("label_pos", DEFAULT_LABEL_POS))
            boxes.append(_label_exclusion(ann, lx, ly, w, h))
    return boxes
def _geom_bbox(ann: dict[str, Any], w: int, h: int,
               probe_lines: list[dict[str, Any]] | None) -> list[tuple[Any, ...]]:
    """Shared handler for bbox-only types (highlight/mosaic/blur)."""
    bbox = ann.get("bbox")
    if bbox and isinstance(bbox, list) and len(bbox) == 4:
        x0, y0, x1, y1 = bbox
        return [(max(0, x0 - AA_MARGIN), max(0, y0 - AA_MARGIN),
                 min(w, x1 + AA_MARGIN), min(h, y1 + AA_MARGIN))]
    return []
def _geom_crop(ann: dict[str, Any], w: int, h: int,
               probe_lines: list[dict[str, Any]] | None) -> list[tuple[Any, ...]]:
    rect = ann.get("rect")
    if rect and isinstance(rect, list) and len(rect) == 4:
        x0, y0, x1, y1 = rect
        return [(max(0, x0 - AA_MARGIN), max(0, y0 - AA_MARGIN),
                 min(w, x1 + AA_MARGIN), min(h, y1 + AA_MARGIN))]
    return []
def _geom_text(ann: dict[str, Any], w: int, h: int,
               probe_lines: list[dict[str, Any]] | None) -> list[tuple[Any, ...]]:
    point = ann.get("point")
    if point and isinstance(point, list) and len(point) == 2:
        content = ann.get("content") or ann.get("desc") or ann.get("text") or ""
        font_size = ann.get("font_size", 22)
        tw, th = estimate_text_size(content, font_size)
        px, py = point
        return [(max(0, px - 3 - AA_MARGIN), max(0, py - 3 - AA_MARGIN),
                 min(w, px + tw + 6 + AA_MARGIN), min(h, py + th + 6 + AA_MARGIN))]
    return []
def _geom_badge(ann: dict[str, Any], w: int, h: int,
                probe_lines: list[dict[str, Any]] | None) -> list[tuple[Any, ...]]:
    point = ann.get("point")
    if point and isinstance(point, list) and len(point) == 2:
        badge_size = ann.get("size", 28)
        r = badge_size // 2 + AA_MARGIN
        px, py = point
        return [(max(0, px - r), max(0, py - r),
                 min(w, px + r), min(h, py + r))]
    return []
def _geom_arrow(ann: dict[str, Any], w: int, h: int,
                probe_lines: list[dict[str, Any]] | None) -> list[tuple[Any, ...]]:
    boxes = []
    stroke = ann.get("stroke", 3)
    stroke_half = (stroke + 1) // 2
    outer = ann.get("padding", 6) + stroke_half + AA_MARGIN
    # Support both point/end and tail/tip key conventions
    p0 = ann.get("tail") or ann.get("point")
    p1 = ann.get("tip") or ann.get("end")
    if p0 and p1:
        x0, y0 = p0
        x1, y1 = p1
        lo, hi = min(x0, x1), max(x0, x1)
        bo, to = min(y0, y1), max(y0, y1)
        boxes.append((max(0, lo - outer), max(0, bo - outer),
                      min(w, hi + outer), min(h, to + outer)))
        # Label box (if desc present) — positioned above tail
        desc = ann.get("desc", "")
        if desc:
            lx, ly = x0, y0 - 25  # same offset as draw_arrow
            boxes.append(_label_exclusion(ann, lx, ly, w, h))
    return boxes
def _geom_line(ann: dict[str, Any], w: int, h: int,
               probe_lines: list[dict[str, Any]] | None) -> list[tuple[Any, ...]]:
    stroke = ann.get("stroke", 3)
    stroke_half = (stroke + 1) // 2
    outer = stroke_half + AA_MARGIN  # line has no padding
    y = ann.get("y")
    x0 = ann.get("x0", 0)
    x1 = ann.get("x1", w)

    line_num = ann.get("line")
    if y is None and line_num is not None and probe_lines:
        for ln in probe_lines:
            if ln.get("n") == line_num:
                y = (ln["y"][0] + ln["y"][1]) // 2
                x0 = ln["x"][0]
                x1 = ln["x"][1]
                break

    if y is None and "bbox" in ann:
        b = ann["bbox"]
        if len(b) == 4:
            y = (b[1] + b[3]) // 2
            x0, x1 = b[0], b[2]

    if y is None and "point" in ann:
        y = ann["point"][1]
        x0 = ann["point"][0]

    if y is not None:
        return [(max(0, x0 - outer), max(0, y - outer),
                 min(w, x1 + outer), min(h, y + outer))]
    return []
def _geom_pointer(ann: dict[str, Any], w: int, h: int,
                  probe_lines: list[dict[str, Any]] | None) -> list[tuple[Any, ...]]:
    point = ann.get("point")
    if point and isinstance(point, list) and len(point) == 2:
        px, py = point
        # pointer polygon: [(px,py),(px,py+20),(px+6,py+16),(px+12,py+24)]
        return [(max(0, px - AA_MARGIN), max(0, py - AA_MARGIN),
                 min(w, px + 12 + AA_MARGIN), min(h, py + 24 + AA_MARGIN))]
    return []
def _geom_freeform(ann: dict[str, Any], w: int, h: int,
                   probe_lines: list[dict[str, Any]] | None) -> list[tuple[Any, ...]]:
    stroke = ann.get("stroke", 3)
    stroke_half = (stroke + 1) // 2
    points = ann.get("points", [])
    if isinstance(points, list) and len(points) >= 3:
        xs = [p[0] for p in points if isinstance(p, (list, tuple)) and len(p) >= 2]
        ys = [p[1] for p in points if isinstance(p, (list, tuple)) and len(p) >= 2]
        if xs and ys:
            lo, hi = min(xs), max(xs)
            bo, to = min(ys), max(ys)
            return [(max(0, lo - stroke_half - AA_MARGIN), max(0, bo - stroke_half - AA_MARGIN),
                     min(w, hi + stroke_half + AA_MARGIN), min(h, to + stroke_half + AA_MARGIN))]
    return []
def _geom_zoom(ann: dict[str, Any], w: int, h: int,
               probe_lines: list[dict[str, Any]] | None) -> list[tuple[Any, ...]]:
    boxes = []
    stroke = ann.get("stroke", 3)
    stroke_half = (stroke + 1) // 2
    outer = ann.get("padding", 6) + stroke_half + AA_MARGIN
    bbox = ann.get("bbox")
    zoom_bbox = ann.get("zoom_bbox")
    if bbox and isinstance(bbox, list) and len(bbox) == 4:
        x0, y0, x1, y1 = bbox
        boxes.append((max(0, x0 - outer), max(0, y0 - outer),
                      min(w, x1 + outer), min(h, y1 + outer)))
    if zoom_bbox and isinstance(zoom_bbox, list) and len(zoom_bbox) == 4:
        # Actual rendered size = source_size × scale (zoom_bbox only specifies position)
        zx0, zy0 = zoom_bbox[0], zoom_bbox[1]
        if bbox and isinstance(bbox, list) and len(bbox) == 4:
            src_w = bbox[2] - bbox[0]
            src_h = bbox[3] - bbox[1]
            scale = ann.get("scale", 2)
            zw = int(src_w * scale)
            zh = int(src_h * scale)
        else:
            zw = zoom_bbox[2] - zoom_bbox[0]
            zh = zoom_bbox[3] - zoom_bbox[1]
        zx1, zy1 = zx0 + zw, zy0 + zh
        # Include 1px border
        boxes.append((max(0, zx0 - 1 - AA_MARGIN), max(0, zy0 - 1 - AA_MARGIN),
                      min(w, zx1 + 1 + AA_MARGIN), min(h, zy1 + 1 + AA_MARGIN)))
    if bbox and zoom_bbox:
        src_cx = (bbox[0] + bbox[2]) // 2
        src_cy = (bbox[1] + bbox[3]) // 2
        dst_cx = (zoom_bbox[0] + zoom_bbox[2]) // 2
        dst_cy = (zoom_bbox[1] + zoom_bbox[3]) // 2
        lo, hi = min(src_cx, dst_cx), max(src_cx, dst_cx)
        bo, to = min(src_cy, dst_cy), max(src_cy, dst_cy)
        boxes.append((max(0, lo - outer), max(0, bo - outer),
                      min(w, hi + outer), min(h, to + outer)))
    return boxes
_GEOMETRY_HANDLERS = {
    "rect": _geom_rect,
    "ellipse": _geom_rect,
    "highlight": _geom_bbox,
    "mosaic": _geom_bbox,
    "blur": _geom_bbox,
    "crop": _geom_crop,
    "text": _geom_text,
    "badge": _geom_badge,
    "arrow": _geom_arrow,
    "line": _geom_line,
    "pointer": _geom_pointer,
    "freeform": _geom_freeform,
    "zoom": _geom_zoom,
}
def resolve_annotation_geometry(ann: dict[str, Any], img_size: tuple[int, int],
                                probe_lines: list[dict[str, Any]] | None = None) -> list[tuple[Any, ...]]:
    """Single source of truth for annotation geometry.

    Returns the list of exclusion boxes for the annotation, accounting for
    rendering margins (stroke, padding, AA fringe).  Dispatches to a small
    per-type handler (see ``_GEOMETRY_HANDLERS``) instead of one long if/elif.

    Parameters
    ----------
    ann : dict
        A single annotation dict (must include "type").
    img_size : tuple[int, int]
        (width, height) of the source image.
    probe_lines : list[dict] | None
        Probe lines for text/line lookup (optional).
    """
    w, h = img_size
    handler = _GEOMETRY_HANDLERS.get(ann.get("type", "rect"))
    if handler is None:
        return []
    return handler(ann, w, h, probe_lines)
def annotation_render_boxes(annotations: list[dict[str, Any]],
                            img_size: tuple[int, int]) -> list[tuple[Any, ...]]:
    """Compute exclusion boxes for all annotations — the pixel regions where
    rendering is allowed to change source pixels.

    Returns list of (x0, y0, x1, y1) boxes clipped to image bounds.
    Used by verify.py prove_immutable and (future) annotate.py self-check.
    """
    all_boxes = []
    for a in annotations:
        all_boxes.extend(resolve_annotation_geometry(a, img_size))
    return all_boxes
def merge_boxes(boxes: list[Sequence[float]]) -> list[tuple[float, ...]]:
    """Merge overlapping/adjacent bounding boxes into a minimal covering set.

    Given a list of (x0, y0, x1, y1) tuples, returns a list of merged boxes
    where any two boxes that overlap or touch are combined into their union.
    Used by prove_immutable to take the conservative union of rendered_geom
    and annotation_render_boxes exclusion zones.
    """
    if not boxes:
        return []
    # Convert to mutable list of lists
    rects = [[b[0], b[1], b[2], b[3]] for b in boxes]
    merged = True
    while merged:
        merged = False
        new_rects = []
        used = [False] * len(rects)
        for i in range(len(rects)):
            if used[i]:
                continue
            r = list(rects[i])
            for j in range(i + 1, len(rects)):
                if used[j]:
                    continue
                s = rects[j]
                # Check overlap (inclusive of touching)
                if not (r[0] > s[2] or s[0] > r[2] or r[1] > s[3] or s[1] > r[3]):
                    # Merge
                    r[0] = min(r[0], s[0])
                    r[1] = min(r[1], s[1])
                    r[2] = max(r[2], s[2])
                    r[3] = max(r[3], s[3])
                    used[j] = True
                    merged = True
            new_rects.append(r)
        rects = new_rects
    return [tuple(r) for r in rects]
def render_boxes_from_rendered(rendered_geom: list[Any],
                               img_size: tuple[int, int]) -> list[tuple[Any, ...]]:
    """Compute exclusion boxes from actual rendered geometry (P0-1, P0-2 round 8).

    Each draw_* records the actual rendered bbox (post pad/stroke).
    This function adds only AA_MARGIN (and stroke fringe where applicable).

    rendered_geom: list of tuples from Annotator._rendered_geom:
        ("rect", [x0,y0,x1,y1])      — post-pad bbox (rect/ellipse/highlight/mosaic/blur/crop)
        ("circle", cx, cy, r)          — badge circle (filled, no stroke)
        ("seg", x0,y0,x1,y1,width)    — arrow bbox (includes arrowhead extent)
        ("hband", x0, y, x1, width)   — horizontal line band
        ("poly", [(x,y),...])          — pointer polygon bbox
        ("polyline", [(x,y),...], width) — freeform polygon bbox
        ("textbox", [x0,y0,x1,y1])    — real textbbox from PIL (bg=none)
    """
    w, h = img_size
    boxes = []

    for geom in rendered_geom:
        kind = geom[0]

        if kind == "rect":
            # Post-pad bbox — add stroke fringe + AA_MARGIN
            x0, y0, x1, y1 = geom[1]
            stroke = geom[2] if len(geom) > 2 else 3
            stroke_half = (stroke + 1) // 2
            boxes.append((max(0, x0 - stroke_half - AA_MARGIN), max(0, y0 - stroke_half - AA_MARGIN),
                          min(w, x1 + stroke_half + AA_MARGIN), min(h, y1 + stroke_half + AA_MARGIN)))

        elif kind == "circle":
            # Badge: filled circle at [cx-r, cy-r, cx+r, cy+r] — add only AA_MARGIN
            _, cx, cy, r = geom
            boxes.append((max(0, cx - r - AA_MARGIN), max(0, cy - r - AA_MARGIN),
                          min(w, cx + r + AA_MARGIN), min(h, cy + r + AA_MARGIN)))

        elif kind == "seg":
            # Arrow: bounding box with stroke fringe
            _, x0, y0, x1, y1, sw = geom
            seg_stroke_half = (sw + 1) // 2
            lo, hi = min(x0, x1), max(x0, x1)
            bo, to = min(y0, y1), max(y0, y1)
            boxes.append((max(0, lo - seg_stroke_half - AA_MARGIN),
                          max(0, bo - seg_stroke_half - AA_MARGIN),
                          min(w, hi + seg_stroke_half + AA_MARGIN),
                          min(h, to + seg_stroke_half + AA_MARGIN)))

        elif kind == "hband":
            # Horizontal line: band with stroke fringe
            _, x0, y, x1, hw = geom
            band_stroke_half = (hw + 1) // 2
            boxes.append((max(0, x0 - band_stroke_half - AA_MARGIN),
                          max(0, y - band_stroke_half - AA_MARGIN),
                          min(w, x1 + band_stroke_half + AA_MARGIN),
                          min(h, y + band_stroke_half + AA_MARGIN)))

        elif kind == "textbox":
            # Real textbbox from PIL — add only AA_MARGIN
            tx0, ty0, tx1, ty1 = geom[1]
            boxes.append((max(0, tx0 - AA_MARGIN), max(0, ty0 - AA_MARGIN),
                          min(w, tx1 + AA_MARGIN), min(h, ty1 + AA_MARGIN)))

        elif kind == "poly":
            # Pointer polygon bbox — add stroke_half + AA_MARGIN
            pts = geom[1]
            xs = [p[0] for p in pts if isinstance(p, (list, tuple)) and len(p) >= 2]
            ys = [p[1] for p in pts if isinstance(p, (list, tuple)) and len(p) >= 2]
            if xs and ys:
                lo, hi = min(xs), max(xs)
                bo, to = min(ys), max(ys)
                boxes.append((max(0, lo - AA_MARGIN), max(0, bo - AA_MARGIN),
                              min(w, hi + AA_MARGIN), min(h, to + AA_MARGIN)))

        elif kind == "polyline":
            # Freeform: polygon bbox with stroke fringe
            _, pts, pw = geom
            pl_stroke_half = (pw + 1) // 2
            xs = [p[0] for p in pts if isinstance(p, (list, tuple)) and len(p) >= 2]
            ys = [p[1] for p in pts if isinstance(p, (list, tuple)) and len(p) >= 2]
            if xs and ys:
                lo, hi = min(xs), max(xs)
                bo, to = min(ys), max(ys)
                boxes.append((max(0, lo - pl_stroke_half - AA_MARGIN),
                              max(0, bo - pl_stroke_half - AA_MARGIN),
                              min(w, hi + pl_stroke_half + AA_MARGIN),
                              min(h, to + pl_stroke_half + AA_MARGIN)))

        elif kind == "crop":
            x0, y0, x1, y1 = geom[1]
            boxes.append((max(0, x0 - AA_MARGIN), max(0, y0 - AA_MARGIN),
                          min(w, x1 + AA_MARGIN), min(h, y1 + AA_MARGIN)))

        elif kind == "label":
            # Label background box — add only AA_MARGIN
            lx0, ly0, lx1, ly1 = geom[1]
            boxes.append((max(0, lx0 - AA_MARGIN), max(0, ly0 - AA_MARGIN),
                          min(w, lx1 + AA_MARGIN), min(h, ly1 + AA_MARGIN)))

    return boxes
