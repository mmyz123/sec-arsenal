"""Geometry unit tests (P1-2 / P1-4 refactors): label metrics, per-type handlers,
exclusion-box math and the geometric ``merge_boxes`` union.

These pin the behaviour that the ``_GEOMETRY_HANDLERS`` split must preserve.
Run: py -3 -m pytest tests/test_geometry.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from vulnshot.core import utils  # noqa: E402
from vulnshot.core.geometry import _GEOMETRY_HANDLERS  # noqa: E402

W, H = 400, 300


# ── estimate_text_size / label_box_for (P1-2 single source of truth) ──

def test_estimate_text_size_empty():
    assert utils.estimate_text_size("", 16) == (0, 0)


def test_estimate_text_size_ascii_narrower_than_cjk():
    ascii_w, _ = utils.estimate_text_size("abcd", 20)
    cjk_w, _ = utils.estimate_text_size("\u4e2d\u6587\u6ce8\u91ca", 20)
    assert ascii_w == 4 * int(20 * 0.6)
    assert cjk_w == 4 * 20
    assert cjk_w > ascii_w


def test_estimate_text_size_height_has_slack():
    _, h = utils.estimate_text_size("x", 16)
    assert h == 20


def test_label_box_for_matches_label_margins():
    # Box is (dx0, dy0, dx1, dy1) relative to the anchor, mirroring _draw_label.
    box = utils.label_box_for({"desc": "ab"}, 10)
    tw, th = utils.estimate_text_size("ab", 10)
    assert box == (-2, -1, tw + 3, th + 2)


def test_label_box_for_falls_back_to_content_then_text():
    by_desc = utils.label_box_for({"desc": "X"}, 10)
    by_content = utils.label_box_for({"content": "X"}, 10)
    by_text = utils.label_box_for({"text": "X"}, 10)
    empty = utils.label_box_for({}, 10)
    assert by_desc == by_content == by_text
    assert empty == utils.label_box_for({"desc": ""}, 10)


def test_label_exclusion_clips_to_image():
    ann = {"desc": "a very long description that overflows", "font_size": 40}
    x0, y0, x1, y1 = utils._label_exclusion(ann, W - 2, H - 2, W, H)
    assert 0 <= x0 <= W and 0 <= y0 <= H
    assert x1 <= W and y1 <= H
    assert x0 < x1 and y0 < y1


# ── dispatch table (P1-4) ──

def test_geometry_handlers_cover_all_draw_types():
    assert set(_GEOMETRY_HANDLERS) == {
        "rect", "ellipse", "highlight", "mosaic", "blur", "crop", "text",
        "badge", "arrow", "line", "pointer", "freeform", "zoom",
    }
    # rect/ellipse deliberately share the same handler.
    assert _GEOMETRY_HANDLERS["rect"] is _GEOMETRY_HANDLERS["ellipse"]


def test_resolve_unknown_type_returns_no_boxes():
    assert utils.resolve_annotation_geometry({"type": "nope"}, (W, H)) == []


def test_resolve_defaults_to_rect_handler():
    with_type = utils.resolve_annotation_geometry({"type": "rect", "bbox": [10, 10, 50, 50]}, (W, H))
    no_type = utils.resolve_annotation_geometry({"bbox": [10, 10, 50, 50]}, (W, H))
    assert with_type == no_type and with_type


def test_resolve_rect_includes_stroke_and_aa_margin():
    ann = {"type": "rect", "bbox": [100, 100, 200, 150], "padding": 6, "stroke": 3}
    boxes = utils.resolve_annotation_geometry(ann, (W, H))
    outer = 6 + (3 + 1) // 2 + utils.AA_MARGIN
    assert boxes[0] == (100 - outer, 100 - outer, 200 + outer, 150 + outer)


def test_resolve_rect_clips_to_image_bounds():
    ann = {"type": "rect", "bbox": [0, 0, W, H], "padding": 10, "stroke": 5}
    x0, y0, x1, y1 = utils.resolve_annotation_geometry(ann, (W, H))[0]
    assert (x0, y0, x1, y1) == (0, 0, W, H)


def test_resolve_rect_without_bbox_is_empty():
    assert utils.resolve_annotation_geometry({"type": "rect"}, (W, H)) == []


def test_resolve_rect_with_desc_adds_label_box():
    ann = {"type": "rect", "bbox": [100, 100, 200, 150], "desc": "Sensitive field"}
    boxes = utils.resolve_annotation_geometry(ann, (W, H))
    assert len(boxes) == 2
    assert boxes[1] != boxes[0]


def test_ellipse_matches_rect_geometry():
    base = {"bbox": [50, 60, 150, 160], "desc": "same"}
    assert (utils.resolve_annotation_geometry({"type": "ellipse", **base}, (W, H))
            == utils.resolve_annotation_geometry({"type": "rect", **base}, (W, H)))


def test_handler_signature_contract():
    handler = _GEOMETRY_HANDLERS["crop"]
    out = handler({"bbox": [20, 20, 80, 80]}, W, H, None)
    assert isinstance(out, list) and all(len(b) == 4 for b in out)


# ── merge_boxes (geometric union used by verify.prove_immutable) ──

def test_merge_boxes_empty():
    assert utils.merge_boxes([]) == []


def test_merge_boxes_disjoint_kept_separate():
    out = utils.merge_boxes([(0, 0, 10, 10), (50, 50, 60, 60)])
    assert len(out) == 2
    assert (0.0, 0.0, 10.0, 10.0) in out


def test_merge_boxes_overlapping_unioned():
    out = utils.merge_boxes([(0, 0, 10, 10), (5, 5, 20, 20)])
    assert out == [(0.0, 0.0, 20.0, 20.0)]


def test_merge_boxes_touching_unioned():
    out = utils.merge_boxes([(0, 0, 10, 10), (10, 0, 20, 10)])
    assert out == [(0.0, 0.0, 20.0, 10.0)]


def test_merge_boxes_transitive():
    # A overlaps B, B overlaps C, A does not touch C: all three must collapse.
    out = utils.merge_boxes([(0, 0, 10, 10), (8, 3, 18, 13), (16, 6, 30, 20)])
    assert out == [(0.0, 0.0, 30.0, 20.0)]


def test_merge_boxes_contained_absorbed():
    out = utils.merge_boxes([(0, 0, 100, 100), (10, 10, 20, 20)])
    assert out == [(0.0, 0.0, 100.0, 100.0)]


def test_merge_boxes_returns_tuples():
    out = utils.merge_boxes([[0, 0, 1, 1]])
    assert out == [(0.0, 0.0, 1.0, 1.0)]
    assert all(isinstance(b, tuple) for b in out)


def test_annotation_render_boxes_concatenates_handlers():
    anns = [
        {"type": "rect", "bbox": [10, 10, 50, 50]},
        {"type": "highlight", "bbox": [100, 100, 150, 150]},
    ]
    boxes = utils.annotation_render_boxes(anns, (W, H))
    assert len(boxes) == 2
    assert len(utils.annotation_render_boxes([], (W, H))) == 0
