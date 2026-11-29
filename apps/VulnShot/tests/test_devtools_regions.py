"""DevTools 子区域标注（P0/P1）验收测试。

覆盖：
- 三种 debug 包法解析出同一 rect
- bbox 与 debug 数值逐字一致（误差 < 1px）
- rect 为 null → REGION_NOT_AVAILABLE 且 rc != 0
- annotations_json="" 占位老契约回归
- --devtools-region 与 --devtools-panel 共存
- probe 子区域 OCR / 空区域不误报
"""
import json
import os

import pytest

from vulnshot.core import devtools_rects as dr
from vulnshot.core.inproc import run_module

RECTS = {"requestRect": [100, 200, 300, 400],
         "detailRect": [420, 200, 500, 600],
         "previewRect": [430, 260, 480, 300]}
DEBUG = dict(RECTS)


@pytest.fixture
def shot(tmp_path):
    from PIL import Image, ImageDraw
    p = tmp_path / "shot.png"
    img = Image.new("RGB", (1000, 900), (255, 255, 255))
    d = ImageDraw.Draw(img)
    d.rectangle([430, 260, 910, 560], outline=(0, 0, 0), width=2)
    for i in range(6):
        d.text((440, 270 + i * 20), f"response line {i}", fill=(0, 0, 0))
    img.save(p)
    return str(p)


def _wrappers():
    """三种包法：RPC 完整响应 / result 本体 / 裸 debug。"""
    return [
        {"ok": True, "result": {"image": "data:...", "debug": dict(DEBUG)}},
        {"debug": dict(DEBUG)},
        dict(DEBUG),
    ]


# ── 解析层 ──
@pytest.mark.parametrize("payload", _wrappers())
def test_three_wrappers_same_rect(payload):
    table = dr.extract_debug_rects(payload)
    assert table["preview"] == RECTS["previewRect"]
    assert table["request"] == RECTS["requestRect"]
    assert table["detail"] == RECTS["detailRect"]


def test_bbox_matches_debug_exactly():
    resolved = dr.resolve_regions(["preview", "request"], None,
                                  json.dumps(DEBUG))
    got = {r["region"]: r for r in resolved}
    x, y, w, h = RECTS["previewRect"]
    assert got["preview"]["bbox"] == [x, y, x + w, y + h]
    assert got["preview"]["rect"] == RECTS["previewRect"]
    rx, ry, rw, rh = RECTS["requestRect"]
    assert got["request"]["bbox"] == [rx, ry, rx + rw, ry + rh]


def test_region_spec_comma_combo_and_order():
    assert dr.parse_region_spec("preview,request") == ["preview", "request"]
    assert dr.parse_region_spec("preview, preview") == ["preview"]
    with pytest.raises(ValueError):
        dr.parse_region_spec("responses")


def test_missing_rect_raises():
    null_debug = {"requestRect": None, "detailRect": None, "previewRect": None}
    with pytest.raises(dr.RegionNotAvailableError) as ei:
        dr.resolve_regions(["preview"], None, json.dumps(null_debug))
    assert ei.value.missing == ["preview"]
    payload = dr.error_payload(ei.value)
    assert payload["error"] == "REGION_NOT_AVAILABLE"
    assert payload["missing_fields"] == ["previewRect"]


def test_partial_missing_rect_raises():
    d2 = dict(DEBUG, previewRect=None)
    with pytest.raises(dr.RegionNotAvailableError):
        dr.resolve_regions(["preview", "request"], None, json.dumps(d2))


def test_rejects_degenerate_rect():
    with pytest.raises(ValueError):
        dr.resolve_regions(["preview"], None,
                           json.dumps({"previewRect": [10, 10, 0, 50]}))


def test_rejects_bad_shape():
    with pytest.raises(ValueError):
        dr.resolve_regions(["preview"], None,
                           json.dumps({"previewRect": [1, 2, 3]}))


def test_rects_json_region_keyed_form():
    table = dr.load_rects_source(None, json.dumps({"preview": [1, 2, 3, 4]}))
    assert table["preview"] == [1, 2, 3, 4]


def test_rects_json_list_form():
    table = dr.load_rects_source(
        None, json.dumps([RECTS["requestRect"], RECTS["detailRect"],
                          RECTS["previewRect"]]))
    assert table["preview"] == RECTS["previewRect"]


def test_sources_are_exclusive():
    with pytest.raises(ValueError):
        dr.load_rects_source(json.dumps(DEBUG), json.dumps(DEBUG))


def test_build_annotations_shape():
    resolved = dr.resolve_regions(["preview"], None, json.dumps(DEBUG))
    ann = dr.build_annotations(resolved)[0]
    assert ann["type"] == "rect"
    assert ann["locate"] == "coord"
    assert ann["region"] is True
    assert "Preview" in ann["desc"]


# ── P0 CLI ──
def test_annotate_region_renders_box(shot, tmp_path):
    out = tmp_path / "out.png"
    dbg = tmp_path / "debug.json"
    dbg.write_text(json.dumps({"ok": True, "result": {"debug": DEBUG}}),
                   encoding="utf-8")
    rc, so, se = run_module("annotate", [
        shot, "", str(out),
        "--devtools-region", "preview", "--from-debug", str(dbg)])
    assert rc == 0, se
    assert os.path.isfile(out)
    summary = json.loads(so.strip().splitlines()[-1])
    assert summary["devtools_regions"][0]["bbox"] == [430, 260, 910, 560]
    manifest = json.loads(
        (tmp_path / "out.annotations.json").read_text(encoding="utf-8"))
    descs = [a.get("desc", "") for a in manifest["annotations"]]
    assert any("Preview" in d for d in descs)


def test_annotate_region_from_inline_json(shot, tmp_path):
    out = tmp_path / "out2.png"
    rc, so, se = run_module("annotate", [
        shot, "", str(out), "--devtools-region", "preview,request",
        "--rects-json", json.dumps(DEBUG)])
    assert rc == 0, se
    summary = json.loads(so.strip().splitlines()[-1])
    assert len(summary["devtools_regions"]) == 2


def test_annotate_region_null_exits_nonzero(shot, tmp_path):
    out = tmp_path / "never.png"
    rc, so, se = run_module("annotate", [
        shot, "", str(out), "--devtools-region", "preview",
        "--rects-json", json.dumps({"previewRect": None})])
    assert rc != 0
    assert "REGION_NOT_AVAILABLE" in se
    assert not os.path.isfile(out)


def test_annotate_region_coexists_with_panel(shot, tmp_path):
    out = tmp_path / "both.png"
    rc, so, se = run_module("annotate", [
        shot, "", str(out), "--devtools-panel", "0.45",
        "--devtools-region", "preview", "--rects-json", json.dumps(DEBUG)])
    assert rc == 0, se
    manifest = json.loads(
        (tmp_path / "both.annotations.json").read_text(encoding="utf-8"))
    descs = " ".join(a.get("desc", "") for a in manifest["annotations"])
    assert "DevTools 面板" in descs and "Preview" in descs


def test_annotate_region_bad_arg_exits_2(shot, tmp_path):
    rc, so, se = run_module("annotate", [
        shot, "", str(tmp_path / "x.png"), "--devtools-region", "preview"])
    assert rc != 0
    assert "DEVTOOLS_REGION_ARG_INVALID" in se


def test_annotate_region_requires_out(shot, tmp_path):
    rc, so, se = run_module("annotate", [
        shot, "", "--devtools-region", "preview",
        "--rects-json", json.dumps(DEBUG)])
    assert rc == 2  # argparse error


# ── P1 probe ──
def test_probe_region_filters_lines(shot, tmp_path):
    rc, so, se = run_module("probe", [
        shot, "--no-cache", "--threshold", "60",
        "--devtools-region", "preview", "--rects-json", json.dumps(DEBUG)])
    assert rc == 0, se
    data = json.loads(so)
    assert data["devtools_regions"][0]["bbox"] == [430, 260, 910, 560]
    for line in data["lines"]:
        assert line["y"][0] < 560 and line["y"][1] > 260


def test_probe_region_null_exits_nonzero(shot):
    rc, so, se = run_module("probe", [
        shot, "--no-cache", "--devtools-region", "detail",
        "--rects-json", json.dumps({"detailRect": None})])
    assert rc != 0
    assert "REGION_NOT_AVAILABLE" in se


def test_probe_region_reuses_same_parser(shot):
    """P1 验收 3：--from-debug 复用 P0 的三档解析。"""
    from vulnshot.core.inproc import run_module as rm
    rc, so, se = rm("probe", [
        shot, "--no-cache", "--devtools-region", "preview",
        "--from-debug", json.dumps({"result": {"debug": DEBUG}})])
    assert rc == 0, se
    assert json.loads(so)["devtools_regions"][0]["rect"] == RECTS["previewRect"]


@pytest.mark.skipif(os.environ.get("VULNSHOT_TEST_OCR") != "1",
                    reason="需 OCR 引擎（VULNSHOT_TEST_OCR=1）")
def test_probe_region_ocr_extracts_content(shot):
    rc, so, se = run_module("probe", [
        shot, "--no-cache", "--ocr", "--devtools-region", "preview",
        "--rects-json", json.dumps(DEBUG)])
    assert rc == 0, se
    data = json.loads(so)
    assert data["devtools_region_ocr_status"] == "ok"
    assert "response" in data["devtools_region_text"].lower()


@pytest.mark.skipif(os.environ.get("VULNSHOT_TEST_OCR") != "1",
                    reason="需 OCR 引擎（VULNSHOT_TEST_OCR=1）")
def test_probe_region_ocr_empty_not_success(shot):
    empty = {"previewRect": [0, 0, 20, 20]}  # 空白角落
    rc, so, se = run_module("probe", [
        shot, "--no-cache", "--ocr", "--devtools-region", "preview",
        "--rects-json", json.dumps(empty)])
    assert rc == 0, se
    data = json.loads(so)
    assert data["devtools_region_ocr_status"] == "empty"
    assert data["devtools_region_has_content"] is False