#!/usr/bin/env python3
"""verify.py - Annotation verification script.

Usage: python verify.py <img_out> <annotations_json> [--verbose]

Validates each bbox is within image, labels don't overflow, target text exists.
Returns {"ok":bool,"issues":[...]}.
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

from PIL import Image

from vulnshot.core.utils import (
    annotation_render_boxes,
    child_env,
    compute_image_hash,
    compute_severity,
    dump_json,
    iter_annotations,
    merge_boxes,
    needs_attention,
    render_boxes_from_rendered,
    run,
    safe_load_json,
)
from vulnshot.infra.log import get_logger as _get_logger
from vulnshot.infra.paths import ROOT as _PROJECT_ROOT
from vulnshot.verify_checks import (
    _check_arrow_tail,
    _check_contrast,
    _check_empty_image,
    _check_label_overflow,
    _check_overlaps,
    _check_pii_residual,
    _check_probe_coverage,
    _check_readability,
    _check_zoom_overlap,
    _collect_mosaic_boxes,
    _collect_pii_patterns,
    _resolve_probe_lines,
    _verify_annotations,
)

_log = _get_logger(__name__)

_child_env = child_env


def verify_image(img_path, annotations, verbose=False, rendered_data=None,
                 probe_lines=None, probe_origin="none"):
    """Verify annotation compliance.

    Args:
        img_path: annotated image path
        annotations: annotation parameter list
        verbose: output detailed info
        rendered_data: render info dict {n: {bbox/zoom_bbox/...}}
        probe_lines: probe line data list
        probe_origin: "arg" (--probe explicit), "source" (--source, probed from
                      source screenshot), "cache" (same-name .probe.json),
                      "self" (fetched from output image), "none" (no data)

    Returns:
        dict: {"ok": bool, "issues": [str], "warnings": [str], "stats": dict,
               "probe_origin": str, "coverage_skipped": bool}
    """
    issues = []
    warnings = []
    stats = {"total": len(annotations), "valid": 0, "invalid": 0, "warned": 0}

    if not os.path.isfile(img_path):
        return {"ok": False, "issues": [f"图像文件不存在: {img_path}"], "warnings": [], "stats": stats}

    img = Image.open(img_path)
    img_w, img_h = img.size

    _verify_annotations(annotations, img_w, img_h, issues, warnings, stats)
    _check_empty_image(img, issues)
    _check_overlaps(annotations, rendered_data, issues, stats)
    pii_patterns = _collect_pii_patterns()
    mosaic_boxes = _collect_mosaic_boxes(annotations)
    _check_label_overflow(annotations, rendered_data, mosaic_boxes, img_w, img_h, warnings, stats)
    probe_lines, probe_origin, probe_self_fetch_failed, probe_self_fetch_reason = _resolve_probe_lines(
        img_path, probe_lines, probe_origin)
    # probe 数据不可用时输出 warning（避免假阴性绿灯）
    if probe_lines is None:
        probe_lines = []
    if probe_self_fetch_failed and annotations:
        warnings.append("probe 数据不可用，遮挡检测已跳过")
        stats["warned"] += 1
    _check_pii_residual(probe_lines, mosaic_boxes, pii_patterns, warnings, stats)
    _check_probe_coverage(annotations, probe_lines, probe_origin, rendered_data, pii_patterns,
                          issues, warnings, stats)
    _check_zoom_overlap(annotations, rendered_data, issues, stats)
    _check_arrow_tail(annotations, rendered_data, warnings, stats)
    _check_contrast(img, annotations, warnings, stats)
    _check_readability(img, annotations, warnings, stats)

    # R24 改动2: 仅 arg(--probe)/source(--source) 源图 probe 能执行遮挡检查
    coverage_skipped = probe_origin not in ("arg", "source")

    return {
        "ok": len(issues) == 0,
        "issues": issues,
        "warnings": warnings,
        "stats": stats,
        "probe_origin": probe_origin,
        "coverage_skipped": coverage_skipped,
    }


# ── F2: Immutable proof ──

def prove_immutable(source_path, annotated_path, annotations, diff_threshold=30):
    """Compare source vs annotated. Pixels outside annotation regions must be identical.

    Uses full-pixel scan (not sampling) for authoritative results.
    Returns {"ok": bool, "unexplained_count": int, "scan_mode": "full", ...}.
    """
    from PIL import Image, ImageChops

    src = Image.open(source_path).convert("RGB")
    ann = Image.open(annotated_path).convert("RGB")

    src_crop, ann_crop, band_height, pi_err = _pi_size_mode(src, ann, annotations)
    if pi_err:
        return pi_err

    # Fast path: if images are pixel-identical, no exclusion check needed
    diff_img = ImageChops.difference(src_crop, ann_crop)
    bbox = diff_img.getbbox()
    result_base = {
        "scan_mode": "full",
        "total_pixels": src_crop.size[0] * src_crop.size[1],
        "excluded_by_annotation": 0,
        "unexplained_count": 0,
    }
    if band_height > 0:
        result_base["band_height"] = band_height
        result_base["size_mismatch_handled"] = True

    if bbox is None:
        result_base.update({"ok": True, "diff_pixel_count": 0, "diff_ratio": 0.0,
                            "unexplained_clusters": [], "verdict": "clean"})
        return result_base

    # P0-1: prefer rendered_geom from manifest (actual draw geometry)
    rendered_geom = None
    # Check top-level rendered_geom (from annotate.py main output)
    if isinstance(annotations, dict) and "rendered_geom" in annotations:
        rendered_geom = annotations["rendered_geom"]

    # Try to read rendered_geom from the annotations file itself
    if rendered_geom is None and os.path.isfile(annotated_path):
        ann_json_path = os.path.splitext(annotated_path)[0] + ".annotations.json"
        if os.path.isfile(ann_json_path):
            try:
                ann_data = safe_load_json(ann_json_path)
                if isinstance(ann_data, dict) and "rendered_geom" in ann_data:
                    rendered_geom = ann_data["rendered_geom"]
            except Exception as _e:
                _log.info('annotations rendered_geom 读取失败' + ": %r", _e)

    exclude_boxes, source = _pi_exclude_boxes(annotations, rendered_geom, src)
    total_diff, excluded_count, unexplained = _pi_scan_diff(src_crop, ann_crop, bbox, diff_threshold, exclude_boxes)

    unexplained_count = len(unexplained)
    total_pixels = src.size[0] * src.size[1]
    ratio = unexplained_count / total_pixels * 100 if total_pixels else 0

    ok = unexplained_count == 0

    clusters = _pi_cluster(unexplained)

    result = {
        "ok": ok,
        "diff_pixel_count": total_diff,
        "unexplained_count": unexplained_count,
        "diff_ratio": round(ratio, 6),
        "excluded_by_annotation": excluded_count,
        "total_pixels": total_pixels,
        "scan_mode": "full",
        "exclude_source": source,
    }
    if band_height > 0:
        result["band_height"] = band_height
        result["size_mismatch_handled"] = True
    if clusters:
        result["unexplained_clusters"] = clusters
    if unexplained_count > 0:
        result["verdict"] = "source_pixels_changed"
    else:
        result["verdict"] = "clean"
    return result


def _pi_size_mode(src, ann, annotations):
    """Normalize band/crop size modes -> (src_crop, ann_crop, band_height, error|None)."""
    # Handle band mode: annotated image may be taller than source
    band_height = 0
    if ann.size[1] > src.size[1]:
        band_height = ann.size[1] - src.size[1]
        ann_crop = ann.crop((0, 0, src.size[0], src.size[1]))
        src_crop = src
    elif src.size == ann.size:
        ann_crop = ann
        src_crop = src
    else:
        # P2-1: size mismatch — check if crop annotations explain it
        has_crop = False
        if isinstance(annotations, list):
            ann_list_check = annotations
        elif isinstance(annotations, dict):
            ann_list_check = annotations.get("annotations", [])
        else:
            ann_list_check = []
        for a in ann_list_check:
            if isinstance(a, dict) and a.get("type") == "crop":
                has_crop = True
                break
        if has_crop and ann.size[0] <= src.size[0] and ann.size[1] <= src.size[1]:
            # Crop present and annotated is smaller — verify within annotated bounds
            ann_crop = ann
            # Also crop src to match ann size for ImageChops.difference
            src_crop = src.crop((0, 0, ann.size[0], ann.size[1]))
        else:
            return None, None, 0, {"ok": False, "error": "size mismatch", "src_size": src.size, "ann_size": ann.size}
    return src_crop, ann_crop, band_height, None


def _pi_exclude_boxes(annotations, rendered_geom, src):
    """Compute exclusion boxes: union of rendered_geom + annotation_render_boxes."""
    # Compute exclusion boxes — union of rendered_geom + annotation_render_boxes
    # Normalize annotations to list format for fallback (R11 P1-1: iter_annotations)
    ann_list = iter_annotations(annotations)
    exclude_fallback = annotation_render_boxes(ann_list, src.size)
    if rendered_geom:
        exclude_rendered = render_boxes_from_rendered(rendered_geom, src.size)
        exclude_boxes = merge_boxes(exclude_rendered + exclude_fallback)
        source = "rendered_geom+fallback(union)"
    else:
        exclude_boxes = exclude_fallback
        source = "annotation_render_boxes"
    return exclude_boxes, source


def _pi_scan_diff(src_crop, ann_crop, bbox, diff_threshold, exclude_boxes):
    """Full-pixel scan; classify diff pixels inside/outside exclusion boxes."""
    # Build a set of all diff pixel coordinates
    diff_pixels = []
    # Clamp bbox to BOTH image bounds (crop may make ann_crop smaller than src)
    x0, y0, x1, y1 = bbox
    x1 = min(x1, src_crop.size[0] - 1, ann_crop.size[0] - 1)
    y1 = min(y1, src_crop.size[1] - 1, ann_crop.size[1] - 1)
    for py in range(y0, y1 + 1):
        for px in range(x0, x1 + 1):
            p1 = src_crop.getpixel((px, py))
            p2 = ann_crop.getpixel((px, py))
            if abs(p1[0] - p2[0]) + abs(p1[1] - p2[1]) + abs(p1[2] - p2[2]) > diff_threshold:
                diff_pixels.append((px, py))

    total_diff = len(diff_pixels)
    excluded_count = 0
    unexplained = []

    for px, py in diff_pixels:
        in_box = False
        for bx0, by0, bx1, by1 in exclude_boxes:
            if bx0 <= px <= bx1 and by0 <= py <= by1:
                in_box = True
                break
        if in_box:
            excluded_count += 1
        else:
            if len(unexplained) < 200:
                unexplained.append({"x": px, "y": py})
    return total_diff, excluded_count, unexplained


def _pi_cluster(unexplained):
    """Cluster unexplained pixels (y/x gap merging)."""
    # Cluster unexplained pixels
    clusters = []
    if unexplained:
        unexplained.sort(key=lambda p: (p["y"], p["x"]))
        cur = {"y_min": unexplained[0]["y"], "y_max": unexplained[0]["y"],
               "x_min": unexplained[0]["x"], "x_max": unexplained[0]["x"], "n": 1}
        for p in unexplained[1:]:
            if p["y"] <= cur["y_max"] + 3 and p["x"] <= cur["x_max"] + 5:
                cur["y_max"] = max(cur["y_max"], p["y"])
                cur["x_max"] = max(cur["x_max"], p["x"])
                cur["n"] += 1
            else:
                clusters.append(cur)
                cur = {"y_min": p["y"], "y_max": p["y"], "x_min": p["x"], "x_max": p["x"], "n": 1}
        clusters.append(cur)
    return clusters


def _main_load_annotations(args):
    """Load/normalize annotations from file path or inline JSON (exits on error)."""
    # 加载annotations
    if os.path.isfile(args.annotations_json):
        annotations = safe_load_json(args.annotations_json)
    else:
        try:
            annotations = json.loads(args.annotations_json)
        except json.JSONDecodeError:
            print(json.dumps({"ok": False,
                              "issues": ["annotations_json 既不是有效文件也不是有效JSON"],
                              "warnings": [], "stats": {}}))
            sys.exit(1)
        # GBK 乱码检测
        def _has_garbled(obj):
            if isinstance(obj, str):
                return "\ufffd" in obj
            elif isinstance(obj, dict):
                return any(_has_garbled(v) for v in obj.values())
            elif isinstance(obj, list):
                return any(_has_garbled(v) for v in obj)
            return False
        if _has_garbled(annotations):
            print(json.dumps({"ok": False,
                              "issues": ["内联 JSON 含乱码字符(\\ufffd)，请改用文件传参"],
                              "warnings": [], "stats": {}}))
            sys.exit(1)

    # 如果传入的是screenshot_list结构，取第一个的annotations
    if isinstance(annotations, dict) and "screenshot_list" in annotations:
        annotations = annotations["screenshot_list"][0].get("annotations", [])
    elif isinstance(annotations, dict) and "suggestions" in annotations:
        annotations = annotations["suggestions"]
    else:
        # R11 P1-1: normalize via iter_annotations
        annotations = iter_annotations(annotations)
    return annotations


def _main_load_rendered(args):
    """Load --rendered JSON into n->record dict (best effort)."""
    # 加载 rendered 数据
    rendered_data = {}
    if args.rendered:
        try:
            with open(args.rendered, encoding="utf-8") as rf:
                for ri in json.load(rf).get("rendered", []):
                    n = ri.get("n")
                    if n:
                        rendered_data[n] = ri
        except Exception as _e:
            _log.info('rendered_geom 读取失败' + ": %r", _e)
    return rendered_data


def _main_resolve_probe(args):
    """Resolve probe lines from --source/--source-img probe, --probe arg, annotate manifest
    probe_path, or exact same-name .probe.json cache."""
    # A2: Load probe data with source hash verification
    probe_lines = None
    probe_origin = "none"

    # R24 改动2 + 联动修复: --source 与 --source-img 等价（传其一即用于 coverage）——
    # 对源图跑 probe.py <src> --ocr，源图与渲染图 hash 必然不同，故跳过 hash 校验；
    # 失败时回退到下面的常规解析。
    src_ref = getattr(args, "source", None) or getattr(args, "source_img", None)
    if src_ref:
        if os.path.isfile(src_ref):
            probe_script = os.path.join(_PROJECT_ROOT, "probe.py")
            try:
                r = run([sys.executable, probe_script, src_ref, "--ocr"], timeout=90)
                if r.returncode == 0:
                    src_lines = json.loads(r.stdout).get("lines", [])
                    if src_lines:
                        probe_lines = src_lines
                        probe_origin = "source"
                    else:
                        _log.warning("[WARN] 源图 probe 无行数据，回退常规解析")
                else:
                    first = (r.stderr or r.stdout or "").strip().splitlines()
                    _log.warning(f"[WARN] 源图 probe 失败: rc={r.returncode}"
                          + (f" {first[0][:120]}" if first else ""))
            except Exception as e:
                msg = str(e)
                short = "probe 超时(>90s)" if "timed out" in msg else (
                    "probe 异常" if "Command '" in msg else msg[:120])
                _log.warning(f"[WARN] 源图 probe 异常: {short}")
        else:
            _log.warning(f"[WARN] 源图文件不存在: {src_ref}")
        if probe_origin == "source":
            return probe_lines, probe_origin

    img_src_hash = compute_image_hash(args.img_out)
    if args.probe and os.path.isfile(args.probe):
        try:
            with open(args.probe, encoding="utf-8-sig") as pf:
                probe_data = json.load(pf)
                probe_hash = probe_data.get("source_hash")
                if probe_hash and img_src_hash and probe_hash != img_src_hash:
                    _log.warning(
                        f"[WARN] --probe source hash mismatch (probe={probe_hash[:12]}.. "
                        f"img={img_src_hash[:12]}..), ignoring")
                else:
                    probe_lines = probe_data.get("lines", [])
                    if probe_lines:
                        probe_origin = "arg"
        except Exception as _e:
            _log.warning('probe 参数加载失败' + ": %r", _e)
    elif not args.no_probe_cache:
        img_dir = os.path.dirname(os.path.abspath(args.img_out))
        img_base = os.path.splitext(os.path.basename(args.img_out))[0]
        # 联动修复①: annotate 写入 .annotations.json 的 probe_path 自动复用
        # （annotate 加载时已做源图 hash 校验，这里不再校验，避免渲染图 hash 必然不同被误弃）
        manifest_file = os.path.join(img_dir, img_base + ".annotations.json")
        if os.path.isfile(manifest_file):
            try:
                with open(manifest_file, encoding="utf-8-sig") as mf:
                    md = json.load(mf)
                pp = md.get("probe_path") if isinstance(md, dict) else None
                if pp and os.path.isfile(pp):
                    with open(pp, encoding="utf-8-sig") as pf:
                        m_lines = json.load(pf).get("lines", [])
                    if m_lines:
                        probe_lines = m_lines
                        probe_origin = "arg"
            except Exception as _e:
                _log.warning('probe sidecar 加载失败' + ": %r", _e)
        # 同名 .probe.json 精确缓存；never guess other images（仅当 manifest 未提供时）
        if probe_lines is None:
            exact = os.path.join(img_dir, img_base + ".probe.json")
            if os.path.isfile(exact):
                try:
                    with open(exact, encoding="utf-8-sig") as pf:
                        cache_data = json.load(pf)
                        cache_hash = cache_data.get("source_hash")
                        if cache_hash and img_src_hash and cache_hash != img_src_hash:
                            _log.warning(
                                f"[WARN] probe cache hash mismatch (cache={cache_hash[:12]}.. "
                                f"img={img_src_hash[:12]}..), skipping cache")
                        else:
                            probe_lines = cache_data.get("lines", [])
                            if probe_lines:
                                probe_origin = "cache"
                except Exception as _e:
                    _log.warning('probe 缓存加载失败' + ": %r", _e)
    return probe_lines, probe_origin


def main():
    parser = argparse.ArgumentParser(description="标注验证")
    parser.add_argument("img_out", help="标注后的图像路径")
    parser.add_argument("annotations_json", help="标注参数JSON（文件路径或内联JSON字符串）")
    parser.add_argument("--verbose", action="store_true", help="详细输出")
    parser.add_argument("--strict", action="store_true", help="严格模式：warnings非空或coverage_skipped时ok=false")
    parser.add_argument("--prove-immutable", action="store_true",
                        help="F2: Prove source pixels outside annotation regions are unchanged")
    parser.add_argument(
        "--source-img",
        help="Source image path（与 --source 等价别名：既用于 --prove-immutable，"
             "也自动用于 coverage 遮挡检查，传其一即两用）")
    parser.add_argument("--rendered", help="渲染信息 JSON（用于精确标签溢出检查）")
    parser.add_argument("--probe", type=str, default=None,
                        help="外部注入 probe JSON 文件路径（用于遮挡检测，"
                             "未提供时优先复用 annotate 写入 .annotations.json 的 probe_path）")
    parser.add_argument("--source", type=str, default=None,
                        help="带标注前的原始截图路径：提供时自动对源图跑 probe.py --ocr，"
                             "执行遮挡(coverage)检查；与 --source-img 等价（任一即可）")
    parser.add_argument("--no-probe-cache", action="store_true",
                        help="禁用自动读取同级 .probe.json 缓存")
    parser.add_argument("--out", type=str, default=None, help="输出JSON落盘路径（UTF-8，与stdout同内容）")
    parser.add_argument("--diff-threshold", type=int, default=30, metavar="N",
                        help="P2-2: Per-channel absolute diff sum threshold (default: 30). "
                             "Lower = stricter integrity; higher = fewer false positives on light highlights.")
    args = parser.parse_args()

    annotations = _main_load_annotations(args)
    rendered_data = _main_load_rendered(args)
    probe_lines, probe_origin = _main_resolve_probe(args)

    result = verify_image(
        args.img_out, annotations, args.verbose, rendered_data=rendered_data,
        probe_lines=probe_lines, probe_origin=probe_origin)
    if args.strict and result["warnings"]:
        result["ok"] = False
    # R24 改动2: strict 下 coverage_skipped 视为不过门控
    if args.strict and result.get("coverage_skipped"):
        result["ok"] = False

    # F2: immutable proof（--source-img 或 --source 二选一即可，与 coverage 同源）
    if args.prove_immutable:
        proof_src = args.source_img or args.source
        if not proof_src:
            print(json.dumps({"error": "--source-img required with --prove-immutable"}), file=sys.stderr)
            sys.exit(1)
        proof = prove_immutable(proof_src, args.img_out, annotations,
                                diff_threshold=args.diff_threshold)
        result["immutable_proof"] = proof
        if not proof.get("ok"):
            result["ok"] = False

    if args.verbose or args.out:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        # 紧凑摘要：保留 issues/warnings 为 list（与 verbose 模式 schema 一致）
        # 额外添加 issue_count/warning_count 方便快速判断
        summary = {
            "ok": result["ok"],
            "issues": result.get("issues", []),
            "warnings": result.get("warnings", []),
            "issue_count": len(result.get("issues", [])),
            "warning_count": len(result.get("warnings", [])),
            "coverage_skipped": result.get("coverage_skipped", False),
        }
        # I1: token-friendly output contract
        summary["severity"] = compute_severity(result["ok"], result.get("issues"), result.get("warnings"))
        summary["attention_required"] = needs_attention(result["ok"], result.get("issues"), result.get("warnings"))
        print(json.dumps(summary, ensure_ascii=False))
    if args.out:
        dump_json(args.out, result)
    sys.exit(0 if result["ok"] else 1)


if __name__ == "__main__":
    main()