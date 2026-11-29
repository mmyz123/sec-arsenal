#!/usr/bin/env python3
"""verify_checks.py - split from verify.py (R20): annotation check helpers.

13 stage/check functions called by verify.verify_image(); verify.py re-imports
them into its module namespace so external references keep working.
"""
if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import json
import os
import subprocess
import sys

from vulnshot.core.utils import (
    overlap_area,
    run,
)
from vulnshot.infra.log import get_logger as _get_logger
from vulnshot.infra.paths import ROOT as _PROJECT_ROOT

_log = _get_logger(__name__)


def _verify_annotations(annotations, img_w, img_h, issues, warnings, stats):
    """Per-annotation geometry/param/color checks (stages 1-8)."""
    for idx, ann in enumerate(annotations):
        ann_type = ann.get("type", "unknown")
        locate = ann.get("locate", "unknown")
        desc = ann.get("desc", f"#{idx+1}")
        ok = True

        # 1. 检查 bbox 是否在图像范围内
        if "bbox" in ann:
            bbox = ann["bbox"]
            if len(bbox) != 4:
                issues.append(f"[{desc}] bbox 格式错误: {bbox} (需要 [x0,y0,x1,y1])")
                ok = False
            else:
                x0, y0, x1, y1 = bbox
                if x0 < 0 or y0 < 0 or x1 > img_w or y1 > img_h:
                    issues.append(f"[{desc}] bbox 超出图像范围: {bbox} (图像: {img_w}x{img_h})")
                    ok = False
                # line type: horizontal (y0==y1) or vertical (x0==x1) is valid
                if ann_type != "line" and (x0 >= x1 or y0 >= y1):
                    issues.append(f"[{desc}] bbox 尺寸无效: x0>=x1 或 y0>=y1")
                    ok = False

        # 2. 检查 point 是否在图像范围内
        if "point" in ann:
            point = ann["point"]
            if len(point) != 2:
                issues.append(f"[{desc}] point 格式错误: {point}")
                ok = False
            else:
                px, py = point
                if px < 0 or py < 0 or px > img_w or py > img_h:
                    issues.append(f"[{desc}] point 超出图像范围: {point}")
                    ok = False

        # 3. 检查 tail/tip 是否在图像范围内
        for key in ("tail", "tip"):
            if key in ann:
                pt = ann[key]
                if len(pt) == 2 and (pt[0] < 0 or pt[1] < 0 or pt[0] > img_w or pt[1] > img_h):
                    issues.append(f"[{desc}] {key} 超出图像范围: {pt}")
                    ok = False

        # 4. 检查 points (freeform) 是否在图像范围内
        if "points" in ann:
            for pi, pt in enumerate(ann["points"]):
                if len(pt) == 2 and (pt[0] < 0 or pt[1] < 0 or pt[0] > img_w or pt[1] > img_h):
                    issues.append(f"[{desc}] points[{pi}] 超出图像范围: {pt}")
                    ok = False

        # 5. 检查 rect (crop) 是否在图像范围内（降级为 warning：crop.rect 为源图坐标系）
        if "rect" in ann:
            rect = ann["rect"]
            if len(rect) == 4:
                x0, y0, x1, y1 = rect
                if x0 < 0 or y0 < 0 or x1 > img_w or y1 > img_h:
                    warnings.append(
                        f"[{desc}] crop.rect 超出当前图范围: {rect} —— "
                        "crop.rect 为源图坐标系，越界部分已自动裁剪")
                    stats["warned"] += 1

        # 6. 检查必要参数是否存在
        if ann_type == "rect" and "bbox" not in ann and locate == "coord":
            issues.append(f"[{desc}] rect(coord) 缺少 bbox 参数")
            ok = False
        if ann_type == "arrow" and locate == "coord" and "point" not in ann and "tail" not in ann:
            issues.append(f"[{desc}] arrow(coord) 缺少 point 或 tail/tip 参数")
            ok = False
        if ann_type == "text" and locate == "coord" and "point" not in ann:
            issues.append(f"[{desc}] text(coord) 缺少 point 参数")
            ok = False
        if ann_type == "text" and not ann.get("content"):
            warnings.append(f"[{desc}] text 缺少 content 参数（将显示空文本）")
            stats["warned"] += 1
        if ann_type == "badge" and "num" not in ann:
            warnings.append(f"[{desc}] badge 缺少 num 参数（将使用默认值1）")
            stats["warned"] += 1
        if ann_type == "freeform" and len(ann.get("points", [])) < 3:
            issues.append(f"[{desc}] freeform 需要至少3个点")
            ok = False

        # 7. 检查颜色格式
        if "color" in ann:
            color = ann["color"]
            if not color.startswith("#") or len(color) != 7:
                warnings.append(f"[{desc}] color 格式非标准: {color} (建议 #RRGGBB)")
                stats["warned"] += 1

        # 8. 检查坐标合理性 (bbox width/height > 0)
        if "bbox" in ann and len(ann["bbox"]) == 4:
            x0, y0, x1, y1 = ann["bbox"]
            # line type: zero-width or zero-height is normal
            if ann_type != "line" and (x1 - x0 < 2 or y1 - y0 < 2):
                warnings.append(f"[{desc}] bbox 尺寸过小: {x1-x0}x{y1-y0} (可能标注不清晰)")
                stats["warned"] += 1

        if ok:
            stats["valid"] += 1
        else:
            stats["invalid"] += 1


def _check_empty_image(img, issues):
    """Flag a fully-black output image (render failure signal)."""
    # 9. 检查图像是否为空（可能渲染失败）
    try:
        from PIL import ImageStat
        stat = ImageStat.Stat(img)
        if all(v == 0 for v in stat.mean[:3]):
            issues.append("图像全黑，标注可能未正确渲染")
    except (OSError, ValueError) as _e:
        _log.info('全黑检测异常' + ": %r", _e)


def _check_overlaps(annotations, rendered_data, issues, stats):
    """Pairwise overlap detection on rendered boxes (P1-9-1)."""
    # P1-9-1: 标注重叠检测（基于渲染后实际位置，zoom 用放大图位置）
    OVERLAP_TRACKED_TYPES = {"rect", "ellipse", "zoom", "mosaic", "blur", "highlight", "line", "freeform"}
    bboxes = []
    for idx, ann in enumerate(annotations):
        n = idx + 1
        ri = rendered_data.get(n, {}) if rendered_data else {}
        ann_type = ann.get("type")
        if ann_type not in OVERLAP_TRACKED_TYPES:
            continue
        if ann.get("region"):
            continue  # 联动: 区域标记（面板框）不参与两两重叠判定
        # zoom 用放大图实际位置（避免与源区/mosaic 天然重合误报）
        if ann_type == "zoom" and "zoom_bbox" in ri:
            bbox = ri["zoom_bbox"]
        elif "bbox" in ri:
            bbox = ri["bbox"]
        else:
            bbox = ann.get("bbox")
        if bbox and len(bbox) == 4:
            bboxes.append((idx, bbox, ann.get("desc", f"#{idx+1}")))
    for i in range(len(bboxes)):
        for j in range(i + 1, len(bboxes)):
            idx_a, box_a, desc_a = bboxes[i]
            idx_b, box_b, desc_b = bboxes[j]
            ov = overlap_area(box_a, box_b)
            if ov > 0:
                area_a = (box_a[2] - box_a[0]) * (box_a[3] - box_a[1])
                area_b = (box_b[2] - box_b[0]) * (box_b[3] - box_b[1])
                min_area = min(area_a, area_b)
                if min_area > 0 and ov / min_area > 0.3:
                    issues.append(f"[{desc_a}] 与 [{desc_b}] 重叠 {ov/min_area*100:.0f}%")
                    stats["invalid"] += 1


def _collect_pii_patterns():
    """Compile PII regex patterns (IPv4 / phone / token)."""
    # P1-9-2: PII 残留检查（打码 bbox 之外检出 IP/手机号/Token → warning）
    import re
    pii_patterns = [
        (re.compile(r'(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)'), "IPv4"),
        (re.compile(r'(?<!\d)1[3-9]\d{9}(?!\d)'), "手机号"),
        (re.compile(r'(?:Bearer|Token|Authorization)[\s:=]+[A-Za-z0-9\-._~+/]+=*'), "Token"),
    ]
    return pii_patterns


def _collect_mosaic_boxes(annotations):
    """Collect mosaic/blur bboxes used as redaction regions."""
    # 收集所有打码区域
    mosaic_boxes = []
    for ann in annotations:
        if ann.get("type") in ("mosaic", "blur") and "bbox" in ann:
            mosaic_boxes.append(ann["bbox"])
    return mosaic_boxes


def _check_label_overflow(annotations, rendered_data, mosaic_boxes, img_w, img_h, warnings, stats):
    """Label overflow + label/mosaic collision checks (P1-14)."""
    # P1-14: 标签溢出检查（优先用 rendered 精确坐标，否则估算）
    rendered_dict = rendered_data or {}
    for idx, ann in enumerate(annotations):
        desc = ann.get("desc", "")
        if not desc:
            continue
        n = idx + 1
        # 优先用 rendered 精确坐标
        ri = rendered_dict.get(n)
        if ri and "label_xy" in ri and ri["label_xy"] is not None and "label_wh" in ri:
            lx, ly = ri["label_xy"]
            lw, lh = ri["label_wh"]
            if lx < 0 or ly < 0 or lx + lw > img_w or ly + lh > img_h:
                warnings.append(f"[{desc}] 标签溢出图界: ({lx},{ly}) {lw}x{lh} > {img_w}x{img_h}")
                stats["warned"] += 1
            else:
                label_box = [lx, ly, lx + lw, ly + lh]
                for mb in mosaic_boxes:
                    if overlap_area(label_box, mb) > 0:
                        warnings.append(f"[{desc}] 标签与马赛克重叠: ({lx},{ly}) vs {mb}")
                        stats["warned"] += 1
                        break
            continue
        # rendered 存在但缺 label_xy
        if ri and "label_xy" not in ri:
            warnings.append(f"[{desc}] rendered 缺 label_xy，无法精确校验")
            stats["warned"] += 1
            continue
        # 回退：估算
        font_size = ann.get("font_size", 22)
        est_w = len(desc) * font_size
        est_h = font_size + 8
        bbox = ann.get("bbox")
        if bbox and len(bbox) == 4:
            lx, ly = bbox[0], bbox[1] - est_h - 6
        elif "point" in ann:
            lx, ly = ann["point"][0], ann["point"][1] - est_h - 6
        else:
            continue
        # 越界检查
        if lx < 0 or ly < 0 or lx + est_w > img_w or ly + est_h > img_h:
            warnings.append(f"[{desc}] 标签估算溢出图界: ({lx},{ly}) {est_w}x{est_h} > {img_w}x{img_h}")
            stats["warned"] += 1
            continue
        # 压 mosaic 区域检查
        label_box = [lx, ly, lx + est_w, ly + est_h]
        for mb in mosaic_boxes:
            if overlap_area(label_box, mb) > 0:
                warnings.append(f"[{desc}] 标签与马赛克区域重叠")
                stats["warned"] += 1
                break


def _resolve_probe_lines(img_path, probe_lines, probe_origin):
    """Self-fetch/resolve probe lines; returns (lines, origin, failed, reason)."""
    # probe coverage check
    probe_self_fetch_failed = False
    probe_self_fetch_reason = ""
    if probe_lines is None:
        probe_origin = "none"

    def _short_reason(exc):
        """联动修复②: 自取失败原因压成单行短语，绝不回显整条命令行。"""
        import subprocess
        if isinstance(exc, subprocess.TimeoutExpired):
            return "probe 自取超时(>15s)"
        msg = str(exc)
        if "Command '" in msg or 'Command "' in msg or "timed out" in msg:
            return "probe 自取异常"
        return msg.splitlines()[0][:100] if msg else "probe 自取异常"

    try:
        probe_path = os.path.join(_PROJECT_ROOT, "probe.py")
        if probe_lines is None:
            if not os.path.isfile(probe_path):
                probe_self_fetch_failed = True
                probe_self_fetch_reason = f"probe.py not found: {probe_path}"
            else:
                try:
                    r = run([sys.executable, probe_path, img_path, "--ocr"], timeout=15)
                except (OSError, subprocess.SubprocessError) as e:
                    probe_self_fetch_failed = True
                    probe_self_fetch_reason = _short_reason(e)
                else:
                    if r.returncode != 0:
                        probe_self_fetch_failed = True
                        first = (r.stderr or r.stdout or "").strip().splitlines()
                        probe_self_fetch_reason = f"probe.py rc={r.returncode}" + \
                            (f": {first[0][:80]}" if first else "")
                    else:
                        probe_data = json.loads(r.stdout)
                        probe_lines = probe_data.get("lines", [])
                        probe_origin = "self"
        elif probe_origin == "none":
            probe_origin = "cache"
    except (OSError, ValueError) as e:
        probe_self_fetch_failed = True
        probe_self_fetch_reason = _short_reason(e)

    if probe_self_fetch_failed:
        _log.warning(f"[WARN] verify: probe 自取失败（{probe_self_fetch_reason}）；"
              f"请用 --probe <path> 或 --source/--source-img <原图> 复用已有探测")
    return probe_lines, probe_origin, probe_self_fetch_failed, probe_self_fetch_reason


def _check_pii_residual(probe_lines, mosaic_boxes, pii_patterns, warnings, stats):
    """PII residual detection on probe lines outside redaction (P1-9-2)."""
    # PII 残留检查
    if probe_lines:
        for line in probe_lines:
            text = line.get("text", "")
            line_bbox = [line["x"][0], line["y"][0], line["x"][1], line["y"][1]]
            in_mosaic = False
            for mb in mosaic_boxes:
                if overlap_area(line_bbox, mb) > 0:
                    in_mosaic = True
                    break
            if not in_mosaic:
                for pattern, pii_type in pii_patterns:
                    for match in pattern.finditer(text):
                        val = match.group()
                        if pii_type == "IPv4" and (val.startswith("0.0.0.0") or val.startswith("127.")):
                            continue
                        warnings.append(f"PII残留: {pii_type} '{val[:25]}...' 未打码 (行{line['n']})")
                        stats["warned"] += 1


def _check_probe_coverage(annotations, probe_lines, probe_origin, rendered_data, pii_patterns, issues, warnings, stats):
    """Probe-line coverage / occlusion checks (origin=arg --probe or origin=source --source)."""
    # Annotation overlay evidence detection (probe line overlap check)
    # 执行条件（R24 改动2）：显式 --probe（源图 probe）或 --source（对源图自动 probe）；
    # 其余 origin（self/cache/无）无法区分标注像素，只给出可操作指引。
    if probe_lines and probe_origin in ("arg", "source"):
        pii_line_numbers = set()  # 含 PII 的行号（mosaic/blur 覆盖这些行是预期行为）
        for line in probe_lines:
            text = line.get("text", "")
            for pattern, _pii_type in pii_patterns:
                if pattern.search(text):
                    pii_line_numbers.add(line["n"])
                    break

        for idx, ann in enumerate(annotations):
            ann_type = ann.get("type", "unknown")
            if ann.get("region"):
                continue  # 联动: --devtools-panel 等区域标记（框住整片面板）不参与遮挡判定
            desc = ann.get("desc") or f"#{idx+1}"
            n = idx + 1
            ri = rendered_data.get(n, {}) if rendered_data else {}

            # 获取标注的实际渲染区域
            render_box = None
            if ann_type == "zoom" and "zoom_bbox" in ri:
                render_box = ri["zoom_bbox"]
            elif "bbox" in ri:
                render_box = ri["bbox"]
            elif "bbox" in ann:
                render_box = ann["bbox"]

            if render_box is None:
                continue

            # 检查渲染区域是否与 probe 文字行冲突（安全间隙判据）
            covered_strict = []  # rect/ellipse 实际压行（bbox 正相交）
            covered_gap = []     # rect/ellipse 仅间隙告警（8px 内贴边，未压行）
            for line in probe_lines:
                ly0, ly1 = line["y"]
                lx0, lx1 = line["x"]
                # 安全间隙判定：两轴都无间隙才算冲突
                x_clear = (render_box[2] + 8 <= lx0) or (render_box[0] >= lx1 + 8)
                y_clear = (render_box[3] + 8 <= ly0) or (render_box[1] >= ly1 + 8)
                if not (x_clear or y_clear):
                    line_text = line.get("text", "")[:30]
                    if ann_type == "zoom":
                        issues.append(f"[{desc}] 放大图遮挡第{line['n']}行证据: '{line_text}'")
                        stats["invalid"] += 1
                    elif ann_type in ("mosaic", "blur"):
                        if line["n"] not in pii_line_numbers:
                            warnings.append(f"[{desc}] 马赛克/模糊覆盖非PII行{line['n']}: '{line_text}'")
                            stats["warned"] += 1
                    elif ann_type in ("rect", "ellipse"):
                        # R24 改动2 分级：按实际 bbox 压行计数（8px 间隙只作贴边 warning），
                        # 否则行距 ~24px 的终端截图里窄框也会被间隙判据算成跨行
                        ox = min(render_box[2], lx1) - max(render_box[0], lx0)
                        oy = min(render_box[3], ly1) - max(render_box[1], ly0)
                        if ox > 0 and oy > 0:
                            covered_strict.append((line["n"], line_text))
                        else:
                            covered_gap.append((line["n"], line_text))

            # R24 改动2: rect/ellipse 覆盖分级 —— 实压 ≥2 行升为 issue（跨行框基本必然遮字）
            if ann_type in ("rect", "ellipse"):
                if len(covered_strict) >= 2:
                    nums = "/".join(str(ln) for ln, _ in covered_strict)
                    texts = "; ".join(t for _, t in covered_strict)
                    issues.append(f"[{desc}] 边框跨行覆盖第{nums}行: '{texts}'")
                    stats["invalid"] += 1
                elif covered_strict:
                    ln, t = covered_strict[0]
                    warnings.append(f"[{desc}] 标注边框覆盖第{ln}行: '{t}'")
                    stats["warned"] += 1
                else:
                    for ln, t in covered_gap:
                        warnings.append(f"[{desc}] 标注边框贴近第{ln}行: '{t}'")
                        stats["warned"] += 1
    elif annotations:
        # R24 改动2: 无法执行 coverage 时不再静默跳过，给出可操作指引
        warnings.append("coverage_skipped: rerun with --source <原图>")
        stats["warned"] += 1


def _check_zoom_overlap(annotations, rendered_data, issues, stats):
    """Zoom magnifier vs its own source region overlap check."""
        # 检查 zoom 的渲染区域是否与源区自重叠
    for idx, ann in enumerate(annotations):
        if ann.get("type") != "zoom":
            continue
        desc = ann.get("desc", f"#{idx+1}")
        n = idx + 1
        ri = rendered_data.get(n, {}) if rendered_data else {}
        source_bbox = ri.get("bbox") or ann.get("bbox")
        zoom_bbox = ri.get("zoom_bbox")
        if source_bbox and zoom_bbox and overlap_area(zoom_bbox, source_bbox) > 0:
            issues.append(f"[{desc}] 放大图与源区自重叠: zoom_bbox={zoom_bbox} vs bbox={source_bbox}")
            stats["invalid"] += 1


def _check_arrow_tail(annotations, rendered_data, warnings, stats):
    """Arrow tail_adjusted/original_tail consistency warning."""
    # 检查 arrow tail_adjusted 字段完整性
    for idx, ann in enumerate(annotations):
        if ann.get("type") != "arrow":
            continue
        desc = ann.get("desc", f"#{idx+1}")
        n = idx + 1
        ri = rendered_data.get(n, {}) if rendered_data else {}
        if ri.get("tail_adjusted") and "original_tail" not in ri:
            warnings.append(f"[{desc}] tail_adjusted=true 但缺少 original_tail")
            stats["warned"] += 1


def _check_contrast(img, annotations, warnings, stats):
    """Red-on-dark contrast check sampled from image center (P1-9-3)."""
    # P1-9-3: 红色系标注在深色背景上的对比度检查
    try:
        # 采样图像中心区域亮度
        img_gray = img.convert("L")
        w, h = img_gray.size
        center_region = img_gray.crop((w//4, h//4, 3*w//4, 3*h//4))
        from PIL import ImageStat
        avg_lum = ImageStat.Stat(center_region).mean[0]
        if avg_lum < 80:  # 深色背景
            for ann in annotations:
                color = ann.get("color", "#FF0000")
                if color.startswith("#"):
                    r_val = int(color[1:3], 16)
                    g_val = int(color[3:5], 16)
                    b_val = int(color[5:7], 16)
                    # 红色系在深色背景上对比度可能不足
                    if r_val > 180 and g_val < 80 and b_val < 80:
                        warnings.append(f"[{ann.get('desc', '#?')}] 红色标注在深色背景上可能对比度不足")
                        stats["warned"] += 1
                        break  # 只报一次
    except (OSError, ValueError) as _e:
        _log.info('对比度启发式异常' + ": %r", _e)


def _check_readability(img, annotations, warnings, stats):
    """Post-scale font readability check at ~700px display width (F5)."""
    # F5: readability after scaling check
    # When image is scaled to display width (~700px), font size must be >= 10px
    try:
        img_w, img_h = img.size
        display_width = 700  # typical report display width
        scale = display_width / img_w if img_w > 0 else 1
        min_font_size = 999
        for ann in annotations:
            fs = ann.get("font_size", 22)
            effective_px = fs * scale
            if effective_px < 10:
                min_font_size = min(min_font_size, fs)
                warnings.append(
                    f"[{ann.get('desc', '#?')}] font_size={fs}px -> "
                    f"~{effective_px:.1f}px after scale (may be unreadable)")
                stats["warned"] += 1
        if min_font_size < 999:
            warnings.append(f"F5: Some labels may be too small at display width ~{display_width}px")
    except (OSError, ValueError) as _e:
        _log.info('字号启发式异常' + ": %r", _e)
