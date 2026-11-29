#!/usr/bin/env python3
"""probe.py - Image coordinate detection script
Usage: python probe.py <img_path> [--ocr] [--threshold 30]
Output: {"width":int,"height":int,"source_hash":"hex64","source_size":[w,h],...}

--ocr enables real text, word-level bboxes, role by OCR regex;
disabled: density description, role by pixel heuristic (fallback).
Merged lines (>=1.6x median height) are split by y-cluster when OCR words available.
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
import re
import statistics
import sys
from collections import Counter
from collections.abc import Callable
from typing import Any

from PIL import Image

from vulnshot.core.utils import (
    compute_image_hash,
    dump_json,
    get_image_size,
    load_probe_cache,
    save_probe_cache,
)
from vulnshot.infra.log import get_logger as _get_logger

# Optional dependency: numpy is only needed for the perceptual-hash mode.
# The import must degrade gracefully, so the module falls back to None.
np: Any = None
_HAS_NUMPY = False
try:
    import numpy as _np_mod

    np = _np_mod
    _HAS_NUMPY = True
except ImportError:
    pass

_log = _get_logger(__name__)


def _scan_projection(proj: list[int], min_count: int = 1) -> list[tuple[int, int]]:
    """扫描投影数组，返回连续非零段 [(start, end), ...]。

    Args:
        proj: 一维投影计数数组
        min_count: 最小像素计数阈值（>0 即视为有内容）
    """
    segments = []
    in_seg = False
    start = 0
    for i, v in enumerate(proj):
        if v >= min_count and not in_seg:
            in_seg = True
            start = i
        elif v < min_count and in_seg:
            in_seg = False
            segments.append((start, i))
    if in_seg:
        segments.append((start, len(proj)))
    return segments


def probe_image(img_path: str, threshold: int = 30, min_line_height: int = 4,
                  char_gap: int = 8) -> dict[str, Any]:
    """探测图像中的文本行位置（纯 Pillow 实现）。

    Returns:
        dict: {
            "width": int, "height": int,
            "lines": [{"n": int, "y": [y0, y1], "x": [x0, x1],
                       "text": str, "role": str}],
        }
    """
    img = Image.open(img_path).convert("L")
    w, h = img.size

    if _HAS_NUMPY:
        arr = np.asarray(img)
        mean_lum = float(arr.mean())
        fg = arr > threshold if mean_lum < 128 else arr < (255 - threshold)
        h_proj = fg.sum(axis=1)

        def v_proj_fn(y0: int, y1: int) -> list[int]:
            return fg[y0:y1].sum(axis=0)

        def pix(x: int, y: int) -> int:
            return int(arr[y, x])
    else:
        # numpy 缺席降级：bytes 扫描实现同一语义（可选依赖，不 ImportError）。
        data = img.tobytes()
        hist = img.histogram()
        mean_lum = sum(i * c for i, c in enumerate(hist)) / max(1, w * h)
        dark_on_light = mean_lum >= 128
        if dark_on_light:
            cut = 255 - threshold
            fg_bytes = bytes(1 if v < cut else 0 for v in data)
        else:
            cut = threshold
            fg_bytes = bytes(1 if v > cut else 0 for v in data)
        h_proj = [sum(fg_bytes[y * w:(y + 1) * w]) for y in range(h)]

        def v_proj_fn(y0: int, y1: int) -> list[int]:
            cols = [0] * w
            for y in range(y0, y1):
                row = fg_bytes[y * w:(y + 1) * w]
                for x in range(w):
                    cols[x] += row[x]
            return cols

        def pix(x: int, y: int) -> int:
            return data[y * w + x]

    raw_lines = _scan_projection(h_proj)
    lines = [(y0, y1) for y0, y1 in raw_lines if y1 - y0 >= min_line_height]

    # R24 改动1A: 行距感知合并阈值。终端截图行间空隙与 min_line_height 同量级，
    # 固定阈值会把整屏并成一行；行段密集(>10)时只在明确无间隙处合并
    # （阈值 = min(4, 中位行间距×0.4)）。
    merge_thr: float = min_line_height
    if len(lines) > 10:
        gaps = [lines[i][0] - lines[i - 1][1] for i in range(1, len(lines))]
        if gaps:
            merge_thr = min(4, statistics.median(gaps) * 0.4)

    merged: list[tuple[int, int]] = []
    for y0, y1 in lines:
        if merged and y0 - merged[-1][1] < merge_thr:
            merged[-1] = (merged[-1][0], y1)
        else:
            merged.append((y0, y1))

    result: dict[str, Any] = {"width": w, "height": h, "lines": []}

    result["bg"], result["fg"] = _probe_bgfg(pix, w, h)
    result["lines"].extend(_probe_line_boxes(merged, v_proj_fn, h_proj, char_gap))

    # Heuristic health check: detect suspected line-merging issues
    if w * h > 200000 and len(merged) <= 3:
        result["heuristic_suspect"] = True
        result["heuristic_hint"] = (
            f"Suspected text block merged into few lines ({len(merged)} lines). "
            "Use --ocr for terminal screenshots.")
    elif merged and max(y1 - y0 for y0, y1 in merged) > 0.5 * h:
        result["heuristic_suspect"] = True
        result["heuristic_hint"] = (
            "Line height exceeds 50%% of canvas, possible line-split failure. Use --ocr for terminal screenshots.")

    return result


def _probe_bgfg(pix: Callable[[int, int], int], w: int, h: int) -> tuple[str, str]:
    """Sample background/foreground luminance -> (bg_hex, fg_hex).

    pix: callable (x, y) -> int luminance；numpy 与降级路径共用，
    采样口径与旧 numpy 实现一致（边角/中心 5×5、网格步长 5、|v-bg|>60）。
    """
    # P1-20: 背景/前景色统计（统一走 pix 回调，语义不变）
    bg_samples = []
    # 边角采样
    for sy in [0, 1, h - 2, h - 1]:
        for sx in [0, 1, w - 2, w - 1]:
            if 0 <= sy < h and 0 <= sx < w:
                bg_samples.append(pix(sx, sy))
    # 中心采样
    cx, cy = w // 2, h // 2
    for dx in range(-2, 3):
        for dy in range(-2, 3):
            px_c, py_c = cx + dx, cy + dy
            if 0 <= py_c < h and 0 <= px_c < w:
                bg_samples.append(pix(px_c, py_c))
    bg_counter = Counter(bg_samples)
    bg_lum = bg_counter.most_common(1)[0][0] if bg_counter else 0
    # 前景色 = 非背景主色的前景像素（取亮侧 mode；网格步长 5，等价 arr[::5,::5]）
    fg_samples = []
    for gy in range(0, h, 5):
        for gx in range(0, w, 5):
            v = pix(gx, gy)
            if abs(v - bg_lum) > 60:
                fg_samples.append(v)
    fg_counter = Counter(fg_samples)
    # 取亮侧：过滤 > bg_lum 的像素取 mode
    fg_bright = [v for v in fg_samples if v > bg_lum]
    if fg_bright:
        fg_lum = Counter(fg_bright).most_common(1)[0][0]
    else:
        fg_lum = fg_counter.most_common(1)[0][0] if fg_counter else 255
    return f"#{bg_lum:02x}{bg_lum:02x}{bg_lum:02x}", f"#{fg_lum:02x}{fg_lum:02x}{fg_lum:02x}"


def _probe_line_boxes(merged: list[tuple[int, int]], v_proj_fn: Callable[[int, int], list[int]],
                        h_proj: list[int], char_gap: int) -> list[dict[str, Any]]:
    """Vertical projection per merged line -> list of line dicts.

    v_proj_fn(y0, y1) -> 列投影序列；h_proj -> 行投影序列（numpy/list 均可）。
    """
    line_dicts = []
    for idx, (y0, y1) in enumerate(merged):
        v_proj = v_proj_fn(y0, y1)

        segs = _scan_projection(v_proj)

        if not segs:
            continue
        merged_x = [segs[0]]
        for xs, xe in segs[1:]:
            if xs - merged_x[-1][1] < char_gap:
                merged_x[-1] = (merged_x[-1][0], xe)
            else:
                merged_x.append((xs, xe))

        x0_all = merged_x[0][0]
        x1_all = merged_x[-1][1]

        fg_count = sum(h_proj[y0:y1])
        area = max(1, (y1 - y0) * (x1_all - x0_all))
        density = float(fg_count) / area

        line_dicts.append({
            "n": idx + 1,
            "y": [int(y0), int(y1)],
            "x": [int(x0_all), int(x1_all)],
            "text": "",
            "_density": density,
            "_segs": len(merged_x)
        })
    return line_dicts


def ocr_image(img_path: str) -> dict[str, Any]:
    """使用 RapidOCR 识别图像中的文本和词级坐标（引擎进程内单例，S6）。"""
    from vulnshot.core.ocr import get_ocr_engine, unavailable_reason

    ocr: Any = get_ocr_engine()
    if ocr is None:
        return {"error": unavailable_reason()}

    result, elapse = ocr(img_path)
    if result is None:
        return {"words": [], "raw_lines": []}

    words = []
    raw_lines = []
    current_line_y = None
    line_texts: list[str] = []

    for box, text, conf in result:
        x0 = int(min(p[0] for p in box))
        y0 = int(min(p[1] for p in box))
        x1 = int(max(p[0] for p in box))
        y1 = int(max(p[1] for p in box))

        words.append({
            "text": text,
            "bbox": [x0, y0, x1, y1],
            "conf": float(conf) if conf is not None else None
        })

        mid_y = (y0 + y1) / 2
        if current_line_y is None or abs(mid_y - current_line_y) > 15:
            if line_texts:
                raw_lines.append(" ".join(line_texts))
            line_texts = [text]
            current_line_y = mid_y
        else:
            line_texts.append(text)

    if line_texts:
        raw_lines.append(" ".join(line_texts))

    return {"words": words, "raw_lines": raw_lines}


def _split_merged_lines(probe_data: dict[str, Any], ocr_words: list[dict[str, Any]],
                          gap_ratio: float = 1.6) -> list[dict[str, Any]]:
    """对合并行（高度 ≥ gap_ratio × 中位行高）按 OCR 词 y 坐标拆分。

    仅在 OCR 词级数据可用时执行拆分。
    """
    lines = probe_data.get("lines", [])
    if not lines or not ocr_words:
        return lines

    # 计算中位行高（R24 改动1B: 样本<3 时行高中位数不可信 —— 单条巨行会以自身
    # 为中位数导致永远拆不开，改用 OCR 词高中位数；词高也拿不到退回画布高度 2%）
    heights = [ln["y"][1] - ln["y"][0] for ln in lines if ln["y"][1] > ln["y"][0]]
    if len(heights) >= 3:
        median_h = statistics.median(heights)
    else:
        word_heights = [w["bbox"][3] - w["bbox"][1] for w in ocr_words
                        if w["bbox"][3] > w["bbox"][1]]
        median_h = (statistics.median(word_heights) if word_heights
                    else probe_data.get("height", 0) * 0.02)

    split_lines = []
    for line in lines:
        y0, y1 = line["y"]
        line_h = y1 - y0

        if line_h < median_h * gap_ratio:
            split_lines.append(line)
            continue

        # 找到落在本行 y 范围内的 OCR 词
        line_words = [w for w in ocr_words
                      if y0 - 5 <= (w["bbox"][1] + w["bbox"][3]) / 2 <= y1 + 5]
        if len(line_words) < 2:
            split_lines.append(line)
            continue

        # 按 y 中心聚类（gap > median_h * 0.5 则新簇）
        line_words.sort(key=lambda w: (w["bbox"][1] + w["bbox"][3]) / 2)
        clusters = [[line_words[0]]]
        for w in line_words[1:]:
            prev_mid = (clusters[-1][-1]["bbox"][1] + clusters[-1][-1]["bbox"][3]) / 2
            cur_mid = (w["bbox"][1] + w["bbox"][3]) / 2
            if cur_mid - prev_mid > median_h * 0.5:
                clusters.append([w])
            else:
                clusters[-1].append(w)

        if len(clusters) <= 1:
            split_lines.append(line)
            continue

        # 拆分为多个子行
        for cluster in clusters:
            cy0 = min(w["bbox"][1] for w in cluster)
            cy1 = max(w["bbox"][3] for w in cluster)
            cx0 = min(w["bbox"][0] for w in cluster)
            cx1 = max(w["bbox"][2] for w in cluster)
            text = " ".join(w["text"] for w in sorted(cluster, key=lambda w: w["bbox"][0]))
            words_list = [{"text": w["text"], "bbox": w["bbox"], "conf": w["conf"]}
                          for w in sorted(cluster, key=lambda w: w["bbox"][0])]
            split_lines.append({
                "n": 0,  # 稍后重编号
                "y": [int(cy0), int(cy1)],
                "x": [int(cx0), int(cx1)],
                "text": text,
                "words": words_list,
                "_from_split": True
            })

    # 重编号
    for i, line in enumerate(split_lines):
        line["n"] = i + 1

    return split_lines


def merge_ocr_with_probe(probe_data: dict[str, Any], ocr_data: dict[str, Any]
                        ) -> dict[str, Any]:
    """将 OCR 词级数据合并到 probe 行坐标中。"""
    if "error" in ocr_data:
        return probe_data

    words = ocr_data.get("words", [])
    if not words:
        return probe_data

    for line in probe_data.get("lines", []):
        y0, y1 = line["y"]
        line_words = []
        for w in words:
            wy0, wy1 = w["bbox"][1], w["bbox"][3]
            w_mid = (wy0 + wy1) / 2
            if y0 - 5 <= w_mid <= y1 + 5:
                line_words.append(w)

        line_words.sort(key=lambda w: w["bbox"][0])

        if line_words:
            line["text"] = " ".join(w["text"] for w in line_words)
            line["words"] = [
                {"text": w["text"], "bbox": w["bbox"], "conf": w["conf"]}
                for w in line_words
            ]

    return probe_data


# ── CMD 提示符正则（OCR 模式权威分类，支持 PS 前缀/UNC/宽路径） ──
_PS_PREFIX = r'(?:PS\s+)?'
_DRIVE = r'(?:[A-Za-z]:|\\\\[^\\\s]+\\[^\\\s]+)'
_CMD_PROMPT_RE = re.compile(
    r'^\s*' + _PS_PREFIX + _DRIVE + r'.{0,60}?>\s*\S', re.IGNORECASE
)
_CMD_PROMPT_SHORT_RE = re.compile(
    r'^\s*' + _PS_PREFIX + _DRIVE + r'.{0,60}?>\s*$', re.IGNORECASE
)


def _classify_roles_ocr(lines: list[dict[str, Any]], img_w: int) -> None:
    """基于 OCR 文本的角色分类（OCR 模式权威路径）。"""
    for line in lines:
        text = line.get("text", "").strip()

        line_w = line["x"][1] - line["x"][0]
        if line_w > img_w * 0.9:
            line["role"] = "other"
            continue

        if not text:
            line["role"] = "other"
            continue

        if _CMD_PROMPT_RE.search(text):
            line["role"] = "cmdline"
            continue

        if _CMD_PROMPT_SHORT_RE.search(text):
            line["role"] = "cmdline"
            continue

        line["role"] = "output"


def _classify_roles_heuristic(lines: list[dict[str, Any]], img_w: int) -> None:
    """像素启发式角色分类（无 OCR 降级参考）。

    规则3 已移除（segs≥3 不再直接判 cmdline，版本输出行也会命中）。
    """
    if not lines:
        return

    for i, line in enumerate(lines):
        y0, y1 = line["y"]
        x0, x1 = line["x"]
        line_w = x1 - x0
        density = line["_density"]
        segs = line["_segs"]

        if line_w > img_w * 0.9 or density > 0.50:
            line["role"] = "other"
            continue

        if density > 0.40 and segs <= 2:
            line["role"] = "output"
            continue

        # 旧规则3（segs≥3→cmdline）已移除：版本输出行等长输出也会 segs≥3

        # 短命令行：窄行+左对齐+紧跟 cmdline
        left_aligned = x0 <= 30
        if (left_aligned and 0.20 <= density <= 0.38 and 30 < line_w < 200
                and i > 0 and lines[i - 1].get("role") == "cmdline"):
            gap = y0 - lines[i - 1]["y"][1]
            if gap <= 30:
                line["role"] = "cmdline"
                continue

        line["role"] = "output"

    for line in lines:
        line.pop("_density", None)
        line.pop("_segs", None)


def find_text_bbox(img_path: str, target_text: str, threshold: int = 30,
                      case_sensitive: bool = False) -> dict[str, Any]:
    """在图像中查找包含指定文本特征的区域。"""
    data = probe_image(img_path, threshold)
    target = target_text if case_sensitive else target_text.lower()

    for line in data["lines"]:
        compare_text = line["text"] if case_sensitive else line["text"].lower()
        if target in compare_text:
            return {"found": True, "bbox": [line["x"][0], line["y"][0], line["x"][1], line["y"][1]]}

    return {"found": False, "bbox": None}


def _build_parser(args: None = None) -> argparse.ArgumentParser:
    """Build argparse parser."""
    parser = argparse.ArgumentParser(description="图像坐标探测")
    parser.add_argument("img", help="图像文件路径")
    parser.add_argument("--json", action="store_true", help="输出JSON格式（默认即JSON）")
    parser.add_argument("--threshold", type=int, default=30, help="前景像素阈值(0-255)")
    parser.add_argument("--find", type=str, default=None, help="查找匹配指定文本特征的区域")
    parser.add_argument("--min-height", type=int, default=None, help="最小行高(像素)，未指定时自适应")
    parser.add_argument("--char-gap", type=int, default=None, help="字符间最大间隔(像素)，未指定时自适应")
    parser.add_argument("--ocr", action="store_true", help="启用OCR（需rapidocr-onnxruntime）")
    parser.add_argument("--out", type=str, default=None,
                        help="输出JSON落盘路径（UTF-8，与stdout同内容）。命名约定: <image去扩展名>.probe.json")
    parser.add_argument("--out-auto", action="store_true",
                        help="自动按命名约定生成输出路径: <image去扩展名>.probe.json（如 shot.png → shot.probe.json）")
    parser.add_argument("--region", type=str, default=None,
                        help="探测区域 x0,y0,x1,y1（全图探测+OCR，"
                             "按区域过滤行，坐标保持原图坐标系）")
    parser.add_argument("--devtools-region", type=str, default=None, metavar="REGIONS",
                        help="联动: 只探测 DevTools 面板内部子区域，逗号组合 request|detail|preview。"
                             "rect 只来自 --from-debug 或 --rects-json，缺失报 REGION_NOT_AVAILABLE 非零退出。"
                             "配合 --ocr 用于证明 Preview 真的渲染出响应体")
    parser.add_argument("--from-debug", type=str, default=None, metavar="JSON",
                        help="--devtools-region 的 rect 来源：secbrowser 合成截图返回体（文件路径或内联 JSON）")
    parser.add_argument("--rects-json", type=str, default=None, metavar="JSON",
                        help="--devtools-region 的 rect 来源：直接给 rect"
                             "（文件路径或内联 JSON）。与 --from-debug 二选一")
    parser.add_argument("--no-cache", action="store_true", help="Skip probe cache (force re-probe)")
    return parser


def _resolve_adaptive_params(args: argparse.Namespace) -> tuple[int, int]:
    """Adaptive min_height/char_gap from first-pass line heights (P1-19)."""
    # P1-19: 自适应参数（未显式指定时推导）
    min_height = args.min_height if args.min_height is not None else 4
    char_gap = args.char_gap if args.char_gap is not None else 8
    if args.min_height is None and args.char_gap is None and not args.find:
        # 首轮探测取行高中位数，推导参数
        try:
            first_pass = probe_image(args.img, args.threshold, 2, 2)
            heights = [ln["y"][1] - ln["y"][0] for ln in first_pass.get("lines", [])
                       if ln["y"][1] > ln["y"][0]]
            if heights:
                median_h = statistics.median(heights)
                min_height = max(2, int(median_h * 0.35))
                char_gap = max(4, int(median_h * 0.4))
        except Exception as _e:
            _log.info('行高统计失败，用默认阈值' + ": %r", _e)
    return min_height, char_gap


def _run_probe(args: argparse.Namespace, min_height: int, char_gap: int,
                 region_boxes: list[Any] | None = None) -> dict[str, Any]:
    """Find/cache/probe/OCR/region flow -> result dict.

    region_boxes: 联动子区域 rect 表（devtools_rects.resolve_regions 结果），
    与 --region 的单框过滤可共存，各自独立裁剪。
    """
    if args.find:
        result = find_text_bbox(args.img, args.find, args.threshold)
    else:
        # A6: check probe cache before running
        cached_result = None
        if not args.no_cache and not args.region and not region_boxes:
            cached_result, _ = load_probe_cache(args.img, ocr=args.ocr)
        if cached_result is not None:
            result = cached_result
            # Older cache entries may lack ocr_status — backfill for gates.
            if args.ocr and "ocr_status" not in result and "ocr_error" not in result:
                result["ocr_status"] = "ok" if result.get("lines") else "empty"
        else:
            # --region: full-image probe, region-filter lines
            region_box = None
            if args.region:
                try:
                    rx0, ry0, rx1, ry1 = [int(v) for v in args.region.split(",")]
                    region_box = (rx0, ry0, rx1, ry1)
                except Exception as e:
                    print(json.dumps({"error": f"--region parse failed: {e}"}), file=sys.stderr)
                    sys.exit(1)

            result = probe_image(args.img, args.threshold, min_height, char_gap)

            if "lines" in result:
                ocr_words = None
                if args.ocr:
                    ocr_data = ocr_image(args.img)
                    if "error" in ocr_data:
                        result["ocr_error"] = ocr_data["error"]
                        result["role_mode"] = "heuristic"
                        _classify_roles_heuristic(result["lines"], result["width"])
                    else:
                        ocr_words = ocr_data.get("words", [])
                        result["lines"] = _split_merged_lines(result, ocr_words)
                        result = merge_ocr_with_probe(result, ocr_data)
                        _classify_roles_ocr(result["lines"], result["width"])
                        result["role_mode"] = "ocr"
                        # R24 改动3: 顶层词表（含未归入任何行的 OCR 词），供 gate 词级回退
                        result["words"] = ocr_words
                else:
                    result["role_mode"] = "heuristic"
                    _classify_roles_heuristic(result["lines"], result["width"])

                if region_box:
                    result["region"] = list(region_box)
                    rx0, ry0, rx1, ry1 = region_box
                    result["lines"] = [
                        ln for ln in result["lines"]
                        if ln["y"][0] < ry1 and ln["y"][1] > ry0
                        and ln["x"][0] < rx1 and ln["x"][1] > rx0
                    ]
                if region_boxes:
                    # 联动子区域：命中任一子区域即保留（坐标仍为原图坐标系）
                    result["devtools_regions"] = region_boxes

                    def _in_any(line: dict[str, Any]) -> bool:
                        for r in region_boxes:
                            bx0, by0, bx1, by1 = r["bbox"]
                            if (line["y"][0] < by1 and line["y"][1] > by0
                                    and line["x"][0] < bx1 and line["x"][1] > bx0):
                                return True
                        return False

                    result["lines"] = [ln for ln in result["lines"] if _in_any(ln)]

            # R12: expose OCR status so downstream gates can tell
            # "image has no text" apart from "OCR produced nothing usable".
            if args.ocr:
                if "ocr_error" in result:
                    result["ocr_status"] = "error"
                else:
                    result["ocr_status"] = "ok" if result.get("lines") else "empty"
                    result["ocr_engine"] = "rapidocr"
                    confs = [w.get("conf") for w in (ocr_words or [])
                             if w.get("conf") is not None]
                    if confs:
                        result["ocr_conf_mean"] = sum(confs) / len(confs)

            # A6: save to cache (skip region-filtered results, as cache stores full-image data)
            if not args.region and not region_boxes:
                save_probe_cache(args.img, result, ocr=args.ocr)
    return result


def _resolve_devtools_regions(args: argparse.Namespace) -> list[Any] | None:
    """联动: 解析 --devtools-region 的 rect（复用 annotate 同一套解析层）。"""
    from vulnshot.core import devtools_rects as _dr
    try:
        regions = _dr.parse_region_spec(args.devtools_region)
        return _dr.resolve_regions(regions, args.from_debug, args.rects_json)
    except _dr.RegionNotAvailableError as _e:
        print(json.dumps(_dr.error_payload(_e), ensure_ascii=False, indent=2),
              file=sys.stderr)
        sys.exit(3)
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as _e:
        print(json.dumps({"ok": False, "error": "DEVTOOLS_REGION_ARG_INVALID",
                          "message": str(_e)}, ensure_ascii=False, indent=2),
              file=sys.stderr)
        sys.exit(2)


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()

    if not os.path.isfile(args.img):
        print(json.dumps({"error": f"文件不存在: {args.img}"}), file=sys.stderr)
        sys.exit(1)

    region_boxes = None
    if args.devtools_region:
        region_boxes = _resolve_devtools_regions(args)
        if not args.ocr:
            print(json.dumps({"info": "devtools_region_without_ocr",
                              "message": "--devtools-region 建议配合 --ocr 使用，"
                                         "否则只能证明区域存在，无法证明响应体已渲染"},
                             ensure_ascii=False), file=sys.stderr)

    min_height, char_gap = _resolve_adaptive_params(args)
    result = _run_probe(args, min_height, char_gap, region_boxes=region_boxes)

    if region_boxes:
        # 子区域内文本拼接：用于人工/脚本判断"Preview 是否真渲染出响应体"
        texts = [ln.get("text", "") for ln in result.get("lines", [])]
        result["devtools_region_text"] = "\n".join(t for t in texts if t)
        result["devtools_region_line_count"] = len([t for t in texts if t])
        if args.ocr:
            # 空 Preview：rect 可得但内容空 —— 不得误报成功
            result["devtools_region_ocr_status"] = (
                "ok" if result["devtools_region_line_count"] else "empty")
            result["devtools_region_has_content"] = bool(
                result["devtools_region_line_count"])

    # A2: source identity contract - hash + size
    result["source_hash"] = compute_image_hash(args.img)
    result["source_size"] = get_image_size(args.img)

    print(json.dumps(result, ensure_ascii=False, indent=2))

    out_path = args.out
    if args.out_auto and not out_path:
        # T3: 与 annotate/gate 的 stem 约定对齐（shot.probe.json，非 shot.png.probe.json）
        out_path = os.path.splitext(args.img)[0] + ".probe.json"
    if out_path:
        dump_json(out_path, result)


if __name__ == "__main__":
    main()