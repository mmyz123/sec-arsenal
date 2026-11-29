#!/usr/bin/env python3
"""annotate_pii.py - split from annotate.py (R20): PII suggest cluster.

suggest_pii + probe/OCR alignment helpers; all re-exported by annotate.py.
"""
if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import json
import os
import re
import sys

from vulnshot.core.utils import (
    DEFAULT_FONT,
    run,
)
from vulnshot.infra.log import get_logger as _get_logger
from vulnshot.infra.paths import ROOT as _PROJECT_ROOT

_log = _get_logger(__name__)


def _fetch_probe_lines(img_path):
    """Fetch probe lines via probe.py --ocr (empty list on failure)."""
    # 1. 获取 probe 行坐标（用 --ocr 取真实文本）
    probe_data = {"lines": []}
    try:
        r = run([sys.executable, os.path.join(_PROJECT_ROOT, "probe.py"), img_path, "--ocr"], timeout=30)
        probe_data = json.loads(r.stdout)
    except Exception as _e:
        _log.warning('OCR probe 回退获取失败' + ": %r", _e)

    probe_lines = probe_data.get("lines", [])
    return probe_lines


def _read_text_file(text_file):
    """Read terminal output file lines; returns (lines, error_message)."""
    try:
        with open(text_file, encoding="utf-8") as f:
            text_lines = [ln.rstrip("\n\r") for ln in f.readlines()]
        return text_lines, None
    except Exception as e:
        return None, f"读取文本文件失败: {e}"


def _align_text_to_probe(text_lines, probe_lines):
    """Strip prompt prefixes and align text lines to probe lines (ratio>=0.6)."""
    import difflib
    # 3. 预处理 probe 行：提取纯文本（去提示符前缀）
    _PROMPT_RE = re.compile(r'^[A-Za-z]:.{0,3}[^>]*>\s*')
    probe_stripped = []  # [(stripped_text, probe_line)]
    for pl in probe_lines:
        raw = pl.get("text", "").strip()
        stripped = _PROMPT_RE.sub('', raw).strip()
        probe_stripped.append((stripped, pl))

    # 4. 对齐：文本行 ↔ probe 行内容匹配
    alignment_map = {}  # text_idx → probe_line
    matched_count = 0
    unmatched_indices = []

    for ti, tl in enumerate(text_lines):
        if not tl.strip():
            continue
        # 去提示符前缀
        tl_stripped = _PROMPT_RE.sub('', tl).strip()
        if not tl_stripped:
            continue

        best_ratio = 0.0
        best_pl = None
        for stripped, pl in probe_stripped:
            if not stripped:
                continue
            # 精确包含
            if tl_stripped in stripped or stripped in tl_stripped:
                ratio = 0.95
            else:
                ratio = difflib.SequenceMatcher(None, tl_stripped, stripped).ratio()
            if ratio > best_ratio:
                best_ratio = ratio
                best_pl = pl

        if best_ratio >= 0.6 and best_pl is not None:
            alignment_map[ti] = best_pl
            matched_count += 1
        else:
            unmatched_indices.append(ti + 1)  # 1-based
    return alignment_map, matched_count, unmatched_indices


def _estimate_char_width(text_lines, alignment_map):
    """Estimate char pixel width from an aligned cmdline probe line."""
    # 5. 估算字符宽度（从 cmdline 行实测，用文本文件行宽）
    char_width = 10
    # 找一个 cmdline probe 行，用其 x 宽度 / 文本文件对应行长度
    for ti, tl in enumerate(text_lines):
        pl = alignment_map.get(ti)
        if pl and pl.get("role") == "cmdline":
            line_px_w = pl["x"][1] - pl["x"][0]
            if line_px_w > 0 and len(tl) > 5:
                char_width = max(6, min(20, line_px_w // len(tl)))
                break
    return char_width


def _pii_patterns():
    """PII regex patterns: (pattern, type, reason) triples."""
    # 6. PII 正则模式
    patterns = [
        (r'https?://[^\s"\'<>]+', "url", "URL"),
        (r'(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)',
         "ip", "IPv4 地址"),
        (r'[A-Za-z]:\\(?:Users|Home|Documents)\\[^\s:]+', "path", "Windows 用户路径"),
        (r'(?<![A-Za-z0-9:\\])[A-Za-z][A-Za-z0-9\-_]{2,31}\\[A-Za-z0-9][A-Za-z0-9\-_.]{0,30}(?![\w\\])',
         "identity", "主机\\用户名"),
        (r'(?<!\d)1[3-9]\d{9}(?!\d)', "phone", "手机号码"),
        (r'(?:Bearer|Token|Authorization)[\s:=]+[A-Za-z0-9\-._~+/]+=*', "token", "认证令牌"),
        (r'(?:(?:ey[A-Za-z0-9\-._~+/]{20,}=?=?|[A-Za-z0-9\-._~+/]{32,}))', "token", "令牌/密钥"),
        (r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', "email", "邮箱地址"),
        (r'(?<!\d)\d{17}[\dXx](?!\d)', "idcard", "身份证号"),
    ]
    return patterns


def _normalize_ocr_pii(text):
    """NFKC + confusable normalization for PII substring matching."""
    import unicodedata
    t = unicodedata.normalize("NFKC", text)
    t = t.replace("\\", "1").replace("|", "1")
    t = t.replace("，", ",").replace("。", ".").replace("：", ":")
    t = t.replace("（", "(").replace("）", ")")
    return t


def _scan_pii_lines(text_lines, probe_lines, alignment_map, patterns, pii_skip, char_width):
    """Line-by-line PII scan with probe verification; returns (suggestions, dropped)."""
    suggestions = []
    dropped = []
    # 7. 逐行扫描文本，匹配 PII
    for text_idx, text_line in enumerate(text_lines):
        if not text_line.strip():
            continue

        probe_line = alignment_map.get(text_idx)
        if probe_line is not None:
            line_y0, line_y1 = probe_line["y"]
            line_x0, line_x1 = probe_line["x"]
            line_text = probe_line.get("text", "")
        else:
            # 未对齐行：用 probe 行 y 坐标（按行序）+ 文本文件行宽估算
            if text_idx < len(probe_lines):
                pl_fallback = probe_lines[text_idx]
                line_y0, line_y1 = pl_fallback["y"]
                line_x0, line_x1 = pl_fallback["x"]
                line_text = pl_fallback.get("text", "")
            else:
                continue  # probe 行不够，跳过

        # 前导空格修正：lstrip 后用 probe 行实际起点 + 首个非空字符偏移
        text_lstripped = text_line.lstrip()
        leading_spaces = len(text_line) - len(text_lstripped)
        # 用 probe 文本估算首个非空字符的 x 偏移
        probe_norm = _normalize_ocr_pii(line_text)
        first_non_space = -1
        for ci, ch in enumerate(probe_norm):
            if ch.strip():
                first_non_space = ci
                break
        if first_non_space < 0:
            first_non_space = 0
        # 修正后的行起始 x
        adjusted_x0 = line_x0 + first_non_space * char_width

        # 用文本文件行实测宽度估算字符宽（probe OCR 文本可能 garbled）
        line_char_width = char_width
        line_px_w = line_x1 - adjusted_x0
        if line_px_w > 0 and len(text_lstripped) > 5:
            line_char_width = max(6, min(20, line_px_w // len(text_lstripped)))

        for pattern, pii_type, reason in patterns:
            for match in re.finditer(pattern, text_line):
                matched_text = match.group()
                if matched_text in pii_skip:
                    continue
                if pii_type == "ip" and (matched_text.startswith("0.0.0.0") or matched_text.startswith("127.")):
                    continue
                if pii_type == "path" and (
                        "VulnShot" in matched_text or "python" in matched_text.lower()
                        or ">" in matched_text):
                    continue
                if pii_type == "identity":
                    prefix = text_line[:match.start()]
                    if re.search(r'[A-Za-z]:[/\\]', prefix[-5:]) if len(prefix) >= 5 else False:
                        continue

                # 校验：PII 文本必须真实存在于 probe OCR 文本中（归一化后子串匹配）
                probe_norm_line = _normalize_ocr_pii(line_text)
                pii_norm = _normalize_ocr_pii(matched_text)
                if pii_norm not in probe_norm_line:
                    # 宽松匹配：去掉分隔符后再试
                    pii_loose = re.sub(r'[\s.\-:/\\]', '', pii_norm)
                    probe_loose = re.sub(r'[\s.\-:/\\]', '', probe_norm_line)
                    if pii_loose not in probe_loose:
                        dropped.append({
                            "text_line": text_idx + 1,
                            "pii": matched_text[:40],
                            "reason": "probe OCR 文本中未找到该 PII"
                        })
                        continue

                # 用 lstrip 后的文本计算字符偏移
                char_start = match.start() - leading_spaces
                char_end = match.end() - leading_spaces
                char_start = max(0, char_start)
                char_end = max(0, char_end)
                px_start = adjusted_x0 + char_start * line_char_width
                px_end = adjusted_x0 + char_end * line_char_width
                px_start = max(line_x0, min(px_start, line_x1))
                px_end = max(line_x0, min(px_end, line_x1))

                if px_end - px_start < 10:
                    continue

                # 同行去重
                overlap = False
                for existing in suggestions:
                    eb = existing["bbox"]
                    if eb[1] == line_y0:
                        e_cs = (eb[0] - line_x0) / max(1, line_char_width)
                        e_ce = (eb[2] - line_x0) / max(1, line_char_width)
                        if e_cs <= char_start and char_end <= e_ce + 1:
                            overlap = True
                            break
                if overlap:
                    continue

                suggestions.append({
                    "type": "mosaic",
                    "locate": "coord",
                    "bbox": [int(px_start), int(line_y0), int(px_end), int(line_y1)],
                    "reason": f"{reason}: {matched_text[:30]}{'...' if len(matched_text) > 30 else ''}"
                })
    return suggestions, dropped


def suggest_pii(img_path, text_file, font_path=DEFAULT_FONT, pii_skip=None):
    """自动扫描 PII 并输出建议标注。

    对齐策略：probe --ocr 取真实文本行，对每行文本文件内容做内容匹配
    （去提示符前缀 + difflib.SequenceMatcher ratio≥0.6），命中则用该 probe 行的 y 范围。
    兜底：按字符宽度估算坐标。宁可漏报不许错位。

    Args:
        img_path: 截图路径
        text_file: 终端输出的文本文件（UTF-8）
        font_path: 字体路径（用于估算字符宽度）
        pii_skip: 可选，跳过的精确值集合

    Returns:
        dict: {"suggestions":[...], "alignment":{"text_lines":N,"probe_lines":M,"matched":K,"unmatched":[...]}}
    """
    if pii_skip is None:
        pii_skip = set()

    # 1. 获取 probe 行坐标（用 --ocr 取真实文本）
    probe_lines = _fetch_probe_lines(img_path)
    if not probe_lines:
        return {"suggestions": [], "error": "probe 未检测到文本行", "alignment": {}}

    # 2. 读取文本文件
    text_lines, read_err = _read_text_file(text_file)
    if read_err:
        return {"suggestions": [], "error": read_err, "alignment": {}}

    # 3./4. 预处理 probe 行并做内容对齐
    alignment_map, matched_count, unmatched_indices = _align_text_to_probe(text_lines, probe_lines)

    # 5. 估算字符宽度（从 cmdline 行实测，用文本文件行宽）
    char_width = _estimate_char_width(text_lines, alignment_map)

    # 6. PII 正则模式
    patterns = _pii_patterns()

    # 7. 逐行扫描文本，匹配 PII
    suggestions, dropped = _scan_pii_lines(
        text_lines, probe_lines, alignment_map, patterns, pii_skip, char_width)
    # 计算覆盖率
    non_empty_text_lines = sum(1 for tl in text_lines if tl.strip())
    coverage = matched_count / max(1, non_empty_text_lines)

    alignment = {
        "text_lines": len(text_lines),
        "probe_lines": len(probe_lines),
        "matched": matched_count,
        "unmatched": unmatched_indices,
        "dropped": dropped,
        "coverage": round(coverage, 3),
    }
    result = {
        "suggestions": suggestions,
        "count": len(suggestions),
        "alignment": alignment,
        "_probe_lines": probe_lines,
        "dropped": dropped,
    }
    if coverage < 0.5:
        result["warning"] = "文本与截图可能不同源，建议核对"
    return result
