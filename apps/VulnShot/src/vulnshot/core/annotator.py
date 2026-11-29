"""Annotator render engine (S7: split out of annotate.py, logic verbatim)."""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
from typing import Any

from PIL import Image, ImageDraw

from vulnshot.core.annot_draw import DrawMixin
from vulnshot.core.annot_layout import LayoutMixin
from vulnshot.core.annot_styling import (
    DEFAULT_COLOR,
    DEFAULT_FONT_SIZE,
    DEFAULT_LABEL_BG,
    DEFAULT_STROKE,
)
from vulnshot.core.utils import (
    DEFAULT_FONT,
    check_annotation_coverage,
    compute_image_hash,
    content_hash,
    get_text_bbox,
    hex_to_rgb,
    load_font,
    overlap_area,
    run,
)
from vulnshot.infra.log import get_logger as _get_logger
from vulnshot.infra.paths import ROOT as _PROJECT_ROOT

_log = _get_logger(__name__)

class Annotator(DrawMixin, LayoutMixin):
    def __init__(self: object, img_path: str, font_path: str = DEFAULT_FONT,
                 self_check: bool = True, band_height: int = 0,
                 label_bg: str = DEFAULT_LABEL_BG) -> None:
        self.img_path = os.path.abspath(img_path)
        # `img`/`draw` are released after rendering (annotate.main sets them to
        # None to halve peak RGBA memory), so they must be optional.
        self.img: Image.Image | None = Image.open(img_path).convert("RGBA")
        self.w, self.h = self.img.size
        self.font_path = font_path
        self._placed_boxes = []
        self._probe_lines = []
        self._last_rendered = {}
        self._self_check_enabled = self_check
        self._self_check: dict[str, Any] | None = None
        # A4: caption band - all desc text goes here instead of on source image
        self._band_height = band_height  # 0 = disabled (backward compat)
        self._replay_hash = None  # A5: deterministic replay hash
        self._version_stamp = None  # A5: version stamp for output
        self._band_labels = []  # [(num, desc, color)] collected during render
        self.overlay = Image.new("RGBA", self.img.size, (0, 0, 0, 0))
        self.draw: ImageDraw.ImageDraw | None = ImageDraw.Draw(self.overlay)
        self._badge_counter = 0
        self._probe_error = None
        self._label_bg = label_bg  # T1: halo|light40|solid|none
        # P0-1: rendered geometry — single source of truth for verify.py
        self._rendered_geom = []
        # Set by annotate.py after construction: the probe sidecar that actually
        # took effect (manifest reuse) and any devtools region boxes to draw.
        self._probe_path_used: str | None = None
        self._devtools_regions: list[dict[str, Any]] | None = None
        # Detect background luminance for adaptive annotation color
        self._bg_luminance = self._detect_bg_luminance()

    def save(self: object, out_path: str) -> str:
        """Merge layers and save. If band mode, expand canvas and render caption band."""
        result = Image.alpha_composite(self.img, self.overlay)
        # A4: render caption band if enabled
        if self._band_height > 0 and self._band_labels:
            result = self._render_band(result)
        if out_path.lower().endswith((".jpg", ".jpeg")):
            result = result.convert("RGB")
        result.save(out_path)
        # A5: stamp version after save
        if self._replay_hash:
            self._stamp_version(out_path, self._replay_hash)
        return str(out_path)

    def _render_band(self: object, base_img: object) -> object:
        """A4: Render caption band below source image. Returns expanded image."""
        if not isinstance(base_img, Image.Image):
            raise TypeError("base_img must be a PIL.Image.Image")
        band_h = self._band_height
        src_w, src_h = base_img.size
        # Create new canvas: source + band
        canvas = Image.new("RGBA", (src_w, src_h + band_h), (32, 32, 32, 255))
        canvas.paste(base_img, (0, 0))
        draw = ImageDraw.Draw(canvas)
        # Divider line
        draw.line([(0, src_h), (src_w, src_h)], fill=(100, 100, 100, 255), width=1)
        # Render each label in the band
        font = load_font(self.font_path, 16)
        y_cursor = src_h + 6
        x_cursor = 10
        max_x = src_w - 10
        for num, desc, color in self._band_labels:
            label_text = f"#{num} {desc}" if num else desc
            tb = get_text_bbox(draw, label_text, font)
            tw = tb[2] - tb[0]
            th = tb[3] - tb[1]
            # Wrap to next line if too wide
            if x_cursor + tw > max_x and x_cursor > 10:
                x_cursor = 10
                y_cursor += th + 6
            if y_cursor + th > src_h + band_h:
                break  # band full
            draw.text((x_cursor, y_cursor), label_text, fill=(*color, 255), font=font)
            x_cursor += tw + 16
        return canvas

    def render(self: object, annotations: object, probe_lines: object=None) -> Image.Image:
        """渲染所有标注，返回渲染信息列表"""
        probe_ok = True
        probe_error = None
        if probe_lines:
            self._probe_lines = probe_lines
        elif not self._probe_lines and not self._load_probe_cache(warn_on_mismatch=True):
            # 无缓存，自取 probe
            try:
                probe_data = self._self_fetch_probe()
                self._probe_lines = probe_data.get("lines", [])
            except (OSError, ValueError, subprocess.SubprocessError):
                # json/IO/subprocess failures only; anything else is a real bug
                probe_ok = False
                probe_error = self._probe_error or "未知错误"
        if self._probe_error:
            probe_ok = False
            probe_error = self._probe_error
        rendered = []
        for idx, ann in enumerate(annotations):
            ann_type = ann.get("type", "rect")
            method = getattr(self, f"draw_{ann_type}", None)
            self._last_rendered = {}
            self._current_num = idx + 1  # A4: track current annotation number for band labels
            # A7: resolve declarative locate selectors (dict form)
            locate_resolved = True
            if isinstance(ann.get("locate"), dict):
                loc = ann.get("locate", {})
                by = loc.get("by", "")
                # Defensive: if by:"word" but probe lacks words, auto-retry with OCR
                if by == "word" and self._probe_lines:
                    has_words = any(L.get("words") for L in self._probe_lines)
                    if not has_words:
                        _log.warning("[WARN] by:word requires OCR probe (no words in cache), retrying with --ocr")
                        try:
                            probe_data = self._probe(ocr=True)
                            self._probe_lines = probe_data.get("lines", [])
                        except (OSError, ValueError, subprocess.SubprocessError) as _e:
                            _log.warning('OCR probe 自取失败，by:word 降级' + ": %r", _e)
                locate_resolved = self._resolve_locate_selector(ann)
                if not locate_resolved:
                    info = {"n": idx + 1, "type": ann_type, "locate_failed": True,
                            "locate_selector": loc, "reason": "selector did not match any probe data"}
                    rendered.append(info)
                    continue
            elif ann.get("locate") == "line" and ann.get("type") not in ("line", "highlight"):
                locate_resolved = self._resolve_line_locate(ann)
                if not locate_resolved:
                    info = {"n": idx + 1, "type": ann_type, "locate_failed": True,
                            "reason": "line locate did not match"}
                    rendered.append(info)
                    continue
            if method:
                method(ann)
            else:
                _log.warning(f"[WARN] 未知标注类型: {ann_type}")
            # 从 draw_* 方法收集渲染信息
            info = {"n": idx + 1, "type": ann_type}
            info.update(self._last_rendered)
            rendered.append(info)
        self._rendered = rendered
        self._rendered_geom_final = list(self._rendered_geom)  # P0-1: snapshot for manifest
        # Track locate failures for status reporting
        self._locate_failures = [r for r in rendered if r.get("locate_failed")]
        # Self-check: verify annotations don't cover probe text lines
        if getattr(self, "_self_check_enabled", True):
            self._self_check = check_annotation_coverage(
                annotations, rendered, self._probe_lines, self.w, self.h)
        else:
            self._self_check = None
        # Top-level probe status
        rendered_with_meta = {"rendered": rendered, "probe_ok": probe_ok}
        if probe_error:
            rendered_with_meta["probe_error"] = probe_error
        self._rendered_with_meta = rendered_with_meta
        return self.img

    # ── A3: Three-stage separation ──

    def resolve_annotations(self: object, annotations: object, probe_lines: object=None) -> list[dict[str, Any]]:
        """A3 Stage 1: Resolve probe + selectors → coordinates (no drawing)."""
        if probe_lines:
            self._probe_lines = probe_lines
        elif not self._probe_lines and not self._load_probe_cache(warn_on_mismatch=True):
            try:
                self._probe_lines = self._self_fetch_probe().get("lines", [])
            except (OSError, ValueError, subprocess.SubprocessError) as _e:
                _log.warning('probe 自取失败，locate 可能降级' + ": %r", _e)
        resolved = []
        for ann in annotations:
            ra = copy.deepcopy(ann)
            if isinstance(ra.get("locate"), dict):
                self._resolve_locate_selector(ra)
            elif ra.get("locate") == "line" and ra.get("type") not in ("line", "highlight"):
                self._resolve_line_locate(ra)
            resolved.append(ra)
        return resolved

    def validate_geometry(self: object, resolved_annotations: object) -> dict[str, Any]:
        """A3 Stage 2: Validate geometry without drawing → issues list."""
        issues = []
        warnings = []
        placed = []
        for idx, ann in enumerate(resolved_annotations):
            n = idx + 1
            t = ann.get("type", "rect")
            desc = ann.get("desc", f"#{n}")
            if t in ("rect", "ellipse", "mosaic", "blur", "highlight", "zoom"):
                bbox = ann.get("bbox")
                if not bbox or not isinstance(bbox, list) or len(bbox) != 4:
                    issues.append(f"[{desc}] {t} missing/invalid bbox")
                    continue
                x0, y0, x1, y1 = bbox
                if x0 >= x1 or y0 >= y1:
                    issues.append(f"[{desc}] bbox degenerate: {bbox}")
                if x1 > self.w + 50 or y1 > self.h + 50:
                    warnings.append(f"[{desc}] bbox beyond image: {bbox}")
                for prev_n, prev_t, prev_b in placed:
                    if overlap_area(bbox, prev_b) > 0 and t != "zoom" and prev_t != "zoom":
                        warnings.append(f"[{desc}] overlaps [#{prev_n}]")
                placed.append((n, t, bbox))
            elif t == "arrow":
                tail = ann.get("tail") or ann.get("point")
                if not tail:
                    issues.append(f"[{desc}] arrow missing tail")
            elif t == "label":
                if not (ann.get("point") or ann.get("bbox")):
                    issues.append(f"[{desc}] label missing point/bbox")
            elif t == "line":
                if not ann.get("points") or len(ann["points"]) < 2:
                    issues.append(f"[{desc}] line needs >=2 points")
        return {"ok": len(issues) == 0, "issues": issues, "warnings": warnings}

    def render_resolved(self: object, resolved_annotations: object) -> list[dict[str, Any]]:
        """A3 Stage 3: Draw already-resolved annotations (no coordinate logic)."""
        rendered = []
        for idx, ra in enumerate(resolved_annotations):
            t = ra.get("type", "rect")
            method = getattr(self, f"draw_{t}", None)
            self._last_rendered = {}
            self._current_num = idx + 1
            if method:
                method(ra)
            info = {"n": idx + 1, "type": t}
            info.update(self._last_rendered)
            rendered.append(info)
        self._rendered = rendered
        return rendered

    def _compute_version_stamp(self: object, annotations: object) -> object:
        """A5: Compute deterministic version stamp from font + annotations."""
        parts = []
        parts.append(self.font_path or "")
        for ann in annotations:
            parts.append(json.dumps(ann, sort_keys=True, ensure_ascii=False))
        return content_hash("".join(parts), 16)

    def _stamp_version(self: object, out_path: str, stamp: str) -> None:
        """A5: Write .version.txt sidecar next to output image."""
        sidecar = out_path + ".version.txt"
        try:
            with open(sidecar, "w", encoding="utf-8") as f:
                f.write(f"vulnshot_stamp={stamp}\n")
                f.write(f"font={self.font_path or ''}\n")
                f.write(f"annotations={len(self._rendered or [])}\n")
        except OSError as _e:
            _log.warning('版本戳写入失败' + ": %r", _e)

    def _get_color(self: object, ann: object) -> object:
        """获取标注颜色，未指定时根据背景亮度自适应"""
        explicit = ann.get("color")
        if explicit:
            return hex_to_rgb(explicit)
        # 自适应：深底用亮色，浅底用深色
        if self._bg_luminance < 128:
            return hex_to_rgb(DEFAULT_COLOR)  # 深底 → 亮红
        else:
            return hex_to_rgb("#D00000")  # 浅底 → 深红

    def _detect_bg_luminance(self: object) -> object:
        """检测图像背景亮度（角点+中心采样取众数）"""
        try:
            from collections import Counter
            gray = self.img.convert("L")
            pixels = gray.load()
            samples = []
            # 角点采样
            for sy in [0, 1, self.h - 2, self.h - 1]:
                for sx in [0, 1, self.w - 2, self.w - 1]:
                    if 0 <= sy < self.h and 0 <= sx < self.w:
                        samples.append(pixels[sx, sy])
            # 中心采样
            cx, cy = self.w // 2, self.h // 2
            for dx in range(-2, 3):
                for dy in range(-2, 3):
                    px_c, py_c = cx + dx, cy + dy
                    if 0 <= py_c < self.h and 0 <= px_c < self.w:
                        samples.append(pixels[px_c, py_c])
            if samples:
                return Counter(samples).most_common(1)[0][0]
        except (OSError, ValueError) as _e:
            _log.info('背景色采样失败，回退默认' + ": %r", _e)
        return 0  # 默认深底

    def _get_font(self: object, ann: object) -> object:
        size = ann.get("font_size", DEFAULT_FONT_SIZE)
        return load_font(self.font_path, size)

    def _get_stroke(self: object, ann: object) -> object:
        return ann.get("stroke", DEFAULT_STROKE)

    # ── 辅助方法 ──

    def _load_probe_cache(self: object, warn_on_mismatch: bool) -> bool:
        """Read <img>.probe.json cache and store lines if source_hash matches.

        Single source of truth for the (previously duplicated) cache-read logic.
        Returns True if lines were loaded from cache. On hash mismatch, warns
        (when ``warn_on_mismatch``) and skips the cache.
        """
        base = os.path.splitext(self.img_path)[0]
        cache_file = base + ".probe.json"
        if not os.path.isfile(cache_file):
            return False
        try:
            with open(cache_file, encoding="utf-8") as cf:
                cache_data = json.load(cf)
            cache_hash = cache_data.get("source_hash")
            src_hash = compute_image_hash(self.img_path)
            if cache_hash and src_hash and cache_hash != src_hash:
                if warn_on_mismatch:
                    _log.warning(
                        f"[WARN] probe cache hash mismatch "
                        f"(cache={cache_hash[:12]}.. src={src_hash[:12]}..), skipping cache")
                return False
            self._probe_lines = cache_data.get("lines", [])
            return True
        except (OSError, ValueError) as _e:
            _log.info('probe 缓存读取失败' + ": %r", _e)
            return False

    def _self_fetch_probe(self: object, ocr: bool = False) -> dict[str, Any]:
        """Self-fetch probe lines when none are provided; returns raw probe data."""
        return self._probe(ocr=ocr)

    def _probe(self: object, ocr: bool = False) -> object:
        """获取probe数据"""
        tmp = tempfile.NamedTemporaryFile(suffix=".png", delete=False)
        self.img.save(tmp.name)
        tmp.close()
        try:
            cmd = [sys.executable, os.path.join(_PROJECT_ROOT, "probe.py"), tmp.name]
            if ocr:
                cmd.append("--ocr")
            r = run(cmd, timeout=10)
            if r.returncode != 0:
                err_msg = (r.stderr or r.stdout)[:200]
                _log.warning(f"[WARN] probe 自取失败: {err_msg}")
                self._probe_error = err_msg
                return {"lines": []}
            return json.loads(r.stdout)
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            err_msg = str(e)[:200]
            _log.warning(f"[WARN] probe 自取异常: {err_msg}")
            self._probe_error = err_msg
            return {"lines": []}
        finally:
            os.unlink(tmp.name)
