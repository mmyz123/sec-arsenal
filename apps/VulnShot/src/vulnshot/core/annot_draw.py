"""Rendering primitives (P2-6 split of core/annotator.py)."""
from __future__ import annotations

import json
import math
import sys

from PIL import Image, ImageDraw, ImageFilter

from vulnshot.core.annot_styling import (
    DEFAULT_LABEL_POS,
    DEFAULT_MOSAIC_BLOCK,
    DEFAULT_MOSAIC_STRENGTH,
    DEFAULT_OPACITY,
    DEFAULT_PADDING,
    MAX_ZOOM_PIXELS,
    _conflicts_with_line,
)
from vulnshot.core.utils import (
    clamp,
    get_text_bbox,
    label_position,
    load_font,
    overlap_area,
)
from vulnshot.infra.log import get_logger as _get_logger

_log = _get_logger(__name__)


class DrawMixin:
    def draw_rect(self: object, ann: object) -> None:
        self._draw_box_annotation(ann, shape="rect")

    # ── ellipse: 椭圆圈选 ──
    def draw_ellipse(self: object, ann: object) -> None:
        self._draw_box_annotation(ann, shape="ellipse")

    def _draw_box_annotation(self: object, ann: object, shape: str) -> None:
        """Shared renderer for rect/ellipse (same color/stroke/label logic)."""
        color = self._get_color(ann)
        stroke = self._get_stroke(ann)
        opacity = int(ann.get("opacity", DEFAULT_OPACITY) * 255)

        bbox = self._resolve_bbox(ann)
        if not bbox:
            return

        x0, y0, x1, y1 = bbox
        # 任务 E：折行源码整行包围（在 pad/绘制前扩展，几何随之更新）
        x0, y0, x1, y1 = self._expand_wrapped_box([x0, y0, x1, y1], ann)
        pad = ann.get("padding", DEFAULT_PADDING)
        px0, py0, px1, py1 = x0 - pad, y0 - pad, x1 + pad, y1 + pad

        if shape == "ellipse":
            self.draw.ellipse([px0, py0, px1, py1], outline=(*color, opacity), width=stroke)
        else:
            self.draw.rectangle([px0, py0, px1, py1], outline=(*color, opacity), width=stroke)

        # 标签
        desc = ann.get("desc", "")
        label_xy = None
        label_wh = None
        if desc:
            lx, ly = label_position([px0, py0, px1, py1], self.w, self.h, ann.get("label_pos", DEFAULT_LABEL_POS))
            font = self._get_label_font(ann)
            desc = self._truncate_label(desc)
            label_box = self._draw_label(desc, lx, ly, font, color, opacity, num=self._current_num)
            lw, lh = self._measure_label(desc, font)
            label_xy = [lx, ly]
            label_wh = [lw, lh]
            if label_box:
                self._rendered_geom.append(("label", label_box))

        self._placed_boxes.append([px0, py0, px1, py1])
        self._last_rendered = {"bbox": [x0, y0, x1, y1], "label_xy": label_xy, "label_wh": label_wh}
        self._rendered_geom.append(("rect", [px0, py0, px1, py1], stroke))  # P0-1

    # ── arrow: 箭头 ──
    def draw_arrow(self: object, ann: object) -> None:
        color = self._get_color(ann)
        stroke = self._get_stroke(ann)
        opacity = int(ann.get("opacity", DEFAULT_OPACITY) * 255)

        original_tail = None
        if ann.get("locate") == "coord":
            if "tail" in ann and "tip" in ann:
                tail, tip = ann["tail"], ann["tip"]
                original_tail = list(tail)
            elif "point" in ann:
                tip = ann["point"]
                tail = [tip[0] - 60, tip[1] - 40]
            else:
                return
        elif ann.get("locate") == "text":
            bbox = self._find_text_bbox(ann.get("target", ""))
            if not bbox:
                return
            # 从左上方指向文本中心
            cx = (bbox[0] + bbox[2]) // 2
            cy = (bbox[1] + bbox[3]) // 2
            tip = [cx, cy]
            tail = [cx - 80, cy - 60]
        else:
            return

        tx, ty = tail
        ex, ey = tip

        # 越界修正：把 tail 拉回画布内（tip 指向的证据点不动）
        tx_c = clamp(tx, 0, self.w - 1)
        ty_c = clamp(ty, 0, self.h - 1)
        tx, ty = tx_c, ty_c

        # 绘制箭身
        self.draw.line([tx, ty, ex, ey], fill=(*color, opacity), width=stroke)

        # 绘制箭头
        angle = math.atan2(ey - ty, ex - tx)
        arrow_len = 16
        arrow_angle = math.pi / 6
        for sign in [-1, 1]:
            ax = ex - arrow_len * math.cos(angle + sign * arrow_angle)
            ay = ey - arrow_len * math.sin(angle + sign * arrow_angle)
            self.draw.line([ex, ey, ax, ay], fill=(*color, opacity), width=stroke)

        desc = ann.get("desc", "")
        if desc:
            font = self._get_label_font(ann)
            label_box = self._draw_label(desc, tx, ty - 25, font, color, opacity, num=self._current_num)
            if label_box:
                self._rendered_geom.append(("label", label_box))

        tail_adjusted = original_tail is not None and [tx, ty] != original_tail
        rendered = {"tail": [tx, ty], "tip": [ex, ey], "tail_adjusted": tail_adjusted}
        if tail_adjusted:
            rendered["original_tail"] = original_tail
        self._last_rendered = rendered
        # Store arrow geometry: include arrowhead extent (~16px back from tip at ±30°)
        arrow_r = 16 + stroke
        lo = min(tx, ex, ex - arrow_r)
        hi = max(tx, ex, ex + arrow_r)  # simplified; arrowhead is small
        bo = min(ty, ey, ey - arrow_r)
        to = max(ty, ey, ey + arrow_r)
        self._rendered_geom.append(("rect", [lo, bo, hi, to]))  # bounding box of arrow

    # ── line: 水平线 ──
    def draw_line(self: object, ann: object) -> None:
        color = self._get_color(ann)
        stroke = self._get_stroke(ann)
        opacity = int(ann.get("opacity", DEFAULT_OPACITY) * 255)

        y = ann.get("y")
        line_num = ann.get("line")
        x0 = ann.get("x0", 0)
        x1 = ann.get("x1", self.w)

        if line_num is not None:
            probe_data = self._probe()
            for ln in probe_data.get("lines", []):
                if ln["n"] == line_num:
                    y = (ln["y"][0] + ln["y"][1]) // 2
                    break

        if y is None and "bbox" in ann:
            b = ann["bbox"]
            if len(b) == 4:
                y = (b[1] + b[3]) // 2
                x0, x1 = b[0], b[2]

        if y is None and "point" in ann:
            y = ann["point"][1]
            x0 = ann["point"][0]

        if y is None:
            print(json.dumps({"warning": "line 标注缺少 y/line/bbox/point，未渲染",
                              "n": ann.get("desc", "?")}), file=sys.stderr)
            return

        self.draw.line([x0, y, x1, y], fill=(*color, opacity), width=stroke)

        self._last_rendered = {"tail": [x0, y], "tip": [x1, y], "bbox": [x0, y, x1, y]}
        self._rendered_geom.append(("hband", x0, y, x1, stroke))  # horizontal line band

    # ── highlight: 高亮块 ──
    def draw_highlight(self: object, ann: object) -> None:
        """Draw semi-transparent highlight over bbox. NOTE: padding is ignored — highlight
        covers the exact bbox pixels only (in-place opacity change, no stroke/pad expansion)."""
        color = self._get_color(ann)
        opacity = int(ann.get("opacity", DEFAULT_OPACITY) * 0.5 * 255)  # 半透明

        if ann.get("locate") == "coord":
            bbox = ann["bbox"]
        elif ann.get("locate") == "text":
            bbox = self._find_text_bbox(ann.get("target", ""))
            if not bbox:
                return
        elif ann.get("locate") == "line":
            probe_data = self._probe()
            for ln in probe_data.get("lines", []):
                if ln["n"] == ann["line"]:
                    bbox = [ln["x"][0], ln["y"][0], ln["x"][1], ln["y"][1]]
                    break
            else:
                return
        else:
            return

        x0, y0, x1, y1 = bbox
        self.draw.rectangle([x0, y0, x1, y1], fill=(*color, opacity))

        self._last_rendered = {"bbox": [x0, y0, x1, y1]}
        self._rendered_geom.append(("rect", bbox, 0))  # highlight = filled rect, no stroke

    # ── mosaic: 马赛克脱敏 ──
    def draw_mosaic(self: object, ann: object) -> None:
        """Draw mosaic (pixelation) over bbox. NOTE: padding is ignored — mosaic
        modifies the exact bbox pixels only (in-place, no stroke/pad expansion)."""
        block = ann.get("block", DEFAULT_MOSAIC_BLOCK)

        bbox = self._resolve_bbox(ann)
        if not bbox:
            return

        x0, y0, x1, y1 = [int(v) for v in bbox]
        # Clamp to image bounds
        x0, y0 = clamp(x0, 0, self.w - 1), clamp(y0, 0, self.h - 1)
        x1, y1 = clamp(x1, 0, self.w - 1), clamp(y1, 0, self.h - 1)

        if x1 <= x0 or y1 <= y0:
            return

        # 提取区域，缩小再放大实现马赛克
        region = self.img.crop((x0, y0, x1, y1))
        rw, rh = region.size
        small = region.resize((max(1, rw // block), max(1, rh // block)), Image.NEAREST)
        mosaic = small.resize((rw, rh), Image.NEAREST)
        self.img.paste(mosaic, (x0, y0))

        self._last_rendered = {"bbox": [x0, y0, x1, y1]}
        self._rendered_geom.append(("rect", bbox, 0))  # mosaic modifies img in-place, no stroke

    # ── blur: 模糊脱敏 ──
    def draw_blur(self: object, ann: object) -> None:
        """Draw Gaussian blur over bbox. NOTE: padding is ignored — blur
        modifies the exact bbox pixels only (in-place, no stroke/pad expansion)."""
        strength = ann.get("radius", ann.get("strength", DEFAULT_MOSAIC_STRENGTH))

        bbox = self._resolve_bbox(ann)
        if not bbox:
            return

        x0, y0, x1, y1 = [int(v) for v in bbox]
        x0, y0 = clamp(x0, 0, self.w - 1), clamp(y0, 0, self.h - 1)
        x1, y1 = clamp(x1, 0, self.w - 1), clamp(y1, 0, self.h - 1)

        if x1 <= x0 or y1 <= y0:
            return

        region = self.img.crop((x0, y0, x1, y1))
        blurred = region.filter(ImageFilter.GaussianBlur(radius=strength))
        self.img.paste(blurred, (x0, y0))

        self._last_rendered = {"bbox": [x0, y0, x1, y1]}
        self._rendered_geom.append(("rect", bbox, 0))  # blur modifies img in-place, no stroke

    # ── text: 文字注释 ──
    def draw_text(self: object, ann: object) -> None:
        color = self._get_color(ann)
        opacity = int(ann.get("opacity", DEFAULT_OPACITY) * 255)
        font = self._get_label_font(ann)
        content = ann.get("content", "")

        if ann.get("locate") == "coord":
            point = ann["point"]
        elif ann.get("locate") == "text":
            bbox = self._find_text_bbox(ann.get("target", ""))
            if not bbox:
                return
            point = [bbox[0], bbox[1] - 30]
        else:
            return

        # 绘制文字背景
        text_bbox = get_text_bbox(self.draw, content, font)
        tw = text_bbox[2] - text_bbox[0]
        th = text_bbox[3] - text_bbox[1]
        px, py = point
        bg_mode = ann.get("bg", "auto")
        if bg_mode == "light":
            plate = (255, 255, 255, int(opacity * 0.88))
        elif bg_mode == "none":
            plate = None
        else:
            # auto：随全局 --label-bg（T1 默认 halo=透明底，不再压黑页面文字；solid=旧黑底）
            if self._label_bg == "solid":
                plate = (0, 0, 0, int(opacity * 0.6))
            elif self._label_bg == "light40":
                plate = (255, 255, 255, int(255 * 0.4))
            else:
                plate = None  # halo / none
        if plate is not None:
            self.draw.rectangle([px - 3, py - 3, px + tw + 6, py + th + 6], fill=plate)
            self.draw.text((px, py), content, fill=(*color, opacity), font=font)
        elif self._label_bg == "halo":
            halo = self._halo_for(color)
            self.draw.text((px, py), content, fill=(*color, opacity), font=font,
                           stroke_width=2, stroke_fill=(*halo, min(255, opacity + 30)))
        else:
            self.draw.text((px, py), content, fill=(*color, opacity), font=font)

        self._last_rendered = {"point": [px, py], "label_xy": [px, py], "label_wh": [tw + 4, th + 4]}
        # P0-1: real geometry — plate bbox (outermost) when present, textbbox otherwise
        if plate is not None:
            self._rendered_geom.append(("rect", [px - 3, py - 3, px + tw + 6, py + th + 6], 0))
        else:
            real_tb = self.draw.textbbox((px, py), content, font=font)
            self._rendered_geom.append(("textbox", list(real_tb)))

    # ── badge: 编号徽章 ──
    def draw_badge(self: object, ann: object) -> None:
        color = self._get_color(ann)
        opacity = int(ann.get("opacity", DEFAULT_OPACITY) * 255)
        num = ann.get("num", 1)
        if num == "auto":
            self._badge_counter += 1
            num = self._badge_counter

        if ann.get("locate") == "coord":
            point = ann["point"]
        elif ann.get("locate") == "text":
            bbox = self._find_text_bbox(ann.get("target", ""))
            if not bbox:
                return
            point = [bbox[0] - 20, bbox[1] - 10]
        else:
            return

        px, py = point
        r = 16
        self.draw.ellipse([px - r, py - r, px + r, py + r], fill=(*color, opacity))
        font = load_font(self.font_path, 16)
        text = str(num)
        tb = get_text_bbox(self.draw, text, font)
        tw = tb[2] - tb[0]
        th = tb[3] - tb[1]
        self.draw.text((px - tw // 2, py - th // 2 - 2), text, fill=(255, 255, 255, opacity), font=font)

        self._last_rendered = {"point": [px, py], "label_xy": [px - r, py - r], "label_wh": [r * 2, r * 2]}
        self._rendered_geom.append(("circle", px, py, r))

    # ── crop: 裁剪 ──
    def draw_crop(self: object, ann: object) -> None:
        if ann.get("locate") == "coord" and "rect" in ann:
            rect = ann["rect"]
        elif ann.get("locate") == "text":
            bbox = self._find_text_bbox(ann.get("target", ""))
            if not bbox:
                return
            rect = bbox
        else:
            return

        x0, y0, x1, y1 = [int(v) for v in rect]
        self.img = self.img.crop((x0, y0, x1, y1))
        self.w, self.h = self.img.size
        self.overlay = Image.new("RGBA", self.img.size, (0, 0, 0, 0))
        self.draw = ImageDraw.Draw(self.overlay)

        self._last_rendered = {"bbox": [x0, y0, x1, y1]}
        self._rendered_geom.append(("crop", [x0, y0, x1, y1]))

    # ── pointer: 光标示意 ──
    def draw_pointer(self: object, ann: object) -> None:
        color = self._get_color(ann)
        opacity = int(ann.get("opacity", DEFAULT_OPACITY) * 255)

        if ann.get("locate") == "coord":
            point = ann["point"]
        elif ann.get("locate") == "text":
            bbox = self._find_text_bbox(ann.get("target", ""))
            if not bbox:
                return
            point = [(bbox[0] + bbox[2]) // 2, (bbox[1] + bbox[3]) // 2]
        else:
            return

        px, py = point
        # 画一个简单的鼠标指针形状
        pts = [(px, py), (px, py + 20), (px + 6, py + 16), (px + 12, py + 24)]
        self.draw.polygon(pts, fill=(*color, opacity))

        self._last_rendered = {"point": [px, py]}
        self._rendered_geom.append(("poly", pts))  # pointer polygon

    # ── freeform: 自由多边形 ──
    def draw_freeform(self: object, ann: object) -> None:
        color = self._get_color(ann)
        stroke = self._get_stroke(ann)
        opacity = int(ann.get("opacity", DEFAULT_OPACITY) * 255)
        points = ann.get("points", [])
        if len(points) < 3:
            return
        self.draw.polygon(points, outline=(*color, opacity), width=stroke)

        self._last_rendered = {"points": points}
        self._rendered_geom.append(("polyline", points, stroke))

    # ── zoom: 放大镜标注 ──
    def _shift_y(self: object, dy: object) -> None:
        """画布向上扩展后，所有已有坐标下移 dy"""
        for pb in self._placed_boxes:
            pb[1] += dy
            pb[3] += dy
        for pl in self._probe_lines:
            pl["y"][0] += dy
            pl["y"][1] += dy
            if "x" in pl:
                pass  # x 不变

    def _shift_x(self: object, dx: object) -> None:
        """画布向左扩展后，所有已有坐标右移 dx"""
        for pb in self._placed_boxes:
            pb[0] += dx
            pb[2] += dx
        for pl in self._probe_lines:
            pl["x"][0] += dx
            pl["x"][1] += dx

    def _place_zoom(self: object, x0: object, y0: object, x1: object, y1: object,
                    region: object, rw: object, rh: object, scale: object,
                    side: object) -> object:
        """Find a collision-free placement for the zoomed region.

        Returns a dict with zx/zy/zw/zh/zoomed/reason/scale/scale_clamped, or
        ``None`` when every strategy fails. May grow ``self.img``/``self.overlay``
        and shift existing geometry (up/left canvas expansion).
        """
        # 2. 双三次放大
        zw = int(rw * scale)
        zh = int(rh * scale)
        scale_clamped = False
        if zw * zh > MAX_ZOOM_PIXELS:
            scale_capped = min(scale, math.sqrt(MAX_ZOOM_PIXELS / float(rw * rh)))
            zw, zh = max(1, int(rw * scale_capped)), max(1, int(rh * scale_capped))
            scale = scale_capped
            scale_clamped = True
        zoomed = region.resize((zw, zh), Image.BICUBIC)

        # 3. 放置策略：方向优先 → 缩小比例 → 四周扩展画布
        margin = 8
        order = {
            "right": ["right", "below", "above", "left"],
            "left": ["left", "below", "above", "right"],
            "below": ["below", "right", "left", "above"],
            "above": ["above", "right", "left", "below"],
        }.get(side, ["right", "below", "left", "above"])

        def _has_obstacle(zx: object, zy: object, zw: object, zh: object) -> object:
            """检查 zoom 区域是否越界或与 placed_boxes / probe_lines 冲突"""
            # 边界判定：越界视为障碍
            if zx < 0 or zy < 0 or zx + zw > self.w or zy + zh > self.h:
                return True
            test_box = [zx, zy, zx + zw, zy + zh]
            for pb in self._placed_boxes:
                if overlap_area(test_box, pb) > 0:
                    return True
            if self._probe_lines:
                for pl in self._probe_lines:
                    if _conflicts_with_line(test_box, pl):
                        return True
            return False

        def _clamp_and_check(zx: object, zy: object, zw: object, zh: object) -> object:
            """若 zoom 尺寸超过画布则立即失败；否则 clamp 后检查障碍"""
            if zw > self.w or zh > self.h:
                return None
            zx_c = clamp(zx, 0, self.w - zw)
            zy_c = clamp(zy, 0, self.h - zh)
            if _has_obstacle(zx_c, zy_c, zw, zh):
                return None
            return (zx_c, zy_c)

        def _try_place(zw: object, zh: object) -> object:
            """尝试放置，返回 (zx, zy) 或 None"""
            for d in order:
                if d == "right":
                    zx, zy = x1 + margin, y0
                elif d == "left":
                    zx, zy = x0 - zw - margin, y0
                elif d == "below":
                    zx, zy = x0, y1 + margin
                elif d == "above":
                    zx, zy = x0, y0 - zh - margin
                result = _clamp_and_check(zx, zy, zw, zh)
                if result:
                    return result
            return None

        def _expand_canvas_and_place(zw: object, zh: object, direction: object) -> object:
            """扩展画布并在新区域放置放大图，返回 (new_img, zx, zy) 或 None。
            扩展时同时保证两个维度都能完整容纳 zoom（宁可图变大，不裁剪放大图）。"""
            if direction == "down":
                new_w = max(self.w, zw + margin * 2)
                new_h = self.h + zh + margin * 2
                new_img = Image.new("RGBA", (new_w, new_h), (30, 30, 30, 255))
                new_img.paste(self.img, (0, 0))
                zx, zy = clamp(x0, 0, new_w - zw), self.h + margin
            elif direction == "up":
                new_w = max(self.w, zw + margin * 2)
                new_h = self.h + zh + margin * 2
                new_img = Image.new("RGBA", (new_w, new_h), (30, 30, 30, 255))
                new_img.paste(self.img, (0, zh + margin * 2))
                zx, zy = clamp(x0, 0, new_w - zw), margin
                self._shift_y(zh + margin * 2)
            elif direction == "right":
                new_w = self.w + zw + margin * 2
                new_h = max(self.h, zh + margin * 2)
                new_img = Image.new("RGBA", (new_w, new_h), (30, 30, 30, 255))
                new_img.paste(self.img, (0, 0))
                zx, zy = self.w + margin, clamp(y0, 0, new_h - zh)
            elif direction == "left":
                new_w = self.w + zw + margin * 2
                new_h = max(self.h, zh + margin * 2)
                new_img = Image.new("RGBA", (new_w, new_h), (30, 30, 30, 255))
                new_img.paste(self.img, (zw + margin * 2, 0))
                zx, zy = margin, clamp(y0, 0, new_h - zh)
                self._shift_x(zw + margin * 2)
            else:
                return None
            # 验证新位置不越界且无遮挡
            if zx < 0 or zy < 0 or zx + zw > new_img.width or zy + zh > new_img.height:
                return None
            test_box = [zx, zy, zx + zw, zy + zh]
            for pb in self._placed_boxes:
                if overlap_area(test_box, pb) > 0:
                    return None
            if self._probe_lines:
                for pl in self._probe_lines:
                    if _conflicts_with_line(test_box, pl):
                        return None
            return (new_img, zx, zy)

        # 尝试原始比例
        placed = _try_place(zw, zh)
        placement_reason = "placed" if placed else None
        # 缩小比例次选
        if placed is None:
            for reduced_scale in [1.5, 1.2]:
                rw2 = int(rw * reduced_scale)
                rh2 = int(rh * reduced_scale)
                if rw2 < 10 or rh2 < 10:
                    continue
                zoomed_candidate = region.resize((rw2, rh2), Image.BICUBIC)
                result = _try_place(rw2, rh2)
                if result:
                    zw, zh = rw2, rh2
                    zoomed = zoomed_candidate
                    placed = result
                    placement_reason = f"scale-down-{reduced_scale}"
                    break
        # 四周扩展画布：下→右→左→上
        if placed is None:
            for expand_dir in ["down", "right", "left", "up"]:
                result = _expand_canvas_and_place(zw, zh, expand_dir)
                if result:
                    new_img, zx, zy = result
                    self.img = new_img
                    self.w, self.h = self.img.size
                    self.overlay = Image.new("RGBA", self.img.size, (0, 0, 0, 0))
                    self.draw = ImageDraw.Draw(self.overlay)
                    placed = (zx, zy)
                    placement_reason = f"{expand_dir}-canvas-expanded"
                    break

        if placed is None:
            # Keep scale metadata so the failure record matches the old output.
            return {
                "zx": None, "zy": None,
                "zw": zw, "zh": zh,
                "zoomed": zoomed,
                "reason": None,
                "scale": scale,
                "scale_clamped": scale_clamped,
            }

        return {
            "zx": placed[0], "zy": placed[1],
            "zw": zw, "zh": zh,
            "zoomed": zoomed,
            "reason": placement_reason,
            "scale": scale,
            "scale_clamped": scale_clamped,
        }

    def draw_zoom(self: object, ann: object) -> None:
        color = self._get_color(ann)
        opacity = int(ann.get("opacity", DEFAULT_OPACITY) * 255)
        scale = ann.get("scale", 2)
        side = ann.get("side", "right")

        if ann.get("locate") == "coord":
            bbox = ann["bbox"]
        else:
            return

        x0, y0, x1, y1 = [int(v) for v in bbox]
        x0, y0 = clamp(x0, 0, self.w - 1), clamp(y0, 0, self.h - 1)
        x1, y1 = clamp(x1, 0, self.w - 1), clamp(y1, 0, self.h - 1)
        if x1 <= x0 or y1 <= y0:
            return

        # 1. 裁剪源区域
        region = self.img.crop((x0, y0, x1, y1))
        rw, rh = region.size

        placement = self._place_zoom(x0, y0, x1, y1, region, rw, rh, scale, side)
        if placement["zx"] is None:
            self._last_rendered = {
                "bbox": [x0, y0, x1, y1],
                "zoom_placement": "failed-too-large",
                "zoom_failed": True,
                "zoom_failed_reason": "所有方向均无法容纳放大图",
                "zoom_scale_clamped": placement["scale_clamped"],
                "zoom_scale_used": round(placement["scale"], 4),
            }
            return

        zx, zy = placement["zx"], placement["zy"]
        zw, zh = placement["zw"], placement["zh"]
        zoomed = placement["zoomed"]
        placement_reason = placement["reason"]
        scale = placement["scale"]
        scale_clamped = placement["scale_clamped"]

        # 4b. If zoom_bbox is specified in annotation, honor it for model consistency
        specified_zoom_bbox = ann.get("zoom_bbox")
        if specified_zoom_bbox and isinstance(specified_zoom_bbox, list) and len(specified_zoom_bbox) == 4:
            zx = specified_zoom_bbox[0]
            zy = specified_zoom_bbox[1]

        # 4. 贴放大图 + 1px 边框
        self.img.paste(zoomed, (zx, zy))
        self.draw.rectangle([zx - 1, zy - 1, zx + zw + 1, zy + zh + 1], outline=(*color, opacity), width=1)

        # 5. 引线（源 bbox 角 → 放大图角）
        src_cx, src_cy = (x0 + x1) // 2, (y0 + y1) // 2
        dst_cx, dst_cy = zx + zw // 2, zy + zh // 2
        self.draw.line([src_cx, src_cy, dst_cx, dst_cy], fill=(*color, opacity), width=1)

        # 6. desc label
        desc = ann.get("desc", "")
        label_xy = None
        label_wh = None
        if desc:
            lx, ly = label_position([zx, zy, zx + zw, zy + zh], self.w, self.h, ann.get("label_pos", DEFAULT_LABEL_POS))
            font = self._get_label_font(ann)
            desc = self._truncate_label(desc)
            label_box = self._draw_label(desc, lx, ly, font, color, opacity, num=self._current_num)
            lw, lh = self._measure_label(desc, font)
            label_xy = [lx, ly]
            label_wh = [lw, lh]
            if label_box:
                self._rendered_geom.append(("label", label_box))

        # 7. register zoom region
        if not hasattr(self, '_placed_boxes'):
            self._placed_boxes = []
        self._placed_boxes.append([zx - 1, zy - 1, zx + zw + 1, zy + zh + 1])

        self._last_rendered = {
            "bbox": [x0, y0, x1, y1],
            "zoom_bbox": [zx, zy, zx + zw, zy + zh],
            "label_xy": label_xy,
            "label_wh": label_wh,
            "zoom_placement": placement_reason,
            "zoom_scale_clamped": scale_clamped,
            "zoom_scale_used": round(scale, 4),
        }
        # P0-1: zoom geometry — source, destination (including 1px border), connecting line
        self._rendered_geom.append(("rect", [x0, y0, x1, y1], 0))  # source (no stroke on source)
        self._rendered_geom.append(("rect", [zx - 1, zy - 1, zx + zw + 1, zy + zh + 1], 0))  # destination + 1px border
        self._rendered_geom.append(("seg", src_cx, src_cy, dst_cx, dst_cy, 1))  # connecting line

    def render_caption(self: object, caption: str, font_path: str | None = None) -> None:
        """在图底部绘制半透明色条 + 图注文字"""
        if not caption:
            return
        font = load_font(font_path or self.font_path, 18)
        # 半透明色条
        bar_h = 36
        bar = Image.new("RGBA", (self.w, bar_h), (0, 0, 0, 180))
        self.img.paste(bar, (0, self.h - bar_h), bar)
        # 图注文字
        draw = ImageDraw.Draw(self.img)
        tb = draw.textbbox((0, 0), caption, font=font)
        tw = tb[2] - tb[0]
        tx = (self.w - tw) // 2
        ty = self.h - bar_h + 8
        draw.text((tx, ty), caption, fill=(255, 255, 255, 240), font=font)
