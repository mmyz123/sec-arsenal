"""Locate resolution + label placement (P2-6 split of core/annotator.py)."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile

from vulnshot.core.annot_styling import DEFAULT_LABEL_FONT_SIZE, LABEL_MAX_CHARS
from vulnshot.core.utils import (
    AA_MARGIN,
    clamp,
    get_text_bbox,
    load_font,
    overlap_area,
    run,
)
from vulnshot.infra.log import get_logger as _get_logger
from vulnshot.infra.paths import ROOT as _PROJECT_ROOT

_log = _get_logger(__name__)


class LayoutMixin:
    def _measure_label(self: object, text: object, font: object) -> object:
        """测量标签文字实际像素尺寸，返回 (w, h)"""
        tb = get_text_bbox(self.draw, text, font)
        return (tb[2] - tb[0] + 4, tb[3] - tb[1] + 4)

    # ── T1: 标签去遮挡辅助 ──
    def _get_label_font(self: object, ann: object) -> object:
        """标签字体：显式 font_size 原义，缺省用降档后的 DEFAULT_LABEL_FONT_SIZE。"""
        size = ann.get("font_size", DEFAULT_LABEL_FONT_SIZE)
        return load_font(self.font_path, size)

    def _truncate_label(self: object, text: object) -> object:
        """显示层截断超长 desc（不改 ann["desc"] 本体）。"""
        if text and len(text) > LABEL_MAX_CHARS:
            return text[:LABEL_MAX_CHARS - 1] + "…"
        return text
    @staticmethod
    def _halo_for(color: tuple[int, int, int]) -> tuple[int, int, int]:
        """按标注颜色亮度选对比描边色：暗色字→白描边，亮色字→黑描边。"""
        r, g, b = color[0], color[1], color[2]
        lum = 0.299 * r + 0.587 * g + 0.114 * b
        return (255, 255, 255) if lum < 160 else (0, 0, 0)

    # ── rect: 红框/矩形 ──
    def _resolve_line_locate(self: object, ann: object) -> object:
        """将 locate:'line' 解析为 locate:'coord'（bbox 或 point）。
        仅对不支持 line 的类型生效；line/highlight 保持原生 line 处理。
        返回 True 表示已就地改写 ann。"""
        if ann.get("locate") != "line":
            return False
        t = ann.get("type")
        if t in ("line", "highlight"):
            return False  # 原生支持 line，不改
        lines = self._probe_lines or []
        ln = ann.get("line")
        match = None
        if ln is not None:
            for L in lines:
                if L.get("n") == ln:
                    match = L
                    break
        elif "y" in ann:
            for L in lines:
                if abs(L["y"][0] - ann["y"]) < 8:
                    match = L
                    break
        if not match:
            _log.warning(f"[WARN] locate:line 未找到对应行(line={ln})，跳过: {ann.get('type')}")
            return False
        x0, y0, x1, y1 = match["x"][0], match["y"][0], match["x"][1], match["y"][1]
        bbox = [x0, y0, x1, y1]
        if t in ("rect", "ellipse", "mosaic", "blur"):
            ann["bbox"] = bbox
        elif t == "crop":
            ann["rect"] = bbox
        elif t in ("text", "badge", "pointer"):
            if "point" not in ann:
                ann["point"] = [(x0 + x1) // 2, (y0 + y1) // 2]
        elif t == "arrow" and "point" not in ann and "tail" not in ann:
            ann["point"] = [(x0 + x1) // 2, (y0 + y1) // 2]
        # freeform ignores line (keep as-is)
        ann["locate"] = "coord"
        return True

    def _resolve_locate_selector(self: object, ann: object) -> object:
        """A7: Resolve declarative locate selectors to coords.

        Supports:
          {"by":"text","match":"keyword","nth":N}  - match text in probe lines
          {"by":"regex","pattern":"regex_str"}      - regex match in probe lines
          {"by":"range","from_line":N,"to_line":M}  - range of probe lines
          {"by":"anchor","anchor":"text","dy":N}     - offset from a probe line
          {"by":"word","match":"keyword","nth":N,"pad":4} - match word bbox from OCR

        Returns True if ann was rewritten to locate:"coord".
        """
        loc = ann.get("locate")
        if not isinstance(loc, dict):
            return False
        lines = self._probe_lines or []
        if not lines:
            _log.warning(f"[WARN] A7 locate selector requires probe data, skipping: {loc}")
            return False
        by = loc.get("by")

        if by == "text":
            return self._sel_text(ann, loc, lines)
        elif by == "regex":
            return self._sel_regex(ann, loc, lines)
        elif by == "range":
            return self._sel_range(ann, loc, lines)
        elif by == "anchor":
            return self._sel_anchor(ann, loc, lines)
        elif by == "word":
            return self._sel_word(ann, loc, lines)

        _log.warning(f"[WARN] A7 unknown locate selector by='{by}'")
        return False


    def _sel_text(self: object, ann: object, loc: object, lines: object) -> object:
        """by=text: nth keyword match in probe lines."""
        match_text = loc.get("match", "")
        nth = loc.get("nth", 1)
        count = 0
        for L in lines:
            if match_text.lower() in L.get("text", "").lower():
                count += 1
                if count == nth:
                    return self._apply_line_to_ann(ann, L)
        _log.warning(f"[WARN] A7 text match '{match_text}' not found in probe lines")
        return False


    def _sel_regex(self: object, ann: object, loc: object, lines: object) -> object:
        """by=regex: nth regex match in probe lines."""
        pattern = loc.get("pattern", "")
        nth = loc.get("nth", 1)
        try:
            rx = re.compile(pattern)
        except re.error as e:
            _log.warning(f"[WARN] A7 invalid regex '{pattern}': {e}")
            return False
        count = 0
        for L in lines:
            if rx.search(L.get("text", "")):
                count += 1
                if count == nth:
                    return self._apply_line_to_ann(ann, L)
        _log.warning(f"[WARN] A7 regex '{pattern}' not found in probe lines")
        return False


    def _sel_range(self: object, ann: object, loc: object, lines: object) -> object:
        """by=range: bbox union of probe line range."""
        t = ann.get("type")
        from_line = loc.get("from_line", 1)
        to_line = loc.get("to_line", from_line)
        matched = [L for L in lines if from_line <= L.get("n", 0) <= to_line]
        if not matched:
            _log.warning(f"[WARN] A7 range [{from_line},{to_line}] no probe lines matched")
            return False
        y0 = min(L["y"][0] for L in matched)
        y1 = max(L["y"][1] for L in matched)
        x0 = min(L["x"][0] for L in matched)
        x1 = max(L["x"][1] for L in matched)
        bbox = [x0, y0, x1, y1]
        if t in ("rect", "ellipse", "mosaic", "blur"):
            ann["bbox"] = bbox
        elif t == "crop":
            ann["rect"] = bbox
        elif t in ("text", "badge", "pointer") or (t == "arrow" and "tail" not in ann):
            ann["point"] = [(x0 + x1) // 2, (y0 + y1) // 2]
        ann["locate"] = "coord"
        return True


    def _sel_anchor(self: object, ann: object, loc: object, lines: object) -> object:
        """by=anchor: offset point from an anchor line."""
        t = ann.get("type")
        anchor_text = loc.get("anchor", "")
        dy = loc.get("dy", 0)
        dx = loc.get("dx", 0)
        for L in lines:
            if anchor_text.lower() in L.get("text", "").lower():
                anchor_y = (L["y"][0] + L["y"][1]) // 2 + dy
                anchor_x = L["x"][0] + dx if dx else (L["x"][0] + L["x"][1]) // 2
                if t in ("rect", "ellipse", "mosaic", "blur"):
                    pad = ann.get("padding", 6)
                    ann["bbox"] = [anchor_x - 100, anchor_y - pad, anchor_x + 100, anchor_y + pad]
                elif t in ("text", "badge", "pointer"):
                    ann["point"] = [anchor_x, anchor_y]
                elif t == "arrow":
                    if "tail" not in ann:
                        ann["point"] = [anchor_x, anchor_y]
                ann["locate"] = "coord"
                return True
        _log.warning(f"[WARN] A7 anchor '{anchor_text}' not found in probe lines")
        return False


    def _sel_word(self: object, ann: object, loc: object, lines: object) -> object:
        """by=word: nth OCR word bbox match."""
        t = ann.get("type")
        match_text = loc.get("match", "")
        nth = loc.get("nth", 1)
        pad = loc.get("pad", 4)
        count = 0
        for L in lines:
            for w in L.get("words", []):
                if match_text.lower() in w.get("text", "").lower():
                    count += 1
                    if count == nth:
                        wb = w["bbox"]  # [x0, y0, x1, y1]
                        if t in ("rect", "ellipse", "mosaic", "blur"):
                            ann["bbox"] = [wb[0] - pad, wb[1] - pad, wb[2] + pad, wb[3] + pad]
                        elif (t in ("text", "badge", "pointer")
                              or (t == "arrow" and "point" not in ann)):
                            ann["point"] = [(wb[0] + wb[2]) // 2, (wb[1] + wb[3]) // 2]
                        ann["locate"] = "coord"
                        return True
        _log.warning(f"[WARN] A7 word '{match_text}' not found in probe words")
        return False

    def _apply_line_to_ann(self: object, ann: object, line: object) -> object:
        """Apply a matched probe line to annotation coordinates."""
        t = ann.get("type")
        x0, y0, x1, y1 = line["x"][0], line["y"][0], line["x"][1], line["y"][1]
        bbox = [x0, y0, x1, y1]
        if t in ("rect", "ellipse", "mosaic", "blur"):
            ann["bbox"] = bbox
        elif t == "crop":
            ann["rect"] = bbox
        elif t in ("text", "badge", "pointer") or (t == "arrow" and "tail" not in ann):
            ann["point"] = [(x0 + x1) // 2, (y0 + y1) // 2]
        ann["locate"] = "coord"
        return True

    def _resolve_bbox(self: object, ann: object) -> object:
        """解析标注的 locate 字段，返回 bbox 或 None（未找到/不支持时返回 None）"""
        if ann.get("locate") == "coord":
            return ann.get("bbox")
        elif ann.get("locate") == "text":
            bbox = self._find_text_bbox(ann.get("target", ""))
            if not bbox:
                _log.warning(f"[WARN] 未找到文本: {ann.get('target')}")
            return bbox
        return None

    def _expand_wrapped_box(self: object, box: object, ann: object) -> object:
        """任务 E：DevTools 折行整行包围。

        命中行触右缘（文本宽于可视宽度）时，向下吸附同一逻辑行的续行
        （紧间隙 / 相对段首缩进 / 与上一行横向交叠三重约束），按 行高×行数 扩展 bbox。
        仅在找到续行时返回新框——普通样例零变化。wrap:false 关闭，wrap:true 省略触缘门槛。
        T5 放宽：间隙上限 2×行高；上一行触右缘时齐左续行也入链（无缩进混排）；
        链未成时触缘语句按"首行y0~末行y1+整行x跨度"兜底（只扩不缩）。
        """
        wrap = ann.get("wrap", "auto")
        if wrap is False:
            return box
        lines = self._probe_lines or []
        if not lines:
            return box
        bx0, by0, bx1, by1 = box
        overlapped = [L for L in lines if L["y"][1] > by0 and L["y"][0] < by1]
        if not overlapped:
            return box
        touch = any(L["x"][1] >= self.w * 0.9 and L["x"][0] <= self.w * 0.25
                    and (L["x"][1] - L["x"][0]) >= self.w * 0.6 for L in overlapped)
        if wrap is not True and not touch:
            return box
        bottom = max(overlapped, key=lambda L: L["y"][1])
        lh = ann.get("line_height")
        if not lh:
            lh = min(max(8.0, bottom["y"][1] - bottom["y"][0]), 40.0)
        lh = float(lh)
        # 防误触发：触碰行/续行须为"行级"高度。启发式 probe 会把整屏并成
        # 数百 px 的巨行（非折行段），对它扩框会吞掉大半画布并造成标注重叠。
        # 上限 max(80, 2×lh)：覆盖 line_height 44 的大行高样张，拒绝 764px 巨行。
        max_row_h = max(80.0, 2.0 * lh)
        if (bottom["y"][1] - bottom["y"][0]) > max_row_h:
            return box
        seg_x0 = bottom["x"][0]
        cur_y1 = max(by1, bottom["y"][1])
        cur_x0, cur_x1 = bottom["x"][0], bottom["x"][1]
        min_x0, max_x1 = bx0, bx1
        rows = 0
        ordered = sorted(lines, key=lambda L: L["y"][0])
        while rows < 6:
            nxt = None
            # T5 缩进容忍放宽：上一行触右缘（正在折行）时，齐左的下一行也是续行；
            # 仅当上一行未触右缘（语句正常收束）才用"齐左=新语句"终止。
            cur_touches = cur_x1 >= self.w * 0.9
            for L in ordered:
                if (L["y"][1] - L["y"][0]) > max_row_h:
                    continue  # 巨行不作折行续行
                gap = L["y"][0] - cur_y1
                if gap < -0.5 * lh or gap > 2.0 * lh:
                    continue  # T5: 间隙上限 1.6×lh → 2×lh
                if L["x"][0] <= seg_x0 + 2 and not (cur_touches and L["x"][1] >= self.w * 0.9):
                    # T5 齐左语义：上一行在折行且本行也触右缘 → 无缩进续行入链；
                    # 否则（本行短/上行已收束）仍是新语句，链终止。
                    continue
                if L["x"][0] > cur_x0 + (cur_x1 - cur_x0) * 0.5:
                    continue  # 右侧突跳，非折行续列
                if L["x"][1] <= cur_x0 + 4 or L["x"][0] >= cur_x1 - 4:
                    continue  # 与上一行无横向交叠
                nxt = L
                break
            if nxt is None:
                break
            rows += 1
            cur_y1 = max(cur_y1, nxt["y"][1])
            cur_x0, cur_x1 = nxt["x"][0], nxt["x"][1]
            min_x0 = min(min_x0, nxt["x"][0])
            max_x1 = max(max_x1, nxt["x"][1])
        if rows > 0:
            return [min_x0, by0, max_x1, cur_y1]
        # T5 兜底：触缘首行 + 至少一条同为触缘的连续续行（多行语句）才兜底——
        # 单条触缘行（工具栏/表头）与短行（非折行成员）不入组，保零回归。
        # 按"首行 y0 ~ 末行 y1 + 整行 x 跨度"包围（只扩不缩）。
        if not touch:
            return box
        y0 = min(by0, bottom["y"][0])
        y1 = max(by1, bottom["y"][1])
        x0 = min(bx0, bottom["x"][0])
        x1 = max(bx1, bottom["x"][1])
        last = bottom
        picked = 0
        for L in ordered:
            if picked >= 5 or L is bottom:
                continue
            gap = L["y"][0] - last["y"][1]
            if gap < -0.5 * lh or gap > 2.0 * lh:
                continue
            if L["x"][1] < self.w * 0.9:
                break  # 非折行成员（短行）= 组边界，停止收组
            if L["x"][0] < seg_x0 - 4:
                continue  # 左越段首 = 新段
            if L["x"][1] <= x0 + 4 or L["x"][0] >= x1 - 4:
                continue  # 与整行跨度无横向交叠
            last = L
            y1 = max(y1, L["y"][1])
            x0 = min(x0, L["x"][0])
            x1 = max(x1, L["x"][1])
            picked += 1
        if picked == 0:
            return box  # 单行触缘语句，不属"跨多行未成链"
        return [x0, y0, x1, y1]

    # ── 辅助方法 ──
    def _find_text_bbox(self: object, target: str) -> object | None:
        """通过probe.py查找文本位置"""
        # 保存临时图给probe
        tmp = tempfile.NamedTemporaryFile(suffix=".png", delete=False)
        self.img.save(tmp.name)
        tmp.close()
        try:
            r = run([sys.executable, os.path.join(_PROJECT_ROOT, "probe.py"), tmp.name, "--find", target], timeout=10)
            data = json.loads(r.stdout)
            if data.get("found"):
                return data["bbox"]
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            _log.warning(f"[WARN] _find_text_bbox 失败: {e}")
        finally:
            os.unlink(tmp.name)
        return None

    def _wrap_text(self: object, text: object, font: object, max_w: object) -> object:
        """任务 E：标签文本按可视宽度折行（空格优先断行，超宽词硬切）。"""
        def row_w(s: object) -> float:
            tb = get_text_bbox(self.draw, s, font)
            return tb[2] - tb[0]
        rows = []
        cur = ""
        for ch in text:
            if not cur:
                cur = ch
                continue
            if row_w(cur + ch) <= max_w:
                cur += ch
                continue
            sp = cur.rfind(" ")
            if sp > 0 and ch != " ":
                rows.append(cur[:sp])
                cur = cur[sp + 1:] + ch
            else:
                rows.append(cur)
                cur = ch
        if cur:
            rows.append(cur)
        return rows or [text]

    def _draw_label(self: object, text: object, x: object, y: object, font: object,
                    color: object, opacity: object, num: object = None) -> object | None:
        """Draw label with background. Returns label bbox [x0,y0,x1,y1] or None."""
        # T1: 显示层截断（早于 band 收集与测量，全链一致）
        text = self._truncate_label(text)
        # A4: if band mode, collect label for band rendering (skip on source image)
        if self._band_height > 0 and text:
            self._band_labels.append((num, text, color))
            return None
        tb = get_text_bbox(self.draw, text, font)
        tw = tb[2] - tb[0]
        th = tb[3] - tb[1]
        # 任务 E：标签宽于可视宽度时折行追加（多行整体包围）；不超宽则行为与原版一致
        rows = None
        total_h = th
        max_w = self.w - 8
        if tw > max_w and max_w > 0:
            rows = self._wrap_text(text, font, max_w)
            widths = []
            for rtext in rows:
                rtb = get_text_bbox(self.draw, rtext, font)
                widths.append(rtb[2] - rtb[0])
            tw = max(widths)
            total_h = th * len(rows) + 2 * (len(rows) - 1)
        x, y = self._avoid_label(x, y, tw, total_h)
        x = clamp(x, 0, self.w - tw - 4)
        y = clamp(y, 0, self.h - total_h - 4)
        # T1: 与相邻 rect/标签 y 区间仍冲突时，按 ≥6px 步长上移留白，优先不压其它输入框文字
        while y > 0:
            test_box = [x - 2, y - 1, x + tw + 3, y + total_h + 2]
            if not any(overlap_area(test_box, p) for p in self._placed_boxes):
                break
            y = max(0, y - 6)
        # T1: 背景模式（默认 halo=透明底+对比描边，页面文字不被实心块压黑）
        mode = self._label_bg
        halo = self._halo_for(color) if mode == "halo" else None
        if mode == "solid":
            self.draw.rectangle([x - 2, y - 1, x + tw + 3, y + total_h + 2], fill=(0, 0, 0, int(opacity * 0.7)))
        elif mode == "light40":
            self.draw.rectangle([x - 2, y - 1, x + tw + 3, y + total_h + 2], fill=(255, 255, 255, int(255 * 0.4)))

        def _txt(px: object, py: object, s: object) -> None:
            if halo is not None:
                self.draw.text((px, py), s, fill=(*color, opacity), font=font,
                               stroke_width=2, stroke_fill=(*halo, min(255, opacity + 30)))
            else:
                self.draw.text((px, py), s, fill=(*color, opacity), font=font)

        if rows:
            for i, rtext in enumerate(rows):
                _txt(x, y + i * (th + 2), rtext)
        else:
            _txt(x, y, text)
        label_box = [x - 2 - AA_MARGIN, y - 1 - AA_MARGIN, x + tw + 3 + AA_MARGIN, y + total_h + 2 + AA_MARGIN]
        self._placed_boxes.append(label_box)
        return label_box

    def _avoid_label(self: object, x: object, y: object, tw: object, th: object, padding: object=6) -> object:
        """在空白区选位，避开所有已放置标注的 bbox（含标签区）"""
        if not self._placed_boxes:
            return x, y
        # 候选位置：上、下、右、左
        candidates = [
            (x, y - th - padding * 2),       # 上
            (x, y + padding * 2),              # 下
            (x + padding * 2, y),              # 右
            (x - tw - padding * 2, y),         # 左
        ]
        best_pos = (x, y)
        best_overlap = float('inf')
        for cx, cy in candidates:
            # Clamp
            cx = clamp(cx, 0, self.w - tw - 4)
            cy = clamp(cy, 0, self.h - th - 4)
            test_box = [cx, cy, cx + tw + 4, cy + th + 4]
            # 计算与所有已放置区域的总重叠面积
            total_overlap = sum(overlap_area(test_box, placed) for placed in self._placed_boxes)
            if total_overlap < best_overlap:
                best_overlap = total_overlap
                best_pos = (cx, cy)
        return best_pos
