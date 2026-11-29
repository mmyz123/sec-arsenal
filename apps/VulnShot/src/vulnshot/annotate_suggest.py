#!/usr/bin/env python3
"""annotate_suggest.py - probe sidecar → annotations 草稿（T8 + AG3 T2/T3）。

T2（词级窄框）: 默认从 sidecar `words` 生成短语级窄框——同 y 带（垂直重叠>50% 最小行高）
  且 x 间距 ≤ 1.5×字宽 的词聚成一个短语框（"漏洞标题"/"mall.imou.com" 各自成框），
  不再用整页宽行框；`--level line` 保留旧行为。短语/行框垂直重叠>60%（或 `--min-gap`
  间距内）且 x 相交 → 合并去重；`--match` 命中者排最前，全部标注带
  `suggested_by: "match"|"all"`；sidecar 无 words → 回退行级（stderr 提示）。

T3（OCR 缺失兜底）: 行 text 为空（rapidocr 缺失/降级）也产出 `desc="Line {n}"` 窄框
  坐标候选，stderr 打一次降级提示，exit 0 不崩。

用法:
  python annotate_suggest.py shot.probe.json --out draft.annotations.json     # 词级(默认)
  python annotate_suggest.py shot.probe.json --match "漏洞标题" --out d.json   # 命中排第一
  python annotate_suggest.py shot.probe.json --level line                      # 旧行为
"""
import argparse
import json
import re
import sys

from vulnshot.infra.log import get_logger as _get_logger

_log = _get_logger(__name__)

DEFAULT_WORD_GAP_RATIO = 1.5   # T2: 短语聚类 x 间距阈值（× 平均字宽）
Y_BAND_MERGE = 0.5             # T2: 同 y 带判定（垂直重叠 > 50% 最小高度）
Y_OVERLAP_MERGE = 0.6          # T2.3: 框合并判定（垂直重叠 > 60% 最小高度 且 x 相交）


def load_probe(probe_path):
    with open(probe_path, encoding="utf-8-sig") as f:
        data = json.load(f)
    if isinstance(data, dict):
        return data, data.get("lines") or [], int(data.get("width") or 0), int(data.get("height") or 0)
    return {}, data or [], 0, 0


def narrow_bbox(box, inset, w, h):
    """框向内收缩为窄框；太窄/太矮时不收缩，保证框有效。"""
    x0, y0, x1, y1 = box
    bx0, by0, bx1, by1 = x0 + inset, y0 + inset, x1 - inset, y1 - inset
    if bx1 - bx0 < 4 or by1 - by0 < 4:
        bx0, by0, bx1, by1 = x0, y0, x1, y1
    if w:
        bx0 = max(0, min(bx0, w - 1))
        bx1 = max(bx0 + 1, min(bx1, w))
    if h:
        by0 = max(0, min(by0, h - 1))
        by1 = max(by0 + 1, min(by1, h))
    return [bx0, by0, bx1, by1]


def _char_w(bb, text):
    return (bb[2] - bb[0]) / max(1, len(text))


def _join_text(a, b):
    if not a:
        return b
    if not b:
        return a
    sep = "" if (not a[-1].isascii() or not b[0].isascii()) else " "
    return a + sep + b


def collect_words(data, lines):
    """sidecar 词级数据：优先顶层 words，其次展平 lines[].words；都没有则空列表。"""
    words = data.get("words")
    if isinstance(words, list) and words:
        return [(list(wd["bbox"]), (wd.get("text") or "").strip())
                for wd in words if isinstance(wd, dict) and wd.get("bbox")
                and (wd.get("text") or "").strip()]
    flat = []
    for ln in lines:
        for wd in (ln.get("words") or []):
            if isinstance(wd, dict) and wd.get("bbox") and (wd.get("text") or "").strip():
                flat.append((list(wd["bbox"]), (wd.get("text") or "").strip()))
    return flat


def phrase_boxes(words, gap_ratio=DEFAULT_WORD_GAP_RATIO):
    """词 → 短语框：y 重叠>50%minh 且 x 间距≤gap_ratio×字宽 的词并为一框（并查集）。"""
    n = len(words)
    parent = list(range(n))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i, j):
        ri, rj = find(i), find(j)
        if ri != rj:
            parent[rj] = ri

    for i in range(n):
        bi, ti = words[i]
        for j in range(i + 1, n):
            bj, tj = words[j]
            y_ov = min(bi[3], bj[3]) - max(bi[1], bj[1])
            min_h = min(bi[3] - bi[1], bj[3] - bj[1])
            if min_h <= 0 or y_ov <= Y_BAND_MERGE * min_h:
                continue
            left, right = (bi, bj) if bi[0] <= bj[0] else (bj, bi)
            left_text = ti if left is bi else tj
            right_text = tj if right is bj else ti
            gap = right[0] - left[2]
            thr = gap_ratio * ((_char_w(left, left_text) + _char_w(right, right_text)) / 2.0)
            if gap <= max(thr, 1.0):
                union(i, j)

    groups = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(i)
    out = []
    for idxs in groups.values():
        x0 = min(words[i][0][0] for i in idxs)
        y0 = min(words[i][0][1] for i in idxs)
        x1 = max(words[i][0][2] for i in idxs)
        y1 = max(words[i][0][3] for i in idxs)
        # 按 x 序拼接短语文本（CJK 无分隔、ASCII 词间空格）
        ordered = sorted(idxs, key=lambda i: (words[i][0][0], words[i][0][1]))
        desc = ""
        for i in ordered:
            desc = _join_text(desc, words[i][1])
        out.append({"bbox": [x0, y0, x1, y1], "desc": desc})
    return out


def line_boxes(lines):
    """旧行为：非空 text 行 → 行框；返回 (候选, 空text行列表)。"""
    cands, empty = [], []
    for ln in lines:
        text = (ln.get("text") or "").strip()
        if "x" not in ln or "y" not in ln:
            continue
        if not text:
            empty.append(ln)
            continue
        cands.append({"bbox": [ln["x"][0], ln["y"][0], ln["x"][1], ln["y"][1]], "desc": text})
    return cands, empty


def merge_text_candidates(cands, y_ov=Y_OVERLAP_MERGE, min_gap=0):
    """T2.3 去重叠：x 相交且（垂直重叠 > y_ov×最小高度，或垂直间距 ≤ min_gap）→ 并框。"""
    out = []
    for c in cands:
        bb = c["bbox"]
        hit = None
        for a in out:
            ab = a["bbox"]
            x_ov = min(ab[2], bb[2]) - max(ab[0], bb[0])
            if x_ov <= 0:
                continue
            y_ov_px = min(ab[3], bb[3]) - max(ab[1], bb[1])
            min_h = min(ab[3] - ab[1], bb[3] - bb[1])
            v_gap = max(ab[1], bb[1]) - min(ab[3], bb[3])  # >=0 表示不重叠
            if min_h > 0 and y_ov_px > y_ov * min_h:
                hit = a
                break
            if min_gap > 0 and 0 <= v_gap <= min_gap:
                hit = a
                break
        if hit is None:
            out.append({"bbox": list(bb), "desc": c["desc"]})
        else:
            hb = hit["bbox"]
            hit["bbox"] = [min(hb[0], bb[0]), min(hb[1], bb[1]),
                           max(hb[2], bb[2]), max(hb[3], bb[3])]
            hit["desc"] = _join_text(hit["desc"], c["desc"])
    return out


# Backward-compat alias: this used to be `merge_boxes`, which collided with
# core.utils.merge_boxes (same name, different semantics: text-candidate
# merging here vs geometric rectangle union there). Keep the old name working
# for one release, but new code should use `merge_text_candidates`.
merge_boxes = merge_text_candidates


def suggest(probe_path, pattern=None, inset=2, level="word", min_gap=0):
    data, lines, w, h = load_probe(probe_path)
    try:
        rx = re.compile(pattern) if pattern else None
    except re.error as exc:
        print(json.dumps({"error": f"--match 不是合法正则: {exc}"}, ensure_ascii=False), file=sys.stderr)
        sys.exit(2)

    cands = []
    word_fallback = False
    if level == "word":
        words = collect_words(data, lines)
        if words:
            cands = phrase_boxes(words)
        else:
            # T2.5: 老 sidecar 无 words → 回退行级（非空 text 行）
            word_fallback = True
            _log.warning("[suggest] probe sidecar 无 words 字段，回退行级建议")
            cands, _ = line_boxes(lines)
    else:
        cands, _ = line_boxes(lines)

    # T3: OCR 缺失（词表为空回退 / --level line）时空 text 行 → "Line {n}" 坐标候选 + 降级提示；
    #     OCR 正常（word 模式已有词）时行本无文本则不强插整页宽框，避免破坏 T2 词级成果。
    if level == "line" or word_fallback:
        coord_lines = [ln for ln in lines
                       if not (ln.get("text") or "").strip() and "x" in ln and "y" in ln]
        if coord_lines:
            for ln in coord_lines:
                cands.append({"bbox": [ln["x"][0], ln["y"][0], ln["x"][1], ln["y"][1]],
                              "desc": f"Line {ln.get('n', '?')}"})
            _log.warning("[suggest] OCR 文本缺失，已降级为纯坐标候选；装 rapidocr_onnxruntime 可出文字")

    cands = merge_text_candidates(cands, min_gap=min_gap)

    annotations = []
    for c in cands:
        text = c["desc"].strip()
        if not text:
            continue
        hit = bool(rx and rx.search(text))
        annotations.append({
            "type": "rect",
            "locate": "coord",
            "bbox": narrow_bbox(c["bbox"], inset, w, h),
            "desc": text,
            "suggested_by": "match" if hit else "all",
        })
    # --match 命中排最前，其后按 y、x 稳定排序
    annotations.sort(key=lambda a: (0 if a["suggested_by"] == "match" else 1,
                                    a["bbox"][1], a["bbox"][0]))
    return {"schema": "1.0", "annotations": annotations}


def main():
    parser = argparse.ArgumentParser(description="probe sidecar → 窄框标注草稿（T8/AG3 T2 词级+T3 降级）")
    parser.add_argument("probe", help="*.probe.json（probe.py --ocr --out-auto 产物）")
    parser.add_argument(
        "--match",
        help="行/短语文本正则；命中者排第一并标 suggested_by=match"
             "（未命中项仍保留，标 all）")
    parser.add_argument("--out", help="输出 annotations JSON 路径；未给打印 stdout")
    parser.add_argument("--inset", type=int, default=2, help="窄框向内收缩像素（默认 2）")
    parser.add_argument("--level", choices=["word", "line"], default="word",
                        help="T2: word=词级短语窄框(默认) line=旧行级整行框")
    parser.add_argument("--min-gap", type=int, default=0, metavar="PX",
                        help="T2.3: 垂直间距≤该像素且 x 相交的框合并（0=不过滤，兼容旧行为）")
    args = parser.parse_args()

    try:
        result = suggest(args.probe, args.match, args.inset, args.level, args.min_gap)
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": f"读取 probe 失败: {exc}"}, ensure_ascii=False), file=sys.stderr)
        sys.exit(2)

    payload = json.dumps(result, ensure_ascii=False, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(payload + "\n")
        print(json.dumps({"ok": True, "out": args.out,
                          "count": len(result["annotations"])}, ensure_ascii=False))
    else:
        print(payload)


if __name__ == "__main__":
    main()
