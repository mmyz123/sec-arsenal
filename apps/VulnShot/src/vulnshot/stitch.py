#!/usr/bin/env python3
"""stitch.py - T10/T11: 长面板纵向拼接 / 多面板横向拼接。

T10 (--mode v): 同一滚动面板的连续 viewport 截图按重叠区对齐后纵向拼接，
不重复不割裂。重叠量 --overlap N 显式给出；缺省自动检测——以"末行≈首行近似"
为线索，用行指纹（行降采样签名）在上图底部与下图顶部间搜索误差最小的重叠，
容忍压缩/抗锯齿带来的像素级噪声。

T11 (--mode h): 左右面板横向拼接，高度不齐时按边缘行向内补齐后并排。

用法:
  python stitch.py --mode v --out merged.png a.png b.png c.png
  python stitch.py --mode v --overlap 200 --out merged.png a.png b.png
  python stitch.py --mode h --out side.png left.png right.png
"""
import argparse
import json
import os
import sys

from PIL import Image

_SIG_W = 24          # 行指纹宽度（降采样列数）
_ERR_MAX = 25.0      # 最佳重叠的指纹平均误差上限（超过则判为无重叠，直接对接）
_ERR_EXACT = 3.0     # 低于此值视为精确对齐


def _row_sigs(im):
    """每行 → 长度 _SIG_W 的灰度指纹（列表按 y 索引）。"""
    g = im.convert("L")
    w, h = g.size
    sigs = []
    for y in range(h):
        row = g.crop((0, y, w, y + 1)).resize((_SIG_W, 1))
        sigs.append(list(row.tobytes()))
    return sigs


def _find_overlap(acc, nxt, max_ov=None, min_ov=4):
    """在 acc 底部 × nxt 顶部间搜索最佳纵向重叠像素数（无有效重叠 → 0）。"""
    h1, h2 = acc.size[1], nxt.size[1]
    if max_ov is None:
        max_ov = min(h1, h2) // 2
    max_ov = min(max_ov, h1 - 4, h2 - 4)
    if max_ov < min_ov:
        return 0, None
    sa, sb = _row_sigs(acc), _row_sigs(nxt)
    best, best_err = 0, float("inf")
    for ov in range(min_ov, max_ov + 1):
        err = 0.0
        n = 0
        for i in range(ov):
            d = sa[h1 - ov + i]
            e = sb[i]
            err += sum(abs(x - y) for x, y in zip(d, e, strict=False))
            n += 1
        err /= (n * _SIG_W)
        if err < best_err:
            best, best_err = ov, err
    if best_err > _ERR_MAX:
        return 0, best_err
    return best, best_err


def _edge_pad(canvas, target_w):
    """右缘按最后一列复制补宽（同面板宽度不一致时的无损补齐）。"""
    w, h = canvas.size
    if w >= target_w:
        return canvas
    col = canvas.crop((w - 1, 0, w, h)).resize((target_w - w, h))
    canvas.paste(col, (w, 0))
    return canvas


def _edge_pad_h(im, target_h):
    """下缘按最后一行复制补高（横向拼接高度不齐时）。"""
    w, h = im.size
    if h >= target_h:
        return im
    row = im.crop((0, h - 1, w, h)).resize((w, target_h - h))
    im.paste(row, (0, h))
    return im


def stitch_v(paths, overlap=None, out=None):
    imgs = [Image.open(p).convert("RGB") for p in paths]
    acc = imgs[0]
    overlaps = []
    for nxt in imgs[1:]:
        if overlap is not None:
            ov = max(0, min(overlap, acc.size[1] - 4, nxt.size[1] - 4))
            err = None
        else:
            ov, err = _find_overlap(acc, nxt)
        overlaps.append({"overlap": ov, "err": None if err is None else round(err, 3)})
        w = max(acc.size[0], nxt.size[0])
        acc = _edge_pad(acc, w)
        nxt = _edge_pad(nxt, w)
        canvas = Image.new("RGB", (w, acc.size[1] + nxt.size[1] - ov))
        canvas.paste(acc, (0, 0))
        canvas.paste(nxt, (0, acc.size[1] - ov))
        acc = canvas
    if out:
        acc.save(out)
    return {"ok": True, "mode": "v", "out": out, "size": list(acc.size),
            "overlaps": overlaps, "inputs": len(imgs)}


def stitch_h(paths, out=None):
    imgs = [Image.open(p).convert("RGB") for p in paths]
    th = max(im.size[1] for im in imgs)
    imgs = [_edge_pad_h(im, th) for im in imgs]
    tw = sum(im.size[0] for im in imgs)
    canvas = Image.new("RGB", (tw, th))
    x = 0
    for im in imgs:
        canvas.paste(im, (x, 0))
        x += im.size[0]
    if out:
        canvas.save(out)
    return {"ok": True, "mode": "h", "out": out, "size": list(canvas.size),
            "panels": [list(im.size) for im in imgs], "inputs": len(imgs)}


def main():
    parser = argparse.ArgumentParser(description="面板截图拼接（T10 纵向 / T11 横向）")
    parser.add_argument("--mode", choices=["v", "h"], required=True,
                        help="v=纵向长列表拼接, h=多面板横向拼接")
    parser.add_argument("--overlap", type=int, default=None,
                        help="v 模式相邻图重叠像素数（缺省自动检测）")
    parser.add_argument("--out", required=True, help="输出图片路径")
    parser.add_argument("images", nargs="+", help="输入截图（按拼接顺序）")
    args = parser.parse_args()

    for p in args.images:
        if not os.path.isfile(p):
            print(json.dumps({"ok": False, "error": f"输入不存在: {p}"}, ensure_ascii=False),
                  file=sys.stderr)
            sys.exit(1)
    result = (stitch_v(args.images, args.overlap, args.out) if args.mode == "v"
              else stitch_h(args.images, args.out))
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
