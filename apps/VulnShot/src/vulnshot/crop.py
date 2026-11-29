#!/usr/bin/env python3
"""crop.py - Real image cropping for VulnShot evidence screenshots.

Produces a genuinely smaller PNG (not an overlay marker like annotate type:"crop").

Token-friendly contract: stdout is ALWAYS exactly one compact JSON line built
with core.utils.make_summary. No image bytes, no base64, no progress logs.

Usage:
  python crop.py <img_in>                          # auto-trim solid margins (default)
  python crop.py <img_in> --box 5%,8%,95%,92%      # percent box (resolution-independent)
  python crop.py <img_in> --box 40,86,1220,726     # pixel box
  python crop.py <img_in> --to-text "keyword"      # crop to OCR line bbox (probe cache)
  python crop.py <img_in> --to-line 3              # crop to Nth probe line (0-based)
  python crop.py <img_in> --in-place               # overwrite source
  python crop.py <img_in> --out c.png --pad 8 --tol 24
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
    clamp,
    get_image_size,
    load_probe_cache,
    make_summary,
    normalize_ocr,
    run,
    safe_load_json,
)
from vulnshot.infra.paths import ROOT as _PROJECT_ROOT


def fail(msg):
    """Emit one-line error JSON and exit 1 (no traceback on stdout)."""
    print(json.dumps(make_summary(
        status="error", severity="block", attention_required=True, error=str(msg),
    ), ensure_ascii=False))
    sys.exit(1)


def parse_box(spec, w, h):
    """Parse 'x0,y0,x1,y1' with optional %% per token into clamped pixel box.

    % values are resolution-independent: x tokens scale by w, y tokens by h.
    Raises ValueError on malformed or empty-after-clamp boxes.
    """
    parts = [p.strip() for p in str(spec).split(",")]
    if len(parts) != 4:
        raise ValueError(f"box needs 4 comma values (x0,y0,x1,y1): {spec!r}")
    vals = []
    for i, p in enumerate(parts):
        if not p:
            raise ValueError(f"empty box token #{i}: {spec!r}")
        try:
            if p.endswith("%"):
                num = float(p[:-1])
                base = w if i % 2 == 0 else h
                vals.append(int(round(num / 100.0 * base)))
            else:
                vals.append(int(round(float(p))))
        except ValueError:
            raise ValueError(f"bad box token {p!r} in {spec!r}") from None
    x0, y0, x1, y1 = vals
    x0, x1 = clamp(min(x0, x1), 0, w), clamp(max(x0, x1), 0, w)
    y0, y1 = clamp(min(y0, y1), 0, h), clamp(max(y0, y1), 0, h)
    if x1 <= x0 or y1 <= y0:
        raise ValueError(f"box collapses to empty after clamp: {[x0, y0, x1, y1]}")
    return (x0, y0, x1, y1)


def auto_box(img, tol=16, pad=4):
    """Detect content bbox of a solid-margin screenshot and pad it.

    Background = mean of the 4 corner pixels; a pixel within `tol` per channel
    counts as background. Pure PIL/stdlib (bytes slices, C-speed), zero extra deps.

    Returns (box, already_tight): already_tight=True when content touches all
    four borders (nothing effectively trimmed; still written out).
    """
    w, h = img.size
    data = img.tobytes()          # RGB, row-major
    stride = w * 3

    def px(x, y):
        i = y * stride + x * 3
        return data[i], data[i + 1], data[i + 2]

    corners = [px(0, 0), px(w - 1, 0), px(0, h - 1), px(w - 1, h - 1)]
    bg = tuple(sum(c[i] for c in corners) // 4 for i in range(3))

    def off(ch):
        lo = bg[ch] - tol
        hi = bg[ch] + tol
        return lo, hi

    bounds = [off(0), off(1), off(2)]

    def row_has_content(y):
        row = data[y * stride:(y + 1) * stride]
        for ch, (lo, hi) in enumerate(bounds):
            vals = row[ch::3]
            if min(vals) < lo or max(vals) > hi:
                return True
        return False

    def col_has_content(x):
        for ch, (lo, hi) in enumerate(bounds):
            vals = data[x * 3 + ch::stride]
            if min(vals) < lo or max(vals) > hi:
                return True
        return False

    top = next((y for y in range(h) if row_has_content(y)), 0)
    bot = next((y for y in range(h - 1, -1, -1) if row_has_content(y)), h - 1)
    lft = next((x for x in range(w) if col_has_content(x)), 0)
    rgt = next((x for x in range(w - 1, -1, -1) if col_has_content(x)), w - 1)

    already_tight = (top == 0 and bot == h - 1 and lft == 0 and rgt == w - 1)
    # PIL crop bounds are exclusive: rgt/bot + pad + 1 keeps `pad` full margin px
    box = (
        clamp(lft - pad, 0, w),
        clamp(top - pad, 0, h),
        clamp(rgt + pad + 1, 0, w),
        clamp(bot + pad + 1, 0, h),
    )
    return box, already_tight


def _load_probe_lines(img_in, probe_arg):
    """Probe lines for --to-text/--to-line: explicit file > cache > run probe.py."""
    if probe_arg:
        data = safe_load_json(probe_arg)
        if not isinstance(data, dict):
            raise ValueError(f"bad probe file: {probe_arg}")
        return data.get("lines") or []
    data, _ = load_probe_cache(img_in, ocr=True)
    if data is None:
        r = run([sys.executable, os.path.join(_PROJECT_ROOT, "probe.py"),
                 img_in, "--ocr"], timeout=180)
        if r.returncode != 0:
            raise ValueError("probe failed: " + (r.stderr or r.stdout or "")[:200])
        try:
            data = json.loads(r.stdout)
        except (ValueError, TypeError):
            raise ValueError("probe output is not JSON") from None
    return (data or {}).get("lines") or []


def probe_box(img_in, args, w, h, pad):
    """Crop box of an OCR/probe line: --to-text keyword match, else --to-line N."""
    lines = _load_probe_lines(img_in, args.probe)
    if not lines:
        raise ValueError("no probe lines available")
    line = None
    if args.to_text:
        want = normalize_ocr(args.to_text)
        for ln in lines:
            if want and want in normalize_ocr(ln.get("text") or ""):
                line = ln
                break
        if line is None:
            raise ValueError(f"keyword not found in probe lines: {args.to_text!r}")
    elif args.to_line is not None:
        idx = int(args.to_line)
        if idx < 0 or idx >= len(lines):
            raise ValueError(f"--to-line {idx} out of range (0..{len(lines) - 1})")
        line = lines[idx]
    if line is None:
        raise ValueError("no target line")
    xs, ys = line.get("x"), line.get("y")
    if xs and ys and len(xs) >= 2 and len(ys) >= 2:
        x0, x1, y0, y1 = xs[0], xs[1], ys[0], ys[1]
    elif line.get("bbox") and len(line["bbox"]) == 4:
        x0, y0, x1, y1 = line["bbox"]
    else:
        raise ValueError(f"probe line {line.get('n', '?')} has no coordinates")
    box = (
        clamp(int(x0) - pad, 0, w),
        clamp(int(y0) - pad, 0, h),
        clamp(int(x1) + pad, 0, w),
        clamp(int(y1) + pad, 0, h),
    )
    if box[2] <= box[0] or box[3] <= box[1]:
        raise ValueError(f"line box collapses to empty: {list(box)}")
    return box


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="crop.py",
        description="Real image crop: auto-trim margins, percent/pixel box, OCR-line crop. "
                    "stdout = one compact JSON line.",
    )
    p.add_argument("img_in", nargs="?", default=None,
                   help="source image path (or pass it via --img)")
    p.add_argument("img_out", nargs="?", default=None,
                   help="output path (optional; default <stem>_crop.<ext>)")
    p.add_argument("--img", dest="img_opt", default=None,
                   help="source image path (same as positional img_in)")
    p.add_argument("--box", default=None,
                   help="explicit box x0,y0,x1,y1 — px or %% per token (e.g. 5%%,8%%,95%%,92%%)")
    p.add_argument("--auto", action="store_true",
                   help="auto-trim solid margins (default mode; flag optional)")
    p.add_argument("--pad", type=int, default=4,
                   help="margin kept around detected content in auto/line mode (default 4)")
    p.add_argument("--tol", type=int, default=16,
                   help="background tolerance per channel, auto mode (default 16)")
    p.add_argument("--to-text", dest="to_text", default=None,
                   help="crop to the probe/OCR line containing this keyword")
    p.add_argument("--to-line", dest="to_line", type=int, default=None,
                   help="crop to probe line index N (0-based)")
    p.add_argument("--in-place", action="store_true", help="overwrite the source image")
    p.add_argument("--out", default=None, help="output path (same as positional img_out)")
    p.add_argument("--probe", default=None,
                   help="explicit probe JSON file for --to-text/--to-line (avoids re-OCR)")
    p.add_argument("--quiet", action="store_true",
                   help="accepted for API compatibility (output is already JSON-only)")
    args = p.parse_args(argv)

    if args.img_in and args.img_opt:
        p.error("input given twice: positional img_in and --img are mutually exclusive")
    img_in = args.img_opt or args.img_in
    if not img_in:
        p.error("input image required: pass positional <img_in> or --img <path>")
    args.img_in = img_in

    if not get_image_size(args.img_in):
        fail(f"cannot open {args.img_in}")
    try:
        im = Image.open(args.img_in)
        im.load()
        im = im.convert("RGB")
    except Exception as e:
        fail(f"cannot open {args.img_in}: {e}")
    w, h = im.size
    if w == 0 or h == 0:
        fail(f"empty image: {args.img_in}")

    already_tight = False
    try:
        if args.to_text is not None or args.to_line is not None:
            box = probe_box(args.img_in, args, w, h, args.pad)
        elif args.box:
            box = parse_box(args.box, w, h)
        else:
            box, already_tight = auto_box(im, tol=args.tol, pad=args.pad)
    except ValueError as e:
        fail(e)

    if args.in_place:
        out = args.img_in
    elif args.out:
        out = args.out
    elif args.img_out:
        out = args.img_out
    else:
        stem, ext = os.path.splitext(args.img_in)
        out = stem + "_crop" + (ext or ".png")

    out_dir = os.path.dirname(os.path.abspath(out))
    if not os.path.isdir(out_dir):
        fail(f"output directory missing: {out_dir}")

    try:
        cropped = im.crop(tuple(box))
        if out.lower().endswith((".jpg", ".jpeg")):
            cropped = cropped.convert("RGB")
        cropped.save(out)
    except Exception as e:
        fail(f"write failed {out}: {e}")

    size = get_image_size(out) or list(cropped.size)
    summary = make_summary(
        status="ok",
        output=out,
        size=list(size),
        crop=[int(v) for v in box],
        cropped=(not already_tight),
    )
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        fail(f"{type(e).__name__}: {e}")
