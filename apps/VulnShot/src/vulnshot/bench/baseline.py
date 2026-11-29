"""T12 baseline comparison: perceptual hash + known-good SHA comparison."""
from __future__ import annotations

import json
import os
import sys
import tempfile
from typing import Any

from PIL import Image

from vulnshot.bench.assets import (
    _ANN_BADLOCATE,
    _ANN_OK,
    _ANN_SINGLE,
    _BASELINE_PATH,
    _EV_DIR,
    _EV_SMOKE,
    _EV_WRAP,
    _EV_WRAP_ANN,
)
from vulnshot.bench.shell import _sh
from vulnshot.infra.paths import ROOT as _PROJECT_ROOT

# Optional dependency: numpy is only needed for the perceptual-hash mode.
np: Any = None
_HAS_NUMPY = False
try:
    import numpy as _np_mod

    np = _np_mod
    _HAS_NUMPY = True
except ImportError:
    pass


def compute_phash(img_path, hash_size=16):
    """Compute perceptual hash of an image."""
    img = Image.open(img_path).convert("L").resize((hash_size + 1, hash_size), Image.LANCZOS)
    pixels = np.array(img, dtype=np.float64)
    # Simple DCT-based perceptual hash
    diff = pixels[:, 1:] > pixels[:, :-1]
    return "".join(str(int(b)) for b in diff.flatten())


def hamming_distance(h1, h2):
    """Hamming distance between two binary hashes."""
    return sum(c1 != c2 for c1, c2 in zip(h1, h2, strict=False))


def regression_test(output_dir, golden_dir=None, threshold=10):
    """C1: Regression test against golden images.

    golden_dir defaults to output_dir + "/golden/"
    """
    if not golden_dir:
        golden_dir = os.path.join(output_dir, "golden")

    results = []
    if not os.path.isdir(output_dir):
        return {"ok": False, "error": "output dir not found"}

    for f in sorted(os.listdir(output_dir)):
        if not f.lower().endswith((".png", ".jpg", ".jpeg")):
            continue
        img_path = os.path.join(output_dir, f)
        golden_path = os.path.join(golden_dir, f)

        if not os.path.isfile(golden_path):
            results.append({"file": f, "status": "new (no golden)"})
            continue

        try:
            h1 = compute_phash(img_path)
            h2 = compute_phash(golden_path)
            dist = hamming_distance(h1, h2)
            passed = dist <= threshold
            results.append({
                "file": f,
                "status": "pass" if passed else "FAIL",
                "distance": dist,
                "threshold": threshold,
            })
        except Exception as e:
            results.append({"file": f, "status": "error", "error": str(e)})

    passed = all(r.get("status") in ("pass", "new (no golden)") for r in results)
    return {"ok": passed, "results": results, "total": len(results)}


def _sha256_file(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _first_rect(rendered_geom):
    for it in rendered_geom or []:
        if isinstance(it, list) and len(it) >= 2 and it[0] == "rect" \
                and isinstance(it[1], list) and len(it[1]) == 4:
            return it[1]
    return None


def _write_fixture_stitch(td):
    """T10/T11 样张（确定性随机行 + 重叠视口 / 左右面板）。"""
    import random
    random.seed(42)
    base = Image.new("RGB", (800, 1600))
    px = base.load()
    for y in range(1600):
        row = bytes(random.getrandbits(8) for _ in range(800 * 3))
        for x in range(800):
            px[x, y] = (row[3 * x], row[3 * x + 1], row[3 * x + 2])
    a = os.path.join(td, "sb_a.png")
    b = os.path.join(td, "sb_b.png")
    base.crop((0, 0, 800, 600)).save(a)
    base.crop((0, 400, 800, 1000)).save(b)
    left = os.path.join(td, "sb_left.png")
    right = os.path.join(td, "sb_right.png")
    Image.new("RGB", (400, 300), (30, 30, 60)).save(left)
    Image.new("RGB", (400, 500), (60, 30, 30)).save(right)
    return a, b, left, right


def run_baseline_checks(baseline_path=None):
    """T12: 按 baseline_sha.json 比对 ann_ok sha / e_sample 几何 / 各 CLI rc。"""
    baseline_path = baseline_path or _BASELINE_PATH
    if not os.path.isfile(baseline_path):
        return {"ok": False, "results": [{"name": "baseline_file", "ok": False,
                                          "detail": f"baseline 缺失: {baseline_path}"}]}
    with open(baseline_path, encoding="utf-8") as f:
        base = json.load(f)
    py = sys.executable
    results = []
    ann = os.path.join(_PROJECT_ROOT, "annotate.py")

    def add(name, ok, detail):
        results.append({"name": name, "ok": bool(ok), "detail": detail})

    with tempfile.TemporaryDirectory(prefix="vsreg_") as td:
        # 1) ann_ok 渲染 sha256
        out_png = os.path.join(td, "ann_ok.png")
        out_json = os.path.join(td, "ann_ok.ann.json")
        rc, _, err = _sh([py, ann, _EV_SMOKE, _ANN_OK, out_png, "--out", out_json])
        if rc != 0 or not os.path.isfile(out_png):
            add("ann_ok_sha256", False, f"annotate rc={rc} err={err[:160]}")
        else:
            got = _sha256_file(out_png)
            add("ann_ok_sha256", got == base.get("ann_ok_sha256"),
                f"got={got[:16]}.. expect={str(base.get('ann_ok_sha256'))[:16]}..")

        # 2) ev_devtools_wrap 渲染几何（e_sample）
        w_out = os.path.join(td, "wrap.png")
        w_json = os.path.join(td, "wrap.ann.json")
        rc, _, err = _sh([py, ann, _EV_WRAP, _EV_WRAP_ANN, w_out, "--out", w_json])
        geom = None
        if rc == 0 and os.path.isfile(w_json):
            try:
                with open(w_json, encoding="utf-8") as f:
                    geom = _first_rect(json.load(f).get("rendered_geom"))
            except Exception:
                geom = None
        add("e_sample_geom", geom == base.get("e_sample_geom"),
            f"got={geom} expect={base.get('e_sample_geom')}")

        # 3) 各 CLI rc 基线
        single = os.path.join(td, "single.json")
        badlocate = os.path.join(td, "badlocate.json")
        with open(single, "w", encoding="utf-8") as f:
            json.dump(_ANN_SINGLE, f, ensure_ascii=False)
        with open(badlocate, "w", encoding="utf-8") as f:
            json.dump(_ANN_BADLOCATE, f, ensure_ascii=False)
        sb_a, sb_b, sb_l, sb_r = _write_fixture_stitch(td)

        cmds = {
            "probe_ocr": [py, os.path.join(_PROJECT_ROOT, "probe.py"), _EV_SMOKE,
                          "--ocr", "--out", os.path.join(td, "probe.json")],
            "annotate_bbox_no_locate": [py, ann, _EV_SMOKE, single,
                                        os.path.join(td, "single.png"),
                                        "--out", os.path.join(td, "single.ann.json")],
            "annotate_invalid_locate_no_geom": [py, ann, _EV_SMOKE, badlocate,
                                                os.path.join(td, "bad.png")],
            "crop": [py, os.path.join(_PROJECT_ROOT, "crop.py"), _EV_SMOKE,
                     os.path.join(td, "crop.png")],
            "pipeline_default": [py, os.path.join(_PROJECT_ROOT, "pipeline.py"),
                                 "--img", _EV_SMOKE, "--annotations", _ANN_OK,
                                 "--output-dir", td, "--out", os.path.join(td, "pipe.json")],
            "gate_ev_compliance": [py, os.path.join(_PROJECT_ROOT, "gate.py"),
                                   "compliance", _EV_DIR],
            "suggest": [py, os.path.join(_PROJECT_ROOT, "annotate_suggest.py"),
                        os.path.join(_EV_DIR, "ev_smoke.probe.json"),
                        "--match", "oauth|webHost", "--out", os.path.join(td, "draft.json")],
            "ingest": [py, os.path.join(_PROJECT_ROOT, "browser_ingest.py"), _EV_SMOKE,
                       "--evidence-dir", os.path.join(td, "ev")],
            "stitch_v": [py, os.path.join(_PROJECT_ROOT, "stitch.py"), "--mode", "v",
                         "--out", os.path.join(td, "v.png"), sb_a, sb_b],
            "stitch_h": [py, os.path.join(_PROJECT_ROOT, "stitch.py"), "--mode", "h",
                         "--out", os.path.join(td, "h.png"), sb_l, sb_r],
        }
        expected = base.get("cli_rc", {})
        for name, cmd in cmds.items():
            if name not in expected:
                add(name, False, "baseline 缺该 CLI 项")
                continue
            rc, _, err = _sh(cmd, timeout=300)
            add(name, rc == expected[name], f"rc={rc} expect={expected[name]}"
                                            + (f" err={err[:120]}" if rc != expected[name] else ""))

    return {"ok": all(r["ok"] for r in results), "results": results,
            "total": len(results)}

