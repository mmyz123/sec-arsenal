"""AG3 checks: manifest geometry, region means, label opacity, word boxes, degrade, live RPC."""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile

from PIL import Image

from vulnshot.bench.assets import _AG3_SIDECAR, _EV_SMOKE
from vulnshot.bench.shell import _sh
from vulnshot.infra.paths import ROOT as _PROJECT_ROOT


def _manifest_geom_box(out_json, types=("textbox", "label")):
    """从 annotate manifest rendered_geom 取第一个指定类型几何框。"""
    boxes = _manifest_geom_boxes(out_json, types)
    return boxes[0] if boxes else None


def _manifest_geom_boxes(out_json, types=("label",)):
    """取 annotate manifest rendered_geom 中所有指定类型几何框。"""
    try:
        with open(out_json, encoding="utf-8-sig") as f:
            geom = json.load(f).get("rendered_geom") or []
    except Exception:
        return []
    out = []
    for it in geom:
        if isinstance(it, list) and len(it) >= 2 and it[0] in types \
                and isinstance(it[1], list) and len(it[1]) == 4:
            out.append(it[1])
    return out


def _region_means(img_path, boxes):
    """各框区域内像素平均亮度（0-255）；越界框自动裁剪，空框跳过。"""
    im = Image.open(img_path).convert("L")
    means = []
    for b in boxes:
        x0, y0 = max(0, int(b[0])), max(0, int(b[1]))
        x1, y1 = min(im.width, int(b[2])), min(im.height, int(b[3]))
        if x1 <= x0 or y1 <= y0:
            continue
        hist = im.crop((x0, y0, x1, y1)).histogram()
        total = sum(hist) or 1
        means.append(sum(i * c for i, c in enumerate(hist)) / total)
    return means


def _check_ag3_label_no_opaque():
    """AG3 T1（T5.2 #1）: 真实 sidecar → suggest → 默认 halo 渲染 → 标签区不得近黑压盖。

    断言: 每个标签框区域 luminance > 40/255, 且与 solid(旧实心黑底) 对照明显更亮
    （反例对照: halo 均值 - solid 均值 >= 40）。真实资产缺失时降级为白底合成样例。
    """
    sidecar = _AG3_SIDECAR
    img = sidecar[:-len(".probe.json")] if sidecar.endswith(".probe.json") else ""
    real_asset = os.path.isfile(sidecar) and os.path.isfile(img)
    if not real_asset:
        return _synthetic_label_check(no_opaque_only=False)

    suggest = os.path.join(_PROJECT_ROOT, "annotate_suggest.py")
    ann = os.path.join(_PROJECT_ROOT, "annotate.py")
    with tempfile.TemporaryDirectory() as td:
        draft = os.path.join(td, "draft.json")
        rc, _, err = _sh([sys.executable, suggest, sidecar, "--out", draft])
        if rc != 0 or not os.path.isfile(draft):
            return False, f"suggest rc={rc} err={err[:200]}"
        means = {}
        for mode in ("halo", "solid"):
            out = os.path.join(td, f"{mode}.png")
            outj = os.path.join(td, f"{mode}.json")
            rc, _, err = _sh([sys.executable, ann, img, draft, out,
                              "--probe", sidecar, "--label-bg", mode,
                              "--out", outj], timeout=180)
            if rc != 0 or not os.path.isfile(out):
                return False, f"annotate({mode}) rc={rc} err={err[:200]}"
            boxes = _manifest_geom_boxes(outj)
            if not boxes:
                return False, f"annotate({mode}) rendered_geom 无 label 框"
            means[mode] = _region_means(out, boxes)
        h, s = means["halo"], means["solid"]
        if len(h) != len(s):
            return False, f"label 框数不一致 halo={len(h)} solid={len(s)}"
        h_mean = sum(h) / len(h)
        s_mean = sum(s) / len(s)
        dark = sum(1 for v in h if v <= 40)
        gap = h_mean - s_mean
        ok = bool(h) and dark == 0 and gap >= 40
        return ok, f"n={len(h)} halo_mean={h_mean:.0f} solid_mean={s_mean:.0f} " \
                   f"gap={gap:.0f} dark(<=40)={dark} (须 dark=0 且 gap>=40)"


def _synthetic_label_check(no_opaque_only=True):
    """T1 降级: 白底合成 text 标注，绝对亮度断言（无真实资产时用）。"""
    with tempfile.TemporaryDirectory() as td:
        bg = os.path.join(td, "t1_white.png")
        Image.new("RGB", (480, 160), (255, 255, 255)).save(bg)
        ann = os.path.join(td, "t1_ann.json")
        with open(ann, "w", encoding="utf-8") as f:
            json.dump([{"type": "text", "locate": "coord", "point": [240, 80],
                        "content": "T1 说明 避让断言", "desc": "t1 avoid"}],
                      f, ensure_ascii=False)
        out = os.path.join(td, "t1_out.png")
        outj = os.path.join(td, "t1_out.json")
        rc, _, err = _sh([sys.executable, os.path.join(_PROJECT_ROOT, "annotate.py"),
                          bg, ann, out, "--out", outj], timeout=120)
        if rc != 0 or not os.path.isfile(out):
            if not os.path.isfile(_EV_SMOKE):
                return False, "asset missing: 真实 sidecar 与 ev_smoke 均缺失"
            return False, f"annotate rc={rc} err={err[:200]}"
        box = _manifest_geom_box(outj) or [240, 70, 420, 116]
        means = _region_means(out, [box])
        mean = means[0] if means else 0.0
        ok = mean > 40
        return ok, f"synthetic label_box={list(box)} mean={mean:.0f} " \
                   f"(mean<=40 判不透明压黑)"


def _check_ag3_word_boxes():
    """AG3 T2（T5.2 #2）: 默认 word 级 → 框数与词数同量级(>40) 且无跨页宽框;
    --level line 保留旧行为（信息项，不强制 fail）。"""
    sidecar = _AG3_SIDECAR
    if not os.path.isfile(sidecar):
        return False, f"asset missing: {sidecar}"
    suggest = os.path.join(_PROJECT_ROOT, "annotate_suggest.py")
    with tempfile.TemporaryDirectory() as td:
        d1 = os.path.join(td, "t2_draft.json")
        rc, _, err = _sh([sys.executable, suggest, sidecar, "--level", "word",
                          "--out", d1])
        if rc != 0 or not os.path.isfile(d1):
            return False, f"suggest rc={rc} err={err[:200]}"
        try:
            with open(d1, encoding="utf-8-sig") as f:
                anns = json.load(f).get("annotations") or []
            with open(sidecar, encoding="utf-8-sig") as f:
                side = json.load(f)
            width = side.get("width") or 0
            n_words = len(side.get("words") or [])
        except Exception as e:
            return False, f"parse failed: {e}"
        boxes = [a.get("bbox") for a in anns
                 if isinstance(a.get("bbox"), list) and len(a.get("bbox")) == 4]
        if not anns or not boxes:
            return False, f"annotations={len(anns)} boxes={len(boxes)} (须>0)"
        count_ok = len(boxes) > 40
        cross_page = sum(1 for b in boxes if width and (b[2] - b[0]) > 0.9 * width)
        max_w = max(b[2] - b[0] for b in boxes)
        worst = 0.0
        for i, a in enumerate(boxes):
            for b in boxes[i + 1:]:
                iw = max(0, min(a[2], b[2]) - max(a[0], b[0]))
                ih = max(0, min(a[3], b[3]) - max(a[1], b[1]))
                inter = iw * ih
                if inter <= 0:
                    continue
                area = min(max(1, (a[2] - a[0]) * (a[3] - a[1])),
                           max(1, (b[2] - b[0]) * (b[3] - b[1])))
                worst = max(worst, inter / area)
        overlap_ok = worst < 0.5
        # --match 命中优先（schema 语义回归）
        d3 = os.path.join(td, "t2_match.json")
        rc3, _, err3 = _sh([sys.executable, suggest, sidecar,
                            "--match", "mall", "--out", d3])
        first = {}
        if rc3 == 0 and os.path.isfile(d3):
            with open(d3, encoding="utf-8-sig") as f:
                a3 = json.load(f).get("annotations") or []
            first = a3[0] if a3 else {}
        match_ok = (rc3 == 0 and first.get("suggested_by") == "match"
                    and re.search("mall", str(first.get("desc", "")), re.I) is not None)
        # --level line: 旧行为回归（信息项）
        d2 = os.path.join(td, "t2_line.json")
        rc_line, _, err_line = _sh([sys.executable, suggest, sidecar,
                                    "--level", "line", "--out", d2])
        n_line = -1
        if rc_line == 0 and os.path.isfile(d2):
            try:
                with open(d2, encoding="utf-8-sig") as f:
                    n_line = len(json.load(f).get("annotations") or [])
            except Exception:
                n_line = -1
        ok = count_ok and cross_page == 0 and overlap_ok and match_ok
        return ok, f"word: n={len(boxes)} words={n_words} count_ok={count_ok} " \
                   f"cross_page(>0.9w)={cross_page} max_w={max_w}/{width} " \
                   f"worst_overlap={worst:.2f} match={first.get('desc','')!r} " \
                   f"suggested_by={first.get('suggested_by')} | line: rc={rc_line} " \
                   f"n={n_line} (info)" \
                   + (f" err={err_line[:100]}" if rc_line != 0 else "")


def _check_ag3_degrade():
    """AG3 T3（T5.2 #3）: OCR 缺失（无 words、行 text 空）→ 纯坐标 Line 框 + 降级提示 + exit 0。"""
    suggest = os.path.join(_PROJECT_ROOT, "annotate_suggest.py")
    with tempfile.TemporaryDirectory() as td:
        sidecar = os.path.join(td, "deg.probe.json")
        with open(sidecar, "w", encoding="utf-8") as f:
            json.dump({
                "width": 800, "height": 600, "role_mode": "heuristic",
                "ocr_status": "error",
                "ocr_error": "rapidocr-onnxruntime 未安装，pip install rapidocr-onnxruntime",
                "lines": [
                    {"n": 1, "y": [10, 40], "x": [5, 700], "text": "", "role": "other"},
                    {"n": 2, "y": [50, 80], "x": [5, 600], "text": "", "role": "other"},
                ],
            }, f, ensure_ascii=False)
        outj = os.path.join(td, "deg_ann.json")
        rc, out, err = _sh([sys.executable, suggest, sidecar, "--out", outj])
        if rc != 0:
            return False, f"rc={rc} (须 exit 0) err={err[:200]}"
        try:
            with open(outj, encoding="utf-8-sig") as f:
                anns = json.load(f).get("annotations") or []
        except Exception as e:
            return False, f"parse failed: {e}"
        descs = [a.get("desc", "") for a in anns]
        boxes_ok = len(anns) == 2 and all(d.startswith("Line ") for d in descs)
        blob = out + "\n" + err
        notice = "OCR 文本缺失" in blob and "无 words" in blob
        ok = boxes_ok and notice
        return ok, f"rc={rc} n={len(anns)} descs={descs} notice={notice}"


def _rpc_reachable(rpc_url, timeout=4):
    """secbrowser RPC 探活（agent.status）。"""
    import urllib.request
    body = json.dumps({"jsonrpc": "2.0", "id": 1,
                       "method": "agent.status", "params": {}}).encode("utf-8")
    req = urllib.request.Request(rpc_url, data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        return isinstance(payload, dict) and bool(payload.get("result"))
    except Exception:
        return False


def _check_ag3_capture_annotate():
    """AG3 T4（T5.2 #4）: RPC 可达 → 对当前已开页跑 capture_annotate（无 --url）
    → ok:true 且 boxes>0；RPC 不可达 → skip。"""
    rpc_url = "http://127.0.0.1:8890/"
    if not _rpc_reachable(rpc_url):
        return False, f"asset missing: secbrowser RPC {rpc_url} 不可达 (skip)"
    with tempfile.TemporaryDirectory() as td:
        rc, out, err = _sh([sys.executable,
                            os.path.join(_PROJECT_ROOT, "capture_annotate.py"),
                            "--rpc", rpc_url, "--evidence-dir", td], timeout=300)
        line = out.strip().splitlines()[-1] if out.strip() else ""
        try:
            res = json.loads(line)
        except Exception:
            res = {}
        annotated = res.get("annotated") or ""
        boxes = int(res.get("boxes") or 0)
        exists = bool(annotated) and os.path.isfile(annotated)
        if res.get("ok") is False and "headless" in (json.dumps(res, ensure_ascii=False).lower()):
            return False, "environment missing: secbrowser 处于 headless（windowless）模式不支持截图 (skip)"
        ok = rc == 0 and res.get("ok") is True and boxes > 0 and exists
        return ok, f"rc={rc} boxes={boxes} annotated_exists={exists}" \
                   + (f" err={err[:120]}" if rc != 0 else "") \
                   + (f" out={line[:200]}" if not res.get("ok") else "")


def _check_t4_capture_annotate_stub():
    """AG3 T4 确定性补测: stub RPC 供截图 → 一键链跑通、产物在位（RPC 关机时也测得到）。"""
    if not os.path.isfile(_EV_SMOKE):
        return False, f"asset missing: {_EV_SMOKE}"
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    shot_src = _EV_SMOKE

    class _StubHandler(BaseHTTPRequestHandler):
        def log_message(self, *a: object) -> None:
            pass

        def do_POST(self):
            try:
                n = int(self.headers.get("Content-Length") or 0)
                req = json.loads(self.rfile.read(n).decode("utf-8"))
            except Exception:
                req = {}
            if req.get("method") == "browser.screenshot":
                result = {"ok": True, "format": "png", "data": None,
                          "savedPath": shot_src, "fullPage": False}
            else:
                result = {}
            body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1),
                               "result": result}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), _StubHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory() as td:
            rc, out, err = _sh([sys.executable,
                                os.path.join(_PROJECT_ROOT, "capture_annotate.py"),
                                "--rpc", f"http://127.0.0.1:{port}/",
                                "--evidence-dir", td], timeout=300)
            line = out.strip().splitlines()[-1] if out.strip() else ""
            try:
                res = json.loads(line)
            except Exception:
                res = {}
            annotated = res.get("annotated") or ""
            boxes = int(res.get("boxes") or 0)
            exists = bool(annotated) and os.path.isfile(annotated)
            under_td = bool(annotated) and os.path.abspath(annotated).startswith(
                os.path.abspath(td) + os.sep)
            ok = rc == 0 and res.get("ok") is True and boxes > 0 and exists and under_td
            return ok, f"rc={rc} boxes={boxes} annotated_exists={exists} under_td={under_td}" \
                       + (f" err={err[:120]}" if rc != 0 else "") \
                       + (f" out={line[:200]}" if not res.get("ok") else "")
    finally:
        srv.shutdown()
        srv.server_close()


# ── 联动优化（verify --source-img / manifest probe 复用 / --devtools-panel）──
