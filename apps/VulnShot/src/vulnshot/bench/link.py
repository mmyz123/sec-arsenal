"""Link/devtools checks: single-run source image, manifest probe reuse, panel region."""
from __future__ import annotations

import json
import os
import sys
import tempfile

from vulnshot.bench.assets import _EV_SMOKE
from vulnshot.bench.shell import _sh
from vulnshot.infra.log import get_logger as _get_logger
from vulnshot.infra.paths import ROOT as _PROJECT_ROOT

_log = _get_logger(__name__)

def _link_setup(td):
    """联动用公共准备: probe(缓存命中) + 取首行构造窄框 ann。返回 (src, probe_file, ann_path)。"""
    src = _EV_SMOKE
    if not os.path.isfile(src):
        return None, None, None
    probe_file = os.path.join(td, "src.probe.json")
    rc, out, err = _sh([sys.executable, os.path.join(_PROJECT_ROOT, "probe.py"),
                        src, "--ocr", "--out", probe_file], timeout=120)
    if rc != 0 or not os.path.isfile(probe_file):
        return None, None, None
    with open(probe_file, encoding="utf-8-sig") as f:
        lines = json.load(f).get("lines") or []
    l1 = next((ln for ln in lines if (ln.get("text") or "").strip()), None)
    if not l1:
        return None, None, None
    ann = [{"type": "rect", "locate": "coord",
            "bbox": [l1["x"][0] + 2, l1["y"][0] + 2, l1["x"][1] - 2, l1["y"][1] - 2],
            "desc": (l1.get("text") or "line")[:24]}]
    ann_path = os.path.join(td, "ann.json")
    with open(ann_path, "w", encoding="utf-8") as f:
        json.dump(ann, f, ensure_ascii=False)
    return src, probe_file, ann_path


def _check_link_source_img_single_run():
    """验收1: verify --prove-immutable --source-img 一次跑完（coverage 同跑、无 rerun 二次提示）。"""
    with tempfile.TemporaryDirectory() as td:
        src, probe_file, ann_path = _link_setup(td)
        if src is None:
            return False, f"asset missing: {_EV_SMOKE} / probe 失败"
        out_img = os.path.join(td, "out.png")
        rc, out, err = _sh([sys.executable, os.path.join(_PROJECT_ROOT, "annotate.py"),
                            src, ann_path, out_img], timeout=120)
        if rc != 0:
            return False, f"annotate rc={rc} err={err[:200]}"
        v_out = os.path.join(td, "v.json")
        rc, out, err = _sh([sys.executable, os.path.join(_PROJECT_ROOT, "verify.py"),
                            out_img, ann_path, "--prove-immutable", "--source-img", src,
                            "--out", v_out], timeout=180)
        try:
            with open(v_out, encoding="utf-8") as f:
                v = json.load(f)
        except Exception as e:
            return False, f"verify out 解析失败: {e} rc={rc} err={err[:200]}"
        warns = v.get("warnings") or []
        no_hint = not any("rerun with --source" in w for w in warns)
        ok = (v.get("probe_origin") == "source" and v.get("coverage_skipped") is False
              and no_hint and (v.get("immutable_proof") or {}).get("ok") is True
              and rc == 0 and not v.get("issues"))
        return ok, f"rc={rc} origin={v.get('probe_origin')} skipped={v.get('coverage_skipped')} " \
                   f"rerun_hint={not no_hint} immutable={(v.get('immutable_proof') or {}).get('ok')} " \
                   f"issues={len(v.get('issues') or [])} warnings={len(warns)}"


def _check_link_manifest_probe_reuse():
    """验收2: annotate --probe → manifest probe_path；verify 无参自动复用（origin=arg、coverage 跑、
    无自取失败）；自取失败路径给简短提示（白盒 TimeoutExpired，不回显命令行）。"""
    with tempfile.TemporaryDirectory() as td:
        src, probe_file, ann_path = _link_setup(td)
        if src is None:
            return False, f"asset missing: {_EV_SMOKE} / probe 失败"
        out_img = os.path.join(td, "out.png")
        rc, out, err = _sh([sys.executable, os.path.join(_PROJECT_ROOT, "annotate.py"),
                            src, ann_path, out_img, "--probe", probe_file], timeout=120)
        mf = os.path.splitext(out_img)[0] + ".annotations.json"
        has_pp = False
        if os.path.isfile(mf):
            try:
                with open(mf, encoding="utf-8") as f:
                    has_pp = bool(json.load(f).get("probe_path"))
            except Exception as _e:
                _log.warning('manifest probe_path 读取失败' + ": %r", _e)
        if rc != 0 or not has_pp:
            return False, f"annotate rc={rc} manifest_probe_path={has_pp} err={err[:150]}"
        v_out = os.path.join(td, "v.json")
        rc, out, err = _sh([sys.executable, os.path.join(_PROJECT_ROOT, "verify.py"),
                            out_img, ann_path, "--out", v_out], timeout=120)
        try:
            with open(v_out, encoding="utf-8") as f:
                v = json.load(f)
        except Exception as e:
            return False, f"verify out 解析失败: {e}"
        reused = (v.get("probe_origin") == "arg" and v.get("coverage_skipped") is False
                  and "自取失败" not in err and rc == 0)
        # 白盒: 强制自取超时 → 短原因、无 Command ' 命令行回显（S1 后 patch vulnshot.core.utils）
        _src_p = os.path.join(_PROJECT_ROOT, "src").replace("\\", "\\\\")
        wc = _sh([sys.executable, "-c",
                  "import sys, json, subprocess\n"
                  "sys.path.insert(0, r'" + _src_p + "')\n"
                  "import vulnshot.core.utils as cu\n"
                  "def fake_run(cmd, timeout=30):\n"
                  "    raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)\n"
                  "cu.run = fake_run\n"
                  "import vulnshot.verify_checks as vc\n"
                  "lines, origin, failed, reason = vc._resolve_probe_lines(r'C:\\x.png', None, 'none')\n"
                  "print(json.dumps({'failed': failed, 'reason': reason}))\n"], timeout=60)
        try:
            wcj = json.loads(wc[1].strip().splitlines()[-1])
        except Exception:
            wcj = {}
        short = (wc[0] == 0 and wcj.get("failed") is True
                 and "Command" not in str(wcj.get("reason", ""))
                 and "超时" in str(wcj.get("reason", "")))
        ok = reused and short
        return ok, f"manifest_reuse={reused} origin={v.get('probe_origin')} " \
                   f"skipped={v.get('coverage_skipped')} warn_short={short} " \
                   f"reason={wcj.get('reason')!r}"


def _check_link_devtools_panel_region():
    """验收3+4: --devtools-panel bbox=手算（right/bottom）、region 框不触发遮挡/重叠 issue。"""
    from PIL import Image
    with tempfile.TemporaryDirectory() as td:
        src, probe_file, ann_path = _link_setup(td)
        if src is None:
            return False, f"asset missing: {_EV_SMOKE} / probe 失败"
        W, H = Image.open(src).size
        exp_r = [int(W * (1 - 0.4)), 4, W - 4, H - 4]
        exp_b = [4, int(H * (1 - 0.4)), W - 4, H - 4]
        details = []
        # 基础元素框：取最靠右的一行，与 right 面板区相交部分（panel + element 两框共存）
        with open(probe_file, encoding="utf-8-sig") as f:
            lines = json.load(f).get("lines") or []
        px0 = int(W * 0.6)
        base = []
        cand = max((ln for ln in lines if (ln.get("text") or "").strip()),
                   key=lambda ln: ln["x"][1], default=None)
        if cand and cand["x"][1] > px0 + 30:
            # 薄框：锚在该行顶部 ≤12px，保证只严格压 1 行（跨行高块会被 coverage 判 issue）
            ey0 = cand["y"][0] + 2
            ey1 = min(cand["y"][1] - 2, ey0 + 10)
            if ey1 > ey0:
                base = [{"type": "rect", "locate": "coord", "desc": "元素框",
                         "bbox": [px0 + 10, ey0, px0 + 110, ey1]}]
        elem_path = os.path.join(td, "elem.json")
        with open(elem_path, "w", encoding="utf-8") as f:
            json.dump(base, f, ensure_ascii=False)

        out_img = os.path.join(td, "panel.png")
        rc, out, err = _sh([sys.executable, os.path.join(_PROJECT_ROOT, "annotate.py"),
                            src, elem_path, out_img, "--devtools-panel", "0.4",
                            "--side", "right", "--probe", probe_file], timeout=120)
        mf = os.path.splitext(out_img)[0] + ".annotations.json"
        mans = {}
        if os.path.isfile(mf):
            try:
                with open(mf, encoding="utf-8") as f:
                    mans = json.load(f)
            except Exception as _e:
                _log.warning('manifest 读取失败' + ": %r", _e)
        panel = [a for a in mans.get("annotations") or [] if a.get("region")]
        bbox_r = panel[0].get("bbox") if panel else None
        right_ok = rc == 0 and bbox_r == exp_r and len(mans.get("annotations") or []) == len(base) + 1
        details.append(f"right: rc={rc} n={len(mans.get('annotations') or [])} bbox={bbox_r} exp={exp_r}")

        out_b = os.path.join(td, "panel_b.png")
        rc2, _, err2 = _sh([sys.executable, os.path.join(_PROJECT_ROOT, "annotate.py"),
                            src, "", out_b, "--devtools-panel", "0.4", "--side", "bottom"],
                           timeout=120)
        mfb = os.path.splitext(out_b)[0] + ".annotations.json"
        panel_b = []
        if os.path.isfile(mfb):
            try:
                with open(mfb, encoding="utf-8") as f:
                    panel_b = [a for a in json.load(f).get("annotations") or [] if a.get("region")]
            except Exception as _e:
                _log.warning('panel manifest 读取失败' + ": %r", _e)
        bbox_b = panel_b[0].get("bbox") if panel_b else None
        bottom_ok = rc2 == 0 and bbox_b == exp_b
        details.append(f"bottom: rc={rc2} bbox={bbox_b} exp={exp_b}")

        # region 豁免: coverage 实跑（--source）下面板框不产 issue、与元素框不报重叠
        if not os.path.isfile(mf):
            return False, "; ".join(details) + " manifest 缺失"
        v_out = os.path.join(td, "v.json")
        rc3, out3, err3 = _sh([sys.executable, os.path.join(_PROJECT_ROOT, "verify.py"),
                               out_img, mf, "--source", src, "--out", v_out], timeout=180)
        try:
            with open(v_out, encoding="utf-8") as f:
                v = json.load(f)
        except Exception:
            v = {}
        exempt = (rc3 == 0 and not (v.get("issues") or [])
                  and v.get("coverage_skipped") is False)
        details.append(f"verify: rc={rc3} issues={v.get('issues')} "
                       f"skipped={v.get('coverage_skipped')} origin={v.get('probe_origin')} "
                       f"base_n={len(base)}")
        ok = right_ok and bottom_ok and exempt
        return ok, "; ".join(details)
