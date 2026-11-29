#!/usr/bin/env python3
"""pipeline.py - Vulnerability evidence collection pipeline.

Usage: python pipeline.py --img <screenshot> --annotations <json> [--caption "..."] [--output-dir <dir>]

Chains probe -> annotate -> verify, outputs summary JSON; stops on any failure.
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
import subprocess
import sys
import tempfile

from vulnshot.core.utils import (
    child_env,
    compute_image_hash,
    dump_json,
    get_image_size,
    run,
    safe_load_json,
)
from vulnshot.infra.log import get_logger as _get_logger
from vulnshot.infra.paths import ROOT as _PROJECT_ROOT

_log = _get_logger(__name__)

_child_env = child_env
TOOLS_DIR = _PROJECT_ROOT


def _parse_json_safe(text):
    """安全解析 JSON，失败返回 None"""
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return None


def _selfcheck(probe_file, annotate_result):
    """O2: 标注后自检 — 检查标注是否盖住 cmdline 行（铁律 7：输入必须可见）"""
    warns = []
    try:
        probe_data = {}
        if probe_file and os.path.isfile(probe_file):
            with open(probe_file, encoding="utf-8") as pf:
                probe_data = json.load(pf)
        cmdline_lines = [ln for ln in probe_data.get("lines", []) if ln.get("role") == "cmdline"]
        rendered_list = annotate_result.get("data", {}).get("rendered") or []
        for ri in rendered_list:
            bbox = ri.get("bbox") or ri.get("zoom_bbox")
            if not bbox:
                continue
            _, ry0, _, ry1 = bbox[0], bbox[1], bbox[2], bbox[3]
            for cl in cmdline_lines:
                cy0, cy1 = cl["y"][0], cl["y"][1]
                if ry0 < cy1 and ry1 > cy0:
                    overlap_y = min(ry1, cy1) - max(ry0, cy0)
                    if overlap_y > 4:
                        warns.append(
                            f"[#{ri.get('n')}] 标注可能盖住 cmdline 行{cl.get('n','?')} "
                            f"(标注y=[{ry0},{ry1}] 行y=[{cy0},{cy1}] 重叠{overlap_y}px)")
    except Exception as _e:
        _log.info('cmdline 重叠启发式计算失败' + ": %r", _e)
    return warns


def _build_manifest(out_img, verify_result, annotate_result, selfcheck_warns, probe_data=None):
    """N3: Build evidence manifest (summary for Agent to read 1 file instead of per-image)."""
    verify_data = verify_result.get("data", {})
    annotation_summary = []
    for ann in (annotate_result.get("data", {}).get("expanded_annotations") or []):
        annotation_summary.append({
            "type": ann.get("type"),
            "desc": ann.get("desc", ""),
        })
    manifest = {
        "image": out_img,
        "verify_ok": verify_data.get("ok", False),
        "verify_issues": verify_data.get("issues", []),
        "verify_warnings": verify_data.get("warnings", []),
        "annotations_count": annotate_result.get("data", {}).get("annotations_count", 0),
        "annotations_summary": annotation_summary,
        "image_size": annotate_result.get("data", {}).get("image_size"),
        "selfcheck_warns": selfcheck_warns,
    }
    # A2: source identity contract - include hash + size in manifest
    if probe_data:
        manifest["source_hash"] = probe_data.get("source_hash")
        manifest["source_size"] = probe_data.get("source_size")
    elif os.path.isfile(out_img):
        manifest["source_hash"] = compute_image_hash(out_img)
        manifest["source_size"] = get_image_size(out_img)
    return manifest


def run_step(name, cmd, timeout=60):
    """执行一步，返回 (ok, stdout, stderr)。

    默认内进程执行（S5）：cmd 形如 ``[sys.executable, <脚本路径>, ...]``，
    这里直接取脚本名对应模块名走 `inproc.run_module`，不再依赖 <ROOT>/脚本.py
    在 frozen 模式下存在（_MEIPASS 内无脚本文件）。

    ``VULNSHOT_INPROC=0`` 时回退到真实子进程（用于隔离测试或调试）。
    """
    if os.environ.get("VULNSHOT_INPROC", "1") != "0" and len(cmd) >= 2:
        from vulnshot.core import inproc
        script = os.path.basename(str(cmd[1]))
        mod = inproc.inproc_module_for(script)
        if mod is not None:
            try:
                rc, out, err = inproc.run_module(mod, cmd[2:])
                return rc == 0, out, err
            except Exception as e:
                return False, "", str(e)
    try:
        r = run(cmd, timeout=timeout)
        ok = r.returncode == 0
        return ok, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return False, "", f"超时 ({timeout}s)"
    except Exception as e:
        return False, "", str(e)


def _step_crop(img, crop_box, crop_pad, crop_tol, result):
    """Step 0: run crop.py (--auto/--box); mutates result, returns (img, ok)."""
    crop_cmd = [sys.executable, os.path.join(TOOLS_DIR, "crop.py"), img]
    if crop_box:
        crop_cmd.extend(["--box", str(crop_box)])
    else:
        crop_cmd.append("--auto")
    crop_cmd.extend(["--pad", str(crop_pad), "--tol", str(crop_tol)])
    ok, stdout, stderr = run_step("crop", crop_cmd)
    crop_result = {"name": "crop", "ok": ok}
    new_img = None
    if ok:
        parsed = _parse_json_safe(stdout)
        if parsed and parsed.get("status") == "ok" and parsed.get("output"):
            crop_result["data"] = parsed
            new_img = parsed["output"]
        else:
            crop_result["ok"] = False
            crop_result["error"] = (parsed or {}).get("error") or stdout
    else:
        crop_result["error"] = stderr or stdout
    result["steps"].append(crop_result)
    if not crop_result["ok"] or not new_img or not os.path.isfile(new_img):
        result["error"] = f"crop 失败: {crop_result.get('error', '')}"
        return img, False
    return new_img, True


def _step_probe(img, ocr, result):
    """Step 1: probe (+ O3 heuristic->ocr self-heal); mutates result, returns probe_result."""
    probe_cmd = [sys.executable, os.path.join(TOOLS_DIR, "probe.py"), img]
    if ocr:
        probe_cmd.append("--ocr")
    ok, stdout, stderr = run_step("probe", probe_cmd)
    probe_result = {"name": "probe", "ok": ok}
    if ok:
        parsed = _parse_json_safe(stdout)
        if parsed:
            probe_result["data"] = parsed
            probe_result["lines"] = len(parsed.get("lines", []))
        else:
            probe_result["ok"] = False
            probe_result["error"] = "JSON 解析失败"
    else:
        probe_result["error"] = stderr or stdout

    # O3 自愈：heuristic 模式返回 0 行时自动重试 --ocr
    if probe_result.get("ok") and probe_result.get("lines", 0) == 0 and not ocr:
        from vulnshot.infra.log import get_logger
        get_logger("pipeline").warning("[O3] heuristic probe 返回 0 行，自动重试 --ocr")
        probe_cmd_ocr = [sys.executable, os.path.join(TOOLS_DIR, "probe.py"), img, "--ocr"]
        ok2, stdout2, stderr2 = run_step("probe", probe_cmd_ocr)
        if ok2:
            parsed2 = _parse_json_safe(stdout2)
            if parsed2:
                probe_result["data"] = parsed2
                probe_result["lines"] = len(parsed2.get("lines", []))
                probe_result["self_healed"] = True

    result["steps"].append(probe_result)
    return probe_result


def _materialize_annotations(annotations):
    """Resolve annotations arg (path or inline JSON) to a temp file path."""
    if os.path.isfile(annotations):
        ann_data = annotations
    else:
        # 尝试解析内联 JSON，确保用双引号
        try:
            parsed = json.loads(annotations)
            ann_json = json.dumps(parsed, ensure_ascii=False)
        except json.JSONDecodeError:
            ann_json = annotations
        tmp = tempfile.NamedTemporaryFile(mode="w", suffix="json", delete=False, encoding="utf-8")
        tmp.write(ann_json)
        tmp.close()
        ann_data = tmp.name
    return ann_data


def _step_annotate(img, ann_data, out_img, probe_file, font, caption, result):
    """Step 2: run annotate.py; mutates result steps, returns annotate_result."""
    annotate_cmd = [sys.executable, os.path.join(TOOLS_DIR, "annotate.py"), img, ann_data, out_img]
    if font:
        annotate_cmd.extend(["--font", font])
    if caption:
        annotate_cmd.extend(["--caption", caption])
    if probe_file and os.path.isfile(probe_file):
        annotate_cmd.extend(["--probe", probe_file])
    annotate_cmd.append("--verbose")  # pipeline 需要完整 JSON 输出
    ok, stdout, stderr = run_step("annotate", annotate_cmd)
    annotate_result = {"name": "annotate", "ok": ok, "output": out_img}
    if ok:
        parsed = _parse_json_safe(stdout)
        if parsed:
            annotate_result["data"] = parsed
    else:
        annotate_result["error"] = stderr or stdout
    result["steps"].append(annotate_result)
    return annotate_result


def _step_verify(out_img, ann_data, annotate_result, probe_file, result):
    """Step 3: run verify.py (+rendered/probe); returns (verify_result, verify_ann_path, ok)."""
    exp_ann = annotate_result.get("data", {}).get("expanded_annotations")
    if exp_ann is not None:
        _tf2 = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8")
        _tf2.write(json.dumps(exp_ann, ensure_ascii=False))
        _tf2.close()
        verify_ann_path = _tf2.name
    else:
        verify_ann_path = ann_data
    verify_cmd = [sys.executable, os.path.join(TOOLS_DIR, "verify.py"), out_img, verify_ann_path]
    # 传递 rendered 数据
    rendered_file = None
    if annotate_result.get("ok") and os.path.isfile(out_img):
        rendered_file = out_img + ".rendered.json"
        try:
            dump_json(rendered_file, annotate_result.get("data", {}))
            verify_cmd.extend(["--rendered", rendered_file])
        except Exception:
            rendered_file = None
    # 传递 probe 数据（复用 Step 1 落盘的 probe_file）
    if probe_file and os.path.isfile(probe_file):
        verify_cmd.extend(["--probe", probe_file])
    verify_cmd.append("--verbose")  # pipeline 需要完整 JSON 输出
    ok, stdout, stderr = run_step("verify", verify_cmd)
    verify_result = {"name": "verify", "ok": ok}
    parsed = _parse_json_safe(stdout)
    if parsed:
        verify_result["data"] = parsed
    else:
        verify_result["ok"] = False
        verify_result["error"] = stderr or stdout
    result["steps"].append(verify_result)
    return verify_result, verify_ann_path, ok


def _update_vspj(img, output_dir, base, probe_file, probe_result, annotate_result, result):
    """A1: create/update .vspj.json project file (best effort)."""
    # A1: create/update project file
    try:
        from vulnshot import vspj
        vspj_path = os.path.join(output_dir, f"{base}.vspj.json")
        band_h = 0
        if annotate_result.get("ok"):
            # Try to detect band height from annotate args
            pass
        vspj_path, _ = vspj.init_project(img, vspj_path, band_height=band_h)
        # Update probe ref
        vspj_data = vspj._load(vspj_path)
        if vspj_data and probe_result.get("data"):
            pd = probe_result["data"]
            vspj_data["probe_ref"] = {
                "sha256": pd.get("source_hash", ""),
                "mode": pd.get("role_mode", "heuristic"),
                "file": probe_file or "",
            }
            vspj._save(vspj_path, vspj_data)
        result["vspj"] = vspj_path
    except Exception as _e:
        _log.warning('vspj 保存失败' + ": %r", _e)


def _apply_commands(commands_json, command_id, result):
    """G1: attach command truth from commands.json into manifest (best effort)."""
    # G1: command truth source - read from commands.json if provided
    if commands_json and command_id and os.path.isfile(commands_json):
        try:
            cmds = safe_load_json(commands_json)
            cmd_entry = cmds.get(command_id)
            if cmd_entry:
                if isinstance(cmd_entry, str):
                    result["manifest"]["command"] = cmd_entry
                elif isinstance(cmd_entry, dict):
                    result["manifest"]["command"] = cmd_entry.get("cmd", cmd_entry.get("command", ""))
                    result["manifest"]["command_id"] = command_id
                    if "step" in cmd_entry:
                        result["manifest"]["step"] = cmd_entry["step"]
        except Exception as _e:
            _log.warning('manifest 注记失败' + ": %r", _e)


def _compress_if_large(out_img, result):
    """O4: convert PNG >1.5MB to WebP (best effort, non-blocking)."""
    # O4: 证据图智能压缩（>1.5MB 自动转 WebP）
    COMPRESS_THRESHOLD = 1.5 * 1024 * 1024  # 1.5MB
    if out_img.lower().endswith(".png") and os.path.isfile(out_img):
        try:
            img_size = os.path.getsize(out_img)
            if img_size > COMPRESS_THRESHOLD:
                from PIL import Image
                compressed_path = out_img.rsplit(".", 1)[0] + ".webp"
                with Image.open(out_img) as im:
                    im.save(compressed_path, "WEBP", quality=85)
                result["manifest"]["image_compressed"] = compressed_path
                result["manifest"]["image_original_size"] = img_size
                result["manifest"]["image_compressed_size"] = os.path.getsize(compressed_path)
        except Exception as _e:
            _log.warning('图像压缩失败（不阻塞）' + ": %r", _e)


def _cleanup_temps(annotations, ann_data, verify_ann_path):
    """Remove temp annotation files created during the pipeline."""
    # 清理临时文件
    if not os.path.isfile(annotations):
        try:
            os.unlink(ann_data)
        except Exception:
            _log.debug("临时标注文件删除失败: %s", ann_data, exc_info=True)
    if verify_ann_path != ann_data:
        try:
            os.unlink(verify_ann_path)
        except Exception:
            _log.debug("临时 verify 标注文件删除失败: %s", verify_ann_path, exc_info=True)


def _step_gate(gate_mode, evidence_dir, out_img, result):
    """任务 C: verify 后运行 gate.py integrity/compliance（in-process）。

    结果并入 result["gate"]；任一门控失败返回 False（pipeline ok 置 False）。
    """
    if not gate_mode or gate_mode == "none":
        return True
    gate_out = {"ok": True}
    if not os.path.isdir(evidence_dir):
        gate_out = {"ok": False, "error": f"evidence dir not found: {evidence_dir}"}
        result["gate"] = gate_out
        return False

    # compliance 前置：产物图缺 probe sidecar 时补跑 probe.py 落盘
    # （gate 的 probe_files/hash_chain 规则依赖 <imgstem>.probe.json）
    if gate_mode in ("compliance", "both") and os.path.isfile(out_img):
        sidecar = os.path.splitext(out_img)[0] + ".probe.json"
        if not os.path.isfile(sidecar):
            ok, stdout, _stderr = run_step(
                "gate_probe", [sys.executable, os.path.join(TOOLS_DIR, "probe.py"), out_img])
            data = _parse_json_safe(stdout) if ok else None
            if data:
                try:
                    dump_json(sidecar, data)
                except Exception as _e:
                    _log.warning('probe sidecar 写入失败' + ": %r", _e)

    try:
        import vulnshot.gate as gate_mod
        if gate_mode in ("integrity", "both"):
            r = gate_mod.validate_evidence_package(evidence_dir)
            gate_out["integrity"] = {"ok": bool(r.get("ok")),
                                     "issues": r.get("issues", []),
                                     "warnings": r.get("warnings", []),
                                     "stats": r.get("stats", {})}
            if not r.get("ok"):
                gate_out["ok"] = False
        if gate_mode in ("compliance", "both"):
            r = gate_mod.check_compliance(evidence_dir)
            gate_out["compliance"] = {"ok": bool(r.get("ok")),
                                      "results": r.get("results", {})}
            if not r.get("ok"):
                gate_out["ok"] = False
    except Exception as e:
        gate_out = {"ok": False, "error": f"gate 执行异常: {e}"}
    result["gate"] = gate_out
    return gate_out["ok"]


def pipeline(img, annotations, caption=None, output_dir=None, ocr=False, font=None,
             commands_json=None, command_id=None,
             crop="none", crop_box=None, crop_pad=4, crop_tol=16,
             gate="none", evidence_dir=None, ingest=False):
    """执行完整流水线。

    Args:
        img: 截图路径
        annotations: 标注JSON（字符串或文件路径）
        caption: 可选图注
        output_dir: 输出目录（默认 img 同目录）
        ocr: 是否启用 OCR 探测
        font: 字体路径
        crop: "auto" 先用 crop.py 真裁剪再 probe；"none"（默认）行为不变
        crop_box: 裁剪框（像素或百分比，传给 crop.py --box）
        crop_pad / crop_tol: crop.py 自动裁剪参数
        gate: "none"（默认）/"compliance"/"integrity"/"both"，verify 后运行门控
        evidence_dir: 门控目标目录（默认与 output_dir 一致）
        ingest: T9 — probe 前先 browser_ingest.ingest 归一化进证据目录（默认关）

    Returns:
        dict: 汇总 JSON
    """
    result = {"steps": [], "ok": False, "output": None}

    if output_dir is None:
        output_dir = os.path.dirname(img) or "."
    os.makedirs(output_dir, exist_ok=True)

    # ── Step 0a: optional ingest（T9，归一化 → 后续步骤以证据目录中的规范件为准） ──
    if ingest:
        from vulnshot.browser_ingest import DEFAULT_EVIDENCE_DIR as _INGEST_DEFAULT
        from vulnshot.browser_ingest import ingest as _ingest_one
        ing = _ingest_one(img, evidence_dir or _INGEST_DEFAULT)
        result["steps"].append({
            "name": "ingest", "ok": bool(ing.get("ok")),
            "path": ing.get("path", ""), "copied": ing.get("copied"),
            "count": ing.get("count"),
        })
        if not ing.get("ok"):
            result["error"] = f"ingest 失败: {ing.get('error', '')}"
            return result
        img = ing.get("path") or img

    # ── Step 0: optional crop (default off — unchanged behavior when crop=none) ──
    if crop == "auto":
        img, crop_ok = _step_crop(img, crop_box, crop_pad, crop_tol, result)
        if not crop_ok:
            return result

    # ── Step 1: probe ──
    probe_result = _step_probe(img, ocr, result)
    if not probe_result["ok"]:
        result["error"] = f"probe 失败: {probe_result.get('error', '')}"
        return result

    # ── Step 2: annotate ──
    ann_data = _materialize_annotations(annotations)

    base = os.path.splitext(os.path.basename(img))[0]
    out_img = os.path.join(output_dir, f"{base}_annotated.png")

    # Step 1 落盘 probe 数据，供 Step 2/3 共用
    probe_file = os.path.join(output_dir, f"{base}.probe.json")
    try:
        dump_json(probe_file, probe_result["data"])
    except Exception:
        probe_file = None

    # T9: ingest 归一化后，按 T3 stem 约定在证据图旁同步一份 sidecar（gate probe_completeness 依赖）
    if ingest and probe_file and os.path.isfile(probe_file):
        stem_sidecar = os.path.splitext(img)[0] + ".probe.json"
        if os.path.abspath(stem_sidecar) != os.path.abspath(probe_file):
            try:
                with open(probe_file, encoding="utf-8") as pf:
                    _pd = pf.read()
                with open(stem_sidecar, "w", encoding="utf-8") as sf:
                    sf.write(_pd)
            except Exception as _e:
                _log.warning('sidecar 拷贝失败' + ": %r", _e)

    annotate_result = _step_annotate(img, ann_data, out_img, probe_file, font, caption, result)
    if not annotate_result["ok"]:
        result["error"] = f"annotate 失败: {annotate_result.get('error', '')}"
        result["output"] = out_img
        return result

    # ── Step 3: verify ──
    # Bug C 修复：verify 必须用 preset 展开后的 annotations，与 --rendered 索引对齐
    verify_result, verify_ann_path, ok = _step_verify(out_img, ann_data, annotate_result, probe_file, result)

    result["ok"] = ok
    result["output"] = out_img
    result["verify"] = verify_result.get("data", {})

    # 任务 B：annotate self_check issues（渲染数对账等）升级为 pipeline 失败
    _sc = (annotate_result.get("data") or {}).get("self_check") or {}
    if _sc.get("issues"):
        result["self_check"] = _sc
        result["ok"] = False

    # O2: 标注后自检
    selfcheck_warns = _selfcheck(probe_file, annotate_result)

    # N3: build evidence manifest
    result["manifest"] = _build_manifest(
        out_img, verify_result, annotate_result, selfcheck_warns,
        probe_data=probe_result.get("data"))

    # A1: create/update project file
    _update_vspj(img, output_dir, base, probe_file, probe_result, annotate_result, result)

    # G1: command truth source - read from commands.json if provided
    _apply_commands(commands_json, command_id, result)

    # 任务 C: verify/manifest 后运行证据门控（默认 none 不改变行为）
    if gate in ("compliance", "integrity", "both"):
        ev_dir = evidence_dir or output_dir
        gate_ok = _step_gate(gate, ev_dir, out_img, result)
        if not gate_ok:
            result["ok"] = False

    # O4: 证据图智能压缩（>1.5MB 自动转 WebP）
    _compress_if_large(out_img, result)

    # 清理临时文件
    _cleanup_temps(annotations, ann_data, verify_ann_path)

    return result


def main():
    parser = argparse.ArgumentParser(description="漏洞证据采集流水线 (probe→annotate→verify)")
    parser.add_argument("--img", required=True, help="截图路径")
    parser.add_argument("--annotations", required=True, help="标注JSON（文件路径或内联JSON字符串）")
    parser.add_argument("--caption", default=None, help="图注文字")
    parser.add_argument("--output-dir", default=None, help="输出目录")
    parser.add_argument("--ocr", action="store_true", help="probe 启用 OCR")
    parser.add_argument("--font", default=None, help="字体路径")
    parser.add_argument("--verbose", action="store_true", help="详细输出（完整 JSON）")
    parser.add_argument("--manifest", type=str, default=None, help="落盘 evidence manifest JSON（摘要，供 Agent 读取）")
    parser.add_argument("--commands-json", type=str, default=None,
                        help="G1: commands.json path for single source of truth")
    parser.add_argument("--command-id", type=str, default=None, help="G1: command ID in commands.json for this image")
    parser.add_argument("--out", type=str, default=None, help="输出JSON落盘路径（UTF-8，与stdout同内容）")
    parser.add_argument("--crop", choices=["auto", "none"], default="none",
                        help="probe 前先用 crop.py 真裁剪（默认 none，行为不变）")
    parser.add_argument("--crop-box", type=str, default=None,
                        help="裁剪框 x0,y0,x1,y1（像素或百分比），配合 --crop auto")
    parser.add_argument("--crop-pad", type=int, default=4, help="auto 裁剪安全边（默认4）")
    parser.add_argument("--crop-tol", type=int, default=16, help="auto 背景容差（默认16）")
    parser.add_argument("--gate", choices=["compliance", "integrity", "both", "none"], default="none",
                        help="verify 后运行证据门控（默认 none，行为不变）")
    parser.add_argument("--evidence-dir", default=None,
                        help="门控目标目录（默认与 --output-dir 一致）")
    parser.add_argument("--ingest", action="store_true",
                        help="T9: probe 前先 browser_ingest 归一化进证据目录（默认关）")
    args = parser.parse_args()

    if not os.path.isfile(args.img):
        print(json.dumps({"ok": False, "error": f"截图不存在: {args.img}"}), file=sys.stderr)
        sys.exit(1)

    result = pipeline(
        img=args.img,
        annotations=args.annotations,
        caption=args.caption,
        output_dir=args.output_dir,
        ocr=args.ocr,
        font=args.font,
        commands_json=args.commands_json,
        command_id=args.command_id,
        crop=args.crop,
        crop_box=args.crop_box,
        crop_pad=args.crop_pad,
        crop_tol=args.crop_tol,
        gate=args.gate,
        evidence_dir=args.evidence_dir,
        ingest=args.ingest,
    )

    if args.verbose or args.out:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        # 紧凑摘要：一行/图（省 token），issues/warnings 保留 list 与 verbose 一致
        verify_data = result.get("verify", {})
        summary = {
            "ok": result.get("ok"),
            "output": result.get("output"),
            "steps": [s.get("name") for s in result.get("steps", [])],
            "verify_ok": verify_data.get("ok"),
            "issues": verify_data.get("issues", []),
            "warnings": verify_data.get("warnings", []),
            "issue_count": len(verify_data.get("issues", [])),
            "warning_count": len(verify_data.get("warnings", [])),
            "self_check": result.get("self_check"),
            "gate": result.get("gate"),
        }
        print(json.dumps(summary, ensure_ascii=False))
    if args.out:
        dump_json(args.out, result)
    if args.manifest:
        manifest = result.get("manifest", {})
        dump_json(args.manifest, manifest)
    sys.exit(0 if result["ok"] else 1)


if __name__ == "__main__":
    main()
