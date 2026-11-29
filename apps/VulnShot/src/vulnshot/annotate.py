#!/usr/bin/env python3
"""annotate.py - Vulnerability screenshot annotation renderer.

Usage: python annotate.py <img_in> <annotations_json> <img_out> [--font PATH] [--verbose]

Renders all 12 annotation types per VulnShot section 7.
Chinese font: msyh.ttc; label_pos:auto places in blank area with clamp.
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
from typing import Any

from vulnshot.annotate_pii import (
    suggest_pii,
)
from vulnshot.annotate_validate import (
    AUTO_FIXES,
    validate_annotations,
)
from vulnshot.core.annot_styling import DEFAULT_MOSAIC_BLOCK
from vulnshot.core.annotator import (
    DEFAULT_COLOR,
    DEFAULT_LABEL_BG,
    Annotator,
)
from vulnshot.core.utils import (
    DEFAULT_FONT,
    child_env,
    compute_image_hash,
    compute_severity,
    iter_annotations,
    needs_attention,
    safe_load_json,
)
from vulnshot.infra.log import get_logger as _get_logger

# Re-export for backward compatibility (acceptance_tests.py imports these)
_child_env = child_env

_log = _get_logger(__name__)


def _build_parser(args: None = None) -> argparse.ArgumentParser:
    """Build the annotate.py argparse parser."""
    parser = argparse.ArgumentParser(description="漏洞截图标注渲染器")
    parser.add_argument("img_in", help="输入图像路径")
    parser.add_argument("annotations_json", help="标注参数JSON（文件路径或内联JSON字符串）", nargs="?", default=None)
    parser.add_argument("img_out", help="输出图像路径", nargs="?", default=None)
    parser.add_argument("--font", default=DEFAULT_FONT, help="字体路径")
    parser.add_argument("--verbose", action="store_true", help="详细输出")
    parser.add_argument("--caption", type=str, default=None, help="图底部图注文字（半透明色条+msyh.ttc）")
    parser.add_argument("--suggest-pii", type=str, default=None,
                        help="PII自动检测模式：传入文本文件路径（终端输出落盘），扫描IPv4/路径/手机号/Token，输出建议标注JSON")
    parser.add_argument("--apply", type=str, default=None,
                        help="配合--suggest-pii使用：检测PII后直接渲染马赛克到此输出图路径")
    parser.add_argument("--out", type=str, default=None, help="输出JSON落盘路径（UTF-8，与stdout同内容）")
    parser.add_argument("--pii-skip", type=str, default=None,
                        help="PII跳过列表：逗号分隔的精确值，matched_text命中则跳过")
    parser.add_argument("--force", action="store_true",
                        help="强制 --apply 输出（忽略 coverage<0.5 或 dropped 非空警告）")
    parser.add_argument("--probe", type=str, default=None,
                        help="External probe JSON path (reuse existing detection, avoid re-OCR)")
    parser.add_argument("--no-self-check", action="store_true",
                        help="Disable self-check after rendering (default: enabled)")
    parser.add_argument("--band", type=int, default=0, metavar="HEIGHT",
                        help="A4: Caption band height (px). Labels go to band instead of on source image. 0=disabled")
    parser.add_argument("--replay-hash", type=str, default=None,
                        help="A5: Deterministic replay hash. If provided, stamps output with version info.")
    parser.add_argument("--label-bg", choices=["halo", "light40", "solid", "none"],
                        default=DEFAULT_LABEL_BG,
                        help="T1: 标签/说明文字背景: halo=透明底+对比描边(默认,页面文字可辨) "
                             "light40=白底40%%半透明 solid=旧版实心黑底 none=纯文字无底")
    parser.add_argument("--devtools-panel", type=float, default=None, metavar="RATIO",
                        help="联动: 自动生成 DevTools 面板区域框（RATIO=面板宽/高占比，0<r<1）。"
                             "right: bbox=[int(W*(1-r)),4,W-4,H-4]；bottom: bbox=[4,int(H*(1-r)),W-4,H-4]。"
                             "标注带 region:true（verify 不计入遮挡/重叠）。可不给 annotations_json 单独使用")
    parser.add_argument("--side", choices=["right", "bottom"], default="right",
                        help="--devtools-panel 的面板方位（默认 right）")
    parser.add_argument("--devtools-region", type=str, default=None, metavar="REGIONS",
                        help="联动: 标注 DevTools 面板内部子区域，逗号组合 request|detail|preview。"
                             "rect 只来自 --from-debug（secbrowser 合成截图 debug）或 --rects-json；"
                             "不做任何比例猜测，rect 缺失报 REGION_NOT_AVAILABLE 非零退出")
    parser.add_argument("--from-debug", type=str, default=None, metavar="JSON",
                        help="--devtools-region 的 rect 来源：secbrowser 合成截图返回体"
                             "（文件路径或内联 JSON，宽容解析 RPC 响应/result/debug 三种包法）")
    parser.add_argument("--rects-json", type=str, default=None, metavar="JSON",
                        help="--devtools-region 的 rect 来源：直接给 rect（文件路径或内联 JSON，"
                             "无 secbrowser 时用于单测）。与 --from-debug 二选一")
    return parser


def _run_pii_mode(args: argparse.Namespace) -> None:
    """--suggest-pii mode: detect PII (+ optional --apply mosaic render), print payload."""
    pii_skip = set(args.pii_skip.split(",")) if args.pii_skip else set()
    result = suggest_pii(args.img_in, args.suggest_pii, args.font, pii_skip=pii_skip)
    # --apply: 一键打码出图
    if args.apply:
        suggestions = result.get("suggestions", [])
        alignment = result.get("alignment", {})
        dropped = result.get("dropped", [])
        coverage = alignment.get("coverage", 1.0)
        # 检查是否应阻止输出
        if not args.force and (coverage < 0.5 or dropped):
            reason = []
            if coverage < 0.5:
                reason.append(f"coverage={coverage:.1%}<50%")
            if dropped:
                reason.append(f"dropped={len(dropped)}项")
            result["apply_blocked"] = True
            result["apply_blocked_reason"] = "; ".join(reason)
        elif suggestions:
            annotator = Annotator(args.img_in, args.font, self_check=not args.no_self_check,
                                  band_height=args.band, label_bg=args.label_bg)
            if args.replay_hash:
                annotator._replay_hash = args.replay_hash
            annotator.render(suggestions, probe_lines=result.get("_probe_lines"))
            out_path = annotator.save(args.apply)
            result["output"] = out_path
            if hasattr(annotator, '_rendered'):
                result["rendered"] = annotator._rendered
        else:
            result["output"] = args.img_in
    payload = json.dumps(result, ensure_ascii=False, indent=2)
    print(payload)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(payload)
    return


def _load_annotations(args: argparse.Namespace) -> list[dict[str, Any]]:
    """Load/normalize/expand/validate annotations (file or inline JSON); exits on invalid input."""
    # 加载annotations —— 三种来源都可能给出任意 JSON 形状，最终统一收敛到 list
    annotations: object
    if not args.annotations_json:
        # --devtools-panel 单独使用（main 已校验）：无基础标注，从空列表开始
        annotations = []
    elif os.path.isfile(args.annotations_json):
        annotations = safe_load_json(args.annotations_json)
        # J1: a bare list (no top-level schema) is the legacy form; nudge to stamp it.
        if isinstance(annotations, list):
            sys.stderr.write(
                "[hint] 标注 JSON 为裸列表（无 schema 字段）；"
                "运行 `vulnshot migrate <file> --in-place` 可补上 schema=1.0\n")
    else:
        try:
            annotations = json.loads(args.annotations_json)
        except json.JSONDecodeError:
            print(json.dumps({"error": "annotations_json 既不是有效文件也不是有效JSON"}), file=sys.stderr)
            sys.exit(1)
        # GBK 乱码检测：内联 JSON 含 \ufffd 说明命令行编码损坏
        def _has_garbled(obj: object) -> object:
            if isinstance(obj, str):
                return "\ufffd" in obj
            elif isinstance(obj, dict):
                return any(_has_garbled(v) for v in obj.values())
            elif isinstance(obj, list):
                return any(_has_garbled(v) for v in obj)
            return False
        if _has_garbled(annotations):
            print(json.dumps({
                "error": "内联 JSON 含乱码字符(\\ufffd)，命令行编码可能被截断",
                "hint": "请改用文件传参: annotate.py <img> --annotations <file.json> <out>"
            }, ensure_ascii=False), file=sys.stderr)
            sys.exit(1)

    # 如果传入的是screenshot_list结构，取第一个的annotations
    ann_list: list[dict[str, Any]]
    if isinstance(annotations, dict) and "screenshot_list" in annotations:
        ann_list = annotations["screenshot_list"][0].get("annotations", [])
    else:
        # R11 P1-1: normalize via iter_annotations (bare list / {annotations} / {schema,annotations} / single dict)
        ann_list = list(iter_annotations(annotations))

    # P1-12: 展开 preset
    annotations = expand_presets(ann_list)

    # P1-14: schema 前置校验（T4：缺/错 locate 带坐标几何者已自动补 coord）
    validation_errors = validate_annotations(annotations)
    if validation_errors:
        print(json.dumps({"ok": False, "errors": validation_errors}, ensure_ascii=False, indent=2), file=sys.stderr)
        sys.exit(1)
    if AUTO_FIXES:
        print(json.dumps({"info": "auto_fixed_locate", "count": len(AUTO_FIXES),
                          "items": AUTO_FIXES}, ensure_ascii=False), file=sys.stderr)
    return annotations


def _render_annotations(args: argparse.Namespace, annotations: list[dict[str, Any]]) -> Annotator:
    """Create Annotator, load probe (hash-verified), render annotations + caption."""
    annotator = Annotator(args.img_in, args.font, self_check=not args.no_self_check,
                          band_height=args.band, label_bg=args.label_bg)
    # A2: load probe data with source hash verification
    probe_lines = None
    annotator._probe_path_used = None  # 联动: 记录实际生效的 probe 路径 → 写入 manifest 供 verify 复用
    if args.probe and os.path.isfile(args.probe):
        try:
            with open(args.probe, encoding="utf-8-sig") as pf:
                probe_data = json.load(pf)
                # Verify source hash if present in probe file
                probe_hash = probe_data.get("source_hash")
                src_hash = compute_image_hash(args.img_in)
                if probe_hash and src_hash and probe_hash != src_hash:
                    _log.warning(
                        f"[WARN] --probe source hash mismatch (probe={probe_hash[:12]}.. "
                        f"src={src_hash[:12]}..), ignoring probe")
                else:
                    probe_lines = probe_data.get("lines", [])
                    if probe_lines:
                        annotator._probe_path_used = os.path.abspath(args.probe)
        except Exception as _e:
            _log.warning('probe 参数加载失败' + ": %r", _e)
    annotator.render(annotations, probe_lines=probe_lines)

    # P1-7: caption 渲染
    if args.caption:
        annotator.render_caption(args.caption, args.font)
    return annotator


def _save_and_manifest(args: argparse.Namespace, annotator: Annotator,
                        annotations: list[dict[str, Any]]) -> tuple[str, dict[str, Any]]:
    """Save output image, build result dict, write .annotations.json manifest."""
    out_path = annotator.save(args.img_out)

    result = {"status": "ok", "output": out_path, "annotations_count": len(annotations)}
    # If any locate selectors failed, status is partial
    if getattr(annotator, "_locate_failures", None):
        result["status"] = "partial"
        result["locate_failures"] = annotator._locate_failures
    result["expanded_annotations"] = annotations
    # T4: locate 自动修复记录（info 级，审计用）
    if AUTO_FIXES:
        result["auto_fixed_locate"] = list(AUTO_FIXES)
    if hasattr(annotator, '_rendered_geom_final'):
        result["rendered_geom"] = annotator._rendered_geom_final  # P0-1: geometry for verify
    if hasattr(annotator, '_rendered'):
        result["rendered"] = annotator._rendered
    if hasattr(annotator, '_rendered_with_meta'):
        result["probe_ok"] = annotator._rendered_with_meta.get("probe_ok", True)
        if annotator._rendered_with_meta.get("probe_error"):
            result["probe_error"] = annotator._rendered_with_meta["probe_error"]
    _sc = getattr(annotator, "_self_check", None)
    if _sc:
        result["self_check"] = _sc
        # 任务 B：self_check 有 issues（渲染数对账不一致等）时 status 不再 ok
        if _sc.get("issues"):
            result["status"] = "error"
    if args.verbose:
        result["image_size"] = [annotator.w, annotator.h]

    # P1-1: Write .annotations.json manifest (enables verify.py rendered_geom path)
    manifest_path = os.path.splitext(args.img_out)[0] + ".annotations.json"
    manifest = {
        "schema": "1.0",
        "annotations": annotations,
    }
    if hasattr(annotator, '_rendered_geom_final'):
        manifest["rendered_geom"] = annotator._rendered_geom_final
    # 联动修复①: 实际生效的 probe 路径写入产物元数据，verify 免参数自动复用
    _probe_used = getattr(annotator, "_probe_path_used", None)
    if _probe_used:
        manifest["probe_path"] = _probe_used
    _regions_used = getattr(annotator, "_devtools_regions", None)
    if _regions_used:
        manifest["devtools_regions"] = _regions_used
    try:
        with open(manifest_path, "w", encoding="utf-8") as mf:
            json.dump(manifest, mf, ensure_ascii=False, indent=2)
    except Exception as _e:
        _log.warning('manifest 写入失败（证据链降级）' + ": %r", _e)
    return out_path, result


def _emit_result(args: argparse.Namespace, result: dict[str, Any], out_path: str) -> None:
    """Print full/compact JSON payload and optionally write --out file."""
    payload = json.dumps(result, ensure_ascii=False, indent=2)
    if args.verbose or args.out:
        # --verbose 或 --out 时输出完整 JSON（--out 表示用户需要完整数据）
        print(payload)
    else:
        # 紧凑摘要：一行 JSON（省 token）
        summary = {"status": result["status"], "output": out_path,
                   "annotations_count": result["annotations_count"]}
        if not result.get("probe_ok", True):
            summary["probe_ok"] = False
        sc = result.get("self_check") or {}
        summary["self_check"] = {
            "issues": len(sc.get("issues", [])),
            "warnings": len(sc.get("warnings", [])),
        }
        if sc.get("issues"):
            summary["self_check"]["detail"] = sc["issues"][:3]
        if result.get("devtools_regions"):
            summary["devtools_regions"] = [
                {"region": r["region"], "rect": r["rect"], "bbox": r["bbox"]}
                for r in result["devtools_regions"]
            ]
        # I1: token-friendly output contract
        sc_issues = sc.get("issues", [])
        sc_warnings = sc.get("warnings", [])
        summary["severity"] = compute_severity(
            result.get("status") == "ok", sc_issues, sc_warnings)
        summary["attention_required"] = needs_attention(
            result.get("status") == "ok", sc_issues, sc_warnings)
        print(json.dumps(summary, ensure_ascii=False))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(payload)


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()

    if not os.path.isfile(args.img_in):
        print(json.dumps({"error": f"输入文件不存在: {args.img_in}"}), file=sys.stderr)
        sys.exit(1)

    # PII 检测模式
    if args.suggest_pii:
        _run_pii_mode(args)
        return

    if ((not args.annotations_json and args.devtools_panel is None
         and args.devtools_region is None) or not args.img_out):
        parser.error(
            "渲染模式需要 annotations_json 和 img_out 参数"
            "（或提供 --devtools-panel / --devtools-region 单独生成区域框）")

    annotations = _load_annotations(args)
    region_boxes = None
    if args.devtools_region:
        # 与 --devtools-panel 同时给出时：先画面板外框，再画内部子区域（两者层级不同，都保留）
        region_boxes = _append_devtools_regions(annotations, args)
    if args.devtools_panel is not None:
        annotations = _append_devtools_panel(annotations, args)
    annotator = _render_annotations(args, annotations)
    if region_boxes is not None:
        annotator._devtools_regions = region_boxes
    out_path, result = _save_and_manifest(args, annotator, annotations)
    if region_boxes is not None:
        result["devtools_regions"] = region_boxes
    annotator.img = None  # §3.3: 渲染/落盘完成，释放整图像素缓冲（RGBA 大图峰值内存减半）
    annotator.draw = None
    _emit_result(args, result, out_path)


def _append_devtools_regions(annotations: list[dict[str, Any]], args: argparse.Namespace
                                 ) -> list[dict[str, Any]]:
    """联动: 按 secbrowser rect 标注 DevTools 面板内部子区域。

    rect 来源仅 --from-debug / --rects-json；缺失一律 REGION_NOT_AVAILABLE 非零退出，
    禁止任何比例/百分比兜底（zero-assumption）。
    """
    from vulnshot.core import devtools_rects as _dr
    try:
        regions = _dr.parse_region_spec(args.devtools_region)
        resolved = _dr.resolve_regions(regions, args.from_debug, args.rects_json)
    except _dr.RegionNotAvailableError as _e:
        print(json.dumps(_dr.error_payload(_e), ensure_ascii=False, indent=2),
              file=sys.stderr)
        sys.exit(3)
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as _e:
        print(json.dumps({"ok": False, "error": "DEVTOOLS_REGION_ARG_INVALID",
                          "message": str(_e)}, ensure_ascii=False, indent=2),
              file=sys.stderr)
        sys.exit(2)
    annotations.extend(_dr.build_annotations(resolved))
    return [
        {"region": r["region"], "rect": r["rect"], "bbox": r["bbox"]}
        for r in resolved
    ]


def _append_devtools_panel(annotations: list[dict[str, Any]], args: argparse.Namespace
                               ) -> list[dict[str, Any]]:
    """联动: 按比例生成 DevTools 面板区域框（region:true → verify 不计入遮挡/重叠）。"""
    from PIL import Image
    r = float(args.devtools_panel)
    if not (0 < r < 1):
        print(json.dumps({"error": f"--devtools-panel 需要 (0,1) 区间比例值，收到 {r}"}), file=sys.stderr)
        sys.exit(1)
    w, h = Image.open(args.img_in).size
    bbox = ([4, int(h * (1 - r)), w - 4, h - 4] if args.side == "bottom"
            else [int(w * (1 - r)), 4, w - 4, h - 4])
    annotations.append({
        "type": "rect",
        "locate": "coord",
        "bbox": bbox,
        "desc": f"DevTools 面板({args.side} {r:g})",
        "region": True,
    })
    return annotations


# ── P1-12: 标注预设展开 ──
def expand_presets(annotations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """展开 preset 标注为标准标注。必须在 validate 之前调用。"""
    expanded = []
    for ann in annotations:
        preset = ann.get("preset")
        if preset == "pii":
            # pii preset → mosaic（需要 bbox）
            if "bbox" not in ann:
                expanded.append(ann)  # 保留让 validate 报错
            else:
                expanded.append({
                    "type": "mosaic",
                    "locate": "coord",
                    "bbox": ann["bbox"],
                    "block": ann.get("block", DEFAULT_MOSAIC_BLOCK),
                    "desc": ann.get("desc", "PII打码"),
                })
        elif preset == "step":
            # step preset → badge + arrow + text
            point = ann.get("point")
            content = ann.get("content", "")
            if not point:
                expanded.append(ann)  # 保留让 validate 报错
            else:
                px, py = point
                tail = [px, py - 50]
                expanded.append({
                    "type": "badge",
                    "locate": "coord",
                    "point": point,
                    "num": "auto",
                    "desc": content,
                })
                expanded.append({
                    "type": "arrow",
                    "locate": "coord",
                    "tail": tail,
                    "tip": point,
                })
                if content:
                    expanded.append({
                        "type": "text",
                        "locate": "coord",
                        "point": [px + 25, py - 5],
                        "content": content,
                        "color": ann.get("color", DEFAULT_COLOR),
                    })
        else:
            expanded.append(ann)
    return expanded


if __name__ == "__main__":
    main()
