#!/usr/bin/env python3
"""vs_run.py - VulnShot 端到端编排器
用法:
  python vs_run.py --preset csrf --desc "oauth state 可预测" --out-dir C:\tmp\vs
  python vs_run.py --img evidence.png --annotations ann.json --out-dir C:\tmp\vs
  python vs_run.py --preset sqli --target-url http://target.com --out-dir C:\tmp\vs

一次调用完成：生成 bat → 开窗 → 截图 → pipeline → report → manifest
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
import re
import subprocess
import sys
from typing import Any

from vulnshot.core.utils import (
    dump_json,
    run_powershell,
    safe_load_json,
)
from vulnshot.infra.paths import ROOT as TOOLS_DIR
from vulnshot.infra.paths import SKILL_DIR

MAKE_BAT = os.path.join(SKILL_DIR, "make_evidence_bat.py")
CONTROL_PS1 = os.path.join(TOOLS_DIR, "control_ps.ps1")
PIPELINE_PY = os.path.join(TOOLS_DIR, "pipeline.py")
REPORT_PY = os.path.join(TOOLS_DIR, "report.py")
VENV_PY = r"<USERPROFILE>\.workbuddy\binaries\python\envs\default\Scripts\python.exe"


def run(cmd, timeout=120, **kw: Any):
    """Run subprocess, return (returncode, stdout, stderr)

    ``**kw`` is forwarded verbatim to ``subprocess.run`` (e.g. ``cwd``,
    ``input``, ``shell``); ``Any`` is the correct type at this pass-through
    boundary — subprocess's own overloads cannot be mirrored here.
    """
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           encoding="utf-8", errors="replace",
                           env={**os.environ, "PYTHONIOENCODING": "utf-8"}, **kw)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except Exception as e:
        return -1, "", str(e)


def generate_bat(preset=None, desc=None, commands=None, target_url="http://localhost",
                 state_val="test123", out_dir=None):
    """Step 1: Generate evidence bat via make_evidence_bat.py"""
    bat_path = os.path.join(out_dir, "evidence.bat")
    cmd = [VENV_PY, MAKE_BAT, "--out", bat_path]
    if preset:
        cmd.extend(["--preset", preset, "--target-url", target_url, "--state-val", state_val])
    elif commands:
        for c in commands:
            cmd.extend(["--cmd", c])
    elif desc:
        # Fallback: generate a simple curl bat from description
        cmd.extend(["--cmd", f'curl -v -s -o NUL "{target_url}/" -w "--> HTTP STATUS = %%{{http_code}}"'])
    else:
        print(json.dumps({"ok": False, "error": "需要 --preset / --cmd / --desc 之一"}))
        sys.exit(1)

    rc, out, err = run(cmd)
    if rc != 0:
        print(json.dumps({"ok": False, "error": f"bat 生成失败: {err[:200]}"}))
        sys.exit(1)
    return bat_path


def cmd_to_ps(cmd):
    """cmd 预设语法转 PowerShell 等价：curl -> curl.exe（避开 Invoke-WebRequest 别名），bat 转义 %% -> %。"""
    c = re.sub(r"(^|\s)curl(?=[\s]|$)", r"\1curl.exe", cmd, count=1, flags=re.IGNORECASE)
    return c.replace("%%{", "%{")


def build_commands(args):
    """证据命令来源：--commands 直接用；--preset 从预设 JSON 取模板替换变量；--desc 单条 curl。"""
    if args.commands:
        return [cmd_to_ps(c) for c in args.commands]
    if args.preset:
        preset_file = os.path.join(SKILL_DIR, "references", "presets",
                                   f"{args.preset.upper()}.json")
        if not os.path.isfile(preset_file):
            print(json.dumps({"ok": False, "error": f"预设不存在: {args.preset}"}))
            sys.exit(1)
        preset = safe_load_json(preset_file)
        return [cmd_to_ps(c.replace("{{target_url}}", args.target_url)
                          .replace("{{state_val}}", args.state_val))
                for c in preset.get("commands", [])]
    if args.desc:
        return [f'curl.exe -v -s -o NUL "{args.target_url}/" -w "--> HTTP STATUS = %{{http_code}}"']
    return []


def spawn_powershell_window(commands, out_dir, no_close=True, close=False):
    """用 control_ps.ps1 -SpawnWindow 开 Windows PowerShell 证据窗并截图。

    返回 (ok, png_path, raw_stdout)；Shots=1 时截图名 ps_shot_01.png。
    """
    ps_args = ["-SpawnWindow", "-OutDir", out_dir, "-Commands"] + list(commands)
    ps_args += ["-AssertInput", "-AssertPattern", "PS|Users|Copyright|PowerShell"]
    if close:
        ps_args.append("-Close")
    elif no_close:
        ps_args.append("-NoClose")
    r = run_powershell(CONTROL_PS1, *ps_args, timeout=120)
    png = os.path.join(out_dir, "ps_shot_01.png")
    ok = r.returncode == 0 and os.path.isfile(png) and "MODE=spawnwindow PASS" in (r.stdout or "")
    return ok, (png if os.path.isfile(png) else None), r.stdout or ""


def run_pipeline(img, annotations, out_dir, ocr=False, font=None):
    """Step 5: Run pipeline.py"""
    manifest = os.path.join(out_dir, "manifest.json")
    out_json = os.path.join(out_dir, "pipeline.json")
    cmd = [VENV_PY, PIPELINE_PY, "--img", img, "--annotations", annotations,
           "--manifest", manifest, "--out", out_json]
    if ocr:
        cmd.append("--ocr")
    if font:
        cmd.extend(["--font", font])
    rc, stdout, stderr = run(cmd, timeout=180)
    return rc, manifest


def generate_report(manifest_path, vuln_type, out_path):
    """Step 6: Generate report via report.py markdown"""
    cmd = [VENV_PY, REPORT_PY, "markdown", "--manifest", manifest_path,
           "--type", vuln_type, "--out", out_path]
    rc, stdout, stderr = run(cmd, timeout=30)
    return rc


def main():
    parser = argparse.ArgumentParser(description="VulnShot 端到端编排器")
    parser.add_argument("--preset", help="漏洞类型预设 (CSRF/SQLi/XSS/InfoLeak/IDOR/SSRF/Upload)")
    parser.add_argument("--desc", help="任务描述")
    parser.add_argument("--img", help="已有截图路径（跳过截窗）")
    parser.add_argument("--annotations", help="标注 JSON 文件路径")
    parser.add_argument("--commands", nargs="+", help="bat 命令列表")
    parser.add_argument("--target-url", default="http://localhost", help="目标 URL")
    parser.add_argument("--state-val", default="test123", help="state 参数值")
    parser.add_argument("--type", default="CSRF", help="漏洞类型（用于 report）")
    parser.add_argument("--out-dir", required=True, help="输出目录")
    parser.add_argument("--out", help="报告输出路径 (report.md)")
    parser.add_argument("--ocr", action="store_true", help="probe 启用 OCR")
    parser.add_argument("--font", default=None, help="字体路径")
    parser.add_argument("--no-close", action="store_true", help="截完不关窗（默认不关）")
    parser.add_argument("--close", action="store_true", help="截完自动关闭 PowerShell 窗口（默认保留）")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    manifest_entries = []
    manifest = None  # T4: safe default to avoid NameError

    # 如果提供了 --img，跳过截窗步骤
    if args.img and os.path.isfile(args.img):
        img_path = args.img
        if args.annotations:
            rc, manifest = run_pipeline(img_path, args.annotations, args.out_dir,
                                        ocr=args.ocr, font=args.font)
            if os.path.isfile(manifest):
                m = safe_load_json(manifest)
                manifest_entries.append(m)
    else:
        # 完整流程：bat 留档 → -SpawnWindow 开窗截图（唯一开窗路径）→ pipeline
        generate_bat(
            preset=args.preset, desc=args.desc, commands=args.commands,
            target_url=args.target_url, state_val=args.state_val,
            out_dir=args.out_dir)

        cmds = build_commands(args)
        ok, screenshot, cap_out = spawn_powershell_window(
            cmds, args.out_dir, no_close=args.no_close, close=args.close)
        if not ok or not screenshot:
            print(json.dumps({"ok": False, "error": f"SpawnWindow 截图失败: {cap_out[:200]}"}))
            sys.exit(1)

        # 生成标注 plan（基于预设）
        ann_path = os.path.join(args.out_dir, "plan.json")
        if args.preset:
            preset_file = os.path.join(SKILL_DIR, "references", "presets",
                                       f"{args.preset.upper()}.json")
            if os.path.isfile(preset_file):
                preset = safe_load_json(preset_file)
                anns = []
                for ap in preset.get("annotations_plan", []):
                    ann = dict(ap)
                    if ann.get("locate") == "line":
                        ann["line"] = 0  # 默认标注第 0 行
                    anns.append(ann)
                dump_json(ann_path, {"schema": "1.0", "annotations": anns})
            else:
                # 无预设文件，用默认 rect 标注
                dump_json(ann_path, {"schema": "1.0", "annotations": [
                    {"type": "rect", "locate": "coord", "bbox": [10, 10, 300, 60],
                     "color": "#FF0000", "desc": "证据框"}]})
        elif args.annotations:
            ann_path = args.annotations
        else:
            # 无标注，用空列表
            dump_json(ann_path, {"schema": "1.0", "annotations": []})

        # Pipeline
        rc, manifest = run_pipeline(screenshot, ann_path, args.out_dir,
                                    ocr=args.ocr, font=args.font)
        if os.path.isfile(manifest):
            m = safe_load_json(manifest)
            manifest_entries.append(m)

    # 生成 report
    report_path = args.out or os.path.join(args.out_dir, "report.md")
    if manifest_entries and manifest and os.path.isfile(manifest):
        generate_report(manifest, args.type, report_path)

    # 输出最终 manifest
    final_manifest = {
        "ok": True,
        "type": args.type,
        "entries": manifest_entries,
        "report": report_path if os.path.isfile(report_path) else None,
    }
    manifest_out = os.path.join(args.out_dir, "manifest.json")
    dump_json(manifest_out, final_manifest)
    print(json.dumps(final_manifest, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
