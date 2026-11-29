#!/usr/bin/env python3
"""report.py - VulnShot 报告生成统一入口（skeleton / markdown）。

合并自 report_skeleton.py（G3 骨架反生成）与 report_md.py（报告片段生成）。

用法:
  python report.py skeleton --evidence list.json [--out o.json] [--markdown]
  python report.py markdown --manifest M [M ...] --type <CSRF|SQLi|XSS|IDOR|SSRF|Upload|InfoLeak>
                            [--title T] [--out O]

skeleton 输出 make_summary 单行 JSON（骨架字段平铺在顶层，schema 保留）；
markdown 带 --out 时输出 make_summary 单行摘要，不带 --out 时输出 markdown 正文
（与原 report_md.py 一致）。模板仍读 references/templates.md。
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
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from vulnshot.core.utils import dump_json, make_summary, safe_load_json
from vulnshot.infra.paths import ROOT as TOOLS_DIR

TEMPLATES_PATH = os.path.join(TOOLS_DIR, "references", "templates.md")


# ---- skeleton (was report_skeleton.generate_skeleton) ----

def generate_skeleton(evidence_list, output_path=None):
    """G3: Reverse-generate a report skeleton from evidence images.

    evidence_list: list of {"image": path, "binding": {...}, "verify": {...}}
    Returns skeleton dict (Markdown-ready).
    """
    sections = []
    for idx, ev in enumerate(evidence_list, 1):
        binding = ev.get("binding", {})
        verify = ev.get("verify", {})
        img = ev.get("image", "")
        section = {
            "title": f"Evidence {idx}",
            "image": os.path.basename(img),
            "command": binding.get("command_text", ""),
            "step": binding.get("step_num", idx),
            "verdict": "PASS" if verify.get("ok") else "FAIL",
            "issues": verify.get("issues", []),
            "warnings": verify.get("warnings", []),
            "notes": [],
        }
        sections.append(section)

    skeleton = {
        "schema": "vulnshot-report/1.0",
        "generated_at": datetime.now().isoformat(),
        "title": "Vulnerability Evidence Report",
        "summary": (f"{len(evidence_list)} evidence items, "
                    f"{sum(1 for s in sections if s['verdict']=='PASS')}"
                    f"/{len(sections)} passed"),
        "sections": sections,
    }

    if output_path:
        dump_json(output_path, skeleton)

    return skeleton


def skeleton_to_markdown(skeleton):
    """Convert skeleton to Markdown string."""
    lines = [f"# {skeleton['title']}", "", f"*Generated: {skeleton['generated_at']}*", "",
             f"**Summary:** {skeleton['summary']}", ""]
    for sec in skeleton["sections"]:
        lines.append(f"## {sec['title']}")
        lines.append(f"- **Image:** `{sec['image']}`")
        if sec["command"]:
            lines.append(f"- **Command:** `{sec['command']}`")
        lines.append(f"- **Verdict:** {sec['verdict']}")
        if sec["issues"]:
            lines.append(f"- **Issues:** {', '.join(sec['issues'])}")
        if sec["warnings"]:
            lines.append(f"- **Warnings:** {', '.join(sec['warnings'])}")
        lines.append("- **Notes:** _TODO_")
        lines.append("")
    return "\n".join(lines)


# ---- markdown (was report_md.load_templates / generate_report) ----

def load_templates():
    """从 templates.md 提取漏洞类型的标注模板描述"""
    templates = {}
    if not os.path.isfile(TEMPLATES_PATH):
        return templates
    with open(TEMPLATES_PATH, encoding="utf-8") as f:
        content = f.read()
    # 简单解析：按 "## 类型" 分段
    sections = re.split(r'^## ', content, flags=re.MULTILINE)
    for sec in sections:
        lines = sec.strip().splitlines()
        if not lines:
            continue
        header = lines[0].strip()
        # 提取类型名（如 "CSRF 跨站请求伪造" → "CSRF"）
        m = re.match(r'(\w+)', header)
        if m:
            templates[m.group(1).upper()] = "\n".join(lines)
    return templates


def generate_report(manifests, vuln_type, title=None):
    """从 manifest 列表生成 markdown 报告"""
    type_upper = vuln_type.upper()

    lines = []
    if title:
        lines.append(f"# {title}")
        lines.append("")
    lines.append(f"## 漏洞类型：{type_upper}")
    lines.append("")
    lines.append(f"**证据数量**：{len(manifests)} 张")
    lines.append("")

    # 汇总验证状态
    all_ok = all(m.get("verify_ok", False) for m in manifests)
    issues_total = sum(len(m.get("verify_issues", [])) for m in manifests)
    warnings_total = sum(len(m.get("verify_warnings", [])) for m in manifests)
    status = ("全部通过" if all_ok
              else f"存在问题（{issues_total} issues, {warnings_total} warnings）")
    lines.append(f"**验证状态**：{status}")
    lines.append("")

    # 逐图摘要
    lines.append("## 证据清单")
    lines.append("")
    for i, m in enumerate(manifests, 1):
        img = m.get("image", "")
        img_name = os.path.basename(img)
        verify_ok = m.get("verify_ok", False)
        status = "PASS" if verify_ok else "FAIL"
        ann_count = m.get("annotations_count", 0)
        ann_types = [a.get("type", "?") for a in m.get("annotations_summary", [])]

        lines.append(f"### 证据 {i}：{img_name} [{status}]")
        lines.append("")
        lines.append(f"- **图像**：`{img}`")
        lines.append(f"- **标注数**：{ann_count}")
        if ann_types:
            lines.append(f"- **标注类型**：{', '.join(ann_types)}")

        # 验证 issues
        for issue in m.get("verify_issues", []):
            lines.append(f"- **Issue**：{issue}")
        for warn in m.get("verify_warnings", []):
            lines.append(f"- **Warning**：{warn}")
        lines.append("")

    # 证据截图引用（Agent 可直接粘贴）
    lines.append("## 证据截图")
    lines.append("")
    for i, m in enumerate(manifests, 1):
        img = m.get("image", "")
        lines.append(f"![证据{i}]({img})")
        lines.append("")

    return "\n".join(lines)


# ---- subcommand CLI ----

def _cli_skeleton(argv):
    parser = argparse.ArgumentParser(prog="report.py skeleton", description="VulnShot Report Skeleton")
    parser.add_argument("--evidence", required=True, help="Evidence list JSON (file or inline)")
    parser.add_argument("--out", help="Output skeleton JSON path")
    parser.add_argument("--markdown", action="store_true", help="Output Markdown instead")
    args = parser.parse_args(argv)

    evidence = (safe_load_json(args.evidence) if os.path.isfile(args.evidence)
                else json.loads(args.evidence))

    skeleton = generate_skeleton(evidence, args.out)
    if args.markdown:
        # markdown is the product itself (plain text, as before)
        print(skeleton_to_markdown(skeleton))
        return 0
    # One-line make_summary with skeleton fields flattened at top level.
    summary = make_summary(status="ok", output=args.out, ok=True, **skeleton)
    print(json.dumps(summary, ensure_ascii=False))
    return 0


def _cli_markdown(argv):
    parser = argparse.ArgumentParser(
        prog="report.py markdown",
        description="从 evidence manifest 生成漏洞报告 markdown")
    parser.add_argument("--manifest", required=True, nargs="+", help="manifest JSON 文件路径（支持多个）")
    parser.add_argument("--type", required=True, help="漏洞类型（CSRF/SQLi/XSS/IDOR/SSRF/Upload/InfoLeak）")
    parser.add_argument("--title", default=None, help="报告标题")
    parser.add_argument("--out", default=None, help="输出 markdown 文件路径")
    args = parser.parse_args(argv)

    manifests = []
    for mf in args.manifest:
        if not os.path.isfile(mf):
            print(json.dumps({"error": f"manifest 不存在: {mf}"}, ensure_ascii=False), file=sys.stderr)
            return 1
        try:
            data = safe_load_json(mf)
            # 支持单个 manifest 或列表
            if isinstance(data, list):
                manifests.extend(data)
            else:
                manifests.append(data)
        except Exception as e:
            print(json.dumps({"error": f"读取 manifest 失败: {e}"}, ensure_ascii=False), file=sys.stderr)
            return 1

    report = generate_report(manifests, args.type, args.title)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(report)
        summary = make_summary(status="ok", output=args.out, ok=True,
                               sections=len(report.splitlines()))
        print(json.dumps(summary, ensure_ascii=False))
    else:
        print(report)
    return 0


_USAGE = """\
usage: report.py <skeleton|markdown> ...

  report.py skeleton --evidence list.json [--out o.json] [--markdown]
  report.py markdown --manifest M [M ...] --type <CSRF|SQLi|XSS|IDOR|SSRF|Upload|InfoLeak> [--title T] [--out O]"""


def cli(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("-h", "--help"):
        print(_USAGE)
        return 0
    if not argv:
        print(_USAGE, file=sys.stderr)
        return 2
    sub, rest = argv[0], argv[1:]
    try:
        if sub == "skeleton":
            return _cli_skeleton(rest)
        if sub == "markdown":
            return _cli_markdown(rest)
    except SystemExit as e:
        code = e.code
        if code in (None, 0):
            return 0
        return code if isinstance(code, int) else 2
    print(_USAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(cli())
