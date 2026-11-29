#!/usr/bin/env python3
"""不变量路由表生成器（真相源 = 各资产模板内的不变量定义行）。

`references/asset_templates/_index.md` 的「§不变量 → playbook 路由总表」不再手写：
它是 `web.md` / `cloud.md` / `mobile_special.md` / `infra_services.md` / `generic.md`
里每条 `I-xxx 描述 (CWE-xxx) → playbook` 定义行的渲染结果。

为什么生成而不是手写：总表与模板是同一批路由的两处手写副本，实测曾漂移出
43 条模板有而总表无、20 条总表有而模板无（后者永不可能命中）——
多份文档手工维护同一事实必然漂移，唯一解法是单一真相源 + 渲染 + 守卫。

用法：
    python scripts/render_routes.py            # 打印渲染结果（stdout）
    python scripts/render_routes.py --write     # 写回 _index.md 的标记区块
    python scripts/render_routes.py --check     # 与文件比对，退出码 1 = 漂移
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

TPL_DIR = Path(__file__).resolve().parent.parent / "references" / "asset_templates"
INDEX = TPL_DIR / "_index.md"
TEMPLATES = ["web.md", "cloud.md", "mobile_special.md", "infra_services.md", "generic.md"]

BEGIN = "<!-- ROUTES:BEGIN（本区块由 scripts/render_routes.py 生成，勿手改） -->"
END = "<!-- ROUTES:END -->"

# 定义行：可选版本前缀 [+v3.1] + id + 描述 [ (CWE-xxx) ] + 可选 → 路由
_DEF_RE = re.compile(r"^\s*(?:\[\+v[\d.]+\]\s*)?(I-[a-z0-9\-]+|I\d+)\s+(.+?)\s*$")
_CWE_RE = re.compile(r"\((CWE-[0-9/]+|CICD-SEC-[0-9]+|[A-Z0-9\-]+)\)")
_SEP_RE = re.compile(r"\s*\+\s*")


def _skill_root() -> Path:
    return Path(os.path.expanduser("~/.workbuddy/skills"))


def real_skills() -> set[str]:
    root = _skill_root()
    if not root.is_dir():
        return set()
    return {p.name for p in root.iterdir() if p.is_dir()}


def split_targets(route: str) -> list[str]:
    """把 'a + b(§段)' 拆成 ['a','b']，去掉 (…) 段注释与「仅说明」文字。"""
    out = []
    for raw in _SEP_RE.split(route):
        t = re.sub(r"\(.*?\)\s*$", "", raw).strip()
        t = re.sub(r"（.*?）\s*$", "", t).strip()
        if not t:
            continue
        if t.startswith("references/") or t.endswith(".md"):
            out.append(t)
        elif re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", t):
            out.append(t)
        # 其余（如「iOS 类比」这类说明）忽略
    return out


def collect() -> dict[str, dict]:
    """返回 {id: {desc, cwe, routes[], files[]}}，routes 按出现顺序去重。"""
    out: dict[str, dict] = {}
    for fn in TEMPLATES:
        p = TPL_DIR / fn
        if not p.exists():
            continue
        for line in p.read_text(encoding="utf-8").splitlines():
            m = _DEF_RE.match(line)
            if not m:
                continue
            iid, body = m.group(1), m.group(2)
            desc, route = (body.split("→", 1) if "→" in body else (body, ""))
            desc = desc.strip()
            cwe = ""
            cm = _CWE_RE.search(desc)
            if cm:
                cwe = cm.group(1)
                desc = _CWE_RE.sub("", desc).replace("  ", " ").strip()
            rec = out.setdefault(iid, {"desc": "", "cwe": "", "routes": [], "files": []})
            if not rec["desc"]:
                rec["desc"] = desc
                rec["cwe"] = cwe
            if fn not in rec["files"]:
                rec["files"].append(fn)
            for t in split_targets(route):
                if t not in rec["routes"]:
                    rec["routes"].append(t)
    return out


def _order(key: str):
    if key.startswith("I") and key[1:].isdigit():
        return (0, int(key[1:]), "")
    return (1, 0, key)


def render_block(data: dict[str, dict] | None = None) -> str:
    data = collect() if data is None else data
    lines = [BEGIN, ""]
    lines.append("| 不变量 | CWE | 路由 playbook | 定义于 |")
    lines.append("|---|---|---|---|")
    for iid in sorted(data, key=_order):
        rec = data[iid]
        routes = " + ".join(f"`{t}`" if not t.startswith("references/") else t for t in rec["routes"])
        files = " / ".join(rec["files"])
        lines.append(f"| {iid} | {rec['cwe'] or '—'} | {routes or '**（无出口）**'} | {files} |")
    lines.append("")
    lines.append(END)
    return "\n".join(lines)


def apply(text: str, block: str) -> str:
    if BEGIN in text and END in text:
        head = text.split(BEGIN)[0]
        tail = text.split(END, 1)[1]
        return head + block + tail
    raise SystemExit("找不到 ROUTES 标记区块，无法渲染")


def problems(data: dict[str, dict]) -> list[str]:
    """结构性问题（与渲染无关的硬错误）。"""
    real = real_skills()
    bad = []
    for iid, rec in data.items():
        if not rec["routes"]:
            bad.append(f"{iid} 无路由出口（{rec['files'][0]}）")
        for t in rec["routes"]:
            if t.startswith("references/") or t.endswith(".md"):
                continue
            if real and t not in real:
                bad.append(f"{iid} 路由目标 `{t}` 不是真实 skill 目录")
    return bad


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)

    data = collect()
    block = render_block(data)
    text = INDEX.read_text(encoding="utf-8")
    cur = (text.split(BEGIN, 1)[1].split(END, 1)[0] if BEGIN in text else "")

    if a.write:
        INDEX.write_text(apply(text, block), encoding="utf-8")
        print(f"[render_routes] 已写入 {len(data)} 条不变量路由")
        return 0

    drift = block.split(BEGIN, 1)[1].split(END, 1)[0].strip() != cur.strip()
    if a.check:
        if drift:
            print("[render_routes] FAIL _index.md 路由总表与模板不一致（疑似手改）")
            return 1
        print(f"[render_routes] PASS {len(data)} 条不变量路由与模板一致")
        return 0

    print(block)
    if drift:
        print("\n[render_routes] 注意：文件内区块与当前渲染不一致，跑 --write 同步", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
