#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""效果度量：对已知漏洞注入靶场（pikachu 等）计算工作流的召回率/精确率。

背景：工作流长期只有「过程门禁」没有「结果度量」——无法回答「还漏多少」。
本脚本用靶场的公开真值表（references/range_pikachu.json）与工作流产出的
findings.md 比对，给出可证伪的漏检清单，作为任何重构「是否真增强效果」的判据。

用法:
  python score_range.py <sec_todo_dir|findings.md>            # 默认靶场 pikachu
  python score_range.py <dir> --range references/range_xx.json
  python score_range.py <dir> --json                          # 机器可读输出

判据:
  命中 = 真值模块的路径末段（如 sqli_id.php）出现在 findings 的 URL/证据行中
  召回率 = 命中模块 / 真值模块总数      （漏检的直接度量）
  精确率 = 命中 findings 数 / findings 总数（误报的直接度量）
退出码 1 = 有漏检（与靶场真值不符），0 = 全覆盖。
"""
import argparse
import json
import os
import re
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_RANGE = os.path.join(SCRIPT_DIR, "..", "references", "range_pikachu.json")

URL_RE = re.compile(r"https?://[^\s`'\"|)\]]+")
PATH_RE = re.compile(r"[A-Za-z0-9_./-]+\.php")


def read(p):
    with open(p, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def collect_findings_text(target):
    """接受目录或单文件；目录下聚合 findings.md（无则 coverage.md）。"""
    if os.path.isfile(target):
        return read(target), [target]
    used = []
    buf = []
    for name in ("findings.md", "coverage.md"):
        p = os.path.join(target, name)
        if os.path.isfile(p):
            buf.append(read(p))
            used.append(p)
    return "\n".join(buf), used


def evidence_tokens(text):
    toks = set()
    for m in URL_RE.findall(text):
        toks.add(m)
    for m in PATH_RE.findall(text):
        toks.add(m)
    return toks


def token_basenames(tokens):
    """取每个 token 的基名（去 query/fragment/尾斜杠）——形态守卫。

    禁止用基名子串匹配：`csrf_post_login.php` 以 `post_login.php` 结尾会造成
    跨模块假命中（实测 P-CSRF-02 误命中 P-XSS-06）。只认基名全等。
    """
    out = set()
    for t in tokens:
        p = t.split("?")[0].split("#")[0].rstrip("/")
        if p:
            out.add(p.rsplit("/", 1)[-1])
    return out


def module_filename(path):
    return path.rsplit("/", 1)[-1]


def score(modules, basenames):
    hits, missed = [], []
    for mod in modules:
        fn = module_filename(mod["path"])
        (hits if fn in basenames else missed).append(mod)
    return hits, missed


def per_class(modules):
    d = {}
    for m in modules:
        d.setdefault(m["class"], 0)
        d[m["class"]] += 1
    return d


def hypothesis_cover(target):
    """真值表每类「**有没有假设过**」——与召回率并排的第二个读数（无 ledger.json → None）。

    治「两个读数各成孤岛」：召回率（本器）与假设覆盖（`hyp_hitrate.py`）此前从不并排
    出现——「召回率 100%」与「11/15 类连假设都没写过」可以同时成立而互不知情。两者回答
    不同问题：**召回率回答"测到没有"，假设覆盖回答"想没想到"**。召回率靠 playbook
    枚举也能拿满，所以它高不代表方法论到位；假设覆盖低则直接说明"这一类的漏洞不是
    我猜出来的"——**漏检时无从归因到任何一条猜测**。

    只做薄依赖（复用 `hyp_hitrate` 的类别归一函数），不重算命中率。
    """
    if not (target and os.path.isdir(target)):
        return None
    lp = os.path.join(target, "ledger.json")
    if not os.path.isfile(lp):
        return None
    try:
        sys.path.insert(0, SCRIPT_DIR)
        import hyp_hitrate as H                              # noqa: PLC0415
        lg = json.loads(open(lp, encoding="utf-8-sig").read())
        hyps = [h for a in (lg.get("assets") or []) for h in H.L.asset_hypotheses(lg, a)]
    except Exception:                                          # noqa: BLE001
        return None
    if not hyps:
        return None
    return {H.class_of_kind(h.get("kind")) for h in hyps}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", help="sec_todo 目录或 findings.md 路径")
    ap.add_argument("--range", default=DEFAULT_RANGE, help="真值表 json")
    ap.add_argument("--json", action="store_true", help="输出 json")
    a = ap.parse_args()

    if not os.path.exists(a.range):
        print(f"[FATAL] 真值表不存在: {a.range}", file=sys.stderr)
        return 2
    if not os.path.exists(a.target):
        print(f"[FATAL] 目标不存在: {a.target}", file=sys.stderr)
        return 2

    gt = json.loads(read(a.range))
    modules = gt["modules"]
    text, files = collect_findings_text(a.target)
    basenames = token_basenames(evidence_tokens(text))
    hits, missed = score(modules, basenames)

    # 精确率：findings 中引用了真值模块的行数 / 总 finding 行数（粗口径）
    finding_lines = [ln for ln in text.splitlines()
                     if re.search(r"F-\d+|\bVIOLATED\b", ln)]
    matched_lines = [ln for ln in finding_lines if any(
        module_filename(m["path"]) in ln for m in modules)]

    recall = len(hits) / len(modules) if modules else 0.0
    precision = (len(matched_lines) / len(finding_lines)) if finding_lines else None

    hyp_cov = hypothesis_cover(a.target)
    hyp_missing = (sorted(c for c in per_class(modules) if c not in hyp_cov)
                   if hyp_cov is not None else None)

    res = {
        "range": gt.get("name"),
        "base": gt.get("base"),
        "target": a.target,
        "files_scanned": files,
        "modules_total": len(modules),
        "modules_hit": len(hits),
        "recall": round(recall, 4),
        "finding_lines": len(finding_lines),
        "finding_lines_matched": len(matched_lines),
        "precision": (round(precision, 4) if precision is not None else None),
        "missed": [{"id": m["id"], "path": m["path"], "class": m["class"]} for m in missed],
        "hit_classes": sorted({m["class"] for m in hits}),
        "missed_classes": sorted({m["class"] for m in missed}),
        "hypothesised_classes": (sorted(hyp_cov) if hyp_cov is not None else None),
        "classes_without_hypothesis": hyp_missing,
    }

    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"靶场: {res['range']} ({res['base']})")
        print(f"扫描: {', '.join(os.path.basename(f) for f in files)}")
        print(f"召回率: {res['recall']:.1%}  ({res['modules_hit']}/{res['modules_total']})")
        if precision is not None:
            print(f"精确率: {res['precision']:.1%}  ({res['finding_lines_matched']}/{res['finding_lines']} 条 finding 命中真值模块)")
        if missed:
            print(f"\n漏检 {len(missed)} 个模块：")
            for m in missed:
                print(f"  - [{m['class']}] {m['path']}")
        else:
            print("\n无漏检：靶场全部已知漏洞均被工作流命中。")
        pc = per_class(modules)
        print("\n分类覆盖（命中/总数" + (" · 假设覆盖" if hyp_cov is not None else "") + "）：")
        for c in sorted(pc):
            h = sum(1 for m in hits if m["class"] == c)
            tag = ""
            if hyp_cov is not None:
                tag = " · 假设 有" if c in hyp_cov else " · 假设 **无**"
            print(f"  - {c}: {h}/{pc[c]}{tag}")
        if hyp_missing:
            print(f"\n漏检归因入口：{len(hyp_missing)} 类**连假设都没写过**——"
                  f"{'、'.join(hyp_missing)}")
            print("  这些类靠 playbook 枚举也能命中，但一旦漏检，无法归因到"
                  "「验证过哪条猜测」（假设覆盖 ≠ 召回率，两者须并看）")

    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
