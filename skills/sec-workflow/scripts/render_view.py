#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""台账分级视图：`--view brief`（决策用）/ `--view full`（全量审计用）。

**为什么需要**：`ledger.json` 是唯一真相源，但一份真实台账（7 资产 × matrix +
sequences + cp5 + class_ledger + hypotheses + findings）一次性读进上下文要数万 token。
多轮对话里「回顾一下现在测到哪了」这种动作，根本不需要全量字段——需要的是
「哪些假设还没终结、哪些命中了、哪几个是部分证实」。

**与存储的关系**：本工具**只读不写**，也不参与任何门禁。它把 `ledger.json` 渲染成
第二种视图（结论态由 `classify_hyp_outcome` 现场算，**不落字段**），与「结构化存储
无损、分类走独立函数」同一条纪律——视图不是真相源，绝不回写。

**空状态必须带语义**：某类集合为空时输出「（无假设：该资产未进入 B' 阶段）」这类
说明，而不是空表——空白格与「没做」在台账上不可区分，是本项目反复踩过的坑。

用法:
  python render_view.py <台账目录或 ledger.json>                # brief（默认）
  python render_view.py <台账目录> --view full                  # 全量 JSON
  python render_view.py <台账目录> --view brief --host a.example.com   # 只看某资产
  python render_view.py <台账目录> --budget 8                   # 明细区限 8KB

**预算与折叠（`--budget`）**：上下文满了才决定丢哪段，等于没规则。`--budget` 给
一条**确定性**顺序：概览表（一行一资产）永不折叠，明细按「未终结 > 部分证实子面 >
未测 > 命中 > 已终结」保留，超预算从尾部折叠。**被折叠的资产与假设 id 一律打到
stderr**——静默丢段会被读成「台账干净」，比误报危险。
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ledgerlib as L                                              # noqa: E402

HIT = ("confirmed", "partial")
UNTESTED = ("not_tested", "untestable")
STATE_CN = {
    "confirmed": "已证实", "partial": "部分证实", "refuted": "已排除",
    "not_tested": "声明不测", "untestable": "不可测", "open": "**未终结**",
}


def _ledger_path(p):
    p = Path(p)
    if p.is_dir():
        p = p / "ledger.json"
    return p if p.exists() else None


def _rows_for(a, lg):
    """某资产的假设行：id / 类 / 结论态 / finding / 锚点 / 未闭合子面数。"""
    rows = []
    for h in L.asset_hypotheses(lg, a):
        st = str(h.get("status") or "")
        oc = L.classify_hyp_outcome(st)
        rows.append({
            "id": str(h.get("id") or "?"),
            "kind": str(h.get("kind") or ""),
            "cls": str(h.get("class") or ""),
            "oc": oc,
            "finding": "、".join(sorted(L.hyp_finding_refs(h))) or "—",
            "anchor": "✓" if L.hyp_has_action_anchor(st) else "—",
            "facets": len(L.hyp_open_facets(st)),
            "raw": st,
        })
    return rows


def _prio(rows):
    """折叠优先级（元组小的先保留）：未终结 > 部分证实子面 > 未测 > 命中 > 已终结。

    用**确定性键**而不是「按资产重要性人工排」：预算触发时人不会在场，顺序必须由
    规则算出来，否则同一份台账两次运行折叠掉的东西可以不一样。
    """
    return (
        0 if any(r["oc"] == "open" for r in rows) else 1,
        0 if any(r["facets"] for r in rows) else 1,
        0 if any(r["oc"] in UNTESTED for r in rows) else 1,
        0 if any(r["oc"] in HIT for r in rows) else 1,
    )


def render_brief(lg, only_host=None, budget=None):
    """渲染 brief 视图 → (文本, 被折叠清单 `[(host, [假设 id])]`)。

    `budget` 单位是**字节**（None = 不折叠）。概览表与「需处理」段永不折叠：
    前者一行一资产、是决策的最小必需；后者是唯一需要动手的清单。
    """
    head = ["# 台账速览（brief）",
            "",
            "> 只给决策用的最小信息。**写入与审计一律看 `ledger.json` 全量**——"
            "禁止用本视图回写（视图不是真相源，回写即漂移）。",
            ""]
    assets = [a for a in (lg.get("assets") or [])
              if not only_host or (a.get("host") or "") == only_host]
    if not assets:
        return ("\n".join(head + ["（无资产匹配：台账里没有这个 host，或 `assets` 为空）"]) + "\n", [])

    overview, detail, pending = [], [], []
    for a in assets:
        rows = _rows_for(a, lg)
        hit = sum(1 for r in rows if r["oc"] in HIT)
        nt = sum(1 for r in rows if r["oc"] in UNTESTED)
        op = sum(1 for r in rows if r["oc"] == "open")
        fac = sum(r["facets"] for r in rows)
        host = a.get("host") or "?"
        overview.append(f"| {host} | {a.get('type') or '—'} | {a.get('tier') or '—'} | "
                        f"{a.get('status') or '—'} | {len(rows)} | {hit} | {nt} | {op} | {fac} |")
        detail.append((host, rows))
        for r in rows:
            if r["oc"] == "open":
                pending.append((host, r))

    order = sorted(range(len(detail)), key=lambda i: _prio(detail[i][1]))

    def _assemble(keep_n):
        out = list(head)
        out += ["## 资产概览", "",
                "| host | 类型 | 级别 | 状态 | 假设 | 命中 | 未测 | 未终结 | 部分证实子面 |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
        out += overview
        for i in order[:keep_n]:
            host, rows = detail[i]
            out += ["", f"### {host}", ""]
            if not rows:
                out.append("（无假设：该资产未进入 B' 预判阶段，或预判为散文式——"
                           "两种情况的区别看 `hyp_mode` 与预判文件）")
                continue
            out += ["| id | 形态 | 结论态 | finding | 锚点 | 子面 |",
                    "| --- | --- | --- | --- | --- | --- |"]
            for r in rows:
                out.append(f"| {r['id']} | {r['kind'][:18]} | {STATE_CN.get(r['oc'], r['oc'])} | "
                           f"{r['finding']} | {r['anchor']} | {r['facets'] or '—'} |")
        folded = order[keep_n:]
        if folded:
            out += ["", f"### +{len(folded)} 个资产明细已折叠（`--budget` 触发）", "",
                    "> 折叠顺序是确定性的：未终结 > 部分证实子面 > 未测 > 命中 > 已终结。"
                    "**折叠清单已打到 stderr**（静默丢段会被读成「台账干净」）；"
                    "`--host <主机>` 点名可强制展开。"]
        out += ["", "## 需处理", ""]
        if pending:
            out += ["> 未终结 = 既无结论也无归因，`[x]` 资产会被 S19 判 FAIL。", ""]
            for host, r in pending:
                out.append(f"- `{host}` **{r['id']}** {r['kind'][:24]} —— `{r['raw'][:60] or '空'}`")
        else:
            out.append("（无未终结假设：所有条目的结论态都不在 `open`）")
        return "\n".join(out) + "\n"

    if not budget:
        return _assemble(len(detail)), []
    keep = len(detail)
    txt = _assemble(keep)
    while len(txt.encode("utf-8")) > budget and keep > 0:
        keep -= 1
        txt = _assemble(keep)
    folded = [(detail[i][0], [r["id"] for r in detail[i][1]]) for i in order[keep:]]
    return txt, folded


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path", help="台账目录或 ledger.json 路径")
    ap.add_argument("--view", choices=("brief", "full"), default="brief")
    ap.add_argument("--host", default=None, help="只输出某个资产（brief 视图）")
    ap.add_argument("--budget", type=float, default=None,
                    help="明细区字节预算（单位 KB）。超预算按确定性顺序折叠尾部，"
                         "折叠清单打到 stderr；概览表与「需处理」段永不折叠")
    a = ap.parse_args()

    p = _ledger_path(a.path)
    if not p:
        print(f"[FATAL] 找不到 ledger.json：{a.path}", file=sys.stderr)
        return 2
    lg = json.loads(p.read_text(encoding="utf-8"))

    if a.view == "full":
        print(json.dumps(lg, ensure_ascii=False, indent=2))
    else:
        budget = int(a.budget * 1024) if a.budget else None
        if a.host and budget:
            # 点名要看的资产不参与折叠：--host 的语义就是「我只要这一个」
            print("[提示] 已指定 --host，--budget 不生效（点名的资产必须完整展开）",
                  file=sys.stderr)
            budget = None
        txt, folded = render_brief(lg, a.host, budget)
        sys.stdout.write(txt)
        if folded:
            total = sum(len(ids) for _h, ids in folded)
            print(f"[折叠] {len(folded)} 个资产 / {total} 条假设未展开"
                  f"（按「未终结 > 部分证实 > 未测 > 命中 > 已终结」取尾部）：", file=sys.stderr)
            for host, ids in folded:
                print(f"  - {host}：{'、'.join(ids) or '（无假设）'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
