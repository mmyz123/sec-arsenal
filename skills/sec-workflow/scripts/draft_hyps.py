#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""假设草稿生成器：按资产类型从种子包生成预判草稿表（第 ⑧ 条 · S21 的默认不漏版）。

**为什么需要它**：空白页写作假设，写多少全凭当时状态；S21「该有而没写」只能 WARN，
拦不住「根本没开始想」。本器把种子包（`references/hyp_seeds.json`）按**与 S21 同源的
scope 路由**（`ledgerlib.draft_routed_seeds`，级别门禁读 `tiers` 而非 `s21`——有意
不门禁的种子也要进草稿）摊成每资产一张草稿表——agent 从「**审阅删除**」开始而不是
空白页写作：

  · 不适用的行：优先把状态改成 `not_tested(不适用：…)`（**括号内点名该形态**——
    S21 通道②认这个为 honest 覆盖，不再报「该有而没写」）；确认整行多余才删；
  · 适用的行：补 URL 列与自己的推理，边测边把状态改成 `已证实（见 F-NNN）` /
    `已排除（判据…；req#N）`——**已排除须留可重放锚点**（`req#N`/严格指纹/curl 块），
    只写响应码（`已排除（405）`）算不出是哪次请求，S27 会拦。

「类型」列取**种子别名**（form 里出现的最长别名，取不到退 kinds[0]）——保证草稿
原样导入即自覆盖（S21 通道①：kind 组件与别名集全等命中），把「该有而没写」
从 WARN 变成默认不漏。别名是机器判定的键，`form` 的完整描述在「理由」列首段。

数据源优先级：`ledger.json`（结构化资产：type/type_label/tier）→ `资产待办清单.md`
（`import_ledger._parse_todo` 同解析）。两者皆无 → 退出码 2。

用法:
  python draft_hyps.py <sec_todo_dir>            # 写 <dir>/逻辑漏洞预判.md
  python draft_hyps.py <dir> --out <文件>         # 写到别处（不覆盖既有预判文件）
  python draft_hyps.py <dir> --force              # 允许覆盖既有 逻辑漏洞预判.md
  python draft_hyps.py <dir> --json               # 机器可读摘要（不写文件）

纪律：**永不静默覆盖** agent 手写的预判文件——已存在即拒绝（--force 显式放行）。
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ledgerlib as L                                              # noqa: E402
import import_ledger as IL                                         # noqa: E402

PRED_NAME = "逻辑漏洞预判.md"

PREAMBLE = [
    "> 本文件由 `draft_hyps.py` 从种子包生成——**草稿，不是结论**。用法是「审阅删除」",
    "> 而不是空白页写作：逐行判断适不适用本资产，不适用的优先把状态改成",
    "> `not_tested(不适用：<点名该形态>)`（S21 认此为 honest 覆盖），确认多余才删行；",
    "> 适用的补 URL 列与自己的推理，边测边把状态改成 `已证实（见 F-NNN）` /",
    "> `已排除（判据…；req#N）`（S27：已排除须留可重放锚点，只写响应码算不出是哪次请求）。",
    "> 「理由」列首段是种子给的信号/推理/测法（playbook 指针在段末），可改写为更贴本",
    "> 资产的表述——但**改掉了形态别名的行要注意 S21 会重新报「该有而没写」**。",
    "> 跨资产共享面（同网关/同 CNAME/同 SSO 域）的假设写进 CP8 簇级段，不写在单资产行。",
]


def _load_assets(d: Path):
    """项目目录 → 资产列表（`[{host, type, type_label, tier, note}]`）；无资产返回 None。"""
    lg = d / L.LEDGER_FILE
    if lg.exists():
        try:
            data = json.loads(lg.read_text(encoding="utf-8-sig"))
        except Exception as e:
            print(f"[!] {lg} 读取失败（{e}）——退回清单解析", file=sys.stderr)
        else:
            assets = [a for a in (data.get("assets") or []) if a.get("host")]
            if assets:
                return [{"host": a["host"], "type": a.get("type") or "web",
                         "type_label": a.get("type_label") or "",
                         "tier": a.get("tier") or "标准",
                         "note": a.get("note") or ""} for a in assets]
    _t, _p, _c, _s, assets, _tail = IL._parse_todo(d)
    return assets or None


def _seed_kind_label(seed):
    """种子的「类型」列取值：form 中出现的**最长别名**（取不到退 kinds[0]）。

    必须是别名本身（不是 form 描述句）——S21 通道① 按「kind 组件 ∈ 别名集」判覆盖，
    写描述句会自覆盖失败（12/38 个种子的 form 含括号注/复合措辞，不等于任何别名）。
    """
    kinds = [k for k in (seed.get("kinds") or []) if k]
    if not kinds:
        return ""
    form = seed.get("form") or ""
    inside = [k for k in kinds if k in form]
    return max(inside, key=len) if inside else kinds[0]


def _rationale(seed):
    """「理由」列：种子形态 + 信号 + 推理 + 测法 + playbook 指针（一段可改写的模板）。"""
    parts = [f"[{seed.get('id', '')}] {seed.get('form', '')}"]
    see = (seed.get("see") or "").strip()
    if see:
        parts.append(f"信号：{see}")
    guess = (seed.get("guess") or "").strip()
    if guess:
        parts.append(f"推理：{guess}")
    test = (seed.get("test") or "").strip()
    if test:
        parts.append(f"测法：{test}")
    pb = (seed.get("playbook") or "").strip()
    if pb:
        parts.append(f"playbook: {pb}")
    return "；".join(parts)


def _md_cell(s):
    """单元格转义：裸 `|` 会甩偏整行（import 的 `_fit_cols` 只在溢出时兜底）。"""
    return str(s or "").replace("|", "\\|")


def _head_label(a):
    """段头括号注：`<tier> · <type_label>`（跟随实战约定，见 src9/pika39 段头）。

    **内层括号注必须剥掉**——`_head_note` 的正则是「左起首个 `（` 到行尾 `）`」，
    嵌套括号（`本地授权靶场（pikachu · …）`）会让整段注提取为**空串**，渲染时段头
    丢失括号注 → S0 往返 FAIL。被剥的括号注只是备注（Apache 版本号之类别），
    完整原文在 `资产待办清单.md`/`ledger.json` 里，不丢信息。
    """
    label = L._PAREN_NOTE_RE.sub("", a.get("type_label") or "").strip()
    tier = (a.get("tier") or "").strip()
    return f"{tier} · {label}" if tier and label else (tier or label)


def build_draft(assets):
    """资产列表 → (草稿文本, 统计 dict)。"""
    cols = L.DEFAULT_HYP_COLS
    parts = ["# 逻辑漏洞预判（种子草稿 · 待审阅）", ""]
    parts += PREAMBLE
    parts.append("")
    stats = {"assets": 0, "rows": 0, "per_asset": {}, "channels": {"A": 0, "B": 0}}
    n = 0
    for a in assets:
        host = a["host"]
        seeds = L.draft_routed_seeds(a)
        stats["assets"] += 1
        stats["per_asset"][host] = len(seeds)
        note = _head_label(a)
        parts.append(f"## {host}（{note}）" if note else f"## {host}")
        parts.append("")
        parts.append("| " + " | ".join(cols) + " |")
        parts.append("| " + " | ".join(["---"] * len(cols)) + " |")
        if not seeds:
            parts.append(f"| — | 该资产类型未路由到任何种子 | — | "
                         f"type_label=`{a.get('type_label') or ''}`；请按通道 B 自行"
                         f"写至少 1 条业务语义推理假设 | — | — | — | — |")
            parts.append("")
            continue
        for s in seeds:
            n += 1
            ch = (s.get("channel") or "").strip() or "A"
            stats["channels"][ch] = stats["channels"].get(ch, 0) + 1
            row = [f"D-{n:02d}", _seed_kind_label(s), "", _rationale(s), ch,
                   "种子包", "未测", ""]
            parts.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
        parts.append("")
    stats["rows"] = n
    text = "\n".join(parts).rstrip() + "\n"
    return text, stats


def main():
    ap = argparse.ArgumentParser(description="按资产类型从种子包生成假设草稿表")
    ap.add_argument("dir", help="sec_todo 项目目录（含 ledger.json 或 资产待办清单.md）")
    ap.add_argument("--out", help=f"输出文件（默认 <dir>/{PRED_NAME}）")
    ap.add_argument("--force", action="store_true", help=f"允许覆盖既有 {PRED_NAME}")
    ap.add_argument("--json", action="store_true", help="只打印机器可读摘要，不写文件")
    args = ap.parse_args()

    d = Path(args.dir)
    if not d.is_dir():
        print(f"[!] 目录不存在：{d}", file=sys.stderr)
        return 2
    seeds = L.load_hyp_seeds()
    if not seeds:
        print(f"[!] 种子包缺失或损坏（{L.HYP_SEEDS_FILE}）——无法生成草稿", file=sys.stderr)
        return 2
    assets = _load_assets(d)
    if not assets:
        print(f"[!] {d} 下既无 {L.LEDGER_FILE} 也无 资产待办清单.md（或资产为空）"
              f"——先跑 recon/init_ledger 再生成草稿", file=sys.stderr)
        return 2

    text, stats = build_draft(assets)
    if args.json:
        print(json.dumps(stats, ensure_ascii=False, indent=1))
        return 0

    out = Path(args.out) if args.out else d / PRED_NAME
    if out.exists() and not args.force:
        print(f"[!] {out} 已存在——草稿器永不静默覆盖手写预判文件。"
              f"确认要重来请加 --force，或 --out 写到别处", file=sys.stderr)
        return 2
    out.write_text(text, encoding="utf-8")
    per = "、".join(f"{h}={n}" for h, n in stats["per_asset"].items())
    print(f"[+] 已生成 {out}（{stats['assets']} 资产 / {stats['rows']} 行草稿，"
          f"通道 A {stats['channels'].get('A', 0)} / B {stats['channels'].get('B', 0)}）")
    print(f"    逐资产：{per}")
    print("    下一步：逐行审阅（不适用改 not_tested(不适用：<形态>) 或删除；"
          "适用则补 URL 与自己的推理）→ import_ledger → verify_ledger")
    return 0


if __name__ == "__main__":
    sys.exit(main())
