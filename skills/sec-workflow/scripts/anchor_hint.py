#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""类台账锚点回填提示器（S28/E25「已测无证据锚点」的降噪工具 · **只提示不判**）。

**为什么需要它**：S28（`class_tested_unanchored`）会报「类台账 `tested` 条目标了已测但
无可重放锚点」。真实台账里这类 WARN 是最大一宗（5 份台账共 34 条），而**绝大多数不是
没测过**——是测的时候取了 `req#`（写在矩阵格或假设状态里），只是没抄到类台账那一行。
于是判据没错、读数也对，但人面对 34 条「请补锚点」无从下手：不知道该抄哪个编号。

本器把这步变成点击式：对每条缺锚点的类台账条目，列出**本台账里现成的**候选锚点
（来自同资产假设的状态文、以及 findings 的指纹），人工核对后照抄进 `result` 段。

**边界（重要）**：
  · 只读台账，**不写入、不改判据强度**。S28 的结论不因本器运行而变化。
  · **不做跨类继承**：绝不用 A 类的 `req#` 给 B 类背书。类名只做**表面归一后的等值**
    匹配（`sql-injection` == `SQL Injection` 归一后相等），不做关键词族归类——`sqli`
    撞 `sqli-blind`、`xss` 撞 `xss-blind` 在本项目已造成过误判。
  · 等值匹配不到候选时，退化为「同资产其余带锚点的行」作为**线索**（明确标注「未按类
    匹配，仅供人工挑选」），不假装精确。
  · 候选里出现 `req#N` 只说明「该编号在本台账出现过」，**能否支撑这一类结论仍须人判**
    （例如某编号可能是首页请求——这正是 S27 第三支要治的病）。

用法:
  python anchor_hint.py <sec_todo_dir>              # 全部资产
  python anchor_hint.py <dir> --host <host>          # 只看某资产（可重复）
  python anchor_hint.py <dir> --json                 # 机器可读
  python anchor_hint.py <dir> --limit 5              # 每类最多列几个候选锚点
"""
import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ledgerlib as L                                              # noqa: E402

# 锚点抽取：与 `hyp_has_action_anchor` 的「可重放」概念同源（同一概念不另立词表），
# 但这里要**取出具体 token**供人照抄，故用正则抓而不是布尔判定。
REQ_RE = re.compile(r"req#\d+")
FP_RE = re.compile(r"(?:reqhash|sha256)\s*[:：]\s*[0-9a-f]{6,}", re.I)


def _norm(s):
    """类名表面归一（与 `ledgerlib._norm_class_token` 同一口径）。"""
    return L._norm_class_token(s)


def anchors_in(text):
    """文本里的可重放锚点 token（`req#N` 在前，指纹在后，去重保序）。"""
    t = str(text or "")
    out = []
    for m in REQ_RE.findall(t):
        if m not in out:
            out.append(m)
    for m in FP_RE.findall(t):
        if m not in out:
            out.append(m)
    return out


def _hyp_anchors(hyps):
    """假设侧候选：[(类名原文, 假设编号, 锚点列表, 状态原文)]，只收带锚点的。"""
    out = []
    for h in hyps or []:
        a = anchors_in(h.get("status"))
        if not a:
            continue
        cls = str(h.get("class") or "").strip()
        out.append({
            "cls": cls,
            "kind": str(h.get("kind") or "").strip(),
            "id": str(h.get("id") or "").strip() or "?",
            "anchors": a,
            "status": str(h.get("status") or "").strip(),
        })
    return out


def _finding_anchors(fnds, host):
    """finding 侧候选：同主机的 finding 指纹（`关联假设` 与 `类型` 一并带回供人核对）。"""
    out = []
    for f in fnds or []:
        if host and str(f.get("host") or "").strip() != host:
            continue
        a = anchors_in(f.get("fingerprint"))
        if not a:
            continue
        out.append({
            "id": str(f.get("id") or "").strip() or "?",
            "kind": str(f.get("kind") or "").strip(),
            "anchors": a,
        })
    return out


def hint_asset(asset, fnds, limit=5, fidx=None):
    """单资产：缺锚点的条目 → 候选锚点。

    覆盖两类（同一病根：结论写了、证据没抄）：
      · 类台账 `tested` 行（S28/E25）→ 按「类」等值匹配候选；
      · CP5「模板外对象/流」结论为命中态但无可追溯落点（S26/E24）→ CP5 条目
        没有「类」概念，只能给同资产的 loose 线索供人工挑选。

    返回 `[{kind, cls, playbook, result, candidates:[{src, id, anchors, why}], loose:[...]}]`。
    `fidx`（`L.findings_index(ledger)`）为 None 时跳过 CP5 段——老调用方（只关心
    类台账）行为不变。
    """
    host = str(asset.get("host") or "").strip()
    ents = L.class_entries(asset.get("class_ledger"))
    hyps = asset.get("hypotheses") or []
    h_anch = _hyp_anchors(hyps)
    f_anch = _finding_anchors(fnds, host)
    loose_pool = []
    for x in h_anch:
        loose_pool.append({"src": "假设", "id": x["id"], "anchors": x["anchors"],
                           "why": x["cls"] or x["kind"] or ""})
    for x in f_anch:
        loose_pool.append({"src": "finding", "id": x["id"], "anchors": x["anchors"],
                           "why": x["kind"]})

    out = []
    idx = L.class_name_index(ents)          # 类标识集（高频共享 token 已被排除）
    for kind, parts, _arrow in ents:
        if kind != "tested":
            continue
        segs = [str(p) for p in (parts or []) if str(p).strip()]
        if not segs:
            continue
        rec = L.parse_class_entry("tested:" + "|".join(segs))
        if rec is None:
            continue
        if L.hyp_has_action_anchor(rec.get("result") or ""):
            continue
        cls = str(rec.get("cls") or segs[0] or "?").strip()
        pb = str(rec.get("playbook") or "").strip()
        # 只有当 cls / playbook 是「唯一的类标识」时才拿它当键——否则 `logic_vuln` 这类
        # 共享标识会把本资产所有同类条目的候选互相灌进来（同一误配来源见 class_name_index）。
        keys = set()
        if _norm(cls) in idx:
            keys.add(_norm(cls))
        if pb and _norm(pb) in idx:
            keys.add(_norm(pb))
        cands = []
        for x in h_anch:
            if keys and ({_norm(x["cls"]), _norm(x["kind"])} & keys):
                cands.append({"src": "假设", "id": x["id"], "anchors": x["anchors"],
                              "why": f"{x['cls'] or x['kind']}｜{x['status'][:40]}"})
        for x in f_anch:
            if keys and _norm(x["kind"]) in keys:
                cands.append({"src": "finding", "id": x["id"], "anchors": x["anchors"],
                              "why": x["kind"]})
        seen = set()
        uniq = []
        for c in cands:
            k = (c["src"], c["id"])
            if k not in seen:
                seen.add(k)
                uniq.append(c)
        out.append({
            "kind": "class",
            "cls": cls, "playbook": pb,
            "result": str(rec.get("result") or ""),
            "candidates": uniq[:limit],
            "loose": [] if uniq else loose_pool[:limit],
        })

    # ---- CP5「模板外对象/流」（S26/E24 同源判据，禁另写一遍）----
    # 命中筛选与可追溯判定**复用 ledgerlib 的同一对原语**：此处只做「把缺落点的挑出来
    # + 找可抄的锚点」，判据口径不在这里定义（否则与 S26 必然漂移）。
    if fidx is not None:
        for e, oc in L.cp5_hit_entries(asset.get("cp5") or []):
            anchors, _bound = L.cp5_trace_anchors(e, fidx)
            if anchors:
                continue
            obj = str(e.get("obj") or "?").strip()
            # **只做等值匹配，不做子串/族归类**：`sql-injection` ⊃ `sql-injection-blind`
            # 这类子串误配在本项目已踩过多次，宁可从 loose 里人工挑。
            k = _norm(obj)
            cands = []
            if k:
                for x in h_anch:
                    if k in {_norm(x["cls"]), _norm(x["kind"])}:
                        cands.append({"src": "假设", "id": x["id"], "anchors": x["anchors"],
                                      "why": f"{x['cls'] or x['kind']}｜{x['status'][:40]}"})
                for x in f_anch:
                    if _norm(x["kind"]) == k:
                        cands.append({"src": "finding", "id": x["id"],
                                      "anchors": x["anchors"], "why": x["kind"]})
            seen, uniq = set(), []
            for c in cands:
                kk = (c["src"], c["id"])
                if kk not in seen:
                    seen.add(kk)
                    uniq.append(c)
            out.append({
                "kind": "cp5",
                "cls": obj, "playbook": "",
                "result": oc,
                "candidates": uniq[:limit],
                "loose": [] if uniq else loose_pool[:limit],
            })
    return out


def collect(d, hosts=None, limit=5):
    lg = L.load_ledger(d)
    if lg is None:
        return None
    fnds = lg.get("findings") or []
    # CP5 段的可追溯判定要吃 finding 索引——与 S26/E24 同一个构造函数，不另建一份
    fidx = L.findings_index(lg)
    res = []
    for a in lg.get("assets") or []:
        host = str(a.get("host") or "").strip()
        if hosts and host not in hosts:
            continue
        rows = hint_asset(a, fnds, limit=limit, fidx=fidx)
        if rows:
            res.append({"host": host, "status": str(a.get("status") or "").strip(),
                        "rows": rows})
    return res


def render(res):
    """人读输出：逐资产 → 逐条缺锚点 → 候选锚点 + 可照抄的写法。"""
    lines = []
    n_class = sum(1 for b in res for r in b["rows"] if r.get("kind") != "cp5")
    n_cp5 = sum(1 for b in res for r in b["rows"] if r.get("kind") == "cp5")
    total = n_class + n_cp5
    # 两类分别报数：只报合计会让读者以为「类台账已经干净了」（或反之）
    lines.append(f"缺可追溯锚点 {total} 条（跨 {len(res)} 个资产）"
                 f"——类台账 tested {n_class} 条（S28/E25）"
                 f" / CP5 表外条目「已证实」{n_cp5} 条（S26/E24）")
    lines.append("")
    for blk in res:
        lines.append(f"=== {blk['host']}  {blk['status']}  "
                     f"（{len(blk['rows'])} 条缺锚点）===")
        for i, r in enumerate(blk["rows"], 1):
            pb = f" | playbook={r['playbook']}" if r["playbook"] else ""
            tag = "〔表外〕" if r.get("kind") == "cp5" else "〔类台账〕"
            lines.append(f"  {i}) {tag}{r['cls']}{pb}")
            if r["candidates"]:
                for c in r["candidates"]:
                    lines.append(f"     候选 ← {c['src']} {c['id']}："
                                 f"{'、'.join(c['anchors'])}   （{c['why']}）")
                first = r["candidates"][0]["anchors"][0]
                if r.get("kind") == "cp5":
                    lines.append(f"     可在「状态」列补：「{r['result']}（{first}）」——"
                                 f"表外条目没有 `tested:` 形态，锚点写在状态列（推理链只是理由）")
                else:
                    segs = [r["cls"]] + ([r["playbook"]] if r["playbook"] else [])
                    lines.append(f"     还可写成：tested: {' | '.join(segs)} | "
                                 f"{(r['result'] or '已测')[:20]}（{first}）")
            elif r["loose"]:
                lines.append("     无同名候选，以下是同资产其他带锚点的行（**未按类匹配**，仅供挑选）：")
                for c in r["loose"]:
                    lines.append(f"       {c['src']} {c['id']}（{c['why']}）："
                                 f"{'、'.join(c['anchors'])}")
            else:
                lines.append("     本台账内无任何候选锚点 —— 该条若是「声称测过但没取过证据」，"
                             "须回浏览器重放取 `req#`（或把结论改记 not_tested+原因）")
        lines.append("")
    lines.append("提醒：候选只表示「该编号在本台账出现过」，能否支撑这一类结论仍须人工核对"
                 "（某编号可能是首页请求——S27 第三支「假设→类」治的正是这个）。")
    lines.append("本器只读，不改台账；S28/S26 的判定不因运行本器而变化。")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="类台账缺锚点条目的候选锚点提示（只读）")
    ap.add_argument("sec_todo", help="sec_todo 下的台账目录（含 ledger.json）")
    ap.add_argument("--host", action="append", default=None, help="只看指定资产（可重复）")
    ap.add_argument("--limit", type=int, default=5, help="每类最多列几个候选（默认 5）")
    ap.add_argument("--json", action="store_true", help="机器可读输出")
    args = ap.parse_args()

    d = Path(args.sec_todo)
    if not d.is_dir():
        print(f"[FAIL] 不是目录：{d}")
        return 2
    res = collect(d, hosts=set(args.host) if args.host else None, limit=args.limit)
    if res is None:
        print(f"[FAIL] {d} 下没有 {L.LEDGER_FILE} —— 先跑 import_ledger 生成结构化台账")
        return 2
    if args.json:
        print(json.dumps({"assets": res}, ensure_ascii=False, indent=2))
    else:
        print(render(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
