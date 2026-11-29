#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CP5 表外条目回流汇总器：把散在各台账的「模板外假设」汇总成路线图新形态候选。

**为什么需要**：CP5（模板外发散）条目现在只落在各自的 `coverage.md` 里，靠人工读、
人工合并进路线图。工具链里**没有回流机制**——于是「路线图自我演进」只有一条数据源
（`hyp_hitrate.py --merge-stats` 的命中率），而**最该驱动路线图更新的那个信号
（表外假设被证实了）反而没有消费方**。加了表外条目却不回流，等于把「本路线的空白」
记在每个人的私人笔记里。

**判据（可证伪）**：一条表外条目若
  ① 状态 = 已证实 / 部分证实（`classify_hyp_outcome` 判定），**且**
  ② 已被**可重放证据承接**——已落成 finding（`status` 含 `F-NNN` 正向引用或
  `finding_id` 直连，且该 finding 真实存在，见 `ledgerlib.evidence_backed_refs`），
它就是「路线图 / playbook 没覆盖、但真实命中」的**新形态候选**——应当升级成路线图表行。

**为什么判据是「已落 finding」而不是「≥N 份台账复现」**（旧判据已废）：
旧门槛用**出现频次**代理**价值**，两头都错——
  · 真价值形态常只命中一次（实战里高价值发现多是一次命中：前端密钥盗用/
    源码级堆栈泄露/环境矩阵泄露），频次门槛把它们永远压在「待复现」档，
    路线图**永远长不出这一行**——这是「回流闭环对单点高价值发现不通」的根因；
  · 而**我方测试手段的坑**（跨主机 404 同哈希、空参数 vs 缺参数语义差）根本
    不该进路线图——它是方法论问题、不是目标侧形态，却与真形态同档混在一起。
finding 是**已验证结论的落地实体**（带指纹可重放、带严重度、带端点）；
「已落 finding」＝ 这条形态在目标侧真的产出了可报告的问题。方法论坑不会落
finding（它不是目标侧缺陷），两者由此天然分开。
**复现数不再是门槛**，只作**置信度加分**：跨多份台账复现 → 置信更高（排序靠前）。

用法:
  python harvest_cp5.py <sec_todo 根目录>                # 递归扫含 ledger.json 的目录
  python harvest_cp5.py <dir1> <dir2> ...                # 也可给多个具体台账目录
  python harvest_cp5.py <root> --json                    # 机器可读
  python harvest_cp5.py <root> --write [输出路径]         # 落盘候选清单（默认 references/roadmap_candidates.md）
  python harvest_cp5.py <root> --show-hosts              # 调试：保留真实主机名（默认脱敏）

**客户资产名脱敏**：label/detail/host 中的客户主机名一律替换为 `{target}`（根域清单见
`references/redaction_policy.json`，校验侧由 `verify_consistency` C22 兜底）。候选清单会
落进 skill 目录、随 skill 被每次加载，客户资产名不得跟着沉淀——这是「写入端脱敏」，
不是事后审计。

判据纪律：本器只**汇总候选**，不改路线图、不定级——合并动作由人工按
`references/field_findings.md` 的合并纪律走（只加假设种子 / 触发特征，不动别家 skill 内部结构）。
"""
import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ledgerlib as L                                              # noqa: E402
import redaction as RD                                             # noqa: E402

ROOT = HERE.parent
DEFAULT_OUT = ROOT / "references" / "roadmap_candidates.md"

# 视为「路线图未覆盖」的来源标记（CP5 的 `source` 列 / 假设的 `channel` 列）
OUTSIDE_MARKS = ("表外", "playbook 未覆盖", "playbook未覆盖", "未覆盖")
# 归一化时丢弃的字符：空白 + 中英标点 + 各类括号/引号
_NORM_DROP = re.compile(r"[\s、，,。.：:；;！!？?（）()\[\]【】{}<>\"'“”‘’/\\|·~\-—–_+*=]+")

# 客户资产名脱敏（判定与校验侧 C22 共用 `scripts/redaction.py`——**同一实现，不设两份**）。
# **在写入端脱敏而不是事后审计**：本器是候选清单的唯一写入口，源头换掉之后不存在
# 「先泄漏、再清理」的窗口。host 段整体换 `{target}`，path/query 原样保留——形态信息
# （路由结构、参数名）是候选清单的价值所在，客户主机名不是。
_UNKNOWN = set()          # 本轮遇到的「策略表里没登记」的域名，main() 末尾回报


def is_client_host(host):
    """host 是否为客户根域下的**严格子域**——与校验侧 C22 同一口径（单一规则，不设两个）。

    ① **必须按点号边界**：`notcorp.example.com` 的尾缀也是 `corp.example.com`，子串判定会把它当
       客户资产（同一坑在 E16 授权域判定上已踩过）；
    ② **根域单独出现不替换**：`corp.example.com` / `<sub>.corp.example.com` 这类形态常是「尾缀不算
       授权范围」的教学反例或模板占位，替换掉就把例子改成了乱码。
    """
    return RD.is_client_host(host)


def redact_hosts(s):
    """客户主机名 → `{target}`；公开站点 / `example.*` / 占位符形态原样保留。

    顺带收集**未登记域名**：策略表只存根域，新客户首轮若没登记，它的子域会被原样
    写进候选清单；而 C22 那一档只给 WARN（公网合法引用不可能穷举，FAIL 会成永久噪声）。
    所以「漏登记」必须**在写入这一刻**被说出来，而不是等下游审计。
    """
    return RD.redact_hosts(s, on_unknown=_UNKNOWN.add)



def norm_key(s):
    """条目归一键：去标点空白、小写。

    **只做归一不做事后相似度**——跨台账同一形态的措辞常有差异，但"猜相似"会让
    统计失去可证伪性（本项目已多次踩「子串/相似当等价」）。措辞不同即视为不同条目，
    由人工在下游合并。**这里宁可少合并，不可假合并。**
    """
    return _NORM_DROP.sub("", (s or "").lower())


def find_ledgers(paths):
    """把入参（根目录 / 台账目录 / ledger.json 文件）统一解析成 ledger.json 路径列表。"""
    out = []
    for raw in paths:
        p = Path(raw)
        if p.is_file() and p.name == L.LEDGER_FILE:
            out.append(p)
        elif p.is_dir():
            if (p / L.LEDGER_FILE).is_file():
                out.append(p / L.LEDGER_FILE)
            else:
                out.extend(sorted(p.rglob(L.LEDGER_FILE)))
    seen, uniq = set(), []
    for p in out:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            uniq.append(p)
    return uniq


def collect(ledgers, redact=True):
    """抽全部表外条目（CP5 段 + 假设通道），返回 [{label, kind, detail, outcome, ledger, ...}]。

    每条附 `findings`（**已落 finding 的承接 id 集**，判据见
    `ledgerlib.evidence_backed_refs`）——这是新版升级门槛的依据：已落 finding
    ＝ 该形态在目标侧真的产出了可报告的问题（方法论坑不会落 finding）。

    `redact=True`（默认）时 label/detail/host 一律走 `redact_hosts`——候选清单会落进
    skill 目录，客户主机名不得随它一起沉淀。
    """
    R = redact_hosts if redact else (lambda s: s)
    rows = []
    for lp in ledgers:
        lg = L.load_ledger(lp.parent)
        if not lg:
            continue
        name = lp.parent.name
        for a in lg.get("assets") or []:
            host = R(a.get("host") or "?")
            for e in a.get("cp5") or []:
                if any(m in str(e.get("source") or "") for m in OUTSIDE_MARKS):
                    rows.append({
                        "label": R(str(e.get("obj") or "").strip()),
                        "kind": "CP5 表外对象/流",
                        "detail": R(str(e.get("hypothesis") or "").strip()),
                        "outcome": L.classify_hyp_outcome(e.get("status")),
                        "status_raw": str(e.get("status") or "").strip(),
                        "ledger": name, "host": host,
                        "findings": sorted(L.evidence_backed_refs(e, lg)),
                    })
            for h in L.asset_hypotheses(lg, a):
                ch = f"{h.get('channel') or ''} {h.get('channel_raw') or ''}"
                if any(m in ch for m in OUTSIDE_MARKS):
                    rows.append({
                        "label": R(f"{h.get('kind') or ''} @ {h.get('url') or ''}".strip()),
                        "kind": "表外假设",
                        "detail": R(str(h.get("rationale") or "").strip()),
                        "outcome": L.hyp_outcome(h),
                        "status_raw": str(h.get("status") or "").strip(),
                        "ledger": name, "host": host,
                        # 假设侧承接走**双向**：正向 status 内 F-NNN ＋ 反向
                        # finding「关联假设」列指向本假设 id（真实台账多走反向）。
                        "findings": sorted(L.evidence_backed_refs(h, lg, h.get("id"))),
                    })
    return rows


def aggregate(rows):
    """按归一键聚合 → 分两档（候选 / 待复现），未终结另计。

    **候选（可升级路线图）**：已证实/部分证实 **且已落 finding**（证据承接）。
    **待复现（观察档）**：已证实/部分证实 但**无 finding 承接**——多为我方测试
    手段的坑或尚未落地结论的形态，**不进路线图**（进了就是拿方法论污染形态表）。
    **未终结**：未测/开放/已排除。

    复现台账数**不再是门槛**，只作置信度加分（跨多份台账复现 → 置信更高）。
    """
    agg = {}
    for r in rows:
        k = norm_key(r["label"])
        if not k:
            continue
        slot = agg.setdefault(k, {"label": r["label"], "kinds": set(), "detail": "",
                                  "outcomes": [], "ledgers": set(), "hosts": set(),
                                  "findings": set()})
        slot["kinds"].add(r["kind"])
        slot["outcomes"].append(r["outcome"])
        slot["ledgers"].add(r["ledger"])
        slot["hosts"].add(r["host"])
        slot["findings"].update(r.get("findings") or [])
        if r["detail"] and not slot["detail"]:
            slot["detail"] = r["detail"]
    hit = {"confirmed", "partial"}
    candidates, singles, pending = [], [], []
    for slot in agg.values():
        n_hit = sum(1 for o in slot["outcomes"] if o in hit)
        n_term = sum(1 for o in slot["outcomes"] if o in hit or o == "refuted")
        item = {
            "label": slot["label"], "kinds": sorted(slot["kinds"]), "detail": slot["detail"],
            "occurrences": len(slot["ledgers"]), "ledgers": sorted(slot["ledgers"]),
            "hosts": sorted(slot["hosts"]), "confirmed": n_hit, "terminated": n_term,
            "findings": sorted(slot["findings"]),
        }
        if n_hit and slot["findings"]:
            # 已落 finding = 目标侧真产出 → 可升级；复现多则置信更高（排序靠前）
            candidates.append(item)
        elif n_hit:
            singles.append(item)
        else:
            pending.append(item)
    # 候选排序：置信度（复现台账数）→ 命中数 → 标签；观察档同理
    key = lambda x: (-x["occurrences"], -x["confirmed"], x["label"])   # noqa: E731
    return sorted(candidates, key=key), sorted(singles, key=key), sorted(pending, key=key)


def render(rows, cands, singles, pending, n_ledgers):
    lines = [
        "# 路线图新形态候选（CP5 表外条目回流）",
        "",
        "> **本文件由 `scripts/harvest_cp5.py` 生成**（勿手改正文——下次运行会覆盖）。",
        "> 来源：各台账 `coverage.md` 的 CP5「模板外对象/流」段 + 预判清单中通道为「表外」的假设。",
        "> 判据：**状态 = 已证实/部分证实 且 已落 finding**（`status` 含 `F-NNN` 正向引用或",
        "> `finding_id` 直连，且该 finding 真实存在）→ 新形态候选，应升级为路线图表行",
        "> （`logic_vuln.md §0` / `mobile_logic_vuln.md §0` / `non-web-targets-methodology §3.5`）",
        "> 或对应 playbook 的假设种子段；合并动作走 `references/field_findings.md` 的合并纪律",
        "> （只加假设种子 / 触发特征，不动别家 skill 内部结构）。",
        "> **「已落 finding」而非「多台账复现」作门槛**：finding 是已验证结论的落地实体，",
        "> 「已落 finding」＝ 该形态在目标侧真的产出了可报告的问题；我方测试手段的坑不会落",
        "> finding，故不污染形态表。复现台账数作**置信度**（多台账复现 → 排序靠前）。",
        "> **归并是精确匹配**（去标点空白后全等）——措辞不同的同一形态会各算一次，「待复现」列表也须人工过目。",
        "",
        f"扫描台账 **{n_ledgers}** 份 · 表外条目 **{len(rows)}** 条 · "
        f"归一后 **{len(cands) + len(singles) + len(pending)}** 个键。",
        "",
        "## 一、候选：已证实且已落 finding（可升级路线图）",
        "",
    ]
    if cands:
        lines += ["| 形态 | 承接 finding | 复现台账 | 说明 |", "|---|---|---|---|"]
        for it in cands:
            lines.append(f"| {it['label']} | {'、'.join(it['findings'])} | "
                         f"{it['occurrences']}（{'、'.join(it['ledgers'])}） | {it['detail'][:60]} |")
    else:
        lines.append("_（无：没有「已证实 + 已落 finding」的表外条目）_")
    lines += ["", "## 二、待复现：已证实但无 finding 承接（多为方法论坑，不进路线图）", ""]
    if singles:
        lines += ["| 形态 | 台账 | 说明 |", "|---|---|---|"]
        for it in singles:
            lines.append(f"| {it['label']} | {'、'.join(it['ledgers'])} | {it['detail'][:60]} |")
    else:
        lines.append("_（无）_")
    lines += ["", "## 三、未终结（未测 / 开放 / 已排除）", ""]
    if pending:
        lines += ["| 形态 | 出现 | 说明 |", "|---|---|---|"]
        for it in pending[:60]:
            lines.append(f"| {it['label']} | {it['occurrences']} | {it['detail'][:50]} |")
        if len(pending) > 60:
            lines.append(f"| _…另 {len(pending) - 60} 条_ | | |")
    else:
        lines.append("_（无）_")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+", help="sec_todo 根目录 / 台账目录 / ledger.json")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--write", nargs="?", const=str(DEFAULT_OUT), default=None,
                    help=f"落盘候选清单（默认 {DEFAULT_OUT}）")
    ap.add_argument("--show-hosts", action="store_true",
                    help="保留真实主机名（默认脱敏为 {target}——落盘的候选清单会进 skill 目录）")
    a = ap.parse_args()

    ledgers = find_ledgers(a.paths)
    if not ledgers:
        print("[FATAL] 未找到任何 ledger.json（本器读结构化真相源；旧 Markdown 台账先跑 "
              "import_ledger.py）", file=sys.stderr)
        return 2
    rows = collect(ledgers, redact=not a.show_hosts)
    cands, singles, pending = aggregate(rows)

    if a.json:
        print(json.dumps({"ledgers": [str(p) for p in ledgers], "rows": len(rows),
                          "candidates": cands, "singles": singles, "pending": pending},
                         ensure_ascii=False, indent=2))
    else:
        print(f"扫描 {len(ledgers)} 份台账（{', '.join(p.parent.name for p in ledgers)}）")
        print(f"表外条目 {len(rows)} 条 → 归一后 {len(cands) + len(singles) + len(pending)} 个键")
        print(f"\n一、候选（已证实 且已落 finding）：{len(cands)} 条")
        for it in cands:
            print(f"  ★ {it['label']}  [承接 {'、'.join(it['findings'])}"
                  f" · {it['occurrences']} 台账：{'、'.join(it['ledgers'])}]")
            if it["detail"]:
                print(f"      {it['detail'][:80]}")
        print(f"\n二、待复现（已证实 但无 finding 承接，多为方法论坑）：{len(singles)} 条")
        for it in singles:
            print(f"  · {it['label']}  [{it['ledgers'][0]}]")
        print(f"\n三、未终结（未测/开放/已排除）：{len(pending)} 条"
              + ("（列表见 --json 或 --write）" if pending else ""))
        if not cands and not singles:
            print("\n提示：无任何「已证实」的表外条目——要么本轮真没发现路线图外形态，"
                  "要么 CP5 条目写了但状态列没回填结论（S12/E7 会报）。")

    if not a.show_hosts and _UNKNOWN:
        # 落到 stderr：`--json` 的 stdout 必须保持机读干净
        print(f"\n[脱敏自检] 本轮遇到 {len(_UNKNOWN)} 个 `client_root_domains` 未登记的域名："
              f"{'、'.join(sorted(_UNKNOWN)[:8])}{'…' if len(_UNKNOWN) > 8 else ''}\n"
              f"  它们会被**原样**写进候选清单（校验侧 C22 对未登记域名只给 WARN——"
              f"公网合法引用不可能穷举，FAIL 会成永久噪声）。若其中含客户资产，"
              f"先补 `references/redaction_policy.json` 再 `--write`。", file=sys.stderr)

    if a.write:
        p = Path(a.write)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render(rows, cands, singles, pending, len(ledgers)), encoding="utf-8")
        print(f"\n候选清单已落盘 → {p}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
