#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Markdown 台账 → 结构化 ledger.json（台账反转 ② 的迁移引导器）

用途：把**现有手写** `资产待办清单.md` + `coverage.md`（+ `逻辑漏洞预判.md` /
`findings.md`）一次性转成结构化 `ledger.json`，作为反转的起点。转换后四份制品改由
`ledgerlib.render_*()` 生成，该导入器即完成使命（保留在校是为了迁移别的历史台账）。

本文件是**唯一**允许用正则从散文里猜语义的地方——因为它的任务就是把旧格式读进来；
转换完成后，所有下游消费方都走结构化字段（塌缩目标）。

保真原则（迁移期验收：渲染件与原件**内容零差异**）：
  · **原文保真层**：正文散文（前言、子段表外说明、尾注、footer）原样存字段、渲染回放；
  · **不确定字段先形态守卫再取义**：类台账段位（2 段 vs 3 段）、矩阵裸 `|` 合回位置、
    清单列集合（5 列 vs 6 列）都不许猜——按「哪种解释让其他字段都成立」选；
  · **不另存两份**：派生视图（门禁要的 `cls`/`playbook`/`reason`、散文式预判的结构化假设）
    一律从原文现场派生，两处原文必然漂移。

用法：python import_ledger.py <sec_todo 目录>
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_ledger as V                                   # noqa: E402
import ledgerlib as L                                       # noqa: E402

# 子段标题 → 段键（顺序敏感：`类台账` 须先于 `台账` 命中）
SECTION_KEYS = (("序列", "seq"), ("状态机", "seq"), ("模板外", "cp5"), ("未测原因", "unt"),
                ("类台账", "cls"), ("类台帐", "cls"), ("台账", "cls"),
                ("系统性", "sys"), ("横向类", "sys"),
                ("最强模式", L.STRONG_SECTION_KEY))
HYP_FILE_RE = re.compile(r"^\s*(?:-|\*)?\s*假设\s*([A-Za-z]\d+)\s*[:：]\s*(.+)$")
HYP_CHAN_RE = re.compile(r"^\s*(?:-|\*)?\s*通\s*道\s*([A-Ba-b])\s*[:：]\s*(.+)$")
HOST_RE = re.compile(r"(?:\*\.)?[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")


def _split_raw(line):
    """markdown 表格行 → 单元格**原文**（保留 `**` 强调符）——切分只负责「按 `|` 断列」。

    `verify_ledger.split_md_row` 会剥 `**`（供状态词匹配用），但对**保真渲染**是信息
    损失（原文 `**已证实为枚举 oracle**` 渲染后丢加粗）。非表格行/分隔行返回 None。

    **转义竖线 `\\|` 是格内字面量、不是列分隔符**：先占位再切列、切完还原（与 legacy
    `split_md_row` 同口径）。渲染器 `_md_row` 会把格内裸 `|` 写成 `\\|`，故此处必须能读回
    ——实测 src8 原文自己就写了 `SAFE\\|curl …`，不认转义会把这格切成两列。
    """
    t = (line or "").strip()
    if not t.startswith("|"):
        return None
    body = t[1:][:-1] if t.endswith("|") else t[1:]
    guarded = body.replace("\\|", "\x01")                # 格内转义竖线先占位
    if all(set(c) <= set("-: ") for c in guarded.split("|")):
        return None                                      # 分隔行
    # **不 strip**：保留原文空格，供 `_fit_cols` / `_fit_matrix_row` 原样回接
    return [c.replace("\x01", "|") for c in guarded.split("|")]


def _fit_cols(cells, n):
    """把数据行规整到 n 列：溢出部分用 `|` 合回最后一列。

    原文单元格内的**裸 `|`**（未转义，如 `Portal | Powered by BOMGAR`）会被切成多列，
    导致内容截断（实测清单 crdt 行的「判定依据」只渲染出一半）。合回**末列**是因为
    溢出的裸 `|` 几乎总是出现在最长的「备注/依据」列。
    """
    if len(cells) <= n:
        return list(cells) + [""] * (n - len(cells))
    return list(cells[:n - 1]) + ["|".join(cells[n - 1:])]


def _fit_matrix_row(cells, roles):
    """把矩阵数据行规整到 `1 + len(roles) + 1` 列（对象 + 角色… + 证据）。

    裸 `|` 溢出时的合回位置**不固定**，故**遍历所有可能位置**、取「让角色列全部解析为
    规范状态词」的那个（形态守卫）。实测两处必须都覆盖：
      · src7 `匿名` 格写 `SAFE|curl …`（状态与证据挤在一格）→ 须合回**第 1 段**；
      · 对象名含裸 `|`（`标题「Portal | Powered by BOMGAR」的 XSS`）→ 须合回**第 0 段**。
    原实现只试「合末列 / 合首列」两种，src7 全部行整体错位一列（`curl …` 被读成 `低权`
    状态），渲染回 Markdown 后**肉眼与原文一样**（错位在列里不在字面），无门禁能发现。
    """
    n = len(roles) + 2
    if len(cells) <= n:
        return list(cells) + [""] * (n - len(cells))
    excess = len(cells) - n
    best, best_bad = None, None
    for p in range(len(cells) - excess):
        cand = (list(cells[:p]) + ["|".join(cells[p:p + excess + 1])]
                + list(cells[p + excess + 1:]))
        bad = sum(0 if L.is_canonical_state(L.parse_cell(cand[1 + i])["state"]) else 1
                  for i in range(len(roles)))
        if bad == 0:
            return cand
        if best_bad is None or bad < best_bad:               # 兜底：错得最少的那个
            best, best_bad = cand, bad
    return best or _fit_cols(cells, n)


def _table_after(lines, stop_pred, ragged_out=None):
    """取 lines 中第一张 markdown 表（表头 + 数据行，分隔行跳过），遇到 stop_pred 行即停。

    `ragged_out`：可选 list 出参——数据行格数 ≠ 表头列数的行在此上报
    `(数据行序号, 实际格数, 表头列数)`。合列本身是 `_fit_cols` 的兜底职责，但
    **溢出被静默合进末列 = 结论列自该列起整体错位**（ysrc 实测：`判定` 表头漏了
    「类」列，行 7 格 / 表头 6 列 → `判定` 列读到类名、`依据` 列读到
    「已排除 | 证据」，无任何报错）。调用方决定报不报、怎么报。
    """
    rows, started = [], False
    for ln in lines:
        s = ln.strip()
        if stop_pred(s):
            break
        if s.startswith("|"):
            cells = _split_raw(s)
            if cells is None:                            # 分隔行
                continue
            rows.append(cells)
            started = True
        elif started and s == "":
            continue
        elif started:
            break
    if len(rows) >= 2:
        n = len(rows[0])
        if ragged_out is not None:
            ragged_out.extend((i, len(r), n)
                              for i, r in enumerate(rows[1:], 1) if len(r) != n)
        data = [[c.strip() for c in _fit_cols(r, n)] for r in rows[1:]]
        return [c.strip() for c in rows[0]], data          # header, data
    return ([c.strip() for c in rows[0]] if rows else []), []


def _split_blocks(lines):
    """按空行切分非空行块（保留行序，丢空行）——用于「矩阵前后各是哪个块」的判定。"""
    out, cur = [], []
    for ln in lines:
        if ln.strip():
            cur.append(ln.rstrip())
        elif cur:
            out.append(cur)
            cur = []
    if cur:
        out.append(cur)
    return out


def _sub_prose(sec_lines):
    """子段行 → `(pre, post)`：表格行之前 / 之后的所有非空散文行（顺序保留）。

    散文没有表格承载，丢了就永久消失——src7 各资产的序列段整段是 `> 本资产为…` 说明、
    src6 的类台账段前后都是说明行，只抓表会把它们静默抹掉。
    """
    t = [i for i, l in enumerate(sec_lines) if l.strip().startswith("|")]
    if not t:
        return [l.rstrip() for l in sec_lines if l.strip()], []
    t0, t1 = t[0], t[-1]
    pre = [l.rstrip() for l in sec_lines[:t0] if l.strip()]
    post = [l.rstrip() for l in sec_lines[t1 + 1:] if l.strip()]
    return pre, post


def _ASSET_HOST_TOKEN_RE():
    """资产列里可作 host 的 token（后缀白名单，与 verify_ledger._HOST_RE 同词表）。"""
    return re.compile(
        r"(?:\*\.)?[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9][a-z0-9\-]*)*"
        r"\.(?:com|cn|net|org|io|dev|co|info|biz|top|xyz|cc|tv|me|site|online|cloud"
        r"|app|hk|tw|jp|us|eu|de|uk)(?::\d+)?", re.I)


def _first_label(h):
    return str(h or "").split(":")[0].split(".")[0].lower()


def _resolve_asset_host(val, hosts):
    """「资产」列原文 → 清单内 host（三步，逐步放宽；解不出返回 ""）。

    ① 整格精确匹配（去尾注 `pdms-xy.ys7.com（新）`）——清单里本就有人这么写；
    ② 反引号短标签（`` `es` ``）→ 首标签**唯一**匹配（`es` → `es.ys7.com`，清单里
       只有一台首标签是 es 才认，多义不猜）——**在原文上扫**，不做整体 strip（strip
       会吃掉首尾反引号、让 `…` 配对断裂，`es` /path` 形就再也配不出来了）；
    ③ 扫 host 形 token（后缀白名单）→ 精确匹配。
    都不中（`全资产(261)` / `21 台 3xx 主机` / `ifttt 集群` / `OSS(bucket)`）返回
    ""——这些是维度/集群行，不是单台资产，**不许**被段头或单 [x] 兜底重新归属。
    """
    raw = (val or "").strip()
    s = raw.strip("`*_ ").strip()
    s = re.sub(r"[（(][^）)]*[)）]\s*$", "", s).strip()
    if not s:
        return ""
    if s in hosts:
        return s
    hs = list(hosts or [])
    for m in re.finditer(r"`([^`]+)`", raw):
        t = m.group(1).strip()
        if re.fullmatch(r"[A-Za-z0-9\-]{2,}", t):
            cands = [h for h in hs if _first_label(h) == t.lower()]
            if len(cands) == 1:
                return cands[0]
    for m in _ASSET_HOST_TOKEN_RE().finditer(raw):
        tok = m.group(0).lower()
        for h in hs:
            if h.lower().split(":")[0] == tok.split(":")[0] or h.lower() == tok:
                return h
    if re.fullmatch(r"[A-Za-z0-9\-]{2,}", s):
        cands = [h for h in hs if _first_label(h) == s.lower()]
        if len(cands) == 1:
            return cands[0]
    return ""


def _hyp_entries(header, data, host=None, hosts=None, resolve_host=True):
    """表头 + 数据行 → `[(归属 host, 假设条目)]`（资产段与簇级假设段 CP8 共用）。

    「什么行算假设行、列名→字段」全工程只此一处实现（表头驱动取列，与渲染
    `_hyp_cells` 同一张 `HYP_COL_FIELDS` 映射表）：资产段按「段头 > URL 列 > 理由列」
    定归属；簇级段 `resolve_host=False`——簇级假设挂簇不挂成员，其 URL 列即使含成员
    主机也不改归属（否则簇级假设会被误并进某个资产的假设表，S13/S19 双计）。

    **方言分派**（`ledgerlib.hyp_dialect`，按表头是否含「资产」列）：
      · legacy → 沿用「段头 > URL 列 > 理由列」，前 4 列无条件按位读（历史台账
        逐字节兼容，位置兜底由 `hyp_pos_fields` 与 `_hyp_pos_field` 同源保证）；
      · asset（行级归属）→ 归属**只认「资产」列**（段头是 `## 第N轮` 轮次标题，
        不是归属来源——按段头归属会把整轮假设错挂到标题里恰好出现的那个 host 上）；
        「结论/判定」列读成 `status`、「证据/归因/依据」列读成 `evidence`。
    """
    ncol = len(header)
    dialect = L.hyp_dialect(header)
    fmap = {}
    for i, hname in enumerate(header):
        fk = L.hyp_col_field((hname or "").strip(), dialect)
        if fk and fk not in fmap:
            fmap[fk] = i
    pos = L.hyp_pos_fields(ncol, dialect)
    i_src = fmap.get("source", pos.get("source"))
    i_st = fmap.get("status", pos.get("status"))
    i_rnd = fmap.get("round", pos.get("round"))
    i_chain = fmap.get("chain", pos.get("chain"))
    # 「类」列（S27 第三支）：只有**表头点名**才认，不做位置兜底——10 列及以上的表里
    # 第 10 列可能是手写的别的列（如「备注」），按位置猜会把备注当类名。
    i_cls = fmap.get("class")
    i_ch = fmap.get("channel", pos.get("channel", 4))
    i_id = fmap.get("id", pos.get("id"))
    i_kind = fmap.get("kind", pos.get("kind"))
    i_url = fmap.get("url", pos.get("url"))
    i_rat = fmap.get("rationale", pos.get("rationale"))
    i_asset = fmap.get("asset")
    i_ev = fmap.get("evidence", pos.get("evidence"))
    out = []

    def _cell(c, i):
        """按列位取原文；列不存在（asset 方言无 kind/url 列）返回空串不抛错。"""
        return c[i] if i is not None and i < len(c) else ""

    for c in data:
        c = [x.strip() for x in _fit_cols(c, ncol)]
        if c[i_id] in ("假设编号", "编号", "ID", "id"):
            continue
        if L.pred_is_scaffold_row(c):
            continue    # 脚手架未填写行不是假设：原样导入会让 S19 拿「待验证」
                        # 当 open 条目、E9 拿它充零校验门禁的 `total`
        # 归属主机，方言分派：
        #   legacy：段头 > URL 列 > 理由列；**三者都无主机信号时归一为 None**
        #   （不是 ""）——E9 的单 [x] 资产兜底按 `h is None` 判定，空串会静默绕过
        #   兜底，使无主机信号的行（路径式 URL / 安卓包名）不计入任何资产配额。
        #   asset：只认「资产」列——段头是轮次标题不是归属来源；列内写的是
        #   维度/集群描述（`全资产(261)`）时归 None（显式「非单台」），不落到段头。
        if not resolve_host:
            h = None
        elif dialect == "asset":
            h = _resolve_asset_host(_cell(c, i_asset), hosts or []) or None
        else:
            h = (host or _url_host(c[i_url], hosts or [])
                 or _url_host(c[i_rat], hosts or []) or None)
        src = c[i_src] if i_src is not None else ""
        st = _cell(c, i_st)
        rnd = c[i_rnd] if i_rnd is not None else ""
        chain = c[i_chain] if i_chain is not None else ""
        ch_raw = _cell(c, i_ch)
        ev = _cell(c, i_ev)
        if "|" in st:     # 6 列表头混排 7 单元格：溢出被合进末列
            head, _, tailp = st.partition("|")
            if tailp.strip() in L.HYP_SOURCES:
                st, src = head.strip(), tailp.strip()
        out.append((h, {"id": c[i_id], "kind": _cell(c, i_kind),
                        "url": _cell(c, i_url),
                        "rationale": _cell(c, i_rat),
                        "channel": L.channel_of(ch_raw), "channel_raw": ch_raw,
                        "source": src, "round": rnd, "chain": chain, "status": st,
                        "evidence": ev,
                        "class": _cell(c, i_cls)}))
    return out


def _parse_cluster_hyps(lines):
    """簇级假设段内容 → `([{name, members, hypotheses}], 表后剩余行)`。

    形态（与 `render_hypotheses` 的 CP8 段互为往返）：
        `### <簇名>（成员：h1、h2）` + 与资产段同构的假设表。
    剩余行（表后散文/尾注）交还调用方并回 `hyp_tail`——不摘掉会让渲染件多出一段
    原文没有的内容（S0 漂移）。
    """
    subs, cur = [], {"head": "", "lines": []}
    for ln in lines:
        if ln.strip().startswith("### "):
            subs.append(cur)
            cur = {"head": ln.strip(), "lines": []}
        else:
            cur["lines"].append(ln.rstrip())
    subs.append(cur)
    out = []
    for sb in subs:
        if not sb["head"] or not any(x.strip() for x in sb["lines"]):
            continue
        m = re.match(r"###\s*(.+?)\s*[（(]成员[:：]\s*(.+?)\s*[）)]\s*$", sb["head"])
        if m:
            name = m.group(1).strip()
            members = [x.strip() for x in re.split(r"[、,，]", m.group(2)) if x.strip()]
        else:
            name = sb["head"].lstrip("#").strip()
            members = []
        header, data = _table_after(sb["lines"], lambda s: False)
        ents = [e for _h, e in _hyp_entries(header, data, resolve_host=False)] \
            if len(header) >= 5 else []
        if name:
            out.append({"name": name, "members": members, "hypotheses": ents})
    # 最后一个簇表的表后行 → 剩余（可能是尾注）
    last_tbl = -1
    for i, ln in enumerate(lines):
        if ln.strip().startswith("|"):
            last_tbl = i
    rest = [ln.rstrip() for ln in lines[last_tbl + 1:] if ln.strip()] if last_tbl >= 0 else []
    return out, rest


def parse_prediction_file(f: Path, hosts):
    """单份预判文件 → `{mode, title, pre, file, layout, cols, per_host, notes, stray, prose, tail}`。

    三种真实形态都要认：
      · **表格式 · 逐主机**（src9）：`## <主机>（<说明>）` + 假设表；
      · **表格式 · 平铺**（src7/src8）：全文一张表、无 `## ` 分段 → 主机从 URL 列推；
      · **散文式**（src6）：`## 1. <主机> —— <说明>` + 段落/bullet，**无表可抽**
        → 走 `hyp_mode="prose"` 原样回放（结构化假设由 `ledgerlib.asset_hypotheses` 派生）。

    **E9（verify_ledger）与 `run()` 共用本解析**——「什么行算假设行」全工程只有这一处
    实现：原 E9 自带第二套行识别启发，实测读数双向漂移（src9 E9 数 28 条 / 结构化
    21 条；src6 散文式 E9 数 5 条、通道 B 0 条 / 派生 24 条、16 条——散文式的通道 B
    整体逃过 E9 门禁）。

    假设行列数兼容三态（旧台账不重写）：
      6 列 `编号|类型|URL|理由|来源(A/B)|状态`（src6–src9/pika39 原样）；
      7 列 `…|通道(A/B)|来源表|状态`；8 列再追加 `轮次`（carry_forward 继承标记用）。
    6 列表头 + 7 单元格的混排行由 `_fit_cols` 合进末列，此处按枚举拆回。
    列 → 字段的映射走 `ledgerlib.HYP_COL_FIELDS`（与渲染 `_hyp_cells` 同一张表），
    未登记列名才按上述位置兜底。
    """
    lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
    title, pre = _md_title_preamble(lines)
    body = lines[_preamble_end(lines):]
    # 按 `## ` 切块（首块可无头）
    blocks, cur = [], {"head": "", "lines": []}
    for ln in body:
        if ln.strip().startswith("## "):
            blocks.append(cur)
            cur = {"head": ln.rstrip(), "lines": []}
        else:
            cur["lines"].append(ln.rstrip())
    blocks.append(cur)
    blocks = [b for b in blocks if any(x.strip() for x in b["lines"]) or b["head"]]
    if not blocks:
        return {"mode": "", "title": title, "pre": pre, "file": f.name,
                "layout": "", "cols": [], "per_host": {}, "notes": {},
                "stray": {}, "prose": [], "tail": [], "cluster_hyps": []}
    anytable = any(len(_table_after(b["lines"], lambda s: False)[0]) >= 5
                   for b in blocks)
    if not anytable:                                   # 散文式：原样回放
        return {"mode": "prose", "title": title, "pre": pre, "file": f.name,
                "layout": "", "cols": [], "per_host": {}, "notes": {},
                "stray": {}, "prose": blocks, "tail": [], "cluster_hyps": []}
    per_host, cols, tail, notes = {}, [], [], {}
    headed = any(b["head"] for b in blocks)
    asset_dialect = False        # 任一表用「资产」列（行级归属）→ 整文件按 flat 回放
    cluster_hyps = []
    rag = []
    for b in blocks:
        # 簇级假设段（CP8 · 第 ⑤ 条）：`## 跨资产共享面假设（CP8 · 簇级预判）`。
        # **必须在逐主机逻辑之前拦掉**：段内是 `### <簇名>（成员：…）` 子块而非主机段，
        # 落进主循环会被当「无表块的 `##` 段」扫进 tail，表行更会按 URL 列误归属到资产
        # （簇级假设被并进某个成员的假设表 → S13/S19 双计、命中率翻倍）。
        if "跨资产共享面假设" in (b.get("head") or ""):
            chs, rest = _parse_cluster_hyps(b["lines"])
            cluster_hyps += chs
            tail += rest
            continue
        rag = []                 # 每块重置：错位上报用的行号/ID 是块内序
        header, data = _table_after(b["lines"], lambda s: False, ragged_out=rag)
        if len(header) >= 5:
            cols = cols or header
            # **asset 方言（行级归属）不读段头**：段头是 `## 第二轮 · …` 轮次标题，
            # 不是归属来源——`## 第五轮 · es.ys7.com 接口面` 里恰好出现的 host 会把
            # 整轮 6 条假设错挂到 `es.ys7.com` 名下（归属只认「资产」列）。
            if L.hyp_dialect(header) == "asset":
                asset_dialect = True
                host = ""
            else:
                host = _head_host(b["head"], hosts)
                if host and b["head"]:
                    notes[host] = _head_note(b["head"])
            for h, ent in _hyp_entries(header, data, host, hosts):
                ent["ord"] = sum(len(v) for v in per_host.values())
                per_host.setdefault(h, []).append(ent)
            if rag:
                ids = [(r[0] if r else "?") for r in data]
                show = "、".join(f"{ids[i - 1][:12] or f'第{i}行'}({n}格/{m}列)"
                                 for i, n, m in rag[:6])
                print(f"[!] 假设表 {len(rag)} 行的单元格数与表头列数不符（{show}"
                      f"{'…' if len(rag) > 6 else ''}）——溢出格被合进末列，"
                      f"结论/依据自该列起整体错位；先修表头或该行")
            # 表后散文（src8 的 `> B 通道统计：…` 块）原样留尾注
            t = [i for i, l in enumerate(b["lines"]) if l.strip().startswith("|")]
            if t:
                tail += [l.rstrip() for l in b["lines"][t[-1] + 1:] if l.strip()]
        else:
            tail += [l.rstrip() for l in b["lines"] if l.strip()]
            if b["head"]:
                tail = [b["head"]] + tail
    stray = {k: v for k, v in per_host.items() if k not in hosts}
    if stray:
        keys = [("未归属(无主机信号)" if k is None else k) for k in stray]
        hint = ("（含 asset 方言的维度/集群行——它们本就不归属单台，"
                "非缺陷）" if asset_dialect else "")
        print(f"[!] 预判表有 {sum(len(v) for v in stray.values())} 行主机未匹配到清单资产"
              f"{hint}（键：{keys}）——该行渲染时会落在 `hyp_stray`，请人工归位")
    return {"mode": "table", "title": title, "pre": pre, "file": f.name,
            "layout": "flat" if asset_dialect else ("per_host" if headed else "flat"),
            "cols": cols, "per_host": per_host, "notes": notes,
            "stray": stray, "prose": [], "tail": tail,
            "cluster_hyps": cluster_hyps}


def _parse_hypotheses(d, hosts):
    """聚合网页+移动端两份预判文件 → 单结构（E9 与 `run()` 共用）。

    混部项目（同轮既有 Web 又有安卓资产）**两份都进结构化路径**——只读第一份会让
    移动端假设整体逃过 S13/S19 与 E9 门禁（与 E9 两份都读同源）。mode 取「有表即
    table」；`per_host`/`prose`/`tail` 合并（散文派生见 `ledgerlib.asset_hypotheses`）。

    簇级假设段（CP8）同规则合并：两份文件都写了同名簇时按簇名累加（簇名是跨文件
    归并键——网页侧写「共享 CNAME 面」、移动侧一般不写；真出现同名则由 `run()`
    的成员互补逻辑处理）。
    """
    out = None
    for fn in ("逻辑漏洞预判.md", "移动端漏洞预判.md"):
        f = Path(d) / fn
        if not f.exists():
            continue
        one = parse_prediction_file(f, hosts)
        if out is None:
            out = one
            continue
        if one.get("mode") == "table" and out.get("mode") != "table":
            out["mode"] = "table"
            out["layout"], out["cols"] = one.get("layout"), one.get("cols")
        for h, rs in (one.get("per_host") or {}).items():
            out["per_host"].setdefault(h, []).extend(rs)
        out["prose"] = (out.get("prose") or []) + (one.get("prose") or [])
        out["tail"] = (out.get("tail") or []) + (one.get("tail") or [])
        out["cluster_hyps"] = (out.get("cluster_hyps") or []) + (one.get("cluster_hyps") or [])
        out["file"] = f"{out.get('file', '')}+{one.get('file', '')}"
    if out is None:
        return {"mode": "", "title": "", "pre": [], "file": "逻辑漏洞预判.md",
                "layout": "", "cols": [], "per_host": {}, "notes": {}, "stray": {},
                "prose": [], "tail": [], "cluster_hyps": []}
    out["stray"] = {k: v for k, v in out["per_host"].items() if k not in hosts}
    return out


def _match_block(blocks, host):
    """按 host 找对应资产段：**先前缀匹配、再退化为子串**。

    子串匹配会把「判定依据」里提到别的 host 的段认成自己的——实测 src8 的 `ipgkms`
    段判定依据写着「根 302 → app.example.com/cas/login」，于是 `ipgpassport` 的
    段头括号注被 `ipgkms` 的吞掉（两资产段头互换结论）。资产段名必以 host 开头，故前缀
    优先即可消除歧义。
    """
    for name, lines in blocks:
        if name == host or name.startswith(host + " ") or name.startswith(host):
            return lines
    for name, lines in blocks:
        if host and host in name:
            return lines
    return []


def _head_note(head):
    """`## <主机>（<说明>）` → `<说明>`（渲染时回放，不自造）。"""
    m = re.search(r"[（(]([^）)]*)[）)]\s*$", head or "")
    return m.group(1).strip() if m else ""


def _preamble_end(lines):
    """前言（H1 + 作者说明）结束的行号——首个 `## `/`### `/表格行之前。"""
    for i, ln in enumerate(lines):
        s = ln.strip()
        if s.startswith("## ") or s.startswith("### ") or s.startswith("|"):
            return i
    return len(lines)


def _head_host(head, hosts):
    """`## 1. gitlab.sub.example.com —— …` / `## host（说明）` → 匹配到的资产 host。"""
    for h in hosts:
        if h and h in head:
            return h
    m = HOST_RE.search(head)
    return m.group(0) if m else ""


def _url_host(url, hosts):
    """URL/组件列 → 主机名（无主机信号返回 ""）。

    **形态守卫优先于词表**：裸双标签串不是主机——`com.x.ExportedActivity`（安卓包名）
    与 `example.org`（URL 里的外部域参数）都会被 `HOST_RE` 的「点分双标签」形态捞到。
    判据是**URL 语境**：主机必须带 `scheme://` 前缀，或后跟 `/` `?` `:` `#`（路径/查询/
    端口起点）。实测五份台账全部满足（full URL 或 `host/path` 形），而包名/版本串
    （`v1.2`、`op1_mem.php` 的 `mem.php`）不满足——不设此守卫时，移动端假设行的包名会被
    当成「清单外主机」逃过单 [x] 资产兜底，该资产的通道 B 配额被静默掏空（N49 实证）。
    """
    s = url or ""
    for m in HOST_RE.finditer(s):
        if s[:m.start()].endswith("://") or s[m.end():m.end() + 1] in ("/", "?", ":", "#"):
            return m.group(0)
    return ""


def _table_tail_after(lines):
    """主表**之后**的非空行（表尾注，如「关联假设」列的填写说明）。

    病灶：`_table_after` 只在表内取行，表后散文无人接——`init_ledger` 模板的说明段
    在 `init→import→render` 往返时整段消失（S0 必 FAIL），且是静默的（表本身对得上，
    只是文件尾部少了几行）。表尾注是原文的一部分，须与前言同样无损保存。
    """
    seen_table, tail = False, []
    for ln in lines:
        s = (ln or "").strip()
        if s.startswith("|"):
            seen_table = True
            continue
        if not seen_table:
            continue
        tail.append(ln.rstrip())
    while tail and not tail[-1]:
        tail.pop()
    while tail and not tail[0]:
        tail.pop(0)
    return tail


def _parse_findings(d):
    """findings.md → `{title, pre, file, cols, findings, unc_head, unconfirmed, other}`。

    **分段是关键**：`## ` 段之间的行属于该段。原实现只按「段名含『未证实』」切两态，
    其余 `## ` 段（src8「已排除（防重复投入，非 finding）」，4 列）的行会被当成 finding
    读进主表——凭空多出 6 条假 finding、还把 3 列表按 8 列补空。故：主表只认首个 `## `
    之前的行；`未证实` 段归 `unconfirmed`；**其余段原样存 `other`**。
    """
    f = Path(d) / "findings.md"
    if not f.exists():
        return {"title": "", "pre": [], "file": "findings.md", "cols": [],
                "findings": [], "unc_head": "", "unconfirmed": [], "other": [],
                "tail": []}
    lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
    title, pre = _md_title_preamble(lines)
    sections, cur = [], {"head": "", "lines": []}
    for ln in lines[_preamble_end(lines):]:
        if ln.strip().startswith("## "):
            sections.append(cur)
            cur = {"head": ln.rstrip(), "lines": []}
        else:
            cur["lines"].append(ln.rstrip())
    sections.append(cur)
    cols, fnds, unc, other, unc_head, tail = [], [], [], [], "", []
    for sec in sections:
        header, data = _table_after(sec["lines"], lambda s: False)
        if "未证实" in sec["head"]:
            unc_head = sec["head"]
            for c in data:
                c = [x.strip() for x in _fit_cols(c, 4)]
                if c[0] in ("候选", "编号"):
                    continue
                unc.append({"candidate": c[0], "target": c[1],
                            "observation": c[2], "why": c[3]})
            continue
        if sec["head"]:
            blk = {"head": sec["head"], "cols": header, "rows": data,
                   "lines": [l for l in sec["lines"] if l.strip() and not l.strip().startswith("|")]}
            other.append(blk)
            continue
        cols = header or cols
        tail = _table_tail_after(sec["lines"])
        for c in data:
            if not header or c[0] in ("编号", "ID", "id"):
                continue
            c = [x.strip() for x in _fit_cols(c, len(header))]
            fnds.append(_fnd_entry(header, c))
    return {"title": title, "pre": pre, "file": "findings.md", "cols": cols,
            "findings": fnds, "unc_head": unc_head, "unconfirmed": unc, "other": other,
            "tail": tail}


def _fnd_entry(header, cells):
    """表头 + 单元格行 → finding 条目（**表头驱动，位置兜底**，与 `_fnd_cells` 逐位镜像）。

    历史表头是 8 列；新增的 `CWE` / `CVSS向量` / `复测` 列只可能出现在表头里。按位置硬读
    8 列会让第 9 列起的字段在多一轮 import 后整体丢失（render 侧已有同形兜底，两侧须对称）。
    """
    out = {}
    for i, raw in enumerate(cells):
        col = (header[i] if i < len(header) else "") or ""
        key = L.FND_COL_FIELDS.get(col.strip()) or L._fnd_pos_field(i, len(header))
        if key:
            out[key] = raw
    return out


def _parse_baseline_lines(block):
    """基线块 → 结构化条目（供 S9 判「每个条目是否都有值」；**排版一律走原文**）。

    两种原文形态：单行 `靶子行为基线（E14）：k=v / k=v …` 与 **标题行 + bullet 列表**。
    单行里还有不带 `=` 的尾段（src8 `两路基线（repeater 直连 302 与浏览器导航 302
    一致，redirectChain 完整）`）——故结构化只作门禁视图，回放必须用 `baseline_raw`。
    """
    out = []
    if not block:
        return out
    if len(block) > 1 or block[0].strip().startswith("-"):
        for ln in block[1:]:
            m = re.match(r"^\s*[-*]\s*([^:：]+)\s*[:：]\s*(.*)$", ln)
            if m:
                out.append({"label": m.group(1).strip(), "value": m.group(2).strip()})
        return out
    m = re.search(r"靶子行为基线[^\n]*?[:：]\s*(.+)", block[0])
    if not m:
        return out
    for seg in re.split(r"\s+/\s+", m.group(1)):
        if "=" in seg:
            k, _, v = seg.partition("=")
            out.append({"label": k.strip(), "value": v.strip()})
    return out


def _parse_asset_block(lines, host):
    """资产段的矩阵区 + 全部子段 → 结构化字段（散文一律走原文保真层）。"""
    subs = V.sub_sections(lines)
    # ---- 矩阵区 = 首个 `### ` 之前 ----
    region = []
    for ln in lines:
        if ln.strip().startswith("### "):
            break
        region.append(ln)
    tbl = [i for i, l in enumerate(region) if l.strip().startswith("|")]
    if tbl:
        t0, t1 = tbl[0], tbl[-1]
        pre_lines, post_lines = region[:t0], region[t1 + 1:]
    else:
        pre_lines, post_lines = region, []
    pre_blocks, post_blocks = _split_blocks(pre_lines), _split_blocks(post_lines)

    baseline_raw, baseline_pos, pre_matrix = [], None, []
    if pre_blocks and "靶子行为基线" in pre_blocks[0][0]:
        baseline_raw, baseline_pos = pre_blocks[0], "before"          # src6：基线在表前
    else:
        pre_matrix = [l for b in pre_blocks for l in b]
    post_matrix = []
    for i, b in enumerate(post_blocks):
        if "靶子行为基线" in b[0]:
            baseline_raw, baseline_pos = b, "after"
            post_blocks = post_blocks[:i] + post_blocks[i + 1:]
            break
    post_matrix = [l for b in post_blocks for l in b]

    # ---- 矩阵表 ----
    mrows = []
    for ln in region:
        cells = _split_raw(ln.strip()) if ln.strip().startswith("|") else None
        if cells is not None:
            mrows.append(cells)
    roles, rows = list(L.DEFAULT_ROLES), []
    if len(mrows) >= 2:
        header = [c.strip() for c in mrows[0]]
        roles = [h for h in header[1:] if h and h not in ("证据", "evidence")]
        for cells in mrows[1:]:
            if len(cells) < len(roles) + 1:
                continue
            cells = _fit_matrix_row(cells, roles)
            cdict = {r: L.parse_cell(cells[1 + i].strip()) for i, r in enumerate(roles)}
            ev = cells[1 + len(roles)].strip() if len(cells) > 1 + len(roles) else ""
            obj = cells[0].strip()
            decl = ("no_surface" if L.is_no_surface_decl(obj)
                    else "write_unconfirmed" if L.is_write_unconfirmed_decl(obj) else None)
            rows.append({"obj": obj, "decl": decl, "cells": cdict,
                         "evidence": ev if ev else None})

    # ---- 子段：按原文键序建 `sections`，标题/有无/散文全部原样 ----
    sections, sec_raw = [], {}
    for name, sec_lines in subs.items():
        if name == host or "授权矩阵" in name:
            continue
        key = next((k for w, k in SECTION_KEYS if w in name), "other")
        pre, post = _sub_prose(sec_lines)
        if key == "cls":
            marks = [i for i, l in enumerate(sec_lines)
                     if l.strip().startswith(("tested:", "not_tested:"))]
            first = marks[0] if marks else len(sec_lines)
            last = marks[-1] if marks else -1
            sec_raw["cls"] = {
                "pre": [l.rstrip() for l in sec_lines[:first] if l.strip()],
                "post": [l.rstrip() for l in sec_lines[last + 1:] if l.strip()]}
        elif pre or post:
            sec_raw[key] = {"pre": pre, "post": post}
        sections.append({"key": key, "title": name})

    sequences, cp5, unt, tested, not_tested, revisit, systemic = [], [], [], [], [], "", []
    sq = V.pick(subs, ["序列", "状态机"])
    if sq:
        _, data = _table_after(sq, lambda s: False)
        for c in data:
            if len(c) >= 3:
                sequences.append({"name": c[0], "steps": c[1], "observation": c[2]})
    cp = V.pick(subs, ["模板外"])
    if cp:
        _, data = _table_after(cp, lambda s: False)
        for c in data:
            if len(c) >= 5:
                cp5.append({"obj": c[0], "source": c[1], "hypothesis": c[2],
                            "chain": c[3], "status": c[4]})
    un = V.pick(subs, ["未测原因"])
    if un:
        _, data = _table_after(un, lambda s: False)
        for c in data:
            if len(c) >= 3:
                unt.append({"endpoint": c[0], "state": c[1], "why": c[2]})
    cl = V.pick(subs, ["类台账", "类台帐", "台账"])
    if cl:
        for ln in cl:
            s = ln.strip()
            ent = L.parse_class_entry(s)
            if ent:
                (tested if ent["kind"] == "tested" else not_tested).append(ent)
            elif "能力升级轮回访" in s:
                revisit = re.split(r"[:：]", s, maxsplit=1)[-1].strip()
    sy = V.pick(subs, ["系统性", "横向类"])
    if sy:
        _, data = _table_after(sy, lambda s: s.strip().startswith("- "))
        for c in data:
            if len(c) >= 4:
                systemic.append({"cls": c[0], "target": c[1],
                                 "conclusion": c[2], "evidence": c[3]})
        for ln in sy:
            if "能力升级轮回访" in ln and not revisit:
                revisit = re.split(r"[:：]", ln, maxsplit=1)[-1].strip()

    stg = V.pick(subs, ["最强模式"])
    strongest = []
    if stg:
        hdr, data = _table_after(stg, lambda s: False)
        # 轮次化表头首列是「轮次」；旧表四列零改动。按表头判而非按数据行列数——
        # evidence 里含 `|` 会把四列行撑成五列，按列数判会把维度读成轮次。
        ladder = any("轮次" in x for x in hdr[:1])
        for c in data:
            if ladder and len(c) >= 5:
                strongest.append({"round": c[0], "dim": c[1], "scope": c[2],
                                  "state": c[3], "evidence": c[4]})
            elif len(c) >= 4:
                strongest.append({"dim": c[0], "scope": c[1],
                                  "state": c[2], "evidence": c[3]})

    ab = next((ln.strip() for ln in lines
               if any(k in ln.lower() for k in L.SECOND_IDENTITY_KEYS)), "")
    return {"strongest": strongest, "roles": roles, "matrix": rows, "baseline": _parse_baseline_lines(baseline_raw),
            "baseline_raw": baseline_raw, "baseline_pos": baseline_pos,
            "pre_matrix": pre_matrix, "post_matrix": post_matrix,
            "matrix_note": pre_matrix + post_matrix, "sections": sections, "sec_raw": sec_raw,
            "sequences": sequences, "cp5": cp5, "untested_reasons": unt,
            "class_ledger": {"tested": tested, "not_tested": not_tested},
            "systemic": systemic, "revisit": revisit, "ab_test": ab}


def _md_title_preamble(lines):
    """取 H1 标题与正文前的作者说明行（保真渲染用）。

    终止条件必须含**表格行**——`findings.md` 的 H1 后紧跟引用行再跟表格，中间没有
    `## ` 子标题；只按 H2/H3 停会把整张 finding 表吸进 preamble（实测渲染后表格
    重复出现两次）。
    """
    title, pre = "", []
    for ln in lines:
        s = ln.strip()
        if s.startswith("# ") and not title:
            title = s[2:].strip()
            continue
        if s.startswith("## ") or s.startswith("### ") or s.startswith("|"):
            break
        if s:
            pre.append(ln.rstrip())
    return title, pre


def _parse_todo(d):
    """资产待办清单.md → (title, preamble, cols, scope, assets, tail)。

    **列集合读表头**，不写死：src6/src7 的清单只有 5 列（无「优先级」），src8/src9 是
    6 列。原实现按 6 列硬取 `cells[3]/cells[5]`，5 列清单的每行整体错位——状态顶进优先级
    列、**备注整列丢失**（实测 src6/src7 八行全错）。
    """
    f = Path(d) / "资产待办清单.md"
    if not f.exists():
        return "", [], [], [], [], []
    txt = f.read_text(encoding="utf-8", errors="replace")
    lines = txt.splitlines()
    title, preamble = _md_title_preamble(lines)
    scope = []
    m = re.search(r"授权(?:范围|边界|域|标的)[^\n]*?[:：]\s*(.+)", txt)
    if m:
        # 只取形态像「域 / 通配域 / IP / CIDR」的 token——整行分割会把中文说明
        # （`（SRC 登记授权域，与 … 一致）`）也当授权 token，越界判定被稀释；
        # `（` 之后是说明文字，先截断再抽。
        seg = re.split(r"[（(]", m.group(1), maxsplit=1)[0]
        scope = re.findall(r"(?:\*\.)?[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+"
                           r"|[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:/[0-9]{1,2})?", seg)
    cols, assets, seen_header = list(L.DEFAULT_TODO_COLS), [], False
    last_row = -1
    for i, ln in enumerate(lines):
        raw = _split_raw(ln)
        if raw is None:
            continue
        cells = [c.strip() for c in raw]
        if not seen_header:
            if cells and cells[0] in ("资产", "host"):
                cols = cells
                seen_header = True
            continue
        last_row = i
        cells = [c.strip() for c in _fit_cols(raw, len(cols))]
        row = dict(zip(cols, cells))
        # 资产列形态守卫：域形态（点+字母）**或完整 IPv4 字面量**。只认域形态会把
        # 本地靶场资产（pikachu39 的 `127.0.0.1`）静默跳过——实测整份台账 re-import
        # 后丢成 0 资产（授权 token 还在、假设全变 stray），是「迁移器猜错=静默丢数据」
        # 的又一形态。IPv4 字面量无歧义，不必再要求字母 TLD。
        host = row.get("资产", "")
        if not (re.search(r"[A-Za-z0-9].*\.[A-Za-z]", host)
                or re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host.strip())):
            continue
        st = next((x for x in L.STATUS_MARKERS if x in ln), None)
        t = row.get("类型", "")
        tier = row.get("级别", "") or "标准"
        assets.append({"host": row.get("资产", ""), "type": t or "web", "type_label": t,
                       "tier": tier if tier in L.TIERS else "标准",
                       "priority": row.get("优先级", ""),
                       "status": st or "[ ]", "note": row.get("备注", "")})
    tail = [l.rstrip() for l in lines[last_row + 1:] if l.strip()]
    return title, preamble, cols, scope, assets, tail


def _split_coverage_tail(lines):
    """拆出 coverage 的文件尾注（`---` + 若干 `>` 行）——src6 的「四态统计/全部标 [~]」注记。"""
    j = len(lines) - 1
    while j >= 0 and not lines[j].strip():
        j -= 1
    if j < 0 or not lines[j].strip().startswith(">"):
        return lines, []
    k = j
    while k >= 0:
        s = lines[k].strip()
        if s.startswith(">") or not s:
            k -= 1
        elif s == "---":
            break
        else:
            k += 1
            break
    k = max(k, 0)
    return lines[:k], [l for l in lines[k:j + 1] if l.strip()]


def _split_cluster_section(lines):
    """拆出 `## 共享面簇` 段（清单级实体，不属任何资产段）。

    必须**在资产块切分之前**摘掉：该段渲染在所有资产段之后，若不摘掉会落进最后一个
    资产的 `post` 散文区 → 渲染时「原文回放 + `clusters` 渲染」**双份输出**（S0 漂移）。
    返回 `(剩余行, 段行列表)`。
    """
    start = None
    for i, ln in enumerate(lines):
        if ln.strip().startswith("## ") and "共享面簇" in ln:
            start = i
            break
    if start is None:
        return lines, []
    stop = len(lines)
    for j in range(start + 1, len(lines)):
        # 止于下一个**任何**标题（`## ` 同级段 或 `### ` 资产/子段）——手写台账把本段
        # 放在中间时，若只认 `## ` 会把其后的资产段整段吞掉
        if lines[j].strip().startswith("## ") or lines[j].strip().startswith("### "):
            stop = j
            break
    return lines[:start] + lines[stop:], list(lines[start:stop])


def _parse_clusters(sec_lines):
    """`## 共享面簇` 段 → `(preamble, clusters[])`。

    表形：`| 簇 | 种类 | 成员 | 共享面 | 共享指纹 | 结论 |`；成员用 `、`/`,` 分隔；
    行后紧跟的 `> ` 行是该簇的 `note`（渲染器逐行写出）。表行与 `>` 行交替出现，
    故不能复用 `_table_after`（它遇到非表行即停）。
    """
    if not sec_lines:
        return [], []
    pre, rows, cur = [], [], None
    header_seen = False
    for ln in sec_lines:
        s = ln.strip()
        cells = _split_raw(s) if s.startswith("|") else None
        if cells is not None:
            if not header_seen:
                if any("簇" == c.strip() for c in cells):
                    header_seen = True               # 表头行
                continue
            cells = [c.strip() for c in _fit_cols(cells, 6)]
            cur = {"name": cells[0], "kind": cells[1],
                   "members": [m.strip() for m in re.split(r"[、,，]", cells[2]) if m.strip()],
                   "surface": cells[3], "fingerprint": cells[4],
                   "conclusion": cells[5], "note": ""}
            rows.append(cur)
        elif s.startswith(">") and cur is not None:
            note = s.lstrip("> ").rstrip()
            if note:
                cur["note"] = (cur["note"] + " " + note).strip()
        elif not header_seen and s and not s.startswith("#"):
            pre.append(ln.rstrip())
    return pre, rows


def _merge_cluster_hyps(clusters, cluster_hyps):
    """CP8 簇级假设段 → 按簇名合并进 `clusters`（往返保真的最后一环）。

    合并规则：
      · **同名命中**：假设追加到该簇 `hypotheses`；成员取并集（清单表为准、CP8 段头
        补缺）——段头成员多出时打印提示（两处原文不一致，以清单为准但不静默丢）。
      · **未知名**：打印 stray 提示并**建档**（kind/surface/conclusion 留空）——
        不静默丢，否则渲染件丢段 → S0 往返漂移；建档后 S20 会自然 FAIL「缺 kind /
        无 conclusion」，把「假设写了、簇没声明」变成必须回补的诚实信号。
    """
    for ch in cluster_hyps or []:
        name = str(ch.get("name") or "").strip()
        if not name:
            continue
        tgt = next((c for c in clusters
                    if str(c.get("name") or "").strip() == name), None)
        if tgt is None:
            print(f"[!] 簇级假设段出现未在「共享面簇」表声明的簇 `{name}`——已按假设段"
                  f"成员建档，请回补清单表的 kind/共享面/结论（S20 将 FAIL 至补全）")
            tgt = {"name": name, "kind": "", "members": list(ch.get("members") or []),
                   "surface": "", "fingerprint": "", "conclusion": "", "note": "",
                   "hypotheses": []}
            clusters.append(tgt)
        else:
            have = {str(m).strip() for m in (tgt.get("members") or []) if str(m).strip()}
            extra = [m for m in (ch.get("members") or [])
                     if str(m).strip() and str(m).strip() not in have]
            if extra:
                print(f"[!] 簇 `{name}` 的假设段头成员 {'、'.join(extra)} 不在清单表成员内"
                      f"——已并入（清单表仍是 kind/结论的权威源，请核对两处一致）")
                tgt["members"] = list(tgt.get("members") or []) + extra
        tgt["hypotheses"] = list(tgt.get("hypotheses") or []) + list(ch.get("hypotheses") or [])
    return clusters


def run(d):
    d = Path(d)
    cov = d / "coverage.md"
    if not cov.exists():
        print(f"[!] {cov} 不存在")
        return 2
    todo_title, todo_pre, todo_cols, scope, assets, todo_tail = _parse_todo(d)
    md = cov.read_text(encoding="utf-8", errors="replace")
    hosts = [a["host"] for a in assets]
    lines_all = md.splitlines()
    # 顺序敏感：**先**摘簇段再切尾注。簇段在尾注之前，且其末行可能是 `>` 注（簇 note）
    # ——若先切尾注，`_split_coverage_tail` 会把这个 `>` 行当文件尾注吞掉（簇 note 丢失 +
    # 渲染时跑到文末 → S0 漂移）。实测该顺序错误正是簇段回归的第一处失败。
    body_lines, cluster_lines = _split_cluster_section(lines_all)
    body_lines, coverage_tail = _split_coverage_tail(body_lines)
    cluster_pre, clusters = _parse_clusters(cluster_lines)
    # 资产间的 `---` 分隔**不需要单独建模**：它按原文位置落在上一个资产末段的散文里
    # （`sec_raw[...]["post"]`）原样回放；这里只保留字段以备将来布局需要。
    coverage_sep = False
    blocks = V.find_blocks("\n".join(body_lines), hosts)
    out_assets = []
    for a in assets:
        merged = {**a, **_parse_asset_block(_match_block(blocks, a["host"]), a["host"])}
        # 段头 [type] [tier] [note] —— 段头括号注与清单「类型/备注」列是**两处不同原文**，
        # 各存各的字段（一个字段承载两处 = 渲染必丢一边；实测清单 type 列被段头 [web] 吞、
        # 清单备注被段头 note 吞）。type/tier 取段头归一值供分派逻辑用，原文另存 label。
        for name, _lines in blocks:
            if name == a["host"] or name.startswith(a["host"] + " "):
                brackets = re.findall(r"\[([^\]]+)\]", name)
                if brackets and brackets[0] in L.ASSET_TYPES:
                    merged["type"] = brackets[0]
                if len(brackets) > 1 and brackets[1] in L.TIERS:
                    merged["tier"] = brackets[1]
                if len(brackets) > 2:
                    merged["section_note"] = brackets[2]
                # 第 4 个括号注 `[最强模式]` = 模式声明（S39 的判据开关）。
                # 它是**段头的一部分**，不是 section_note 的补充——两者语义不同，
                # 合并会让「模式」随 note 改写而静默失效。
                if len(brackets) > 3:
                    _mode = brackets[3].strip()
                    _m = re.match(r"^最强模式(?::R?(\d+))?$", _mode, re.I)
                    if _m:
                        merged[L.STRONG_MODE_KEY] = L.STRONG_MODE_VALUE
                        # `[最强模式:R8]` 的 R8 是**目标轮次**（时间预算的兑现承诺），
                        # 与逐行的实际轮次不同——分母来自声明，分子来自落盘。
                        if _m.group(1):
                            merged["strongest_target_rounds"] = int(_m.group(1))
                break
        out_assets.append(merged)
    title = ""
    for ln in lines_all:
        if ln.startswith("# "):
            title = ln[2:].strip()
            break
    preamble = []
    for ln in lines_all:
        s = ln.strip()
        if s.startswith("### "):
            break
        if s.startswith("# ") or not s:
            continue
        preamble.append(ln.rstrip())
    hyp = _parse_hypotheses(d, hosts)
    _merge_cluster_hyps(clusters, hyp.get("cluster_hyps") or [])
    for a in out_assets:
        a["hypotheses"] = hyp["per_host"].get(a["host"]) or []
        if hyp["notes"].get(a["host"]):
            a["hyp_note"] = hyp["notes"][a["host"]]
    fnd = _parse_findings(d)
    ledger = {"schema": L.LEDGER_SCHEMA, "title": title, "preamble": preamble,
              "coverage_sep": coverage_sep, "coverage_tail": coverage_tail,
              "authorized_scope": scope, "assets": out_assets,
              "todo_title": todo_title, "todo_preamble": todo_pre,
              "todo_cols": todo_cols, "todo_tail": todo_tail,
              "hyp_title": hyp["title"], "hyp_preamble": hyp["pre"], "hyp_file": hyp["file"],
              "hyp_mode": hyp["mode"], "hyp_layout": hyp["layout"], "hyp_cols": hyp["cols"],
              "hyp_prose": hyp["prose"], "hyp_tail": hyp["tail"],
              "hyp_stray": [h for v in (hyp.get("stray") or {}).values() for h in v],
              "fnd_title": fnd["title"], "fnd_preamble": fnd["pre"], "fnd_file": fnd["file"],
              "fnd_present": (d / "findings.md").exists(),
              "fnd_cols": fnd["cols"], "findings": fnd["findings"],
              "fnd_tail": fnd["tail"],
              "fnd_unc_head": fnd["unc_head"], "unconfirmed": fnd["unconfirmed"],
              "fnd_other": fnd["other"],
              "cluster_preamble": cluster_pre, "clusters": clusters}
    L.save_ledger(d, ledger)
    n_cl_hyps = sum(len(c.get("hypotheses") or []) for c in clusters)
    print(f"[+] 已生成 {d / L.LEDGER_FILE}（{len(out_assets)} 资产，授权 token {len(scope)}，"
          f"假设 {sum(len(a['hypotheses']) for a in out_assets)} 条"
          f"{f' + 簇级 {n_cl_hyps} 条' if n_cl_hyps else ''} [{hyp['mode'] or '无'}·"
          f"{hyp['layout'] or 'n/a'}]，finding {len(fnd['findings'])} 条，"
          f"其他段 {len(fnd['other'])}）")
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1] if len(sys.argv) > 1 else "."))
