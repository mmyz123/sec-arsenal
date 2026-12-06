#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""效果度量家族的常驻注入测试（`hyp_hitrate.py` + `harvest_cp5.py` + 真值表数据源）。

覆盖三件东西的**形态守卫与统计口径**——这些错了会让读数**静默失真**（比报错更危险：
「假设命中率 100%」若是子串假命中算出来的，没人会发现）：

  · **类别归并**：剥括号注、别名归族、**不做子串等价**（假命中根因，本项目已第 4 次踩）
  · **最小样本阈值**：终结 < `MIN_SAMPLE` 不出百分比（1 条的 100%/0% 无统计意义）
  · **表外回流**：归一键、候选/单点/未终结三档判据
  · **来源表维度**：by_source 按「来源表」列累计、空来源记 `(未记)`——`(未记)` 的体量
    即来源记录的缺口；`merge_stats` 按来源表累积命中/排除
  · **不可测口径**：`untestable` **不进命中率分母**（terminated 只含
    confirmed/partial/refuted）、by_class 单列累计——混进分母会把「测不了」
    当「测得不准」（实测 src9 八条排除里七条是环境性阻断）
  · **真值表真相源**：模块数 / 类数（C15 守卫的对象）

改 `hyp_hitrate.py` / `harvest_cp5.py` / `references/range_pikachu.json` 后必跑。
"""
import io
import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import hyp_hitrate as H                                        # noqa: E402
import harvest_cp5 as C                                        # noqa: E402
import ledgerlib as L                                          # noqa: E402

ROOT = HERE.parent
CASES = []


def case(name):
    def deco(fn):
        CASES.append((name, fn))
        return fn
    return deco


# ---------------- 类别归并（hyp_hitrate） ----------------

@case("norm_class 剥中文括号注")
def t01():
    assert H.norm_class("越权读配置（假阳性风险）") == H.norm_class("越权读配置"), \
        "括号注未剥离 → 同族会拆成两个键"


@case("norm_class 剥英文括号注")
def t02():
    assert H.norm_class("info leak (stack)") == H.norm_class("info leak"), "英文括号注未剥离"


@case("norm_class 保留无括号原文")
def t03():
    assert H.norm_class(" 越权 / BOLA ") == "越权bola", "归一未去空白与斜杠"


@case("class_of_kind 别名归族（越权bola → broken-access-control）")
def t04():
    assert H.class_of_kind("越权bola") == "broken-access-control"
    assert H.class_of_kind("越权") == "broken-access-control"


@case("class_of_kind 剥括号注后再命中别名")
def t05():
    assert H.class_of_kind("信息泄露（源码级堆栈）") == "info-disclosure", \
        "括号注中的分类未被识别"
    assert H.class_of_kind("未捕获异常信息泄露") == "info-disclosure"


@case("class_of_kind 不做子串等价（假命中根因）")
def t06():
    assert H.class_of_kind("sqli") == "sqli"
    got = H.class_of_kind("sqli-blind")
    assert got != "sqli", f"`sqli-blind` 被误归入 `sqli`（子串假命中）：{got}"


@case("class_of_kind 未登记中文类原样返回（不猜）")
def t07():
    assert H.class_of_kind("用户枚举oracle") == "用户枚举oracle"


# ---------------- 最小样本阈值（merge_stats） ----------------

@case("merge_stats 低样本不出百分比、高样本出")
def t08():
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "stats.json"
        res = {
            "dir": "x",
            "total": {"n": 4, "terminated": 4, "confirmed": 4, "partial": 0,
                      "refuted": 0, "hit": 1.0},
            "by_class": {
                "小样本类": {"confirmed": 1, "partial": 0, "refuted": 0},
                "够样本类": {"confirmed": 3, "partial": 0, "refuted": 0},
            },
        }
        H.merge_stats(res, p)
        d = json.loads(p.read_text(encoding="utf-8"))
        low, ok = d["by_class"]["小样本类"], d["by_class"]["够样本类"]
        assert low["hit"] is None and low["low_sample"] is True, \
            f"低样本键仍出百分比：{low}"
        assert ok["hit"] == 1.0 and ok["low_sample"] is False, f"够样本键被误判：{ok}"


# ---------------- 表外回流（harvest_cp5） ----------------

@case("norm_key 去标点空白并小写")
def t09():
    assert C.norm_key("A b，c（d）/ E-F") == "abcdef", C.norm_key("A b，c（d）/ E-F")
    assert C.norm_key(None) == ""


@case("redact_hosts 客户主机名脱敏（候选清单落进 skill 目录，随每次加载扩散）")
def t09b():
    """写入端脱敏的边界：只换客户**子域**，公开站点 / example / 占位符 / 根域一律不动。

    `notcorp.example.com` 必须不换（点号边界）——尾缀判定会把反例域名当成客户资产；
    `<sub>.corp.example.com` 必须不换——它是「拼接生成不出三级域」的教学模板，换掉就成乱码。
    """
    # 客户根域**从策略表反推**，不写字面量——两个理由：
    #   ① C22 会扫 `scripts/*.py`，写字面量等于自己泄漏一次；
    #   ② 发布版的策略表随客户变化（脱敏后是 example 系根域），写死的根域会让这条
    #      用例在策略一改就变红——红的是夹具不是被测逻辑，与 `_recon_time` 同理。
    pol = C.RD.policy()
    roots = [r for r in (pol.get("client_root_domains") or []) if r]
    assert roots, "策略表无 client_root_domains——脱敏判据无输入"
    root = roots[0]
    sub = f"app.{root}"
    assert C.redact_hosts(f"https://{sub}/cas/login") == "https://{target}/cas/login"
    # 深层子域（含多级前缀）同样命中——「拼接生成不出三级域」的漏测形态
    deep = f"a.b.aicloud.{root}"
    assert C.redact_hosts(f"https://{deep}/p") == "https://{target}/p"
    for keep in ("https://github.com/foo", f"https://{root}/x",
                 f"https://{{host}}.{root}/x", "https://probe.example.com/p",
                 f"not{root}", f"{root}.evil.com"):
        assert C.redact_hosts(keep) == keep, f"不该替换：{keep} → {C.redact_hosts(keep)}"

    # `%2F` 编码形态：`2F` 会被正则当成首标签吃进来（真实台账 src8 的
    # `?service=%2F%2Fexample.org`、`https%3A%2F%2F…%2F` 都是这个形态）。
    # 切掉编码尾巴再判 + 替换时保留尾巴，才能既脱敏又不把 `%2F` 咬掉半截。
    assert C.redact_hosts("?service=%2F%2Fexample.org") == "?service=%2F%2Fexample.org"
    assert (C.redact_hosts(f"service=https%3A%2F%2F{sub}%2F")
            == "service=https%3A%2F%2F{target}%2F")

    # 新客户根域靠**台账授权范围反推**，不靠记忆：曾漏掉 partner.example.com，
    # 结果该客户的子域既不被写入端换掉、也不被 C22 判 FAIL（两侧都以为守着）。
    # 每个登记根域都必须被判成 client——漏登记一个，它的子域就既不被写入端换掉、
    # 也不被 C22 判 FAIL（两侧都以为守着）。
    for r in roots:
        assert C.is_client_host(f"daaspaasadmin.{r}"), f"{r} 未登记进策略表"

    # 两端必须是**同一个函数**——判定一旦分叉，「写入端漏换的域名校验端也扫不出」，
    # 而两侧都以为自己守住了。
    import verify_consistency as VC
    assert VC._redaction() is C.RD, "C22 与 harvest_cp5 各写了一套脱敏实现"


@case("aggregate 三档判据（候选=已落 finding / 观察档=无承接 / 未终结）")
def t10():
    # **判据已从「≥2 份台账复现」改为「已落 finding」**（旧判据用出现频次代理价值，
    # 真价值形态常只命中一次 → 永远压在观察档，路线图长不出这一行；且我方测试手段的
    # 坑根本不该进路线图——它不是目标侧形态）。故三档由 `findings` 字段决定，
    # 复现台账数只作**置信度加分**（排序键），不决定档位。
    rows = [
        # 已落 finding → 候选（即使只 1 份台账、单次命中）
        {"label": "单点已落 finding", "kind": "CP5 表外对象/流", "detail": "", "outcome": "confirmed",
         "ledger": "A", "host": "h1", "findings": ["F-001"]},
        # 多份台账复现但**无 finding 承接** → 观察档（不进路线图）
        {"label": "多台账未落地", "kind": "CP5 表外对象/流", "detail": "", "outcome": "confirmed",
         "ledger": "A", "host": "h1", "findings": []},
        {"label": "多台账未落地", "kind": "表外假设", "detail": "", "outcome": "partial",
         "ledger": "B", "host": "h2", "findings": []},
        # 未终结 → 第三档
        {"label": "未测形态", "kind": "CP5 表外对象/流", "detail": "", "outcome": "not_tested",
         "ledger": "A", "host": "h1", "findings": []},
    ]
    cands, singles, pending = C.aggregate(rows)
    assert len(cands) == 1 and cands[0]["label"] == "单点已落 finding", \
        f"已落 finding 的单点形态未进候选档（频次门槛的复发）：{cands}"
    assert cands[0]["findings"] == ["F-001"], f"候选未记承接 finding：{cands[0]}"
    assert len(singles) == 1 and singles[0]["label"] == "多台账未落地", \
        f"观察档判定错（复现多但无承接须留在观察档）：{singles}"
    assert singles[0]["occurrences"] == 2, f"复现台账数未累计（置信度读数）：{singles[0]}"
    assert len(pending) == 1 and pending[0]["label"] == "未测形态", f"未终结判定错：{pending}"


@case("aggregate 候选档判据是「已落 finding」而非「多台账复现」")
def t10b():
    """回归守卫：频次门槛若被改回，单点高价值形态会重新掉出候选档。"""
    one = [{"label": "一次性高价值形态", "kind": "CP5 表外对象/流", "detail": "",
            "outcome": "confirmed", "ledger": "A", "host": "h1", "findings": ["F-009"]}]
    cands, singles, _ = C.aggregate(one)
    assert len(cands) == 1 and not singles, \
        f"单次命中的已落 finding 形态未进候选档：cands={cands} singles={singles}"
    # 反向：多份台账复现但无 finding 承接 → 不进候选档
    many = [{"label": "方法论坑", "kind": "CP5 表外对象/流", "detail": "", "outcome": "confirmed",
             "ledger": l, "host": "h1", "findings": []} for l in ("A", "B", "C")]
    cands2, singles2, _ = C.aggregate(many)
    assert not cands2 and len(singles2) == 1, \
        f"多台账复现但无 finding 承接被误放进候选档（方法论坑污染形态表）：{cands2}"


@case("aggregate 同台账重复出现只计一次台账")
def t11():
    rows = [
        {"label": "同形态", "kind": "CP5 表外对象/流", "detail": "", "outcome": "confirmed",
         "ledger": "A", "host": "h1"},
        {"label": "同形态", "kind": "表外假设", "detail": "", "outcome": "confirmed",
         "ledger": "A", "host": "h1"},
    ]
    cands, singles, _ = C.aggregate(rows)
    assert not cands and len(singles) == 1, "同台账重复出现被误算作多轮复现"


# ---------------- 真值表真相源（C15 的守卫对象） ----------------

@case("真值表模块数/类数（C15 真相源）")
def t12():
    d = json.loads((ROOT / "references" / "range_pikachu.json").read_text(encoding="utf-8"))
    mods = d["modules"]
    assert len(mods) == 39, f"模块数变了（{len(mods)}）——须同步文档全部「N 模块」声明"
    n_cls = len({m["class"] for m in mods})
    assert n_cls == 15, f"类数变了（{n_cls}）——须同步文档全部「M 类」声明（C15 会核）"


# ---------------- 来源表维度 + 不可测口径（hyp_hitrate.analyse） ----------------

def _mk_ledger(hyps):
    """最小台账：单资产 + 假设表（analyse 只读 assets/hypotheses，findings 可空）。"""
    return {"schema": L.LEDGER_SCHEMA,
            "assets": [{"host": "probe.example.com", "status": "[x]",
                        "hypotheses": hyps}],
            "findings": []}


def _hyp(hid, status, source="", kind="越权"):
    hit = "已验证" in status or "部分证实" in status
    return {"id": hid, "kind": kind, "url": f"/api/{hid.lower()}", "source": source,
            "status": status, "finding_id": "F-01" if hit else None}


@case("analyse by_source 按来源表累计、空来源记 (未记)")
def t13():
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        (d / "ledger.json").write_text(json.dumps(_mk_ledger([
            _hyp("H-01", "已验证（F-01 承接）", source="触发表"),
            _hyp("H-02", "已排除（与不存在路径 canary 同响应体哈希；req#40）", source="触发表"),
            _hyp("H-03", "已验证（F-01 承接）", source=""),
            _hyp("H-04", "已排除（均 404 NoSuchKey）", source="§0.5"),
        ]), ensure_ascii=False), encoding="utf-8")
        bsrc = H.analyse(d)["by_source"]
        assert set(bsrc) == {"触发表", "(未记)", "§0.5"}, f"来源表分键错：{sorted(bsrc)}"
        assert bsrc["触发表"]["confirmed"] == 1 and bsrc["触发表"]["refuted"] == 1, \
            f"同来源表的两态未累计到同一键：{bsrc['触发表']}"
        assert bsrc["(未记)"]["confirmed"] == 1, \
            f"空来源未记 (未记)（其体量 = 来源记录缺口，不能静默丢弃）：{bsrc['(未记)']}"
        assert bsrc["§0.5"]["refuted"] == 1, f"来源表累计错：{bsrc['§0.5']}"


@case("analyse untestable 不进命中率分母、by_class 单列")
def t14():
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        (d / "ledger.json").write_text(json.dumps(_mk_ledger([
            _hyp("H-01", "已验证（F-01 承接）"),
            _hyp("H-02", "已验证（F-01 承接）"),
            _hyp("H-03", "部分证实（订单面成立，导出面未定）"),
            _hyp("H-04", "已排除（与不存在路径 canary 同响应体哈希；req#40）"),
            _hyp("H-05", "已排除（网关统一 404 兜底，端点不可达）"),
            _hyp("H-06", "not_tested(端点不可见)"),
            _hyp("H-07", "未验证"),
        ]), ensure_ascii=False), encoding="utf-8")
        res = H.analyse(d)
        t = res["total"]
        assert t["n"] == 7 and t["terminated"] == 4, \
            f"untestable/not_tested/open 混进了分母：{t}"
        assert t["confirmed"] == 2 and t["partial"] == 1 and t["refuted"] == 1, f"{t}"
        assert t["untestable"] == 1 and t["untestable_ratio"] == 1 / 7, \
            f"不可测未单列（占比是战略信号）：{t}"
        assert abs(t["hit"] - 0.5) < 1e-9 and abs(t["hit_loose"] - 0.75) < 1e-9, \
            f"命中率口径错（严格=conf/终结、宽松=含部分）：{t}"
        bc = res["by_class"]
        assert list(bc) == ["broken-access-control"], \
            f"kind `越权` 应归族到 broken-access-control（同族分裂会让路线图读数失真）：{list(bc)}"
        assert bc["broken-access-control"] == {"confirmed": 2, "partial": 1,
                                               "refuted": 1, "untestable": 1}, \
            f"by_class 只应累计已终结+untestable（单列），不测/open 不进：{bc}"
        assert res["confirmed_wo_finding"] == [], f"命中无 finding 承接误报：{res}"


@case("merge_stats by_source 累积 + totals.hit 只算已终结")
def t15():
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "stats.json"
        r1 = _mk_ledger([
            _hyp("H-01", "已验证（F-01 承接）", source="触发表"),
            _hyp("H-02", "已验证（F-01 承接）", source="触发表"),
            _hyp("H-03", "已排除（均 404 NoSuchKey）", source="§0.5"),
            _hyp("H-04", "已排除（网关统一 404 兜底，端点不可达）", source=""),
        ])
        r2 = _mk_ledger([
            _hyp("H-05", "已排除（均 404 NoSuchKey）", source="触发表"),
        ])
        (Path(td) / "A").mkdir(); (Path(td) / "B").mkdir()
        for sub, lg in (("A", r1), ("B", r2)):
            (Path(td) / sub / "ledger.json").write_text(
                json.dumps(lg, ensure_ascii=False), encoding="utf-8")
        H.merge_stats(H.analyse(Path(td) / "A"), p)
        H.merge_stats(H.analyse(Path(td) / "B"), p)
        d = json.loads(p.read_text(encoding="utf-8"))
        assert len(d["runs"]) == 2 and d["runs"][0]["untestable"] == 1, \
            f"runs 未记不可测（阻断面信号不能在累积层丢失）：{d['runs']}"
        tot = d["totals"]
        assert tot["confirmed"] == 2 and tot["refuted"] == 2 and tot["untestable"] == 1, f"{tot}"
        assert tot["terminated"] == 4 and abs(tot["hit"] - 0.5) < 1e-9, \
            f"totals.hit 口径错（不可测/未测不进分母）：{tot}"
        bsrc = d["by_source"]
        assert bsrc["触发表"]["confirmed"] == 2 and bsrc["触发表"]["refuted"] == 1, \
            f"来源表跨轮未累积：{bsrc['触发表']}"
        assert bsrc["触发表"]["terminated"] == 3 \
            and abs(bsrc["触发表"]["hit"] - round(2 / 3, 4)) < 1e-9, \
            f"够样本来源表未出命中率：{bsrc['触发表']}"
        assert bsrc["§0.5"]["terminated"] == 1 and bsrc["§0.5"]["hit"] is None, \
            f"低样本来源表出了百分比（无统计意义）：{bsrc['§0.5']}"
        assert bsrc["(未记)"]["untestable"] == 1 and bsrc["(未记)"]["hit"] is None, \
            f"空来源的不可测未单列：{bsrc['(未记)']}"


@case("print_stats 低样本来源表折叠、够样本出命中率")
def t16():
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "stats.json"
        r1 = _mk_ledger([
            _hyp("H-01", "已验证（F-01 承接）", source="触发表"),
            _hyp("H-02", "已验证（F-01 承接）", source="触发表"),
            _hyp("H-03", "已验证（F-01 承接）", source="触发表"),
            _hyp("H-04", "已排除（均 404 NoSuchKey）", source="§0.5"),
        ])
        (Path(td) / "A").mkdir()
        (Path(td) / "A" / "ledger.json").write_text(
            json.dumps(r1, ensure_ascii=False), encoding="utf-8")
        H.merge_stats(H.analyse(Path(td) / "A"), p)
        buf = io.StringIO()
        old, sys.stdout = sys.stdout, buf
        try:
            H.print_stats(p)
        finally:
            sys.stdout = old
        out = buf.getvalue()
        assert "触发表: 终结 3" in out and "100.0%" in out, \
            f"够样本来源表未出命中率行：{out}"
        assert "低样本" in out and "§0.5(1)" in out, \
            f"低样本来源表未折叠（100%/0% 伪读数占屏）：{out}"


@case("round_split 按轮次拆「本轮/继承」两套命中率（缺口 H）")
def t_round_split():
    hyps = [
        {"id": "H-01", "status": "已证实", "round": "3"},                 # 本轮命中
        {"id": "H-02", "status": "已排除（405）", "round": "3"},          # 本轮排除
        {"id": "H-03", "status": "已证实", "round": "[继承:2026-10-11]"},  # 继承命中
        {"id": "H-04", "status": "未验证", "round": "[继承:2026-10-11]"},  # 继承 open
    ]
    rs = H._split_by_round(hyps)
    cur, inh = rs["current"], rs["inherited"]
    assert cur["n"] == 2 and cur["confirmed"] == 1 and cur["refuted"] == 1, \
        f"本轮拆分错：{cur}"
    assert inh["n"] == 2 and inh["confirmed"] == 1 and inh["open"] == 1, \
        f"继承拆分错：{inh}"
    # 继承条目（含 open）不影响本轮命中率分母
    assert abs((cur["hit"] or 0) - 0.5) < 1e-9, f"本轮 hit 错：{cur['hit']}"


@case("is_inherited 识别 [继承:<old>] 与 inherit 标记（缺口 H）")
def t_is_inherited():
    assert H._is_inherited({"round": "[继承:2026-10-11]"})
    assert H._is_inherited({"round": "inherit:2"})
    assert not H._is_inherited({"round": "3"})
    assert not H._is_inherited({"round": ""})


# ---------------- CP5 结论可追溯落点（E24 ↔ S26 单一真相源） ----------------

def _fidx(*pairs):
    """构造 finding 索引：`{fid: {"fingerprint","hypotheses","host"}}`。"""
    out = {}
    for fid, fp, hyps in pairs:
        out[fid] = {"fingerprint": fp, "hypotheses": hyps, "host": "h"}
    return out


@case("cp5_trace_anchors 通路①：结论直引 finding")
def t_anchor_finding():
    idx = _fidx(("F-001", "req#27 reqhash:abc123", "L-03"))
    anc, bound = L.cp5_trace_anchors({"status": "已证实（F-001）"}, idx)
    assert "finding" in anc and bound == {"F-001"}, f"通路①失效：{anc} {bound}"


@case("cp5_trace_anchors 引用不存在的 finding 不算落点（防假闭环）")
def t_anchor_dangling():
    idx = _fidx(("F-001", "req#27", "L-03"))
    anc, bound = L.cp5_trace_anchors({"status": "已证实（F-999）"}, idx)
    assert "finding" not in anc and not bound, f"悬空 finding 被当承接：{anc} {bound}"


@case("cp5_trace_anchors 通路②：假设列继承已落地假设")
def t_anchor_hyp():
    idx = _fidx(("F-001", "req#27", "H-01"))
    anc, bound = L.cp5_trace_anchors(
        {"status": "已证实", "hypothesis": "H-01 描述", "source": "表外"}, idx)
    assert "hyp" in anc and bound == {"F-001"}, f"通路②失效：{anc} {bound}"


@case("cp5_trace_anchors 通路②：假设 id 未被任何 finding 引用则不算落点")
def t_anchor_hyp_unref():
    idx = _fidx(("F-001", "req#27", "L-03"))
    anc, bound = L.cp5_trace_anchors(
        {"status": "已证实", "hypothesis": "H-01 描述"}, idx)
    assert "hyp" not in anc and not bound, f"未落地的假设被当承接：{anc} {bound}"


@case("cp5_trace_anchors 通路③：req# 可重放号即算落点（不必是 finding）")
def t_anchor_req():
    idx = _fidx()
    anc, bound = L.cp5_trace_anchors({"status": "已证实（req#27）"}, idx)
    assert "req" in anc, f"通路③失效（req# 是证据级落点）：{anc}"
    assert not bound, f"无 finding 时不应有承接集：{bound}"


@case("cp5_trace_anchors 通路④：严格指纹/curl 块")
def t_anchor_fp():
    idx = _fidx()
    anc1, _ = L.cp5_trace_anchors({"status": "已证实 req#27 reqhash:abc123def"}, idx)
    assert "fingerprint" in anc1, "通路④严格指纹失效"
    anc2, _ = L.cp5_trace_anchors({"status": '已证实 curl "https://x/a" -i'}, idx)
    assert "fingerprint" in anc2, "通路④curl 块失效"


@case("cp5_trace_anchors 裸「已证实」零落点（自述型结论）")
def t_anchor_none():
    idx = _fidx(("F-001", "req#27", "H-01"))
    anc, bound = L.cp5_trace_anchors({"status": "已证实"}, idx)
    assert not anc and not bound, f"裸「已证实」被判有落点：{anc} {bound}"


@case("cp5_trace_anchors 多义 req# 不判归属（唯一性收紧）")
def t_anchor_ambiguous():
    """同一 req# 被多条 finding 共用 → 无法判定归属哪条，只算「有落点」不算「已承接」。"""
    idx = _fidx(("F-001", "req#29 reqhash:aaa", "—"),
                ("F-002", "req#29 reqhash:bbb", "—"))
    anc, bound = L.cp5_trace_anchors({"status": "已证实（req#29）"}, idx)
    assert "req" in anc, "多义 req# 仍应算「有落点」（证据存在）"
    assert not bound, f"多义 req# 被判归属：{bound}"


@case("cp5_trace_anchors 唯一 req# 判归属（单义才承接）")
def t_anchor_unique():
    idx = _fidx(("F-001", "req#26 reqhash:aaa", "—"),
                ("F-002", "req#27 reqhash:bbb", "—"))
    anc, bound = L.cp5_trace_anchors({"status": "已证实（req#26）"}, idx)
    assert bound == {"F-001"}, f"唯一 req# 未判归属：{bound}"


@case("findings_index 只收有 id 的 finding")
def t_findings_index():
    led = {"findings": [{"id": "F-001", "fingerprint": "req#1", "hypotheses": "H-01", "host": "h"},
                         {"id": "", "fingerprint": "req#2"},
                         {"fingerprint": "req#3"}]}
    idx = L.findings_index(led)
    assert set(idx) == {"F-001"}, f"索引收了无 id 条目：{sorted(idx)}"
    assert idx["F-001"]["hypotheses"] == "H-01", f"索引字段错：{idx['F-001']}"


@case("E24 与 S26 同判据：同一批 CP5 条目两路径判同结论")
def t_e24_s26_same():
    """E 段（Markdown）与 S 段（结构化）喂同一份索引 + 同一原语 → 结论集必须相同。

    这是「同一门禁两路径禁各写一遍」的守卫：两处各写一套必然漂移（漂移方向通常是
    E 段更严或更松，表现为同一台账两套结论）。
    """
    import verify_ledger as V
    idx = _fidx(("F-001", "req#27 reqhash:abc123", "H-01"))
    entries = [
        {"obj": "有落点", "status": "已证实（F-001）", "hypothesis": "", "source": "表外"},
        {"obj": "无落点", "status": "已证实", "hypothesis": "", "source": "表外"},
    ]
    s_anchors = [L.cp5_trace_anchors(e, idx)[0] for e in entries]
    assert s_anchors[0] and not s_anchors[1], f"S 侧锚点错：{s_anchors}"
    # E 侧：从 Markdown 行抽行后喂同一原语
    md = ["| 对象/流 | 来源 | 假设 | 业务推理链(因→果,≥20字) | 状态 |",
          "| --- | --- | --- | --- | --- |",
          "| 有落点 | 表外 |  | 这是一条足够长的业务推理链因→果因果句描述 | 已证实（F-001） |",
          "| 无落点 | 表外 |  | 这是一条足够长的业务推理链因→果因果句描述 | 已证实 |"]
    rows = V._cp5_rows(md)
    assert [r["obj"] for r in rows] == ["有落点", "无落点"], f"E 侧行抽取错：{rows}"
    assert rows[0]["status"] == "已证实（F-001）", f"E 侧状态列取错：{rows[0]}"
    e_anchors = [L.cp5_trace_anchors(r, idx)[0] for r in rows]
    assert e_anchors == s_anchors, f"两路径判据漂移：E={e_anchors} S={s_anchors}"


@case("E 侧 CP5 状态列按表头名定位（不吃推理链）")
def t_cp5_state_col():
    """状态列为空时若取「最后一个非空列」，会把推理链当状态读 → 结论态判定直接失效。"""
    import verify_ledger as V
    md = ["| 对象/流 | 来源 | 假设 | 业务推理链(因→果,≥20字) | 状态 |",
          "| --- | --- | --- | --- | --- |",
          "| 空状态 | 表外 |  | 这是一条足够长的业务推理链因→果因果句描述 |  |"]
    rows = V._cp5_rows(md)
    assert rows[0]["status"] == "", f"空状态列被填成了别的列：{rows[0]}"
    assert rows[0]["chain"].startswith("这是一条"), f"推理链列取错：{rows[0]}"


def main():
    print("=" * 78)
    fails = []
    for name, fn in CASES:
        try:
            fn()
            print(f"  PASS  {name}")
        except AssertionError as e:
            fails.append((name, str(e)))
            print(f"  FAIL  {name}\n        {e}")
        except Exception as e:                                 # noqa: BLE001
            fails.append((name, f"{type(e).__name__}: {e}"))
            print(f"  ERROR {name}\n        {type(e).__name__}: {e}")
    print("=" * 78)
    print(f"合计: {len(CASES)} 项 · PASS {len(CASES) - len(fails)} · FAIL {len(fails)}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
