# -*- coding: utf-8 -*-
"""anchor_hint.py 回归测试（改 anchor_hint.py / class_name_index 后必跑）。

这个工具**没有门禁效力**（只提示、不写入），但正因为不会拦任何东西，它的错会以最糟的
方式传播：给出**看起来权威的候选锚点**，人照抄进类台账后 S28 变绿，而抄的是一个错的
`req#`——把「不可复核的已测」升级成「看似可复核的已测」，比原来更危险。

故本测试把三条守卫的正反两面都固化：

  A1  `anchors_in` 抽 `req#N` 与严格指纹，去重保序
  A2  只抽「可重放」形态：裸响应码 / 裸哈希不算锚点
  A3  类台账 tested 无锚点 → 列入；有锚点 → 不列
  A4  `not_tested` 条目不列入（那是 S6 的归因问题，不是缺锚点）
  A5  等值匹配：假设「类」== 类台账 cls → 给出候选锚点
  A6  共享 token（`logic_vuln` 被两条类台账共享）不作类标识 → 不产生候选（防误配）
  A7  候选为空时给出 loose 线索并标注「未按类匹配」
  A8  只读：全程不改 ledger.json（工具跑完文件字节不变）
  A9  CLI：目录无 ledger.json → 退出 2 + 明确提示
"""
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import anchor_hint as AH   # noqa: E402
import ledgerlib as L      # noqa: E402

fails = []
_total = [0]


def check(cond, msg, detail=""):
    _total[0] += 1
    print(("  PASS  " if cond else "  FAIL  ") + msg)
    if not cond:
        fails.append(msg)
        if detail:
            print("        明细：" + str(detail)[:500])


def _asset(cls_entries, hyps, host="probe.example.com"):
    """`class_ledger` 的条目形态是 `{"tested": [dict], "not_tested": [dict]}`（不是
    `(kind, dict)` 元组）——喂错形态会让 `class_entries` 直接 AttributeError。"""
    return {"host": host, "status": "[~]",
            "class_ledger": {"tested": [e for k, e in cls_entries if k == "tested"],
                             "not_tested": [e for k, e in cls_entries if k == "not_tested"]},
            "hypotheses": hyps}


def _t(cls, pb, result):
    return ("tested", {"cls": cls, "playbook": pb, "result": result})


def _n(cls, reason=""):
    return ("not_tested", {"cls": cls, "playbook": "", "reason": reason or "需凭证"})


print("=" * 78)
print("A1 anchors_in：抽 req# 与指纹，去重保序")
got = AH.anchors_in("已排除（req#40 与 req#12 同响应体；reqhash:abcd1234）")
check(got[0] == "req#40" and got[1] == "req#12" and len(got) == 3,
      "A1 req#40/req#12 保序 + reqhash 收入（共 3 个）", got)
got_dup = AH.anchors_in("req#40 复测 req#40")
check(got_dup == ["req#40"], "A1 重复 req# 去重", got_dup)

print("A2 只认可重放形态：裸响应码 / 裸哈希不算")
check(AH.anchors_in("已排除（405）") == [], "A2 `已排除（405）` 抽不出锚点")
check(AH.anchors_in("已排除（响应体 sha256 短哈希 ab12cd）") == [],
      "A2 裸短哈希不算（必须 `reqhash:`/`sha256:` 前缀形态）")

_row_ok = [("tested", {"cls": "cors", "playbook": "logic_vuln",
                       "result": "已排除（CLEAN，req#52）"}),
           ("tested", {"cls": "open-redirect", "playbook": "logic_vuln",
                       "result": "已排除（白名单有效）"}),
           ("not_tested", {"cls": "bola", "playbook": "", "reason": "需凭证"})]
_asset_ok = _asset(_row_ok, [{"id": "L-01", "kind": "开放重定向", "class": "open-redirect",
                              "status": "已排除（白名单有效；req#30）",
                              "channel": "A", "source": "形态表"}])
_rows = AH.hint_asset(_asset_ok, [])
names = [r["cls"] for r in _rows]
print("A3 只列 tested 且无锚点的条目")
check("cors" not in names, "A3 有 req#52 的 `cors` 不列入", names)
check("open-redirect" in names, "A3 无锚点的 `open-redirect` 列入", names)
print("A4 not_tested 不列入（归因问题归 S6）")
check("bola" not in names, "A4 `not_tested` 的 `bola` 不列入", names)
print("A5 等值匹配：假设「类」== 类台账 cls → 给出候选")
_or = [r for r in _rows if r["cls"] == "open-redirect"][0]
check(_or["candidates"] and _or["candidates"][0]["anchors"] == ["req#30"],
      "A5 候选取自假设 L-01 的 req#30", _or["candidates"])

print("A6 共享 token 不作类标识（`logic_vuln` 被两条共享 → 不索引）")
_shared = _asset([_t("cors", "logic_vuln", "已排除（req#52）"),
                  _t("open-redirect", "logic_vuln", "已排除（白名单有效）"),
                  _t("security-headers", "logic_vuln", "已排除（头齐全）")],
                 [{"id": "L-09", "kind": "随便", "class": "logic_vuln",
                   "status": "已排除（req#77）", "channel": "A", "source": "形态表"}])
_srows = AH.hint_asset(_shared, [])
_any_cand = [c for r in _srows for c in r["candidates"]]
check(not _any_cand, "A6 假设填共享 token `logic_vuln` 时不给任何候选（否则 req#77 会被"
                     "灌给三条不同的类）", _srows)
_idx = L.class_name_index(L.class_entries(_shared["class_ledger"]))
check("logicvuln" not in _idx and "cors" in _idx,
      "A6 class_name_index 排除高频 token、保留唯一标识", sorted(_idx))

print("A7 无候选时给 loose 线索（明确标注未按类匹配）")
_a7 = _asset([_t("user-enumeration", "logic_vuln", "已排除（无可复核锚点）")],
             [{"id": "L-04", "kind": "用户枚举", "class": "user-enumeration-foo",
               "status": "已排除（req#58）", "channel": "A", "source": "形态表"}])
_r7 = AH.hint_asset(_a7, [])
check(_r7 and not _r7[0]["candidates"] and _r7[0]["loose"],
      "A7 类名不精确匹配 → candidates 空、loose 非空", _r7)
txt7 = AH.render([{"host": "h.example.com", "status": "[~]", "rows": _r7}])
check("未按类匹配" in txt7, "A7 渲染文本明确标注「未按类匹配」", txt7[:120])

print("A8 只读：跑完 ledger.json 字节不变")
_tmp = Path(tempfile.mkdtemp(prefix="ah_t_"))
try:
    lg8 = {"schema": L.LEDGER_SCHEMA, "title": "t", "assets": [
        _asset([_t("open-redirect", "logic_vuln", "已排除（白名单有效）")],
               [{"id": "L-01", "kind": "开放重定向", "class": "open-redirect",
                 "status": "已排除（req#30）", "channel": "A", "source": "形态表"}])]}
    (_tmp / "ledger.json").write_text(json.dumps(lg8, ensure_ascii=False), encoding="utf-8")
    before = (_tmp / "ledger.json").read_bytes()
    AH.collect(_tmp)
    after = (_tmp / "ledger.json").read_bytes()
    check(before == after, "A8 工具跑完 ledger.json 逐字节未变")
    print("A9 CLI：无 ledger.json → 退出 2")
    empty = Path(tempfile.mkdtemp(prefix="ah_e_"))
    try:
        r = subprocess.run([sys.executable, str(Path(HERE) / "anchor_hint.py"), str(empty)],
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        check(r.returncode == 2 and "ledger.json" in (r.stdout + r.stderr),
              "A9 无台账 → 退 2 且提示先跑 import_ledger",
              f"rc={r.returncode} out={(r.stdout + r.stderr)[:200]}")
    finally:
        import shutil
        shutil.rmtree(empty, ignore_errors=True)
finally:
    import shutil
    shutil.rmtree(_tmp, ignore_errors=True)

# ---- CP5 表外条目（S26/E24 同源）：同一病根，不许只覆盖类台账 ----
_CP5_MISS = {"host": "probe.example.com", "status": "[x]",
             "class_ledger": {"tested": [], "not_tested": []},
             "hypotheses": [{"id": "L-01", "kind": "空名 cookie 注入", "class": "",
                             "status": "已证实（req#25）", "channel": "表外"}],
             "cp5": [{"obj": "空名 cookie 注入", "source": "表外",
                      "hypothesis": "Set-Cookie 空名可被注入", "chain": "若响应头可注入则…",
                      "status": "已证实"}]}

print("A10 CP5 命中态无可追溯落点 → 列入（与类台账同等对待）")
_r10 = AH.hint_asset(_CP5_MISS, [], fidx={})
check(len(_r10) == 1 and _r10[0].get("kind") == "cp5",
      "A10 CP5 条目无可追溯落点 → kind=cp5 列入", _r10)
check(bool(_r10 and _r10[0]["candidates"]),
      "A10 等值匹配到同名假设 → 给出候选锚点", _r10)

print("A11 fidx 缺省 → 跳过 CP5 段（老调用方行为不变）")
check(AH.hint_asset(_CP5_MISS, []) == [],
      "A11 不传 fidx 时 CP5 段不参与（向后兼容）")

print("A12 CP5 条目已带可重放锚点 → 不列入（只报缺口不报合格项）")
_ok = {"host": "probe.example.com", "status": "[x]",
       "class_ledger": {"tested": [], "not_tested": []}, "hypotheses": [],
       # 锚点只认 **status** 字段（`chain` 是业务推理，不是结论载体——判据不看它）
       "cp5": [{"obj": "空名 cookie 注入", "source": "表外", "hypothesis": "h",
                "chain": "若响应头可注入则…", "status": "已证实（req#25 已复现）"}]}
check(AH.hint_asset(_ok, [], fidx={}) == [],
      "A12 status 带 req# → 视为可追溯，不列入")

print("A13 渲染把两类分开报数（只报合计会让人以为另一类已干净）")
_txt = AH.render([{"host": "probe.example.com", "status": "[x]",
                   "rows": [{"kind": "class", "cls": "cors", "playbook": "",
                             "result": "已排除", "candidates": [], "loose": []},
                            {"kind": "cp5", "cls": "空名 cookie", "playbook": "",
                             "result": "已证实", "candidates": [], "loose": []}]}])
check("类台账 tested 1 条" in _txt and "CP5 表外条目「已证实」1 条" in _txt,
      "A13 标题行分别报两类计数", _txt[:200])
check("〔表外〕" in _txt and "〔类台账〕" in _txt,
      "A13 每条带来源标记", _txt[:400])

print("=" * 78)
n = _total[0]
print(("全部通过 ✅" if not fails else "失败用例：%s" % fails) + f"   （{n - len(fails)}/{n}）")
sys.exit(0 if not fails else 1)
