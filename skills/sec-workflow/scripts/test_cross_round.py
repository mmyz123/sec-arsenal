# -*- coding: utf-8 -*-
"""cross_round.py 回归测试（改 cross_round.py 后必跑）。

背景：跨轮检查的对齐键与形态守卫全是「实测校准」的产物——三条更直觉的对齐方式
（obj 全文归一 / 类名归一 / 假设 URL）都被真实台账否决过。这些校准没有测试兜住
就会在下一次「顺手放宽」时静默失效，而失效方向是**全绿**（不报 = 看起来没问题），
比误报更危险。故本测试把每条守卫的**正反两面**都固化：

  T1  CR1 对象级互斥（SAFE→VIOLATED）报出
  T2  CR1 分级：[x] 资产 → FAIL、[~] 资产 → WARN
  T3  T1 的对照组：两轮同态不报
  T4  一轮全为未测态 → 不判矛盾（上轮没测出、本轮测出是进步）
  T5  通配路径不与具体路径配对（`/portal/*` vs `/portal/frm`）
  T6  同轮内自相矛盾（同路径既 SAFE 又 VIOLATED）不判跨轮（那是 S2/S3 的活）
  T7  CR2 类级互斥（同 playbook 已排除→已证实）报出
  T8  T7 的对照组：一侧为 not_tested/untestable → 不判矛盾
  T9  对齐键核心：obj 命名完全不同、仅 URL 路径相同 → 仍能配对（CR1 报出）
  T10 翻转说明落在**同一文本单元**（该矩阵行证据）→ 豁免
  T11 翻转说明落在**别的**单元（revisit）而该行证据无说明 → 仍报（防宽豁免归零）
  T12 CR3 上轮 not_tested 的类本轮消失 → WARN
  T13 CR3 本轮以 tested 承接 → 不报
  T14 CR4 自称「无历史基线」且存在前轮 → WARN
  T15 无共同 host 的两轮 → 静默（不产噪声行）
  T16 路径过短（`/api`）不作对齐键
  T17 无 playbook 名的类条目（纯中文改名）不作 CR2/CR3 对齐键
  T23 CR5 上轮无复测态 → 明说「回归判据不可用」（不静默降级成普通重复）
  T24 CR6 上轮未测项本轮消失 → WARN（未测项不能靠「不提」消失）
  T25 CR6 补齐率是读数（PASS + 百分比，不出红黄）
  T26 CR6 通配对象名不作对齐单元
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cross_round as CR  # noqa: E402

fails = []
_total = [0]


def check(cond, msg, detail=""):
    # 计数由调用处自增：断言总数不写死数字（曾手写 TOTAL=17、实际 21 条 check 调用，
    # 末尾却打印「17/17 全过」——目测计数必错的又一例）。
    _total[0] += 1
    print(("  PASS  " if cond else "  FAIL  ") + msg)
    if not cond:
        fails.append(msg)
        if detail:
            print("        明细：" + str(detail)[:500])


ROLES = ["匿名", "低权", "自己", "他人", "管理员"]


def cells(anon="", **kw):
    d = {r: {"state": "", "evidence": None} for r in ROLES}
    d["匿名"] = {"state": anon, "evidence": None}
    for k, v in kw.items():
        d[k] = {"state": v, "evidence": None}
    return d


def row(obj, anon="", evidence=None, **kw):
    return {"obj": obj, "cells": cells(anon, **kw), "evidence": evidence}


def asset(host, rows=None, status="[x]", cl=None, revisit="", note=""):
    return {"host": host, "status": status, "roles": ROLES,
            "matrix": rows or [], "class_ledger": cl or {},
            "revisit": revisit, "note": note}


def cl_tested(cls, pb, result):
    return {"kind": "tested", "segs": [cls, pb, result], "cls": cls,
            "playbook": pb, "result": result, "reason": ""}


def cl_nt(cls, pb, reason):
    return {"kind": "not_tested", "segs": [cls, pb, "reason:" + reason], "cls": cls,
            "playbook": pb, "result": "", "reason": reason}


def led(*assets):
    return {"schema": "x", "assets": list(assets)}


def run(prev, cur):
    items, n = CR.compare(prev, cur, "old", "new")
    return items, n


def ids(items, level=None):
    return [i for i in items if level is None or i["level"] == level]


print("[T1/T2/T3] CR1 对象级互斥 + 分级 + 对照组")
# T1/T2：同一路径，旧 SAFE → 新 VIOLATED
p = led(asset("a.com", [row("/api/order/detail", "SAFE req#1 sha256:aa11bb")]))
c_same = led(asset("a.com", [row("/api/order/detail", "SAFE req#2 sha256:cc22dd")]))
it, n = run(p, c_same)
check(n == 1 and not [i for i in it if i["level"] in ("FAIL", "WARN")],
      "T3 两轮同态 SAFE→SAFE 不报", it)

c_x = led(asset("a.com", [row("/api/order/detail", "VIOLATED req#9 sha256:ee33ff")],
                status="[x]"))
it, _ = run(p, c_x)
cr1 = [i for i in it if i["id"] == "CR1" and i["level"] in ("FAIL", "WARN")]
check(len(cr1) == 1 and cr1[0]["level"] == "FAIL",
      "T2 [x] 资产互斥 → FAIL", it)
check(cr1 and "/api/order/detail" in cr1[0]["msg"],
      "T1 报出时点明具体路径", cr1)

c_x2 = led(asset("a.com", [row("/api/order/detail", "VIOLATED req#9")], status="[~]"))
it, _ = run(p, c_x2)
cr1 = [i for i in it if i["id"] == "CR1" and i["level"] in ("FAIL", "WARN")]
check(len(cr1) == 1 and cr1[0]["level"] == "WARN",
      "T2 [~] 资产互斥 → WARN（未交付还来得及改）", it)

print("[T4/T5/T6/T16] 形态守卫：不该报的四种情形")
# T4：旧轮该路径全是未测态 → 不当矛盾
p_nt = led(asset("b.com", [row("/api/user/profile", "blocked(需凭证)")]))
c_v = led(asset("b.com", [row("/api/user/profile", "VIOLATED req#5")]))
it, _ = run(p_nt, c_v)
check(not [i for i in it if i["level"] in ("FAIL", "WARN")],
      "T4 旧轮全未测 → 不判矛盾（本轮测出是进步）", it)

# T5：通配路径不得与具体路径配对
p_w = led(asset("c.com", [row("/portal/*", "SAFE req#1")]))
c_w = led(asset("c.com", [row("/portal/frm", "VIOLATED req#2")]))
it, n = run(p_w, c_w)
check(not [i for i in it if i["level"] in ("FAIL", "WARN")],
      "T5 通配路径 `/portal/*` 不与 `/portal/frm` 配对", it)
check(CR.obj_paths("/portal/*") == set(), "T5 通配路径被 `obj_paths` 丢弃",
      CR.obj_paths("/portal/*"))

# T6：同轮内既 SAFE 又 VIOLATED → 不判跨轮（S2/S3 的活）
p_mix = led(asset("d.com", [row("/api/a/detail", "SAFE req#1", 他人="SAFE req#2")]))
c_mix = led(asset("d.com", [row("/api/a/detail", "SAFE req#3", 他人="VIOLATED req#4")]))
it, _ = run(p_mix, c_mix)
check(not [i for i in it if i["level"] in ("FAIL", "WARN")],
      "T6 同轮内自相矛盾的路径不判跨轮", it)

# T16：过短路径不作对齐键
check(CR.obj_paths("/api") == set(), "T16 `/api` 过短被丢弃", CR.obj_paths("/api"))
check(CR.obj_paths("/api/users/list") == {"/api/users/list"},
      "T16 正常路径被保留", CR.obj_paths("/api/users/list"))

print("[T7/T8/T17] CR2 类级互斥 + 守卫")
p_c = led(asset("e.com", cl={"tested": [cl_tested("越权面", "idor-broken-object-authorization",
                                                "已排除(req#3 403)")]}))
c_c = led(asset("e.com", cl={"tested": [cl_tested("越权面", "idor-broken-object-authorization",
                                                  "已证实(req#8 越权成立)")]}))
it, _ = run(p_c, c_c)
cr2 = [i for i in it if i["id"] == "CR2"]
check(any(i["level"] == "FAIL" for i in cr2),
      "T7 同 playbook 已排除→已证实 → CR2 FAIL", it)

# T8：一侧为 not_tested/untestable → 不判矛盾
p_nt2 = led(asset("f.com", cl={"not_tested": [cl_nt("越权面",
                                                   "idor-broken-object-authorization",
                                                   "需凭证")]}))
c_ok = led(asset("f.com", cl={"tested": [cl_tested("越权面",
                                                  "idor-broken-object-authorization",
                                                  "已证实(req#8)")]}))
it, _ = run(p_nt2, c_ok)
check(not [i for i in it if i["id"] == "CR2" and i["level"] in ("FAIL", "WARN")],
      "T8 上轮 not_tested → 本轮已证实不判矛盾（补测成果）", it)

# T17：无 playbook 名的条目（只有中文类名）不作对齐键
# 两段式 `类|结果`（真实 src6 形态）——playbook 字段空，只有中文类名可读
p_cn = led(asset("g.com", cl={"tested": [
    {"kind": "tested", "segs": ["会话码有效后功能面", "已排除(req#1)"],
     "cls": "会话码有效后功能面", "playbook": "", "result": "已排除(req#1)", "reason": ""}]}))
c_cn = led(asset("g.com", cl={"tested": [
    {"kind": "tested", "segs": ["会话管理", "已证实(req#2)"],
     "cls": "会话管理", "playbook": "", "result": "已证实(req#2)", "reason": ""}]}))
it, _ = run(p_cn, c_cn)
check(not [i for i in it if i["id"] == "CR2" and i["level"] in ("FAIL", "WARN")],
      "T17 无 playbook 名的中文条目改名不报（不可判不假报）", it)

print("[T9] 对齐键核心：obj 命名不同、仅路径相同仍能配对")
p_n1 = led(asset("h.com", [row("/check_access_key?key=111-111-111（错码·有效格式）",
                               "SAFE(无枚举 oracle) req#41")]))
c_n2 = led(asset("h.com", [row("access key 校验端点 /check_access_key", "VIOLATED req#88")],
                 status="[x]"))
it, n = run(p_n1, c_n2)
cr1 = [i for i in it if i["id"] == "CR1" and i["level"] in ("FAIL", "WARN")]
check(n == 1 and len(cr1) == 1 and "check_access_key" in cr1[0]["msg"],
      "T9 两轮 obj 措辞完全不同，靠 URL 路径对齐仍报出互斥", it)

print("[T10/T11] 翻转说明的单元粒度")
# T10：说明与冲突行同单元 → 豁免
c_note = led(asset("h.com",
                   [row("access key 校验端点 /check_access_key", "VIOLATED req#88",
                        evidence="上轮判 SAFE 的依据是两个无效输入同响应，本次补测"
                                 "有效格式码，故改判 VIOLATED")],
                   status="[x]"))
it, _ = run(p_n1, c_note)
check(not [i for i in it if i["id"] == "CR1" and i["level"] in ("FAIL", "WARN")],
      "T10 该行证据里交代了改判依据 → 豁免", it)

# T11：说明散落在资产级 revisit（别处），该行证据无说明 → 仍报
c_loose = led(asset("h.com",
                    [row("access key 校验端点 /check_access_key", "VIOLATED req#88")],
                    status="[x]",
                    revisit="上轮对本资产结论偏保守，本轮整体重测"))
it, _ = run(p_n1, c_loose)
cr1 = [i for i in it if i["id"] == "CR1" and i["level"] in ("FAIL", "WARN")]
check(len(cr1) == 1,
      "T11 说明只在别的单元（revisit）→ 不算交代该路径的翻转（防宽豁免归零）", it)

print("[T12/T13] CR3 未测项静默消失")
p_g = led(asset("i.com", cl={"not_tested": [cl_nt("缓存面", "web-cache-deception",
                                                   "需构造 Host 对比")]}))
c_gone = led(asset("i.com", cl={"tested": [cl_tested("响应头面", "security-headers",
                                                     "已排除(req#2)")]}))
it, _ = run(p_g, c_gone)
cr3 = [i for i in it if i["id"] == "CR3"]
check(any(i["level"] == "WARN" and "web-cache-deception" in i["msg"] for i in cr3),
      "T12 上轮未测的类本轮消失 → CR3 WARN 点名 playbook", it)

c_carry = led(asset("i.com", cl={
    "tested": [cl_tested("缓存面", "web-cache-deception", "已排除(req#7)")]}))
it, _ = run(p_g, c_carry)
check(not [i for i in it if i["id"] == "CR3" and i["level"] == "WARN"],
      "T13 本轮以 tested 承接 → 不报", it)

print("[T14] CR4 假「无历史基线」声明")
p_h = led(asset("j.com", [row("/a/b/page", "SAFE req#1")]))
c_h = led(asset("j.com", [row("/a/b/page", "SAFE req#2")],
                revisit="endpoint_diff 首测，无历史基线（留待下轮）"))
it, _ = run(p_h, c_h)
check(any(i["id"] == "CR4" and i["level"] == "WARN" for i in it),
      "T14 存在更早台账却自称「无历史基线」→ CR4 WARN", it)
it, _ = run(led(), c_h)
check(not [i for i in it if i["id"] == "CR4"],
      "T14 前轮无该资产时不报（真首测）", it)

print("[T15] 无共同 host → 静默")
it, n = run(led(asset("k1.com", [row("/x/y", "SAFE req#1")])),
            led(asset("k2.com", [row("/x/y", "VIOLATED req#2")])))
check(n == 0 and it == [], "T15 无共同 host 返回空（不产噪声行）", it)

print("[T18-T22] CR5 finding 跨轮重复 / 回归")
# 对齐键 = host + 路径 + 稳定类标（CWE 优先，否则「类型」严格归一全等）。三组正反例
# 锁住「不做关键词族归类」这条：类型措辞不同即视为不同 finding（宁漏不误）。
def _f(host, kind, ep, cwe="", retest=""):
    return {"id": "F-001", "host": host, "kind": kind, "endpoint": ep,
            "cwe": cwe, "retest": retest, "fingerprint": "req#1 reqhash:aa11bb"}


def _led_f(a, fnds):
    d = led(a)
    d["findings"] = fnds
    return d


p_r = _led_f(asset("r.com", [row("/api/order/detail", "SAFE req#1")]),
             [_f("r.com", "缺 HSTS", "/api/order/detail", "CWE-319")])
c_r = _led_f(asset("r.com", [row("/api/order/detail", "SAFE req#2")]),
             [_f("r.com", "缺 HSTS", "/api/order/detail", "CWE-319")])
it, _ = run(p_r, c_r)
cr5 = [i for i in it if i["id"] == "CR5"]
check(len(cr5) == 1 and cr5[0]["level"] == "WARN" and "100%" in cr5[0]["msg"],
      "T18 同一 finding 跨轮重复 → CR5 WARN + 重复率", cr5)

p_fixed = _led_f(asset("r.com", [row("/api/order/detail", "SAFE req#1")]),
                 [_f("r.com", "缺 HSTS", "/api/order/detail", "CWE-319", "已修复（req#1 reqhash:aa11bb）")])
c_back = _led_f(asset("r.com", [row("/api/order/detail", "SAFE req#2")]),
                [_f("r.com", "缺 HSTS", "/api/order/detail", "CWE-319")])
it, _ = run(p_fixed, c_back)
cr5 = [i for i in it if i["id"] == "CR5"]
check(any(i["level"] == "FAIL" for i in cr5),
      "T19 上轮已修复、本轮又出现却未记「已复现」→ CR5 FAIL（回归未记账）", cr5)

c_re = _led_f(asset("r.com", [row("/api/order/detail", "SAFE req#2")]),
              [_f("r.com", "缺 HSTS", "/api/order/detail", "CWE-319",
                  "已复现（上轮 req#1 记为已修复，本轮 req#2 同样缺 HSTS）")])
it, _ = run(p_fixed, c_re)
cr5 = [i for i in it if i["id"] == "CR5"]
check(not [i for i in cr5 if i["level"] == "FAIL"],
      "T20 本轮记「已复现」并指向旧轮 → 不报 FAIL（回归已记账）", cr5)

c_kind = _led_f(asset("r.com", [row("/api/order/detail", "SAFE req#2")]),
                [_f("r.com", "CSP 过宽", "/api/order/detail", "CWE-693")])
it, _ = run(p_r, c_kind)
check(not [i for i in it if i["id"] == "CR5" and i["level"] in ("FAIL", "WARN")],
      "T21 同类标不同（CWE-319 vs CWE-693）→ 不配对（不做关键词族归类）", it)

c_nopath = _led_f(asset("r.com", [row("/api/order/detail", "SAFE req#2")]),
                  [_f("r.com", "缺 HSTS", "前端 bundle", "CWE-319")])
it, _ = run(p_r, c_nopath)
check(not [i for i in it if i["id"] == "CR5" and i["level"] in ("FAIL", "WARN")],
      "T22 无路径信号的 finding 不作键（宁可漏判）", it)

# T23：上轮无复测态 → 回归判据**不可达**，必须显式说「不可用」而不是混进「跨轮重复」
p_nr = _led_f(asset("s.com", [row("/api/order/detail", "SAFE req#1")]),
              [_f("s.com", "缺 HSTS", "/api/order/detail", "CWE-319")])
c_nr = _led_f(asset("s.com", [row("/api/order/detail", "SAFE req#2")]),
              [_f("s.com", "缺 HSTS", "/api/order/detail", "CWE-319")])
it, _ = run(p_nr, c_nr)
cr5 = [i for i in it if i["id"] == "CR5"]
check(len(cr5) == 1 and "不可用" in cr5[0]["msg"] and "重复" in cr5[0]["msg"],
      "T23 上轮无复测列 → CR5 明说「回归判据不可用」（不静默降级成普通重复）", cr5)

print("[T24-T26] CR6 未测项补齐率 / 消失")
# T24：上轮未测的格本轮整行消失 → WARN（未测项不能靠「不提」消失）
p_u = led(asset("u.com", [row("/api/user/list", "blocked(需凭证)"),
                          row("/api/order/list", "blocked(需凭证)")]))
c_u = led(asset("u.com", [row("/api/user/list", "SAFE req#3 sha256:aa11bb")]))
it, _ = run(p_u, c_u)
cr6 = [i for i in it if i["id"] == "CR6"]
check(len(cr6) == 1 and cr6[0]["level"] == "WARN" and "/api/order/list" in cr6[0]["msg"],
      "T24 未测项在台账里消失 → CR6 WARN 且点名对象", cr6)

# T25：补齐率是读数——补了就给 PASS + 百分比（不出红黄）。
# 夹具只让「匿名」格未测（其余角色 SAFE）：CR6 按**格**计数，不是按行——
# 一行里只有一个格没测，补上它就是 1/1 的补齐，而不是「整行算一个」。
def rows_anon_only(obj, anon):
    c = {r: {"state": "SAFE req#9 sha256:bb22cc", "evidence": None} for r in ROLES}
    c["匿名"] = {"state": anon, "evidence": None}
    return {"obj": obj, "cells": c, "evidence": None}


p_c = led(asset("w.com", [rows_anon_only("/api/user/list", "blocked(需凭证)"),
                          rows_anon_only("/api/order/list", "blocked(需凭证)")]))
c_c = led(asset("w.com", [rows_anon_only("/api/user/list", "SAFE req#3 sha256:aa11bb"),
                          rows_anon_only("/api/order/list", "blocked(需凭证)")]))
it, _ = run(p_c, c_c)
cr6 = [i for i in it if i["id"] == "CR6"]
check(len(cr6) == 1 and cr6[0]["level"] == "PASS" and "50%" in cr6[0]["msg"],
      "T25 补一半（按格计数）→ CR6 PASS 且报 50%（管理读数不出红黄）", cr6)

# T26：通配对象名不作对齐单元（`/portal/*` 与具体对象无从配对，否则天天报「消失」）
p_w2 = led(asset("v.com", [row("/portal/*", "blocked(需凭证)")]))
c_w2 = led(asset("v.com", [row("/portal/frm", "SAFE req#4 sha256:aa11bb")]))
it, _ = run(p_w2, c_w2)
check(not [i for i in it if i["id"] == "CR6"],
      "T26 通配对象名不作 CR6 对齐单元（不产「未测项消失」假信号）", it)

print("=" * 60)
print("结果：%d/%d 命中" % (_total[0] - len(fails), _total[0]))
if fails:
    print("失败用例：", fails)
    sys.exit(1)
print("全部通过 ✅")
