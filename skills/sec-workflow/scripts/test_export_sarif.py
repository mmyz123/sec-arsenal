# -*- coding: utf-8 -*-
"""export_sarif.py 回归测试（改 export_sarif.py 后必跑）。

SARIF 的三处「一改就静默失效、且失效方向是全绿」的地方，各配正反例：
  ① `ruleId` 必须在 `rules` 里存在且 `ruleIndex` 指向它（CI 按规则聚合，指错就归错类）；
  ② `partialFingerprints` 必须**跨轮稳定**（含 req#/编号就逐轮变，去重直接失效）；
  ③ `level` 只把「严重/高」给 `error`——把「中」也升 error 会让 CI 恒红，等于没有门禁。
另外锁住「本地化字段不留自由文本」：CWE 走 `properties.cwe`、CVSS 只认向量。

  T1  基本形态：version / $schema / runs[0].results 条数
  T2  ruleId ↔ rules ↔ ruleIndex 三方一致
  T3  level 映射：严重→error、中→warning、低→note、未标注→warning
  T4  指纹跨轮稳定（req#/finding 编号变化不影响）
  T5  指纹含类型：同端点不同类 → 不同指纹
  T6  指纹无路径信号时退回端点原文（不崩、不空）
  T7  CWE 落 properties.cwe 与 rules[].properties.cwe
  T8  CVSS 只认向量：向量进 properties.cvss，裸分数不进
  T9  复测态进 properties.retest，值域外不写
  T10 validate 能抓到缺指纹 / 悬空 ruleId / 非法 level
  T11 无 findings 时生成合法空 runs（不报错）
  T12 baselineState：新问题 new / 同指纹不变 unchanged / 改级别 updated
  T13 基线对比统计 fixed（基线有、本次无 = 已修）
  T14 基线不可读**不许兜底**（CLI 直接退出 1，不生成「看起来正常」的 sarif）
  T15 rules[].properties.tags 含 `security`（GitHub code scanning 靠它归类安全告警）
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import export_sarif as S  # noqa: E402

fails = []
_total = [0]


def check(cond, msg, detail=""):
    _total[0] += 1
    print(("  PASS  " if cond else "  FAIL  ") + msg)
    if not cond:
        fails.append(msg)
        if detail:
            print("        明细：" + str(detail)[:500])


def f(fid="F-001", host="a.com", kind="缺 HSTS", ep="/api/x/y",
      sev="中", cwe="CWE-319", cvss="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
      retest="", fp="req#1 reqhash:aa11bb"):
    return {"id": fid, "host": host, "kind": kind, "endpoint": ep,
            "severity": sev, "cwe": cwe, "cvss": cvss, "retest": retest,
            "fingerprint": fp, "status": "已验证", "hypotheses": "H-01"}


def build(fnds):
    return S.build({"findings": fnds, "fnd_cols": []})


print("[T1/T2] 基本形态与 rule 关联")
j = build([f()])
run = j["runs"][0]
check(j["version"] == "2.1.0" and j["$schema"] and len(run["results"]) == 1,
      "T1 version/$schema/results 齐备")
r0 = run["results"][0]
check(r0["ruleId"] in {x["id"] for x in run["tool"]["driver"]["rules"]}
      and run["tool"]["driver"]["rules"][r0["ruleIndex"]]["id"] == r0["ruleId"],
      "T2 ruleId ↔ rules ↔ ruleIndex 三方一致", (r0["ruleId"], r0["ruleIndex"]))

print("[T3] level 映射")
lv = [S.sarif_level(x) for x in ("严重", "高", "中", "中低", "低", "")]
check(lv[0] == "error" and lv[1] == "error", "T3 严重/高 → error", lv)
check(lv[2] == "warning" and lv[3] == "warning",
      "T3 中/中低 → warning（不升 error，否则 CI 恒红）", lv)
check(lv[4] == "note" and lv[5] == "warning",
      "T3 低 → note、未标注 → warning（不静默成 note）", lv)

print("[T4/T5/T6] 去重指纹")
fp1 = S.fingerprint(f(fp="req#1 reqhash:aa11bb"))
fp2 = S.fingerprint(f(fp="req#77 reqhash:ffffffff", fid="F-099"))
check(fp1 == fp2, "T4 指纹跨轮稳定（req#/编号变化不影响）", (fp1, fp2))
check(S.fingerprint(f(kind="缺 CSP")) != fp1,
      "T5 同端点不同类 → 不同指纹（只按路径去重会把两条并成一条）")
check(bool(S.fingerprint(f(ep="前端 bundle"))),
      "T6 无路径信号退回端点原文（不崩不空）")

print("[T7/T8/T9] 本地化字段结构化")
rule = run["tool"]["driver"]["rules"][0]
check(r0["properties"].get("cwe") == ["CWE-319"]
      and rule.get("properties", {}).get("cwe") == ["CWE-319"],
      "T7 CWE 进 properties.cwe 与 rules[].properties.cwe", r0["properties"])
check(r0["properties"].get("cvss", {}).get("vector", "").startswith("CVSS:3.1/"),
      "T8 向量进 properties.cvss", r0["properties"].get("cvss"))
j2 = build([f(cvss="7.5")])
check("cvss" not in j2["runs"][0]["results"][0]["properties"],
      "T8 裸分数不进 properties（分数不可审计）", j2["runs"][0]["results"][0]["properties"])
j3 = build([f(retest="已修复（req#9 reqhash:aa11bb）")])
check(j3["runs"][0]["results"][0]["properties"].get("retest") == "已修复",
      "T9 复测态进 properties.retest（带注释也认得）",
      j3["runs"][0]["results"][0]["properties"])
j4 = build([f(retest="大概修了吧")])
check("retest" not in j4["runs"][0]["results"][0]["properties"],
      "T9 值域外的复测态不写（不把噪声当结论）")

print("[T10] validate 的正反例")
check(S.validate(j) == [], "T10 合法产物零问题", S.validate(j))
bad = build([f()])
del bad["runs"][0]["results"][0]["partialFingerprints"]
bad["runs"][0]["results"][0]["ruleId"] = "not-a-rule"
bad["runs"][0]["results"][0]["level"] = "fatal"
probs = S.validate(bad)
check(len(probs) >= 3, "T10 缺指纹/悬空 ruleId/非法 level 三项都能抓到", probs)

print("[T12-T15] 基线（只有新问题才该亮红）")
base_f = f(sev="中")
cur_same = build([base_f])
base = {S.fingerprint(base_f): {"ruleId": S.rule_key(base_f)[0], "level": "warning",
                               "text": f"缺 HSTS @ /api/x/y"}}
S.apply_baseline(cur_same, base)
r0 = cur_same["runs"][0]["results"][0]
check(r0["baselineState"] == "unchanged",
      "T12 同指纹且规则/级别/描述全同 → unchanged", r0.get("baselineState"))

cur_new = build([f(fid="F-007", ep="/api/other/path")])
S.apply_baseline(cur_new, base)
check(cur_new["runs"][0]["results"][0]["baselineState"] == "new",
      "T12 指纹不在基线 → new（CI 只为它亮红）",
      cur_new["runs"][0]["results"][0].get("baselineState"))

cur_up = build([f(sev="低")])
S.apply_baseline(cur_up, base)
check(cur_up["runs"][0]["results"][0]["baselineState"] == "updated",
      "T12 同指纹但级别变了 → updated（要人看，不阻断）",
      cur_up["runs"][0]["results"][0].get("baselineState"))

cur_fix = build([f(fid="F-002", ep="/api/another/path")])
S.apply_baseline(cur_fix, base)
stat = cur_fix["runs"][0]["properties"]["baseline"]
check(stat["fixed"] == 1 and stat["new"] == 1,
      "T13 基线有而本次无 → fixed 计数（修复可见）", stat)

check("baselineState" in (cur_fix["runs"][0]["results"][0]),
      "T12 无基线时 apply_baseline 不改动（None 不等于空基线）",
      S.apply_baseline(build([f()]), None)["runs"][0]["results"][0])

rules = build([f()])["runs"][0]["tool"]["driver"]["rules"]
check(all("security" in (r.get("properties") or {}).get("tags", []) for r in rules),
      "T15 rules[].properties.tags 含 security", rules[0].get("properties"))

print("[T11] 空 findings")
je = build([])
check(je["runs"][0]["results"] == [] and S.validate(je) == [],
      "T11 无 findings 时生成合法空 runs", je)

print("[T14] CLI：基线不可读不许兜底 / --fail-on-new")
import contextlib
import io
import json
import tempfile
from pathlib import Path


def _run_cli(argv):
    old = sys.argv
    sys.argv = ["export_sarif.py"] + argv
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return S.main()
    finally:
        sys.argv = old


_d = Path(tempfile.mkdtemp())
(_d / "ledger.json").write_text(json.dumps({"schema": "x", "findings": [f()]},
                                           ensure_ascii=False), encoding="utf-8")
out1 = _d / "a.sarif"
rc = _run_cli([str(_d), "-o", str(out1)])
check(rc == 0 and out1.exists(), "T14 无基线生成正常", rc)
rc_bad = _run_cli([str(_d), "-o", str(_d / "b.sarif"), "--baseline",
                   str(_d / "nope.sarif"), "--fail-on-new"])
check(rc_bad == 1 and not (_d / "b.sarif").exists(),
      "T14 基线不可读 → 退出 1 且不落盘（不兜「全 unchanged」也不兜「全 new」）", rc_bad)
rc_same = _run_cli([str(_d), "-o", str(_d / "c.sarif"), "--baseline", str(out1),
                    "--fail-on-new"])
check(rc_same == 0, "T14 与基线一致 → --fail-on-new 通过", rc_same)
extra = {"schema": "x", "findings": [f(), f(fid="F-002", ep="/api/new/path")]}
(_d / "ledger.json").write_text(json.dumps(extra, ensure_ascii=False), encoding="utf-8")
rc_new = _run_cli([str(_d), "-o", str(_d / "d.sarif"), "--baseline", str(out1),
                   "--fail-on-new"])
check(rc_new == 1, "T14 出现基线外的新 finding → 退出 1", rc_new)

print("=" * 60)
print("结果：%d/%d 命中" % (_total[0] - len(fails), _total[0]))
if fails:
    print("失败用例：", fails)
    sys.exit(1)
print("全部通过 ✅")
