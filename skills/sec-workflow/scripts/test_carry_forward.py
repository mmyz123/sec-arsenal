# -*- coding: utf-8 -*-
"""carry_forward.py 回归测试（改 carry_forward.py 后必跑）。

背景：carry_forward 直接写台账文件、被 §6 当正式交付环节，却零回归测试——
正则漂移会静默产出坏台账（继承标注漏项/证据不继承/复测待办重复），
而门禁信任链最上游无保护。本测试固化了四类实测缺陷的回归：
  T1 继承标注对变体表头/6 列清单同样生效（原硬编码 5 列正则静默跳过）
  T2 证据导出文件被继承（不继承 → 新目录 E13/D1 必报孤儿）
  T3 findings.md 快照被继承
  T4 collect_retest 三来源去重（原重复收录，复测待办虚高）
  T5 --diff 搁置消化告警（原只报"四态全同"，单边消化静默过关）
  T6 格内竖线（状态|证据）不被继承标注错切
  T9 「部分证实」的未闭合子面须被继承（partial 不在 §5.1 四态里，matrix/类台账都不承载）
"""
import io, json, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, 'carry_forward.py')
BASE = os.path.join(tempfile.gettempdir(), 'secwf_carry_test')
shutil.rmtree(BASE, ignore_errors=True)   # 幂等：carry_forward 拒绝非空新目录

TODO_5COL = """| 资产 | 类型 | 级别 | 状态 | 备注 |
| --- | --- | --- | --- | --- |
| a.example.com | web | 标准 | [x] | 门禁凭证：格子6 |
| b.example.com | web | 高价值 | [~] | 暂弃：超时 |
"""

# 变体表头 + 6 列（原正则恰好 5 列 → 整行被跳过，继承标注静默丢失）
TODO_6COL = """| 资产 | 类型 | 级别 | 状态 | 备注 | 负责人 |
| --- | --- | --- | --- | --- | --- |
| a.example.com | web | 标准 | [x] | 门禁凭证：格子6 | 我 |
| c.example.com | web | 轻量 | [ ] |  | 我 |
"""

COV = """# 覆盖台账

### a.example.com 授权矩阵 [web] [标准] [判定依据]

| 对象\\角色 | 匿名 | 低权 | 自己 | 他人 | 管理员 | 证据 |
| --- | --- | --- | --- | --- | --- | --- |
| order.delete | SAFE|req#1 sha256:ab12cd | blocked(需凭证) | 未测 | 未测 | 未测 | curl "https://a.example.com/o" → 200 req#1 |
| coupon.redeem | not_tested(端点不可见) | 未测 | 未测 | 未测 | 未测 | - |

### 未测原因

| 端点 | 态 | 原因 |
| --- | --- | --- |
| order.delete | blocked(需凭证) | 缺第二账号 |
| coupon.redeem | not_tested(端点不可见) | 端点不可见 |

### 类台账

- tested: 注入面|sqli-sql-injection|已排除
- not_tested: 竞态面|race-condition|reason:需并发条件
- tested: 越权面|idor-broken-object-authorization|待复判(搁置)
"""


def _mk(d, todo=TODO_5COL, with_evidence=True, with_findings=True):
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    io.open(os.path.join(d, '资产待办清单.md'), 'w', encoding='utf-8').write(todo)
    io.open(os.path.join(d, 'coverage.md'), 'w', encoding='utf-8').write(COV)
    io.open(os.path.join(d, '逻辑漏洞预判.md'), 'w', encoding='utf-8').write(
        "| L-01 | 越权 | https://a.example.com/o | r | B | 已验证 |\n")
    if with_evidence:
        io.open(os.path.join(d, 'evidence_export.json'), 'w', encoding='utf-8').write(
            '{"items": [{"reqId": 1, "respSha256": "ab12cd"}]}')
        io.open(os.path.join(d, 'api_dump.json'), 'w', encoding='utf-8').write(
            '{"note": "含 req#1 字符串但非证据导出"}')
    if with_findings:
        io.open(os.path.join(d, 'findings.md'), 'w', encoding='utf-8').write(
            "| F-001 | a.example.com | 越权 | order.delete | 高 | req#1 reqhash:ab12cd | 已验证 | L-01 |\n")
    return d


def run(*args):
    r = subprocess.run([sys.executable, SCRIPT, *args], capture_output=True, text=True,
                       encoding='utf-8', errors='replace')
    return r.stdout + r.stderr, r.returncode


fails = []
def check(ok, name, msg=""):
    print(("%s  | %s" % ("PASS" if ok else "MISS", name)))
    if not ok:
        fails.append(name)
        if msg:
            print("      >> " + msg)


old = _mk(os.path.join(BASE, 'old'))
new = os.path.join(BASE, 'new')
out, rc = run(old, new, '--note', '补测双账号')
check(rc == 0, "T0 继承主流程退出码 0", out[-300:])

# T1a 5 列清单继承标注
t = io.open(os.path.join(new, '资产待办清单.md'), encoding='utf-8').read()
check('继承自`old`' in t and t.count('继承自') >= 2, "T1a 5列清单两行均带继承标注", t[:400])

# T1b 6 列/空 note 行也被标注（原静默跳过）
old6 = _mk(os.path.join(BASE, 'old6'), todo=TODO_6COL)
new6 = os.path.join(BASE, 'new6')
out, rc = run(old6, new6)
t6 = io.open(os.path.join(new6, '资产待办清单.md'), encoding='utf-8').read()
check(t6.count('继承自') >= 2, "T1b 6列清单继承标注不静默跳过", t6[:400])
# 标注后仍是合法表格（列数不因标注错切）
rows = [l for l in t6.splitlines() if l.strip().startswith('|') and '---' not in l]
ncols = {len(r.strip('|').split('|')) for r in rows if '资产' not in r}
check(ncols == {6}, "T1b 标注后列数仍为 6（无错切）", str(ncols))

# T1c 格内竖线不错切：覆盖矩阵 SAFE|req#1 不被 _append_inherit 碰到（只处理清单文件），
# 但清单 note 含竖线文本时也要安全
old_v = _mk(os.path.join(BASE, 'oldv'),
            todo="| 资产 | 类型 | 级别 | 状态 | 备注 |\n| --- | --- | --- | --- | --- |\n"
                 "| a.example.com | web | 标准 | [x] | 证据 SAFE|req#1 已核 |\n")
new_v = os.path.join(BASE, 'newv')
run(old_v, new_v)
tv = io.open(os.path.join(new_v, '资产待办清单.md'), encoding='utf-8').read()
check('SAFE|req#1 已核' in tv and '继承自' in tv, "T6 note 含格内竖线时不错切", tv[:300])

# T2 证据导出继承（api_dump.json 不是证据 → 不继承）
check(os.path.exists(os.path.join(new, 'evidence_export.json')), "T2 证据导出被继承")
check(not os.path.exists(os.path.join(new, 'api_dump.json')), "T2 非证据 json 不被继承")

# T3 findings.md 继承
check(os.path.exists(os.path.join(new, 'findings.md')), "T3 findings.md 快照被继承")

# T4 复测待办去重：order.delete 在矩阵格+未测原因两处出现，coupon.redeem 在矩阵+类台账
rt = io.open(os.path.join(new, '复测待办.md'), encoding='utf-8').read()
n_delete = len(re.findall(r"order\.delete", rt))
n_coupon = len(re.findall(r"coupon\.redeem", rt))
check(n_delete == 1, "T4a order.delete 去重后仅 1 行", rt[:800])
check(n_coupon == 1, "T4b coupon.redeem 去重后仅 1 行", rt[:800])

# T5 --diff 搁置消化告警
old_d = _mk(os.path.join(BASE, 'oldd'))
new_d = _mk(os.path.join(BASE, 'newd'))
# 构造"单边消化"：新台账里 coupon.redeem 整行消失（未测格没了 → 搁置减少），
# 而 SAFE/VIOLATED 没对应增加 —— 只补测了 blocked、旧结论从未复判的假复测轮形态
covn = io.open(os.path.join(new_d, 'coverage.md'), encoding='utf-8').read()
covn = "\n".join(l for l in covn.splitlines() if 'coupon.redeem' not in l)
io.open(os.path.join(new_d, 'coverage.md'), 'w', encoding='utf-8').write(covn)
out, rc = run('--diff', old_d, new_d)
check('假复测' in out or '消化' in out, "T5 --diff 检出搁置单边消化（假复测轮）", out[-400:])

# T5b 两轮完全一致仍报警（原功能不丢）
out, rc = run('--diff', old_d, _mk(os.path.join(BASE, 'same')))
check('未真正复测' in out or '完全一致' in out, "T5b --diff 四态全同仍报警", out[-300:])

# T7 无尾竖线行也被标注（第九轮 #26：`| a | b` 简写原被静默跳过）
old_np = _mk(os.path.join(BASE, 'oldnp'),
             todo="| 资产 | 状态 |\n| --- | --- |\n"
                  "| a.example.com | [x]\n| c.example.com | [ ]\n")
new_np = os.path.join(BASE, 'newnp')
run(old_np, new_np)
tnp = io.open(os.path.join(new_np, '资产待办清单.md'), encoding='utf-8').read()
check(tnp.count('继承自') == 2, "T7 无尾竖线窄表两行均带继承标注", tnp[:300])

# T8 verdict 词桶：CLEAN/无命中/无漏洞 是"排除"不是"搁置"（第九轮 #10——
# 旧专家示例正是 CLEAN，落进搁置桶会让复测待办虚高、类测透率虚低）
old_c = _mk(os.path.join(BASE, 'oldc'),
            todo=TODO_5COL)
cov_c = io.open(os.path.join(old_c, 'coverage.md'), encoding='utf-8').read()
cov_c = cov_c.replace(
    "- tested: 越权面|idor-broken-object-authorization|待复判(搁置)",
    "- tested: 越权面|idor-broken-object-authorization|CLEAN\n"
    "- tested: 注入面|sqli-sql-injection|无命中")
io.open(os.path.join(old_c, 'coverage.md'), 'w', encoding='utf-8').write(cov_c)
new_c = os.path.join(BASE, 'newc')
run(old_c, new_c)
rt_c = io.open(os.path.join(new_c, '复测待办.md'), encoding='utf-8').read()
check('越权面' not in rt_c and '注入面' not in rt_c,
      "T8 CLEAN/无命中 不进复测待办（词桶判为排除）", rt_c[:600])
check('竞态面' in rt_c, "T8 not_tested 项仍进复测待办（不误放行）", rt_c[:600])

# T9 S35 继承出口：partial 的未闭合子面必须进复测待办。
# 病灶：partial 不在 §5.1 未测四态里，矩阵格与类台账都不承载它，collect_retest 读
# coverage.md 时完全看不到 →「部分证实…；限流未测」这类已知缺口在复测轮静默消失。
old_p = _mk(os.path.join(BASE, 'oldp'))
io.open(os.path.join(old_p, 'ledger.json'), 'w', encoding='utf-8').write(json.dumps(
    {"assets": [{"host": "a.example.com", "hypotheses": [
        {"id": "H-08",
         "status": "部分证实（oracle 存在，见 F-001）；**限流未测 → 可利用性未证实**"}]}]},
    ensure_ascii=False))
new_p = os.path.join(BASE, 'newp')
run(old_p, new_p)
rt_p = io.open(os.path.join(new_p, '复测待办.md'), encoding='utf-8').read()
check('部分证实未闭合面' in rt_p and 'H-08' in rt_p and '限流' in rt_p,
      "T9 partial 的未闭合子面进复测待办（含假设 id 与子面名）", rt_p[:900])
check('rate_limited' in rt_p, "T9 子面带 reason 枚举（可归类，不是自由文本）", rt_p[:900])

print("=" * 60)
print("结果：%d/%d 命中" % (17 - len(fails), 17))
if fails:
    print("失败用例：", fails)
    sys.exit(1)
print("全部通过 ✅")
