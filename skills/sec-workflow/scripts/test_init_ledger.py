# -*- coding: utf-8 -*-
"""init_ledger.py 脚手架自愈测试（改 init_ledger.py / verify_ledger.py 后必跑）。

背景：脚手架的立身之本是「新台账从零格式 FAIL 起步」——实测曾出现
「生成即 FAIL」：TPL 的 E3b 无写面声明行不带证据指纹占位，每资产一条
E3b FAIL（作者还没开始写就撞门禁，要么手动删示例行要么把门禁当噪声）。
本测试把「生成即 0 FAIL」固化为契约：

  T1 网页骨架 → verify_ledger FAIL 0（E3b 声明行带 curl 占位）
  T2 网页骨架 → 未测原因段覆盖示例对象行（E6 不报）
  T3 移动端骨架（--mobile）→ FAIL 0，且生成 移动端漏洞预判.md（M-XX）
  T4 移动端骨架 → 不生成网页预判文件（防 E9 只读第一份时安卓假设被吞的错觉）
  T5 已存在文件不覆盖（幂等，防误删已有账）
  T6 findings.md 快照骨架存在（中间轮 finding 不丢的载体）
  T7 网页清单内嵌「授权范围」行（E16）+「优先级」列（E2）
  T8 移动端骨架翻 [x] 后 E14/E17 按安卓流判定（不套 WAF/CORS 样板）
"""
import io, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, 'init_ledger.py')
VERIFY = os.path.join(HERE, 'verify_ledger.py')
BASE = os.path.join(tempfile.gettempdir(), 'secwf_scaffold_test')
shutil.rmtree(BASE, ignore_errors=True)

fails = []
def check(ok, name, msg=""):
    print("%s  | %s" % ("PASS" if ok else "MISS", name))
    if not ok:
        fails.append(name)
        if msg:
            print("      >> " + msg)


def scaffold(name, args):
    d = os.path.join(BASE, name)
    r = subprocess.run([sys.executable, SCRIPT, d] + args, capture_output=True,
                       text=True, encoding='utf-8', errors='replace')
    return d, (r.stdout + r.stderr)


def verify(d):
    r = subprocess.run([sys.executable, VERIFY, d], capture_output=True,
                       text=True, encoding='utf-8', errors='replace')
    return r.stdout + r.stderr, r.returncode


# ---- T1/T2 网页骨架：生成即 0 FAIL（E3b/E6/E10/E11 占位自愈）----
d1, _ = scaffold('web', ['a.example.com', 'b.example.com'])
out1, rc1 = verify(d1)
check(rc1 == 0 and "FAIL 0" in out1,
      "T1 网页骨架生成即 0 FAIL（E3b 声明行带 curl 占位）", out1[-500:])
check("未测原因" in out1 and "全覆盖" in out1,
      "T2 网页骨架 E6 格↔因全覆盖（示例对象行有对应原因条目）", out1[-300:])

# ---- T3/T4 移动端骨架：--mobile 生成 M-XX 预判 + coverage mobile_special 段 ----
d3, o3 = scaffold('mobile', ['--mobile', 'com.example.app'])
out3, rc3 = verify(d3)
check(rc3 == 0 and "FAIL 0" in out3,
      "T3 移动端骨架生成即 0 FAIL", out3[-500:])
check(os.path.exists(os.path.join(d3, '移动端漏洞预判.md'))
      and not os.path.exists(os.path.join(d3, '逻辑漏洞预判.md')),
      "T4 --mobile 生成移动端预判文件且不生成网页预判文件", o3)
mpred = io.open(os.path.join(d3, '移动端漏洞预判.md'), encoding='utf-8').read()
check("M-01" in mpred and "组件/入口" in mpred,
      "T4b 移动端预判表为 M-XX 假设格式（组件/入口列）", mpred[:200])
mcov = io.open(os.path.join(d3, 'coverage.md'), encoding='utf-8').read()
check("[mobile_special]" in mcov and "示例组件" in mcov,
      "T4c 移动端 coverage 段为组件粒度（mobile_special）", mcov[:200])

# ---- T5 幂等：已存在文件不覆盖；同资产段不重复追加 ----
d5, _ = scaffold('idem', ['a.example.com'])
io.open(os.path.join(d5, '资产待办清单.md'), 'w', encoding='utf-8').write("| 我的 |\n")
before = io.open(os.path.join(d5, 'coverage.md'), encoding='utf-8').read()
r5 = subprocess.run([sys.executable, SCRIPT, d5, 'a.example.com'], capture_output=True,
                    text=True, encoding='utf-8', errors='replace')
after = io.open(os.path.join(d5, 'coverage.md'), encoding='utf-8').read()
todo5 = io.open(os.path.join(d5, '资产待办清单.md'), encoding='utf-8').read()
check(todo5 == "| 我的 |\n", "T5a 已存在的资产清单不覆盖（跳过写入）", todo5[:80])
check(after == before and "已含 a.example.com" in (r5.stdout + r5.stderr),
      "T5b 同资产段不重复追加（coverage.md 幂等）",
      "before=%d after=%d" % (len(before), len(after)))

# ---- T6 findings.md 快照骨架 ----
check(os.path.exists(os.path.join(d1, 'findings.md'))
      and "F-001" in io.open(os.path.join(d1, 'findings.md'), encoding='utf-8').read(),
      "T6 findings.md 快照骨架存在（中间轮 finding 载体）")

# ---- T7 网页清单内嵌 E16 授权范围行 + E2 优先级列（骨架默认带上，免手补）----
todo1 = io.open(os.path.join(d1, '资产待办清单.md'), encoding='utf-8').read()
check("授权范围" in todo1 and "优先级" in todo1,
      "T7 网页清单内嵌「授权范围」行（E16）+「优先级」列（E2）", todo1[:200])

# ---- T8 移动端骨架翻 [x] 后 E14/E17 按安卓流判定（不套 WAF/CORS 样板）----
# 脚手架默认 [ ]，E14/E17 静默；这里翻成 [x] 验证类型分派真的生效——
# 若未分派，安卓 [x] 资产会被要求填「WAF 形态=未测」与 CORS/SSRF 四类而 WARN/FAIL。
mt = io.open(os.path.join(d3, '资产待办清单.md'), encoding='utf-8').read().replace('| [ ] |', '| [x] |')
io.open(os.path.join(d3, '资产待办清单.md'), 'w', encoding='utf-8').write(mt)
out3b, rc3b = verify(d3)
check("安卓流靶子行为基线已落盘" in out3b and "安卓流系统性横向类四类已落盘" in out3b
      and "WAF" not in out3b and "CORS" not in out3b,
      "T8 移动端骨架 [x] 后 E14/E17 按安卓流判定（无 WAF/CORS 误求）", out3b[-600:])

print("=" * 60)
total = 11
print("结果：%d/%d 命中" % (total - len(fails), total))
if fails:
    print("失败用例：", fails)
    sys.exit(1)
print("全部通过 ✅")
