# -*- coding: utf-8 -*-
"""render_view.py 回归测试（改 render_view.py / 折叠逻辑后必跑）。

**为什么这套测试必须存在**：`--budget` 折叠做的是**丢信息**。丢错东西的表现是
「视图看起来干净」——被折叠的资产在读的人眼里等于「没有未终结假设」，而这与
「确实全终结了」在输出上完全同形。故折叠的三条不变量不可只靠人工核：

  a) **不可折叠区**：概览表（一行一资产）与「需处理」段（唯一要动手的清单）永不折叠；
  b) **确定性顺序**：未终结 > 部分证实子面 > 未测 > 命中 > 已终结。预算触发时人不在场，
     顺序必须由规则算出来，否则同一份台账两次运行折叠掉的东西可以不同；
  c) **折叠可见**：被折叠的资产与假设 id 一律打到 stderr，且 `render_brief` 要把它
     作为返回值交出去（CLI 只是负责打印）。

  另有一条与门禁无关但同类的：工具**只读**——视图不是真相源，回写即漂移。

  V1  无 budget → 不折叠，五个资产明细全在
  V2  概览表与「需处理」段在极小预算下仍在（不可折叠区）
  V3  优先级真的按语义：预算只容 1 个明细 → 留下的必须是「未终结」那个
  V4  折叠顺序确定性：两次调用文本与折叠清单逐字节相同
  V5  折叠清单带假设 id（不是只有主机名，否则读者不知道丢了哪几条）
  V6  预算单调：预算越小折叠越多；预算 ≥ 全量字节 → 不折叠
  V7  空状态带语义：无假设资产 / 无未终结假设各有说明，不是空表
  V8  `--host` 只出该资产
  V9  host 不存在 → 明确说「无资产匹配」
  V10 CLI：折叠走 stderr，stdout 不出现被折叠资产的标题
  V11 CLI：`--host` 与 `--budget` 同给时 budget 不生效并提示
  V12 CLI：`--view full` 输出的 JSON 与 ledger.json 等价
  V13 只读：跑完 CLI 后 ledger.json 字节不变
  V14 CLI：目录里没有 ledger.json → 退出 2 + stderr 明确提示
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "render_view.py")
sys.path.insert(0, HERE)
import render_view as RV   # noqa: E402

fails = []
_total = [0]


def check(cond, msg, detail=""):
    _total[0] += 1
    print(("  PASS  " if cond else "  FAIL  ") + msg)
    if not cond:
        fails.append(msg)
        if detail:
            print("        明细：" + str(detail)[:600])


def _asset(host, hyps):
    return {"host": host, "type": "web", "tier": "A", "status": "[~]",
            "hypotheses": hyps}


def _hyp(hid, kind, status, finding_id=""):
    h = {"id": hid, "kind": kind, "status": status}
    if finding_id:
        h["finding_id"] = finding_id
    return h


# 五个资产刻意覆盖全部五个优先级档（顺序与 `_prio` 的键一一对应）：
#   未终结 / 部分证实且有未闭合子面 / 未测 / 命中 / 已终结
LG = {"assets": [
    _asset("open.example.com", [_hyp("H-01", "写端点越权", "")]),
    _asset("facet.example.com", [_hyp("H-01", "序列型越权",
                                     "部分证实（oracle 存在）；限流未测 → 可利用性未证实")]),
    _asset("untested.example.com", [_hyp("H-01", "SSRF", "未测（需凭证）")]),
    _asset("hit.example.com", [_hyp("H-01", "IDOR", "已证实（req#12 已复现）", "F-001")]),
    _asset("done.example.com", [_hyp("H-01", "XSS", "已排除（405）")]),
]}
HOSTS = [a["host"] for a in LG["assets"]]


def _run(*args):
    r = subprocess.run([sys.executable, SCRIPT] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.stdout, r.stderr, r.returncode


def _write(dirpath, ledger):
    p = Path(dirpath) / "ledger.json"
    p.write_text(json.dumps(ledger, ensure_ascii=False, indent=2), encoding="utf-8")
    return p


print("V1 无 budget → 不折叠，明细全在")
_txt, _folded = RV.render_brief(LG)
check(_folded == [] and all(f"### {h}" in _txt for h in HOSTS),
      "V1 folded 为空且五个资产都有明细段", (_txt[:200], _folded))

print("V2 极小预算下：概览表与「需处理」段仍在（不可折叠区）")
_txt1, _folded1 = RV.render_brief(LG, None, 1)
check(all(f"| {h} |" in _txt1 for h in HOSTS),
      "V2a 概览表一行不少（五个 host 都在表里）", _txt1[:300])
check("## 需处理" in _txt1 and "**H-01**" in _txt1,
      "V2b 「需处理」段仍列出未终结假设", _txt1[-400:])

print("V3 优先级按语义：只容 1 个明细 → 留下的是「未终结」那个")
# 预算从 1 字节开始升，第一次出现「折叠 4 个」即 keep==1 的阈值
_keep1 = None
_full = len(RV.render_brief(LG)[0].encode("utf-8"))
for _b in range(1, _full + 1):
    _t, _f = RV.render_brief(LG, None, _b)
    if len(_f) == 4:
        _keep1 = (_t, _f)
        break
check(_keep1 is not None and "### open.example.com" in _keep1[0]
      and "### hit.example.com" not in _keep1[0],
      "V3a keep=1 时留下未终结资产，命中/已终结先被折叠",
      _keep1[1] if _keep1 else None)
_keep2 = None
for _b in range(1, _full + 1):
    _t, _f = RV.render_brief(LG, None, _b)
    if len(_f) == 3:
        _keep2 = _t
        break
check(_keep2 is not None and "### facet.example.com" in _keep2
      and "### untested.example.com" not in _keep2,
      "V3b keep=2 时第二个留下的是「部分证实子面」而非「未测」")

print("V4 确定性：同一台账两次调用逐字节相同")
_a = RV.render_brief(LG, None, 40)
_b = RV.render_brief(LG, None, 40)
check(_a[0] == _b[0] and _a[1] == _b[1],
      "V4a 文本与折叠清单一致（顺序由规则算出，不依赖字典序）")
# 同样内容但资产顺序打乱 → 折叠对象集合必须相同（顺序不该由输入顺序决定）
_rev = {"assets": list(reversed(LG["assets"]))}
_ra = RV.render_brief(_rev, None, 40)
check(sorted(_ra[1]) == sorted(_a[1]),
      "V4b 输入资产顺序改变不改变「折哪些」（优先级算出来的）",
      (_a[1], _ra[1]))

print("V5 折叠清单带假设 id")
check(all(isinstance(ids, list) and ids for _h, ids in _a[1]) if _a[1] else False,
      "V5 每个被折叠资产都列出它的假设 id", _a[1])

print("V6 预算单调：越小折得越多；预算 ≥ 全量 → 不折叠")
_c1 = len(RV.render_brief(LG, None, 60)[1])
_c2 = len(RV.render_brief(LG, None, 20)[1])
_c3 = len(RV.render_brief(LG, None, _full)[1])
check(_c1 <= _c2 and _c3 == 0,
      "V6 折叠数随预算下降不减；预算=全量字节时不折叠", (_c1, _c2, _c3, _full))

print("V7 空状态带语义")
_empty = {"assets": [_asset("nothing.example.com", [])]}
_t7, _f7 = RV.render_brief(_empty)
check("无假设" in _t7, "V7a 无假设资产写明「无假设」而不是留空", _t7[-300:])
_t7b, _f7b = RV.render_brief(LG, "hit.example.com")
check("无未终结假设" in _t7b, "V7b 没有 open 假设时写明「无未终结假设」", _t7b[-300:])

print("V8/V9 --host 语义")
_t8, _f8 = RV.render_brief(LG, "hit.example.com")
check("### hit.example.com" in _t8 and "### open.example.com" not in _t8 and _f8 == [],
      "V8 --host 只出该资产且不参与折叠")
_t9, _f9 = RV.render_brief(LG, "nope.example.com")
check("无资产匹配" in _t9, "V9 host 不存在 → 明确说无匹配", _t9)

tmp = tempfile.mkdtemp(prefix="rvtest-")
_lp = _write(tmp, LG)

print("V10 CLI：折叠走 stderr，stdout 不出现被折叠资产标题")
# 预算取「恰好折叠 2 个」的阈值——V10 要验的是「留下的仍在、折掉的不可见」，
# 若预算小到全折（keep=0），这条断言就退化成「stdout 里什么都没有」，验不出东西。
_b10 = next(b for b in range(1, _full + 1) if len(RV.render_brief(LG, None, b)[1]) == 2)
_out, _err, _rc = _run(tmp, "--budget", "%.4f" % (_b10 / 1024))
check(_rc == 0 and "[折叠]" in _err and "### open.example.com" in _out
      and "### done.example.com" not in _out,
      "V10a 折叠清单在 stderr、被折叠资产标题不出现在 stdout",
      (_rc, _err[:300]))
_out10b, _err10b, _rc10b = _run(tmp, "--budget", "0.001")
check("个资产明细已折叠" in _out10b and "（`--budget` 触发）" in _out10b,
      "V10b 全部折叠时也要显式标记（留空 = 读者会读成「台账干净」）",
      _out10b[-300:])

print("V11 CLI：--host 与 --budget 同给 → budget 不生效并提示")
_out11, _err11, _rc11 = _run(tmp, "--host", "done.example.com", "--budget", "0.02")
check(_rc11 == 0 and "--budget 不生效" in _err11 and "### done.example.com" in _out11
      and "折叠" not in _err11.split("--budget")[-1].split("\n", 1)[-1],
      "V11 点名资产完整展开，且给出「不生效」提示", (_err11[:300], _out11[:200]))

print("V12 CLI：--view full 与 ledger.json 等价")
_out12, _err12, _rc12 = _run(tmp, "--view", "full")
try:
    _same = _rc12 == 0 and json.loads(_out12) == LG
except Exception as e:                                     # noqa: BLE001
    _same = False
    _err12 += f" / JSON 解析失败 {e}"
check(_same, "V12 full 视图输出原样 JSON（不是重新拼的近似结构）", _err12[:200])

print("V13 只读：跑完 CLI 后 ledger.json 字节不变")
_before = Path(_lp).read_bytes()
_run(tmp, "--budget", "0.02")
_run(tmp, "--view", "full")
check(Path(_lp).read_bytes() == _before, "V13 视图不回写（视图不是真相源）")

print("V14 CLI：目录无 ledger.json → 退出 2 + 明确提示")
_out14, _err14, _rc14 = _run(tempfile.mkdtemp(prefix="rvempty-"))
check(_rc14 == 2 and "找不到 ledger.json" in _err14,
      "V14 缺文件时非零退出且 stderr 说明原因", (_rc14, _err14[:200]))

print("=" * 78)
n = _total[0]
print(("全部通过 ✅" if not fails else "失败用例：%s" % fails) + f"   （{n - len(fails)}/{n}）")
sys.exit(0 if not fails else 1)
