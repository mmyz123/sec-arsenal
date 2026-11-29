#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_evidence_recheck.py — evidence_recheck.py 的常驻注入测试（第九轮新建，第十轮扩）。

覆盖 D0/D1/D2/D3/D4 + 跨导出撞号 + 目录模式 + curl 词绕过 + D0/E4 口径统一。
第十轮扩：D2 双基准回归（台账引 respSha256 形态不再被误判漂移）。
每个用例：构造 sec_todo 目录 → 跑脚本 → 断言 FAIL/WARN/PASS。
"""
import io, os, re, shutil, subprocess, sys, json, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, 'evidence_recheck.py')
BASE = os.path.join(tempfile.gettempdir(), 'secwf_evrecheck_v9')

CURL_FP = 'curl "https://probe.example.com/a" -> 200 req#1 reqhash:abcd1234abcd1234'


def build(cov_rows, exports=None, pred_rows=None):
    d = os.path.join(BASE, 't')
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    io.open(os.path.join(d, 'coverage.md'), 'w', encoding='utf-8').write(
        "# 覆盖台账\n\n### probe.example.com 授权矩阵\n\n" + "\n".join(cov_rows) + "\n")
    if pred_rows:
        io.open(os.path.join(d, '逻辑漏洞预判.md'), 'w', encoding='utf-8').write(
            "\n".join(pred_rows) + "\n")
    for name, content in (exports or {}).items():
        io.open(os.path.join(d, name), 'w', encoding='utf-8').write(content)
    return d


def run(d, evidence=None):
    args = [sys.executable, SCRIPT, d]
    if evidence:
        args += ["--evidence", evidence]
    r = subprocess.run(args, capture_output=True, text=True, encoding='utf-8',
                       errors='replace')
    return r.stdout + r.stderr, r.returncode


def levels(out, code):
    """按 [Dcode] 段头切级别集合（避开段头子串误伤）。"""
    lv, cur = set(), None
    for l in out.splitlines():
        m = re.match(r"\[([A-Z]+\d*[a-z]?)\]", l.strip())
        if m:
            cur = m.group(1)
            continue
        m2 = re.match(r"\s*(FAIL|WARN|PASS)\b", l)
        if m2 and cur == code:
            lv.add(m2.group(1))
    return lv


def nfail(out):
    m = re.search(r"FAIL (\d+)", out)
    return int(m.group(1)) if m else -1


def _flow(*specs):
    """构造结构化导出条目：specs = (reqId, method, url, status, reqHash, respSha256)。

    reqHash/resp 用两字符短标签（`a1`/`b1`）而不写真哈希——D5 只做**相等性**分组，
    不验长度；短标签让失败信息一眼能看出「哪两条是同一个请求」。
    """
    items = []
    for rid, method, url, status, rh, rp in specs:
        items.append({
            "reqId": rid, "method": method, "url": url, "status": status,
            "reqHash": rh * 8, "respSha256": rp * 8,
            "fpLine": 'curl "%s" -> %s req#%d reqhash:%s' % (url, status, rid, rh * 8),
        })
    return json.dumps({"count": len(items), "items": items})


_PLAIN_ROW = ["| `GET /s` | 未测 | 未测 | 未测 | 未测 | 见报告 |"]

CASES = [
    # D0 形态：SAFE 行只有裸 req#N（无 hash、无 curl 块）→ FAIL
    ("E1 D0: SAFE+裸req#N无hash→FAIL",
     ["| `GET /s` | SAFE|req#7 | 未测 | 未测 | 未测 | 未测 | 见报告 |"], None,
     lambda o, rc: "FAIL" in levels(o, "D0")),
    # D0/E4 口径统一：全角冒号 + 小写 safe 也必须当 finding 查指纹
    ("E2 D0口径统一: 小写safe+全角冒号无hash→FAIL",
     ["| `GET /s` | safe：req#7 | 未测 | 未测 | 未测 | 未测 | 见报告 |"], None,
     lambda o, rc: "FAIL" in levels(o, "D0")),
    # curl 词绕过：散文「curl 复测过」不是命令块，SAFE 行不得因此放行
    ("E3 curl词绕过: 证据列写『curl 复测过』→D0 FAIL",
     ["| `GET /s` | SAFE | 未测 | 未测 | 未测 | 未测 | curl 复测过 |"], None,
     lambda o, rc: "FAIL" in levels(o, "D0")),
    # D2 配对放宽：`req#12、sha256:x`（中文顿号）必须能配对并发现漂移
    ("E4 D2配对放宽: req#12、sha256 顿号形态→漂移FAIL",
     ["| `GET /s` | SAFE|req#12、sha256:aaaa1234aaaa1234 | 未测 | 未测 | 未测 | 未测 | "
      + CURL_FP + " |"],
     {"evidence_export.json": json.dumps({"items": [
         {"reqId": 1, "reqHash": "abcd1234abcd1234", "respSha256": "bbbb2222bbbb2222",
          "fpLine": CURL_FP},
         {"reqId": 12, "reqHash": "ffff9999ffff9999ffff9999ffff9999",
          "respSha256": "ffff9999ffff9999ffff9999ffff9999",
          "fpLine": 'curl "https://probe.example.com/b" -> 200 req#12 reqhash:ffff9999ffff9999'}]})},
     lambda o, rc: "FAIL" in levels(o, "D2") and "req#12" in o),
    # D4 手编假导出：reqId 与 fpLine 的 req# 不符 → FAIL（E13 白名单的根本盲区防线）
    ("E5 D4: 手编导出reqId与fpLine不符→FAIL",
     ["| `GET /s` | SAFE|req#1 sha256:abcd1234abcd1234 | 未测 | 未测 | 未测 | 未测 | "
      + CURL_FP + " |"],
     {"evidence_export.json": json.dumps({"items": [
         {"reqId": 99, "reqHash": "abcd1234abcd1234", "respSha256": "bbbb2222bbbb2222",
          "fpLine": CURL_FP}]})},
     lambda o, rc: "FAIL" in levels(o, "D4")),
    # D4 缺锚定：条目无 reqId 又无 fpLine → WARN
    ("E6 D4: 条目缺reqId且无fpLine→WARN",
     ["| `GET /s` | SAFE|req#1 sha256:abcd1234abcd1234 | 未测 | 未测 | 未测 | 未测 | "
      + CURL_FP + " |"],
     {"evidence_export.json": json.dumps({"items": [{"note": "某次请求"}]})},
     lambda o, rc: "WARN" in levels(o, "D4")),
    # 跨导出撞号：两个导出同一 req# 不同 hash → FAIL（req# 会话隔离）
    ("E7 跨导出撞号: 同req#两导出不同hash→FAIL",
     ["| `GET /s` | SAFE|req#1 sha256:abcd1234abcd1234 | 未测 | 未测 | 未测 | 未测 | "
      + CURL_FP + " |"],
     {"evidence_export.json": json.dumps({"items": [
         {"reqId": 1, "reqHash": "abcd1234abcd1234", "respSha256": "bbbb2222bbbb2222",
          "fpLine": CURL_FP}]}),
      "evidence_export_r2.json": json.dumps({"items": [
          {"reqId": 1, "reqHash": "9999888899998888", "respSha256": "7777666677776666",
           "fpLine": 'curl "https://probe.example.com/a" -> 200 req#1 reqhash:9999888899998888'}]})},
     lambda o, rc: "FAIL" in levels(o, "D1") and "撞号" in o),
    # 合法全要素：fpLine 互印 + 台账照抄 → 0 FAIL
    ("E8 合法: fpLine互印+台账照抄→0FAIL",
     ["| `GET /s` | SAFE|req#1 reqhash:abcd1234abcd1234 | 未测 | 未测 | 未测 | 未测 | "
      + CURL_FP + " |"],
     {"evidence_export.json": json.dumps({"items": [
         {"reqId": 1, "reqHash": "abcd1234abcd1234", "respSha256": "bbbb2222bbbb2222",
          "fpLine": CURL_FP}]})},
     lambda o, rc: nfail(o) == 0),
    # curl 形态 D2 提示：引用 curl 块无 hash → WARN（漂移对该形态不可见）
    ("E9 curl形态无hash→D2 WARN(漂移不可见)",
     ["| `GET /s` | SAFE | 未测 | 未测 | 未测 | 未测 | "
      'curl "https://probe.example.com/a" -> 200 req#1 |'],
     {"evidence_export.txt":
      'curl "https://probe.example.com/a" -> 200 req#1 reqhash:abcd1234abcd1234\n'},
     lambda o, rc: "WARN" in levels(o, "D2") and "curl 块形态" in o),
    # 请求级哈希可见性提示：台账引 reqHash（≠respSha256）→ WARN
    ("E10 请求级哈希引用→D2 WARN(响应级漂移不可见)",
     ["| `GET /s` | SAFE|req#1 reqhash:abcd1234abcd1234 | 未测 | 未测 | 未测 | 未测 | "
      + CURL_FP + " |"],
     {"evidence_export.json": json.dumps({"items": [
         {"reqId": 1, "reqHash": "abcd1234abcd1234abcd1234abcd1234",
          "respSha256": "bbbb2222bbbb2222bbbb2222bbbb2222",
          "fpLine": CURL_FP}]})},
     lambda o, rc: "WARN" in levels(o, "D2") and "请求级哈希" in o),
    # 目录模式：--evidence 给目录，聚合全部导出（不崩、不漏）
    ("E11 目录模式: --evidence给目录→正常解析",
     ["| `GET /s` | SAFE|req#1 reqhash:abcd1234abcd1234 | 未测 | 未测 | 未测 | 未测 | "
      + CURL_FP + " |"],
     {"evidence_export.json": json.dumps({"items": [
         {"reqId": 1, "reqHash": "abcd1234abcd1234", "respSha256": "bbbb2222bbbb2222",
          "fpLine": CURL_FP}]})},
     None),  # 特殊处理：见下方 runner
    # 第十轮 P0-2 回归：台账引 respSha256 形态 —— D2 报文曾建议"关键结论引用 respSha256"，
    # 但原 D2 只比 fpLine 自述 hash（= reqHash 请求级）→ 照建议做必 FAIL（自相矛盾）。
    # 双基准后：命中导出的 reqHash 或 respSha256 任一即 PASS。
    ("E12 台账引respSha256形态→D2双基准PASS(不再自相矛盾误报)",
     ["| `GET /s` | SAFE|req#1 sha256:bbbb2222bbbb2222 | 未测 | 未测 | 未测 | 未测 | "
      + CURL_FP + " |"],
     {"evidence_export.json": json.dumps({"items": [
         {"reqId": 1, "reqHash": "abcd1234abcd1234abcd1234abcd1234",
          "respSha256": "bbbb2222bbbb2222bbbb2222bbbb2222",
          "fpLine": CURL_FP}]})},
     lambda o, rc: nfail(o) == 0),
    # ---- D5 空转与重复写（E13–E18）----
    # D5① 非幂等写原样重发 = 第二次真实状态变更（重复下单/重复评论）。
    # 这条在 L0–L3 分级里没有禁令——"确认写结果"时重发同一 POST 是最常见的自我欺骗。
    ("E13 D5① 写请求原样重发: POST同reqHash两次→FAIL",
     _PLAIN_ROW,
     {"evidence_export.json": _flow(
         (1, "POST", "https://probe.example.com/api/order", 200, "a1", "b1"),
         (2, "POST", "https://probe.example.com/api/order", 200, "a1", "b1"))},
     lambda o, rc: "FAIL" in levels(o, "D5") and "原样重发" in o),
    # 幂等写重发只算空转：PUT/DELETE 的第二次没有重复变更，不能与 POST 同判
    ("E14 D5① 幂等写重发: PUT同reqHash两次→WARN且零FAIL",
     _PLAIN_ROW,
     {"evidence_export.json": _flow(
         (1, "PUT", "https://probe.example.com/api/user/5", 200, "b2", "c1"),
         (2, "PUT", "https://probe.example.com/api/user/5", 200, "b2", "c1"))},
     lambda o, rc: "WARN" in levels(o, "D5") and nfail(o) == 0),
    # 只读重发 2 次是正常刷新（不报），3 次起才是空转
    ("E15 D5① 只读空转: GET同reqHash三次→WARN(两次不报)",
     _PLAIN_ROW,
     {"evidence_export.json": _flow(
         (1, "GET", "https://probe.example.com/a.js", 200, "c3", "d1"),
         (2, "GET", "https://probe.example.com/a.js", 200, "c3", "d1"),
         (3, "GET", "https://probe.example.com/a.js", 200, "c3", "d1"))},
     lambda o, rc: "WARN" in levels(o, "D5") and "空转" in o),
    # D5② 同 path 多变体、响应逐字节相同 → 参数不参与响应，别继续换 payload
    ("E16 D5② 变体轰炸无产出: 同path三请求同响应(2xx)→WARN",
     _PLAIN_ROW,
     {"evidence_export.json": _flow(
         (1, "GET", "https://probe.example.com/api/item?id=1", 200, "d4", "e1"),
         (2, "GET", "https://probe.example.com/api/item?id=2", 200, "d5", "e1"),
         (3, "GET", "https://probe.example.com/api/item?id=3", 200, "d6", "e1"))},
     lambda o, rc: "不参与响应" in o and "WARN" in levels(o, "D5")),
    # 守卫（本项最容易误报的地方）：404/catch-all 上"响应相同"说明端点不存在，
    # 不是参数无效——混判会把「该换通道」讲成「该换参数」。
    ("E17 D5②护栏: 同path三请求同响应(404)→不报D5",
     _PLAIN_ROW,
     {"evidence_export.json": _flow(
         (1, "GET", "https://probe.example.com/nope?x=1", 404, "e2", "f1"),
         (2, "GET", "https://probe.example.com/nope?x=2", 404, "e3", "f1"),
         (3, "GET", "https://probe.example.com/nope?x=3", 404, "e4", "f1"))},
     lambda o, rc: levels(o, "D5") == {"PASS"}),
    # 可用性不得静默：txt/fpLine 导出无 method/status → 判据没跑必须说出来
    ("E18 D5可用性: txt导出→WARN『判据未执行』",
     _PLAIN_ROW,
     {"evidence_export.txt": CURL_FP + "\n"},
     lambda o, rc: "判据未执行" in o),
]

print("=" * 78)
print("注入测试：evidence_recheck.py（第九轮新建）")
print("=" * 78)
fails = []
for i, (name, rows, exports, judge) in enumerate(CASES):
    d = build(rows, exports)
    if name.startswith("E11"):
        out, rc = run(d, evidence=d)          # 目录模式
        ok = nfail(out) == 0 and "1 个文件" in out or ("解析 req# 1 条" in out and nfail(out) == 0)
    elif exports and len(exports) > 1:
        out, rc = run(d, evidence=d)          # 多导出：目录模式才能叠加+撞号检测
        ok = judge(out, rc)
    else:
        out, rc = run(d, evidence=os.path.join(d, "evidence_export.json")
                      if exports and "evidence_export.json" in exports
                      else (os.path.join(d, "evidence_export.txt")
                            if exports and "evidence_export.txt" in exports else None))
        ok = judge(out, rc)
    print(("%s  | %s" % ("PASS" if ok else "MISS", name)))
    if not ok:
        fails.append(name)
        print("      >> " + "\n      >> ".join(
            l.strip() for l in out.splitlines() if re.match(r"\s*(FAIL|WARN)", l))[:400])

print("=" * 78)
print("结果：%d/%d 命中" % (len(CASES) - len(fails), len(CASES)))
if fails:
    print("失败用例：", fails)
    sys.exit(1)
print("全部通过 ✅")
