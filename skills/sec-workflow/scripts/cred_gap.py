#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""凭证缺口聚合：把「卡在缺什么资源上」的未测项按资源类型收拢。

用法:
  python scripts/cred_gap.py <sec_todo>
  python scripts/cred_gap.py <sec_todo> --json

回答的问题：**再去要一样东西，能多测多少？**
未测项里有一类是「方法有、工具够、就是缺一个账号/一个号码/一次人机校验」——
这类不写清就会被读成「测不动」，从此每轮重复发现、重复放弃。本器把它们聚成
一份可执行清单：给什么 → 解锁哪几条 → 涉及哪些 host。

只收两类桶（其余未测靠换方法解决，不是靠要资源）：
  need_credential  缺账号/角色/设备/本人号码/会话
  waf              需过人机校验（geetest/captcha）——资源是「一次人工过验证」

退出码：0 = 正常出数；2 = 输入不可读。
"""
import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ledgerlib as L               # noqa: E402  (分桶单一真相源)

HID = re.compile(r"^\|\s*`?(H|L|M)-\d+")
UNTESTED = re.compile(r"(not_tested|blocked|未测)\s*[（(]([^)）]*)[)）]")
HOST = re.compile(r"([a-z0-9][a-z0-9.\-]*\.(?:com|cn|net|org|io)[a-z]?)", re.I)


def _kind(reason):
    """把 need_credential 再细分成人能直接动作的三类。"""
    if re.search(r"号码|手机|本人|短信|sms", reason, re.I):
        return "本人手机号"
    if re.search(r"验证码|captcha|geetest|人机|challenge", reason, re.I):
        return "人工过人机校验"
    if re.search(r"角色|管理员|admin|高权|商家|企业|实名", reason, re.I):
        return "特定角色账号"
    return "已登录账号"


def _scan(path):
    """抽 (id, host, reason, bucket, kind)。预判表与 coverage 未测原因表同口径。"""
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not HID.match(line.strip()):
            continue
        m = UNTESTED.search(line)
        if not m:
            continue
        reason = m.group(2).strip()
        bucket = L.classify_untested_reason(m.group(0))
        if bucket not in ("need_credential", "waf"):
            continue
        hm = HOST.search(line)
        hid = line.strip().split("|")[1].strip().strip("`")
        out.append({"id": hid, "host": hm.group(1) if hm else "未归属",
                    "reason": reason, "bucket": bucket, "kind": _kind(reason),
                    "line": line.strip()[:160]})
    return out


def _desc(item):
    """取该行里最能说明「这条假设是什么」的那一格（最长的非状态格）。"""
    cells = [c.strip() for c in item["line"].strip("|").split("|")]
    cand = [c for c in cells if c and not UNTESTED.search(c)
            and not re.fullmatch(r"`?[HLM]-\d+`?", c) and len(c) > 4]
    return max(cand, key=len)[:90] if cand else ""


def main():
    ap = argparse.ArgumentParser(description="凭证缺口聚合")
    ap.add_argument("dir", help="sec_todo 台账目录")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    d = Path(a.dir)
    if not d.is_dir():
        print(f"[FATAL] 不是目录: {d}", file=sys.stderr)
        return 2

    files = [d / f for f in ("逻辑漏洞预判.md", "移动端漏洞预判.md", "coverage.md")]
    files = [f for f in files if f.exists()]
    if not files:
        print(f"[FATAL] 无预判文件也无 coverage.md: {d}", file=sys.stderr)
        return 2

    items, seen = [], set()
    for f in files:
        for it in _scan(f):
            key = (it["id"], it["reason"])
            if key in seen:
                continue
            seen.add(key)
            items.append(it)

    groups = {}
    for it in items:
        groups.setdefault(it["kind"], []).append(it)

    res = {"dir": str(d), "total": len(items),
           "groups": {k: v for k, v in groups.items()}, "files": [f.name for f in files]}
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if not items:
        print("== 凭证缺口 ==\n未发现「缺资源」类未测项（need_credential / waf 桶为空）")
        return 0

    print("== 凭证缺口（给一样资源能解锁什么）==")
    for kind, rows in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        hosts = sorted({r["host"] for r in rows if r["host"] != "未归属"})
        print(f"\n[{kind}] {len(rows)} 条 · 涉及 {len(hosts)} 个 host")
        for r in rows[:12]:
            print(f"  {r['id']:<6} {r['host'][:28]:<28} {_desc(r)}")
        if len(rows) > 12:
            print(f"  …另有 {len(rows) - 12} 条")
    print(f"\n== 汇总 ==\n共 {len(items)} 条未测卡在可外部解决的资源上；"
          f"给出对应资源即可转成实测项（这些条目不应在后续轮次重复「发现→放弃」）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
