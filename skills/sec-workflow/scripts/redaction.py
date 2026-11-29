#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""客户资产脱敏原语——`harvest_cp5.py`（写入端）与 `verify_consistency.py` C22（校验端）共用。

**为什么单建一个模块**：「哪个域名算客户资产」此前在写入端与校验端各写一遍，两套正则
已经**分叉**（写入端 7 个尾缀、校验端 9 个尾缀外加前后界守卫）。分叉的后果不是报错而是
**两侧都以为自己守着**：写入端漏换的域名，校验端也扫不出；某一侧放宽尾缀，另一侧毫无感知。
同一条判定一旦存在两个实现，迟早会在新增调用点上学出第三份。

策略输入：`references/redaction_policy.json`（客户根域 / 公网白名单 / 反例 / 保留尾缀）。
根目录解析顺序：`SEC_WF_ROOT` 环境变量 → 本文件所在 `scripts/` 的上一级——后者正是
`test_verify_consistency.py` 把整个 skill 复制到临时目录时用的注入点。
"""
import json
import os
import re
import sys
from pathlib import Path

# 裸域名形态：**不带 scheme** 扫。实测按 `https://` 前缀扫只命中 4/7——表格单元格与
# 散文里的裸写形态全漏。`%2F`（URL 编码的 `//`）后面跟的是同一域名，不算新命中。
HOST_RE = re.compile(
    r"(?<!%2[fF])(?<![a-z0-9.-])(?:[a-z0-9-]+\.)+"
    r"(?:com|cn|net|org|io|dev|sh|gov|edu)(?![a-z0-9-])", re.I)

_CACHE = {}


def root_dir():
    env = os.environ.get("SEC_WF_ROOT")
    return Path(env) if env else Path(__file__).resolve().parent.parent


def policy(root=None):
    """读策略文件（按根目录缓存）。文件缺失/损坏 → 空策略（调用方须自行判空）。"""
    base = str(root or root_dir())
    if base not in _CACHE:
        p = Path(base) / "references" / "redaction_policy.json"
        try:
            _CACHE[base] = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            _CACHE[base] = {}
    return _CACHE[base]


def _under(host, domains):
    """host 是否等于某域或落在其下（**点号边界**，防 `notcorp.example.com` 尾缀命中）。"""
    return any(host == d or host.endswith("." + d) for d in domains)


def classify_host(host, pol=None):
    """域名 → 五档之一。**这是唯一实现**，写入端与校验端都调它。

    `client`   客户根域下的**严格子域**（`x.<客户根域>`）——唯一该被换掉的一档
    `root`     根域单独出现（`corp.example.com`）——常是「尾缀不算授权范围」的教学反例，
               换掉就把例子改成乱码，故不换也不判
    `public`   白名单内的公网站点（`github.com` 等）——文档合法引用
    `negative` 反例域名（`corp.example.com.evil.com`）——「越界长什么样」的教材，**优先级最高**
    `reserved` `example.*` / `.test` / `.localhost` 等保留尾缀
    `unknown`  以上都不是——新客户首次沉淀的信号，须人工确认后补策略表
    `empty`    空串

    `negative` 排在 `public` 之前：反例即便被人误加进白名单，也不能被当成正常引用放过。
    """
    pol = policy() if pol is None else pol
    h = (host or "").lower().strip(".")
    if not h:
        return "empty"
    roots = [str(x).lower() for x in (pol.get("client_root_domains") or ())]
    if any(h.endswith("." + r) for r in roots):
        return "client"
    if h in roots:
        return "root"
    if _under(h, [str(x).lower() for x in (pol.get("negative_examples") or ())]):
        return "negative"
    if _under(h, [str(x).lower() for x in (pol.get("allowed_public_domains") or ())]):
        return "public"
    suf = tuple(str(x).lower() for x in (pol.get("reserved_suffix_ok") or ()))
    if suf and h.endswith(suf):
        return "reserved"
    return "unknown"


def is_client_host(host, pol=None):
    return classify_host(host, pol) == "client"


def redact_hosts(s, on_unknown=None, pol=None):
    """客户主机名 → `{target}`；其余四档原样保留。`on_unknown` 收到每个 `unknown` 域名。

    **`%2F` 尾巴必须切掉再判**：真实台账里 `?service=%2F%2F<域名>` 与
    `service=https%3A%2F%2F<域名>%2F` 都是常见形态，正则会把编码里的 `2F` 当成
    首个标签吃进去，得到一个以 `2F` 开头的**不存在的域名**——既躲过白名单（被
    当成未知域名报出来），又会把客户域的脱敏切在错误位置（`%2F` 被咬掉一半）。
    """
    pol = policy() if pol is None else pol
    text = str(s or "")

    def _sub(m):
        raw = m.group(0)
        head, host = "", raw
        if host[:2].lower() == "2f" and m.start() >= 1 and text[m.start() - 1] == "%":
            head, host = raw[:2], raw[2:]
        kind = classify_host(host, pol)
        if kind == "client":
            return head + "{target}"
        if kind == "unknown" and on_unknown is not None:
            on_unknown(host.lower())
        return raw

    return HOST_RE.sub(_sub, text)


def _main(argv):
    """`python redaction.py <host>...` → 逐条打印分档，用于核对策略表。"""
    pol = policy()
    if not (pol.get("client_root_domains") or ()):
        print(f"[FATAL] {Path(root_dir()) / 'references' / 'redaction_policy.json'} 缺失或 "
              f"`client_root_domains` 为空", file=sys.stderr)
        return 2
    for h in argv[1:]:
        print(f"{classify_host(h, pol):8s} {h}")
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv))
