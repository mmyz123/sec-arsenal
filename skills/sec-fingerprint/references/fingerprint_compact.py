#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fingerprint_compact.py — sec-fingerprint 指纹归一化 / 省 token 工具

用法:
    python fingerprint_compact.py <recon_fingerprint_response.json> [--quiet]

输入: recon.fingerprint 的完整 RPC 响应(已用 `curl ... -o file` 存盘, 不进上下文)
输出: 紧凑归一化指纹表(仅非空格 + 去重 + 丢弃无版本噪声 versionHints) + CVE 检索关键词行

设计目标(配合 sec-fingerprint skill):
  - 把 14 个 bucket 的全量 JSON(常 >200 行)压成 ≤25 行紧凑表, 只有这张表进 LLM 上下文 -> 省 token
  - 丢弃 versionHints 中无版本且已在其它 bucket 存在的噪声(Socket.IO/Prototype/RequireJS 等源码误报源)
  - 同名去重: 同一组件只留最高置信/带版本的一条
  - 末尾输出 "CVE关键词:" 直接喂 sec-fingerprint 第2步 nuclei -etags
"""
import json
import sys
import os

# bucket 顺序 + 中文标签(只输出非空格)
BUCKETS = [
    ("server",     "Web服务器"),
    ("component",  "服务器组件"),
    ("technology", "语言/运行时"),
    ("framework",  "框架"),
    ("security",   "安全特性"),
    ("os",         "操作系统"),
    ("panel",      "主机面板"),
    ("cdn",        "CDN"),
    ("builder",    "建站程序"),
    ("analytics",  "统计/追踪"),
    ("cms",        "CMS"),
    ("jsLibs",     "前端JS库"),
    ("waf",        "WAF"),
]
VERSION_HINTS = "versionHints"

CONF_RANK = {"high": 3, "medium": 2, "low": 1, None: 0, "": 0}


def norm_version(v):
    if v is None or v == "" or v is False:
        return None
    return str(v)


def main():
    if len(sys.argv) < 2:
        print("usage: fingerprint_compact.py <file.json> [--quiet]", file=sys.stderr)
        return 2
    path = sys.argv[1]
    quiet = "--quiet" in sys.argv[2:]
    if not os.path.exists(path):
        print(f"[ERR] 文件不存在: {path}", file=sys.stderr)
        return 2

    try:
        raw = json.load(open(path, encoding="utf-8"))
    except Exception as e:
        print(f"[ERR] JSON 解析失败: {e}", file=sys.stderr)
        return 2

    result = raw.get("result") if isinstance(raw, dict) else None
    if result is None:
        err = raw.get("error") if isinstance(raw, dict) else None
        print(f"[ERR] RPC 无 result 字段 (可能错误: {err})", file=sys.stderr)
        return 2

    rows = []          # (label, name, version, confidence, evidence)
    seen = {}          # name -> best row idx (concrete buckets only)

    def add(label, e):
        name = e.get("name")
        if not name:
            return
        ver = norm_version(e.get("version"))
        conf = e.get("confidence") or "low"
        ev = e.get("evidence") or ""
        if name in seen:
            idx = seen[name]
            old = rows[idx]
            # 保留更高置信 / 带版本的一条
            if CONF_RANK.get(conf, 0) > CONF_RANK.get(old[3], 0) or (ver and not old[2]):
                rows[idx] = (label, name, ver, conf, ev)
        else:
            seen[name] = len(rows)
            rows.append((label, name, ver, conf, ev))

    for key, label in BUCKETS:
        for e in (result.get(key) or []):
            add(label, e)

    # versionHints: 同名已在 concrete bucket 的 -> 升级(取更高置信/补版本); 否则仅当带版本才作为线索保留
    for e in (result.get(VERSION_HINTS) or []):
        name = e.get("name")
        if not name:
            continue
        ver = norm_version(e.get("version"))
        conf = e.get("confidence") or "low"
        if name in seen:
            idx = seen[name]
            old = rows[idx]
            # 升级: versionHints 置信更高, 或能补上缺失的版本
            if CONF_RANK.get(conf, 0) > CONF_RANK.get(old[3], 0) or (ver and not old[2]):
                new_conf = conf if CONF_RANK.get(conf, 0) >= CONF_RANK.get(old[3], 0) else old[3]
                rows[idx] = (old[0], name, ver or old[2], new_conf, old[4] or e.get("evidence") or "")
            continue                        # 同名已在真实 bucket, 不再单列
        if not ver:
            continue                        # 无版本 + 无真实 bucket -> 噪声, 丢弃
        seen[name] = len(rows)
        rows.append(("版本线索", name, ver, "low", e.get("evidence") or "versionHints"))

    # ---- 渲染紧凑表 ----
    lines = []
    if rows:
        lines.append("## 技术栈指纹(归一化)")
        lines.append("| 类型 | 组件 | 版本 | 置信 |")
        lines.append("|------|------|------|------|")
        for label, name, ver, conf, ev in rows:
            lines.append(f"| {label} | {name} | {ver or '—'} | {conf} |")
    else:
        lines.append("## 技术栈指纹: 未检出(可能该 host 无捕获数据, 见 PRECONDITION 处理)")

    # WAF 单独强调(安全相关)
    wafs = [e.get("name") for e in (result.get("waf") or [])]
    if wafs:
        lines.append(f"\n⚠️ WAF: {', '.join(wafs)}")

    # CVE 检索关键词(喂 nuclei -etags / searchsploit)
    cve_kw = [r[1] for r in rows if r[1].lower() not in ("windows", "linux", "ubuntu")]
    if cve_kw:
        lines.append("\nCVE关键词: " + ",".join(cve_kw))

    out = "\n".join(lines)
    print(out)

    if not quiet:
        raw_chars = len(json.dumps(raw, ensure_ascii=False))
        print(f"\n[紧凑表字符数={len(out)} | 原始JSON字符数={raw_chars} | 压缩比≈{len(out)/max(raw_chars,1)*100:.0f}%]", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
