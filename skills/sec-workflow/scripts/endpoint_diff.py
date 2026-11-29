#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""endpoint_diff.py — 工具能力升级→历史资产勘探回补的 diff 工具（sec-workflow §5.1 跨轮纪律的机制化）。

用法：
  python endpoint_diff.py --known coverage.md 逻辑漏洞预判.md \
      --current extract_out.json [--host app.example.com]

  --known   一个或多个台账/预判文本文件（coverage.md、逻辑漏洞预判.md、
            移动端漏洞预判.md 等）——作为"已知端点"源，从中正则抽取 URL/路径。
  --current browser.extractEndpoints 的输出 JSON（{ok,count,endpoints[]}），
            文件路径或 `-`（stdin）。endpoints 项形如
            {method,templateUrl,params[],sampleReqId,sampleReqHash,occurrences}。
  --host    可选，只对比该 host 的端点（templateUrl 为完整 URL 时过滤）。

归一化与 P9 模板化同口径，但**短 ID 也归一**：非首段的任意纯数段 / UUID 段 → {id}
（首段纯数如 `/2024` 保留；含字母的版本段 `/v3` 天然不匹配 → 保留）。理由：`/api/user/123`
这类 1–3 位短 ID 若不归一，同一端点换个 ID 会被误判为"新增端点"，diff 噪声掩盖真新增。
输出：新增端点清单（KNOWN 中不存在 template+method 的项），含 params 与
suspiciousId 标记，可直接粘进该资产 §1.3 矩阵与 §2 预判清单回补。
纪律提醒（§5.1）：新增端点必须**立即落盘**回补台账，diff 为空也须在台账备注
一行「能力升级轮回访 <日期>，无新增端点」。
"""
import argparse
import json
import re
import sys

# 非首段纯数（前有「段字符+/」，排除 `/123` 这种首段）+ 尾部/中间均可
NUM_SEG = re.compile(r"(?<=[A-Za-z0-9_\-]/)\d+(?=/|$|\?)")
UUID_SEG = re.compile(r"(?<=/)[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?=/|$|\?)")
URL_RE = re.compile(r"https?://[^\s\"'`\)>\|，。；]+")
PATH_RE = re.compile(r"(?<![\w/])(/[a-zA-Z0-9_\-]+(?:/[a-zA-Z0-9_\-.{}]+)+)")


def normalize(path: str) -> str:
    """按 P9 模板化口径归一化路径段（短 ID 亦归一，见模块 docstring）。"""
    p = UUID_SEG.sub("{id}", path)
    p = NUM_SEG.sub("{id}", p)
    return p.rstrip("/?").lower()


def split_url(u: str):
    """返回 (host, path)。无 scheme 的纯路径 host 为 ''。"""
    m = re.match(r"https?://([^/\s\"'`\)>\|]+)(/.*)?$", u)
    if m:
        return m.group(1).lower(), normalize(m.group(2) or "/")
    p = u.split("?")[0]
    return "", normalize(p) if p.startswith("/") else ""


def collect_known(paths):
    """从台账/预判文本抽全部已知端点，返回 {(host, normpath): set(methods)}。"""
    known = {}
    for fp in paths:
        try:
            text = open(fp, encoding="utf-8", errors="replace").read()
        except OSError as e:
            print(f"[warn] 无法读取 {fp}: {e}", file=sys.stderr)
            continue
        urls = URL_RE.findall(text) + PATH_RE.findall(text)
        for u in urls:
            host, np = split_url(u)
            if np and np != "/":
                known.setdefault((host, np), set())
    return known


def main():
    ap = argparse.ArgumentParser(description="extractEndpoints 输出 vs 台账已知端点 diff")
    ap.add_argument("--known", nargs="+", required=True, help="台账/预判文件（coverage.md 等）")
    ap.add_argument("--current", required=True, help="extractEndpoints 输出 JSON 文件，或 - 读 stdin")
    ap.add_argument("--host", default="", help="可选，只对比该 host")
    ap.add_argument("--cluster", action="store_true",
                    help="按 host 聚簇输出（停等聚簇：同 host 端点按节流分组处理，避免触发 ratelimit/封禁）")
    args = ap.parse_args()

    known = collect_known(args.known)

    raw = sys.stdin.read() if args.current == "-" else open(args.current, encoding="utf-8").read()
    data = json.loads(raw)
    endpoints = data.get("endpoints") if isinstance(data, dict) else data
    if endpoints is None:
        print("[error] 输入无 endpoints 字段（期望 {ok,count,endpoints[]}）", file=sys.stderr)
        sys.exit(2)

    added, matched = [], 0
    known_paths = {np for (_h, np) in known}  # 相对路径（host 未知）用 path-only 匹配
    for ep in endpoints:
        tpl = ep.get("templateUrl") or ""
        method = (ep.get("method") or "GET").upper()
        host, np = split_url(tpl)
        if args.host and host and args.host.lower() not in host:
            continue
        if not np or np == "/":
            continue
        if host:  # 绝对 URL：严格按 (host, path) 匹配
            hit = (host, np) in known or ("", np) in known
        else:  # 相对路径（当前 tab origin 未知）：path-only 匹配
            hit = np in known_paths
        if hit:
            matched += 1
            continue
        suspicious = [p.get("name") for p in (ep.get("params") or []) if p.get("suspiciousId")]
        added.append({
            "method": method,
            "templateUrl": tpl,
            "host": host,
            "params": [f'{p.get("name")}({p.get("in")})' for p in (ep.get("params") or [])],
            "suspiciousId": suspicious,
            "occurrences": ep.get("occurrences"),
            "sampleReqId": ep.get("sampleReqId"),
        })

    print(f"已知端点（归一化后）: {len(known)} | extractEndpoints: {len(endpoints)} | 命中已知: {matched} | 新增: {len(added)}")
    if added:
        print("\n## 新增端点（须立即回补 §1.3 矩阵 + §2 预判清单）\n")
        for a in added:
            line = f"- {a['method']} {a['templateUrl']}"
            if a["params"]:
                line += f"  params: {', '.join(a['params'])}"
            if a["suspiciousId"]:
                line += f"  [suspiciousId: {','.join(a['suspiciousId'])}]"
            if a["sampleReqId"]:
                line += f"  (sample req#{a['sampleReqId']})"
            print(line)
        print("\n回补后在本文件所在资产段备注：能力升级轮回访 <日期>，新增 N 端点已回补。")
        if args.cluster:
            print("\n## 停等聚簇（按 host 分组，逐簇 stop-and-wait 处理）\n")
            by_host = {}
            for a in added:
                by_host.setdefault(a["host"] or "(相对路径/未知host)", []).append(a)
            for h, eps in sorted(by_host.items()):
                print(f"### 簇 {h}（{len(eps)} 端点）")
                print(f"  处理纪律：本簇端点共享同一 rate-limit 桶，须 stop-and-wait——")
                print(f"  ① 开 `agent.setThrottle` 自动退避；② 簇内按单端点串行重放，")
                print(f"  ③ 遇 429/503 即停该簇、等 Retry-After 后再续；④ 簇间保留短间隔，")
                print(f"  禁止一次性并发打全簇（会触发 WAF/封禁，且静默丢包造成假阴性）。")
    else:
        print("\n无新增。按 §5.1 在台账备注一行：能力升级轮回访 <日期>，无新增端点。")


if __name__ == "__main__":
    main()
