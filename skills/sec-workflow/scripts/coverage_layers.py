#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""覆盖分层反算：把「触达 / 有段 / 有假设 / 真深度」四个数分开数。

用法:
  python scripts/coverage_layers.py <sec_todo>
  python scripts/coverage_layers.py <sec_todo> --evidence <导出.json|目录>
  python scripts/coverage_layers.py <sec_todo> --json

为什么必须由脚本给数：覆盖声明一旦可以手写，「我扫了 266 台」与「266 台测透了」
在报告里就是同一句话，而两者差着数量级的工作量。本器只回答一件事——
**哪些 host 是发过请求，哪些 host 是真的逐台验证过**。

四层的定义（由弱到强，逐层取交集）:
  触达   = 清单里出现的 host（集群行按「N 台」展开计数，这是**声称**的上限）
  有段   = coverage.md 里有 `### <host>` 独立段的 host（有段才有矩阵可查）
  有假设 = 预判文件里被点名的 host（有专属假设说明为这台想过业务）
  真深度 = 三者兼具 且 段内有严格指纹（req#N + sha256/reqhash 或 curl 块）

族扫簇（需 `--evidence`）：按 host 分组请求路径集合，≥5 台路径集合完全相同、
且路径数 ≤ 12 的为一簇。这是"同一组探针横扫一批 host"的机器形态——它不是
坏结论（族扫也能排除整族），但它**不能**算作逐台深测。无导出时明确报「判据不可达」，
不报 PASS：没有证据不等于没有问题。

退出码：0 = 正常出数（含"有缺口"，本器不判定合格与否）；2 = 输入不可读。
"""
import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import import_ledger as IL          # noqa: E402  (假设解析单一真相源)
import ledgerlib as L               # noqa: E402  (严格指纹原语)
import verify_ledger as VW          # noqa: E402  (清单解析单一真相源)
import evidence_recheck as ER       # noqa: E402  (证据解包单一真相源)

CLUSTER_N = re.compile(r"(\d+)\s*台")
# 族扫阈值单一真相源在 ledgerlib（E26/S38 与本器同判据，分写两份必漂移）。
FAMILY_MAX_PATHS = L.FAMILY_MAX_PATHS
FAMILY_MIN_HOSTS = L.FAMILY_MIN_HOSTS


class _NullReport:
    """吞掉 check_asset_todo 的告警：本器只借它的解析，不重判门禁。"""

    def add(self, *a, **k):
        pass

    fail = warn = ok = add


def _host_count(title, rtype, cells):
    """一行代表多少台 host。集群行从标题/备注里取「N 台」，取不到按 1 计。"""
    if rtype == "维度":
        return 0            # 横向检查不声称覆盖任何 host
    if rtype != "集群":
        return 1
    for txt in (title, " ".join(cells)):
        m = CLUSTER_N.search(txt)
        if m:
            return int(m.group(1))
    return 1


def _load_urls(path):
    """从导出（json/txt）取 (host, path) 对——委托 `ledgerlib.probe_url_pairs`
    （族扫判据唯一读取实现，通用证据导出与 probe/*.json 探针导出两形态都认）。"""
    return L.probe_url_pairs(path)


def _family_clusters(pairs):
    """按 host 归并路径集合——委托 `ledgerlib.family_clusters`（单一真相源）。"""
    return L.family_clusters(pairs)


def main():
    ap = argparse.ArgumentParser(description="覆盖分层反算")
    ap.add_argument("dir", help="sec_todo 台账目录")
    ap.add_argument("--evidence", action="append", default=[],
                    help="证据导出文件或目录（可多次）；用于族扫簇检测")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    d = Path(a.dir)
    if not d.is_dir():
        print(f"[FATAL] 不是目录: {d}", file=sys.stderr)
        return 2

    rows = VW.check_asset_todo(d, _NullReport())
    if not rows:
        print(f"[FATAL] 资产待办清单.md 不可读或为空: {d}", file=sys.stderr)
        return 2

    claimed = 0
    asset_hosts, cluster_hosts, dim_rows = [], [], []
    for title, (st, cells) in rows.items():
        rt = rows.types.get(title, "资产")
        n = _host_count(title, rt, cells)
        claimed += n
        key = title.split()[0] if title.split() else title
        if rt == "资产":
            asset_hosts.append((key, rt, n, st))
        elif rt == "集群":
            cluster_hosts.append((key, rt, n, st))
        else:
            dim_rows.append((key, rt, n, st))

    # ---- 各层集合 ----
    cov = d / "coverage.md"
    blocks = {}
    if cov.exists():
        for name, lines in VW.find_blocks(cov.read_text(encoding="utf-8")):
            blocks[name.split()[0] if name.split() else name] = lines

    hyps = []
    for fn in ("逻辑漏洞预判.md", "移动端漏洞预判.md"):
        f = d / fn
        if f.exists():
            hyps.append(f)
    per_host = {}
    if hyps and rows:
        parsed = IL._parse_hypotheses(d, list(rows.keys()))
        per_host = parsed.get("per_host") or {}

    layer_asset = {h for h, _t, _n, _s in asset_hosts}
    layer_seg = set(blocks) & (layer_asset | {h for h, _t, _n, _s in cluster_hosts})
    layer_hyp = set(per_host) & (layer_asset | {h for h, _t, _n, _s in cluster_hosts})
    layer_deep = {h for h in (layer_seg & layer_hyp)
                  if L.has_strict_fp("\n".join(blocks.get(h) or []))}

    # ---- 族扫簇 ----
    pairs, ev_files = [], []
    for ev in a.evidence:
        p = Path(ev)
        files = sorted(p.rglob("*")) if p.is_dir() else [p]
        for f in files:
            if f.is_file() and f.suffix.lower() in (".json", ".txt"):
                if ER.looks_like_evidence(f):
                    ev_files.append(f)
                    pairs += _load_urls(f)
    families, n_hosts_in_ev = _family_clusters(pairs) if pairs else ([], 0)

    out = {
        "dir": str(d),
        "claimed_hosts": claimed,
        "asset_rows": len(asset_hosts),
        "cluster_rows": len(cluster_hosts),
        "dim_rows": len(dim_rows),
        "layers": {
            "触达": claimed,
            "有coverage段": len(layer_seg),
            "有专属假设": len(layer_hyp),
            "真深度": len(layer_deep),
        },
        "deep_hosts": sorted(layer_deep),
        "evidence_files": [str(f) for f in ev_files],
        "evidence_hosts": n_hosts_in_ev,
        "family_clusters": families,
        "reached_not_deep": sorted((layer_asset | {h for h, _t, _n, _s in cluster_hosts})
                                   - layer_deep),
    }

    if a.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    print("== 覆盖分层反算 ==")
    print(f"目录：{d}")
    print(f"清单行：资产 {len(asset_hosts)} · 集群 {len(cluster_hosts)} · "
          f"维度 {len(dim_rows)} · 声称覆盖 host 数 {claimed}"
          f"（集群按「N 台」展开，维度不计）")
    print()
    pct = (len(layer_deep) * 100.0 / claimed) if claimed else 0.0
    print(f"  触达（清单声称）      {claimed:>6}")
    print(f"  有 coverage 独立段    {len(layer_seg):>6}"
          + ("   ← 缺 coverage.md，此层为 0" if not cov.exists() else ""))
    print(f"  有专属假设（可归属）  {len(layer_hyp):>6}"
          "   ← 只数「假设 URL 能归到该 host」的；正文提到不算")
    print(f"  真深度（三者+严格指纹）{len(layer_deep):>6}   ({pct:.1f}% of claimed)")
    print()
    if not hyps:
        print("[!] 无预判文件：假设层不可算")
    if not cov.exists():
        print("[!] 缺 coverage.md：段级与深度层不可算（不是 0，是未判）")
    if not ev_files:
        print("[!] 无证据导出：族扫簇**判据不可达**（没有导出不等于没有族扫）")
    else:
        print(f"== 族扫簇（证据 {len(ev_files)} 份 / {n_hosts_in_ev} 台 host）==")
        if not families:
            print("  未发现「≥5 台路径集合完全相同」的簇")
        for f in families:
            print(f"  {len(f['hosts'])} 台 × {f['n_paths']} 条路径同一集合："
                  + ", ".join(f["hosts"][:6]) + ("…" if len(f["hosts"]) > 6 else ""))
        print("  说明：族扫的结论对整族有效，但每台仍属「未逐台验证」，不计入真深度")

    gap = out["reached_not_deep"]
    if gap:
        print()
        print(f"== 触达但非真深度（{len(gap)} 条，列出前 15）==")
        for h in gap[:15]:
            print(f"  {h[:70]}")
    if claimed and layer_deep:
        print()
        print(f"结论：声称 {claimed} 台，真深度 {len(layer_deep)} 台"
              f"（{len(layer_deep) * 100.0 / claimed:.1f}%）。"
              f"覆盖声明须按四层分别写，不得只写触达数。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
