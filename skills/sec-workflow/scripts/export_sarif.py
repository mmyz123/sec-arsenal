#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""export_sarif.py — `ledger.json` → SARIF 2.1.0（供 CI / 代码扫描平台消费）。

为什么需要：SARIF 的**真价值不在格式**，而在两件本 skill 一直手工做的事——
  · `partialFingerprints`：同一问题的**稳定去重键**（跨轮、跨报告、跨平台），
    比「按标题文本去重」可靠（标题会改，路径不会）；
  · `runs[].results[].level` + `ruleId`：让 CI 能按**规则**而不是按自由文本做门禁。
另外它给出一条「报告能被工具读」的硬约束：CWE / CVSS 必须是结构化字段（S29），
自由文本里的 `CWE-209` 进不了 `properties.cwe`。

**只实现最小集**（`version`/`runs[].tool.driver.rules`/`results[]` 的
`ruleId`/`level`/`message`/`locations`/`partialFingerprints`/`properties`）：
SARIF 全字段里绝大部分（`codeFlows`/`fixes`/`invocations`）本场景无人消费，
填了只会让人以为有自动化修复可用。

用法:
    python scripts/export_sarif.py <sec_todo 目录>                  # → <dir>/findings.sarif
    python scripts/export_sarif.py <dir> -o out.sarif
    python scripts/export_sarif.py <dir> --check                     # 只校验已生成的 sarif 是否合规
    python scripts/export_sarif.py <dir> --json-summary              # 打印统计（供脚本消费）

退出码：0 = 生成/校验通过；1 = 校验失败；2 = 用法错误（无 ledger.json）。
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ledgerlib as L                                   # noqa: E402

SARIF_VERSION = "2.1.0"
SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "sec-workflow"
FP_KEY = "secWorkflowFinding/v1"

# severity 中文档位 → SARIF level（`error` 只给「严重/高」：SARIF 的 error 意味着
# 阻断合并，把「中」也升成 error 会让整个扫描在 CI 里恒红，等于没有门禁）
LEVEL_MAP = (
    ("严重", "error"), ("高", "error"),
    ("中", "warning"),
    ("低", "note"), ("提示", "note"), ("信息", "note"),
)


def sarif_level(severity):
    s = str(severity or "")
    for key, lv in LEVEL_MAP:
        if key in s:
            return lv
    return "warning"                        # 未标注严重度按 warning，不静默成 note


def _slug(text, limit=48):
    """自由文本 → 规则 id 片段（保留中英文与数字，其余折叠成 `-`）。"""
    s = re.sub(r"[^\w\u4e00-\u9fff]+", "-", str(text or "").strip().lower()).strip("-")
    return (s[:limit] or "unclassified")


def rule_key(f):
    """finding → (ruleId, 展示名)。有 CWE 用 CWE 编号（受控词表、跨项目可比），否则用类型文本。"""
    cwe = L.parse_cwe(f.get("cwe")).get("ids") or []
    if cwe:
        return f"cwe-{cwe[0].split('-')[1]}", cwe[0]
    return f"secwf-{_slug(f.get('kind'))}", str(f.get("kind") or "未分类").strip()


def fingerprint(f):
    """稳定去重键：`host + 首条端点路径 + 类型归一`（不含 req#/轮次/编号——它们逐轮变化）。

    与 CR5 的跨轮对齐键同源（稳定标识优先），但这里必须**含类型**：同一端点的
    「缺 CSP」与「缺 HSTS」是两个 finding，只按路径去重会把它们并成一条。
    """
    host = str(f.get("host") or "").strip().lower()
    paths = sorted(L.obj_paths(f.get("endpoint")))
    path = paths[0] if paths else str(f.get("endpoint") or "").strip().lower()
    raw = f"{host}|{path}|{re.sub(r'[^\w\u4e00-\u9fff]', '', str(f.get('kind') or '').lower())}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def build(ledger, src_dir=""):
    """台账 → SARIF dict。"""
    fnds = ledger.get("findings") or []
    rules, rule_index = [], {}
    results = []
    for f in fnds:
        rid, rname = rule_key(f)
        if rid not in rule_index:
            rule_index[rid] = len(rules)
            rule = {
                "id": rid,
                "name": _slug(rname) or rid,
                "shortDescription": {"text": rname},
                "defaultConfiguration": {"level": sarif_level(f.get("severity"))},
            }
            cwe = L.parse_cwe(f.get("cwe")).get("ids") or []
            # `tags` 必须含 `security`：GitHub code scanning 只把带该标签的规则当安全告警
            # 展示（缺了就沉在「其它」分类里，等于导出了没人看得见）。
            rule["properties"] = {"tags": ["security"] + cwe}
            if cwe:
                rule["properties"]["cwe"] = cwe
            rules.append(rule)
        host = str(f.get("host") or "").strip()
        ep = str(f.get("endpoint") or "").strip()
        uri = f"https://{host}{ep}" if ep.startswith("/") else (f"https://{host}/{ep}" if ep else f"https://{host}")
        props = {
            "findingId": str(f.get("id") or ""),
            "asset": host,
            "endpoint": ep,
            "severity": str(f.get("severity") or ""),
            "status": str(f.get("status") or ""),
            "hypothesis": str(f.get("hypotheses") or ""),
        }
        cwe = L.parse_cwe(f.get("cwe")).get("ids") or []
        if cwe:
            props["cwe"] = cwe
        cvss = L.parse_cvss(f.get("cvss"))
        if cvss.get("vector"):
            props["cvss"] = {"vector": cvss["vector"], "version": cvss["version"],
                             "missingMetrics": cvss.get("missing") or []}
        retest = L.classify_retest(f.get("retest"))
        if retest and retest != "?":
            props["retest"] = retest
        results.append({
            "ruleId": rid,
            "ruleIndex": rule_index[rid],
            "level": sarif_level(f.get("severity")),
            "message": {"text": f"{f.get('kind') or '未分类'} @ {ep or host}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri, "uriBaseId": "SRCROOT"},
                },
            }],
            "partialFingerprints": {FP_KEY: fingerprint(f)},
            "properties": props,
        })
    return {
        "$schema": SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {
                "name": TOOL_NAME,
                "informationUri": "https://github.com/",
                "rules": rules,
            }},
            "columnKind": "utf16CodeUnits",
            "results": results,
            "properties": {
                "ledger": str(src_dir),
                "findingCount": len(fnds),
                "note": "只含已验证 finding；未测/不可测面见台账 coverage.md（本文件不表达否定证据）",
            },
        }],
    }


def load_baseline(path):
    """读基线 SARIF（或含 `findings.sarif` 的目录）→ `{指纹: 结果摘要}`；无则 `None`。

    基线是「只有**新**问题才该亮红」的机制：没有它，接入 CI 的第一天全量 findings
    一起红，团队第一反应就是关掉扫描——门禁等于不存在。
    """
    p = Path(path)
    if p.is_dir():
        cand = p / "findings.sarif"
        if not cand.exists():
            cands = sorted(p.glob("*.sarif"))
            if not cands:
                return None
            cand = cands[0]
        p = cand
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    out = {}
    for run in data.get("runs") or []:
        for r in run.get("results") or []:
            fp = str((r.get("partialFingerprints") or {}).get(FP_KEY) or "")
            if fp:
                out[fp] = {"ruleId": r.get("ruleId"), "level": r.get("level"),
                           "text": str(((r.get("message") or {}).get("text") or ""))}
    return out


BASELINE_STATES = ("new", "unchanged", "updated", "absent")


def apply_baseline(sarif, baseline):
    """就地给每条 result 打 `baselineState`（SARIF 2.1.0 标准字段）。

    三态语义（`absent` 不用：它表示「基线有、本次没有」，那是**已修**信号，
    由基线与本次的差集表达，不该塞进本次的结果项里）：
      · `new`       基线里没有这个指纹 → 新问题（CI 只该为它亮红）
      · `unchanged` 指纹与规则/级别/描述全同 → 老问题，未变化
      · `updated`   指纹相同但规则或级别变了 → 同一问题被重新定级（要人看，但不该阻断）
    """
    if baseline is None:
        return sarif
    for run in sarif.get("runs") or []:
        for r in run.get("results") or []:
            fp = (r.get("partialFingerprints") or {}).get(FP_KEY)
            old = baseline.get(fp)
            if not old:
                r["baselineState"] = "new"
                continue
            same = (old.get("ruleId") == r.get("ruleId")
                    and old.get("level") == r.get("level")
                    and old.get("text") == ((r.get("message") or {}).get("text")))
            r["baselineState"] = "unchanged" if same else "updated"
        results = run.get("results") or []
        cur = {(r.get("partialFingerprints") or {}).get(FP_KEY) for r in results}
        run.setdefault("properties", {})["baseline"] = {
            "inBaseline": len(baseline),
            "new": sum(1 for r in results if r.get("baselineState") == "new"),
            "unchanged": sum(1 for r in results if r.get("baselineState") == "unchanged"),
            "updated": sum(1 for r in results if r.get("baselineState") == "updated"),
            "fixed": len(set(baseline) - cur),
        }
    return sarif


def validate(sarif):
    """最小合规校验 → 问题列表（空 = 通过）。**不引入 jsonschema 依赖**。"""
    bad = []
    if sarif.get("version") != SARIF_VERSION:
        bad.append(f"version 须为 {SARIF_VERSION}")
    if not str(sarif.get("$schema") or ""):
        bad.append("缺 $schema")
    runs = sarif.get("runs")
    if not isinstance(runs, list) or not runs:
        bad.append("runs 须为非空数组")
        return bad
    run = runs[0]
    rules = ((run.get("tool") or {}).get("driver") or {}).get("rules")
    if not isinstance(rules, list):
        bad.append("runs[0].tool.driver.rules 须为数组")
        rules = []
    ids = {r.get("id") for r in rules}
    for i, r in enumerate(run.get("results") or []):
        tag = f"results[{i}]"
        if r.get("ruleId") not in ids:
            bad.append(f"{tag}.ruleId `{r.get('ruleId')}` 不在 rules 中")
        if r.get("level") not in ("error", "warning", "note", "none"):
            bad.append(f"{tag}.level 非法：{r.get('level')}")
        if not str(((r.get("message") or {}).get("text") or "")).strip():
            bad.append(f"{tag}.message.text 为空")
        locs = r.get("locations") or []
        if not locs or not ((locs[0].get("physicalLocation") or {})
                            .get("artifactLocation") or {}).get("uri"):
            bad.append(f"{tag}.locations[0].physicalLocation.artifactLocation.uri 缺失")
        if not str((r.get("partialFingerprints") or {}).get(FP_KEY) or ""):
            bad.append(f"{tag}.partialFingerprints.{FP_KEY} 缺失（去重键不可省）")
        if "baselineState" in r and r["baselineState"] not in BASELINE_STATES:
            bad.append(f"{tag}.baselineState 非法：{r['baselineState']}")
    return bad


def main():
    ap = argparse.ArgumentParser(description="ledger.json → SARIF 2.1.0")
    ap.add_argument("dir", help="sec_todo 目录（含 ledger.json）")
    ap.add_argument("-o", "--out", default=None, help="输出路径（默认 <dir>/findings.sarif）")
    ap.add_argument("--check", action="store_true", help="只校验已有 sarif 文件，不重新生成")
    ap.add_argument("--json-summary", action="store_true", help="打印统计 JSON")
    ap.add_argument("--baseline", default=None,
                    help="基线 SARIF（或其所在目录）→ 给每条结果打 baselineState（new/unchanged/updated），"
                         "并统计 fixed")
    ap.add_argument("--fail-on-new", action="store_true",
                    help="有 baselineState=new 的 finding 时退出码 1（CI「只为新问题亮红」）")
    args = ap.parse_args()

    d = Path(args.dir)
    lg = L.load_ledger(d) if d.is_dir() else None
    if lg is None:
        print(f"[FATAL] {d} 下没有可读的 {L.LEDGER_FILE}", file=sys.stderr)
        return 2
    out = Path(args.out) if args.out else (d / "findings.sarif")

    if args.check:
        if not out.exists():
            print(f"[FATAL] {out} 不存在", file=sys.stderr)
            return 2
        bad = validate(json.loads(out.read_text(encoding="utf-8")))
        print("SARIF 校验：" + ("通过" if not bad else "失败"))
        for b in bad:
            print("  - " + b)
        return 1 if bad else 0

    sarif = build(lg, str(d))
    if args.baseline:
        base = load_baseline(args.baseline)
        if base is None:
            # 基线读不出来时**不许兜底**：兜「全部 unchanged」= 门禁静默失效，
            # 兜「全部 new」= 第一天全红然后被关掉。两种都让「只有新问题才亮红」
            # 变成一句空话，故直接失败。
            print(f"[FAIL] 基线不可读：{args.baseline}——无法判定哪些是新问题，"
                  f"不生成 sarif（先修好基线或去掉 --baseline）", file=sys.stderr)
            return 1
        apply_baseline(sarif, base)
    bad = validate(sarif)
    if bad:
        print("生成结果不合规（不落盘）：", file=sys.stderr)
        for b in bad:
            print("  - " + b, file=sys.stderr)
        return 1
    out.write_text(json.dumps(sarif, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    run = sarif["runs"][0]
    base_stat = (run.get("properties") or {}).get("baseline")
    if args.json_summary:
        summary = {"out": str(out),
                   "findings": len(run["results"]),
                   "rules": len(run["tool"]["driver"]["rules"]),
                   "levels": {lv: sum(1 for r in run["results"] if r["level"] == lv)
                              for lv in ("error", "warning", "note")}}
        if base_stat:
            summary["baseline"] = base_stat
        print(json.dumps(summary, ensure_ascii=False))
    else:
        print(f"[+] 已生成 {out}（{len(run['results'])} 条 finding / "
              f"{len(run['tool']['driver']['rules'])} 条规则）")
        if base_stat:
            print(f"    基线对比：new {base_stat['new']} · unchanged {base_stat['unchanged']} · "
                  f"updated {base_stat['updated']} · fixed {base_stat['fixed']} "
                  f"（基线内 {base_stat['inBaseline']} 条）")
    if args.fail_on_new and base_stat and base_stat["new"]:
        print(f"[FAIL] 有 {base_stat['new']} 条 finding 不在基线内（新问题）", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
