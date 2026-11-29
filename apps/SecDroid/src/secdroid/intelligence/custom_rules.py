# -*- coding: utf-8 -*-
"""自定义规则引擎（T5 · 扫描层）

JSON 规则文件格式（数组）：
  [{"id": "RULE-001", "pattern": "some_regex", "severity": "high",
    "masvs_control": "MASVS-CODE-1", "cwe": "CWE-79",
    "file_glob": "*.java", "suggest_fix": "可选修复建议", "description": "可选说明"}]

对外接口：
  run_custom_rules(rules_file=None, rules=None, sources_dir=None, recursive=True)
        -> 加载规则（文件路径或内联列表）→ 逐文件逐行匹配 → 统一 findings
  CustomRuleEngine.from_file(path) / .from_rules(list) / .scan_file(path) /
        .scan_directory(dir, recursive=True)

规则要求：id/pattern/severity 必填，severity ∈ SEV_RANK（否则整体 fail 给出明确错误，
不静默降级）；pattern 非法正则同样整体 fail（规则由授权方提供，底座不做执行沙箱，
规则作者自行保证正则安全）。

三字段纪律：无规则 / 无目录 / 规则文件不存在 / JSON 解析失败 → 明确 error。
"""

import fnmatch
import json
import os
import re

from secdroid.core.finding import SEV_RANK, make_finding
from secdroid.core.result import fail, ok, wrap_call
from secdroid.core.scan_skips import ScanSkips

SCAN_SUFFIXES = (".java", ".kt", ".smali", ".xml", ".js", ".json", ".gradle", ".smali")
MAX_MATCH_LOC = 20


class CustomRuleEngine:
    """可复用的规则引擎实例：加载一次，扫多个目录。"""

    def __init__(self, rules):
        if not isinstance(rules, list) or not rules:
            raise ValueError("规则列表为空")
        self.rules = []
        for r in rules:
            if not isinstance(r, dict):
                raise ValueError(f"规则项必须是对象: {r!r}")
            rid = r.get("id")
            pattern = r.get("pattern")
            severity = r.get("severity")
            if not rid or not isinstance(rid, str):
                raise ValueError("规则缺少 id")
            if not pattern or not isinstance(pattern, str):
                raise ValueError(f"规则 {rid} 缺少 pattern")
            if severity not in SEV_RANK:
                raise ValueError(
                    "规则 {} 的 severity 非法: {!r}（可选: {}）".format(
                        rid, severity, "/".join(sorted(SEV_RANK))))
            try:
                regex = re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"规则 {rid} 的 pattern 非法: {exc}") from exc
            self.rules.append({
                "id": rid,
                "regex": regex,
                "pattern": pattern,
                "severity": severity,
                "masvs_control": str(r.get("masvs_control", "") or ""),
                "cwe": str(r.get("cwe", "") or ""),
                "file_glob": str(r.get("file_glob", "") or ""),
                "suggest_fix": str(r.get("suggest_fix", "") or ""),
                "description": str(r.get("description", "") or ""),
            })

    # -- 加载 ------------------------------------------------------------
    @classmethod
    def from_rules(cls, rules):
        return cls(rules)

    @classmethod
    def from_file(cls, path):
        if not path or not isinstance(path, str):
            raise ValueError("规则文件路径不能为空")
        if not os.path.isfile(path):
            raise ValueError(f"规则文件不存在: {path}")
        with open(path, encoding="utf-8", errors="ignore") as fh:
            try:
                data = json.load(fh)
            except ValueError as exc:
                raise ValueError(f"规则文件 JSON 解析失败: {exc}") from exc
        if isinstance(data, dict):
            data = data.get("rules")  # 兼容 {"rules": [...]} 包装
        return cls(data)

    # -- 扫描 ------------------------------------------------------------
    def _match_glob(self, rel, rule):
        glob = rule["file_glob"]
        if not glob:
            return True
        posix = rel.replace(os.sep, "/")
        base = posix.rsplit("/", 1)[-1]
        return fnmatch.fnmatch(posix, glob) or fnmatch.fnmatch(base, glob)

    def _scan_lines(self, rel, lines):
        out = []
        for rule in self.rules:
            if not self._match_glob(rel, rule):
                continue
            locs = []
            matched_text = ""
            for i, line in enumerate(lines):
                m = rule["regex"].search(line)
                if m:
                    locs.append(f"{rel}:{i + 1}")
                    if not matched_text:
                        matched_text = line.strip()[:200]
                    if len(locs) >= MAX_MATCH_LOC:
                        break
            if locs:
                out.append(make_finding(
                    check="custom_rule",
                    severity=rule["severity"],
                    cwe=rule["cwe"],
                    masvs_control=rule["masvs_control"],
                    evidence={
                        "rule": rule["id"],
                        "pattern": rule["pattern"],
                        "count": len(locs),
                        "locations": locs,
                        "matched": matched_text,
                    },
                    suggest_fix=rule["suggest_fix"],
                    component=rel.split("/")[-1].split(os.sep)[-1],
                    rule_id=rule["id"],
                    description=rule["description"],
                ))
        return out

    def scan_file(self, path):
        """扫单个文件，返回 findings 列表（不带三字段包装）。"""
        with open(path, encoding="utf-8", errors="ignore") as fh:
            lines = fh.read().splitlines()
        return self._scan_lines(os.path.basename(path), lines)

    def scan_directory(self, directory, recursive=True):
        """扫目录，返回 (findings, files_scanned, degraded)。"""
        if not os.path.isdir(directory):
            raise ValueError(f"目录不存在: {directory}")
        findings = []
        scanned = 0
        degraded = []
        skips = ScanSkips(degraded, label="custom_rules")
        if recursive:
            walker = os.walk(directory)
        else:
            walker = [(directory, [], os.listdir(directory))]
        for root, _dirs, names in walker:
            for name in names:
                if not name.lower().endswith(SCAN_SUFFIXES):
                    continue
                path = os.path.join(root, name)
                if not os.path.isfile(path):
                    continue
                try:
                    with open(path, encoding="utf-8", errors="ignore") as fh:
                        lines = fh.read().splitlines()
                except OSError as e:
                    skips.skip(path, e)
                    continue
                scanned += 1
                rel = os.path.relpath(path, directory).replace(os.sep, "/")
                findings.extend(self._scan_lines(rel, lines))
        skips.flush()
        return findings, scanned, degraded


# ---------------------------------------------------------------------------
# 三字段 API（server 路由 / secdroid 顶层共用）
# ---------------------------------------------------------------------------
def run_custom_rules(rules_file=None, rules=None, sources_dir=None, recursive=True):
    return wrap_call(_run_custom_rules, rules_file, rules, sources_dir, recursive)


def _run_custom_rules(rules_file, rules, sources_dir, recursive):
    if not rules_file and not rules:
        return fail("需提供 rules_file（JSON 规则路径）或 rules（内联规则列表）")
    if not sources_dir or not isinstance(sources_dir, str):
        return fail("需提供 sources_dir（待扫描目录）")
    try:
        engine = CustomRuleEngine.from_file(rules_file) if rules_file else \
            CustomRuleEngine.from_rules(rules)
    except (ValueError, OSError) as exc:
        return fail(str(exc))
    try:
        findings, scanned, degraded = engine.scan_directory(sources_dir, recursive=bool(recursive))
    except ValueError as exc:
        return fail(str(exc))
    return ok({
        "findings": findings,
        "count": len(findings),
        "files_scanned": scanned,
        "degraded": degraded,
        "rules_loaded": len(engine.rules),
        "sources_dir": sources_dir,
    })
