# -*- coding: utf-8 -*-
"""硬编码敏感信息扫描器（静态 · 纯本地）
==========================================

对外接口：
    detect_hardcoded_secrets(sources_dir) -> 逐文件扫描源码/资源/配置里的硬编码敏感项

检测类别（机械正则，原样返回命中值，不脱敏——脱敏/判定交给上层）：
  - cloud_key      云厂商 AccessKey（AWS AKIA/ASIA、阿里 LTAI）
  - google_api     Google API Key（AIza...）
  - wechat_appid   微信 appid（wx 开头 16 位 hex）
  - generic_key    api_key/appkey/secret/token 等赋值形硬编码
  - jwt            JWT 令牌串
  - private_key    私钥块头（BEGIN ... PRIVATE KEY）
  - internal_url   内网地址/非标准域名硬编码（http(s) 除外 CDN/文档域名白名单）
  - db_conn        数据库连接串（jdbc:mysql 等）

边界：只做静态标记，不联网校验 key 有效性；命中不等于漏洞，判定交给上层。
"""

import os
import re

from secdroid.core.logger import get_logger
from secdroid.core.result import SecResult, fail, ok, wrap_call

_log = get_logger("detection.secrets")

_SRC_SUFFIXES = (".java", ".kt", ".xml", ".smali", ".properties", ".json", ".conf", ".cfg")

# (kind, regex, 严重度)
_SECRET_RULES = [
    ("cloud_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bLTAI[A-Za-z0-9]{12,20}\b"), "high"),
    ("google_api", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "high"),
    ("wechat_appid", re.compile(r"\bwx[0-9a-f]{16}\b"), "medium"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "high"),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"), "critical"),
    ("db_conn", re.compile(r"\bjdbc:(mysql|postgresql|oracle|sqlserver|sqlite)://[^\s\"']{4,}"), "medium"),
    ("generic_key", re.compile(
        r"(?i)\b(?:api[_-]?key|app[_-]?key|appkey|secret|access[_-]?token|client[_-]?secret"
        r"|aes[_-]?key|des[_-]?key|encrypt[_-]?key|token)[a-z0-9_\-]*"
        r"\s*[=:]\s*[\"']([A-Za-z0-9_\-+/]{8,})[\"']"), "medium"),
    ("internal_url", re.compile(
        r"https?://(?!(?:schemas\.android\.com|www\.w3\.org|xml|apache\.org|github\.com|"
        r"schemas\.mathworks|purl\.org|ns\.adobe\.com))"
        r"(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|"
        r"[A-Za-z0-9.\-]+\.(?:local|corp|internal|lan))\b[^\s\"'<>]*"), "medium"),
]

# 赋值形命中的白名单：值为占位符/空模板的跳过（减少模板工程误报）
_VALUE_NOISE = re.compile(r"^(?:true|false|null|nil|test|demo|example|xxx+|your[_-]?.*|<[^>]*>|\{\}|\$\{.*)$", re.I)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    import math
    from collections import Counter
    counts = Counter(s)
    total = float(len(s))
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _scan_file(path):
    findings = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            for lineno, line in enumerate(fh, 1):
                for kind, rex, sev in _SECRET_RULES:
                    m = rex.search(line)
                    if not m:
                        continue
                    value = (m.group(1) if m.lastindex else m.group(0)) or m.group(0)
                    if kind == "generic_key" and _VALUE_NOISE.match(str(value)):
                        continue
                    if kind == "generic_key" and _entropy(str(value)) < 3.0:
                        continue  # 低熵串（重复/顺序字符）不可能是真 key
                    findings.append({
                        "kind": kind,
                        "severity": sev,
                        "file": path,
                        "line": lineno,
                        "value": str(value)[:200],
                        "snippet": line.strip()[:200],
                    })
    except OSError as e:
        # 单文件读失败只跳过该文件；记日志避免"密钥明明在源码里却没扫出来"
        _log.warning("密钥扫描读取失败 %s: %s", path, e)
    return findings


def detect_hardcoded_secrets(sources_dir: str) -> SecResult:
    return wrap_call(_detect_hardcoded_secrets, sources_dir)


def _detect_hardcoded_secrets(sources_dir) -> SecResult:
    if not sources_dir or not os.path.isdir(sources_dir):
        return fail(f"sources_dir 不是有效目录: {sources_dir}")
    findings = []
    scanned = 0
    for root, _dirs, files in os.walk(sources_dir):
        for fn in files:
            if not fn.lower().endswith(_SRC_SUFFIXES):
                continue
            rel = os.path.join(root, fn).replace(chr(92), "/").lower()
            if any(x in rel for x in ("/test", "/tests/", "/demo", "/example", "/sample")):
                continue  # 目录白名单：测试/示例代码跳过
            scanned += 1
            findings.extend(_scan_file(os.path.join(root, fn)))
    by_kind: dict[str, list] = {}
    for f in findings:
        by_kind.setdefault(f["kind"], []).append(f)
    return ok({
        "count": len(findings),
        "scanned_files": scanned,
        "findings": findings,
        "by_kind": {k: len(v) for k, v in by_kind.items()},
        "note": "静态正则标记；命中不等于漏洞，key 有效性/可利用性由上层判定",
    })
