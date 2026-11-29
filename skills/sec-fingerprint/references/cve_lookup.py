#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cve_lookup.py — sec-fingerprint 指纹 -> 已知漏洞(CVE) 结构化检索辅助

设计:
  - 只读情报检索, 绝不下载/构造任何 PoC/exploit; 输出仅 CVE 元数据(风险评估用途)
  - 多源: OSV.dev (package+version 精确) + NVD 2.0 (CPE 版本范围过滤)
  - 离线优先: --db <nvd.sqlite> 存在则用本地库, 否则/--online 走联网
  - 限流/缓存/Cloudflare 重试退避; 语义化版本范围精确匹配
  - 零第三方依赖 (仅 Python 标准库)

用法:
  python cve_lookup.py -i fp.json --db nvd.sqlite -o cve_report.md
  python cve_lookup.py -i fp.json --online -o cve_report.md
  python cve_lookup.py -q "Apache 2.4.39" -q "PHP 7.3.4" --online
  python cve_lookup.py -q "bootstrap 3.3.7" --eco bootstrap:npm --online
"""
import json
import sys
import os
import re
import time
import argparse
import sqlite3
import urllib.request
import urllib.error
import urllib.parse

# ---- 指纹抽取(复用 fingerprint_compact 的 bucket 定义) ----
BUCKETS = [
    ("server", "Web服务器"), ("component", "服务器组件"), ("technology", "语言/运行时"),
    ("framework", "框架"), ("security", "安全特性"), ("os", "操作系统"), ("panel", "主机面板"),
    ("cdn", "CDN"), ("builder", "建站程序"), ("analytics", "统计/追踪"), ("cms", "CMS"),
    ("jsLibs", "前端JS库"), ("waf", "WAF"),
]

# 常见产品的 NVD CPE (vendor, product) 映射; 用于无 ecosystem 时构造 CPE 查询
CPE_MAP = {
    "apache": ("apache", "http_server"),
    "apache http server": ("apache", "http_server"),
    "php": ("php", "php"),
    "nginx": ("nginx", "nginx"),
    "tomcat": ("apache", "tomcat"),
    "apache tomcat": ("apache", "tomcat"),
    "openssl": ("openssl", "openssl"),
    "wordpress": ("wordpress", "wordpress"),
    "drupal": ("drupal", "drupal"),
    "joomla": ("joomla", "joomla!"),
    "mysql": ("oracle", "mysql"),
    "mariadb": ("mariadb", "mariadb"),
    "redis": ("redis", "redis"),
    "node.js": ("nodejs", "nodejs"),
    "nodejs": ("nodejs", "nodejs"),
    "django": ("djangoproject", "django"),
    "flask": ("palletsprojects", "flask"),
    "spring": ("vmware", "spring_framework"),
    "spring framework": ("vmware", "spring_framework"),
    "tomcat": ("apache", "tomcat"),
    "jetty": ("eclipse", "jetty"),
    "apache struts": ("apache", "struts"),
    "struts": ("apache", "struts"),
    "thinkphp": ("topthink", "thinkphp"),
    "log4j": ("apache", "log4j"),
    "fastjson": ("alibaba", "fastjson"),
    "shiro": ("apache", "shiro"),
    "openresty": ("openresty", "openresty"),
    "iis": ("microsoft", "internet_information_server"),
}

# 由 bucket 推断默认 ecosystem (前端库多归 npm; 其余留空走 NVD)
ECO_BY_BUCKET = {"jsLibs": "npm", "cms": "Packagist", "framework": ""}

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "": 0, None: 0}


# ---------- 版本比较 ----------
def parse_ver(v):
    v = str(v).strip().lstrip("vV").split("(")[0]
    nums = []
    for p in re.split(r"[.\-_+]", v):
        m = re.match(r"(\d+)", p)
        if m:
            nums.append(int(m.group(1)))
        else:
            break
    return nums


def cmp_ver(a, b):
    na, nb = parse_ver(a), parse_ver(b)
    n = max(len(na), len(nb))
    na += [0] * (n - len(na))
    nb += [0] * (n - len(nb))
    for x, y in zip(na, nb):
        if x != y:
            return -1 if x < y else 1
    return 0


def in_range(v, s_inc=None, s_exc=None, e_inc=None, e_exc=None):
    if s_inc is not None and cmp_ver(v, s_inc) < 0:
        return False
    if s_exc is not None and cmp_ver(v, s_exc) <= 0:
        return False
    if e_inc is not None and cmp_ver(v, e_inc) > 0:
        return False
    if e_exc is not None and cmp_ver(v, e_exc) >= 0:
        return False
    return True


# ---------- NVD cpeMatch 版本过滤 ----------
def nvd_affects(cve, product, version):
    # NVD 2.0: configurations 是 list[{nodes:[...]}]; 旧 1.1: dict{nodes:[...]}
    configs = cve.get("configurations") or []
    if isinstance(configs, dict):
        configs = [configs]

    def walk(ns):
        for n in ns:
            for m in (n.get("cpeMatch") or []):
                if not m.get("vulnerable"):
                    continue
                crit = m.get("criteria", "")
                parts = crit.split(":")
                if len(parts) < 5 or not parts[4]:
                    continue
                if parts[4].lower() != product.lower():
                    continue
                # cpe 第6字段(0-based index 5) 为具体受影响版本; '*' 表示通配
                cver = parts[5] if len(parts) > 5 else "*"
                s_inc = m.get("versionStartIncluding"); s_exc = m.get("versionStartExcluding")
                e_inc = m.get("versionEndIncluding"); e_exc = m.get("versionEndExcluding")
                if s_inc or s_exc or e_inc or e_exc:
                    # 有明确版本范围 -> 范围判定
                    if in_range(version, s_inc, s_exc, e_inc, e_exc):
                        return True
                elif cver and cver != "*":
                    # 无范围 + 具体版本段 -> 仅精确匹配该版本 (NVD 语义)
                    if cmp_ver(version, cver) == 0:
                        return True
                else:
                    # 通配, 视为所有版本受影响
                    return True
            if n.get("children") and walk(n["children"]):
                return True
        return False

    for cfg in configs:
        if walk((cfg.get("nodes") if isinstance(cfg, dict) else []) or []):
            return True
    return False


def norm_nvd(cve):
    cid = cve.get("id", "")
    desc = " ".join(d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en")
    sev = ""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in (cve.get("metrics", {}).get(key) or []):
            sev = m.get("cvssData", {}).get("baseSeverity", "")
            if sev:
                break
        if sev:
            break
    refs = [r.get("url", "") for r in cve.get("references", [])][:3]
    return {
        "id": cid, "component": "", "version": "", "severity": (sev or "UNKNOWN"),
        "source": "NVD", "summary": desc[:300], "refs": refs,
    }


def _osv_sev_label(raw):
    """OSV severity.score 可能是数字(如 '3.7')或 CVSS 向量串; 归一为可读标签"""
    if not raw:
        return "UNKNOWN"
    if raw[0].isdigit():
        try:
            f = float(raw)
        except Exception:
            return raw
        if f >= 9.0:
            return "CRITICAL"
        if f >= 7.0:
            return "HIGH"
        if f >= 4.0:
            return "MEDIUM"
        if f > 0:
            return "LOW"
        return "UNKNOWN"
    return raw  # 向量串原样保留


def norm_osv(v):
    sev_raw = (v.get("severity") or [{}])[0].get("score", "") if v.get("severity") else ""
    return {
        "id": v.get("id", ""), "component": "", "version": "",
        "severity": _osv_sev_label(sev_raw),
        "source": "OSV", "summary": (v.get("summary") or "")[:300],
        "refs": [r.get("url", "") for r in v.get("references", [])][:3],
    }


# ---------- 网络 ----------
def _sleep_throttle(has_key):
    # 无 key 5/30s -> 6.5s; 有 key 50/30s -> 0.7s
    time.sleep(0.7 if has_key else 6.5)


def nvd_online(cpe, product, version, api_key, cache, has_key):
    ck = f"nvd:{cpe}:{version}"
    if ck in cache:
        return cache[ck]
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode({
        "virtualMatchString": cpe, "resultsPerPage": "2000", "startIndex": "0"})
    req = urllib.request.Request(url, headers={"User-Agent": "sec-fingerprint-cve-lookup"})
    if api_key:
        req.add_header("apiKey", api_key)
    out = []
    ok = False
    use_key = api_key
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "sec-fingerprint-cve-lookup"})
            if use_key:
                req.add_header("apiKey", use_key)
            with urllib.request.urlopen(req, timeout=30) as r:
                body = r.read()
            if body[:1] in (b"<", b"!"):  # Cloudflare / HTML 拦截页
                raise urllib.error.HTTPError(url, 403, "cloudflare challenge", None, None)
            data = json.loads(body)
            for v in data.get("vulnerabilities", []):
                c = v.get("cve", {})
                if nvd_affects(c, product, version):
                    out.append(norm_nvd(c))
            ok = True
            break
        except urllib.error.HTTPError as e:
            # 带了 key 却 4xx, 极可能是无效/错误 key -> 去掉 key 重试一次
            if use_key and e.code in (400, 401, 403, 404):
                sys.stderr.write(f"[WARN] NVD 带 key 查询 {cpe} 返回 {e.code}, 改用无 key 重试\n")
                use_key = None
                continue
            sys.stderr.write(f"[WARN] NVD 查询 {cpe} 失败(HTTP {e.code}), 退避重试 {attempt+1}/4\n")
            time.sleep(3 * (attempt + 1))
        except Exception as e:
            sys.stderr.write(f"[WARN] NVD 查询 {cpe} 失败({e}), 退避重试 {attempt+1}/4\n")
            time.sleep(3 * (attempt + 1))
    if ok:
        cache[ck] = out  # 仅成功时落缓存, 避免错误结果污染
    _sleep_throttle(has_key)
    return out


def osv_online(eco, name, version, cache):
    ck = f"osv:{eco}:{name}:{version}"
    if ck in cache:
        return cache[ck]
    out = []
    ok = False
    try:
        payload = json.dumps({"package": {"ecosystem": eco, "name": name}, "version": version}).encode()
        req = urllib.request.Request("https://api.osv.dev/v1/query", data=payload,
                                     headers={"Content-Type": "application/json", "User-Agent": "sec-fingerprint-cve-lookup"})
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.load(r)
        for v in data.get("vulns", []):
            out.append(norm_osv(v))
        ok = True
    except Exception as e:
        sys.stderr.write(f"[WARN] OSV 查询 {eco}/{name} 失败({e})\n")
    if ok:
        cache[ck] = out  # 仅成功时落缓存
    time.sleep(0.5)
    return out


# ---------- 离线 SQLite ----------
def nvd_offline(db, product, version, cache):
    ck = f"db:{product}:{version}"
    if ck in cache:
        return cache[ck]
    out = []
    try:
        conn = sqlite3.connect(db)
        cur = conn.cursor()
        cur.execute("SELECT c.id, c.severity, c.description, c.configurations FROM cve c "
                    "JOIN cve_product p ON c.id=p.cve_id WHERE p.product=?", (product.lower(),))
        for cid, sev, desc, conf_json in cur.fetchall():
            try:
                conf = json.loads(conf_json) if conf_json else {}
            except Exception:
                conf = {}
            if nvd_affects({"id": cid, "descriptions": [{"lang": "en", "value": desc}],
                            "metrics": {}, "references": [], "configurations": conf}, product, version):
                out.append({"id": cid, "component": "", "version": "", "severity": (sev or "UNKNOWN"),
                            "source": "NVD(local)", "summary": (desc or "")[:300], "refs": []})
        conn.close()
    except Exception as e:
        sys.stderr.write(f"[WARN] 离线库查询失败({e}), 跳过 NVD 离线源\n")
    cache[ck] = out
    return out


# ---------- 指纹抽取 ----------
def extract(fp):
    rows = []  # (name, version, bucket)
    try:
        raw = json.load(open(fp, encoding="utf-8"))
    except Exception as e:
        sys.stderr.write(f"[ERR] 指纹 JSON 解析失败: {e}\n")
        return rows
    result = raw.get("result") if isinstance(raw, dict) else None
    if result is None:
        # 可能已是紧凑结构; 尝试直接读
        if isinstance(raw, dict) and raw.get("components"):
            for c in raw["components"]:
                rows.append((c.get("name"), c.get("version"), c.get("type", "")))
        return rows
    for key, label in BUCKETS:
        for e in (result.get(key) or []):
            n = e.get("name")
            if n:
                rows.append((n, e.get("version"), label))
    for e in (result.get("versionHints") or []):
        n = e.get("name")
        if n and e.get("version"):
            rows.append((n, e.get("version"), "版本线索"))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-i", "--input", help="recon.fingerprint 原始 JSON")
    ap.add_argument("-q", "--query", action="append", help="手动 '组件 版本' (可多次)")
    ap.add_argument("--eco", help="手动 ecosystem 映射 'name:eco' (配合 -q)")
    ap.add_argument("--db", help="离线 NVD SQLite 路径")
    ap.add_argument("--online", action="store_true", help="强制联网(NVD+OSV)")
    ap.add_argument("-o", "--out", help="输出 markdown 路径(.json 同前缀)")
    ap.add_argument("--cache", default=".cve_cache.json", help="缓存文件")
    args = ap.parse_args()

    api_key = os.environ.get("NVD_API_KEY", "")
    has_key = bool(api_key)
    cache = {}
    if os.path.exists(args.cache):
        try:
            cache = json.load(open(args.cache, encoding="utf-8"))
        except Exception:
            cache = {}

    # 收集 (name, version, eco_hint)
    items = []
    if args.input:
        for n, v, b in extract(args.input):
            eco = ECO_BY_BUCKET.get(b, "") if b in ECO_BY_BUCKET else ""
            items.append((n, v, eco or _infer_eco(n)))
    if args.query:
        for q in args.query:
            parts = q.split()
            if len(parts) >= 2:
                items.append((parts[0], " ".join(parts[1:]), _infer_eco(parts[0])))
            else:
                items.append((q, "", _infer_eco(q)))
    if args.eco:
        nm, eco = args.eco.split(":", 1)
        for i in range(len(items)):
            if items[i][0].lower() == nm.lower():
                items[i] = (items[i][0], items[i][1], eco)

    if not items:
        sys.stderr.write("[ERR] 无输入(用 -i 或 -q)\n")
        return 2

    use_offline = bool(args.db) and os.path.exists(args.db)
    if not args.online and not use_offline:
        args.online = True  # 默认在线
    if use_offline and not args.online:
        sys.stderr.write(f"[INFO] 离线优先: {args.db}\n")

    collected = {}  # id -> rec
    for name, version, eco in items:
        if not name:
            continue
        recs = []
        # OSV (有 eco 时)
        if eco:
            if args.online:
                recs += osv_online(eco, name, version, cache)
        # NVD
        vm = CPE_MAP.get(name.lower())
        if vm:
            vendor, prod = vm
            cpe = f"cpe:2.3:a:{vendor}:{prod}:*:*:*:*:*:*:*:*"
        else:
            prod = name
            cpe = f"cpe:2.3:a:*:{prod}:*:*:*:*:*:*:*:*"
        if use_offline and not args.online:
            recs += nvd_offline(args.db, prod, version, cache)
        elif args.online:
            recs += nvd_online(cpe, prod, version, api_key, cache, has_key)
        for r in recs:
            r["component"] = name
            r["version"] = version or ""
            if r["id"] not in collected:
                collected[r["id"]] = r
            else:
                # 合并来源
                if r["source"] not in collected[r["id"]]["source"]:
                    collected[r["id"]]["source"] += "," + r["source"]

    # 持久化缓存
    try:
        json.dump(cache, open(args.cache, "w", encoding="utf-8"))
    except Exception:
        pass

    recs = sorted(collected.values(), key=lambda r: -SEV_RANK.get((r.get("severity") or "").upper(), 0))
    md = render_md(recs)
    print(md)
    if args.out:
        open(args.out, "w", encoding="utf-8").write(md)
        json.dump(recs, open(args.out.rsplit(".", 1)[0] + ".json", "w", encoding="utf-8"),
                  ensure_ascii=False, indent=2)
        sys.stderr.write(f"[INFO] 已写出 {args.out}\n")
    return 0


def _infer_eco(name):
    n = name.lower()
    if n in ("bootstrap", "jquery", "vue", "react", "angular", "lodash", "axios"):
        return "npm"
    return ""


def render_md(recs):
    lines = ["## 指纹 → 已知漏洞(CVE) 结构化检索结果", "",
             "> 被动情报检索, 仅 CVE 元数据; 是否可利用须按 sec-fingerprint 第3步手动验证", "",
             "| CVE | 组件 | 受影响版本 | 严重度 | 来源 | 摘要 |",
             "|------|------|-----------|--------|------|------|"]
    if not recs:
        lines.append("| — | — | — | — | — | 未检索到该版本受影响 CVE(或无离线库/网络) |")
    for r in recs:
        lines.append(f"| {r['id']} | {r['component']} | {r['version'] or '—'} | {r['severity']} | {r['source']} | {(r['summary'] or '')[:80]} |")
    lines.append("")
    lines.append(f"命中 CVE 数: {len(recs)}")
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
