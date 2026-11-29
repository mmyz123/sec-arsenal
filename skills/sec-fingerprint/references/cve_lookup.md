# 基于技术栈指纹的已知漏洞（CVE）结构化检索 — sec-fingerprint 第2步增强

> 配套脚本：`references/cve_lookup.py`（零第三方依赖，仅 Python 标准库；只读情报检索，不含任何 PoC/exploit 下载）

## 为什么需要（补足 nuclei / searchsploit 的盲区）

原第2步依赖的两类工具，对"指纹 → CVE"场景都有缺口：

| 工具 | 本质 | 缺口 |
|---|---|---|
| `nuclei -t cves/` | **主动扫描器**（发请求打已知模板） | 不是"版本→CVE 查询器"；模板需 `-update-templates` 且只覆盖有模板的 CVE；不发请求就查不到 |
| `searchsploit` | 本地 ExploitDB（CVE/关键词/EDB-ID） | 偏 PoC 利用，需联网更新；非"精确版本范围匹配"，易漏报未写 PoC 的 CVE |

`cve_lookup.py` 解决的是**被动、精确的版本→CVE 映射**：给 `(组件, 版本)`，返回该版本**确实受影响**的 CVE 列表（按 NVD CPE 配置的版本范围本地判定），覆盖无 nuclei 模板、无 ExploitDB PoC 的漏洞。

## 多源策略与优先级（关键）

单靠 NVD 已不可靠（见下"稳定性事实"），必须多源聚合：

1. **OSV.dev（优先，package+version 精确）** — 给定 `ecosystem+name+version` 直接返回受影响 CVE，无需 vendor，对生态包（npm/PyPI/Go/Maven/Composer/cargo/RubyGems）最准最快。
2. **NVD 2.0（权威，CPE 匹配）** — 通用产品（Apache/PHP/nginx/Tomcat/MySQL…）主源；CPE 配置含版本范围，可本地精确过滤。
3. **CISA Vulnrichment / GitHub Advisory（补 NVD 缺失）** — NVD 2024+ 大量 CVE 缺 CVSS/CPE，这两个源补分数与 CWE。

去重：按 CVE ID 合并多源结果。

## NVD 稳定性事实（必读，决定用法）

- **限流极严**：无 API key 仅 **5 请求 / 30 秒**；有 key 也才 **50 请求 / 30 秒**。批量指纹必须加 key（`NVD_API_KEY` 环境变量）并自退避，否则直接 403。
- **Cloudflare 前置**：偶发返回 `Attention Required!` 拦截页，`cve_lookup.py` 已内置重试+退避。
- **无 SLA**：NVD 条款明示"不保证连续/无中断"。
- **enrichment 积压（更严重的"不稳定"）**：2024-02 起 NIST 削减富化，2025 年底未标注 CVE 超 **27,000**；2024+ 大量 CVE **缺 CVSS/CPE** → NVD 的 CPE 版本匹配对新漏洞覆盖差。**因此 OSV 必须并行**，不能单靠 NVD。

→ 实战用法：**离线优先**（本地 NVD 2.0 SQLite）+ OSV 回落；联网时 NVD+OSV 并行且必带缓存。

## cve_lookup.py 用法

```bash
# 离线优先：从本地 NVD SQLite 查（避开限流/Cloudflare/无网）
python cve_lookup.py -i fp.json --db nvd.sqlite -o cve_report.md

# 在线：NVD 2.0 + OSV，带缓存/限流/退避（设 NVD_API_KEY 提额）
python cve_lookup.py -i fp.json --online -o cve_report.md

# 手动指定若干组件（无指纹 JSON 时）
python cve_lookup.py -q "Apache 2.4.39" -q "PHP 7.3.4" --online

# 生态包显式指定 ecosystem（更准）
python cve_lookup.py -q "bootstrap 3.3.7" --eco bootstrap:npm -online
```

- 输入 `-i fp.json`：recon.fingerprint 原始 RPC 响应（与 `fingerprint_compact.py` 同输入），自动抽取 `(组件, 版本)`。
- `--db nvd.sqlite`：离线库优先；不存在则该源跳过并告警。
- `--online`：强制联网（默认：有 `--db` 则离线优先，否则在线）。
- 缓存：`--cache .cve_cache.json`（默认），命中则不再请求，省配额。
- 输出：Markdown 表（CVE / 组件 / 受影响版本 / 严重度 / 来源 / 摘要）+ JSON（同路径 `.json`）。

> 合规：脚本仅返回 CVE 元数据（ID/描述/严重度/参考链接），**绝不下载或构造利用代码**。输出为风险评估情报，是否真正可利用须按第3步手动验证。

## 离线本地库（NVD 2.0 feed → SQLite）

建库一次，之后离线查询。规模：NVD 2.0 feed 解压约 2–3GB，建 SQLite 索引后 RAM < 1GB（总预留 3–5GB）；**注意离线库同样继承 NVD enrichment 积压（新 CVE 缺 CPE），故仍须 OSV 并行**。

```python
# build_nvd_sqlite.py（一次性建库，仅标准库）
import json, gzip, sqlite3, glob, re, os
FEED_DIR = "nvd_cves_2.0"          # 放 nvdcve-2.0-*.json.gz 的目录
DB = "nvd.sqlite"
conn = sqlite3.connect(DB); c = conn.cursor()
c.execute("CREATE TABLE IF NOT EXISTS cve(id TEXT PRIMARY KEY, severity TEXT, published TEXT, description TEXT, configurations TEXT)")
c.execute("CREATE TABLE IF NOT EXISTS cve_product(cve_id TEXT, product TEXT)")
c.execute("CREATE INDEX IF NOT EXISTS idx_prod ON cve_product(product)")
def products_of(conf):
    out=set()
    def walk(ns):
        for n in ns:
            for m in (n.get("cpeMatch") or []):
                p=m.get("criteria","").split(":")
                if len(p)>=5 and p[4]: out.add(p[4].lower())
            if n.get("children"): walk(n["children"])
    walk((conf or {}).get("nodes") or [])
    return out
for f in glob.glob(os.path.join(FEED_DIR,"*.json.gz")):
    data=json.load(gzip.open(f,"rt",encoding="utf-8"))
    for v in data.get("vulnerabilities",[]):
        cv=v.get("cve",{}); cid=cv.get("id","")
        desc=" ".join(d.get("value","") for d in cv.get("descriptions",[]) if d.get("lang")=="en")
        sev=""
        for m in cv.get("metrics",{}).get("cvssMetricV31",[]) or cv.get("metrics",{}).get("cvssMetricV30",[]) or []:
            sev=m.get("cvssData",{}).get("baseSeverity",""); break
        conf=json.dumps(cv.get("configurations",{}),ensure_ascii=False)
        c.execute("INSERT OR REPLACE INTO cve VALUES(?,?,?,?,?)",
                  (cid,sev,cv.get("published",""),desc,conf))
        for pr in products_of(cv.get("configurations",{})):
            c.execute("INSERT INTO cve_product VALUES(?,?)",(cid,pr))
    print("imported",f)
conn.commit(); conn.close()
```

导入后 `cve_lookup.py --db nvd.sqlite` 即可离线精确查询（版本范围过滤在脚本内对 `configurations` 字段完成）。

## 版本范围精确匹配说明

NVD CVE 的 `configurations.nodes[].cpeMatch[]` 携带 `versionStartIncluding/Excluding`、`versionEndIncluding/Excluding`。脚本用语义化版本比较判定目标版本是否落在受影响区间；**无版本边界的 cpeMatch 视为"所有版本受影响"**；未知 vendor 的产品回落为"线索（版本未确认，需人工核对）"而非直接定论，避免误报。

## 与第2步其它环节的衔接

- `cve_lookup.py` 输出 → 作为第2步"已知漏洞搜索结果"的 **精确版本映射** 一节（优先于 nuclei 主动打、searchsploit）。
- 其命中且本机有 nuclei 模板的 CVE → 第3步用 nuclei 主动验证（PoC 用无害载荷）。
- 命中但无模板/无 PoC → 转 §3.2 对应专项 playbook 做弱点假设验证（如 CWE-94/502 等），不凭 CVE 存在即下结论。
