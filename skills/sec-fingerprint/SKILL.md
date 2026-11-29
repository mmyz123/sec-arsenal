---
name: "sec-fingerprint"
description: "技术栈指纹探测 + 按指纹匹配并验证已知漏洞（CVE/版本漏洞）+ 版本→CVE 多源结构化检索（NVD 2.0 + OSV，离线优先）。sec-workflow D 类入口；**网页指纹主源 = secbrowser 的 recon.fingerprint（浏览器优先、复用 B 阶段捕获、零新请求、省 token）**，CLI（httpx/nmap）仅作轻量交叉校验；漏洞检索走 `references/cve_lookup.py`（被动精确映射，避开 NVD 限流/Cloudflare）；验证结果对接 sec-report，CWE 弱点假设转 §3.2 专项 playbook。**安卓 .apk 目标走 1E/2G 分支：调用 secdroid 底座 `fingerprint_apk`/`match_cve`（七层指纹 + native_lib 9 类 .so + 本地 _CVE_KB 21 条真实 CVE，纯静态离线、不出利用代码），真实实现见 secdroid skill §指纹/CVE 模块增强（v6）。**"
status: active
version: "v3"
date: "2026-08-28T09:00:00.000Z"
---

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查（基于原文）
- 触发关键词：技术栈 / 指纹识别 / 版本探测 / 已知漏洞 / CVE / 中间件 / 按指纹测 CWE 类弱点 / **安卓 APK / 移动端技术栈 / 原生库(.so) CVE**
- **核心检测**：网页目标优先走 secbrowser（零新请求，见 1A）；**安卓 `.apk` 目标走 1E/2G 分支调用 secdroid 底座 `fingerprint_apk`/`match_cve`**（纯静态离线、不出利用代码）。
- **核心检测（网页，浏览器侧，零新请求）**：
```powershell
# 1) 确保已捕获该 host 流量(若 B 阶段已 navigate 则跳过); 2) 调 secbrowser 指纹
Invoke-SecAgent 'recon.fingerprint' '{"host":"http://127.0.0.1:8901"}'
```
- **轻量交叉校验（可选，仅补盲区/出 CVE 关键词）**：
```bash
httpx -u <target> -td -silent -no-color
```
- 验证要点：
  1. 所有 PoC 必须手动验证有效后才写入报告
  2. 用无害载荷测试（RCE 用 `echo sec_test`）
  3. 版本匹配是核心：指纹不准→漏报/误报
  4. 优先级 P0=RCE/命令执行 最高

> ⚠️ **命令执行纪律**：下方所有命令/载荷块**原样使用**，禁止擅自改动 flag、参数或工具；确需调整须先经 `sec-toolbox`（由 `sec-workflow` 路由）并对照 `sec-workflow` §3.3。本 playbook 不裸写工具命令。

# 技术栈指纹探测与已知漏洞验证（sec-fingerprint）

## 触发场景
完成 sec-recon 枚举后，需定位目标技术栈并匹配验证已知漏洞（CVE/版本漏洞）时加载。触发词见顶部「速查」。

## 前置条件
- 已完成 sec-recon 阶段1侦察：已知目标域名/IP、开放端口
- 授权已确认（不得在未经授权目标上执行）
- **secbrowser 指纹前置**：该 host 在 B 阶段已 `browser.navigate` 并完成一次捕获（recon.fingerprint 复用已捕获响应头/Cookie/源码树，**不发起新请求**）。若本 skill 被独立调用且该 host 无捕获，先 `browser.navigate` 一次再指纹（仅 1 个请求）。

---

## 核心流程（4步）

### 第1步：技术栈指纹探测（secbrowser 优先 + 省 token 归一化）

> **铁律对齐 sec-workflow #2「secbrowser 优先」**：指纹主源一律走 `secbrowser-agent` 的 `recon.fingerprint`，CLI 仅作交叉校验。recon.fingerprint 基于**已捕获会话数据**识别，**零额外网络请求、零额外 token**，且自带内容级版本回退（见其 api.md）。

#### 1A. secbrowser 指纹（主源，必做）
```powershell
# 确保 Agent 在线(否则先 launch.ps1); 连上第一件事开全局节流(省 token 跨全对话)
Invoke-SecAgent 'agent.setEconomy' '{"enabled":true,"maxBodyLen":512,"stripBase64":true}'
# 若本 host 尚未 navigate(独立调用场景), 先导航一次(仅 1 请求, 产生捕获):
# Invoke-SecAgent 'browser.navigate' '{"url":"http://127.0.0.1:8901","waitUntil":"domcontentloaded"}'
# 调指纹(传完整 origin 以按 host:port 范围化 + 可缓存)
Invoke-SecAgent 'recon.fingerprint' '{"host":"http://127.0.0.1:8901"}'
```
**省 token 关键（务必照做，不要直接把 RPC 全文贴进上下文）**：
1. 用 `curl ... -o fp_now.json` 把 RPC 响应**存盘**，不直接回显（stdout 只留字节数）；
2. 再用归一化小工具压成紧凑表，只有这张表进上下文：
```bash
curl -s -m 20 -X POST http://127.0.0.1:8890/json -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"recon.fingerprint","params":{"host":"http://127.0.0.1:8901"}}' \
  -o fp_now.json
python "<USERPROFILE>/.workbuddy/skills/sec-fingerprint/references/fingerprint_compact.py" fp_now.json
```
- `fingerprint_compact.py` 会：丢空 bucket / 同名去重(留最高置信+带版本) / 丢弃无版本且已在别处出现的 `versionHints` 噪声(Socket.IO/Prototype/RequireJS 等源码误报源) / 末尾输出 `CVE关键词:` 直接喂第2步。
- 典型效果：14 bucket 全量 JSON（常 >200 行）→ 紧凑表 ≤25 行，压缩 ≈70–90%。

> **缓存纪律（效率）**：同一 `host:port` 在本会话内**只指纹一次**，结果存 `fp_now.json`（或按 host 命名）。再次需要直接复用文件，不重发 RPC。

**错误码处理**：
- `PARAM_MISSING` → 没传 `host` 且当前无会话：补 `host` 或先 `browser.navigate`。
- `PRECONDITION` → 该 host 无捕获数据：先 `browser.navigate` 一次再指纹；**不要**改用 CLI 替代（仍走 secbrowser 优先）。

#### 1B. httpx 轻量交叉校验（按需，非必做）
仅当满足下列之一才跑，避免无谓请求/重复：
- recon.fingerprint 返回的组件**很少或置信普遍 low**（疑似前端重渲染/SPA 漏捕）；
- 需要 httpx 的 Wappalyzer 数据集做二次印证；
- 第2步 nuclei `-etags` 需要更宽的技术栈关键词。
```bash
httpx -u <target> -td -silent -no-color
# 输出：[URL] [技术栈1,技术栈2,...]  -td = --tech-detect
```
**合并规则**：以 recon.fingerprint 为准；httpx 命中但 secbrowser 未检出的组件，**补**入指纹表并标 `source:httpx`；版本冲突以 secbrowser 内容级回退版本优先（更贴近真实响应）。

#### 1C. nmap 深度指纹（仅端口/服务未知时）
仅当 sec-recon 未给出端口/服务版本、或需确认非常规端口中间件时：
```bash
nmap -sV --script=banner,http-server-header,http-headers,http-waf-detect,http-waf-fingerprint -p80,443,8080,8443 <target>
```

#### 1D. 关键端点手动验证（补充，原表保留）
| 端点 | 探测内容 |
|------|---------|
| `/favicon.ico` | mh3 哈希匹配（Wappalyzer/FOFA） |
| `/README.md` | 版本泄露 |
| `/package.json` | Node.js 版本/依赖 |
| `/WEB-INF/web.xml` | Java 中间件 |
| `/config.php` | PHP 版本 |
| `/.git/config` | Git 信息泄露 |
| `/manager/html` | Tomcat 管理后台 |
| `/_profiler` | Symfony profiler |
| `/phpinfo.php` | PHP 版本详情 |
| `/debug=true` | Laravel debug 模式 |

#### 1E. 安卓 APK 指纹（分支：当目标是 `.apk` 文件时走此步，替代 1A–1D）
> 网页指纹(1A–1D)对 `.apk` 无效。安卓走 **secdroid 底座** `fingerprint_apk` / `match_cve`（纯静态、离线、合规边界内，**不出利用代码**）。本 skill 只描述调用契约，真实实现见 `secdroid` skill §指纹/CVE 模块增强（v6，已校验 137 项断言全绿）。

> ⚠️ **导入铁律**：该包 `__init__` 把 `fingerprint_apk` 属性名覆盖成了函数，必须用 `sys.modules[...]` 取真实模块，否则 `fp_mod.fingerprint_apk(...)` 报 `AttributeError: 'function' object has no attribute 'fingerprint_apk'`。
```python
import sys
sys.path.insert(0, '<USERPROFILE>/Desktop/SecDroid')
import modules.detection.fingerprint_apk          # 触发导入（勿用 from ... import，会被覆盖成函数）
fp_mod = sys.modules['modules.detection.fingerprint_apk']   # ✅ 取真实模块
from modules.intelligence import cve_match

# light=True：dexdump 流式抽 dex 原始字节，内存安全，专治 300MB+/30-DEX 大 APK（>120MB 自动降级）
# light=False（默认 jadx）：抽全量 SDK 版本 → 版本相关 CVE 可确认；小 APK 用此项
res = fp_mod.fingerprint_apk(r'C:\path\to\target.apk', None, False, True)
assert res.get('success'), res.get('error')
d = res['data']
# ① 七层技术栈指纹
for l in d['layers']:
    if l.get('version') and l['version'] != 'unknown':
        print(l['type'], l['name'], l['version'])
# ② CVE 匹配结果（fingerprint_apk 已内嵌调用 match_cve，按严重度降序，含 fixed_version）
for c in d['cves']:
    print(c['severity'], c['cve'] or '(未知版本/kb_advisory)', c['framework'], '升级到', c.get('fixed_version'))
# ③ 真实 CVE 计数（剔除 example/kb_advisory 噪声用 cve_count；total 含全部）
print('cve_count=%s total=%s' % (d['risk_summary']['cve_count'], d['risk_summary']['total']))
```
- **native_lib 层（v6 新增）**：自动从 `.so` 抽 openssl / libcurl / libxml2 / sqlite / zlib / libpng / libwebp / freetype / expat 版本并标 `native_lib` 层（light 模式也能抽，因扫 .so 字节）。
- **light 模式 SDK 版本盲区**：dexdump 仅抽 WebView API 字符串，okhttp/gson 等 SDK **版本常为 `unknown`** → 版本相关 CVE 退化为 `kb_advisory`（未确认）。要确认这类 CVE，用 `light=False`（jadx 默认模式，小 APK 可跑；大 APK >120MB 自动降级 light）。
- **light 模式 WebView 风险面**：`d.webview_api_hits` 回传 `addJavascriptInterface`/`loadUrl`/`setJavaScriptEnabled` 等 8 类存在性计数；仅存在性证据，调用类关联需 jadx 默认模式（light 拿不到调用图）。
- **RN 版本**：react-native 分支经 `_RN_VERSION_PATTERNS` 从 `assets/*.bundle`/dex 抽版本（非 `unknown`）。

**第1步输出格式（紧凑表，直接来自 1A 归一化结果）：**
```
## 技术栈指纹(归一化)
| 类型 | 组件 | 版本 | 置信 |
|------|------|------|------|
| Web服务器 | Apache | 2.4.39 | high |
| 语言/运行时 | PHP | 7.3.4 | high |
| 前端JS库 | Bootstrap | 3.3.7 | high |
| 前端JS库 | jQuery | 2.1.4 | high |

⚠️ WAF: 无
CVE关键词: Apache,PHP,Bootstrap,jQuery
```

---

### 第2步：根据指纹搜索并匹配已知漏洞

#### 2A. 版本→CVE 结构化检索（cve_lookup，离线优先，推荐，被动精确映射）
> 在主动打 nuclei / 查 searchsploit **之前**先做**被动、精确的版本→CVE 映射**：给指纹表的每个 `(组件, 版本)`，返回该版本**确实受影响**的 CVE（按 NVD CPE 配置的版本范围本地判定）。覆盖无 nuclei 模板、无 ExploitDB PoC 的漏洞，且离线优先可绕开 NVD 限流/Cloudflare。详细方法与离线库建库见 `references/cve_lookup.md`。

```bash
# 离线优先(有本地 NVD SQLite 时, 避开限流/无网)
python "<USERPROFILE>/.workbuddy/skills/sec-fingerprint/references/cve_lookup.py" -i fp.json --db nvd.sqlite -o cve_report.md
# 在线(NVD 2.0 + OSV, 设 NVD_API_KEY 提额, 带缓存/退避)
python "<USERPROFILE>/.workbuddy/skills/sec-fingerprint/references/cve_lookup.py" -i fp.json --online -o cve_report.md
# 手动指定(无指纹 JSON 时)
python "<USERPROFILE>/.workbuddy/skills/sec-fingerprint/references/cve_lookup.py" -q "Apache 2.4.39" -q "PHP 7.3.4" --online
```
- 输入 `-i fp.json`：第1步 `recon.fingerprint` 原始 RPC 响应（与 `fingerprint_compact.py` 同输入），自动抽取 `(组件, 版本)`。
- 多源聚合：**OSV.dev（package+version 精确，生态包优先）+ NVD 2.0（CPE 版本范围过滤，通用产品权威）**，按 CVE ID 去重。
- **NVD 稳定性必读**：无 key 限流 **5/30s**、有 key **50/30s**、Cloudflare 偶发拦截、无 SLA；2024+ 大量 CVE **缺 CVSS/CPE**（enrichment 积压超 2.7 万）→ **必须 OSV 并行、离线库同样需配 OSV**，单靠 NVD 会漏报/误报。
- 输出：Markdown 表（CVE / 组件 / 受影响版本 / 严重度 / 来源 / 摘要）+ 同前缀 `.json`。**仅元数据，不含 PoC/exploit；是否可利用按第3步手动验证。**

#### 2B. nuclei CVE 模板批量扫描（主动验证，补充 2A 命中项）
```bash
nuclei -u https://target.com -t cves/ -tags tech-detect -silent   # 自动匹配已检测技术栈
nuclei -u https://target.com -t cves/ -etags thinkphp,php,nginx   # 用第1步 CVE关键词 指定
nuclei -u https://target.com -t cves/ -severity critical,high -silent  # 按严重程度过滤
```

#### 2C. searchsploit 本地 exploitdb 搜索（✅ 已安装）
```bash
searchsploit "ThinkPHP 5.0"   # 按框架/版本关键词
searchsploit --cve 2021-44228 # 按 CVE
searchsploit -p 46150         # 按 EDB-ID 复制 PoC 到当前目录（验证用）
```

#### 2D. 手动 CVE 搜索（nuclei 无模板时补充）
| 技术栈 | 搜索关键词 |
|--------|---------|
| ThinkPHP | CVE ThinkPHP RCE |
| Struts2 | CVE Struts OGNL |
| Spring | CVE Spring RCE |
| phpMyAdmin | CVE phpMyAdmin |
| Fastjson | CVE Fastjson 反序列化 |
| Shiro | CVE Shiro 550 / 721 |
| Log4j | CVE-2021-44228 |
| Spring4Shell | CVE-2022-22965 |
| WordPress | CVE WordPress 插件/主题 |

#### 2E. nuclei 自定义 PoC 模板扫描
```bash
nuclei -u https://target.com -t exposed-panels/ -severity medium,high -silent
nuclei -u https://target.com -t exposed-applications/default-logins.yaml -silent
nuclei -u https://target.com -t misconfiguration/ -silent
```

#### 2F. 按技术栈映射 CWE 弱点类（弱点假设，非结论 → 转 §3.2 playbook）
> 指纹命中下列技术栈时，列出其**常见 CWE 弱点类**作为进一步验证的假设，交由 `sec-workflow` §3.2 对应专项 playbook 证实/排除。

| 技术栈 / 组件 | 常见 CWE 弱点类（假设） | 转 §3.2 playbook |
|---|---|---|
| Web 框架(ThinkPHP/Spring/Struts) | CWE-94 代码注入 · CWE-502 反序列化 | cmdi / deserialization-insecure |
| Java/PHP 反序列化(Fastjson/Shiro) | CWE-502 反序列化 | deserialization-insecure |
| 一切动态渲染输出 | CWE-79 XSS | xss-cross-site-scripting |
| ORM / DB 层 | CWE-89 SQL 注入 | sqli-sql-injection |
| URL/资源获取点 | CWE-918 SSRF | ssrf-server-side-request-forgery |
| 文件上传/解压 | CWE-434 上传 · CWE-22 路径遍历 | upload-insecure-files / file-access-vuln |
| 认证/会话组件 | CWE-287 认证缺陷 · CWE-384 会话固定 | auth-sec / authbypass-authentication-flaws |
| 服务端模板 | CWE-1336 SSTI | ssti-server-side-template-injection |
| 命令拼接处 | CWE-77 命令注入 | cmdi-command-injection |

#### 2G. 安卓 APK CVE 关联（分支：接 1E 的 `res`）
> 安卓不跑 cve_lookup.py / nuclei（那套是网页 CVE）。`fingerprint_apk` **已内嵌** CVE 匹配结果在 `res['data']['cves']`（见 1E ②），无需重复调用。下列仅用于**在线扩面**：用 OSV 补齐本地 `_CVE_KB` 未覆盖的 CVE。
```python
# 仅当需 OSV 在线扩面（版本已知时效果最佳，即非 light 模式）；离线复用 1E 的 data.cves 即可
cve = cve_match.match_cve(fingerprint=res, online=True)   # 自动解 data.layers（过滤 framework/native_lib/sdk/hardening/webview_h5 且版本非 unknown）
for m in cve['data']['matches']:          # 已按 critical>high>medium>low>info 降序
    print(m['severity'], m['cve'], m['framework'], '升级到', m.get('fixed_version'))
print('count=%s' % cve['data']['count'])
```
- **离线优先**：1E 的 `data.cves`（`online=False` 本地 KB，21 条真实 CVE：log4j / spring / okhttp / libcurl / libxml2 / openssl …）已够用；`online=True` 走 OSV（TTL 缓存、限流退避）仅扩面。
- **范围边界**：国内 SDK（高德/友盟/TNet）版本 KB 未覆盖 → CVE=0 属预期，非漏检；WebView 仅存在性提示，调用点需人工复核。
- **结论口径**：以 `data.risk_summary.cve_count` 计真实确认 CVE 数，避免 `kb_advisory`/`example` 噪声 inflate。

**第2步输出格式：**
```
## 已知漏洞搜索结果
### cve_lookup 版本映射结果(2A, 优先)
| CVE-2021-9999 | Apache 2.4.39 | HIGH | NVD(local) | 被动精确匹配, 待第3步验证 |
### nuclei CVE扫描
| 漏洞ID | 漏洞名称 | 技术栈 | 严重程度 | 匹配方式 |
|-------|---------|--------|---------|---------|
| CVE-2022-XXXX | ThinkPHP RCE | ThinkPHP 5.0.24 | critical | cves/2022/CVE-2022-XXXX.yaml |
### searchsploit结果
- ThinkPHP 5.0 → 多个RCE PoC（需验证）
- Nginx 1.18 → 无已知RCE
### 手动CVE确认
- Log4j CVE-2021-44228 → 需目标使用Log4j
### CWE 弱点假设
- ThinkPHP 5.0.24 → CWE-94 / CWE-502（转 cmdi/deserialization 验证）
```

---

### 第3步：漏洞验证与优先级排序
> ⚠️ 所有漏洞必须手动验证 PoC 是否有效后才能写入报告。
#### 验证流程
```
1. 提取 nuclei/searchsploit 输出的 PoC
2. 确认目标版本与 PoC 适用范围匹配
3. 用无害载荷测试（如 RCE 用 echo 标记、SQL 用布尔盲注）
4. 成功利用 → 进入报告；失败 → 记录原因
```
#### 优先级排序原则
| 优先级 | 类型 |
|-------|------|
| P0 | RCE/命令执行 |
| P1 | 未授权访问（后台/数据库） |
| P2 | SQL注入、文件上传getshell |
| P3 | 存储型XSS、敏感信息泄露 |
| P4 | 配置不当、无害信息泄露 |

#### 验证结果写入
```
## 漏洞验证结果
| 漏洞ID | 技术栈 | PoC可用性 | 验证结果 | 优先级 |
|-------|--------|---------|---------|-------|
| CVE-2022-XXXX | ThinkPHP 5.0.24 | ✅ PoC有效 | 成功利用RCE | P0 |
| CVE-2021-44228 | Log4j | ❌ 目标未使用Log4j | 验证失败 | - |
```

---

### 第4步：输出结构（对接 sec-report）
验证有效的漏洞，按以下格式汇总后传入 sec-report：
```markdown
## 技术栈指纹信息（供 sec-report 使用）
### 指纹探测结果(归一化)
| 组件 | 版本 | 来源 |
|------|------|------|
| Apache | 2.4.39 | recon.fingerprint |
| PHP | 7.3.4 | recon.fingerprint |
### 验证有效漏洞
- [V-01] [严重] ThinkPHP 5.0 RCE (CVE-2022-XXXX) — https://target.com
  - 验证方式：nuclei CVE扫描 + 手动PoC验证
  - 影响：无需认证远程代码执行
```

---

## 协同（按 sec-workflow 路由，避免重复与裸命令）
- **指纹主链路（本 skill 内）**：`sec-workflow` → **`sec-fingerprint`** → 调 `secbrowser-agent` `recon.fingerprint`（浏览器优先、复用捕获、省 token）→ 归一化工具压成紧凑表 →（按需）`httpx`/`nmap` 轻量交叉校验。
- CLI 工具(`nuclei`/`searchsploit`/`cai-tools`)由本 skill **直接 `Skill` 加载 `sec-toolbox`** 执行交叉校验（限速/WAF/落地，命令模板在其 §2.1），不必回经 `sec-workflow`；本 playbook 不裸写命令；URL 层指纹（响应头/技术栈）走 `secbrowser-agent` 原生探针；SPA 指纹缺口→`secbrowser-agent` 补探（即 1A 主链路）；验证有效漏洞→`sec-report` 按 §1.1 落库；第2E 步 CWE 弱点假设→§3.2 对应 playbook 证实/排除；命中即由 `sec-workflow` 按名 `Skill` 加载。
- **与 secbrowser 其它能力衔接**：指纹发现的"版本特征"可回写资产清单；若指纹暴露可疑端点/参数，转 §3.2 专项 playbook 或 sec-toolbox 深度利用。
- **安卓 APK 路由（目标为 `.apk` 时）**：本 skill 的 1E/2G 分支仅描述调用契约，**真实实现在 `secdroid` skill 底座**（`fingerprint_apk`/`match_cve`，v6 已校验 137 项断言全绿）。网页指纹仍走本 skill 主链路（secbrowser→cve_lookup→nuclei）；两者 CVE 机制独立（网页=OSV/NVD/nuclei，安卓=本地 `_CVE_KB`），**不可混用**。

## 工具版本要求
| 工具 | 最低版本 | 用途 |
|------|---------|------|
| nuclei | v3.3.2 | CVE 模板扫描，模板路径 `<USERPROFILE>\nuclei-templates` |
| httpx | 最新版 | 技术栈检测（轻量交叉校验） |
| nmap | 7.99+ | 服务指纹 + HTTP 深度探测（仅端口未知时） |
| searchsploit | ✅ 已安装 | 本地 exploitdb（CVE/关键词/EDB-ID 复制） |
| python | 3.x | 运行 `fingerprint_compact.py` 归一化（仅本地转换，非测试驱动） |

## nuclei templates 同步
模板已装至 `<USERPROFILE>\nuclei-templates`（803 CVE + 2580 yaml）。首次使用先 `nuclei -update-templates` 防 CVE 漏报。

## 注意事项
1. **指纹探测不主动攻击**：recon.fingerprint 不发新请求、httpx/nmap 为信息收集，天然合规
2. **PoC 验证用无害载荷**：RCE 用 `echo sec_test` 而非真实恶意命令
3. **结果对接 sec-report**：验证后的漏洞按其格式写入报告
4. **版本匹配是核心**：指纹不准 → 漏洞误报率高
5. **nuclei -update-templates 必须执行**：模板过期会导致 CVE 漏报
6. **省 token 纪律（本 skill 新增）**：recon.fingerprint 响应**必须存盘 + 归一化**后才进上下文，禁止把 14 bucket 全量 JSON 直接贴入；同 host:port 仅指纹一次（缓存）
7. **secbrowser 优先**：即使 httpx/nmap 更快，指纹主源仍是 recon.fingerprint（铁律 #2）；CLI 仅补盲、不替代
8. **安卓 APK 分支（1E/2G）纯静态、合规边界**：`fingerprint_apk`/`match_cve` 仅做技术栈指纹→CVE 关联评估，**不出利用代码、不发起请求**；light 模式 WebView 风险面仅给存在性证据，调用类关联需 jadx 默认模式人工复核；国内 SDK 未覆盖导致的 CVE=0 属预期非漏检；且调用须用 `sys.modules['modules.detection.fingerprint_apk']` 取模块（包 `__init__` 覆盖属性名）。
