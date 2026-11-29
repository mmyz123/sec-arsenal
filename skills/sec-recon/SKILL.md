---
name: "sec-recon"
description: "授权资产一次性全量枚举（子域/IP/CIDR/端口/服务/技术栈/JS线索）+ 每资产独立WAF评估 + 高/低价值分级，生成单一Markdown资产待办清单供 sec-workflow 依次探测回写。运行一次即可，后续不再调用。WAF限速防封禁。另含移动端/安卓 APK 攻击面枚举（§7）：授权 APK/靶机的组件/端点/库资产清单，供 sec-workflow 第二部分 软件测试工作流消费。**本 skill 的实现已由桌面 ReconBot 软件承担**（<USERPROFILE>\\Desktop\\reconbot），本文件为调用契约与纪律约束，不再手工执行枚举流程。"
status: active
version: "v2.0"
date: "2026-09-06T20:58:00.000Z"
tags: ["phaseA-once","recon","asset-enumerate","waf-safe","todo-checklist","reconbot"]
---
**执行契约（照 sec-workflow 执行）**：本 skill 在 `sec-workflow` 统一编排下加载（路由索引见其 §3.2 / `references/skill-registry.md`）。本 skill 不重复路由/合规/防幻觉规则——相关纪律以 `sec-workflow`「安全测试准则」与「§4 防幻觉」为准。**其中的命令/载荷/工具调用块均须原样使用，禁止擅自改动 flag/参数/工具**（确需调整须先对照 sec-workflow §3.3）。涉及落库 finding 时须对照对应专项 playbook 的 checklist / CWE·OWASP 口径，输出对齐 `sec-report` schema。


# sec-recon · 一次性资产全量枚举（由 ReconBot 软件执行）
> 定位：sec-workflow 阶段 A 调用一次，产出范围内全部资产的完整清单（价值分级 + 每资产 WAF 状态 + 待测试标记）。**运行一次即可，后续阶段不再调用本 skill**；生成的 Markdown 清单由 sec-workflow 阶段 B/C 逐项消费并回写测试状态。
> 只做资产发现/存活/指纹/端口/技术栈/移动端攻击面；**目录爆破、漏洞扫描、利用全部移交阶段 B/C**，不在此执行。

## 0. 调用方式（ReconBot）
```bash
# 运行方式(唯一可用形式, 必须在 reconbot 项目根目录执行: <USERPROFILE>\Desktop\reconbot):
#   python -m reconbot -d example.com ...
# 或使用打包版(参数相同): <USERPROFILE>\Desktop\reconbot\dist\reconbot\reconbot.exe -d example.com
# 基础：单/多域名/IP/CIDR 混合（-d 可多次指定）
python -m reconbot -d example.com -d api.example.com -d 192.168.1.0/24

# 完整枚举（默认含 amass/theHarvester/katana 等慢速源）
python -m reconbot -d example.com

# 快速模式（跳过慢速源，仅保留快速枚举）
python -m reconbot -d example.com --quick

# 大范围冒烟 / 断点续跑
python -m reconbot -d 192.168.1.0/24 --smoke 5
python -m reconbot -d example.com --resume

# 输出控制（-o 为输出目录，默认 ./recon_todo）
python -m reconbot -d example.com -o ./reports
python -m reconbot -d example.com --json-only -v

# 移动端 APK 攻击面枚举（§6，与 -d 互斥；--quick 时跳过 OSV 查询）
python -m reconbot --apk ./targets/app-release.apk -o ./reports

# 内网专项授权确认（-d 指向私有 IP/CIDR 时必须显式加，否则只告警并跳过、不发起扫描）
python -m reconbot -d 192.168.1.0/24 --enable-intranet
```
- 入参 `-d` 接受域名/IP/CIDR 混合、可多次指定，支持通配符 `*.example.com`。
- 配置优先级：CLI 参数 > 环境变量 `RECONBOT_OUTPUT_DIR`（输出目录）/ `RECONBOT_TOOL_DIR`（外部工具目录，默认 `~/.reconbot/tools`）；**无配置文件**。
- 输出：`{输出目录}/资产待办清单_{scope}_{date}.md`（默认 `./recon_todo`，同源产出 `.json` 与 `.hosts.tsv`）。
- 完整参数见 ReconBot 自带 `--help`。

## 1. 功能覆盖范围（对齐本 skill 原章节，ReconBot 均实现）
| sec-recon 章节 | ReconBot 实现 |
|---|---|
| §1.1 多源子域枚举 | `modules/subdomain.py`：subfinder / assetfinder / crt.sh / openssl SAN / theHarvester / katana(passive+JS) / amass(深度) |
| §1.2 存活+指纹+端口 | `modules/alive.py`(dnsx→socket兜底) · `modules/portscan.py`(naabu/nmap/socket) · `modules/fingerprint.py`(httpx 技术栈 + nmap -sV + nuclei 子域接管) |
| §1.3 完整性验收 | `core/validator.py`：全局源≥3、每域名≥2源、存活校验、关联域名归属表、JS/爬虫新域名回灌 |
| §2 价值分级 | `core/scanner.py` `_phase6_value_classification`（高价值：登录/支付/API/管理后台/导出组件/接管/旧版指纹/敏感路径线索） |
| §3 单一待办清单 | `core/report.py`：图例 `[ ][x][~][!]` + 高/低/跳过 + 移动端段 + 降级摘要 + 完整性声明 |
| §4 WAF 防护 | `modules/waf.py`（子域级+父域级双阶段特征库）+ `core/rate_limiter.py`（自适应降速/退避/域名级限速） |
| §5 工具缺失降级 | `core/tool_checker.py`：首选→备选→脚本兜底三级 |
| §7 移动端/APK | `modules/mobile.py`（经 `--apk` 接入 CLI）：组件暴露/deeplink/Provider遍历/WebView桥/库CVE(OSV)/端点线索，报告单独「移动端资产」段 |

## 2. 入参契约
- `auth_scope`：字符串数组，域名/IP/CIDR 混合，如 `["a.com","b.com","192.168.1.0/24"]`。本软件不做额外用户输入解析。
- 仅枚举清单内资产；旁站/C段/同服站点/第三方托管子域在报告中标记「范围外待确认」，不主动深探。

## 3. 输出规范（报告终点格式，ReconBot 严格遵守）
- 图例：`[ ]`待测试 | `[x]`已测试(测透) | `[~]`未深入(需回访) | `[!]`跳过(附原因)
- Web 资产行字段：`[状态][价值] 资产 | 归属域 | IP | 指纹 | 业务 | WAF状态 | 备注`
- 移动端资产行字段：`[状态][价值] 资产 | 包名 | 类型 | 暴露态 | 备注`
- 高价值置顶；末尾写完整性声明 + 工具降级摘要。
- **本清单为阶段 B/C 唯一输入**：sec-workflow 按序逐个资产探测，完成后回写状态，本 skill 不再被调用。

## 4. WAF 防护纪律（贯穿枚举全程）
被动源优先（零/极低请求量）→ 主动源低速（httpx/naabu/nmap 外网必带速率参数）；每子域独立评估 WAF，禁止假设全站一致；封禁信号（连续 403/429/拦截页/超时激增/验证码）→ 自动降速、暂停退避、持续则停止上报，不硬刚；仅做 WAF 指纹摸底，**不执行目录爆破/漏洞Fuzz**（移交 B/C），每资产 WAF 类型/阈值/拦截特征写入清单 WAF 列。

## 5. 工具缺失降级纪律
首选工具不存在 → 切备选 → 均无可脚本兜底（仅 crt.sh 解析 / WAF 比对 / JS 正则提取 / socket 存活 / OSV 查询），并写明原因。任何源失败不阻断整体：记录缺失源，靠其余源满足完整性（≥2 有效即可）。

## 6. 移动端/安卓 APK 枚举（§7，ReconBot `--apk`）
> 当目标是 Android App（APK 文件或已装包名），一次性产出该 App 的「攻击面资产清单」，供 `sec-workflow` 第二部分 软件测试工作流逐项探测回写。等价于 Web 枚举，但资产 = 组件/端点/库而非域名/IP。
> **触发方式**：`python -m reconbot --apk <path.apk|包名>`（打包版同样支持）。`--apk` 与 `-d` 互斥，同时传入直接报错退出；APK 分流不经过 Web 扫描主流程。
- **输入**：`--apk <path.apk>` 或 `--apk <包名>`（包名经 adb 定位）。
- **枚举源**（`modules/mobile.py`，工具无关 + 三级降级：apkanalyzer/aapt/jadx → androguard → 字符串提取）：
  - 包名/版本：Manifest 解析
  - 组件暴露面：Activity/Service/Receiver/Provider 的 `exported`/`permission` → 高价值 = 导出无权限组件
  - 入口面：deeplink（action=VIEW，scheme=http/https）
  - 数据面：Provider 无读写权限 → 路径遍历/SQL注入嫌疑
  - WebView 面：jadx 反编译后 grep `addJavascriptInterface`/`setAllowFileAccess(true)`
  - 库指纹/已知 CVE：OSV API 关联
  - 端点线索：反编译源码提取 URL/api host
- **输出**：报告内「移动端资产 (APK 攻击面)」段，图例同 §3，高价值(导出无权限/Provider遍历/WebView桥/已知CVE)置顶；末尾完整性声明。
- 与 Web 枚举互斥但可并行：同一目标 Web 后端走 §1，App 走本节；两节都只做发现/指纹，漏洞/利用移交 B/C（由 sec-workflow 第二部分驱动）。

## 7. 全局约束
仅测授权资产（内网/CIDR 以 `-d CIDR` 传入，**必须显式追加 `--enable-intranet` 确认授权**：未加时私有 IP/CIDR 只告警并跳过、不发起任何扫描，范围内只剩内网目标则直接退出）；**一次性产出不重复运行**，状态回写由 sec-workflow 负责；枚举/子域/存活/指纹归本软件，漏洞/利用归 B/C；移动端 APK 枚举同样一次性产出、不重复运行，由 sec-workflow 第二部分 消费回写（`--apk` 触发，见 §6）。本软件是 sec-workflow A 阶段 canonical 枚举器（`recon-and-methodology`/`recon-for-sec` 仅备选参考）。
