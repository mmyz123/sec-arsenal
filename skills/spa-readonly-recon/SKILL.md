---
name: spa-readonly-recon
description: 授权 Web 测试中，针对 SPA/JS 重渲染目标做合规只读勘探：用读 JS 包提取真实后端 API 路径，再用未授权访问探针确认访问控制失效/信息泄露。无需登录、无浏览器、无害。当目标根 HTML 无表单、反射型探针不反射、疑似 React/Next.js/Vue 等 SPA 时触发。
---
**执行契约（照 sec-workflow 执行）**：本 skill 在 `sec-workflow` 统一编排下加载（路由索引见其 §3.2 / `references/skill-registry.md`）。本 skill 不重复路由/合规/防幻觉规则——相关纪律以 `sec-workflow`「安全测试准则」与「§4 防幻觉」为准。**其中的命令/载荷/工具调用块均须原样使用，禁止擅自改动 flag/参数/工具**（确需调整须先对照 sec-workflow §3.3）。涉及落库 finding 时须对照对应专项 playbook 的 checklist / CWE·OWASP 口径，输出对齐 `sec-report` schema。


# SPA 只读合规勘探

## 何时用
- 目标为 SPA（根 HTML 无 `<form>`、反射型 XSS 探针在根路径不反射、Server 多为 nginx 且返回 SPA 兜底页）。
- 处于授权测试的 B/C 早期，**尚无登录账号**，先做"未登录公开面"彻底摸排。
- 不能越界、不能 DoS、不能下源码、不能证明破坏力。

## 流程（全部只读、低速 rate-limit）
1. **存活+指纹**：`httpx -l hosts.txt -status-code -title -tech-detect -rate-limit 50`（见 sec-recon）。
2. **WAF 初探**：`wafw00f -i targets.txt`（纯被动指纹，读响应差异，不扫漏洞）。
3. **响应头审查**：逐目标 `curl -sI`（或 httpx `-header`），记录 HSTS / X-Frame-Options / CSP / Set-Cookie(Secure/HttpOnly) / Server 版本泄露。缺失项**记为观察项**，不单独算漏洞（须结合敏感页面场景）。
4. **源码泄露探针**：对 `/.git/HEAD` `/.svn/entries` `/WEB-INF/web.xml` `/crossdomain.xml` `/robots.txt` 发 GET；若返回 SPA 兜底页或干净 404 → **无泄露**（好评）；返回真实文件内容 → 源码泄露（高危，立即停并通知厂商）。
5. **提取真实后端 API 路径**（核心）：
   - 抓根 HTML，正则提取所有 `.js` 引用 URL。
   - 抓取前 3–4 个 JS 包（cap 600KB），正则提取接口路径：
     `/(?:api|apis|v\d|open|auth|oauth|sso|user|users|account|login|logout|register|profile|password|mobile|sms|upload|file|files|order|orders|pay|payment|cart|address|exam|survey|vote|comment|comments|post|posts|message|messages|search|data|admin|manage|management|token|captcha|verify|bind|wechat|wx|sim|japi|graphql)[A-Za-z0-9_\-/]*`
   - 这些路径是 C 阶段（登录后）验证 IDOR/CSRF/逻辑/存储 XSS 的弹药。
6. **未授权访问探针**：对第 5 步挖出的敏感接口（orders/address/messages/userlist 等）发**未登录** GET/带 Accept:application/json；判读：
   - 返回真实业务 JSON/数据 → **未授权访问/信息泄露候选**（高危，待账号交叉确认）。
   - 返回 `{"success":false,"errorCode":404}` 或 SPA 兜底页或 302→登录 → 访问控制正常（无发现）。

## 关键判读
- SPA 把任意路径当前端路由 → 返回 200 + HTML 兜底页，是**假阳性**，不是真实 API。真实 API 多为 `/japi/...`、`/api/...`、`/v1/...` 且需 POST+令牌。
- 反射探针在 SPA 上不反射 ≠ 无 XSS；XSS 在登录后 UGC 渲染处才出现，需浏览器。
- 所有"发现"在未登录面仅为**候选**；IDOR/越权必须用 2 个测试账号交叉验证（合规红线）。

## 输出
- `api_paths.json`：各目标真实后端接口清单（C 阶段输入）。
- 阶段报告：明确"未登录面干净 / 哪些候选待账号验证 / 正向安全姿态（无源码泄露、nginx 无版本）"。

## 铁律
- 仅只读 + 无害标记（如 `?dxy_reflect_probe=DXYPENTESTxxxx`），不证明破坏力。
- 拦截（403/429 激增）即降速/暂停，不硬刚 WAF。
- 不越界到未授权资产。
- 发现 PII/金融/商业秘密 → 立即停止并通知厂商安全中心。
