---
name: subdomain-takeover
description: >-
  Subdomain takeover testing. Use when recon finds a CNAME pointing to a
  third-party service (GitHub Pages, S3, CloudFront, Heroku, Azure, Shopify,
  Unbounce, etc.) that returns NXDOMAIN or a default "available" page — the
  resource was released but the DNS record was not removed. Claiming it lets an
  attacker host content on the victim's subdomain.
---

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。

> **本类 secbrowser 验证思路**：子域接管 =「DNS 还在，但指向的第三方资源已释放」。① recon 先列出所有 CNAME，筛出指向第三方平台的；② 逐条确认：访问该子域返回 NXDOMAIN / 平台默认"域名可用"页 / 404（即资源名当前无人持有）。③ **测：仅证明可接管、绝不实际注册/认领资源**。证据链＝DNS 悬空（CNAME 仍在）+ 目标资源名当前无人持有（NXDOMAIN / 平台默认页 / NoSuchBucket）+ 平台认领机制要求 CNAME 先指向才允许同名创建（天然校验，无需我们真去注册）。④ 判定：**DNS 悬空且资源名无人持有即构成可接管**，报告即结论；我们不创建那个同名资源、不托管任何内容。⑤ 红线：**只对授权域名**、仅证明+报告、**绝不注册/认领悬空资源、不挂载钓鱼/恶意页面、不滥用信任**（如发邮件欺骗）；报告时给修复建议（删 DNS 记录 / 锁资源）。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查
- 触发关键词：recon CNAME → 第三方平台、访问返回 NXDOMAIN / "No such bucket" / 平台默认页、`<service>.github.io`/`s3.amazonaws.com`/`cloudfront.net`
- 核心检测：CNAME 目标资源**当前无人持有**（NXDOMAIN / 默认可用页）
- 验证要点：
  - 常见易接管平台指纹：S3（`NoSuchBucket`）、GitHub Pages（404 但可建）、CloudFront（默认分发）、Heroku/Azure/Shopify/Unbounce/Fastly
  - 确认 CNAME 精确匹配平台要求的域名（很多平台校验 CNAME 指向才允许认领）
  - 只验证"可认领"，不实际托管内容

# SKILL: Subdomain Takeover — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: Subdomain takeover = dangling DNS. A CNAME still points to a third-party resource (S3 bucket, GitHub Pages, CloudFront, Heroku, Azure, Shopify…) that was deleted/released, but the DNS record was never removed. If you can re-create that resource, you control content on the victim's subdomain. Recon-driven, not input-injection. **（本段描述攻击者手法与威胁模型；我们的测试只"证明可接管"，绝不实际 re-create 该资源——见 §网页流执行适配与合规红线。）**

## 1. CORE CONCEPT

```
victim.example  CNAME  victim-assets.s3.amazonaws.com
                 (S3 bucket "victim-assets" deleted by owner, DNS record left)
攻击者 在 S3 创建同名 bucket "victim-assets"  → 接管 victim.example 的该子域
# （上行为攻击者威胁模型示意；本报告只证明"可接管"，绝不实际创建该资源）
```

## 2. DETECTION & PAYLOADS

### Recon filter
```text
# from asset recon: list all CNAME records
victim.example    CNAME  a.b.cdn.cloudfront.net
shop.victim.com   CNAME  victim-shop.s3.amazonaws.com
app.victim.io     CNAME  victim-app.herokuapp.com
```

### Confirm dangling (resource unclaimed)
```text
# S3
<bucket>.s3.amazonaws.com  -> "NoSuchBucket" / AccessDenied(default)
# GitHub Pages
<user>.github.io           -> 404 (repo deleted but CNAME remains)
# CloudFront
<id>.cloudfront.net        -> default distribution page / 403
# generic
dig <subdomain>            -> NXDOMAIN while CNAME still configured
```

### Prove claimability — DO NOT actually register (authorized domain only)
- **仅证明，不注册**：证据＝CNAME 仍指向 + 该精确资源名当前无人持有（NXDOMAIN / 平台默认"可用"页 / NoSuchBucket）。多数平台要求 CNAME 先指向才允许同名创建——这条机制本身即证明"若有人注册同名资源即可接管"，无需我们真去注册。
- **禁止动作**：不得创建/认领那个同名 S3 bucket、GitHub repo、CloudFront 分发或任何第三方资源；注册即构成真实接管（云厂商政策明确禁止 subdomain/S3 takeover 类操作，且可能触发封禁）。

## 3. TESTING CHECKLIST
```
□ recon 全量 CNAME 列出
□ 每条 CNAME 目标资源是否当前无人持有（NXDOMAIN / 默认页）
□ 平台指纹匹配（S3/GitHub/CloudFront/Heroku/Azure/Shopify...）
□ 证明可接管（DNS 悬空 + 资源名无人持有；CNAME 指向校验机制即天然证明，不实际注册）
□ 只验证可认领，不挂载钓鱼/恶意内容
```

> 判定硬门槛：**DNS 悬空（CNAME 仍在）且目标资源名当前无人持有即构成可接管**，报告即结论；"返回 NXDOMAIN"本身就是结论性证据，非仅前置信号。红线：**仅授权域名**、仅证明+报告、**绝不实际注册/认领悬空资源、不挂载钓鱼/恶意页面、不滥用域信任**（邮件/SSO 欺骗）；修复建议=删悬空 DNS 记录或锁资源。
