---
name: insecure-source-code-management
description: >-
  Source control and artifact exposure (.git, .svn, .hg, backups, .env). Use when recon finds VCS paths, 403 on hidden dirs, or backup/config leaks during authorized testing.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整各 VCS 恢复工具链（git-dumper/GitTools/svn-extractor 等）、备份/配置泄露清单、NGINX 误配信号等细节见 `references/insecure_source_code_management_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 路由 · 指纹路径 · 决策树 · 测试清单）。具体 git-dumper/GitTools/svn-extractor 命令、各 VCS 取数步骤按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **思路：这类漏洞的判定是"文件真的能读到"，不是"路径返回 200"**。先确认拿到的是源码/密钥内容本身（出现版本特征串或密钥格式），再定性。
> ② **探测顺序（按暴露面从小到大）**：版本控制目录（`.git/`、`.svn/`、`.hg/`）→ 备份文件（`.bak`/`.old`/`.swp`/`~`/`.zip`/`.tar.gz`）→ 环境与配置（`.env`、`.env.local`、`web.config`、`application.yml`、`config.php`、`Dockerfile`、`docker-compose.yml`）→ CI 配置（`.github/workflows/`、`.gitlab-ci.yml`、`Jenkinsfile`）→ 前端源码映射（`.js.map`、`*.ts`）。用 `intruder.run` 带这份清单批量探状态码。
> ③ **`.git` 泄露的正确验证不是拉整个库**（合规红线）：只看 `/.git/HEAD`、`/.git/config` 是否可读，**能读到即证实暴露**；进一步取 `/.git/config` 里的 remote 地址作为证据。**不得 clone/批量下载**。
> ④ **取到源码后用白盒能力加速**：`source.tree {}` 看目录结构、`source.readFile {"path":…}` 读具体文件、`source.search {"keyword":"password"}` 全站搜密钥线索；**有本地源码时**用 `whitebox.index {"repoPath":…}` + `whitebox.map` 把 URL 映射到代码行。
> ⑤ **判成功信号**：响应体含**真实内容特征**——`[core]`/`.git/config` 原文、`.env` 里的 `SECRET=`/`API_KEY=`、`web.config` 里的 `connectionString`、`application.yml` 里的 `password:`、`.js.map` 里的 `sourcesContent`。
> ⑥ **失败换维度**：403/404 时换**维度**：换协议（`http`↔`https`）→ 换主机名（子域、`www`、IP 直连，不同 vhost 可能配不同规则）→ 换大小写与路径变体（`.GIT/`、`/.git%2fconfig`）→ 换备份后缀组合（多试几种）→ 看是否有 WAF 静默拦截（浏览器手重放排除）。
> ⑦ **判 secrets 泄露的边界**：只报"某类密钥可读 + 一个样例"，**不得用读到的凭据登录其他系统或扩大验证范围**（§0.2 红线 2/4）。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查（基于原文）

- **触发关键词**：VCS 暴露（.git/.svn/.hg） / 备份与配置泄露 / 403 隐藏目录 / 源码管理泄露
- **核心检测**（优先探测路径见 §1 指纹路径）：
  - `/.git/HEAD` `/.git/config` `/.svn/entries` `/.svn/wc.db` `/.hg/requires` `/.bzr/README` `/.DS_Store` `/.env`
- **验证要点**：
  1. `.git/HEAD` 返回 `ref: refs/heads/` 模式 → 存在暴露
  2. 403 目录 + 200 具体文件 = 高优先提取
  3. 403 表示目录可能存在，仍试直接文件 URL
  4. 区分 403（存在）与 404（不存在）

# SKILL: Insecure Source Code Management

> **AI LOAD INSTRUCTION**: This skill covers detection and recovery of exposed version-control metadata, common backup artifacts, and related misconfigurations. Use only in **authorized** assessments. Treat recovered credentials and URLs as sensitive; do not exfiltrate real data beyond scope. For broad discovery workflow, cross-load [recon-for-sec](../recon-for-sec/SKILL.md) and [recon-and-methodology](../recon-and-methodology/SKILL.md) when those skills exist in the workspace.

## 0. RELATED ROUTING

- From **[recon-for-sec](../recon-for-sec/SKILL.md)** — scope-safe discovery, crawling, and fingerprinting before deep VCS tests.
- From **[recon-and-methodology](../recon-and-methodology/SKILL.md)** — structured methodology and evidence handling.

**中文**：与侦察类技能联动——先定范围与速率，再针对 VCS/备份做定向验证。

---

## 1. 指纹路径（探测核心）

优先探测（GET/HEAD，遵守速率限制）：

```
/.git/HEAD
/.git/config
/.svn/entries
/.svn/wc.db
/.hg/requires
/.bzr/README
/.DS_Store
/.env
```

> 完整路径变体、各 VCS 恢复工具链、备份/配置泄露清单、NGINX 误配信号 → `references/insecure_source_code_management_details.md`（需要时显式 Read）。

---

## 2. 决策树（DETECTION METHODOLOGY）

1. **Probe `/.git/HEAD`** → `ref: refs/heads/` pattern? → 标记为 Git 暴露；审查 `config` 与 `logs/HEAD` 找密钥线索。
2. **Else probe `/.svn/wc.db` or `entries`** → success? → SVN 暴露。
3. **Else probe `/.hg/requires`** → success? → Mercurial 暴露。
4. **Else probe `/.bzr/README`** → Bazaar 暴露。
5. **Parallel**: fetch **`/.DS_Store`**, **`/.env`**, common **backup extensions** on app root and parent paths.
6. **Interpret status codes**: **403 on directory** + **200 on specific files** → 高优先 file-by-file 提取。

---

## 3. 测试清单（TEST CHECKLIST）

- [ ] `/.git/HEAD` 返回 `ref: refs/heads/` 模式 → Git 暴露确认
- [ ] 403 目录 + 200 具体文件 → 高优先提取（存在性确认，**不 clone**）
- [ ] `.svn/wc.db` 或 `entries` 可读 → SVN 暴露
- [ ] `.hg/requires` 可读 → Mercurial 暴露
- [ ] `.bzr/README` / `.DS_Store` 可读 → Bazaar / 目录列表泄露
- [ ] `/.env`、`/backup.zip`、`.bak`/`.swp`/`~` 等配置/备份泄露
- [ ] 区分 403（存在）与 404（不存在）；失败换协议/主机/大小写/路径变体
- [ ] **红线**：只读 `.git/HEAD`、`.git/config` 等确认暴露，**不得 clone/批量下载**；只用读到的样例作为证据，不扩大验证范围
