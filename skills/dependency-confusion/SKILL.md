---
name: dependency-confusion
description: >-
  Supply-chain testing via package-manager dependency confusion: when internal package names resolve to attacker-controlled public registries, leading to malicious install and script execution. Use for npm/pip/gem/Maven/Composer/Docker manifest review and authorized red-team supply-chain exercises. Registry 查询走 secbrowser `repeater.send` 只读接口（不手敲 npm/pip/gem 命令行）。
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整 载荷构造·工具链细节见 `references/dependency_confusion_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 路由 · 指纹识别 · 测试清单 · 检测方法论 · 防御）。具体 恶意包构造/回调 PoC 按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：按下述 ①–⑦ 步执行（secbrowser 唯一执行底座）。
> ① **怎么想（思路来源）**：供应链是 **OWASP Top 10:2025 新增的 A03**（原 2021 的"组件漏洞"升位并重定义性质——不再是"你用了有漏洞的库"，而是"**你的构建/依赖链被替换或篡改了**"）。所以本类要想的不是"有没有过期依赖"，而是四条链上哪一条**可信**：
> - **解析链（namespace 抢注）**：内部私有包名与公共 registry 同名，解析顺序私有源优先但版本/范围约束没锁 → 抢注公共同名包即被安装
> - **名称链（typosquatting）**：`reqeusts` / `numpay` / `lodahs` / `crossenv` 这类形近名 + `postinstall` 执行时机
> - **完整性链（锁文件/签名）**：无 lockfile 或 lockfile 不校验（`--no-verify` 可绕）、无制品签名、镜像源被替换
> - **CI/CD 链（最容易被忽略）**：暴露的流水线配置、构建脚本可注入、拉取私有仓库的凭据在构建日志/环境变量里、fork PR 能触发构建并读到 secrets
>
> ② **怎么构造（变形清单）**：
> - 内部包名清单：从前端 JS/锁文件/公开仓库里找**内部命名风格**（如 `@公司前缀/`、`内部工具名`）→ 这是抢注目标面
> - registry 只读探测（判断可 claim 性）：npm `registry.npmjs.org/<包名>` · PyPI `pypi.org/pypi/<包名>/json` · RubyGems `rubygems.org/api/v1/gems/<名>.json` · Maven `search.maven.org/solrsearch/select?q=<gav>` —— **404 = 无人占用 = 理论可 claim**
> - 解析顺序验证：看 `.npmrc` / `pip.conf` / `settings.xml` 里的 registry 与 scope 映射（**只读这些配置，不改**）
> - 锁文件面：`package-lock.json` / `poetry.lock` / `requirements.txt` 是否存在、是否带 integrity 哈希、是否允许 `http://` 源
> - CI/CD 面（**网页流最易测的一环**）：找暴露的构建页/流水线状态页/仓库页（GitLab/GitHub Actions/Jenkins 页），看能否看到构建日志、能否通过 fork 方式间接触发（**只在自己有权的仓库验证**）
> - 前端供应链面：页面引用的 CDN 资源是否带 SRI（`integrity` 属性）—— 缺 SRI 意味 CDN 被污染即可注入
>
> ③ **怎么判成功/失败信号**：
> - 依赖混淆成立需**同时**满足：① 目标确实引用了一个**内部命名**的包 ② 私有源优先于公共源或版本约束不严 ③ 该名字在公共 registry **可被占用**（404）。三者缺一即不成立，**只报"缺 lockfile"是无效发现**
> - 完整性缺陷：lockfile 缺 integrity 哈希 / 允许 http 源 / CDN 资源缺 SRI → 属**加固缺口**，要写成"缺少完整性校验"而非"存在供应链攻击"
> - CI 凭据泄露：构建日志/配置响应里出现 token/密钥 → **立即停止后续动作并按敏感信息处置**（不深挖、不扩大）
> - 失败信号：全部 404 但目标其实不在 CI 场景 → 本类不适用，记 `not_tested` + reason
>
> ④ **失败换哪个维度**：① 换生态（npm/PyPI/Gem/Maven/Go 各查一轮）② 换链路（解析链→名称链→完整性链→CI/CD 链，**别只盯依赖混淆**）③ 换可见面（前端 JS / 锁文件 / 流水线页 / 制品元数据）④ 换判定口径（从"有风险"升级到"三条链同时成立"）⑤ 换业务语境（问：这个系统哪条链的信任边界最弱？）
>
> ⑤ **具体 RPC 序列**：
> ```
> # 1) 摸前端/前端依赖引用
> browser.navigateAndCapture {"url":"<站点>","waitMs":2000}
> packet.search {"query":"\.js|integrity=|crossorigin"}
> source.tree {}
> source.search {"pattern":"(@[a-z-]+/[a-z0-9-]+|\.min\.js|integrity=)"}
> # 2) registry 只读探测（判断可 claim 性；禁止任何写接口/发布操作）
> repeater.send {"request":{"method":"GET","url":"https://registry.npmjs.org/<内部包名>"},"includeBody":false}
> repeater.send {"request":{"method":"GET","url":"https://pypi.org/pypi/<内部包名>/json"},"includeBody":false}
> # 3) lockfile / 源配置（只读）
> repeater.send {"request":{"method":"GET","url":"<可能的 lockfile/配置路径>"},"includeBody":false,"match":"integrity|resolved|registry|index-url"}
> # 4) CDN SRI 缺失核对
> packet.search {"query":"<script src=.*cdn"}       # 逐个看有无 integrity/crossorigin
> # 5) CI/CD 暴露面（只读自己有权访问的仓库）
> repeater.send {"request":{"method":"GET","url":"<流水线/仓库页>"},"includeBody":false,"match":"pipeline|workflow|build|log"}
> # 6) 若需验证回调（仅授权环境、自有 PoC 包）
> webhook.start {"port":0}
> ```
> > registry 一律**只读 GET**；**禁止 publish/unpublish/claim/任何写操作**，也禁止对不存在的包做实际占位。
>
> ⑥ **判定的硬门槛**：依赖混淆必须给出**三条链同时成立**的证据（内部命名 + 解析顺序不安全 + registry 404 可占用），否则只能记为加固建议。CI 凭据泄露一旦成立**单独成条**报告，不与其他项混写。
>
> ⑦ **红线（供应链类红线）**：**绝不发布/占位/抢注任何包名**（这是外部平台写操作，越界且不可逆）· 绝不修改目标 lockfile/源配置/流水线；不提交 fork PR 触发他人流水线（除非自有仓库且明确授权）；发现凭据泄露**不复制、不外传、不深挖利用**，仅记录位置与类型并脱敏；不安装到目标环境。


**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查（基于原文）
- 触发关键词：供应链 / dependency confusion（依赖混淆） / 私有包名泄露 / 公共注册表版本优先
- 核心检测：
```bash
npm view some-internal-package-name version
```
- 验证要点：
  1. 清单含疑似内部包名却无私有仓库硬锁定
  2. lockfile 缺失/过期/未在 CI 强制
  3. 解析器跨所有索引取最高匹配版本（公共 9.9.9 可胜私有 1.2.3）
  4. 生命周期脚本（preinstall/postinstall）会执行攻击者代码

# SKILL: Dependency Confusion — Supply Chain Attack Playbook

> **AI LOAD INSTRUCTION**: Expert dependency-confusion methodology. Covers how private package names leak, how public registries can win version resolution, ecosystem-specific pitfalls (npm scopes, pip extra indexes, Maven repo order), recon commands, non-destructive PoC patterns (callbacks, not data exfil), and defensive controls. Pair with supply-chain recon workflows when manifests or CI caches are in scope. **Only use on systems and programs you are authorized to test.**

## 0. QUICK START

**What to look for first**

- **Manifests** listing package names that look **internal** (short unscoped names, org-specific tokens, product codenames) without a **hard-private registry lock**.
- Evidence the **same name** might exist—or be **squattable**—on a **public** registry with a **higher semver** than the private feed publishes.
- **Lockfiles** missing, stale, or not enforced in CI so `install`/`build` can drift toward public metadata.

**Fast mental model**: *If the resolver can see both private and public indexes, and version ranges allow it, the “newest” matching version may be the attacker’s.*

中文路由提示：若任务来自「供应链 / 仓库泄露 / CI 构建」类侦察，先对照 `recon-for-sec` 把内部包名与公开注册表可对齐性列成清单。

---

## 1. CORE CONCEPT

1. **Private packages**: An organization ships libraries only on an internal registry (or under conventions that imply “ours”), e.g. a scoped name like `@org-scope/internal-utils` or an **unscoped** name such as `acme-billing-sdk`.
2. **Attacker squats the name**: The same package name is published on a **public** registry (npmjs, PyPI, RubyGems, etc.).
3. **Resolver preference**: Many setups resolve **highest matching version** across **all configured indexes** (or merge metadata), so a public `9.9.9` can beat a private `1.2.3` if ranges allow.
4. **Execution**: Package managers run **lifecycle scripts** (npm `preinstall`/`postinstall`, setuptools entry points, etc.) → **attacker code runs** on developer laptops, CI, or production image builds.

This is a **supply-chain** class issue: impact is often **broad** (many consumers) and **silent** until build or runtime hooks fire.

---

## 2. AFFECTED ECOSYSTEMS

| Ecosystem | Typical manifest | Confusion angle |
|-----------|------------------|-----------------|
| **npm** | `package.json` | **Scoped** packages (`@scope/pkg`) are **safer** when the scope is **owned** on the registry; **unscoped** private-style names are **high risk**. Multiple registries / `.npmrc` `registry` vs per-scope `@scope:registry=` misconfiguration increases risk. |
| **pip** | `requirements.txt`, `pyproject.toml`, `setup.py` | `pip install -i` / **`--extra-index-url`** merges indexes; a public index can serve a **higher version** for the same distribution name. |
| **RubyGems** | `Gemfile` | **`source`** order and additional sources; ambiguous gem names reachable from rubygems.org. |
| **Maven** | `pom.xml` | **Repository** declaration **order** and **mirror** settings; a public repo publishing the same `groupId:artifactId` under a higher version can win if policy allows. |
| **Composer** | `composer.json` | **Packagist** is default; private packages without **`repositories`**/`canonical` discipline may collide with public names. |
| **Docker** | `FROM`, image tags | **Typosquatting** on container registries (e.g. public hub) for images with names similar to internal base images. |

---

## 3. RECONNAISSANCE

**Where internal names leak**

- Committed **`package.json`**, **`requirements.txt`**, **`Gemfile`**, **`pom.xml`**, **`composer.json`** in repos or forks.
- **JavaScript source maps**, bundled assets, or **error stack traces** referencing package paths.
- **`.npmrc`**, **`.pypirc`**, **CI logs** showing install URLs or mirror endpoints.
- **Issue trackers**, **gist snippets**, and **dependency graphs** from SBOM exports.

**Check public squatting / claimability (read-only · 被动侦察，不发任何写请求)**

统一用 `repeater.send` / `browser.navigate` 直连公开注册表只读接口（本类查询目标**不是被测站**，是公开 registry，故不经 secbrowser 登录态）：

```
# npm — metadata for a name (unscoped)
GET https://registry.npmjs.org/some-internal-package-name

# npm — scoped
GET https://registry.npmjs.org/@some-scope%2Finternal-lib

# PyPI — 是否存在该版本
GET https://pypi.org/pypi/some-internal-package-name/99.99.99/json

# RubyGems — query remote
GET https://rubygems.org/api/v1/versions/some-internal-package-name.json

# Maven Central — search coordinates
GET https://search.maven.org/solrsearch/select?q=g:com.example+AND+a:internal-lib&rows=1&wt=json
```

判定：`200` 且有 version 列表 → 名字已被公开占用（不可 claim）；`404` → 可能可 claim，进 §4 仅授权环境验证。**禁止使用任何会写入/发布包名的 registry 写接口。**

中文路由提示：包名枚举完成后，在「仅授权环境」下再考虑 PoC；公开注册表查询本身多为被动侦察。

---

## 4. EXPLOITATION

> 具体载荷/命令/利用步骤见 `references/dependency_confusion_details.md`（需要时显式 Read）。

---

## 5. TOOLS

| Tool | Role |
|------|------|
| [**visma-prodsec/confused**](https://github.com/visma-prodsec/confused) | Scans manifest files for dependency names that may be **claimable** on public registries (multi-ecosystem). |
| [**synacktiv/DepFuzzer**](https://github.com/synacktiv/DepFuzzer) | Automated **dependency confusion** testing workflows (use strictly in-scope). |

Run these only against **your** manifests or **authorized** engagements; do not use to squat names for unrelated third parties.

---

## 6. DEFENSE

- **npm**: Prefer **scoped** packages (`@org-scope/pkg`) with **org-owned** scopes; set **`.npmrc`** so private scopes map to private registry and **default `registry`** is not accidentally public for internal names.
- **Pinning**: **Exact versions** + **lockfiles** (`package-lock.json`, `poetry.lock`, `Gemfile.lock`, `composer.lock`) enforced in CI.
- **pip**: Avoid careless **`--extra-index-url`**; prefer **single private index** with **mirroring**, or **explicit `--index-url`** policies in CI.
- **Maven / Gradle**: Control **repository order**, use **internal mirrors**, and **block** unexpected groupIds on release pipelines.
- **Composer**: Use **`repositories`** with **`canonical: true`** for private packages; verify Packagist is not introducing unexpected vendors.
- **Defensive registration**: **Reserve** internal names on public registries (squat your own names) where policy allows.
- **Monitoring**: Tools such as **Socket.dev**, **Snyk**, or similar SBOM/supply-chain scanners to alert on **new publishers** or **version jumps** for critical packages.

---

## 7. DECISION TREE

```text
Do manifests reference package names that could be non-unique globally?
├─ NO → Dependency confusion unlikely from naming alone; pivot to typosquatting / compromised accounts.
└─ YES
    ├─ Is the private registry the ONLY source for that name (scoped + .npmrc / single index / mirror)?
    │   ├─ YES → Lower risk; still verify CI and developer machines do not override config.
    │   └─ NO → HIGH RISK
    │         ├─ Can a public registry publish a HIGHER version inside declared ranges?
    │         │   ├─ YES → Treat as exploitable in authorized tests; prove with callback PoC.
    │         │   └─ NO → Check pre-release tags, local `file:` deps, and stale lockfiles.
    │         └─ Are lifecycle scripts disabled/blocked in CI? (reduces impact, does not remove squat risk)
```

---

## Related routing

- **From `recon-for-sec`**: When doing **supply-chain reconnaissance**, cross-link leaked manifests and internal package identifiers with the checks in **Section 3** and the decision tree in **Section 7** before proposing any publish/PoC steps.
