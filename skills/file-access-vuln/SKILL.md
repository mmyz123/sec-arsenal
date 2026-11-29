---
name: file-access-vuln
description: >-
  Entry P1 category router for file access and upload workflows. Use when
  testing download endpoints, file paths, local file inclusion, upload flows,
  preview pipelines, archive extraction, or storage and sharing boundaries.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。本 router 为 P1 分类入口，专题载荷见对应子 skill；完整载荷/变体下沉位置见 `references/file_access_vuln_details.md`。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **文件类漏洞分三条轴**：① **路径穿越**（`../` 跳出根目录）② **任意文件读**（读配置/密钥/源码）③ **任意文件写 + 执行**（上传 webshell —— **属红线 1，绝对禁止**）。第三类只判"能否落到可执行路径"，**绝不上传恶意程序**。
> ② **构造顺序**：先抓真实下载/上传请求（`browser.packetList`），拿到文件名参数后逐轴试：
>    - 穿越：`../` 变体（`....//`、`..%2f`、`%2e%2e/`、双写 `..;/`、绝对路径 `/etc/passwd`）
>    - Windows：`..\..\windows\win.ini`
>    - 读源码：`file:///etc/passwd`、`....//....//` 叠加
>    - 编码绕过：`%252e%252e%252f`（二次解码）
> ③ **判成功信号**：响应体出现**目标文件的内容特征**（`root:x:0:0`、配置文件里的 `password=`、源码里的 `<?php`），而不是"状态码变了"。
> ④ **失败换维度**：读不到时换**维度**：① 换参数位置（URL path / query / body / JSON 字段）② 换文件名来源（数字 ID → 文件名 → 哈希，猜不出就用 `intruder.run` 带字典）③ 换下载方式（`repeater.send` 直取 vs `browser.download`）④ 看是否有前置校验（需登录态 → `useBrowserSession:true`）。
> ⑤ **上传类**：用无害 `.txt` 标记验证"能否覆盖/能否落到可执行路径"，**上传后必须清理**（§0.2 测试后清理）。用 `browser.uploadFile` + `repeater.send {"files":[…],"fields":[…]}`，不要手拼 multipart。
> ⑥ **敏感文件清单是联想起点，不是探测目标**：配置文件（`web.config`/`application.yml`/`.env`）、备份（`.bak`/`.swp`/`~`）、日志、密钥文件、数据库文件。**只证明"可读"记一个样例，不批量下载**。
> ⑦ **范围判断**：读到的文件若含凭据，只报"凭据泄露"并**立即停止读取**，不要继续拖取数据库内容。

# File Access Router

这是文件系统、下载接口、上传链路与文件预览处理的分类入口。

### 速查（基于原文）

- 触发关键词：文件路径参数、下载接口、上传链路、预览处理
- 核心检测：详见正文各 §（本文件为分类路由，专项检测见 Path Traversal LFI / Upload Insecure Files 子 skill）
- 验证要点：
  - 先看入口是路径参数、下载接口还是上传流程
  - 再看问题出现在 accept、store、process、serve 哪一段
  - 路径链与上传绕过样本已并入主专题 skill，不再单独走 payload 入口

> 完整路径穿越 / 任意文件读 / 上传绕过载荷与变体见 `references/file_access_vuln_details.md`（按需 Read；本 router 为分类入口，专题 payload 在对应子 skill）。

## When to Use

- 参数、文件名、下载接口或导入流程会影响文件路径
- 目标支持上传、预览、转码、解压、分享、下载或代理文件访问
- 你需要判断当前更偏向路径穿越、LFI，还是上传验证与处理链问题

## Skill Map

- [Path Traversal LFI](../path-traversal-lfi/SKILL.md): 路径穿越、文件读取、wrapper、包含链
- [Upload Insecure Files](../upload-insecure-files/SKILL.md): 上传校验、存储路径、处理链、覆盖、预览与分享边界

## Recommended Flow

1. 先看入口是路径参数、下载接口还是上传流程
2. 再看问题出现在 accept、store、process、serve 哪一段
3. 小样本路径链和上传绕过样本已经并入主专题 skill，不再单独走 payload 入口

## Related Categories

- [injection-checking](../injection-checking/SKILL.md)
- [business-logic-vulnerabilities](../business-logic-vulnerabilities/SKILL.md)
