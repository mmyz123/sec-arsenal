---
name: phantom-attack
description: Phantom Attack — Linux 内核 syscall 监控绕过技术分析 / POC 源码库 / 防御指南。触发：绕过 Falco/Tracee 监控、syscall evading、Linux 攻防、内核安全研究。
version: 1.0.0
author: QClaw Security Research Team
tags: [security, linux-kernel, syscall, falco, tracee, ebpf, bypass, red-team, defense]
---
**执行契约（照 sec-workflow 执行）**：本 skill 在 `sec-workflow` 统一编排下加载（路由索引见其 §3.2 / `references/skill-registry.md`）。本 skill 不重复路由/合规/防幻觉规则——相关纪律以 `sec-workflow`「安全测试准则」与「§4 防幻觉」为准。**其中的命令/载荷/工具调用块均须原样使用，禁止擅自改动 flag/参数/工具**（确需调整须先对照 sec-workflow §3.3）。涉及落库 finding 时须对照对应专项 playbook 的 checklist / CWE·OWASP 口径，输出对齐 `sec-report` schema。


# Phantom Attack — Skill 手册

## 一、项目概述

**Phantom Attack** 是由 Fhooker 在 DEFCON 29 (2021) + Blackhat US 22 (2022) 公开的 Linux 内核安全研究 POC，演示如何**可靠绕过基于 eBPF/内核模块的 syscall 监控**（Falco / Tracee 等），使安全工具完全看不见攻击者的系统调用。

> **原始仓库**: `Fhooker/phantom-attack` (GitHub)  
> **本地路径**: `<USERPROFILE>\.qclaw\workspace\phantom-attack`  
> **适用场景**: 授权渗透测试（后渗透阶段）、CTF Pwn/应急响应、安全产品评测、防御规则设计

---

## 二、技术架构（四个版本）

| 版本 | 会议 | 核心攻击原语 | 目标 |
|------|------|------------|------|
| **v1** | DEFCON 29 | `userfaultfd` + IPI + TOCTOU | 干扰 tracer 读取监控数据 |
| **v2** | DEFCON 29 | 语义混淆（semantic confusion）| 文件系统 `link` 系统调用 |
| **v3** | Blackhat 25 | 阻塞式 syscall（blocking）| Falco < 0.31.1 |
| **v4** | Blackhat 25 / DEFCON 30 | `sys_enter` 入口绕过 | 同上 + Tracee ≤ 0.4.0 |

### v1 — userfaultfd + IPI TOCTOU
- **原理**：利用 `userfaultfd` 机制在受害进程地址空间制造页面错误，使 tracer（Falco/Tracee）读取 syscall 参数时被 IPI 中断打断，导致**读取到不一致/被篡改的数据**
- **攻击面**：`connect`（网络连接隐藏）、`openat`（文件访问隐藏）
- **限制**：需要多核 CPU（≥2核）；Falco 新版本已缓解（检测 `userfaultfd` 从非 root 用户调用）
- **文件**：`phantom_v1/attack_connect.c`、`phantom_v1/attack_openat.c`

### v2 — 语义混淆
- **原理**：利用 Linux VFS 层文件操作的语义歧义，让 tracer 基于 syscall 编号的监控规则失效
- **攻击面**：`link` 系统调用（创建硬链接）
- **文件**：`phantom_v2/run.sh`

### v3 — 阻塞式 Syscall（Bocking Syscall）
- **原理**：利用内核在 syscall 执行路径中的阻塞点，攻击者可在 tracer 读取监控数据前主动阻塞自己，从而绕过事件上报
- **攻击面**：文件系统（`openat`）、网络连接（`connect`）
- **靶机**：Falco < 0.31.1
- **文件**：`phantom_v3/file/phantomv3_openat.c`、`phantom_v3/networking/client/`

### v4 — sys_enter 绕过
- **原理**：绕过基于 `sys_enter` 事件的追踪（与 v3 基于 `sys_exit` 不同），在 syscall 入口阶段即阻止监控点触发
- **核心文件**：`phantom_v4/phantomv4.c`（主攻击代码）、`phantom_v4/ptracer.c`（plain ptracer 实现）
- **部署**：`phantom_v4/run.sh`

---

## 三、文件索引

```
phantom-attack/
├── README.md                                  ← 总览（DEFCON/BH 演讲信息）
│
├── DC29_Phantom_attack_evading_*.pdf           ← DEFCON 29 演讲幻灯片（需下载）
│
├── phantom_v1/                                ← v1: userfaultfd + IPI TOCTOU
│   ├── attack_connect.c   (~12 KB)            ← 攻击 connect() 隐藏网络连接
│   ├── attack_openat.c    (~12 KB)            ← 攻击 openat() 隐藏文件访问
│   ├── Makefile
│   └── run.sh
│
├── phantom_v2/                                ← v2: 语义混淆
│   └── run.sh
│
├── phantom_v3/                                ← v3: 阻塞式 syscall
│   ├── README.md
│   ├── file/
│   │   ├── phantomv3_openat.c                 ← 文件系统阻塞攻击
│   │   └── Makefile
│   └── networking/
│       ├── client/
│       │   ├── phantomv3_connect.c            ← connect 阻塞攻击
│       │   ├── phantomv3_tcp_client.c         ← TCP 测试客户端
│       │   └── Makefile
│       └── server/                            ← eBPF/XDP TCP 服务器
│           ├── ebpf/common/                    ← libbpf 公共组件
│           ├── ebpf/headers/                  ← 内核 BPF 头文件
│           └── ebpf/libbpf/src/               ← 完整 libbpf 库（158 KB libbpf.c）
│
└── phantom_v4/                                ← v4: sys_enter 绕过
    ├── phantomv4.c         (~4.5 KB)          ← 核心攻击代码
    ├── ptracer.c           (~3.5 KB)          ← plain ptracer
    ├── Makefile
    └── run.sh
```

---

## 四、使用指南

### 4.1 阅读 POC 代码（分析原理）

**优先阅读文件**（按推荐顺序）：

1. `phantom_v4/phantomv4.c` — 最简洁，最易理解 sys_enter 绕过机制
2. `phantom_v4/README.md` — v4 详细技术说明
3. `phantom_v3/README.md` — v3 blocking syscall 原理
4. `phantom_v1/attack_openat.c` — 完整 TOCTOU 攻击实现
5. `phantom_v1/attack_connect.c` — 网络连接隐藏攻击

**读取方式**：
```
read("<USERPROFILE>\\.qclaw\\workspace\\phantom-attack\\phantom_v4\\phantomv4.c")
```

### 4.2 编译 POC（Linux 环境）

> ⚠️ **警告**：仅限授权靶机/研究环境，禁止在生产系统或未授权目标执行。

```bash
# 依赖
sudo apt install gcc make linux-headers-$(uname -r) clang llvm

# v4 编译
cd phantom_v4
make

# 运行（需要 CAP_SYS_PTRACE 或 root）
sudo ./phantomv4

# v1 编译（需要多核）
cd phantom_v1
make

# v1 对 openat 攻击（需要赋予 CAP_SYS_NICE）
chmod +x run.sh
sudo ./run.sh
```

### 4.3 防御/检测规则设计

**检测思路**（可用于 Falco 规则编写 / SIEM 关联）：
- `userfaultfd` 系统调用从非 root 用户发起 → 高置信度可疑
- 短时间内同一 PID 的 `openat`/`connect` 调用被重复追踪但参数不一致
- `ptrace` 的 `PTRACE_O_TRACESYSGOOD` 选项被异常使用
- eBPF prog 加载失败后进程未报错（静默绕过）

**参考 Falco 规则**：
```yaml
- rule: Suspicious userfaultfd usage
  desc: userfaultfd called by non-root process
  condition: syscall.name=userfaultfd and user.uid!=0
  output: "Possible phantom attack (userfaultfd evasion)"
  priority: WARNING
```

---

## 五、触发关键词

以下关键词/场景自动激活本 Skill：

| 触发类型 | 示例 |
|---------|------|
| **显式请求** | "Phantom Attack"、"phantom-attack"、"绕过 Falco"、"绕过 syscall 监控" |
| **漏洞编号** | CVE 对 Falco/Tracee 内核追踪绕过的相关漏洞 |
| **CTF Pwn** | Linux kernel syscall hijacking / eBPF evasion / kernel exploit |
| **应急响应** | 主机侧EDR/Falco告警异常消失/追踪失效 |
| **防御设计** | "如何检测 Phantom Attack"、"syscall 监控绕过防御" |
| **代码分析** | 分析/解释/审计 phantom_v* 的 C 代码 |
| **复现研究** | "复现 Phantom Attack"、"搭建测试环境" |

---

## 六、输出规范

当用户请求分析/解释/复现/防御时，按以下结构输出：

```
## [security:phantom] Phantom Attack — {版本号}

### 攻击概述
（简洁描述攻击目标和原理）

### 技术细节
（关键代码路径 / 攻击原语分析）

### 复现条件
（硬件/系统/依赖要求）

### 靶机版本
（Falco/Tracee 确认版本）

### 防御建议
（检测规则 / 内核参数加固 / 产品修复版本）

### 相关引用
（DEFCON 29 / BH 25 演讲链接）
```

---

## 七、安全伦理声明

- 本 Skill 仅供**授权安全研究**使用（CTF 竞赛、内部渗透测试、漏洞研究、威胁模拟）
- **禁止**在未经明确书面授权的系统上执行任何 POC 代码
- 违反者自负法律责任，与本 Skill 作者及使用者无关
- 防御/检测内容不受此限制
