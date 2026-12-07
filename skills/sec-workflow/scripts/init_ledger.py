#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
台账脚手架（ledger scaffold）· sec-workflow

用法：
    python init_ledger.py <sec_todo 目录> [--mobile] [host1 host2 ...]

为给定资产生成合规三文件骨架（资产待办清单.md / 逻辑漏洞预判.md / coverage.md）
+ finding 快照 findings.md，作者只需填内容，不必再对格式契约
（避免 verify_ledger 的格式误伤）。
若文件已存在则跳过（不覆盖，防误删已有账）。

coverage.md 骨架内嵌各机检门禁的占位要素（E3b 无写面声明范例 / E11 序列段 /
E12 回访行 / E14 基线要素 / E17 系统性横向类段 / 类台账竖线格式），
新台账从"零格式 FAIL 起步"。资产清单内嵌「授权范围」行（E16）与「优先级」列
（E2 分诊）——两者缺失只 WARN，但骨架默认带上，免每次手补。
E3b 声明行的证据格带 curl 占位——无写面声明必须附枚举证据指纹，
骨架不带占位则"生成即 FAIL"（实测：每资产一条 E3b FAIL）。

--mobile：安卓流项目。预判文件改生成 `移动端漏洞预判.md`（M-XX 假设表，
格式见 SKILL.md §2 安卓侧执行），不生成网页预判文件——E9 门禁读预判文件，
混生成会让安卓假设逃过门禁。混部项目（网页+安卓资产同轮）先按网页建，
再手动补移动端预判文件（E9/gen_report 均已聚合两份）。

契约口径与 verify_ledger.py / ledger_schema.json 对齐：矩阵强制列 = 匿名 + 证据；
低权/自己/他人/管理员 为推荐列（缺失仅 WARN）。
"""
import sys
from pathlib import Path

TPL_TODO = """> 授权范围（红线 #1 越界守卫 · E16）：<待填授权域/边界，如 *.example.com、10.0.0.0/8；越界测试违红线>

| 资产 | 类型 | 级别 | 优先级 | 状态 | 备注 |
| --- | --- | --- | --- | --- | --- |
{rows}"""

TPL_PREDICT = """# 逻辑漏洞预判（Web 流）

| 假设编号 | 类型 | URL | 理由 | 通道(A/B) | 来源表 | 状态 | 轮次 | 类 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

> 行格式示例（**直接往下加行，不要把示例当数据**）：
> `| L-01 | 越权读他人订单 | /api/order/{id} | 参数像 ID 且返回他人字段 | A | 触发表 | 已排除（401 归属校验；req#12） | 本轮 | idor |`
>
> 「状态」列写**结论**（机检 S19）：`已证实` / `部分证实` / `已排除`（排除也是有效结论）；
> 不可测（网关兜底/需凭证/被封）写 `不可测(原因:…)`——它是终结但**不进命中率分母**；
> 决定不测则写 `not_tested(reason:…)` 给出归因。裸「待验证/未验证」= 列了不测，标 `[x]` 前会被拦。
> 结论为命中（已证实/部分证实）的假设，须有 findings 表的某条 finding 承接（正向写 `F-001`，
> 或由 findings 的「关联假设」列指回本编号）。命中率读数：`python scripts/hyp_hitrate.py {sec_todo}`。
>
> 「通道」列：A=特征匹配（参数像 ID/路径嵌 uid），B=业务语义推理（钱/身份/流程反推）——
> 「参数像 ID 所以测 IDOR」只算 A。每资产 ≥1 条 B，高价值资产 ≥3 条（机检 E9）。
> 「来源表」列：这条假设从哪张联想表产出（`触发表`/`§0.5`/`形态表`/`反向索引`/`L-明细`/
> `种子包`/`表外`）——不记则「哪张表产出最高命中」不可计算（机检 S19 提示）。
> 「轮次」列：留空=本轮新写；`carry_forward` 继承来的行会带来源轮次（命中率分本轮/继承两列读数）。
> 「类」列（机检 S27）：这条假设测的是**哪一类**——填该资产类台账里的中文类名或 playbook 名
> （如 `SQL 注入` / `sqli`，两轮写法请统一，判据按原名等值比对、不做族归类猜测）。
> 判「已排除」时**必须填**：否则无法核对「该类在类台账里真的记了测」，「不测」与「没测成」
> 在台账上就不可区分（一条假设写 `not_tested(reason:…)` 结清、对应 playbook 从未加载过）。
"""

TPL_PREDICT_MOBILE = """# 移动端漏洞预判（安卓流）

| 假设编号 | 类型 | 组件/入口 | 理由 | 通道(A/B) | 来源表 | 状态 | 轮次 | 类 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

> 行格式示例（**直接往下加行，不要把示例当数据**）：
> `| M-01 | Provider 未鉴权 | ContentProvider(exported=true) | 无权限声明即可 query | A | 触发表 | 已证实（见 F-001） | 本轮 | M-05 |`
>
> 「状态」列写**结论**（机检 S19）：`已证实` / `部分证实` / `已排除`；不可测写
> `不可测(原因:…)`（终结但不进命中率分母）；决定不测则写 `not_tested(reason:…)`。
> 裸「待验证/未验证」标 `[x]` 前会被拦；命中须有 finding 承接。通道/来源表列口径同网页流。
> 「类」列（机检 S27）：填移动端类台账里的类名或 playbook 名；判「已排除」时必填，
> 否则无法核对「该类在类台账里真的记了测」（口径同网页流）。
"""

# 模板内嵌各机检门禁的占位要素（E3b 声明范例带指纹 / E6 未测原因示例行 /
# E11 序列示例行 / E12 回访行 / E14 基线五要素 / 类台账竖线格式）——新台账从
# "零格式 FAIL/WARN 起步"，而不是每个新台账都从格式误伤开始（防格式误伤
# 正是本脚手架的目的）。占位行均带「示例」标记，作者替换时整行换掉。
TPL_COVERAGE_ASSET = """### {host} 授权矩阵 [web] [标准] [判定依据待填]

> 状态词只写字面量：已判定态用 `SAFE` / `VIOLATED`（勿写口语化安全词——E5 正向白名单外一律 FAIL）；未测态用 `not_tested(端点不可见)` / `blocked(需凭证)` / `限流暂弃` / `out_of_scope(超出授权范围)`。已判定格须附可重放指纹，形如 ``SAFE|curl "…" → 200``（或 `req#N reqhash:<≥6hex>`）。矩阵若无写端点行，须用一行声明并附指纹（E3b 三态出口）：`无写端点（结构性不存在）` 或 `写端点（未登录不可达·写面未知）`。

| 对象\\角色 | 匿名 | 低权 | 自己 | 他人 | 管理员 | 证据 |
| --- | --- | --- | --- | --- | --- | --- |
| 示例对象(待替换为真实业务对象) | not_tested(端点不可见) | not_tested(端点不可见) | not_tested(端点不可见) | not_tested(端点不可见) | not_tested(端点不可见) | 枚举端点后回填 |
| 写端点（无此攻击面，示例） | not_tested(端点不可见) | 未测 | not_tested(端点不可见) | 未测 | 未测 | curl -sI "https://{host}/" → 405/仅 GET（示例：packetList 枚举全部端点无 POST，结构性无写面须如此声明并附指纹） |

靶子行为基线（E14）：WAF 形态=未测 / 限流阈值=未测 / 错误页=未测 / 登录门控=未测 / 两路基线（repeater 直连 vs 浏览器导航）=未测

### 序列/状态机（CP4 · 高价值必填）
> 仅高价值/多步流需画；跨≥2边组合路径强制（token重用 / 写后读归属篡改）。用 secbrowser `sequence.run` 编排。

| 序列 | 步骤 | 观测 |
|---|---|---|
| 示例：同 token 两次调用 | ①会话取 token ②带同一 token 重放写端点 | 第二次是否仍成功（token 重用，示例，实测后替换） |
| 示例：写后读归属 | ①以 A 写 B 的归属字段 ②以 B 读 | 归属是否被改（先删后读归属篡改，示例） |

### 模板外对象/流（CP5 · 防模板锚定）
| 对象/流 | 来源 | 假设 | 业务推理链(因→果,≥20字) | 状态 |
| --- | --- | --- | --- | --- |
| 示例：订单批量导出 | 业务直觉 | 导出接口可遍历 orderId | 若导出接口未校验归属，遍历 orderId 可批量导出他人订单 PDF | 已排除 |

### 未测原因（§6 报告门禁数据源）
| 端点 | 态 | 原因 |
| --- | --- | --- |
| 示例对象(待替换为真实业务对象) | not_tested(端点不可见) | 枚举端点后回填真实对象名与结论 |
| 写端点（无此攻击面，示例） | not_tested(端点不可见) | packetList 枚举全部端点均为 GET（附上表 curl 枚举证据） |
| 待补 | blocked(需凭证) | 缺登录态，无法构造他人 |

### 类台账（轨道一 · 竖线分隔：类|playbook|结果）
tested:示例类|sqli-sql-injection|已排除(无害载荷无回显)
not_tested:示例类|race-condition|reason:需并发触发条件

### 系统性横向类（CP6 · 逐类交代，不适用也记 not_tested+reason）
| 类 | 端点/入口 | 假设与结论 | 证据 |
| --- | --- | --- | --- |
| CORS 反射凭据 | 待补 | 待补（ACAO 是否反射任意 Origin 且带凭据） | 待补 |
| SSRF | 待补 | 待补（URL/回调/图片拉取类参数可否打内网或云元数据） | 待补 |
| 越权读配置 | 待补 | 待补（actuator/env/swagger/debug/env 端点是否未授权可达） | 待补 |
| 批量枚举/导出 | 待补 | 待补（列表/导出接口能否遍历他对象） | 待补 |

### 最强模式全量覆盖（不计成本 · 四视角/全量端点/模式扩散/多轮证伪）
| 维度 | 覆盖对象 | 状态 | 证据/落点 |
| --- | --- | --- | --- |
| 多视角独立假设 | 四视角各自产出（业务语义/参数特征/序列状态/证伪审计），互不可见 | not_tested | 填**本资产假设表里的真实编号**且 ≥2 个不同编号（如 `H-01,H-05`） |
| 全量端点台账 | 逐端点建格（含写端点 L0–L2），不以模块结论外推 | not_tested | 填**台账内已入账**的 `req#N` + 严格指纹 |
| 模式扩散 | 已确认模式横向铺到同类端点/同类资产 | not_tested | 填已确认的 `F-NNN`，或**另一台 host** |
| 多轮对抗证伪 | 至少一轮「只找反例」复审并留推翻记录 | not_tested | 填一条 **refuted** 的假设编号或 finding 号 |

> 四维是**收益排序**（换维度 > 同维堆量）。落点必须指向**该维真正产出的那类实体**且真实存在：
> 多视角→真实假设编号（≥2 个）、全量端点→台账内真实 req#、模式扩散→F-NNN 或另一台 host、
> 对抗证伪→refuted 的假设或 finding。四行同写一个 `req#40` 会被判「共用落点」——那正是
> 「为过门禁而填」的形态。`partial`/`not_tested` 须写阻在哪；标 `[x]` 时不得留 `not_tested`（机检 S39）。

- 能力升级轮回访：endpoint_diff 无新增（E12 占位，实测后替换为真实结论）
"""

# 安卓流 coverage 骨架：行=组件（非端点），不放 E3b 无写面声明行——静态
# 「无导出组件」的证据是 audit_apk 输出而非 req#/curl 指纹，放了反而触发
# E3b FAIL（脚手架必须生成即 0 FAIL）；作者枚举后自行补声明行时按 web 模板
# 的口径附证据（动态面附 replay req#N）。其余子段与 web 同构。
TPL_COVERAGE_ASSET_MOBILE = """### {host} 授权矩阵 [mobile_special] [标准] [判定依据待填]

| 对象\\角色 | 匿名 | 低权 | 自己 | 他人 | 管理员 | 证据 |
| --- | --- | --- | --- | --- | --- | --- |
| 示例组件(待替换为真实组件，如 com.x.ExportedActivity) | not_tested(端点不可见) | not_tested(端点不可见) | not_tested(端点不可见) | not_tested(端点不可见) | not_tested(端点不可见) | audit_apk 枚举导出组件后回填 |

靶子行为基线（E14）：Root/越狱态=未测 / 明文传输-pinning=未测 / 组件暴露面=未测 / 存储-日志面=未测

### 序列/状态机（CP4 · 高价值必填）
> 仅高价值/多步流需画；跨≥2边组合路径强制（token重用 / 写后读归属篡改）。用 secdroid `replay_flow` 编排。

| 序列 | 步骤 | 观测 |
|---|---|---|
| 示例：同 token 两次调用 | ①取 token ②带同一 token 重放写操作 | 第二次是否仍成功（token 重用，示例，实测后替换） |
| 示例：写后读归属 | ①以 A 写 B 的归属字段 ②以 B 读 | 归属是否被改（先删后读归属篡改，示例） |

### 模板外对象/流（CP5 · 防模板锚定）
| 对象/流 | 来源 | 假设 | 业务推理链(因→果,≥20字) | 状态 |
| --- | --- | --- | --- | --- |
| 示例：deeplink 直接唤起支付确认页 | 业务直觉 | deeplink 可跳过中间确认步 | 若 deeplink 未校验调用来源与流程状态，外部应用可直接唤起支付确认页造成资金损失 | 已排除 |

### 未测原因（§6 报告门禁数据源）
| 端点 | 态 | 原因 |
| --- | --- | --- |
| 示例组件(待替换为真实组件，如 com.x.ExportedActivity) | not_tested(端点不可见) | audit_apk 枚举导出组件后回填真实组件名与结论 |
| 待补 | blocked(需凭证) | 缺登录态，无法构造他人 |

### 类台账（轨道一 · 竖线分隔：类|playbook|结果）
tested:示例类|android-component-exposure|已排除(静态枚举无导出组件)
not_tested:示例类|android-webview-jsbridge|reason:目标无 WebView addJavascriptInterface

### 系统性横向类（CP6 · 逐类交代，不适用也记 not_tested+reason）
| 类 | 组件/入口 | 假设与结论 | 证据 |
| --- | --- | --- | --- |
| 组件暴露系统性 | 待补 | 待补（exported Activity/Service/Provider/Receiver 全量枚举与鉴权） | audit_apk 待补 |
| WebView/JSBridge 系统性 | 待补 | 待补（addJavascriptInterface/loadUrl 外部可控/allowFileAccess） | audit_apk 待补 |
| 存储系统性 | 待补 | 待补（SharedPreferences/SQLite/外部存储/日志是否明文含敏感） | 待补 |
| 网络明文/pinning 系统性 | 待补 | 待补（cleartext 全网放行 / 证书 pinning 缺失） | 待补 |

### 最强模式全量覆盖（不计成本 · 四视角/全量端点/模式扩散/多轮证伪）
| 维度 | 覆盖对象 | 状态 | 证据/落点 |
| --- | --- | --- | --- |
| 多视角独立假设 | 四视角各自产出（业务语义/参数特征/序列状态/证伪审计），互不可见 | not_tested | 填**本资产假设表里的真实编号**且 ≥2 个不同编号（如 `H-01,H-05`） |
| 全量端点台账 | 逐端点建格（含写端点 L0–L2），不以模块结论外推 | not_tested | 填**台账内已入账**的 `req#N` + 严格指纹 |
| 模式扩散 | 已确认模式横向铺到同类端点/同类资产 | not_tested | 填已确认的 `F-NNN`，或**另一台 host** |
| 多轮对抗证伪 | 至少一轮「只找反例」复审并留推翻记录 | not_tested | 填一条 **refuted** 的假设编号或 finding 号 |

> 四维是**收益排序**（换维度 > 同维堆量）。落点必须指向**该维真正产出的那类实体**且真实存在：
> 多视角→真实假设编号（≥2 个）、全量端点→台账内真实 req#、模式扩散→F-NNN 或另一台 host、
> 对抗证伪→refuted 的假设或 finding。四行同写一个 `req#40` 会被判「共用落点」——那正是
> 「为过门禁而填」的形态。`partial`/`not_tested` 须写阻在哪；标 `[x]` 时不得留 `not_tested`（机检 S39）。

- 能力升级轮回访：endpoint_diff 无新增（E12 占位，实测后替换为真实结论）
"""

TPL_FINDINGS = """# Finding 快照（跨轮不丢 · 每轮收尾追加）

> 用途：长跑多轮测试中，未出报告的已验证 finding 只存上下文会随会话压缩丢失
> （报告仅首测/显式要求才出）。每验证一条 finding 立即在此追加一行，
> 字段与 sec-report §1.1 输入契约对齐；报告生成时与 coverage.md VIOLATED 格核对。

| 编号 | 资产 | 类型 | 端点 | 严重度(初判) | 证据指纹(req#/curl) | 状态 | 关联假设 | CWE | CVSS向量 | 复测 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |

> 行格式示例（**直接往下加行，不要把示例当数据**）：
> `| F-001 | <host> | 反射型 XSS | /search?q= | 中 | req#12 reqhash:3f5e9e2928eaa464 | 已验证 | L-01 | CWE-79 | CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N | 未复测 |`
>
> 「关联假设」列**不得留空**（机检 S19）：填命中的假设编号（如 L-01），或填 `—` 显式声明
> 「非假设驱动的探索性命中」。留空 = 命中未归因，会让「哪条假设该有而没写」无从追溯
> （假设命中率的分母缺一块）。
>
> 「CWE」列填 `CWE-<数字>`（多个用 `、` 分隔），无对应类写 `—`；「CVSS向量」列填**向量**
> （`CVSS:3.1/…` 或 `CVSS:4.0/…`，须含该版本全部基指标），不打分写 `—`。**不填裸分数**：
> 分数依赖具体环境、不可审计，只有向量能按同一环境重算（机检 S29）。
>
> 「复测」列**建表即带**（首轮统一填 `未复测`，不空着）：值域
> `未复测/未修复/部分修复/已修复/已复现`，五态不可混（机检 S30）——`已修复` 是「复测确认
> 不再复现」，`未修复` 是「复测仍在」，`已复现` 是「上轮修过这轮又出现」（须指向旧轮）。
> 复测轮里声称 `已修复/部分修复` 须带锚点（`req#N`+hash 或 curl 块）。**复测结论不要写进
> 「状态」列**：那是自由文本，写进去就与「已验证」混为一谈、且不可机检。
"""


_DIM_ROWS = ("| 多视角独立假设 |", "| 全量端点台账 |", "| 模式扩散 |", "| 多轮对抗证伪 |")


def _ladder_rows(seg, rounds):
    """把最强模式四列表展开成 `rounds` 轮五列表。

    每轮的落点提示保持 not_tested——未实测就填 done 是门禁要抓的形式主义，
    脚手架不能替用户预支结论。轮间「须有新实体」由 S39 判。
    """
    seg = seg.replace("| 维度 | 覆盖对象 | 状态 | 证据/落点 |\n| --- | --- | --- | --- |",
                      "| 轮次 | 维度 | 覆盖对象 | 状态 | 证据/落点 |\n"
                      "| --- | --- | --- | --- | --- |", 1)
    lines = seg.split("\n")
    dim_lines = [ln for ln in lines if ln.startswith(_DIM_ROWS)]
    out, emitted = [], False
    for ln in lines:
        if ln.startswith(_DIM_ROWS):
            if not emitted:
                # 按轮分组输出（R1 四维 → R2 四维），而不是按维度铺轮次——
                # 后者虽然判据照样能分组，但人读台账时看不出「这一轮做了什么」。
                for r in range(1, rounds + 1):
                    out.extend(f"| R{r} {d}" for d in dim_lines)
                emitted = True
            continue
        out.append(ln)
    seg = "\n".join(out)
    seg = seg.replace("「为过门禁而填」的形态。`partial`/`not_tested` 须写阻在哪；标 `[x]` 时不得留 `not_tested`（机检 S39）。",
                      "「为过门禁而填」的形态。多轮时每轮须相对前轮带出**新实体**（新推翻/新扩散/新假设），"
                      "复写同一批证据不算一轮（机检 S39）。`partial`/`not_tested` 须写阻在哪；"
                      "标 `[x]` 时不得留 `not_tested`。")
    return seg


def gen(d, hosts, mobile=False, strongest=False, rounds=0):
    d = Path(d)
    d.mkdir(parents=True, exist_ok=True)

    # 资产待办清单.md
    todo = d / "资产待办清单.md"
    atype = "mobile_special" if mobile else "web"
    if not todo.exists():
        rows = "\n".join(
            f"| {h} | {atype} | 标准 | P3 | [ ] | 判定依据待填 |" for h in hosts)
        todo.write_text(TPL_TODO.format(rows=rows), encoding="utf-8")
        print(f"[+] 生成 {todo}")
    else:
        print(f"[=] 跳过已存在 {todo}")

    # 逻辑漏洞预判.md（网页流）/ 移动端漏洞预判.md（安卓流 --mobile）
    pred = d / ("移动端漏洞预判.md" if mobile else "逻辑漏洞预判.md")
    if not pred.exists():
        pred.write_text(TPL_PREDICT_MOBILE if mobile else TPL_PREDICT, encoding="utf-8")
        print(f"[+] 生成 {pred}")
    else:
        print(f"[=] 跳过已存在 {pred}")

    # findings.md（finding 快照 · #45 中间轮不丢）
    fsnap = d / "findings.md"
    if not fsnap.exists():
        fsnap.write_text(TPL_FINDINGS, encoding="utf-8")
        print(f"[+] 生成 {fsnap}")
    else:
        print(f"[=] 跳过已存在 {fsnap}")

    # coverage.md（可追加快多个资产，不覆盖已有）
    cov = d / "coverage.md"
    existing = cov.read_text(encoding="utf-8") if cov.exists() else ""
    append = []
    for h in hosts:
        if h in existing:
            print(f"[=] coverage.md 已含 {h}，跳过")
            continue
        tpl = TPL_COVERAGE_ASSET_MOBILE if mobile else TPL_COVERAGE_ASSET
        seg = tpl.format(host=h)
        if strongest:
            # 段头标记与最强模式段必须同时出现：S39 只在 `mode=strongest` 时判，
            # 而模式字段是从段头 `[最强模式]` 读回来的（导入侧同源）。
            # `[最强模式:R8]` 的 R8 是目标轮次＝时间预算的兑现承诺。
            tag = f" [最强模式:R{rounds}]" if rounds > 0 else " [最强模式]"
            seg = seg.replace(" [判定依据待填]\n", " [判定依据待填]" + tag + "\n", 1)
            if rounds > 1:
                seg = _ladder_rows(seg, rounds)
        else:
            # 未开最强模式：删掉模板里的该段，避免常规台账多一张空表被误判
            head = "\n### 最强模式全量覆盖"
            i = seg.find(head)
            if i >= 0:
                j = seg.find("\n- 能力升级轮回访", i)
                seg = seg[:i] + ("\n" + seg[j:] if j >= 0 else "")
        append.append(seg)
    if append:
        with cov.open("a", encoding="utf-8") as f:
            if existing and not existing.endswith("\n"):
                f.write("\n")
            f.write("\n".join(append))
        print(f"[+] 向 {cov} 追加 {len(append)} 个资产段")
    else:
        if not cov.exists():
            cov.write_text("", encoding="utf-8")
            print(f"[+] 生成空 {cov}")
        else:
            print(f"[=] coverage.md 无需追加")


def main():
    argv = sys.argv[1:]
    flags = ("--mobile", "--strongest")
    args, rounds = [], 0
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in flags:
            i += 1
            continue
        if a.startswith("--rounds=") or a == "--rounds":
            raw = a.split("=", 1)[1] if "=" in a else (argv[i + 1] if i + 1 < len(argv) else "0")
            try:
                rounds = max(0, int(raw))
            except ValueError:
                print(f"[!] --rounds 须为整数，收到 {raw}")
                sys.exit(2)
            i += 2 if a == "--rounds" else 1
            continue
        args.append(a)
        i += 1
    mobile = "--mobile" in argv
    strongest = "--strongest" in argv or rounds > 0
    if len(args) < 2:
        print(__doc__)
        sys.exit(2)
    d = args[0]
    hosts = args[1:]
    if not hosts:
        print("[!] 至少提供一个 host 参数（安卓流传包名）")
        sys.exit(2)
    gen(d, hosts, mobile=mobile, strongest=strongest, rounds=rounds)


if __name__ == "__main__":
    main()
