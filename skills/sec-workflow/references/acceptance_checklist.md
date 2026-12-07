# 交付前对抗验收清单（sec-workflow §6 收尾的"真实环境"补强）

> 本文件把 **D 类「外部依赖」类优化**固化成可复用的验收程序。它们在 dev 环境无法完整跑通，
> 但每次真实 Engagement 交付前必须逐项过一遍，避免"dev 里全绿、靶子上失真"。
> 四类：①真实对抗验收 ②认证态实测 ③headless 持久性验收 ④dev 侧 #17 根因（进程树回收）。

## 一、真实对抗验收（靶子不是 localhost 时才真发生）

dev 用的 `127.0.0.1:8777` 验收服务器是理想环境：**无 WAF、无限流、无真实鉴权、响应恒定**。
真实 SRC 资产恰恰是这四样全有。交付/复测前必须复核：

1. **证据漂移复核**：跑 `python scripts/evidence_recheck.py {sec_todo} --evidence <evidence.export.json>`——
   台账引用的 `req#` 在 secbrowser 导出里是否仍存在、sha256 是否仍一致（D1/D2）；**外加 D5 空转与重复写**——`POST`/`PATCH` 同 `reqHash` ≥2 次即重复真实变更（FAIL）。D5 只在 json 导出上可用，**每轮须用 `evidence.export {format:"json"}` 落盘**：只落 txt 时 D5 会显式报「判据未执行」，那不是通过。靶子若改过版本/配置，旧指纹即失真。
2. **WAF 静默丢包排查**：对每条"无漏洞"结论，在 secbrowser 里手重放一次排除被边缘 WAF 吞掉（§4.1 WAF 初探）。
3. **限流/退避复核**：确认 `agent.setThrottle` 在真实靶子上确实退避（429/503 出现时 `throttled:true`），而非硬刚被封。
4. **五态是否诚实**：报告门禁第 6 项五类是否真按靶子实况分档（端点不可见 / 需凭证 / 限流暂弃 / 超出授权），不把"没测"揉成"已覆盖"。

## 二、认证态实测（CP7 双账号 A/B 的"真实可用"前提）

CP7 的硬门禁：仅在 **SRC 明确授权登录测试 + 能拿到两个同权限账号** 时启用。真实验收要点：

- **账号来源合规**：双账号须由授权方提供或授权范围内自注册，不得用他人账号/撞库。
- **会话隔离**：`session.save {"name":"A"}` / `{"name":"B"}` 后，`repeater.abTest` 取双侧响应，
  `diff:{statusSame,bodySame,keyFieldDiffs}` 直接作矩阵「自己/他人」列证据（§1.1b CP7）。
- **判读纪律**：无登录授权时整条 CP7 记 `blocked(需凭证)`，报告按 §6 五态如实呈现；
  **禁止拿匿名会话伪造 A/B 结论**（匿名态的 403 不等于"他人态也 403"）。

## 三、headless 持久性验收（secbrowser-agent #18）

`--headless` 已交付（windowless OSR，不依赖交互窗口站），但**真实非交互会话端到端验收**需有
管理员密码的环境（本机受限无法还原会话 0）。验收步骤（待有凭据环境复验）：

```
schtasks /create /tn sbh /tr "powershell -File <skill>\launch.ps1 -Headless" `
  /sc once /st 23:00 /ru <user> /rp <pass> /it
# → 手动触发 → 检查 8890 监听与 agent.status headless:true
```

- headless 下 `browser.screenshot` 显式 `SCREENSHOT_HEADLESS_UNSUPPORTED`（禁空图假成功）；
- `agent.fingerprint` 的 `headlessLikelihood=high` 在 headless 下是真实判读。

## 四、dev 侧 #17 根因（进程树随调用边界被回收）

**根因（已定位，见 secbrowser `known-issues.md #17/#19`）**：应用短窗口退出原以为是竞态/CEF 崩溃，
实测均排除；**真正的边界场景是「自动化 agent 工具编排」**——父会话在工具调用结束时级联回收整棵
进程树（含 `CreateProcess BREAKAWAY` 的"已脱离 job"子进程），监督进程随调用边界消失、
`-KeepAlive` 保活不成立，`keepalive.log` 无 `MISS`/`RELAUNCH`。

**规避（本场景）**：保活须用 `schtasks` 计划任务把主 exe + 监督进程注册为独立 session——
运行 `powershell -File "<secbrowser-agent skill 目录>\Register-SecBrowserKeepAlive.ps1"` 按提示注册；
或在该场景只做"拉起→即用→当次用完"的短生命周期使用（launch 与全部 RPC 在同一进程/同一次
工具调用内完成），不依赖跨调用存活。该限制**仅限 agent 工具编排**——
用户独立 PowerShell 窗口/桌面手动启动不受此约束（#17/#18 的 RELAUNCH 实测在独立终端成立）。

**验收纪律**：RELAUNCH / 跨调用存活类断言**禁止**在 agent 工具场景验证，须在用户独立终端实测，
否则会产出"RELAUNCH 未触发"的伪失败。

## 五、交付前总检

- [ ] `verify_ledger.py` 全过（E0–E26 + E3b 共 28 项：含 E0 标题层级/段识别、E2 清单↔段一对一、E6 格↔因粒度、E9 预判零校验+逐资产 B、E10 指纹形态、E11 序列段、E12 轮回访、E13 导出交叉核验、E14 基线五要素、E15 未测占比上限+少记账防线、E16 授权越界、E17 CP6、E18 CP7 第二身份、E19 指纹复用、E20 findings 闭环、E21 playbook 名、E22 级别一致、E23 工具候选须回浏览器复验、E24 CP5「已证实」须带可追溯落点、E25 类台账「已测」须带可复核锚点、E26 族扫冒充逐台深测）
- [ ] **非首轮必跑跨轮段**：`verify_ledger.py {sec_todo} --auto-prev`（或 `cross_round.py {sec_todo}`）——同一资产在先后两轮台账里结论互斥（同 URL 路径旧 SAFE 新 VIOLATED / 同 playbook 旧「已排除」新「已证实」）、上轮未测项静默消失、假「无历史基线」声明；推翻旧结论须写明改判依据（旧轮判据为何不成立 / 新证据推翻了什么），否则报告引用哪边全凭记忆

- [ ] `evidence_recheck.py --evidence` 无孤儿指纹 / 无 hash 漂移（D1/D2）/ **无写请求原样重发（D5①）**；D5 报「判据未执行」＝本轮没落 json 导出，须补
- [ ] `verify_consistency.py` 全过（C1–C24：四环一致 + secbrowser 能力声明不漂移 + 方法引用存在性 + 专家 playbook 引用 + 实战条目 + reason 枚举 + **推荐枚举值可归类 C18** + **机检清单自身守卫 C12** + **测试计数一致 C13** + **机检注册表一致 C14** + **工件数据一致 C15**）
- [ ] `test_verify_ledger.py` 注入测试全过（改脚本后必跑；当前 105 项双向用例 + `--quick` 6 项）
- [ ] 结构化台账三套全过（台账反转 ②）：`test_ledgerlib.py`（254 项 S1–S40 不变量 + 假设六态/结论⇄动作对等（含「类」列⇄类台账对等）/来源表/URL/去重/理由门禁 + 链式整链终结 + 渲染保真）、`test_import_ledger.py`（26 项迁移保真与抗畸形（含 asset 方言）+ 3 项 init→import→render 全链往返）、`verify_ledger.py` 的 **S0** 四文件漂移守卫 PASS（`coverage.md`/`资产待办清单.md`/`逻辑漏洞预判.md`/`findings.md` ≡ `render(ledger.json)`）
- [ ] 台账反转退役前置：`verify_parity.py {sec_todo}` 报「覆盖对等成立（E ⊆ S）」且 `--selftest` 变红——有缺口时 **E 段不得退役**（退役即门禁真空）。已退役后：结构化台账在场时 `verify_ledger` 输出末尾须有「E 段 N 项判定已由 S 段等价覆盖并收起」一行，`--legacy-e` 须能与检索前的 WARN 数对上——**退役只许收起输出，不许让任何一条判据停止运行**
- [ ] **判据可信度（C16）**：`verify_consistency.py` 的 C16 PASS——每条注册判据（E/S/CR）至少被一个测试断言或 `gate_drill` 注入期望引用。**只数用例条数不够**：一个判据可以「已进注册表、代码能跑到、用例总数也在涨」却从未被证明会报（实测曾出现某判据同时「零断言 + 真实数据零触发」，检出能力完全未知）
- [ ] **C 段判据自身的回归**：`test_verify_consistency.py` 全过（主用例 24 项：C1–C24 各一个隔离注入用例；另有一组补充出口与元判据由脚本末尾单计，实跑 38/38）。**这不是重复劳动**：C16 只扫 `ledger_schema.json` 的 E/S/CR 三表，**C 段自己在注册表之外**——C 段判据此前只有「跑一遍看到 PASS」这一种证据，而 PASS 同时兼容「判据正常·数据干净」与「判据写坏·前提永不成立」。基线 FAIL 0 这条元判据也不是装饰：没有它，「注入后新增了报出」无法归因（可能是本来就在报）。**「单跑==全跑」哨兵**同样不是装饰：每条用例只跑目标判据（`--only`）是省时手段，若过滤顺带滤掉了参与判定的状态，目标段结论会变而用例各自仍 PASS——哨兵用一条**跨界**注入（改 SKILL.md 会同时惊动 C7/C8/C9）证明两者逐条相同
- [ ] **视图折叠回归**：`test_render_view.py` 全过（19 项）——只在改过 `render_view.py` 折叠逻辑后才必跑；它守的不是门禁而是**丢信息的方向**（概览表/「需处理」段不可折叠、折叠顺序由规则算出、被折叠的资产与假设 id 必须可见）。折叠错的表现是「视图看起来干净」，与「确实全终结」同形。
- [ ] **引用的 playbook 名两种写法都要核（C1 + C17）**：反引号内的归 C1、``` 代码块内裸写的归 C17。只查前者会造成盲区——资产模板把「不变量 → playbook」映射整段写在代码块里，实测 5 个模板文件 29 处写成 `auth-bypass-…`（真实目录 `authbypass-…`）而 C1 全程零报告，agent 照抄 `Skill()` 必失败、失败后静默降级为「该类不适用」。**改任何模板/路由表后两边都要跑**
- [ ] 五态分档按真实靶子实况（非理想环境假设）
- [ ] **门禁故障注入演练**：`gate_drill.py {sec_todo}` 全 PASS（D1–D11 检出、未检出 0）——门禁长期 FAIL 0 时，「判据在跑」与「判据是摆设」长得一模一样；演练拿真实台账副本注入已知缺陷，核对对应编号**真的会报**。`SKIP` 是「该台账无原本合格的样本可破坏」，不是通过
- [ ] **不变量路由与标准映射（C20 / C21）**：`python scripts/render_routes.py --check` 报 PASS（总表 == 五个模板的渲染结果、零幽灵路由、每条不变量都有真实 playbook 出口）；`asvs_map.json` / `wstg_map.json` 的键全部是真实 skill 名、无一章恒沉默。**改了模板不重新渲染、或在总表里手改一行，都是 FAIL**。
- [ ] **客户资产名零沉淀（C22 · 违 §0.2 🔴4）**：`verify_consistency.py` 的 C22 报 PASS；`references/redaction_policy.json` 的 `client_root_domains` 要覆盖本轮**全部授权范围的根域**——清单须从各台账授权范围**反推**，漏一个根域，该客户的子域就既不被写入端换掉、也不被校验端判 FAIL，**两侧都以为守住了**（实测漏过 `partner.example.com`）。跑 `harvest_cp5.py` 时 stderr 不得出现「`client_root_domains` 未登记的域名」回报，那正是漏登记的入口
- [ ] **外部标准覆盖已交代**：`verify_ledger.py` 输出里的 **S31（ASVS 章）/ S32（WSTG 类目）** 无「零覆盖且无交代」——不适用就记 `not_tested(reason:…)`，别让零覆盖沉默（沉默会被读成「都覆盖了」）
- [ ] **SARIF 落盘（接 CI 时）**：`export_sarif.py {sec_todo} --baseline {上轮 sarif} --fail-on-new`——无基线则第一次全量红、门禁必被关掉；`baselineState`/`fixed` 两个数一并看
- [ ] 认证态结论来源合规（双账号授权 / 匿名不伪造 A/B）
- [ ] **两个效果读数一并看过**：`score_range.py`（召回率）与 **假设覆盖**（同命令并排列 / `hyp_hitrate.py --range`）——只报召回率会把"靠 playbook 枚举扫出来的命中"读成"猜得准"（实测 pika39 召回 100% 而 11/15 类连假设都没写过）
- [ ] **表外条目已回流**：`python scripts/harvest_cp5.py {sec_todo 根} --write` 跑过，`references/roadmap_candidates.md` 的「候选」段已人工过目（**已证实/部分证实且已落 finding**者应升级为路线图表行——门槛是「已落 finding」而非「多台账复现」：真价值形态常只命中一次，频次门槛会让它永远进不了候选档；无回流 = 表外发现只活在个人笔记里）。**stderr 若报「未登记域名」先补策略表再 `--write`**——落盘的候选清单会进 skill 目录，随每次加载扩散客户资产名

## 六、零号靶场实跑（把 D 类验收从"清单"变"已验证" · P0-③）

> **根因**：本文件前五节是"待办固化"，从未在真实靶子上跑通。本机已搭 **pikachu 本地靶场**
> （`127.0.0.1/pikachu`，授权），应把它作为**对抗验收的零号靶**——逐项实跑一遍，把
> "待办"变成"实测通过 + 已知失效模式"。**注意**：pikachu 是无登录授权的练习靶，仅验证
> 工作流自身的校验链（证据指纹生成 / 漂移复核 / 五态分档 / 门禁拦截），不对其做破坏性/超范围测试。

**实跑记录（2026-10-12，secbrowser 短生命周期模式：单次调用内 launch→navigate→export；台账 `sec_todo/2026-10-12/`）：**

1. **证据指纹生成链路** ✅ 实测 2026-10-12：secbrowser `browser.navigate http://127.0.0.1/pikachu/` →
   `evidence.export {format:"fp"}` 落盘 48 条证据行（req#1 index.php 200 reqhash:5ea2d18d4d59419d …），
   `format:"curl"` 导出含完整请求头与 PII 打码；指纹写入 coverage.md 后 `verify_ledger.py`
   E4/E10 解析通过、E13 交叉核验 4 个 req# 全部命中导出（0 FAIL 0 WARN）。
2. **证据漂移复核** ✅ 实测 2026-10-12：改 req#1 的 hash 为 `deadbeef…` →
   `evidence_recheck.py --evidence evidence_pikachu_fp.txt` 报
   `FAIL D2 hash 漂移 req#1：台账 sha256:deadbeefdeadbeef ≠ 导出 sha256:5ea2d18d4d59419d`，exit=1。
3. **孤儿指纹** ✅ 实测 2026-10-12：矩阵写入 `SAFE req#999` → 报
   `FAIL D1 孤儿指纹 req#999：台账引用但导出里不存在`，exit=1；恢复后 exit=0。
4. **WAF 静默丢包排查** ⚠️ 已知失效: 本地无 WAF——pikachu 为本地 Apache/PHP 无任何 WAF，
   此项**在真实 SRC 资产上才有意义**：对每条"无漏洞"结论须在 secbrowser 手重放一次排除被边缘
   WAF 吞掉（§4.1 WAF 初探），零号靶仅验证到"无 WAF 时链路畅通"。
5. **五态诚实分档** ✅ 实测 2026-10-12：30 格矩阵 = SAFE 2（带真实指纹）+ 未测/搁置 28
   （blocked 需凭证 / not_tested 端点不可见 / out_of_scope 第三方外部域），
   覆盖率摘要如实输出"测透率 6%"，未揉成 SAFE。
6. **E9 高价值门禁** ✅ 实测 2026-10-12：构造高价值 [x] 资产但通道 B 仅 2 条 →
   `FAIL E9 逻辑漏洞预判.md: 存在高价值 [x] 资产但通道 B 仅 2 条（<3，未过 §2.1 门禁二，不得标 [x]）`。
7. **四环一致性** ✅ 实测 2026-10-12：`verify_consistency.py` 全过（C1–C24，
   含 C7 secbrowser 规划中能力 F1–F4 无未标注声明）。

**零号靶跑出的产品缺陷（已修）**：① `init_ledger.py` 矩阵模板只出 4 列（缺「低权」），与 E4
推荐五列契约不符 → 模板补「低权」列；② E7 表外来源枚举缺「通道A/通道B」——表外假设按 §2.1
主源即通道 B，原枚举会误报 → 枚举扩充，`test_verify_ledger.py` 23/23 回归通过。

**零号靶第二批实跑（2026-10-12 晚，A–F 全优化批，记录见 `sec_todo/2026-10-12/` 各 .log）**：

8. **secbrowser 验收脚本实跑（B2）** ✅：`skills/secbrowser-agent/tests/acceptance_template.ps1` PASS=2 FAIL=0
   （Assert-SecReady → /__reset 计数器清零 → agent.status → limit3 429×2→200 断言）；
   `skills/secbrowser-agent/tests/Test-RefusedTarget.ps1` 全流程跑通（基线/WSL2 探测/远端/诱饵/E2E 五步）。
   **抓出 3 个真 bug 已修**：param 块前 dot-source（ParserError 脚本全死）、
   `$iar.Wait()` AggregateException 未解包（脚本中止）、E2E verdict 只查 result 两处
   （实测失败响应在 `error.data.diagnostics.verdict` → no-verdict 误判）。
   **基建补缺**：`skills/secbrowser-agent/tests/test_server.py` 历史上只被引用未落盘，已按 known-issues #14
   端点语义补齐（8777，仅监听回环）；wsl.exe 被沙箱黑名单拦截（环境限制）加 `-SkipWsl`。
   **双栈差异实测**（#1 细化）：同一 `127.0.0.1:1`，.NET TcpClient 立即 refused-rst(10061)、
   secbrowser navigate 预检 3 次全 timeout——端口探针结论不可外推到浏览器预检。
9. **autoFeed/throttle 实测（D1/#10）** ✅：`ratelimit.probe` 打 429 端点后
   `autoFeed:true/fed:true/fedHost/fedWindowSec` 回显，`agent.status.throttle` 自动
   enabled+perHost+窗口（**probe 自动启用退避为真**）；throttle enabled 时
   `repeater.send` 429 自动退避（`retries:2, waitedMs:2000` 后拿到 200）；
   **`autoFeed` 是 probe 参数，setThrottle 传它静默忽略**——api.md 两处表述已补归属，
   known-issues #10 转「已核实」。

> **环境限制说明**：#17（进程树回收）/ headless 持久性 两项需管理员密码环境，**本机受限无法还原会话 0**，
> 仍按第三节待有凭据环境复验；其余五项已在 pikachu 零号靶上闭环验证。本机执行须走 secbrowser 底座
> （铁律 #2），不得为跑验收而改用命令行工具扫 pikachu。
