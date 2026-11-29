# SecBrowser 架构与重构说明

本文档描述当前代码结构、RPC 契约约束、构建/测试方式，以及本轮重构的完成情况。
目标：在不改变外部 Agent 可见行为的前提下，把原来的 `AgentActions` god class 拆成可维护的服务，并加上可持续的护栏。

---

## 1. 分层

```
src/SecBrowser/
├─ Core/
│  ├─ Agent/                 # Agent JSON-RPC 服务端与动作层
│  │  ├─ AgentServer.cs       # HTTP 传输、分发、令牌校验（349 行）
│  │  ├─ AgentServer.Rpc.cs   # RPC 注册表（契约测试只扫这个文件）
│  │  ├─ AgentServer.Sequence.cs  # sequence.run + JSONPath + ${var} 插值
│  │  ├─ AgentServer.Errors.cs     # 错误信封、didYouMean、JSON 解析定位
│  │  ├─ AgentServer.Ws.cs         # WebSocket accept/loop
│  │  ├─ AgentActions*.cs    # 共享状态 + agent.* 入口 + 跨服务 helper
│  │  ├─ Services/           # 领域服务（每个服务一个文件/partial）
│  │  ├─ Rpc/                # RpcRegistry / RpcArgs / RpcException
│  │  ├─ MethodCatalog.cs    # 对外方法契约（名称、参数、返回字段）
│  │  └─ TabManager.cs       # 标签页生命周期
│  ├─ Cef/                   # CEF 宿主、BrowserTab、DevTools
│  ├─ Packets/               # 抓包模型、HAR、原始报文解析
│  ├─ Replay/                # 重放引擎
│  ├─ Sources/               # 源码/接口收集
│  ├─ WsProxy/               # WebSocket / MITM
│  └─ Logging/               # 日志
├─ MainWindow.xaml(.cs)      # WinUI 3 主窗口
└─ ...
tests/SecBrowser.Tests/      # xunit：契约、编解码、纯逻辑、架构边界
```

传输层（`AgentServer`）只负责：读取请求、校验来源、查 `RpcRegistry`、调用服务、写回 JSON。
领域逻辑（浏览器、重放、DevTools、抓包、项目隔离等）全部在 `Core/Agent/Services/`。

---

## 2. RPC 契约

- 对外方法名、参数、返回字段由 `MethodCatalog` 定义，**166 个方法名保持不变**（含别名；注册表共 170 条）。
- 注册表在 `Core/Agent/AgentServer.Rpc.cs`，形如：

  ```csharp
  .Add("browser.navigate", (a, ct) => _actions.BrowserSvc.NavigateAsync(a, ct))
  ```

- `RpcRegistry` 负责：
  - 注册时校验方法名/处理函数非空；
  - 与 `MethodCatalog` 对账（缺失/多余会抛异常）；
  - 统一异常包装为 JSON-RPC error。
- 契约测试 `RpcContractTests` 会解析 `AgentServer.Rpc.cs` 源码，逐条与方法目录比对。
  新增/改名方法时，测试会先失败，避免 Agent 侧静默破坏。

### 新增一个 RPC 方法

1. 在 `MethodCatalog.cs` 增加条目（名称、分类、参数、返回字段、备注）。
2. 在对应服务里实现 `public/internal async Task<object> Xxx(JsonNode? args, CancellationToken ct)`。
3. 在 `AgentServer.Rpc.cs` 加一行 `.Add("category.method", (a, ct) => _actions.XxxSvc.Xxx(a, ct))`。
4. 运行 `dotnet test`，契约测试与 `RpcRegistryTests` 会校验一致性和唯一性。

### 参数与异常

- `RpcArgs`：统一的参数读取/校验辅助（字符串、整数、布尔、数组、必填项），错误信息面向 Agent。
- `RpcException`：携带 `code`、`message`、`hint`、`retryWith`，由注册表统一转成结构化错误。
- 项目隔离：所有带 `projectId` 的入口先走 `EnsureProjectAccess`，跨项目访问返回 `NOT_OWNER` 类错误。

#### 错误码命中统计（2026-10 第五轮 U5 刷新）

口径：`tools/count_error_codes.py`（可复跑，统计 `src/SecBrowser/**/*.cs`）。

```
ArgumentException throws        : 68
  of which semantically misused : 0   （判据：grep "未找到|不存在|不支持|不允许|非法状态|失败"）
RpcException throws total      : 195
  NotFound                     : 39   （显式 RpcException.NotFound）
  Unsupported                  : 1    （显式 RpcException.Unsupported）
  Invalid                      : 8    （显式 RpcException.Invalid）
  Missing                      : 5    （显式 RpcException.Missing）
  State                        : U2 迁移 109 处（见下节，工具 triage_state_errors.py 口径）
  Conflict/other               : 142
RequireX helper call sites     : 61   （RpcArgs.RequireX -> PARAM_MISSING）
```

四类参数错误码的来源拆分（显式工厂 vs 字符串兜底）：

```
NOT_FOUND   : RpcException.NotFound 显式 39 处 + ArgumentException 兜底 0 处
UNSUPPORTED : RpcException.Unsupported 显式 1 处 + ArgumentException 兜底 0 处
INVALID_ARGS: RpcArgs 取值校验 + RpcException.Invalid 显式 8 处 + 分类器兜底（真参数格式问题）
PARAM_MISSING: RpcArgs.RequireX 61 处 + RpcException.Missing 显式 5 处
```

**约定（T4 起）**：`AgentServer.ClassifyArgumentException` 是**兜底路径，不是首选**。
它靠中文关键词猜语义，文案一改分类就静默漂移。新代码必须直接抛
`RpcException.NotFound / Unsupported / Invalid / Missing`；只有「确实是参数格式问题」
（如非法正则、非法 hex 字符）才继续用 `ArgumentException`。
`RpcErrorCodeTests.No_new_semantic_ArgumentException` 会拦住新增的语义不符写法。

#### 状态类错误码（2026-10 第五轮 U2）

第五轮新增第六类业务码 `STATE`（`RpcException.State(message, hint, doc)` 工厂，
传输码 `-32602`）：「当前状态不满足前置」——没有活动标签页、Agent 已被终止、
标签管理不可用等。与参数四类的区别是**调用方下一步动作不同**：参数错要「改参数」，
状态错要「改状态」（开标签页、重启 agent）再重试。

**契约变更：`PRECONDITION` 已并入 `STATE`**。原 `recon.fingerprint` 的
PRECONDITION（「必须先 navigate 采集到数据」）与「没有活动的标签页」是同一类
前置不满足，统一归 `STATE`，不再单独保留。调用方若原来匹配 `PRECONDITION`
字面量，需改为 `STATE`。

与 `InvalidOperationException` 的边界（三桶，`tools/triage_state_errors.py` 可复跑，
当前 A=0 / B=31 / C=8）：

- **桶 A（RPC 可达状态错误，必须为 0）**：一律 `RpcException.State`。U2 迁移了
  148 处中的 109 处，注册表围栏 `StateErrorRegistryTests` 拦住回潮。
- **桶 B（RPC 可达真内部错误，31 处）**：保留 `InvalidOperationException`
  （`-32603` 是正确归宿），逐条登记在 `StateErrorRegistryTests.Registry` 并注明理由。
- **桶 C（非 RPC 路径，8 处）**：CefHost/MainWindow 等 UI 层，异常不达 JSON-RPC
  边界，保留并登记。

#### 错误码判据单一来源（2026-10 第五轮 U5）

U5 起错误码判据**四方合一**，唯一写法是显式 `RpcException` 工厂，靠中文关键词
表达语义的 `ArgumentException` 全部清零（68 处 ArgumentException 均为真参数
格式问题）。U5 迁移的 5 处：

| 站点 | 原写法 | 新写法 |
|---|---|---|
| `AgentActions.Core.cs` patterns 正则 | `ArgumentException("patterns 含非法正则…")` | `RpcException.Invalid(…, "patterns")` |
| `ExtractService.Params.cs` idPattern | `ArgumentException("idPattern 非法正则…")` | `RpcException.Invalid(…, "idPattern")` |
| `MiscService.CodecDecode` hex/base64/JWT | 让 `FormatException`/`ArgumentException` 裸奔到 `-32603`/兜底分类 | 统一 try/catch 转 `RpcException.Invalid(…, "text")` |
| `BrowserService.Dom.cs` 源码文件 | `ArgumentException("未找到源码文…")` | `RpcException.NotFound(…, "path")`（同线文案修复「源码文→源码文件」） |
| `SourceService.cs` 源码文件 | 同上 | 同上 |

守卫：`RpcErrorCodeTests.Error_code_criteria_are_single_sourced`——语句级提取
（字符串字面量感知的括号配平，消息跨行也抓得到），扫全仓
`throw new ArgumentException(...)`，消息含 未找到/不存在/不支持/不允许/非法状态/
非法正则/非法 hex 即 FAIL。唯一登记白名单：`Codec.cs` 的 `HexNibble`
（"非法 hex 字符"）——private 助手不直接达 RPC 边界（`CodecDecode` 已统一转
Invalid），改它会让 Core 工具类反向依赖 Agent 契约层。

---

## 3. 服务地图

`AgentActions` 现在只保留共享状态、嵌套类型、`agent.*` 入口和少量跨服务 helper（`AgentActions.cs` 606 行 + `AgentActions.Core.cs` 1,300 行）。
领域服务经组合的 `AgentContext`（字段名 `Owner`）访问共享状态与跨服务 helper，不再继承基类。

| 服务 | 职责 | 规模（行） |
|---|---|---|
| `TabsService` | 标签页列表/新建/关闭/激活、tab 解析 | 425 |
| `BrowserService` | 导航、可访问性预检、截图、下载、窗口 | 841 + Dom 375 + Dns 264 + Screenshots 373 |
| `InteractService` | 点击/填写/选择/滚动/等待 | 879 + Picker 609 |
| `DevToolsService` | CDP 会话、面板操作、截图合成、级联、stealth | 182 + Panels 809 + Events 238 + Screenshots 745 + Cascader 467 + DevToolsNet 716 |
| `RepeaterService` | 重放发送、页内 fetch、cookie、诊断、Intruder、Race/AB | 204 + Http 977 + PageFetch 104 + Diagnostics 206 + Intruder 391 + Race 653 |
| `ExtractService` | 参数/接口提取、去噪、IDOR、限速探测 | 594 + Params 600 |
| `PacketService` | 抓包查询、HAR、过滤、指纹 | 963 |
| `InterceptService` | 请求拦截、forward/drop、规则 | 350 |
| `WsService` | WebSocket 代理与消息注入 | 261 |
| `SessionService` | Cookie、会话保存/恢复 | 268 + 216 |
| `ProjectService` | 项目/任务隔离、任务状态 | 169 + 160 |
| `SourceService` | 源码/接口收集 | 265 |
| `MacroService` | 宏录制/回放 | 98 |
| `MiscService` | 其它零散动作 | 178 |

> 说明：大服务按**职责域**拆成 `<Service>.<Domain>.cs` partial，类型名不变，RPC 注册表零改动。
> `ServiceBoundaryTests` 强制单文件 ≤ 1,000 行；`DevToolsService.cs` 门面 ≤ 400 行。

### 域拆分文件命名

| 后缀 | 含义 |
|---|---|
| `.Dom` / `.Dns` / `.Screenshots` | 浏览器侧：页面读取、DNS 预检、截图 |
| `.Picker` | 表单控件交互（级联/单选/复选/上传） |
| `.Panels` / `.Events` / `.Cascader` | DevTools 侧：面板与 CDP 求值、事件队列、级联选择 |
| `.DevToolsNet` | DevTools 网络/控制台数据通道 |
| `.Http` / `.PageFetch` / `.Diagnostics` | 重放侧：请求构造、页内 fetch、诊断结论 |
| `.Intruder` / `.Race` | 重放侧：Intruder 与并发/AB 测试 |
| `.Params` | 提取侧：参数枚举与建议对比 |


### 共享状态与组合上下文（C 阶段）

- 状态字段（`_packetService`、`_browserService`、`_repeaterService` 等）集中在 `AgentActions.cs`。
- 领域服务**不再继承转发基类**，而是组合一个 `AgentContext`：
  ```csharp
  internal sealed partial class BrowserService
  {
      private readonly AgentContext Owner;
      internal BrowserService(AgentActions owner) => Owner = new AgentContext(owner);
  }
  ```
- `AgentContext`（`Core/Agent/AgentContext.cs`）把 `AgentActions` 的共享状态与跨服务 helper 以 `internal` 成员暴露；
  成员与旧 `AgentServiceBase` 一一对应，迁移只改调用形态（`_x` → `Owner._x`，`Foo(` → `Owner.Foo(`），语义零变化。
- 静态 helper（`TryHost`、`ClassifyBlock`、`GrepLines`、`BuildReplayRequest`、`EvalScriptAsync` …）保持静态，通过 `AgentContext.Xxx(...)` 调用。
- 需要 `ref`/`out` 的共享字段（如 `_throttleGlobalStreak`）用 `Owner.Owner._xxx` 取到 `AgentActions` 上的真实字段。
- 服务间互调统一 `Owner.<ServiceProp>.<Method>`（`PacketSvc` / `BrowserSvc` / `DevToolsSvc` / `RepeaterSvc` / `ExtractSvc`）；
  `AgentContext` 自身只持有一个 `AgentActions` 引用，不反向持有服务，避免构造环。
- 新增依赖优先构造函数注入；不要再扩大 `AgentContext`。

---

## 4. 构建与测试

SDK：`.NET 8`（本机 `<USERPROFILE>\.dotnet\dotnet.exe`，需设置 `DOTNET_ROOT`）。

```powershell
$env:DOTNET_ROOT='<USERPROFILE>\.dotnet'
& '<USERPROFILE>\.dotnet\dotnet.exe' build src/SecBrowser/SecBrowser.csproj -c Debug
& '<USERPROFILE>\.dotnet\dotnet.exe' test  tests/SecBrowser.Tests/SecBrowser.Tests.csproj -c Debug
```

或直接：

```powershell
.\build.ps1            # restore + build + test（见脚本参数）
```

CI：`.github/workflows/ci.yml` 在干净环境执行同样的 build/test（不依赖本地 `publish/` 目录）。

### 测试覆盖

- `RpcContractTests`：注册表 ↔ `MethodCatalog` 对账。
- `RpcRegistryTests`：注册/查找/重复/缺失。
- `RpcArgsTests`：参数解析与错误。
- `CodecTests`：编码/解码纯逻辑。
- `HarConverterTests`：HAR 往返、1.2 信封、空列表。
- `MethodCatalogTests`：名称唯一、别名指向真实方法。
- `ServiceBoundaryTests`：禁止领域逻辑回流到 `AgentActions.*.cs`；`AgentActions.cs` 行数预算；服务单文件 ≤ 1,000 行。
- `MethodSizeTests`：方法级行数护栏（见「方法级护栏」小节），扫描器跳过字符串/注释里的花括号，排除字段初始化器。
- `ScreenshotSizeWarningTests`：截图尺寸告警纯逻辑。
- `CascaderScriptTests`：外置脚本标记块存在且占位符可渲染。
- `BackgroundWorkTests`：后台任务登记/去登记、有界等待、异常不外逸。
- `MainViewModelTests`：地址规范化、导航意图、标题发布。
- `RpcOriginGuardTests`：loopback Host/Origin 校验 + 可选令牌。
- `PiiRedactionTests` / `PacketExportRedactionTests`：PII 模式与 curl 导出端到端脱敏。
- `ScreenshotStoreTests`：截图目录命名规则与「仅当前用户」ACL。

---

## 5. 安全与并发不变量

- Agent 服务只绑定 `127.0.0.1`。
- `HandleContextAsync` 校验 `Host` 与 `Origin`：仅接受 loopback（防 DNS rebinding）；无 `Origin` 的命令行 Agent 正常放行。
- **可选本机令牌（H）**：设置环境变量 `SECBROWSER_RPC_TOKEN` 后，HTTP 与 WS 入口都要求请求头带
  `X-SecBrowser-Token`，使用定长比较（避免计时侧信道）；未设置时行为不变。
- 日志不记录 Cookie/Authorization/Token 原文；需要展示时走 `RedactPii`。
- `PacketService.BuildCurlCommand` 导出给 Agent 的 curl 文本按 PII 规则打码（`PacketExportRedactionTests` 端到端锁定）。
- 截图目录（`%LocalAppData%\SecBrowser\screenshots`）创建后收紧为「仅当前用户」ACL；权限收紧失败不阻断写盘。
- 所有对外错误统一 `RpcException`，不把内部堆栈直接返回给 Agent。
- 长耗时操作带 `CancellationToken`；服务关闭时通过 `_cts` 取消。
- 后台线程中的 `Thread.Sleep` 仅用于启动期轮询（CEF 就绪/日志 flush），不阻塞 UI 线程。
- `async void` 仅用于事件处理器，且入口已加 try/catch，异常不会逃逸导致进程崩溃。

---

## 6. 本轮重构状态

| 阶段 | 内容 | 状态 |
|---|---|---|
| 0 | `PentestBrowser` → `SecBrowser` 重命名（单独提交） | ✅ |
| 1 | 死代码/旧 publish/损坏行尾清理；skill 删除 | ✅ |
| 2 | 构建护栏：`.editorconfig`、`Directory.Build.props`、`build.ps1`、CI | ✅ |
| 3 | RPC 注册表 `RpcRegistry` + 契约测试，替换 switch 分发 | ✅ |
| 4 | `RpcArgs` / `RpcException`，首批 handler 迁移 | ✅ |
| 5 | `AgentActions` 领域拆分：17 个服务，主类 < 2,000 行 | ✅ |
| 6 | 巨型方法拆分：见下表 | ✅ |
| 7 | 测试工程：契约/编解码/参数/HAR/目录/边界/脚本/匹配/来源校验/Intruder，共 52 个 | ✅ |
| 8 | UI/并发/安全加固：`OnLoaded` 异常兜底、Host/Origin 校验、空 catch 归零 | ✅ |
| 9 | JS 外置（stealth） | ✅ |
| 10 | 文档（本文） | ✅ |
| 11 | A1/A2：`ComposeScreenshotWithDevToolsAsync` 370→145、`ComposePanelAndPageAsync` 164→94、`FillCascaderAsync` 270→186 | ✅ |
| 12 | B1–B3：`DevToolsService`/`RepeaterService`/`BrowserService`/`InteractService`/`ExtractService` 按域拆 partial，边界测试收紧到 1,000 行 | ✅ |
| 13 | D：级联脚本外置到 `Assets/Scripts/cascader/*.js` + `CascaderScripts.Render` | ✅ |
| 14 | E：`BackgroundWork` 统一登记 fire-and-forget 任务，关窗 `AwaitAllAsync(2s)` | ✅ |
| 15 | F：导航决策/标题/状态下沉 `MainViewModel`，`BrowserTabHost` 移出 `MainWindow.xaml.cs` | ✅ |
| 16 | C：删除 `AgentServiceBase`，改为组合 `AgentContext`（显式 `Owner.` 访问） | ✅ |
| 17 | G：可空性警告清零（CS86xx 提升为错误，防止回归） | ✅ |
| 18 | H：可选 RPC token（`X-SecBrowser-Token`）、脱敏端到端测试、截图目录 ACL 收窄 | ✅ |
| 19 | 测试工程：契约/编解码/参数/HAR/目录/边界/脚本/匹配/来源校验/Intruder/截图尺寸/后台任务/ViewModel/来源校验/脱敏/令牌/截图存储，共 125 个 | ✅ |
| 20 | 方法级护栏 `MethodSizeTests`（硬上限 300 / 全量 150 / ratchet 清单现已清零）+ `AgentServer.cs` 按职责拆 partial（1110 → 349 行）；测试 151 个 | ✅ |

### 巨型方法拆分记录

| 原方法 | 原规模 | 拆出的 helper | 结果 |
|---|---|---|---|
| `RepeaterService.RepeaterSend` | ~330 行 | `SendWithThrottleAsync`（限速/重试/429 退避） | ~263 行 |
| `RepeaterService.RepeaterSendInPage` | ~245 行 | `BuildPageFetchExpression`、`BuildPageFetchResult` | ~150 行 |
| `RepeaterService.IntruderAsync` | ~295 行 | `ParseIntruderPayloadsAsync`、`ProbeIntruderDelayAsync` | ~210 行 |
| `BrowserService.NavigateAsync` | ~270 行 | `NavigateWithThrottleAsync` + `NavigationOutcome` | ~200 行 |
| `BrowserService.ScreenshotBodyAsync` | ~297 行 | `CaptureChromeWindowAsync`（整窗截屏） | ~261 行 |
| `DevToolsService.FillCascaderAsync` | ~339 行 | `MatchCascaderItem`、`VerifyCascaderCommittedAsync` | ~269 行 |
| `DevToolsService.ComposeScreenshotWithDevToolsAsync` | ~370 行 | `ValidateDevToolsDock`、`CapturePageWithFallbackAsync`、`CapturePanelWithFallbackAsync`、`ComputeExpectedSizesAsync`、`ComposePanelAndPageAsync` | **145 行** |
| `DevToolsService.ComposePanelAndPageAsync` | ~160 行 | `BuildSizeWarnings`（纯函数）、`TryMapNetworkRectsAsync`、`CompositePng` | **94 行** |
| `DevToolsService.FillCascaderAsync` | ~270 行 | `ClickCascaderOpenerAsync`、`WaitCascaderPanelOpenAsync`、`DispatchCdpClickAsync` | **186 行** |

> 拆分原则：只搬代码、不改行为；每个 helper 拆完立即 build + test；不改变 RPC 参数与返回字段。

### 已完成的收尾项

- **JS 外置（D）**：级联选择脚本 6 段 + `resolve-root.js` 已移到 `Assets/Scripts/`，`AgentScripts.Load` 读嵌入资源，`CascaderScripts.Render(block, values)` 渲染；`CascaderScriptTests` 14 用例。
- **并发收口（E）**：`Core/Agent/BackgroundWork.Run(name, work)` 统一登记，`AwaitAllAsync(2s)` 在关窗时调用；`BackgroundWorkTests` 6 用例。
- **MVVM 收口（F）**：`MainViewModel` 承担地址规范化/导航意图（`NavigateRequested`）/标题；`BrowserTabHost` 移入 `ViewModels/`；`MainWindow.xaml.cs` 715 → 658 行。
- **兼容桥接层消除（C）**：`AgentServiceBase` 已删除，全部领域服务改为组合 `AgentContext`。

- **安全增强（H）**：`RpcOriginGuard.IsTokenAcceptable` + `SECBROWSER_RPC_TOKEN` 环境变量；
  `PiiRedactionTests` / `PacketExportRedactionTests` 覆盖敏感字段；`ScreenshotStore.EnsurePrivateDirectory` 收窄目录 ACL。
- **尚未启用**：默认不设 token（`off`），需要更高的同机隔离时可开启。

### 已完成状态小结

- 无 `AgentServiceBase` 等兼容桥接层；共享状态经 `AgentContext` 显式访问。
- 所有服务 partial 文件 ≤ 1,000 行；`DevToolsService.cs` 门面 ≤ 400 行。
- clean build：**0 错误 / 0 警告**；CS86xx 已提升为错误。
- 测试：**187 通过 / 0 失败**。

### 方法级护栏（MethodSizeTests）

文件级护栏（单文件 ≤ 1,000 行）防不住"一个方法 279 行"——巨型方法才是复现 bug、无法测试、
无法 review 的主要来源。`MethodSizeTests` 用一个字符串/注释感知的扫描器算出**每个方法的真实行数**，
再用两道门锁住现状：

| 门槛 | 值 | 作用 |
|---|---|---|
| `AbsoluteLimit` | 300 | 硬上限，任何方法（含存量）都不许超过 |
| `NewCodeLimit` | 150 | **全部方法**必须低于此值（清单已清零，无豁免） |
| `LegacyOffenders` | **空** | ratchet 名单已清零：不再有任何存量豁免 |

`LegacyOffenders` 清零后的关键变化：`New_methods_stay_under_the_line_budget` 每条都先判
`Lines >= NewCodeLimit && !LegacyOffenders.ContainsKey(name)`，清单为空意味着**每一个方法**都受
150 行约束——新增一个 150 行以上的方法会直接失败，而不是"记进名单就放行"。这正是
「新增超标即 FAIL」的落点，不需要额外维护一份"当前超标清单"。
`Legacy_offenders_must_not_grow` / `Split_off_shrinks_a_legacy_offender` 保留原样：
名单一旦被重新填入，ratchet 规则自动恢复生效。

扫描器实现要点（否则会误报）：

- 逐字符跳过字符串字面量、字符字面量、行/块注释，只统计真代码里的 `{` `}`；
- 排除「`=` 出现在 `(` 之前」的字段/属性初始化器（如 `private static readonly Dictionary<string,string> X = new()`，
  它下一行的 `{` 是初始化块不是方法体）；方法的默认参数（`int x = 5`）的 `=` 一定在 `(` 之后；
- 同名/重载方法按名取最大行数，避免 `ToDictionary` 撞键。

`LegacyOffenders` 的基线当初是用扫描器实际输出逐条校准的（279/273/259/238/217/205/203/200… 全部吻合），
不是虚填的松基线。**现已全部拆完、清单清零**（最后一条 ratchet 条目在 O8 复核时确认已消失）。

### 当前方法规模实测（2026-10-24 复核）

用与 `MethodSizeTests` 同一套算法（字符串/注释感知、同一条 `LooksLikeMethod` 判定、
同名取最大行数）复算 `src/SecBrowser/**/*.cs`（跳过 `obj/` `bin/`）：

| 指标 | 实测值 |
|---|---|
| 扫描到的方法总数 | **835** |
| ≥ 300 行（`AbsoluteLimit`） | **0** |
| ≥ 150 行（`NewCodeLimit`） | **0** |

最长方法倒序前 10（行数 = 方法体 `{` 到配对 `}` 的行数，与方法体外的签名/注释行无关）：

| 方法 | 行数 | 位置 |
|---|---|---|
| `RepeaterSend` | 96 | `RepeaterService.Http.cs:282` |
| `DevToolsSelectTabAsync` | 91 | `DevToolsService.Panels.cs:163` |
| `CreateBrowser` | 89 | `CefHost.cs:291` |
| `OnLaunched` | 88 | `App.xaml.cs:112` |
| `NavigateAsync` | 88 | `BrowserService.cs:312` |
| `ApplyRule` | 86 | `MatchReplaceController.cs:383` |
| `MainWindow` | 86 | `MainWindow.xaml.cs:34` |
| `DevToolsSendAsync` | 85 | `DevToolsService.Events.cs:19` |
| `RaceAsync` | 85 | `RepeaterService.Race.cs:37` |
| `WebSocketLoopAsync` | 84 | `AgentServer.Ws.cs:76` |

复算方式（任选其一，两者应给出完全相同的数字）：

- 跑 `MethodSizeTests`（4 条全绿即同时满足三条门槛）；
- 或对 `src/SecBrowser` 单独跑同款扫描器并断言 `>= 150` 的计数为 0。

任何人改完结构后更新本节，都必须用上述方法重新实测，**不许照抄旧数字**。

### `AgentServer.cs` 拆分（1110 → 349 行）

按职责把传输层拆成同一个 `sealed partial class` 的多个文件——类型名不变，因此
18 处 `Error(...)` 等内部调用点**零改动**，`AgentServer.Rpc.cs`（契约测试扫描目标）也未触碰：

| 文件 | 行数 | 内容 |
|---|---|---|
| `AgentServer.cs` | 349 | HTTP 监听、`HandleContextAsync`、来源/令牌校验、`DispatchJsonRpcAsync`、`Dispose` |
| `AgentServer.Sequence.cs` | 485 | `RunSequenceAsync`、JSONPath 走查、`${var}` 插值、capture 提取/描述 |
| `AgentServer.Errors.cs` | 186 | 错误信封、`didYouMean`/Levenshtein、JSON 解析定位 |
| `AgentServer.Ws.cs` | 161 | WebSocket accept/loop |
| `AgentServer.Rpc.cs` | 182 | RPC 注册表（未动） |

搬迁经逐行校验：搬出的正文 461+163+137 行、主文件保留 349 行，合计 1110，无一字丢失或改动
（新文件多出的行数是 `using`/类声明/文档注释等文件头）。

### 剩余胖方法 backlog

**当前 >150 行实测清单：空。**

历史上这份 backlog 就是 `LegacyOffenders` 名单本身（按行数降序，拆一个删一条）。2026-10-24 复核时，
名单中最后几条——`DevToolsSelectRequestAsync`(279)、`RepeaterSend`(273)、`ScreenshotBodyAsync`(259)、
`IntruderAsync`(238)、`Run`(217)、`SendAsync`(205)、`NavigateAsync`(203)、`DevToolsSelectDetailTabAsync`(200)、
`FillPickerAsync`(254)、`RunStepAsync`(168)、`ComposeScreenshotWithDevToolsAsync`(144)、
`CapturePageScreenshotAsync`(131)、`FillCascaderAsync`(129)、`PickAsync`(108)、`ReconSummary`(105)、
`IntrospectAsync`(101)、`IdorMatrix`(98)、`RunSequenceAsync`(98)、`ResolveRedirectChain`(99)——
已全部拆到 150 行以下，`LegacyOffenders` 清单随之清空。

留在这里的只有一条规则，不再是待办列表：

- **新增超标即 FAIL**：`LegacyOffenders` 为空 ⇒ `New_methods_stay_under_the_line_budget` 对**所有**方法
  生效（判据 `Lines >= 150 && !LegacyOffenders.ContainsKey(name)`），任何新方法或改胖的旧方法踩到 150 行
  都会直接让 `dotnet test` 变红，而不是"记进名单放行"。
- **不要靠改阈值过测试**：`NewCodeLimit`/`AbsoluteLimit` 是判据本身，调大数字等于取消判据。
- 当前最大值见上文「当前方法规模实测」表（最长 96 行），每次改结构后须用同款扫描器复算，不许照抄。

另有 `AgentActions.Core.cs`（1,300 行）：`ServiceBoundaryTests` 允许它作为唯一的
`AgentActions.*.cs` partial（承载共享状态/helper），但禁止再新增其它领域 partial；
门面 `AgentActions.cs` 的预算是 < 700 行（现 606）。其领域逻辑可继续下沉到 `Services/`。

---

## 7. 约定

- 每个阶段独立可编译、可测试、可回滚；单个提交尽量 < 500 行。
- 不整体格式化、不重写 CEF/WinUI 层、不引入 MediatR/AutoMapper 等框架。
- 领域逻辑只进 `Services/`；`AgentActions` 不再新增领域 partial。
- 行尾：新文件使用 LF；Git 会提示 `LF will be replaced by CRLF`，属正常。
