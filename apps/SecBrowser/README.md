# SecBrowser

网页流漏洞挖掘的本地 RPC 底座。WinUI 3 + CEF，通过 HTTP JSON-RPC 在 `127.0.0.1:8890` 暴露浏览器控制、抓包、重放与被动扫描能力，由 `secbrowser-agent` skill 的 `launch.ps1` 拉起。

## 前置条件

- Windows 10/11
- .NET 8 SDK
- 仅监听本机回环地址，不对外暴露

## 构建与测试

在 `apps/SecBrowser/` 目录执行：

```powershell
$env:DOTNET_ROOT = "$env:USERPROFILE\.dotnet"
& "$env:DOTNET_ROOT\dotnet.exe" build src/SecBrowser/SecBrowser.csproj -c Debug
& "$env:DOTNET_ROOT\dotnet.exe" test  tests/SecBrowser.Tests/SecBrowser.Tests.csproj -c Debug
```

或用一键脚本（restore + build + test）：

```powershell
.\build.ps1
```

CI 在干净环境执行同样的 build/test，配置见 `.github/workflows/ci.yml`。

## 目录

| 路径 | 用途 |
|---|---|
| `src/SecBrowser/Core/Agent/` | RPC 服务实现与 `MethodCatalog` 方法注册表 |
| `src/SecBrowser/Core/Agent/Services/` | 浏览器、抓包、重放、注入、OOB 等服务 |
| `tests/SecBrowser.Tests/` | C# 测试，含契约一致性、PII 打码、脚本守卫 |
| `tools/` | 性能基准、WinUI 探针与错误码统计脚本 |
| `docs/architecture.md` | 代码结构、RPC 契约约束与测试覆盖全表 |

架构文档里的错误码数字可用脚本复跑核对，改 RPC 错误分类后应同步刷新：

```bash
python tools/count_error_codes.py
python tools/triage_state_errors.py   # A 桶非零即退出码 1
```

## 契约约束

新增 RPC 方法须同时落在三处：`MethodCatalog` 注册表、`AgentServer.Rpc.cs` 分派、对应服务的 `public/internal async Task<object>` 实现。`ContractConsistencyTests` 与 `MethodCatalogTests` 会对账，缺一处即失败。

导出的 curl 文本、证据包与日志中的 PII 由统一规则打码，由 `PacketExportRedactionTests`、`PiiRedactionTests` 锁定。

## 与 SecArsenal 的关系

安装器只交付源码与文档，不预编译 exe。构建产物放在本地 `publish/`，由 `secbrowser-agent` skill 启动；`secars browser status` 可查询 RPC 服务状态。
