# 用 VulnShot 产出报告证据：流程与选用（应用层）

> 本文件为 `vulbox-report` SKILL.md 的按需参考。**做证据图前读本文件 + `report_body_rules.md` §0.8.8（规则）。**
> 分工：**工具参数与调用式**见 `VulnShot` skill（纯底层，无规则）；**证据规则**（含输入输出、打码、目录纪律）见 `report_body_rules.md` §0.8.8。

## 1. 端到端流程

```
Step 0  doctor.py    体检环境（首次/换机/报错时先跑，尤其 adb 设备是否真连上）
Step 1  probe.py     探测坐标 → <base>.probe.json        （或直接走 pipeline）
Step 2  填 annotations JSON（13 类，参数见 VulnShot references/annotations.md；标注规范见 §0.8.8 D）
Step 3  annotate.py  渲染 → verify.py 校验，ok=false 读 issues 重做
Step 4  门控收尾（出图后、进报告前）：
          integrity_gate.py <证据目录>                  # 证据包是否完整
          compliance_gate.py <证据目录>                 # 通用合规检查
          redact_assert.py --source .. --annotated ..   # 脱敏不漏不滥
Step 5  产物 PNG 进报告（插图机制见 form_mechanics.md §6.3）
```

★ **默认走 `pipeline.py`**（一次 probe→annotate→verify，OCR 只跑一次，probe JSON 自动传给 annotate 与 verify）；多图时先跑 `verify.py --out` 读小 JSON，再抽样 1 张，不要逐张看图（见 `multi_image_and_gating.md`）。命令与参数见 `VulnShot` §五。

## 2. 采集工具选用：cmd 还是 PowerShell

cmd 能跑 `curl.exe`/`type`/`findstr`/`certutil`，但**缺 .NET 运行时**。以下场景须用 **PowerShell 窗口**截图，否则 cmd 缺能力或中文乱码：

- 签名/加密运算（HMAC/AES/Hash/Base64url）——`[Security.Cryptography.*]`、`[Convert]::ToBase64String`
- 响应体解析（JSON/regex/JWT 解码）——`ConvertFrom-Json`、`-match`、`[Convert]::FromBase64String`
- 二进制/字节级读取——`Get-Content -Encoding Byte`、`Format-Hex`
- TLS/证书细控（忽略自签、指定 TLS 版本）——`ServicePointManager` 回调
- WMI/CIM 系统态——`Get-CimInstance`
- 中文/PII 回显——PS 原生 UTF-8/16（cmd 默认 GBK 乱码）
- 内存加载/反射执行——`IEX (New-Object Net.WebClient).DownloadString(...)`
- 对象化 Web 响应——`Invoke-WebRequest` 返回 `.Headers/.Cookies/.Content` 对象

cmd 足够：简单 `curl` 请求、`ping`、`ipconfig`、`netstat`、纯文本 `type`。

## 3. 开窗 / 截窗流程

- **终端类（cmd）**：`make_evidence_bat.py --commands cmds.json --out evidence.bat --launcher-out _l.cmd` → `explorer.exe _l.cmd`（分离启动）→ 等 5~12s 渲染 → `capture.ps1 -Title "命令提示符" -Wait 8 -SettleSeconds 3 -FallbackCrop` → 截完自动关窗。
- **PowerShell 类**：见 §4（`control_ps.ps1`）。
- **其他应用**（记事本/编辑器/IDE/GUI/浏览器/模拟器）：正常打开后按标题截，无需 bat/wt；**模拟器等持久 App 必须 `-NoClose`**。
- **窗口标题保持默认**（本机 Windows Terminal 默认 = `命令提示符`）；正因默认标题无法区分多窗，**同一时刻只开一个终端窗口**——想省时可用 `-NoClose` 在同一窗口复用出多张。

> 工具参数（`capture.ps1` / `control_ps.ps1` / `make_evidence_bat.py`）见 `VulnShot` §六/§七。

## 4. PowerShell 窗口调用顺序（`control_ps.ps1`）

1. `-ListWindows` 确认目标窗口在（沙箱内起不出可见 PowerShell 窗口，需用户自己开）。
2. `-Prepare -Commands "cmd1","cmd2"` 把命令送进剪贴板并打印清单；或非沙箱直接 `-Open -Command`。
3. 截图 + 门控：`-OutDir ... -AssertInput -AssertPattern "<命令/回显关键词>"`，`ASSERT_INPUT=PASS` 才算这张图有效。

## 5. 反模式（禁止）

- 禁 `powershell -NoProfile -Command "..."` 套娃包装（理由见 §0.8.8 B）。
- 禁 `Start-Process` / SendKeys 注入——抢前台会被系统拒绝，按键会落到别的窗口（曾误注入到 Dev-C++）。
- 禁裸 `&` 写在粘贴命令里（编码坑 `&`→`%26`，见 `VulnShot` references/powershell_evidence.md）。
- 禁用 `Write-Host` 打印假 `PS>` 提示符冒充输入。
