# TLS / JA3 / HTTP2 / WebGL 指纹对抗——端到端绕行 playbook

> 适用判定：目标部署了**指纹对抗类 WAF/风控**（按 TLS ClientHello/JA3、HTTP/2 SETTINGS、WebGL 参数封禁或打分），而 secbrowser 内建能力改不了这些（CEF 无控制点，`agent.fingerprint` 的 `tlsJa3` 恒 null，见 known-issues #11）。本文件把"改 TLS 指纹走 `--proxy` 外链"变成**已实测的可复制步骤**。
>
> **实测状态（2026-10-12，本机全链路验证通过）**：CEF → `--proxy` → mitmproxy(TLS 终结) → curl_cffi(chrome150 伪装) → tls.peet.ws，指纹从 CEF 基线变为 chrome150 画像（判定依据=ja4，见「步骤 3」）。uTLS addon 实体已固化为 [../scripts/utls_upstream.py](../scripts/utls_upstream.py)。本机网络为高丢包链路（known-issues #9 已修正口径），命令均需宽松超时与重试。

## 链路总览

```
目标 WAF
  ↑ 上游腿（curl_cffi Chrome 伪装 ClientHello/HTTP2 SETTINGS）  ← 指纹在这一跳被换掉
mitmproxy（本机 :8080，TLS 终结 + addon 重发）
  ↑ 下游腿（CEF 原生 TLS，JA3 = CEF 指纹——会被 WAF 认出来）
secbrowser（--proxy 127.0.0.1:8080，cert.setIgnoreErrors 忽略 MITM 证书）
```

关键认知（**已实测证实**）：WAF 看到的是「mitmproxy→目标」这一跳的指纹。CEF 走 `--proxy` 后 TLS 在代理处终结并重新发起——实测同一回显端点三态 JA4 完全不同（见步骤 3 实测表），所以 uTLS 必须加在代理的上游腿，浏览器侧保持原样即可。

## 步骤 1：起 mitmproxy + uTLS 上游 addon

依赖（本机已装 mitmproxy 12.x + curl_cffi 0.16.x；缺失时 `py -m pip install mitmproxy curl_cffi`，本机 shell 外网可用但高丢包，见 #9）：

- **本机现成解释器**：mitmdump/curl_cffi 在 pythoncore-3.14——`<USERPROFILE>\AppData\Local\Python\pythoncore-3.14-64\Scripts\mitmdump.exe`（addon 用 `py` 起即同环境，managed python 3.13 与默认 venv **没有**这两个包，找不到时先核对解释器）。

```powershell
# 启动（check_updates=false 必带：差网络下更新检查会卡住启动——进程活着但不监听端口，见 #21）
mitmdump -s "<skill 目录>\scripts\utls_upstream.py" -p 8080 --listen-host 127.0.0.1 --set check_updates=false --set connection_strategy=lazy
```

- addon 默认 `IMPERSONATE = "chrome150"`（curl_cffi 0.16.3 支持到 chrome150；按你的版本调整）。
- **上游代理语义（`UTLS_UPSTREAM` 环境变量）**：curl_cffi 默认继承 shell 的 `HTTP_PROXY/HTTPS_PROXY`（`env` 模式，缺省）——环境代理是**透传型**时指纹无损（ja4 三方一致可证）；若是**终止型**，WAF 看到的是代理指纹而非 chrome150，核心 claim 静默失效。拿不准就用 `UTLS_UPSTREAM=direct`（强制直连上游腿，`curl CURLOPT_PROXY=""` 忽略 env 代理，已实测绕死代理可用；成功率为尝试级——本机 ~50%，瞬断重试即可，见失败排查表）。**两种模式的验收门禁相同：ja4 三方一致（步骤 3）。**
- addon 对 `127.0.0.1/localhost/::1` 直接放行（CEF 对 localhost 有代理内置例外，不冲突）。
- 网络极差、h2 上游反复挂死时的降级：追加 `--set http2=false`（副作用：回显 `http_version` 变 `HTTP/1.1`，此时判定只看 ja3/ja4，不再用「h2 不降级」条款）。

自检（另开终端；curl 走 Windows schannel，须 `--ssl-no-revoke` 否则 mitm 自签 CA 吊销检查失败，见 #21）：

```powershell
curl.exe -x http://127.0.0.1:8080 https://tls.peet.ws/api/all --ssl-no-revoke --max-time 90 -o peet.json
# 期望 200 且 peet.json 含 "ja4"；mitmdump 日志出现目标域 CONNECT/请求行即链路通
```

判定 addon 是否真的在上游腿生效：mitmdump 日志里同一请求**只出现一次**（addon 重发的那次）；若 curl 侧返回 `utls upstream failed: ...` 的 502 体 = addon 内上游请求失败（网络重置常见，重试即可），核对异常栈与 impersonate 取值。

## 步骤 2：secbrowser 挂代理

```powershell
# 方式 A（推荐，launch.ps1 透传，含 supervisor relaunch 参数保留）：
& "<skill 目录>\launch.ps1" -Proxy 127.0.0.1:8080 -Headless    # -Headless 可选
# 方式 B（直接起 exe，CEF 初始化时设置 --proxy-server，localhost 除外全走上游）：
& "<...>\SecBrowser-Agent.exe" --proxy 127.0.0.1:8080
```

- **MITM 证书**：开局发一次 `cert.setIgnoreErrors {"enabled":true}`（仅授权靶机/本链路使用，用完可关）。
- **运行时改代理不可靠**：`proxy.set` 对已创建的浏览器上下文常不生效——代理要在**启动时**挂。
- 保活场景（`-KeepAlive` relaunch / headless 降级重试）会保留 `--proxy` 参数，无需重复处理。

## 步骤 3：验证指纹真的换了（别假设，必测）

指纹对抗最怕"配了但没生效"。**本机 2026-10-12 实测基准**（回显端点 `https://tls.peet.ws/api/all`）：

| 链路 | ja3_hash | ja4 | http_version |
|---|---|---|---|
| CEF 直连（基线） | `fdc15b2ada4d83ed1eb4386f0ad738ff` | `t13d1517h2_8daaf6152771_a87ad97…` | h2 |
| CEF → 裸 mitmproxy（无 addon） | `9b277c167d6bb246c843609a8dd9913f` | `t13d2812h1_a01be8c064b6_0d46a1bf4a7c` | HTTP/1.1（http2=false 降级腿） |
| CEF → mitmproxy+utls_upstream(chrome150) | 每连接变化（GREASE） | **`t13d1516h2_8daaf6152771_806a8c22fdea`** | h2 |

**判定口径（注意 GREASE）**：curl_cffi/chrome 每连接随机化 GREASE 扩展，**ja3_hash 每次连接都不同，禁止用 ja3_hash 精确相等做断言**。判定按：

1. **ja4 稳定相等**：代理腿回显的 ja4 必须等于 uTLS 画像的稳定 ja4（上表 chrome150 例 `t13d1516h2_8daaf6152771_806a8c22fdea`；curl 腿与 CEF 腿实测一致）。
2. **ja3/ja4 与 CEF 基线不同**：与上表基线行比对，相同=没走代理腿。
3. **代理日志佐证**：mitmdump 出现目标域 `CONNECT host:443` 与请求行。
4. **HTTP/2 不降级**（默认配置下）：回显 `http_version` 应为 `h2`；若用了 `http2=false` 降级腿，本条豁免（以 ja4 为准）。

操作与取值（navigate 传大 timeoutMs；加载期间渲染进程阻塞，eval 会超时——**等 navigate 返回后再 eval**）：

```powershell
# 挂代理前（基线）与挂代理后各一次，从返回 body 提取 ja3_hash/ja4/http_version 对比
browser.navigate {"url":"https://tls.peet.ws/api/all","timeoutMs":70000}
browser.eval    {"script":"document.body.innerText"}   # navigate 完成后再调
```

> **读取纪律（known-issues #22）**：`state` 非 `complete` 时 body 停在部分加载态（实测截于 1024/2048），tls 段在响应尾部会被切掉——读取前先断言 `innerText.length` 或试 `JSON.parse`，失败即重试 navigate 至 `complete` 再取；禁止拿截断体下基线结论。

回显端点：`https://tls.peet.ws/api/all`（TLS+HTTP2 全量参数）、`https://ja3er.com`（仅 JA3）。涉授权目标的正式验收建议自建等价回显。

## 步骤 4：WebGL / Canvas 参数级补充（页面内 hook）

JS 层 stealth（`navigate {stealth:true}`）只扰动 webdriver/chrome.runtime/2D canvas；**WebGL 的 `UNMASKED_VENDOR/RENDERER` 需页面内 hook**（候选片段，需验证目标页面读取时机）：

```javascript
// 经 browser.devtools.send 注册到新文档（Page.addScriptToEvaluateOnNewDocument），
// 使后续导航的页面在读取 WebGL 参数时看到伪装值
(function () {
  var g = WebGLRenderingContext.prototype.getParameter;
  WebGLRenderingContext.prototype.getParameter = function (p) {
    if (p === 0x9246) return "Google Inc. (Intel)";
    if (p === 0x9247) return "ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0)";
    return g.apply(this, arguments);
  };
})();
```

注意：hook 只对**注册后新导航**的文档生效；已加载页面需刷新。取证时用 `browser.eval` 回读 `getParameter(0x9247)` 确认 hook 在位。

## 失败排查

| 现象 | 大概率原因 | 处置 |
|---|---|---|
| mitmdump 进程在但不监听端口 | 启动期版本更新检查挂死（差网络，#21） | 加 `--set check_updates=false` 重启；用 `Get-NetTCPConnection -LocalPort <p> -State Listen` 确认监听 |
| curl 经代理报 `CRYPT_E_NO_REVOCATION_CHECK`/exit=35 | schannel 对 mitm 自签 CA 做吊销检查失败（#21） | curl 加 `--ssl-no-revoke`；浏览器侧用 `cert.setIgnoreErrors`，不受影响 |
| mitmdump 无任何 CONNECT 记录 | 代理没挂上 / 目标是 localhost（CEF 例外） | 核对启动参数；指纹验证用外部回显端点而非 127.0.0.1 |
| 浏览器证书错误页 | 上游 MITM 自签 CA 未被信任 | `cert.setIgnoreErrors {"enabled":true}`（授权范围） |
| JA4 与基线相同（没换） | 流量没走上游腿，或 addon 没加载 | 看 mitmdump 日志有无请求；核对 `mitmdump -s` 路径与 addon 无语法错 |
| ja3_hash 每次都不同 | **正常**：GREASE 每连接随机化 | 用 ja4 断言（见步骤 3 判定口径），勿用 ja3_hash 精确相等 |
| 页面 502，体=`utls upstream failed: ...`（如 `Connection was reset` / `ImpersonateError`） | **addon 本地错误**（except 分支兜底）：网络瞬断重试，或 `impersonate` 取值不被本机 curl_cffi 支持 | 重试 navigate 1–2 次——**attempt 级口径**：本机 direct 6 发 3 中、env+真实代理 2 发 1 中，`curl 56` 瞬断两模式同链路率，属 #9 高丢包特性而非 direct 模式缺陷，「两次均 200」非保证；ImpersonateError 则改 `IMPERSONATE` 为版本支持取值 |
| 页面 502，体=`upstream connect failed: ... (os error N)` | **出口代理透传形态**（经 try 分支，非 addon 报错）：`UTLS_UPSTREAM=env` 时 shell env 代理对 refused/DNS 类失败直接回 502，addon 当正常响应转发 | 属上游连接类失败（目标拒连/解析失败/env 代理不可用）——按目标侧问题排查，或改 `UTLS_UPSTREAM=direct` 绕开 env 代理 |
| h2 链路反复挂死、navigate 恒 timeout | 差网络下 h2-capable MITM 上游协商不稳 | 降级 `--set http2=false`（判定豁免 h2 条款，只看 ja4） |
| navigate 期间 eval 超时 | 加载中渲染进程阻塞（正常） | 等 navigate 返回后再 eval |
| `impersonate` 报不支持 | curl_cffi 版本过旧/过新 | 升级/降级 curl_cffi，或改 `IMPERSONATE` 为版本支持的取值 |

## 合规与边界

- 仅用于**授权目标**的指纹对抗测试；`cert.setIgnoreErrors`、第三方 JA3 回显服务均限于此场景。
- 本地靶机（pikachu / 127.0.0.1）**不经过代理**（CEF localhost 例外）——本地验收不需要指纹对抗，需要时指向外部回显端点。
- WS 帧修改同链路：`ws.*` 只读，内建 `ws.mitm.*` 已实装（本地中继+拦截改写，api.md F4，2026-10-13 实测中继端口与拦截列表；端到端截帧需 CEF 代理+WS 页面）；亦可走 `--proxy` + mitmproxy/Burp，Burp 侧可直接改 WS 帧，无需 uTLS addon。
- 本 playbook 不承诺二进制新能力：TLS/JA3/HTTP2/WebGL 的**应用内仿真仍不可用**（known-issues #11），此处只是把「外链绕行」跑通。
