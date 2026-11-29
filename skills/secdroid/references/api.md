# SecDroid API 参考

> 本文是 SecDroid 的**完整函数参考**（按功能分类：设备/采集/检测/研判/支撑 五个子包 + 编排层；下文标题即功能名）。
> 上层用法、定位、前置条件、调用方式、硬性规则见 [`../SKILL.md`](../SKILL.md)。
> 所有函数返回统一标准三字段：`{"success": bool, "data": any, "error": "文本"}`。
> 智能层函数的 `data` 中通常以 `findings` 列表呈现检测结果。

## 目录

**设备与采集**
- [设备与生命周期](#设备与生命周期) · [UI 交互与视觉采集](#ui-交互与视觉采集) · [IPC Intent 攻击](#ipc-intent-攻击)
- [应用文件系统采集](#应用文件系统采集) · [Frida 动态运行时](#frida-动态运行时) · [网络流量抓包 / 改包 / 重放](#网络流量抓包--改包--重放) · [日志采集](#日志采集)

**静态检测**
- [APK 静态原始解析](#apk-静态原始解析) · [Manifest / 组件暴露分析](#manifest--组件暴露分析) · [不安全存储](#不安全存储检测) · [WebView](#webview--jsbridge-检测) · [明文传输](#明文传输--证书缺失检测) · [加密误用](#加密误用检测) · [权限隐私](#权限与隐私合规检测)

**研判 · 验证 · 实测**
- [自动探索 / Fuzz / 绕过](#自动探索--fuzz--绕过) · [AI 研判 / 降噪](#ai-研判--降噪) · [主动验证闭环](#主动验证闭环) · [实测能力（Provider 注入/重打包/SQLite/崩溃监控/敏感监控）](#实测能力)

**支撑与编排**
- [支撑层：CVE 关联](#支撑层cve-关联) · [编排层](#编排层智能层核心) · [模拟器管理 / 设备自愈](#模拟器管理--设备自愈)

## 调用约定（省 token 强制）

> 机械层函数返回原始数据、体量可能极大，调用前必须按需收窄，避免整段灌进上下文：
> - `get_traffic`：默认增量拉取；传 `max_flows`/`max_body_chars` 截断 body（标 `*_body_truncated`）。
> - `get_ui_tree`：`xml` 仅用于定位 `bounds` 后直接操作，勿整段喂推理；可用 `max_chars`/`max_nodes`/`compact`；成功返回不含 `dump_output`。
> - `get_logcat`：优先 `watch_sensitive_logcat`；裸调用传 `keywords`/`max_lines`/`max_chars_per_line`。
> - `list_app_files`：成功读 `files`，忽略 `raw_output`（冗余）；仅失败保留。
> - `decompile_raw`：大 APK 显式传 `max_strings`。
> 详细调用约束见 [`../SKILL.md`](../SKILL.md) 的「调用约定（省 token 强制）」。

## 设备与生命周期

代码：`modules/device/lifecycle.py`

#### `install_apk`
`install_apk(apk_path, package_name='', grant_permissions=True, reset_data=True, timeout=None)`
- 路由：`/lifecycle/install_apk`
- 安装 APK、授权、重置数据；返回 `data`：包名、主 Activity、安装状态。

#### `reset_app`
`reset_app(package_name)`
- 路由：`/lifecycle/reset_app`
- 强制清空应用数据/缓存/进程。

#### `start_app`
`start_app(package_name, activity='', kill_first=True)`
- 路由：`/lifecycle/start_app`
- 冷启动前台运行（指定 `activity` 可拉起特定页面）。

#### `stop_app`
`stop_app(package_name)`
- 路由：`/lifecycle/stop_app`
- 强制杀死所有进程。

#### `get_device_status`
`get_device_status()`
- 路由：`/lifecycle/device_status`
- 返回 adb 状态 / root 状态 / 当前前台页面信息（`data.root.is_root` 等）。

---

## UI 交互与视觉采集

代码：`modules/device/ui.py`

#### `get_ui_tree`
`get_ui_tree(max_chars=20000, max_nodes=0, compact=False)`
- 路由：`/ui/get_ui_tree`
- 完整原始 UI hierarchy XML（含 bounds/text/resourceId/class/clickable/enabled/focusable）。
- 可选收窄（省 token）：`max_chars` 截断并标 `xml_truncated=true`（截断处对齐 `</node>` 并补 `</hierarchy>`，尾部节点丢失）；`max_nodes` 节点数上限；`compact=True` 移除无 bounds/无 clickable/无 text 的纯布局叶子节点。成功返回**不含 dump_output**（adb stderr 噪声）；`node_count`/`xml_length` 常驻。
#### `take_screenshot`
`take_screenshot()`
- 路由：`/ui/take_screenshot`
- 保存截图，返回 PNG 绝对路径。

#### `click`
`click(bounds)`
- 路由：`/ui/click`
- `bounds=[x1,y1,x2,y2]`，计算中心点 `input tap`。

#### `input_text`
`input_text(bounds, content, clear=True, use_adbkeyboard=None)`
- 路由：`/ui/input_text`
- 点击输入框 → 清空 → 输入；中文传 `use_adbkeyboard=True`（需装 ADBKeyboard）。

#### `press_back` / `press_home`
`press_back()` / `press_home()`
- 路由：`/ui/press_back` · `/ui/press_home`
- 返回键 / Home 键。

#### `swipe`
`swipe(x1, y1, x2, y2, duration=300)`
- 路由：`/ui/swipe`
- 滑动。

---

## IPC Intent 攻击

代码：`modules/device/intent.py`

#### `send_intent`
`send_intent(intent_config)`
- 路由：`/intent/send_intent`
- **仅执行 `adb shell am start`**，不校验/不修改/不判断。
- `intent_config` 字段：
  - `action` / `data` / `mime_type`
  - `categories`(list)
  - `component`(`pkg/.Cls`)
  - `flags`
  - `extras`(原始参数片段 list，如 `["--es","k","v","--ei","n","5"]`)
  - `user` / `extra_args`
- am 报错（如 SecurityException）原样返回——那正是攻击面反馈。

#### `build_am_args` / `build_am_command`
`build_am_args(intent_config)` / `build_am_command(intent_config)`
- 路由：`/intent/build`
- 纯函数，构造 am 参数/命令串，供 Agent 预检不落设备。

---

## 应用文件系统采集

代码：`modules/collection/filesystem.py`

#### `list_app_files`
`list_app_files(package_name, subdir='', root=True)`
- 路由：`/fs/list_app_files`
- root 通道 `ls -lR /data/data/<pkg>` 全量清单；`data`：`files`（解析出的路径/类型/大小列表）+ `base_path`/`target`/`count`/`access_mode`。**成功返回不含 `raw_output`**（与 `files` 重复且体积大，B4 已落地省 token）；失败时才在 `data` 保留 `raw_output` 供排查。
- ⚠️ **未 root 设备（如 MuMu，`adb shell` 为 uid 2000，`su` 无效）**：`root=True` 拿不到 `/data/data` 数据时底座**已自动 `run-as` 兜底**（debuggable APK 以自身 uid 读取，成功 `access_mode="run-as"`）；非 debuggable 仍失败并如实报错。仍可手动对 debuggable APK 用 `adb shell run-as <pkg> ls -lR` 读私有数据，再把清单/内容喂 `detect_insecure_storage(files=...)`。

#### `read_file`
`read_file(file_path, root=True)`
- 路由：`/fs/read_file`
- 首块含 NUL 判为二进制：二进制/超大文本落盘 `data/binary_files/` 返回绝对路径；文本直接返回原文（含 sha256/size）。
- 同模块 4 的 root 限制：未 root 设备读 `/data/data/<pkg>/...` 会失败，改用 `run-as <pkg>` 拉到本地后再 `read_file(local_path, root=False)`。

#### `backup_extract`
`backup_extract(pkg: str, timeout: float = 90.0) -> dict`
- 路由：`/fs/backup_extract`
- 经 `adb backup` + 解析 `backup.ab`（Android 备份机制）提取应用私有数据，返回 `data`（含提取出的文件路径/结构）。debuggable 或 `allowBackup=true` 应用可用；受 `backup` 标志与 Android 版本限制时如实报错。
- 与 `list_app_files`+`read_file` 互补：当 `run-as` 也受限时，可用此路提取私有文件后再 `detect_insecure_storage(files=...)` 注入分析。

---

## Frida 动态运行时

代码：`modules/collection/frida.py`

#### `frida_exec_script`
`frida_exec_script(package_name, js_script, spawn=False, wait_seconds=None)`
- 路由：`/frida/exec_script`
- attach（或 `spawn=True` 孵化+resume）→ 把 **Agent 下发的 JS 一字不改**交给引擎 → 收集 console.log/send/error 原样返回；脚本继续后台运行，后续日志用 `frida_get_logs()` 拉。
- `data`：pid/spawned/wait_seconds/logs/truncated/script_loaded/package。
- **底座不内置任何 hook 脚本**；JS 完全由 Agent 动态下发。对普通 APP 做 Java hook 建议 `spawn=True`（VM 就绪后 `Java` 全局才可用）。

#### `frida_stop`
`frida_stop()`
- 路由：`/frida/stop`
- 卸载脚本 + detach（不杀进程）。

#### `frida_get_logs`
`frida_get_logs(clear=False)`
- 路由：`/frida/logs`
- 拉取累积日志（clear=True 增量清空）。

#### `frida_status`
`frida_status()`
- 路由：`/frida/status`
- 查看当前会话状态。

---

## 网络流量抓包 / 改包 / 重放

代码：`modules/traffic.py` + `assets/mitm_addon.py`（记录）+ `assets/mitm_rewrite.py`（改写）

> ⚠️ **无外网环境限制**：改写/重放的功能逻辑可单测（本地回显服务即可），但**真流量端到端验证**
> 需要模拟器能出网 + 已装并信任 mitm CA + 目标 App 无 SSL pinning；三者缺任一时改写/重放对真
> App 不可观测（mitm 侧表现为 CONNECT/错误），原样转述现状即可，不算故障。

#### `proxy_start` / `proxy_stop`
`proxy_start(port=None, host=None, extra_args=None)` / `proxy_stop()`
- 路由：`/traffic/proxy_start` · `/traffic/proxy_stop`
- 管理本机 mitmdump 子进程，每条 flow 原始写入 JSONL。

#### `get_traffic`
`get_traffic(incremental=True, max_body_chars=None, max_flows=None)`
- 可选收窄（省 token）：`max_body_chars`（推荐 2000）截断 req_body/resp_body 并标
  `*_body_truncated=true`（base64 二进制不截断）；`max_flows`（推荐 200）限制返回条数（取最新）。
  不传参时不截断、不限条数。
- 路由：`/traffic/get_traffic`
- 增量/全量返回，每条含 `url/method/status/headers/req_body/resp_body/time`（不脱敏不解析，二进制 body base64 无损保存）。

#### `set_device_proxy` / `clear_device_proxy`
`set_device_proxy(host=None, port=None)` / `clear_device_proxy()`
- 路由：`/traffic/set_device_proxy` · `/traffic/clear_device_proxy`
- 把模拟器代理指向宿主机。

#### `get_proxy_status`
`get_proxy_status()`
- 路由：`/traffic/proxy_status`
- 查看代理状态。

#### `push_ca_cert`
`push_ca_cert()`
- 路由：`/traffic/push_ca_cert`
- 把 mitm CA 证书推到模拟器供手动安装。

#### `proxy_rewrite_start` / `set_rewrite_rules` / `get_rewrite_rules`（改包，A2）
- 路由：`/traffic/proxy_rewrite_start` · `/traffic/set_rewrite_rules` · `/traffic/get_rewrite_rules`
`proxy_rewrite_start(rules=None, port=None, host=None, extra_args=None)` / `set_rewrite_rules(rules)` / `get_rewrite_rules()`
- 插件：`assets/mitm_rewrite.py`（与记录插件 `mitm_addon.py` 通过 `-s` 叠加加载，互不干扰）。
- `proxy_rewrite_start`：规则（list/dict）写成 JSON 到 `data/traffic/rewrite_rules_<ts>.json`，经环境变量 `A2_REWRITE_RULES` 注入插件；**插件每个 flow 重读规则文件（热更新）**。返回 `data.rules_file`。
- `set_rewrite_rules(rules)`：热更新规则（写回同一文件，下一 flow 生效，无需重启代理）；未启动改写代理时 `fail("请先 proxy_rewrite_start")`。
- 规则结构：`[{"match":{"url_contains","method"}, "request":{"set_headers","set_params","body_replace":[{"find","replace"}]}, "response":{...}}]`；body_replace 为 `re.sub`，二进制 body 不改写，非法正则跳过。
- ⚠️ **HTTPS 明文改包前置（不自动补齐）**：设备已安装并信任 mitm CA（`push_ca_cert` + 手动安装），且 App 无 SSL pinning —— 有绑定需先 `frida_ssl_pinning_bypass`（依赖 frida，未装时该前置无法满足）。
- ⚠️ 仅用于**授权靶机**的改包验证。

#### `replay_request` / `replay_flow`（重放，B1）
- 路由：`/traffic/replay_request` · `/traffic/replay_flow`
`replay_request(method, url, headers=None, body=None, proxy=None, times=1, concurrency=1, timeout=10)` / `replay_flow(flow_entry, modifications=None, **kw)`
- `proxy=None` 默认走当前 mitm（`http://<auto_local_ip>:<mitm端口>`）；传 `""` 直连。
- `times>1` 用线程池并发重发（竞态/Race condition 测试）；返回 `data={"count","responses":[{status,headers,body(截断),elapsed_ms}],"diff"}`。
- `diff={"identical", "unique_bodies", "note"}`：多次响应 body 不一致时标注"可能非幂等/存在竞态"——**只提示，不自动判漏洞**。
- `replay_flow`：从 `get_traffic()` 的 entry **提取并重放**；`flow_entry` 需要**顶层 `url` 键直接可用**（结构如 `{"url":..., "method":..., "req_headers":..., "req_body":...}`），不是嵌套在 `requests`/其他子键里。传错形状会失败。 `modifications` 可覆盖 `{"set_headers","body","set_params"}`；`times/concurrency/proxy/timeout` 透传。
- ⚠️ 重放带状态操作的请求（下单/领券/支付）有副作用 —— 仅在授权靶机使用；TLS 校验按测试工具惯例关闭（verify=False，返回值如实标注）。

---

## 日志采集

代码：`modules/collection/logcat.py`

#### `get_logcat`
`get_logcat(incremental=True, clear=False, keywords=None, max_lines=2000, max_chars_per_line=400)`
- 可选收窄（省 token，默认 `max_lines=2000` 生效）：`keywords` 命中任一关键词的行才返回；
  超出 `max_lines` 截断并标 `truncated=true`（附 `total_lines`）；单行超 `max_chars_per_line` 截断。
  优先用 `watch_sensitive_logcat`（已按关键词过滤）。
- 路由：`/logcat/get`
- 常驻 `logcat -v time` 流 + 内存环形缓冲，增量返回新行（原样不解析级别）。
- v2 起支持可选 `clear=True`：返回前先清空设备与本地缓冲（清空失败如实 fail）；旧调用 `get_logcat(incremental=True)` 行为不变。

#### `clear_logcat`
`clear_logcat()`
- 路由：`/logcat/clear`
- `logcat -c` + 清本地缓冲。

---

## APK 静态原始解析

代码：`modules/detection/static.py`

#### `decompile_raw`
`decompile_raw(apk_path, output_dir='', deobf=False, scan_strings=True, timeout=None, engine='jadx')`
- 路由：`/static/decompile_raw`
- 反编译 APK/**XAPK/APKS** 后返回：
  - 完整 AndroidManifest.xml 原文
  - 全部权限列表
  - 全部组件列表（Activity/Service/Receiver/Provider + 原始属性 + intent-filter）
  - 所有硬编码字符串（strings.xml + 源码字符串字面量，机械收集不判断）
  - 反编译代码目录路径 + 统计
  - `engine`：`jadx`(默认) | `fernflower`/`vineflower` | `both`（fernflower 需 `A2_FERNFLOWER_PATH`，APK 还需 `A2_DEX2JAR_PATH`；底座不自动安装工具链，缺失即返回明确 error）
  - `.xapk/.apks` 容器会自动解包并对每个内部 APK 反编译。

#### `fingerprint_apk`
`fingerprint_apk(apk_path, scan_strings=True)`
- 路由：`/static/fingerprint_apk`
- APK 指纹识别（Phase 0 triage），**仅返回原始检测事实**：框架判定(flutter/rn/cordova/xamarin/native_kotlin)、HTTP 栈(retrofit/okhttp/ktor/apollo/volley)、DI 与序列化(hilt/dagger/koin/gson/...)、原生 so 库列表、知名 SDK(firebase/stripe/alipay/...)、混淆提示。**不做结论性判断**。

#### `extract_api_calls`
`extract_api_calls(sources_dir, categories=None)`
- 路由：`/static/extract_api_calls`
- 扫描反编译源码(.java/.kt/.smali)中的 API 调用点，按类别返回**原始命中**(文件/行号/片段)：`retrofit/okhttp/volley/ktor/apollo/koin/urls/auth`。不生成端点文档、不结构化报告。

#### `recover_kotlin_names`
`recover_kotlin_names(sources_dir, out_dir='')`
- 路由：`/static/recover_kotlin_names`
- 从 Kotlin 元数据(`@DebugMetadata`/`@Metadata` d2)恢复混淆类名→真名映射，返回原始映射(不保证100%，判定交给上层)；`out_dir` 非空则落盘 mapping.tsv/json。

---

## Manifest / 组件暴露分析

代码：`modules/detection/manifest.py`（智能层 · 纯静态）

> ⚠️ **组件名补全（重要，关系到攻击链是否漏报）**：下列 5 个函数返回的 `name`/`component` 是 **manifest 中的相对名**（如 `.ExportedActivity`），**不是全限定名**。现代 Gradle 工程 manifest **没有 `package` 属性**（包名挪到了 `build.gradle` 的 `namespace`），`orchestrator.py` 的包名正则取不到 → 相对名不会被补全 → 下游 `ai_triage` 按包名聚合 `attack_path` 时漏掉同包"入口+sink"高危链（`attack_paths` 偏少甚至为 0）。
> **调用方必须**：从 `sources_dir` 源码路径或 `build.gradle` 的 `namespace` 推导包名，把 `.X` 补成 `com.x.X` 再喂给 `ai_triage`（模板见 `sec-workflow` 第二部分 §2.3）。
> **底座优化中的 B1**（统一补全）落地前，这是调用方责任；落地后此提示可移除。

#### `get_manifest`
`get_manifest(pkg)`
- 路由：`/manifest/get_manifest`
- 取 manifest 文本：apk 文件走 jadx 反编译；已安装包走 `pm path`+`adb pull`+jadx。

#### `analyze_exported`
`analyze_exported(pkg=None, manifest_text=None)`
- 路由：`/manifest/analyze_exported`
- 解析 exported 组件清单；遵守 Android 12 规则（未显式声明且带 `<intent-filter>` 视为导出）。`data`：`components` / `count_exported` / `exported`（每项 `name` 为**相对名**，需补全）。
- 离线用法：传 `manifest_text=` 直接喂入真实 manifest 文本，无需设备/APK。

#### `list_deeplinks`
`list_deeplinks(pkg=None, manifest_text=None)`
- 路由：`/manifest/list_deeplinks`
- 解析 deeplink 为 `scheme://host/path` 列表（多 `<data>` 组合枚举，不漏报）。

#### `find_provider_traversal`
`find_provider_traversal(pkg=None, manifest_text=None)`
- 路由：`/manifest/provider_traversal`
- 标记导出且无权限/路径宽泛的 provider 为可遍历风险。返回 `risky_providers`（每项 `name` 为**相对名**，需补全）。

#### `find_provider_sqli`
`find_provider_sqli(pkg=None, manifest_text=None, sources_dir=None)`
- 路由：`/manifest/provider_sqli`
- 在 `sources_dir` 源码中扫描 ContentProvider 的 `query()`/`rawQuery()` 是否拼接外部 `selection`/`selectionArgs`（SQL 注入污点）。`data`：`risky_providers`（含 `evidence` 与 `locations`）。需传 `sources_dir`（或 `manifest_text` 触发反编译）。

#### `find_broadcast_risk`
`find_broadcast_risk(pkg=None, manifest_text=None)`
- 路由：`/manifest/broadcast_risk`
- 标记导出 Receiver 且无权限/可被任意应用发送的越权广播风险。返回 `risky_receivers`（每项 `name` 为**相对名**，需补全全限定名）。

---

## 不安全存储检测

代码：`modules/detection/storage.py`（智能层 · P1）

#### `detect_insecure_storage`
`detect_insecure_storage(pkg=None, files=None)`
- 路由：`/detect/insecure_storage`
- 扫描 `shared_prefs/*.xml`、`databases/*.db`、`app_webview/`、`Cache/`、`*.json` 等明文 token/密码/PII。
- `files` 可离线注入 `[{path, content}]`；否则按 `pkg` 走设备采集（`list_app_files`+`read_file`）。
- `data`：`findings` / `count` / `scanned`。

---

## WebView / JSBridge 检测

代码：`modules/detection/webview.py`（智能层 · P1）

#### `detect_webview_issues`
`detect_webview_issues(pkg=None, sources_dir=None, files=None)`
- 路由：`/detect/webview_issues`
- 扫描反编译源码(.java/.kt/.smali)中的 WebView 风险 API：`addJavascriptInterface` / `setAllowFileAccess` / `setJavaScriptEnabled` / `evaluateJavascript` / `loadUrl(file://)`。
- `sources_dir` 离线扫描目录；`files` 离线注入内容。`data`：`findings` / `count`。

#### `webview_deep_audit`
`webview_deep_audit(sources_dir: str, gen_poc: bool = True) -> dict`
- 路由：`/detect/webview_deep_audit`
- WebView 深度审计：在 `detect_webview_issues` 之上进一步追踪 `addJavascriptInterface` 暴露的 Java 桥接类/方法、桥接入口是否可被外部 Intent/deeplink 触达，并据 `gen_poc` 生成可验证的 POC 载荷（如 `javascript:` 调用桥接方法的 URL）。`data`：`findings` / `pocs`。

#### `enumerate_jni_symbols`
`enumerate_jni_symbols(apk_path: str) -> dict`
- 路由：`/detect/enumerate_jni_symbols`
- 解包 APK 内 `lib*/` 的 `.so`，枚举导出符号中与 JNI 注册相关的 `Java_<pkg>_<cls>_<method>` 符号，定位 native 层入口（配合 `detect_webview_issues` 判断 native 桥接面）。`data`：`symbols` / `count`。

---

## 明文传输 / 证书缺失检测

代码：`modules/detection/network.py`（智能层 · P1）

#### `detect_cleartext`
`detect_cleartext(pkg=None, traffic=None, sources_dir=None, manifest_text=None)`
- 路由：`/detect/cleartext`
- 抓包命中 `http://` + 静态 `usesCleartextTraffic=true` + `setHostnameVerifier` 始终返回 true。
- `traffic` 字段需与 `get_traffic()` 返回的真实结构对齐（端到端链路用）。

---

## 加密误用检测

代码：`modules/detection/crypto.py`（智能层 · P1）

#### `detect_crypto_misuse`
`detect_crypto_misuse(pkg=None, sources_dir=None)`
- 路由：`/detect/crypto_misuse`
- 扫描弱算法(DES/3DES/RC4/MD5/SHA1)、ECB 模式、硬编码密钥（含 Kotlin `byteArrayOf` 写法）、弱随机。

#### `frida_cipher_hook_script`
`frida_cipher_hook_script()`
- 路由：`/detect/crypto_hook_script`
- 返回 Frida JS 模板（hook `javax.crypto.Cipher`），由上层经 `m5.frida_exec_script` 下发。

---

## 权限与隐私合规检测

代码：`modules/detection/privacy.py`（智能层 · P1）

#### `detect_overprivilege`
`detect_overprivilege(pkg=None, manifest_text=None, traffic=None, logcat=None, sources_dir=None)`
- 路由：`/detect/overprivilege`
- 关联 manifest 危险权限与行为：敏感数据外发(PII) / 过度申请。

---

## 自动探索 / Fuzz / 绕过

代码：`modules/intelligence/explore.py`（智能层 · P2）

#### `fuzz_intent`
`fuzz_intent(component, extra_templates=None, actions=None)`
- 路由：`/explore/fuzz_intent`
- 变异 Intent extras，返回待发配置列表（纯函数）。

#### `fuzz_deeplink`
`fuzz_deeplink(deeplink, param_templates=None)`
- 路由：`/explore/fuzz_deeplink`
- 构造畸形 scheme（路径穿越/`#`/`//`），返回待发 URL 列表（纯函数）。

#### `deeplink_param_injection`
`deeplink_param_injection(deeplink, param_templates=None, send_fn=None)`
- 路由：`/explore/deeplink_param_injection`
- 对 deeplink 参数做**请求/响应差异**测试：用 `param_templates`（或内置模板，如 `token=admin'--`、`id=1 OR 1=1`、路径穿越、`redirect=http://evil.com`）生成候选 payload，借助 `send_fn(deeplink)->observation` 回调（由 Agent 提供，负责真实下发并回传 benign/payload 的差异，如是否跳转/是否回显/状态码）来判定是否存在注入/越权/开放重定向。**无 `send_fn`（未接设备/未下发）时只生成候选载荷，不判定为漏洞**（避免伪造结论）。

#### `ui_crawl`
`ui_crawl(pkg, max_steps=10)`
- 路由：`/explore/ui_crawl`
- 基于 `m2.get_ui_tree` 自动点击遍历（精确点击+去重+press_back，需设备）。

#### `frida_ssl_pinning_bypass_script` / `frida_root_bypass_script`
`frida_ssl_pinning_bypass_script()` / `frida_root_bypass_script()`
- 路由：`/bypass/ssl_pinning_script` · `/bypass/root_script`
- 返回绕过脚本模板（纯函数）。

#### `frida_ssl_pinning_bypass` / `frida_root_bypass`
`frida_ssl_pinning_bypass(pkg, spawn=True, wait_seconds=None)` / `frida_root_bypass(...)`
- 路由：`/bypass/ssl_pinning` · `/bypass/root`
- 经 `m5.frida_exec_script` 下发（需设备+frida-server）。

---

## AI 研判 / 降噪

代码：`modules/intelligence/ai_triage.py`（智能层 · v4 顶层）

#### `ai_triage`
`ai_triage(findings, sources_dir=None, llm_call=None, options=None)`
- 路由：`/ai/triage`
- 对 findings 做**真实可达性研判**：离线确定性污点扫描 `_taint_scan`（入口源 `getIntent`/`Uri.parse`/… → 危险 sink `WebView.loadUrl`/`addJavascriptInterface`/`Runtime.exec`/…）得出 `reachable`，不再写死 True；注入 `llm_call(prompt)->str` 时把相关源码片段喂给 LLM 做真正推理（无 LLM 走离线兜底）。
- 输出 triaged findings（三级置信度 `high/medium/low/info` + `reachable` + `exploit_note` + `dedup_key`）+ **同包"入口+sink"组合的 `attack_path`**（导出+deeplink 等无害组合不再误判高危）。

#### `ai_summarize`
`ai_summarize(report, options=None)`
- 路由：`/ai/summarize`
- 按置信度去噪（忽略 info 噪声）、优先 high+含 poc 链的一句话摘要 + 下一步建议。

> 编排层 `plan_target` / `audit_apk_dynamic` 末步自动调用 `ai_triage` 回写 findings。

---

## 主动验证闭环

代码：`modules/intelligence/verify.py`（智能层 · v4 顶层）

#### `verify_entry`
`verify_entry(entry, options=None)`
- 路由：`/verify/entry`
- 对单条入口型发现做 detect→fuzz→observe→confirm：用 `m15.fuzz_intent/fuzz_deeplink` 生成载荷 → 经 `m3.send_intent` 真实下发 → 采集 `m7` logcat / `m6` 流量观测敏感外发/崩溃 → 返回 `confirmed`。**无设备时跳过并返回 skipped，不伪造结果**。

#### `verify_findings`
`verify_findings(findings, options=None)`
- 路由：`/verify/findings`
- 批量对 confidence≥medium 的入口做主动确认并回写 `confirmed`（true positive 升级 high，无响应降级 low）。

> 编排层 `audit_apk_dynamic` 在 `ai_triage` 之后调用 `verify_findings`（设备缺失自动跳过）。

---

## 实测能力

以下均为新增能力，对应 11 条新路由（/test/*、/detection/*、/manifest/baseline、/fs/dump_sqlite、/collection/repack、/explore/*、/logcat/watch_sensitive）。

#### `provider_query` / `provider_injection_test`
`provider_query(uri, projection=None, where=None, sort_order=None)` / `provider_injection_test(uri)`
- 路由：`/test/provider_query` · `/test/provider_injection`
- 机械执行设备端 `content query --uri ...`，解析 `Row:` 行。
- 注入三步探测：基线行数 → 恒真(`'1=1'`) vs 恒假(`'1=2'`)行数对比（selection 被真实拼接执行）→ 畸形 selection 报错回显 + UNION 列数枚举(1..8)。`suspected=True` 附机械证据。
- ⚠️ **`uri` 的 authority 必须从 manifest 的 `android:authorities` 取真实值**（如 `com.x.testvuln.vuln`），**不要猜测/套用包名**（如 `.provider` 会 "Could not find provider" 导致漏测）。先用 `analyze_exported`/`get_manifest` 拿到准确 authority 再调。
- ⚠️ **`where` 含空格会被 `adb shell` 错误分词**（如 `'1'='1'` 的空格被拆成多个参数 → 返回 `Segmentation fault`/`usage:`）。务必用**整体引号**转义整段 selection（如 `where="username='x' OR '1'='1'"`），或绕过 `provider_query` 直连 `adb shell content query --uri <u> --where "<整段>"`。
- ⚠️ Android 15 的 content CLI 空结果打印 "No result found" 且退出时常段错误——已按空结果规范化，不算失败。

#### `detect_hardcoded_secrets`
`detect_hardcoded_secrets(sources_dir)`
- 路由：`/detection/secrets`
- 硬编码敏感信息扫描：云 key(AKIA/LTAI)、Google API、微信 appid、JWT、私钥块、jdbc 连接串、generic 赋值形 key、内网地址。返回 file/line/原值（不脱敏）；命中≠漏洞，判定交上层。

#### `manifest_baseline`
`manifest_baseline(manifest_text=None, pkg=None, sources_dir=None, pkg_name=None)`
- 路由：`/manifest/baseline`
- 基线核对：allowBackup / debuggable / networkSecurityConfig / usesCleartextTraffic，逐项附 severity 与修复建议。

#### `repack_apk`
`repack_apk(apk_path, patches=None, out_dir=None, sign=True)`
- 路由：`/collection/repack`
- apktool d → 机械补丁（`[{path,find,replace}]` 相对工作目录文本替换）→ apktool b → 签名（优先 apksigner v1+v2；缺失回退 jarsigner 并自动生成调试 keystore，v1-only 在 Android 11+ 可能拒装，note 如实标注）。
- ⚠️ 仅授权靶机；patch 后的 APK 与原签名不同，安装前需先卸载原包。

#### `dump_sqlite`
`dump_sqlite(device_path, max_rows=20)`
- 路由：`/fs/dump_sqlite`
- 复用 read_file（run-as 兜底）取回后本地 sqlite3 解析：表/列/行样本；加密或非 SQLite 文件如实 fail。

#### `fuzz_crash_monitor`
`fuzz_crash_monitor(pkg, component=None, deeplink=None, settle_seconds=3.0)`
- 路由：`/explore/fuzz_crash_monitor`
- 载荷下发 → 监控 logcat `FATAL EXCEPTION` 块并按目标包过滤关联。无崩溃不代表无漏洞。

#### `broadcast_leak_test`
`broadcast_leak_test(action, extras=None, target_component=None)`
- 路由：`/explore/broadcast_leak`
- 发送带标记 token 的广播（extras 值 + leakmark），从 logcat 观测标记是否被处理。
- ⚠️ Android 12+ 隐式广播不投递 manifest receiver（实测）——建议提供 target_component 显式投递。

#### `watch_sensitive_logcat`
`watch_sensitive_logcat(duration=10.0, keywords=None, poll=1.0)`
- 路由：`/logcat/watch_sensitive`
- logcat 增量轮询 + 敏感关键词标注（password/token/secret/imei/...，可自定义），返回带时间上下文的命中行。

#### `detect_packer` / `collect_endpoints`
`detect_packer(apk_path)`（路由 `/detection/packer`）· `collect_endpoints(sources_dir)`（路由 `/static/collect_endpoints`）
- 加固识别：梆梆/爱加密/360/乐固/百度/阿里静态特征（未检出≠未加固）。
- 端点清单：URL + Retrofit 注解路径去重汇总，供服务端测试阶段。

#### `frida_secrets_dump_script`
`frida_secrets_dump_script()`
- 运行时敏感数据捕获 Frida JS 模板（hook SharedPreferences/JSONObject/Uri.getQueryParameter），
  经 `frida_exec_script` 下发执行——依赖 frida 环境（未部署时诚实失败）。

## 支撑层：CVE 关联

代码：`modules/cve_match.py`

> **报告生成层（reporter.py）已从底座移除**：`generate_report`/`render_attack_graph` 及 `/report/generate` 路由不再存在。报告由上层 Agent 依据 findings / attack_path / `ai_summarize` 交 `sec-report`（Android 专项）产出（移动端编排与分阶段驱动见 `sec-workflow` 第二部分，报告交接契约见 §2.6）。编排层 `auto_audit` 返回的 `data.findings` 已完成去重（`(type, 归一化 component)`）与 `next_steps` 提炼，可直接作为报告素材。

#### 其他配置/探索路由
- `/config/authorized_target` / `/config/load_target`（已授权目标持久化）

#### `match_cve`
`match_cve(fingerprint=None, frameworks=None, online=False)`
- 路由：`/cve/match`
- 关联内置示例知识库（log4j/spring 等真实 CVE + 示例条目）；`online=True` 走 OSV，按框架自动选 ecosystem 并归一化包名（react_native→`react-native`、okhttp→`com.squareup.okhttp3:okhttp`、python 系→PyPI）。
- ⚠️ **`frameworks` 形状必须是 `list[dict]`**（每项 `{"name": <框架名>, "version": <版本>}`），例如 `[{"name":"okhttp","version":"3.10.0"}]`；传字符串列表（如 `["okhttp:3.10.0"]`）会 `AttributeError`。离线（`online=False`）用内置知识库，命中如 okhttp<4.9.2 的 CVE-2021-0341。

---

## 编排层（智能层核心）

代码：`modules/orchestrator.py`

#### `plan_target`
`plan_target(apk_path, options=None, manifest_text=None, sources_dir=None)`
- 路由：`/audit/plan_target`
- 静态规划闭环：`fingerprint_apk` + manifest 攻击面 + deeplink + API 扫描 + WebView 检测 +（注入 `options.storage_files`）不安全存储检测。
- 输出 `findings`（含 `type/severity/component/evidence/suggest_fix`）与 `stages_done`/`summary`。
- 离线/缓存场景可注入 `manifest_text` 与 `sources_dir` 跳过反编译。

#### `audit_apk`
`audit_apk(apk_path, options=None)`
- 路由：`/audit/audit_apk`
- 端到端编排：默认跑静态阶段；`options.stages` 含 `traffic`/`frida`/`storage` 且对应 `enable_*`/`pkg` 为真时，给出动态阶段占位/执行（不伪造结果）。

#### `audit_apk_dynamic`
`audit_apk_dynamic(pkg, options=None)`
- 路由：`/audit/audit_apk_dynamic`
- 端到端**动态** glue（需设备+frida-server+mitmproxy）：启动 app → `set_device_proxy`(本机 IP) → `proxy_start` → `ui_crawl` 触发流量 → `get_traffic` → `detect_cleartext`+`detect_overprivilege(traffic=)` → `ai_triage` → `verify_findings`；各步失败明确 info/fail。

#### `auto_audit`
`auto_audit(apk_path=None, manifest_text=None, sources_dir=None, storage_samples=None, traffic_samples=None, device=None, max_rounds=3)`
- 路由：`/audit/auto`
- 自动化闭环：在 `audit_apk`/`plan_target` 基础上，按 `max_rounds` 迭代——静态规划 → 检测 → `ai_triage` 研判 → 对 high/medium 入口经 `verify_findings`/`verify_entry` 主动验证 → 回写 `confirmed` → 提炼 `next_steps`。`storage_samples`/`traffic_samples` 可注入离线采集样本（无设备时退守静态+离线样本，不伪造动态结果）。
- 返回的 `data.findings` 已完成去重（`(type, 归一化 component)`）与 `next_steps` 提炼，可直接作为 `sec-report`（Android 专项）报告素材。

#### `batch_audit`
`batch_audit(apk_dir, options=None)`
- 路由：`/audit/batch_audit`
- 批量审计目录内多个 APK（每个经 `auto_audit` 同类流程），`options` 可设 CI 阈值（如 high 数上限触发失败）。返回聚合 `data`：`per_app` 结果 + 汇总 `summary`（total/high/medium/critical 计数）。

> 编排层**不自己采集**，只调度底座/智能层公开函数；所有返回标准三字段，异常由 `wrap_call` 包裹。


## 模拟器管理 / 设备自愈

#### `mumu_status` / `mumu_launch`
`mumu_status(vmindex=0)` / `mumu_launch(vmindex=0)`
- MuMuManager 封装：实例状态（is_android_started / 引擎版本）与启动（MuMu 6.0 新 CLI，自动回退 MuMu 12 旧 CLI）。
- manager 定位：优先 adb.exe 同级目录（MuMu 6.0 = nx_main/，MuMu 12 = shell/）。

#### `reconnect_adb`
`reconnect_adb()` — adb 连接级自愈：disconnect 全部旧连接 + 重新 connect 常见模拟器端口，返回恢复在线的 serial 列表。

---

## 多设备 serial 定向（2026-10 补充，全设备层通用）

- **约定**：所有**设备层 / 采集层 / 检测层**公开函数均接受可选关键字 `serial=None`。
  - `serial="127.0.0.1:16384"` → 本次调用**定向**到该设备（不写全局、不影响其他调用）。
  - `serial=None`（默认）→ 走 `A2_SERIAL` → 单设备自动锁定，行为与旧版完全一致。
- 覆盖范围（节选，均同签名规律）：`get_device_status` / `install_apk` / `reset_app` / `start_app` / `stop_app` / `get_ui_tree` / `take_screenshot` / `click` / `input_text` / `swipe` / `send_intent` / `list_app_files` / `read_file` / `frida_exec_script` / `frida_get_logs` / `get_logcat` / `clear_logcat` / `proxy_start` / `set_device_proxy` / `get_traffic` / `detect_insecure_storage` / `ui_crawl` / `fuzz_intent` / `fuzz_deeplink` / `verify_entry` / `verify_findings` 等。
- `take_screenshot(serial=...)` 落盘文件名自动带 serial，**跨设备不互相覆盖**。
- 编排层透传：`audit_apk(apk, {"serial": ...})` / `audit_apk_dynamic(pkg, {"serial": ...})` / `auto_audit(..., device=<serial>)`。
- 抓包端口：mitmproxy 按 serial 自动分配（`modules.collection.traffic.mitm_port_for(serial)`），多设备可同时抓包不撞端口。
- **约束**：同一设备同刻只能一个前台 App + 一个代理 + 一个 frida session；“同时测两 App”必须落在不同设备。

#### `batch_audit` 多设备并发（options 扩展）
- `options.devices: list[str]` — 按 apk 顺序轮转分配 serial。
- `options.serial_map: dict[str,str]` — `{apk文件名或路径: serial}` 显式映射，**优先于 devices**。
- 解析优先级：`serial_map` > `devices` 轮转 > `options.serial`/`A2_SERIAL`。
- 每条 result 含 `serial` 字段（便于核对设备归属）。
- **并发解锁**：静态恒 `workers>1`；动态仅当“每个 apk 都拿到互不相同的显式 serial”才放开并发，否则强制 `workers=1`（避免同设备抢代理/抢 logcat/抢 mitm 端口）。

## MASVS 对齐层（2026-10 补充）

> 均为纯静态/离线可跑；`build_coverage_matrix`/`scan_directory` **需 PyYAML**（读 `data/masvs_controls.yaml`，缺失返回 `coverage_error`，不抛异常）。

#### MASVS 补充静态检查 `modules/detection/masvs_checks.py`
- `detect_ui_privacy(sources_dir=None, files=None)` — 路由 `/detect/ui_privacy`；FLAG_SECURE 缺失 / 剪贴板 / 键盘缓存 inputType。
- `detect_log_leaks(sources_dir=None, files=None)` — 路由 `/detect/log_leaks`；Log.v/d/i/w/e、System.out、logger 邻近 password/token。
- `detect_code_injection(sources_dir=None, files=None)` — 路由 `/detect/code_injection`；Runtime.exec / JS 动态执行 / Fragment 注入 / 隐式 Intent（RCE 面）。
- `detect_network_security(sources_dir=None, files=None)` — 路由 `/detect/network_security`；getInsecure / HostnameVerifier 放行 / SSL 错误 proceed / ProviderInstaller。

#### MASVS 覆盖与对齐 `modules/intelligence/`
- `build_coverage_matrix(findings=None, controls_path=None, pkg=None)` — 路由 `/intelligence/coverage`；findings→MASVS 控制覆盖矩阵 + 覆盖率汇总（确认 V1–V8 是否扫全，纯对齐不判漏洞）。
- `scan_directory(apk_dir, options=None)` — 路由 `/intelligence/batch_triage`；目录内每 APK 指纹+manifest 事实，按 `risk_score` 降序（挑高价值目标先打）。`batch_audit(options.triage=True)` 会前置调用它。
- `run_custom_rules(rules_file=None, rules=None, sources_dir=None, recursive=True)` — 路由 `/intelligence/custom_rules`；自定义 JSON 规则（正则）扫反编译源码，输出统一 findings。规则项：`{id, pattern, severity, masvs_control?, cwe?, file_glob?, suggest_fix?}`。

## 反分析姿态检测（2026-10 补充）

> 纯静态可跑（`detect_anti_analysis`），用于识别被测 App 的对抗手段，判断动态测试结果是否可信。**底座只检测+提示，不自动绕过**。已在 `plan_target`/`audit_apk` 早期静态阶段自动执行，结果进 `warnings`/`next_steps`。路由组：`/detect/anti_analysis`、`/detect/anti_analysis_device`。

#### `detect_anti_analysis`（六大类静态检测）
`detect_anti_analysis(sources_dir=None, files=None, manifest_text=None)` — 路由 `/detect/anti_analysis`
- 基于反编译源码/manifest 机械命中六大类反分析点，`severity` 按"对动态测试的阻断程度"分级：

  | 类别 (`type`) | severity | MASVS 控制 | 命中含义 |
  |---|---|---|---|
  | `emulator_detection` | high | RESILIENCE-1 | 模拟器/虚拟环境检测，可能走降级·假数据·拒绝路径 |
  | `root_detection` | medium | RESILIENCE-1 | Root 检测，root/非 root 行为差异 |
  | `anti_debug` | high | RESILIENCE-2 | 反调试（ptrace/TracerPid/isDebuggerConnected），阻断 attach |
  | `anti_frida` | **critical** | RESILIENCE-2 | 反 Frida/Xposed/注入，**动态结果可能失真或被闪退** |
  | `integrity_check` | medium | RESILIENCE-3 | 重打包/改签/patch 启动校验，改包路径结果不可信 |
  | `timing_bomb` | low | RESILIENCE-1 | 长延时后主动退出，fuzz/遍历需放宽超时 |

- 返回 `data`：`by_category`（`{类别: 命中数}`）+ `findings`（每条含 `type`/`severity`/`component`(类:行)/`evidence`(命中原文+位置)/`cwe`/`masvs_control`/`confidence`/`exploit_note`/`suggest_fix`）。
- 降噪：单类聚合为单条 finding；低置信单点信号自动降级 severity；高噪声裸特征（如单独读 `Build.FINGERPRINT`）不误命中。干净样本返回 0 findings。
- ⚠️ 命中 `anti_frida`(critical) 时，**Frida/抓包/UI 遍历/fuzz 结论默认不可信**——先绕过（`frida_root_bypass` 等剧本，底座不自动执行）或改走非动态路径，详见 SKILL「痛点规避·F」。

#### `collect_anti_signals`（设备侧只读交叉验证）
`collect_anti_signals(pkg, serial=None)` — 路由 `/detect/anti_analysis_device`
- 需设备。只读采集 `TracerPid`、`/proc/self/maps` 是否含 frida 残留、端口 27042 状态，用于判断绕过是否生效。
- **纯采集，不注入、不改行为、不自动绕过**；无设备/未运行/缺 `pkg` 时返回明确 `error`（不伪造 success）。
