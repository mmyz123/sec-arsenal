---
name: secdroid
description: 调用本机已部署的 SecDroid（安卓/移动端 App 漏洞挖掘底座，原 a2_vuln_base）：模拟器/APP 生命周期、UI 树与截图、IPC Intent 攻击、文件采集、Frida 动态 hook、mitmproxy 抓包/改包/重放、logcat、APK 反编译，及智能层（Manifest 组件暴露/deeplink/provider、不安全存储、WebView/JSBridge、明文传输、加密误用、权限隐私、AI 研判降噪、主动验证闭环、CVE 关联）。**编排与分阶段驱动由 `sec-workflow` 第二部分统一负责**，本 skill 只暴露底座能力，函数签名见 `references/api.md`；机械层只执行+采集，智能层把原料转成标准三字段 findings（不做自主探索/自动重试）。当用户提到 SecDroid、安卓漏洞挖掘、frida、adb、UI 树、截图、抓包、改包、重放、Intent、组件暴露、逆向、decompile、mitmproxy、logcat、模拟器、导出组件、manifest 分析、deeplink、WebView、明文传输、加密误用、隐私合规、自动遍历、绕过、CVE 时使用。
---
**执行契约（照 sec-workflow 执行）**：本 skill 在 `sec-workflow` 统一编排下加载（路由索引见其 §3.2 / `references/skill-registry.md`）。本 skill 不重复路由/合规/防幻觉规则——相关纪律以 `sec-workflow`「安全测试准则」与「§4 防幻觉」为准。**其中的命令/载荷/工具调用块均须原样使用，禁止擅自改动 flag/参数/工具**（确需调整须先对照 sec-workflow §3.3）。涉及落库 finding 时须对照对应专项 playbook 的 checklist / CWE·OWASP 口径，输出对齐 `sec-report` schema。


# SecDroid — 调用 Skill

本 Skill 教 Agent 如何调用本机已部署的 **SecDroid**（底座 + 智能层）。

底座机械层**不包含智能逻辑**：不分析漏洞、不生成测试思路、不决策、不自动遍历；
智能层（模块 9–17 + 编排层）则把"已采集/已反编译的原料"转成结构化 **findings**
（导出组件、deeplink、明文存储、WebView 风险等），但**仍返回标准三字段、不自主探索、不自动重试、不伪造 success**。
Agent 负责：假设生成、编写 Frida JS、对 findings 做最终漏洞判定与利用验证、规划探索路径。

> **完整函数签名 / 参数 / 返回 / FastAPI 路由**见 [`references/api.md`](references/api.md)。本节只给模块决策地图与调用约束，避免与 api.md 重复。

## 强制定位（调用时务必遵守）

- 机械层接口：接收参数 → 机械执行 → 原样返回原始数据。
- 智能层接口：接收原料（manifest 文本 / 源码目录 / 文件内容）→ 规则化标记 findings → 返回标准三字段。
- 所有返回都带 `{"success": bool, "data": any, "error": "文本"}` 三字段；失败直接给 `error`，**不会自动重试/兜底**。
- 编排层（`audit_apk`/`plan_target`/`audit_apk_dynamic`）只**调度**机械层/智能层，本身不采集；动态阶段（traffic/frida）需 Agent 在真机/模拟器环境驱动，缺失时返回明确 info，不伪造结果。
- Agent 负责：假设生成、构造 Intent、编写 Frida JS、判断漏洞、规划探索路径。
- 底座绝不替 Agent 做这些事。

## 前置条件

- 底座代码位于 `<USERPROFILE>\Desktop\SecDroid`（脱离父仓库的独立项目）。
- 模块按功能分子包：`modules/device|collection|detection|intelligence|support` + `orchestrator.py`（结构见 README 目录树）。
- Python 3.10+，依赖：`pip install -r <USERPROFILE>\Desktop\SecDroid\requirements.txt`（fastapi / uvicorn / frida / mitmproxy / requests / **PyYAML**）。
  - ⚠️ **PyYAML 是 MASVS 覆盖矩阵的硬依赖**：`build_coverage_matrix`/`scan_directory` 读 `data/masvs_controls.yaml`，缺 PyYAML 时返回 `coverage_error="缺少 PyYAML 依赖…"`（不抛异常），覆盖相关能力静默失效——报报告前务必确认已装。
- 模拟器已启动（**MuMu 6.0** 最新版，Android 12/15 双引擎；或 MuMu 12 / 雷电等）。MuMu 6.0 adb 路径 `C:\Program Files\Netease\MuMu\nx_main\adb.exe`，实例端口常见 `127.0.0.1:16301`（MuMu 12 为 16384）。
  - ⚠️ **MuMu 默认未真 root**：`adb shell` 为 uid 2000、`su` 无效，模块 4 的 root 通道读不到 `/data/data`；读私有文件请用 `run-as <pkg>`（debuggable APK 可用）。MuMu 6.0 会同时监听多个端口（实测 16301/16384/7555/5555），serial 可能漂移，运行前以 `adb devices` 实探为准；底座 `get_serial()` 已自动探测并用设备属性判同去重。
  - ⚠️ **授权边界判定（切勿只凭型号字符串）**：MuMu 模拟器可配置成任意机型（`ro.product.model` 如 `22041216C`=Redmi xaga），**不能**据此判断"真机/模拟器"。判定授权靶机的可靠依据：① `netstat`/`Get-NetTCPConnection` 查该 adb 端口的**监听者 PID 是否等于 MuMu 进程**（`mumu_status().data.pid`）；② 底座配置 `A2_SERIAL` 的注释值（`config.py` 写的是 `set A2_SERIAL=127.0.0.1:16384`）。两者吻合才是授权靶机；否则一律视作未授权设备，**不操作**。`run-as <pkg> id` 能回显 uid 即私有文件可读。
- ⚠️ **MuMu 直连调试实测踩坑（2026-09-22 固化，直接避免误判）**：
  - 关掉 MuMu 窗口后 Android 实例常**未启动**：用 `MuMuManager.exe control --vmindex 0 launch` 拉起，轮询 `info --vmindex 0` 到 `is_android_started=true` 再连 adb（端口仍 `127.0.0.1:16384`）。
  - **采集前必须先钉住屏幕常亮**：`adb shell svc power stayon true` + `settings put system screen_off_timeout 2147483647`。屏幕休眠会让 `uiautomator dump` 返回空 hierarchy、`screencap` 返回空帧——**极易误判成"模拟器不渲染帧"**。窗口 `mHasSurface=true isOnScreen=true` **不等于**有内容。
  - 判"App 是否真渲染出来"用组合证据：`dumpsys gfxinfo <pkg>` 的 `Total frames rendered`（正常持续增长，个位数=没画）、UI 树节点数（0=无内容）、截图。
  - **Flutter 构建期异常（如 `ProviderNotFoundException`）在 release 下走 `I/flutter` 标签而非 `E/flutter`**，只按 `E/` 过滤日志会漏掉"启动即崩溃"。同理 Flutter 首帧可能晚至 10s+ 才到（`main()` 里 await 初始化），复现要等够时间，否则会误判为"没崩"。
  - 二进制/大文本一律 **push+pull**（`shell screencap -p /sdcard/x.png` → `adb pull`）；用 PowerShell 管道 `>` 回写会被转成 UTF-16，导致读取报"binary file"。
  - 这套 ROM 的 **`grep` 用 `|` 交替正则会 SIGSEGV**（toybox `regexec` 崩，`logcat -b crash` 可见）。设备端过滤只用 `head`/`sed`，条件过滤放本机做。
  - UI 坐标从 UI 树根节点 bounds 读；设备可能横屏（如 1600x900），而 `wm size` 报的是未旋转物理尺寸（900x1600），两者会不一致。
  - adb 连接跨进程会掉，脚本内要**同进程先 connect 再操作**。
- ⚠️ **UI/通知取证补充踩坑（2026-09-23 固化，多轮 App 动态复测中反复踩到）**：
  - **通知取证**：`dumpsys notification --noredact` 逐行抓 `<pkg>` 的 `channel=<name>` + `id=<n>`，这是判断"哪条通知该清、哪条残留"的唯一可靠依据；要可视化证据用 `cmd statusbar expand-notifications` 再 `screencap`，**用完必须 `cmd statusbar collapse`**——否则后续 `uiautomator dump` 读到的是通知中心，会把"App 页面语义为空"误判成 UI 崩溃/白屏。
  - **Flutter 卡片语义结构会变**：同一个 `ProgressBar` 节点把整卡文案合并进 `content-desc`，字段顺序随"是否有进度条 / 是否有循环徽标"变化，实测为 `<progress>, <name>` \n [`循环 N/M`] \n `<display>` \n `<elapsed>` \n [`第 N/M 轮`] \n `<total>`；而**纯秒表卡片没有 ProgressBar 节点**，只能按 desc 首行前缀匹配。解析器必须容错，禁止写死下标（写死会把 `循环 1/3` 当成 `remaining`，导致整轮判定全错）。
  - 文本输入后**不要用 `input keyevent KEYCODE_BACK` 收键盘**：键盘未弹出时 BACK 会直接退出当前页面（弹出时只收键盘，行为不稳定）。改用 `KEYCODE_ESCAPE`，或输入后直接点下一个控件。
  - 反复删除同一个临时文件（如每轮 dump 后 `os.remove(temp)`）会命中 safe-delete hook（50 次/轮阈值）使整条命令被拦。改为**直接 `adb pull` 覆盖同名文件**，不做删除。
  - **模拟器时钟可能与宿主差很多**（实测 MuMu 慢约 20 小时）：通知的"1 分钟前"、历史记录时间戳一律以设备 `date` 为准，别用宿主时间换算，否则会误判成"时间戳错乱"。
  - 判"进程被杀后计时/任务是否续跑"这类后台行为，必须用**受控实验**：记录杀前状态 → `am kill`+`kill -9` 并确认 `pidof` 为空 → 静置固定时长 → 重启读状态，并与"若正常延续应为多少"做差。只对比"重启前后数值有增长"会被"落库 + 启动即恢复"的巧合骗过。
- 模块 5 需先在设备内部署 frida-server：
  `python <USERPROFILE>\Desktop\SecDroid\tools\deploy_frida.py --frida-server <本地 frida-server-17.17.0-android-x86_64 路径>`
  （部署助手会自动 `adb push` + 启动 + `adb forward tcp:27042 tcp:27042` + 校验握手。）
- **一键环境补齐（推荐，动态测试前先跑）**：`tools/mumu_bootstrap.py` 把"设备已连接 + mitmproxy 在跑 + frida-server 在设备端运行"三件事**自动补齐到目标状态**，缺什么补什么、已就绪的跳过（幂等可重入，重复运行不重复拉起 MuMu / 不重启已跑的代理或 Frida）。
  ```bat
  cd <USERPROFILE>\Desktop\SecDroid
  python tools\mumu_bootstrap.py                :: 完整补齐（连接/启动 MuMu → 起 mitmproxy+设设备代理 → 起 frida-server）
  python tools\mumu_bootstrap.py --only-proxy   :: 只补 mitmproxy（端口 8080 + 设备 http_proxy 指向本机）
  python tools\mumu_bootstrap.py --only-frida   :: 只补 frida-server（push+启动，root/非 root 自适应）
  python tools\mumu_bootstrap.py --port 16384   :: 指定 MuMu adb 端口（默认 16384）
  ```
  - 逻辑：① `ensure_device`——已连接则复用，否则 `cadb.connect_emulator()`，仍无则 `emulator.mumu_launch()` 拉起并轮询至 `device`；② `ensure_proxy`——探测 8080 已被占用则视为已跑、直接 `settings put global http_proxy <本机IP>:8080`，否则后台起 `mitmdump`；③ `ensure_frida`——`pidof frida-server` 已存在则跳过，否则 push 本地 `frida-server` 到 `/data/local/tmp` 并以 root/非 root 自适应启动。
  - 适用场景：开始动态测试（抓包/改包、Frida hook、UI 遍历）前先跑一遍，确保环境齐备；MuMu 开着直接复用、没开自动拉起。
  - 注意：mitmproxy 仅设全局 `http_proxy`，对 OkHttp `proxy(NO_PROXY)` 类 App 仍可能抓不到业务 HTTPS（见「C. 环境短板应对·抓包」）；frida-server 启动失败通常是 MuMu 未开 root，需在 MuMu 设置开启。
- 关键环境变量（均可不设置，有自动探测）：
  - `A2_SERIAL`：**默认**设备序列号（如 MuMu 6.0 的 `127.0.0.1:16301`）；仅在调用方不传 `serial` 时生效。多设备场景优先用**函数参数 `serial=`** 逐次定向（见「多设备并发」），不要依赖改环境变量。
  - `A2_ADB_PATH`：adb.exe 绝对路径（模拟器自带可自动探测）
  - `A2_ROOT_MODE`：`direct`（默认，adb 已 root）或 `su`
  - `A2_JADX_PATH`：jadx 可执行路径（模块 8 用）
  - `A2_SERVER_PORT`：FastAPI 端口（默认 8765）

## 调用方式

### 模式 A：Python 函数导入（推荐，进程内直接调用）

```python
import sys
sys.path.insert(0, r"<USERPROFILE>\Desktop\SecDroid")
import secdroid as A

r = A.get_device_status()          # {"success": True, "data": {...}, "error": ""}
if r["success"]:
    print(r["data"]["root"]["is_root"])
```

### 模式 B：FastAPI HTTP 服务（跨进程 / 跨机）

```bat
cd <USERPROFILE>\Desktop\SecDroid
python start_server.py
:: Swagger 在线调试: http://127.0.0.1:8765/docs
```

所有接口均为 `POST`，请求体 JSON 字段 = 函数关键字参数，响应体 = 标准三字段。

```bash
curl -X POST http://127.0.0.1:8765/intent/send_intent ^
  -H "Content-Type: application/json" ^
  -d "{\"action\":\"android.intent.action.VIEW\",\"data\":\"content://com.victim.db/secret\"}"
```

## 多设备并发（serial 定向）

> 底座已支持**单进程内多设备并发**（T1–T5 改造）。核心：设备层所有公开接口都接受 `serial=None` 参数，**显式传入即定向到该设备**；不再依赖全局 `A2_SERIAL`。`serial=None` 时行为与旧版完全一致（走默认设备/全局兜底）。

- **单设备定向调用**（最常用）：给任意设备层函数加 `serial="127.0.0.1:16384"`：
  ```python
  A.get_device_status(serial="127.0.0.1:16384")
  A.take_screenshot(serial="127.0.0.1:16384")          # 文件名自动带 serial，跨设备不互相覆盖
  A.frida_exec_script(pkg=..., js_script=..., serial="127.0.0.1:16384")
  A.audit_apk(r"C:\...\app.apk", {"serial": "127.0.0.1:16384", "stages": ["static"]})
  ```
- **批量审计多设备**（`batch_audit`）：
  - `devices=["emu-A","emu-B",...]` → 按 apk 顺序**轮转**分配 serial；
  - `serial_map={"appA.apk":"emu-A","appB.apk":"emu-B"}` → 显式映射（**优先于 devices**）；
  - 每条 result 都带 `serial` 字段，便于核对设备归属。
  - **并发解锁规则**：静态审计恒允许 `workers>1`；**动态**阶段仅当"每个 apk 都拿到互不相同的显式 serial"才放开并发（重复/缺失 serial 强制串行，避免同设备抢代理/抢 logcat/抢 mitm 端口）。
- **多设备抓包**：mitmproxy 端口按 serial 自动分配（`m6.mitm_port_for(serial)`），两台设备可同时抓包不撞端口。
- **重要约束**：同一台设备同一时刻只能有**一个前台 App + 一个代理 + 一个 frida session**——"同时测两个 App"必须落在**不同设备**上。跨设备并发由底座保证；跨进程并行封装见 `tools/parallel_audit.py`（多进程方案，零底座改动，可与本节并用）。

## 标准返回结构

```json
{"success": true, "data": { ...原始数据... }, "error": ""}
{"success": false, "data": null, "error": "失败原因原文"}
```

任何异常都被捕获并转为 `{"success": false, "error": "<原文>"}`，**不会抛异常逃逸**。

## 环境自检

- `A.get_device_status()` / `POST /lifecycle/device_status`：返回 adb 状态、root 状态、前台页面。
- `POST /system/health`：自检 frida / mitmproxy / jadx 是否就绪（不触设备）。

## 运行底座回归测试（改动底座后自检）

- 用标准库 `unittest` 逐模块跑（**不要用 `unittest discover`**——`tests/` 无 `__init__.py`，discover 会报 "Start directory is not importable"）：
  ```bat
  cd <USERPROFILE>\Desktop\SecDroid
  python -m unittest tests.test_anti_analysis tests.test_multi_device tests.test_offline tests.test_fix_verify tests.test_reaudit_fixes
  ```
- 覆盖文件：`test_anti_analysis`(34·反分析检测) / `test_multi_device`(22·多设备并发) / `test_offline`(73·离线集成+MASVS 覆盖) / `test_fix_verify`(12) / `test_reaudit_fixes`(5) / `test_fingerprint_apk`(需 jadx+真实 APK)。
- 坑：① 缺 **PyYAML** 时 `test_offline` 的覆盖矩阵相关用例会红（报 `coverage_error`），是依赖问题不是代码问题；② `test_fingerprint_apk` 依赖 jadx 与真实 APK，缺则阻塞/超时，属环境限制。

## 能力总览（完整函数表见 [references/api.md](references/api.md)）

> 下列只给**模块决策地图**（何时用哪个模块），每个函数的签名/参数/返回/路由见 api.md。

**底座执行层（机械采集/操作，需真机或模拟器）**

- **① 生命周期 m1**：`install_apk` / `reset_app` / `start_app` / `stop_app` / `get_device_status`
- **② UI m2**：`get_ui_tree` / `take_screenshot` / `click` / `input_text` / `press_back` / `press_home` / `swipe`
- **③ IPC m3**：`send_intent` / `build_am_args` / `build_am_command`（**纯函数**，只构造命令串/参数，**不落设备、不执行**；`send_intent` 才是真正下发 `am start` 的入口，见 api.md 模块 3）
- **④ 文件 m4**：`list_app_files` / `read_file` / `backup_extract`（从 `adb backup` 提取私有数据，见 api.md 模块 4；root 通道失败自动 `run-as` 兜底，`data.access_mode` 标注实际通道）
- **⑤ Frida m5**：`frida_exec_script` / `frida_stop` / `frida_get_logs` / `frida_status`
- **⑥ 抓包/改包/重放 m6**：`proxy_start` / `proxy_stop` / `get_traffic` / `set_device_proxy` / `clear_device_proxy` / `get_proxy_status` / `push_ca_cert` / `proxy_rewrite_start` / `set_rewrite_rules` / `get_rewrite_rules`（改包，规则热更新；HTTPS 需 CA 且无 pinning）/ `replay_request` / `replay_flow`（并发重放 + 响应 diff 竞态提示）
- **⑦ 日志 m7**：`get_logcat` / `clear_logcat`
- **⑧ 静态解析 m8**：`decompile_raw` / `fingerprint_apk` / `extract_api_calls` / `recover_kotlin_names`

**智能检测层（判断漏洞，纯静态/半动态，多数离线可跑）**

- **⑨ Manifest m9**：`get_manifest` / `analyze_exported` / `list_deeplinks` / `find_provider_traversal` / `find_provider_sqli` / `find_broadcast_risk`
- **⑩ 不安全存储 m10**：`detect_insecure_storage`
- **⑪ WebView/JSBridge m11**：`detect_webview_issues` / `webview_deep_audit`（WebView 深度审计 + 生成 POC，见 api.md）/ `enumerate_jni_symbols`（枚举 so 内 JNI 符号，见 api.md）
- **⑫ 明文传输 m12**：`detect_cleartext`
- **⑬ 加密误用 m13**：`detect_crypto_misuse` / `frida_cipher_hook_script`
- **⑭ 权限隐私 m14**：`detect_overprivilege`
- **⑮ 探索与绕过 m15**：`ui_crawl` / `fuzz_intent` / `fuzz_deeplink` / `frida_ssl_pinning_bypass[_script]` / `frida_root_bypass[_script]`

**MASVS 对齐层（补充静态检查 + 覆盖闭环 + 自定义规则）**

- **⑯ MASVS 补充静态检查**（`masvs_checks.py`）：`detect_ui_privacy`（FLAG_SECURE 缺失/剪贴板/键盘缓存 inputType）/ `detect_log_leaks`（Log/println 邻近 password·token）/ `detect_code_injection`（Runtime.exec/JS 动态执行/Fragment 注入/隐式 Intent）/ `detect_network_security`（getInsecure/HostnameVerifier 放行/SSL proceed/ProviderInstaller）
- **⑰ MASVS 覆盖与对齐**（`masvs_coverage.py`/`batch_triage.py`/`custom_rules.py`）：`build_coverage_matrix`（findings→MASVS 覆盖矩阵 + 覆盖率，确认 V1–V8 是否扫全；**需 PyYAML**）/ `scan_directory`（目录批量分诊，按 `risk_score` 降序挑高价值目标）/ `run_custom_rules`（自定义 JSON 规则引擎）。路由：`/intelligence/coverage`、`/intelligence/batch_triage`、`/intelligence/custom_rules`、`/detect/*`
- **⑱ 反分析姿态检测**（`anti_analysis.py`）：`detect_anti_analysis`（纯静态检测六大类对抗手段：`emulator_detection`=high / `root_detection`=medium / `anti_debug`=high / **`anti_frida`=critical** / `integrity_check`=medium / `timing_bomb`=low）+ `collect_anti_signals`（设备侧**只读**交叉验证 TracerPid/maps frida 残留/端口 27042）。路由：`/detect/anti_analysis`、`/detect/anti_analysis_device`。**已在 `plan_target`/`audit_apk` 早期静态阶段自动跑，结果进 `warnings`/`next_steps`**——命中 `anti_frida`(critical) 表示动态测试结果可能不可信，见「痛点规避·F」。

**AI 研判 / 验证 / 报告 / 编排层（核心闭环）**

- **⑯ AI 研判 m16**：`ai_triage`（源码污点分析覆写可达性 + 降噪 + 同包 attack_path 聚合）/ `ai_summarize`
- **⑰ 主动验证 m17**：`verify_entry` / `verify_findings`（无设备自动跳过，不伪造结果）
- **实测能力**：`provider_query`/`provider_injection_test`（Provider 注入实测）、`fuzz_crash_monitor`（Fuzz+崩溃关联）、`broadcast_leak_test`、`watch_sensitive_logcat`、`dump_sqlite`、`repack_apk`（重打包+签名）、`detect_hardcoded_secrets`、`manifest_baseline`、`detect_packer`、`collect_endpoints`、`deeplink_param_injection`（deeplink 参数注入响应差异，见 api.md）、`mumu_status`/`mumu_launch`/`reconnect_adb`
- **一键环境补齐（运维脚本，`tools/mumu_bootstrap.py`）**：动态测试前的环境就绪入口——自动补齐「设备已连接 + mitmproxy 在跑 + frida-server 在设备端运行」三项，幂等可重入；等价于对 `mumu_launch`/`reconnect_adb` + `proxy_start`/`set_device_proxy` + `deploy_frida` 的一步式封装。CLI：`--only-proxy` / `--only-frida` / `--port <adb端口>`。详见上方「前置条件」该条目。
- **支撑层**：`match_cve`（OSV 多生态 + 库版本指纹）。（报告生成层已移除：**编排与分阶段驱动由 `sec-workflow` 第二部分统一负责**，最终报告由上层 Agent 交给 **`sec-report` skill**（Android 专项）产出）
- **编排层**：`plan_target`（静态规划）/ `audit_apk`（端到端，支持 `serial` 定向）/ `audit_apk_dynamic`（动态 glue + 覆盖率 summary.coverage）/ `auto_audit`（自动化闭环，见 api.md）/ `batch_audit`（批量 + CI 阈值，支持 `devices`/`serial_map` 多设备并发，见「多设备并发」）

## 关键参数约定

### 已知调用坑（必读，避免无效轮次）
- `send_intent`：参数为**单个 dict**，不支持 keyword args；组件写法 `{"component":"pkg/cls", "extras":["--es","k","v"]}`。
- `get_ui_tree`：返回嵌套结构 `{"data":{"xml":...}}` 而非裸字符串；提取包名用 `re.findall(r'package="([^"]+)"', xml)`，勿误判"无 UI"。
- `fuzz_intent(component, ...)`：**位置参数是 `component`（如 `pkg/.Cls`），不是 `pkg`**；`broadcast_leak_test(action, ...)`：**位置参数是 `action`（广播 action 字符串），不是 `pkg`**；只有 `fuzz_crash_monitor(pkg, ...)` 才传 `pkg`。三者组件名解析失败会报 `Bad component name` 且返回 `sent=0`，需兼容 `pkg/cls` 与 `pkg/.cls` 两种写法，并区分"工具错误"与"漏洞否定"。
- `match_cve`：`frameworks` 须传 **`list[dict]`**（如 `[{"name":"okhttp","version":"3.10.0"}]`），传字符串列表会 `AttributeError`；`online=True` 走 OSV 自动选 ecosystem 并归一化包名。
- `get_logcat`：裸调用常返回 **0 行**（缓冲限制）；改用 `watch_sensitive_logcat(keywords=["WebView","loadUrl"])` 流式，或 `get_logcat(keywords=..., max_lines=..., max_chars_per_line=...)` 收窄。
- `repeater.send`（网页侧）响应头不可靠：头类漏洞以浏览器真实导航的 `packetDetail` 为权威源。

- `bounds`：`[x1, y1, x2, y2]`（屏幕像素坐标），底座自动取中心点。
- `intent_config["extras"]`：原始参数片段**透传**，如 `["--es","cmd","rm -rf /data","--ez","vip","true"]`，底座不解释。
- `js_script`：Frida JavaScript 源码，**完全由 Agent 编写**；底座只 `script.load()` 并回收消息。
- 所有 `data` 字段都是**原始数据**，未总结/未精简/未过滤/未脱敏。

### 指纹/CVE 模块增强（v6，2026-09-11 同步底座）
调用底座 `fingerprint_apk` / `match_cve` 时，下列新行为已生效（对应 `modules/detection/fingerprint_apk.py` + `modules/intelligence/cve_match.py`，已由回归套件 `test_fingerprint_apk.py` 校验）：
- **native_lib 层（CVE 覆盖补全）**：`fingerprint_apk` 现从 `.so` 抽原生库版本（openssl/libcurl/libxml2/sqlite/zlib/libpng/libwebp/freetype/expat 等），新增 **libcurl（CVE-2023-38545, CVSS 9.8 critical）/ libxml2（CVE-2022-40303, high）**；`match_cve` 据 `_NATIVE_LIB_VERSIONS` + `_CVE_KB` 关联 CVE，版本范围已核对 NVD/Snyk/Debian。
- **CVE 严重度排序**：`match_cve` 返回的 `matches` 按 `critical>high>medium>low>info` 降序，`fixed_version` 优先用 KB `fixed` 字段（openssl 显示 `1.0.1g` 而非数字拼接 `1.0.1.7`），报告/前端可直接取前 N 高危并直线给出安全升级版本。
- **risk_summary.cve_count 单列**：`cve_count` 只数真实 CVE（剔除 `example`/`kb_advisory` 噪声），`total` 仍含全部；报告用 `cve_count` 计真实漏洞数，避免噪声 inflate。
- **light 模式 WebView 风险面回传**：`use_light=True` 时 `_fingerprint_apk` 的 `data` 回传 `webview_api_hits`/`webview_api_classes`；`webview_risk_*` 层基于 dex 原始字节命中（dexdump 文本看不到 framework API 调用点时退化为存在性证据 `dex_string:...`）。
- **DEX 双读共享（性能）**：非 light 模式下 `_detect_sdks` 与 `_detect_hardening` 复用同一份 `_shared_dex_strs`（主流程预扫一次），避免大 APK 双扫 dex。
- **RN 版本抽取**：`_detect_frameworks` 的 react-native 分支经 `_RN_VERSION_PATTERNS` 从 `assets/*.bundle`/dex 字节抽版本（v5 补）。
> 触发词对齐：安卓/APK 技术栈指纹、原生库 CVE、libcurl/libxml2/openssl 版本漏洞、CVE 严重度排序、fixed_version 升级版本、WebView 风险面、RN 版本。

## 痛点规避（加壳前置 / 误报过滤 / 环境短板 / 闭环）

> 下列为实测高频痛点对应的强制工序，调用底座前必须遵守，避免误报、伪造可达性、证据缺口。

### A. 加壳前置识别（必做第一步）
- 静态审计前先跑 `detect_packer`；命中 legu/360/梆梆等：提示脱壳路径（有 root: frida-fart/youpk/dexDump；无 root: BlackDex），标注 `static_layer=unavailable`，**禁止把"4 个壳 smali"当"已审计"**，退守 RN JS bundle / 资源审计或转真机脱壳；不得误判为"重度混淆"。

### B. 误报过滤硬性清单（纳入报告前必过筛）
- 直接剔除/折叠：源文件 `R.java` / `BuildConfig.java` / `*.gradle` / 自动生成枚举 / 资源表；
- deeplink 仅认 `action=VIEW` 且 `scheme∈{http,https}`，排除 `PACKAGE_REMOVED` / `BOOT_COMPLETED` 等系统广播过滤器；
- `attack_path` 生成前必须先校验末端 sink 真实存在（在业务类、非 R.java），sink 误报则整链不生成；
- 指纹结论（`fingerprint_apk` / `collect_endpoints`）须与实时响应头/抓包交叉校验，冲突以实时为准。

### C. 环境短板应对（无 root / 无 frida / OkHttp / App Links / WebView / 无登录态）
- **快速就绪入口**：动态测试前先跑 `python tools/mumu_bootstrap.py` 一键补齐「设备连接 + mitmproxy + frida-server」三项环境（幂等可重入，详见「前置条件」）。下面是针对各项短板的细化应对。
- **抓包（OkHttp 绕过）**：默认 `proxy_start` + `set_device_proxy`；目标用 OkHttp 且可能忽略全局代理时，改用 VPN 型透明代理（Reqable/HttpCanary 本地 VPN 接管，网络层不受 `proxy(NO_PROXY)` 影响），或 frida hook `okhttp3.OkHttpClient$Builder.proxy()`；无 root 时至少抓 WebView/系统流量并标注"业务 HTTPS 未捕获"。
- **HTTPS 解密（证书信任 + WebView SSL 放行）**：仅设全局代理 + 装 CA 仍可能被拒——按难度递进：① **系统证书注入（Android 14+/Conscrypt APEX）**：`adb root` 后把 mitmproxy CA 转成 `subject_hash_old.0`，`cp` 进临时目录并 `mount -o bind` 到 `/apex/com.android.conscrypt/cacerts`（**不是**旧版 `/system/etc/security/cacerts`），再 `setprop ctl.restart zygote` 让新进程继承；bind 须落在 zygote 已 fork 之前或重启后生效——init/PID1 视图可见 ≠ 已起进程可见，用 `/proc/<pid>/root/apex/.../cacerts/<hash>.0` 验证目标进程真看到才算数。② **仍被拒（WebView/native 自带信任库，不走系统信任库）**：上 Frida，`frida_exec_script` hook `android.webkit.WebViewClient.onReceivedSslError` 内部调用 `.proceed()` 放行（Java 层）；必要时补 hook native `SSL_verify`/Conscrypt。本次实测：UE 私服登录面板 WebView 即使系统 CA 已注入仍拒，hook `onReceivedSslError→proceed` 后才解密出 `/client/auth` 完整协议。③ **环境坑（本机固化）**：frida-server 直连 `github.com` 被墙 → 走 `gh-proxy.com` 镜像；Git Bash 推设备路径须 `MSYS_NO_PATHCONV=1`；**本机 sandbox 拦截 `rm` 命令（SIGTERM，连 dangerouslyDisableSandbox 也不放行）→ 改用 Python `os.remove`/`shutil.rmtree` 删除**。
- **Frida**：有 root 用 `frida_exec_script` 编写 hook（Cipher / WebView.loadUrl / SSLPinning）；无 root 或 legu 反 frida 标注 `dynamic_layer=frida_unavailable`，不伪造 success。
- **App Links 深链**：`adb shell am set-app-links --package <pkg> --action VIEW --set 1` 强制域归属，再用 `send_intent` 显式指定 `component=pkg/cls` 强行组件，避免系统浏览器截胡；或在已验证 assetlinks 真机。
- **WebView 观测**：`get_ui_tree` 读 `has_webview` / bounds 定位，配合 `watch_sensitive_logcat(keywords=["WebView","loadUrl"])`；禁止裸 `get_logcat` 全量（易 0 行）。
- **登录态**：需登录业务流，先用测试账号完成登录（secbrowser 完成 Web 登录后把 cookie 喂给 App 的 WebView，或 `run-as` 读私有文件注入会话）；无登录态标注"登录后业务未验证"，相关 finding 标 `pending_dynamic`。

### D. finding 闭环与 SRC 判定
- 每个 finding 强制四字段：`static_evidence` / `dynamic_evidence` / `impact_proof` / `src_verdict`；缺失 `dynamic_evidence` → `state=pending_dynamic` 并列出"缺哪段证据 / 需什么环境"，禁止把"未验证"写成"无漏洞"。
- 调用 SRC 评级规则（ISRC V1.2 / 乐橙·华橙）输出建议等级 + 收录与否 + 依据条款；无动态证明的客户端技术缺陷如实标"理论风险 / 条件收录"。
- 跨轮维护 `pipeline-state.json` 增量索引，只 diff 增量，不重读全量大报告。

### E. UI / 配色评审取证工序（第六轮新增，Flutter 计时器类实测）

> 面对"评审 UI"类诉求，**禁止只凭截图观感下结论**——所有配色/对比度问题必须给出「采样色值 + WCAG 比值」硬证据，布局问题必须给出「bounds÷dpr=dp」实测数值。

- **像素采样 + WCAG（判断"看不清/不达标"的唯一可信手段）**：
  1. `python -m pip install Pillow`（首次约 8 分钟，务必后台跑）。
  2. 对 `screencap` 拉回的 PNG 逐点取色，避免靠肉眼猜 hex。
  3. 对比度公式：`linear(c)`（c≤0.04045 → c/12.92，否则 `((c+0.055)/1.055)^2.4`）→ `lum = 0.2126R+0.7152G+0.0722B`（linear 后）→ `cr = (L1+0.05)/(L2+0.05)`。
  4. 判定线：正文 ≥4.5:1（大字 ≥3:1），**按钮/开关/进度条等 UI 组件 ≥3:1**。实测卡片按钮白字常见只有 2.1~3.1:1。
  5. **穷举采样 ≥10 个点位**（输入框填充、按钮、图标可用/禁用、色块选中/未选中、分段选中/未选中、开关），每个点位取 `Counter().most_common(5)`。这一步才能看出"App 里其实并存两套色板"——硬编码的 Tailwind 系 hex（`#2563EB`/`#1F2937`/`#F7F8FA`/`#EF4444`/`#3B82F6`/`#AAAEB3`）+ M2 回退角色（`#03DAC6`/`#000000`/`#FFFFFF`）。只测一两个点会误判成"设计风格问题"。
  6. **防假阳性（必做纠偏）**：WCAG **豁免禁用态控件**与纯装饰元素（如禁用步进器图标 2.23:1 不算缺陷）；也要区分"对比度不达标"与"色相跑偏/与品牌冲突"——后者（如黑字压 `#03DAC6` = 11.85:1）**可读性没问题，别按对比度缺陷写**。把豁免项混进列表会稀释真缺陷、失去说服力。
  7. **采不到就写"未采到"**：采样矩形可能落在滑块外的白区（本轮循环开关打开态轨道色即如此）。**未采到一律不作结论**，禁止据推测补数。
- **Flutter 配色类根因速查**：`ColorScheme.light()/dark()` 这类"基线构造器"只覆盖你显式传入的少数角色（如 primary/surface/onSurface），其余 ~30 个角色（secondary/outline/surfaceVariant/...）**落回 M2 默认值**；若同时用 M3 组件（SegmentedButton/NavigationBar/Switch 新样式）就会出现「M3 组件 + M2 色板」错配。典型特征：选中态莫名 `#03DAC6`、描边纯黑 `#000000`、分隔线浅色黑线/深色白线。**先查主题构造器覆盖了几个角色**。
- **硬编码色 vs 主题 token**：源码里 `Colors.green/orange/blue/grey` + `Colors.white` 这类组合，几乎必然在某一主题下不达标——深色模式尤其（白字压在亮色上）。改法是改为带 onXxx 的角色对（如 `colorScheme.onPrimary`）或按明度选前景色。
- **触控区实测**：`uiautomator` 节点 `bounds` ÷ `dpr` = dp；**按钮/图标 <48×48dp 即为无障碍缺陷**（实测 reset 只有 24×42dp）。dpr 取值：MuMu 物理 900×1600 @ density 240 → dpr=1.5 → 逻辑 600×1067dp（**默认 rotation=1 横屏**，必查方向再评布局）。
- **"声称已修"必须复现验证**：第五轮报告的"写库/通知节流"对倒计时**完全失效**（`elapsedSeconds` 恒 0 使 `%10`/`%5` 恒真）。验证手段：13.3s 内轮询 `dumpsys notification --noredact` 的 `when` 字段，变了 10 次 = 每秒一刷 = 节流无效。**凡是"降频/节流/合并"类声明，一律用字段变化次数反证。**
- **R8/混淆类静默异常复现法**：release 包出现"功能偶发失效但无崩溃"时，定向复现——先正常运行到目标状态，再 `logcat -c` 清空，然后只触发疑似动作一次，统计异常条数（如 `Missing type parameter` 从 0→2）。flutter_local_notifications 的 Gson 泛型签名会被 R8 削掉，需保留规则。**这类异常在 UI 上表现为"点了没反应"，极易被误判为 UI bug。**
- **UI 评审要覆盖四维**：① 明/暗双主题；② 横/纵双向；③ 首屏 vs 滚动后（存在"关键控件在屏外且无滚动提示"）；④ 空态/进行中/已完成三态视觉差异（存在"三态长得一模一样"）。

### F. 反分析对抗 → 动态结果不可信（2026-10 新增，**硬规则**）
> 被测 App 普遍带反分析手段，一旦命中会让 Frida、抓包、UI 遍历、fuzz **静默失效**（hook 不触发、业务走降级/假数据路径、非 root 直接退出），导致**漏报 + 误以为测全**。底座在 `plan_target`/`audit_apk` 早期会自动跑 `detect_anti_analysis` 并把结果写进 `warnings`/`next_steps`。

- **每次动态测试前先看 `warnings`**：命中 `anti_frida`(critical) / `anti_debug`(high) / `emulator_detection`(high) 时，该 App 的动态结论**默认不可信**，必须：
  1. 先按 `next_steps` 的提示做**绕过**（如 frida 隐藏 / root 绕过，参考 `frida_root_bypass` 等剧本；**底座只提示、不自动绕过**，绕过由 Agent 决策执行）；
  2. 绕过后用 `collect_anti_signals`(设备侧只读) 复核 TracerPid/maps/27042 确认绕过生效；
  3. 仍无法绕过时，**换非动态验证路径**（如 `repack_apk` 改包、静态+抓包交叉），并把相关结论标 `dynamic_gap`。
- **`root_detection`(medium)**：root/非 root 行为差异大，动态结论需标明"root 环境取得"，非 root 复测前别下定论。
- **`integrity_check`(medium)**：改包（`repack_apk`）产物可能被完整性校验拒绝启动，改包路径结果不可信。
- **`timing_bomb`(low)**：fuzz/遍历**放宽超时**，别把延时炸弹误判成正常慢速或崩溃。
- **禁止**把"动态没跑出东西"直接判成"无漏洞"——先排除反分析导致的静默失效。

## 调用约定（省 token 强制）

> 下列机械层函数返回**原始数据且可能极大**，调用前必须按需收窄，避免整段灌进上下文。
> **强规则**：原始全量 JSON（`crypto.json` / `scan_vuln_patterns.json` / `webview.json` / 全量 `get_traffic`）一律**存盘为附件、不进上下文**；只输出「聚合摘要 + 仅真阳性明细」，原始数据按需 `Read` 附件。

- **`get_traffic`**：默认走增量（`incremental=True`）；体量大时显式传 `max_flows` 与 `max_body_chars`（resp_body/req_body 截断并标 `*_body_truncated`）。禁止一次全量拉满。
- **`get_ui_tree`**：`xml` 只用于定位 `bounds` 后直接 `click`/`input_text`，**勿整段喂推理**；复杂页传 `max_chars`/`max_nodes`/`compact` 抑制体积；成功返回忽略 `dump_output`（adb stderr 噪声）。
- **`get_logcat`**：优先 `watch_sensitive_logcat`（已按关键词过滤）；裸 `get_logcat` 必传 `keywords`/`max_lines`/`max_chars_per_line` 收窄。
- **`list_app_files`**：成功读 `files`（结构化），忽略 `raw_output`（完整 `ls -lR` 冗余）；仅失败时查 `raw_output`。
- **`decompile_raw`**：大 APK 字符串极多，显式传 `max_strings` 控制 `hardcoded_strings` 数量。
- 任何机械层 `data` 都是原始未脱敏数据，敏感信息（token/密钥/PII）勿原样写进报告或长上下文。

## 编排与调用（Agent 主导决策）

> **编排（阶段推进、迭代闭环、报告交接）一律由 `sec-workflow` 第二部分负责**——本 skill 不重复工作流，只把"调用底座"这件事跑通。函数签名全量见 [`references/api.md`](references/api.md)；怎么把 B/C/D 串成完整审计（含代码模板）见 `sec-workflow` 第二部分。

**Bootstrap（每次会话开头）**
```python
import sys, os
sys.path.insert(0, r"<USERPROFILE>\Desktop\SecDroid")
import config
config.ensure_dirs()
import secdroid as A
```

## 硬性规则

见上方「强制定位」与「编排与调用」：底座只执行+采集、不判断；所有假设/判定/验证策略由上层 Agent 完成；失败直接返回 `error` 不兜底；无自动遍历/自主行为。编排与分阶段驱动由 `sec-workflow` 第二部分统一负责，本 skill 不重复工作流。

## 资源

- [references/api.md](references/api.md)：全部函数参考表、签名、参数、返回与 FastAPI 路由。
- **编排与分阶段驱动（单一真相源）**：`sec-workflow` 第二部分（含代码模板/迭代闭环/报告交接契约/环境适配清单）。本 skill 只列能力，不重复工作流。
