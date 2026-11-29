# A2 漏洞挖掘底层底座（纯执行 + 数据采集层）

基于 jadx 逆向技能思路二次开发的 **A2 论文架构专用 Android 漏洞挖掘底层底座工具**（纯执行 + 数据采集层，可独立于任何上游项目单独运行）。

> **定位声明（强制定位，绝不可违反）**
> 本工具是纯粹的**底层执行 + 数据采集底座**，属于"手脚和眼睛"。
> **不包含任何智能逻辑**：不做漏洞分析、不生成测试思路、不判断漏洞、不做决策、
> 不做探索、不生成报告。所有智能/思考/决策/判断/规划全部交给**上层独立 LLM Agent**。
> 本工具只忠实接收上层 Agent 指令：执行、采集原始数据、结构化返回原样数据。

---

## 1. 强制开发规范（代码与接口均按此实现）

| 规范 | 实现方式 |
|---|---|
| 统一标准返回 | 所有接口返回 `{"success": bool, "data": any, "error": "文本"}` 三字段，永不少字段、永不抛异常逃逸 |
| 原始数据 | 不总结、不精简、不过滤、不脱敏、不判断敏感；命令输出/文件内容/XML 原样返回 |
| 失败处理 | 失败直接返回 `error` 文本（含原始 stderr），**不自动重试、不修复、不兜底** |
| 无自主行为 | 无任何自动遍历、自动点击、自主探索；只按上层传入的参数机械执行 |
| 完全模块化 | 底座 8 个模块互相解耦，可单独 import 任意函数，也可走 FastAPI HTTP 双模式；智能层 + 编排层在其之上，仅做规则化分析/编排，不引入自主行为 |

---

## 2. 运行环境

- Windows 10/11 + Python 3.10+（已在 3.14 验证）
- Windows 安卓模拟器（已开启 ADB、可 ROOT）：**MuMu 6.0**（Android 12/15 引擎，adb 端口常见 16301）/ MuMu 12 / 雷电 9 / 夜神 / BlueStacks 均可
- 外部工具：
  - **adb**（模拟器自带，或 Android platform-tools）
  - **jadx**（ 需要，需 Java 17+；下载 https://github.com/skylot/jadx/releases ）
  - **frida**（`pip install frida`）+ 模拟器内运行对应版本的 **frida-server**
  - **mitmproxy**（`pip install mitmproxy`）

### 安装

采用 src-layout，推荐可编辑安装（同时让 `secdroid` 命令与架构门禁可用）：

```bat
cd SecDroid
pip install -e .                    # 含 fastapi/uvicorn/requests/PyYAML 核心依赖
pip install -e ".[full]"            # + frida / mitmproxy 运行时依赖
pip install -e ".[dev]"             # + pytest/ruff/import-linter/mypy/pyinstaller
pip install -e ".[apk]"             # + pyaxmlparser（tools/parse_exported.py 需要）
```

不想安装也可用 `requirements.txt` 准备环境，然后把 `src/` 加入导入路径：

```bat
pip install -r requirements.txt
set PYTHONPATH=src
```

> **frida / mitmproxy 是懒加载可选依赖**：未安装时对应接口返回明确 error，
> 不影响其余功能（打包 exe 时二者走独立 venv 进程隔离，不进主产物）。

### 环境变量（全部可选，均有自动探测默认值）

| 变量 | 说明 | 默认 |
|---|---|---|
| `A2_ADB_PATH` | adb.exe 绝对路径 | 自动：PATH（含 `C:\Toolsdb.exe`）→ MuMu/雷电/夜神/BlueStacks 常见安装目录 |
| `A2_SERIAL` | 设备序列号 | 空 = 自动（仅一台设备时）；多台必须指定，如 `127.0.0.1:16384` |
| `A2_ROOT_MODE` | `direct`（adb 已是 root）或 `su`（用 `su -c` 提权） | `direct` |
| `A2_JADX_PATH` | jadx.bat / jadx 可执行路径 | 自动找 PATH 中的 jadx |
| `A2_MITM_PORT` | mitmdump 监听端口 | `8080` |
| `A2_SERVER_PORT` | FastAPI 端口 | `8765` |
| `A2_DATA_DIR` | 运行产物根目录 | `<项目>/data/` |

> **常见模拟器 ADB 端口**：MuMu 6.0=16301（同时监听 16384/7555/5555）、MuMu12=16384、雷电=5555、夜神=62001、BlueStacks=5555。
> 模拟器不是 `adb devices` 直连时，可用底座的 `connect_emulator(port)` 或手动
> `adb connect 127.0.0.1:16384`。

---

## 3. 双模式使用

### 模式 A：Python 函数导入（上层 Agent 进程内直接调用）

```python
import secdroid as A

r = A.get_device_status()          # {"success": True, "data": {...}, "error": ""}
if r["success"]:
    print(r["data"]["selected_serial"], r["data"]["root"]["is_root"])

r = A.install_apk(r"D:\apps\target.apk")   # 返回包名 + 主Activity
pkg = r["data"]["package_name"]

A.start_app(pkg)                            # 冷启动
tree = A.get_ui_tree()                      # 原始 UI XML（Agent 自己解析并挑选 bounds）
A.click([100, 300, 400, 360])               # 按 bounds 中心点点击
A.input_text([100, 300, 400, 360], "hello world")

r = A.send_intent({                         # 自由构造 Intent，底层仅执行 am start
    "action": "android.intent.action.VIEW",
    "data": "content://com.victim.db/secret",
    "component": "com.victim/.ExportedActivity",
    "extras": ["--es", "cmd", "anything", "--ez", "vip", "true"],
})

files = A.list_app_files(pkg)               # 私有目录全量清单（原始 ls -lR + 路径列表）
A.read_file(files["data"]["files"][0]["path"])  # 文本→内容；二进制→落盘路径

A.frida_exec_script(pkg, "Java.perform(function(){ send('agent js'); });")  # JS 完全由 Agent 下发
A.frida_stop()

A.proxy_start(); A.get_traffic(incremental=True); A.proxy_stop()
A.get_logcat(incremental=True)
A.decompile_raw(r"D:\apps\target.apk")      # Manifest/权限/组件/硬编码字符串 全量原料
```

### 模式 B：FastAPI HTTP 服务（跨进程/跨机调用）

```bat
cd SecDroid
secdroid serve                      # 或：python -m secdroid serve
secdroid serve --port 9000          # 指定端口（默认 8765，或 A2_SERVER_PORT）
# Swagger 在线调试页: http://127.0.0.1:8765/docs
```

> 旧入口 `python start_server.py` 保留为兼容 shim，新用法请用上面两种。

所有接口均为 `POST`，请求体 JSON 字段 = 函数关键字参数，响应体 = 标准三字段结构：

```bash
curl -X POST http://127.0.0.1:8765/intent/send_intent ^
  -H "Content-Type: application/json" ^
  -d "{\"action\":\"android.intent.action.VIEW\",\"data\":\"content://x/y\"}"
```

接口清单（完整参数见 `/docs`）：

| 路由 | 功能 |
|---|---|
| `/lifecycle/install_apk` `/lifecycle/reset_app` `/lifecycle/start_app` `/lifecycle/stop_app` `/lifecycle/device_status` |  |
| `/ui/get_ui_tree` `/ui/take_screenshot` `/ui/click` `/ui/input_text` `/ui/press_back` `/ui/press_home` `/ui/swipe` |  |
| `/intent/send_intent` `/intent/build` |  |
| `/fs/list_app_files` `/fs/read_file` |  |
| `/frida/exec_script` `/frida/stop` `/frida/logs` `/frida/status` |  |
| `/traffic/proxy_start` `/traffic/proxy_stop` `/traffic/get_traffic` `/traffic/set_device_proxy` `/traffic/clear_device_proxy` `/traffic/proxy_status` `/traffic/push_ca_cert` |  |
| `/logcat/get` `/logcat/clear` |  |
| `/static/decompile_raw` `/static/fingerprint_apk` `/static/extract_api_calls` `/static/recover_kotlin_names` |  |
| `/manifest/get_manifest` `/manifest/analyze_exported` `/manifest/list_deeplinks` `/manifest/provider_traversal` | （智能层） |
| `/detect/insecure_storage` `/detect/webview_issues` |（智能层） |
| `/detect/cleartext` `/detect/crypto_misuse` `/detect/overprivilege` |（智能层） |
| `/explore/fuzz_intent` `/explore/fuzz_deeplink` `/explore/ui_crawl` `/bypass/ssl_pinning_script` `/bypass/root_script` `/bypass/ssl_pinning` `/bypass/root` | （智能层 · P2） |
| `/report/generate` `/cve/match` | 支撑层（报告 / CVE 关联） |
| `/ai/triage` `/ai/summarize` | AI 推理 / 降噪层 |
| `/verify/entry` `/verify/findings` | 主动验证闭环 |
| `/audit/plan_target` `/audit/audit_apk` `/audit/audit_apk_dynamic` | 编排层（智能层） |
| `/system/health` | 环境自检 |

---

## 4. 模块与接口明细

### 模拟器与 APP 生命周期管理 `src/secdroid/device/lifecycle.py`
- `install_apk(apk_path, package_name="", grant_permissions=True, reset_data=True)`
  → `adb install -r -t [-g]`（-g 安装即授予全部运行时权限）→ 包名用安装前后
  第三方包列表**机械差集**确定 → `pm clear` 重置数据 → `cmd package resolve-activity`
  获取系统裁决的主 Activity。覆盖安装场景差集为空时返回 error 要求显式传包名（不猜）。
- `reset_app(package_name)` → `pm clear`（清数据+缓存+进程，官方纯净态语义）
- `start_app(package_name, activity="", kill_first=True)` → 先 `am force-stop` 保证
  冷启动，再 `am start -n` 或 monkey LAUNCHER 拉起
- `stop_app(package_name)` → `am force-stop`
- `get_device_status()` → adb 版本/设备列表/选定 serial + `id -u` root 状态 +
  `dumpsys` 中前台 Activity 行（原样返回）

### UI 交互与视觉采集 `src/secdroid/device/ui/`（子包）
- `get_ui_tree()` → `uiautomator dump` + `cat`，返回**完整原始 XML**（含 bounds/
  text/resource-id/class/clickable/enabled/focusable 全部控件属性，一字不改）
- `take_screenshot()` → `adb exec-out screencap -p` 二进制落盘，返回 PNG 绝对路径
- `click(bounds)` → 中心点 `input tap`
- `input_text(bounds, content, clear=True, use_adbkeyboard=False)` → 点击 → 机械
  查 UI 树中命中该点的节点按字符数精确清空（MOVE_END + N×DEL）→ `input text`
  （空格转 `%s`）。**中文**需安装 ADBKeyboard 后传 `use_adbkeyboard=True`（广播输入）
- `press_back()` `press_home()` `swipe(x1,y1,x2,y2,duration=300)`

### IPC 组件攻击接口 `src/secdroid/device/intent.py`
- `send_intent(intent_config)` → **仅执行 `adb shell am start`**，不校验/不修改/
  不判断。支持 action/data/mime_type/categories/component/flags/extras/user/extra_args。
  extras 为原始参数片段透传（`["--es","k","v","--ei","n","5"]`），am 报错
  （如 SecurityException）原样返回——那正是上层 Agent 需要的攻击面反馈
- `build_am_args()` / `build_am_command()` 纯函数版，供 Agent 预检不落设备

### 应用文件系统采集 `src/secdroid/collection/filesystem.py`
- `list_app_files(package_name, subdir="")` → root 通道 `ls -lR /data/data/<pkg>`
  一次拉全量递归清单，返回**原始输出** + 机械解析出的路径/类型/大小列表
- `read_file(file_path)` → 首块含 NUL 判为二进制：二进制/超大文本落盘
  `data/binary_files/` 返回绝对路径；文本直接返回原文（含 sha256/size）

### Frida 动态运行时 `src/secdroid/collection/frida.py`
- `frida_exec_script(package_name, js_script, spawn=False, wait_seconds=8)`
  → attach（或 spawn+resume）→ JS **一字不改**交给引擎 → 收集 console.log/send/error
  原样返回；脚本继续后台运行，后续日志用 `frida_get_logs()` 增量拉
- `frida_stop()` → 卸载脚本 + detach（不杀进程）
- **底层不内置任何 hook 脚本**，全部由上层 Agent 动态下发

### 网络流量抓包 `src/secdroid/collection/traffic.py` + `resources/mitm_addon.py`
- `proxy_start(port=8080)` / `proxy_stop()` → 管理本机 mitmdump 子进程，
  每条 flow 原始写入 JSONL（req/resp headers、body 不脱敏不解析，二进制 body
  base64 无损保存）
- `get_traffic(incremental=True)` → 增量/全量返回，每条含
  `url/method/status/headers/req_body/resp_body/time`
- 辅助（纯机械 adb/settings 命令）：`set_device_proxy()` `clear_device_proxy()`
  `get_proxy_status()` `push_ca_cert()`

### 日志采集 `src/secdroid/collection/logcat.py`
- `get_logcat(incremental=True)` → 常驻 `logcat -v time` 流进程 + 内存环形缓冲，
  增量返回上次调用后的新行（全量行均原样、不解析级别标签）
- `clear_logcat()` → `logcat -c` + 清本地缓冲

### APK 静态原始解析（含扩展） `src/secdroid/detection/static.py`
- `decompile_raw(apk_path, deobf=False, scan_strings=True, timeout=None, engine='jadx')` →
  反编译 **APK / XAPK / APKS**（容器自动解包并对每个内部 APK 反编译）后返回：
  - 完整 AndroidManifest.xml **原文**
  - 全部权限列表（含声明与申请）
  - 全部组件列表（Activity/Service/Receiver/Provider/Activity-alias + 原始属性 +
    intent-filter 原始内容）
  - 所有硬编码字符串（strings.xml 全量 + 源码字符串字面量，机械收集不判断）
  - 反编译代码目录路径 + 统计
  - `engine` 支持 `jadx`(默认) / `fernflower` / `vineflower` / `both`；fernflower 需
    `A2_FERNFLOWER_PATH`（APK 还需 `A2_DEX2JAR_PATH`），**底座不自动安装工具链**
- `fingerprint_apk(apk_path, scan_strings=True)` → APK 指纹识别（Phase 0 triage），
  **仅返回原始检测事实**：框架(flutter/rn/cordova/xamarin/native_kotlin)、HTTP 栈、
  DI/序列化、原生 so 库、知名 SDK、混淆提示（不做结论性判断）
- `extract_api_calls(sources_dir, categories=None)` → 扫描反编译源码中的 API 调用点，
  按类别(`retrofit/okhttp/volley/ktor/apollo/koin/urls/auth`)返回**原始命中**(文件/行号/片段)，
  不生成端点文档、不结构化报告
- `recover_kotlin_names(sources_dir, out_dir='')` → 从 Kotlin 元数据恢复混淆类名→真名映射，
  返回原始映射（不保证100%），`out_dir` 非空则落盘 mapping.tsv/json

---

## 5. 抓包一次跑通（HTTPS 需装 CA 证书）

1. `proxy_start()` 启动 mitmdump（首次运行会在 `~/.mitmproxy/` 生成 CA 证书）
2. `push_ca_cert()` 把证书推到模拟器 `/sdcard/Download/`，在模拟器设置中手动
   安装并信任（系统级证书可用 root 移入 `/system/etc/security/cacerts/`，
   是否做由上层决定，本层不代劳）
3. `set_device_proxy()` 把模拟器全局代理指向宿主机 IP:8080
4. 正常操作 APP（由上层 Agent 通过 驱动），`get_traffic()` 增量拉原始流量
5. 结束：`clear_device_proxy()` + `proxy_stop()`

> **本机已完成（2026-08-30）**：mitmproxy CA 已装入
> - Windows 用户信任库（CurrentUser\Root，thumbprint 3D0D4216...BF5）；
> - MuMu 12 系统证书目录（`c8750f0d.0` 经 bind-mount 生效）。
> 模拟器重启后执行 `C:\Tools\mitmproxy-ca\install-ca-android.bat` 一键重挂即可。

## 6. frida-server 部署（ 前置）

> **强制定位**：（`frida_exec_script`）**绝不**自带 hook 脚本、也**绝不**自动部署
> server。部署是"部署阶段"由人工 / 上层 Agent 显式触发的一次性动作，封装在
> `tools/deploy_frida.py`（不属于 8 大运行时模块）。

### 6.1 获取二进制（关键）
frida-server 必须运行在**模拟器内部**，需与 `pip install frida` 版本严格一致（当前 17.17.0）。
下载地址（选 android-x86_64，因 MuMu12/雷电 x86_64 镜像）：
`https://github.com/frida/frida/releases/download/17.17.0/frida-server-17.17.0-android-x86_64.xz`
解压后得到 `frida-server`。
> 注意：桌面上的 `Florida-main` 是 **frida 源码仓库**，离线无法编译（需 NDK + 联网拉依赖），
> 不是可用二进制；请使用上述官方 release 的预编译二进制。

### 6.2 一键部署（推荐）
把二进制放到桌面 / 下载目录，或显式指定路径：
```bat
cd SecDroid
:: 自动在桌面/下载目录搜索 frida-server 二进制并推送+启动+验证端口
python tools/deploy_frida.py
:: 或显式指定
python tools/deploy_frida.py --frida-server D:\frida-server-17.17.0-android-x86_64
:: 联网机器也可直接下载（auto_download）
python tools/deploy_frida.py --download
:: 仅停止（不删二进制）
python tools/deploy_frida.py --stop
```
返回标准三字段；`data.listening=True` 即部署成功， 即可工作。

### 6.3 手动部署（等价命令）
```bat
adb push frida-server-17.17.0-android-x86_64 /data/local/tmp/frida-server
adb shell "chmod 0755 /data/local/tmp/frida-server"
adb shell "su -c 'setsid /data/local/tmp/frida-server -D >/data/local/tmp/frida.log 2>&1 </dev/null &'"
```
注意 pip 的 frida 版本须与 frida-server 版本一致（当前已装 frida 17.17.0）。

## 7. 测试与质量门禁

```bat
pytest tests/unit                       # 单元测试（767 例，不依赖设备与外网）
pytest tests/integration                # 集成测试（需起服务/子进程，仍不依赖真机）
pytest -m "not device"                  # 跳过需要 adb 设备的用例

ruff check src tests                    # 静态检查（src + tests 0 问题）
ruff check src tests --select F         # 只看未用导入/重复定义等真问题
python tools/arch_gate.py               # 架构契约门禁（8 契约；假绿免疫，推荐）
python tools/quality_gate.py            # 统一门禁：ruff + mypy + pytest + 架构契约 串行执行
mypy src                                # 类型检查（P10-3 已清零，现为硬门禁）
```

> **统一质量门禁**：`tools/quality_gate.py` 串行执行 ruff(src+tests) + mypy(src)
> + pytest(默认 `tests/unit`) + 架构契约，任一道失败非零退出；支持
> `--skip-tests` / `--skip-arch` / `--skip-mypy` 快速自检，仅需在 CI 跑一次到位。

> **架构门禁调用方式**：推荐 `python tools/arch_gate.py`——内部走 console 入口
> `lint-imports`，并**断言输出含 `Contracts: N kept, M broken` 汇总**；输出为空或
> 契约数为 0 一律判失败（假绿免疫）。**切勿**用 `python -m importlinter.cli lint-imports`：
> 该模块无 `__main__` 分发，`-m` 只是 import 它然后什么都不做，静默 `exit 0` 且一字未
> 分析——这正是"门禁看起来通过其实没跑"的根源。

## 7.1 运行产物清理

```bat
secdroid cleanup --dry-run               # 先预览（默认保留 7 天，不删任何文件）
secdroid cleanup --dry-run --keep-days 3 # 按 3 天保留预览
secdroid cleanup                         # 确认无误后真正执行清理
```

清理范围：`data/` 下 logs / screenshots / traffic / binary_files / static 中
修改时间早于保留期的文件（不影响 `data/` 外的任何内容）。

## 7.2 打包为 exe（PyInstaller）

```bat
powershell -ExecutionPolicy Bypass -File packaging\build.ps1        :: 构建
powershell -File packaging\build.ps1 -Python py -3.14 -Smoke         :: 构建 + 冒烟
py -3.14 -m PyInstaller packaging/secdroid.spec --noconfirm --clean  :: 或直接调用
```

产物 `dist/SecDroid/SecDroid.exe`（onedir，实测 11 MB exe / 43 MB 总计）：

- **重依赖进程隔离**：frida / mitmproxy 不进主产物（各自独立 venv 子进程），
  这是体积从 ~300 MB 降到 43 MB 的关键；
- **数据目录落 exe 旁**，不是 `_MEIPASS` 临时目录——由 `core/runtime.py` 保证，
  所以打包后截图/流量/日志不会在退出时被清空；
- **资源随包**：`resources/` 三个文件随产物分发，不依赖源码树；
- **保留 console**：服务型程序必须保留控制台（`upx=False` 规避杀软误报与 pyd 破坏）。

> 打包前务必先修掉路径语义相关问题，否则打出的产物会出现"数据每天丢失"
> 这类症状被表象掩盖的结构性问题。

## 7.3 架构门禁（import-linter）

分层红线由 8 条 forbidden 契约强制：config 仅标准库 → core 仅 config →
collection/device/detection 互不反向依赖 → orchestration 禁服务/入口 → server 禁入口层。

```bat
python tools/arch_gate.py   # 推荐：假绿免疫（断言契约汇总，空输出/0 契约即失败）
lint-imports                # 等价入口（需先 pip install -e .）
```

> 为什么单独做 `arch_gate.py`：`python -m importlinter.cli lint-imports` 会**静默
> exit 0 却不分析任何契约**（该模块无 `__main__`），是典型"假绿"。门禁脚本把
> "契约真正跑过"变成硬条件，CI 用它才不会误报合规。

## 7.4 模块边界约定（P4）

跨模块调用一律走**公开名**（无前导下划线），内部名仅作兼容别名保留：

| 位置 | 公开接口 | 兼容别名 |
| --- | --- | --- |
| `detection/manifest.py` | `resolve_package_name(...)` | `_resolve_package_name` |
| `core/runner.py` | `decode(bytes)` / `creation_flags()` | `_decode` / `_creation_flags` |
| `detection/fingerprint_apk.py` | `fingerprint_apk(...)`（唯一实现） | `detection/static.py:fingerprint_apk` 兼容壳 |
| `server/deps.py` | `_module_ok(name, refresh=False)` | `_reset_module_cache()`（运维/测试） |

> `config` 是被 `_ConfigFacade` 重写的模块对象：赋值会双写到对应子模块，未知名读取
> 抛 `AttributeError`。契约由 `tests/unit/test_config_facade.py` 覆盖。
> 门面语义若改动，必须先改该测试再改实现。

## 8. 目录结构

> 采用 **src-layout**：可导入包位于 `src/secdroid/`，仓库根只放文档、工具与资源。

```
SecDroid/
├── src/secdroid/                    # 可导入包（pip install -e . 后 import secdroid）
│   ├── __init__.py                  # 顶层统一出口（111 个公开接口，显式 __all__）
│   ├── __main__.py                  # 支持 python -m secdroid
│   ├── cli/                         # 入口层（禁被其他层反向依赖）
│   │   ├── main.py                  #   子命令分发（serve / cleanup）
│   │   ├── serve.py                 #   FastAPI 服务启动
│   │   └── cleanup.py               #   运行产物清理（--dry-run 预览）
│   ├── config/                      # 配置层（仅标准库，禁依赖任何业务层）
│   │   ├── paths.py                 #   项目根 / data 目录 / ensure_dirs / cleanup_data
│   │   ├── adb.py  network.py  targets.py  tools.py
│   ├── core/                        # 基础设施（仅依赖 config）
│   │   ├── result.py                #   统一标准返回 {"success","data","error"}
│   │   ├── runner.py                #   Windows 子进程执行器（decode/creation_flags 为公开助手）
│   │   ├── adb.py                   #   ADB 执行器（设备自动探测/root 拼接）
│   │   ├── io.py                    #   流式 IO 原语（分块读取/哈希/尾部读取）
│   │   ├── logger.py                #   轮转日志（RotatingFileHandler）
│   │   └── runtime.py               #   frozen/源码 双态路径解析
│   ├── collection/                  # 【数据采集】
│   │   ├── filesystem.py  logcat.py  traffic.py  frida.py
│   │   ├── logcat_buffer.py         #   有界环形缓冲（deque，防内存随采集时长增长）
│   │   └── backup.py  repack.py  provider_probe.py
│   ├── device/                      # 【设备控制与交互】
│   │   ├── lifecycle.py  intent.py
│   │   └── ui/                      #   UI 子包（tree/nodes/gesture/input/screenshot/
│   │                                #            waits/assertion/flutter/util）
│   ├── detection/                   # 【静态检测器】
│   │   └── static.py  fingerprint_apk.py  manifest.py  storage.py  webview.py
│   │       network.py  crypto.py  privacy.py  secrets.py  patterns.py
│   │       anti_analysis.py  masvs_checks.py
│   ├── intelligence/                # 【研判 · 验证 · 探索】
│   │   └── ai_triage.py  cve_match.py  explore.py  verify.py
│   │       batch_triage.py  custom_rules.py  masvs_coverage.py
│   ├── orchestration/               # 【编排层】common/static_audit/dynamic_audit/batch
│   └── server/                      # 【HTTP 服务层】（禁被其它层反向依赖）
│       ├── app.py                   #   FastAPI 组装器（111 路由 + Bearer 鉴权）
│       ├── jobs.py                  #   长任务线程池（JOB_POOL_SIZE + ADB 并发信号量 + TTL）
│       ├── deps.py                  #   共享依赖（require_auth / _call / _merge_options）
│       └── routers/                 #   按域拆分：lifecycle/ui/ipc/fs/frida/traffic/
│                                    #   logcat/static/manifest/detect/explore/intelligence/
│                                    #   verify/audit/targets/collection/system
├── resources/                       # 随包资源（打进 exe，不依赖源码树）
│   ├── mitm_addon.py                # mitmdump 流量落盘插件
│   ├── mitm_rewrite.py              # mitmdump 请求/响应改写插件（规则热更新）
│   └── masvs_controls.yaml          # MASVS 控制目录
├── packaging/                       # 打包（PyInstaller onedir + 重依赖进程隔离）
│   ├── secdroid.spec
│   └── build.ps1
├── benchmarks/                      # 性能基准脚本与采样结果
├── tools/                          # 辅助工具（frida-server 部署 / 依赖检查 / 并行审计）
├── references/api.md                # 接口参考
├── tests/{unit,integration}/        # 测试（markers: unit / integration / device）
└── data/                           # 运行产物（可用 A2_DATA_DIR 迁出；
                                    # 最终报告由上层 Agent 依据 findings 产出）
```

## 9. 合规声明

本工具仅供**授权安全研究、教学与论文实验**使用，目标对象限于自有或已获授权的
应用与测试环境。使用者对自身行为承担全部责任。
