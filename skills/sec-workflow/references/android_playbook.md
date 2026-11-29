# 安卓测试调用手册（sec-workflow 第二部分下沉）

> 本文件是 `sec-workflow` 第二部分「软件测试工作流」的**执行细节**，从主 SKILL.md 下沉而来。
> **主 SKILL.md 只保留编排**：阶段顺序、路由、假设生成门禁、报告契约要点。
> **本文件保留**：secdroid 函数签名、调用代码、环境踩坑、故障兜底——这些是「怎么调」而非「什么时候调」。
> 函数全量签名以 `secdroid` 自身的 `references/api.md` 为准，本文件只列编排中直接用到的。

## 1. Bootstrap（每次会话开头）

```python
import sys, os
sys.path.insert(0, r"<USERPROFILE>\Desktop\SecDroid")
import config
config.ensure_dirs()          # 初始化工作目录（ensure_dirs 在 config 上，不在门面）
import secdroid as A
```

## 2. B 阶段：静态攻击面枚举（离线可跑，实战第一步）

**模式 A — 有 APK（推荐，一把出）**：
- `A.audit_apk(apk_path, options={"stages": ["static"], "pkg": pkg})` → 内部自动指纹+反编译+组件暴露+deeplink+provider+存储+WebView+加密+明文+隐私+AI研判，返回 `data.findings`（已含 `confidence`/`attack_paths`）。

**模式 B — 仅反编译产物（逐项调）**：
- `analyze_exported(manifest_text=...)` → `data["exported"]`（导出组件描述符，底座已自动补全全限定名）
- `list_deeplinks(manifest_text=...)` → `data["deeplinks"]`
- `find_provider_traversal(manifest_text=...)` / `find_provider_sqli(manifest_text=..., sources_dir=...)` / `find_broadcast_risk(manifest_text=...)`
- `detect_webview_issues(sources_dir=...)` / `detect_crypto_misuse(sources_dir=...)` / `detect_cleartext(...)` / `detect_overprivilege(...)` / `detect_insecure_storage(files=...)` → 直接返回 finding 形状
- `fingerprint_apk(apk_path)` / `extract_api_calls(sources_dir)` / `recover_kotlin_names(sources_dir)`

> 组件类五个函数返回**描述符而非 finding**，须按主 SKILL.md §4 报告交接契约包裹成 finding；底座已按 `manifest package` → `build.gradle namespace` → `pkg` 形参自动补全全限定名，调用方无需手工 `_resolve_pkg`。**完整函数签名见 `secdroid` `references/api.md`**，调用前以 `inspect.signature(secdroid.<fn>)` 为准，不凭记忆。

## 3. C 阶段：动态验证（device 可达 + 用户已二次确认）

> **动态前置清单（跑前自检，详见 §5）**：设备已连（`adb devices` 实探 serial，可能漂移）；Frida host 库 + 设备端 server 就绪；mitmdump 就绪 + `push_ca_cert` + 设备已装并信任 CA；未 root 走 `run-as`。依赖缺失（无 jadx/frida/外网）时对应步骤自动降级/返 0 findings，不致命、不伪造。

- **全链路**：`A.audit_apk_dynamic(pkg="com.x", options={"max_steps": 30, "settle_seconds": 1.5})` → 自动 start/设代理/起抓包/UI遍历/取流量/明文+隐私检测/AI研判/主动验证；设备不可达时各步明确 fail/info，不伪造。
- **针对性**：`A.fuzz_intent(component="com.x/.ExportedActivity")` / `A.fuzz_deeplink(deeplink="demo://example.com/x")` / `A.ui_crawl(pkg="com.x", max_steps=20)` / `A.verify_findings(findings)`（无设备自动跳过、不伪造）。
- **Frida 运行时 hook**（绕过客户端本地校验、抓密钥、拦 WebView 桥）：`A.frida_exec_script(package_name="com.x", js_script=<JS 源码字符串>, spawn=False)`。
  > ⚠️ 32 位 App + 高版本 Android 下 Java 桥可能注入失败，见 §5 末条。SSL pinning 场景先用 `A.frida_ssl_pinning_bypass(pkg="com.x", spawn=True)`。签名以 `secdroid` `references/api.md` 为准，调用前 `inspect.signature` 确认，不凭记忆。
- **改包闭环**（前置：设备信任 mitm CA 且 App 无 pinning）：

  ```python
  A.proxy_rewrite_start(rules=[{"match": {"url_contains": "api/order"},
                                 "request": {"set_headers": {"X-Forwarded-For": "127.0.0.1"},
                                             "set_params": {"price": "0.01"}},
                                 "response": {"body_replace": [{"find": r'"code":\d+', "replace": r'"code":0'}]}}],
                         port=8080)
  # 下发 Intent / ui_crawl 触发请求 -> get_traffic 核对改写生效；set_rewrite_rules 可热更新
  ```

- **重放竞态**：`A.replay_request("POST", url, body='{"id":1}', times=5, concurrency=5)` → `rep["data"]["diff"]["identical"] is False` 仅提示"可能非幂等/竞态"，**不判漏洞**。
- **改包规则正确 schema（实测）**：`{"match":{url_contains,method}, "request":{set_headers/set_params/body_replace}, "response":{...}}`；旧 `actions/type` 写法插件不认。`get_traffic` 用增量游标；重放用 `replay_flow(flow_entry)` 而非 `replay_request(flow=)`；清代理 `clear_device_proxy()`。

## 4. AI 研判 + 迭代闭环（用 `ai_summarize.next_steps` 驱动）

```python
tri = A.ai_triage(findings, sources_dir=sources_dir)   # 必须传 sources_dir 才有源码关联
t = tri["data"]
summary = A.ai_summarize(t)                             # 入参是 tri["data"]，不是 tri
MAX_ROUNDS = 3
for _ in range(MAX_ROUNDS):
    steps = A.ai_summarize(t)["data"].get("next_steps", [])
    if not steps:
        break
    for s in steps:                 # s: 自然语言建议
        low = s.lower()
        if "同包利用链" in s:       A.verify_findings(findings)
        elif "导出组件" in s:       A.fuzz_intent(component="com.x/.ExportedActivity")
        elif "webview" in low or "桥接" in s: A.fuzz_deeplink(deeplink="demo://example.com/x", param_templates={"q": "1"})
        elif "密钥" in s or "存储" in s: findings += A.detect_crypto_misuse(sources_dir=sources_dir)["data"]["findings"]
        elif "https" in low or "明文" in s: findings += A.detect_cleartext(sources_dir=sources_dir, manifest_text=manifest_text)["data"]["findings"]
    # 合并去重后回到 ai_triage
```

> `ai_triage` 无 `llm_call` → 走离线启发式兜底，不阻塞；告知用户"未走 LLM 精判"。缺能力（无 jadx/frida/外网）时底座自动降级，不伪造。
>
> **注意**：`ai_summarize.next_steps` 是**底座给的建议**，不是假设来源。假设必须在 B' 阶段（主 SKILL.md §3）由你自己按业务形态产出——底座只看见静态特征，看不见业务语义。

## 5. 环境适配清单（实测踩坑，先读）

- **MuMu 默认未真 root**：`adb shell` 是 uid 2000、`su` 无效；`list_app_files`/`read_file` 主通道失败时自动 `run-as` 兜底（debuggable APK 可用），`data.access_mode` 标注实际通道。
- **设备 serial 会漂移**：MuMu 多端口（实测 16301/16384/7555/5555），`adb devices` 实探为准；底座 `get_serial()` 已自动探测去重。
- **依赖缺失即降级（不致命）**：无 jadx → 自动 apktool（smali+Manifest，无 Java 源码）；两者都缺 → 喂 `sources_dir`+`manifest_text` 走模式 B；无 frida → m5 自动跳过；无外网 → 抓包 findings 为 0。`success=false` 如实转述，不伪造。
- **抓包真 App 端到端前置**：MuMu 需出网 + 设备已装并信任 mitm CA（`push_ca_cert` + 手动安装，debuggable 包免 root 即可信任用户 CA）。仅 HTTP 明文无需 CA；HTTPS 解密必须装 CA 且无 pinning。
- **frida 运行时 hook 兼容坑**：靶机为 32 位 App + 高版本 Android（如 15）时，frida 的 ART/Java 桥可能注入失败（`Java` 始终 undefined，进程级连通正常、`frida-ps -U` 能列进程）。Java 方法级 hook（抓密钥/拦 WebView 桥）跑不起来，需重编 64 位 APK 或改 frida Gadget 重打包。

## 6. 故障与兜底

- 任意函数 `success=false` → **原样转述 error**，不伪造、不自动重试掩盖。
- 无设备/无 APK → 走模式 B 静态，报告标注"动态未验证"。
- 未 root 读不到 `/data/data` → 用 `run-as <pkg>` 拉私有文件后喂 `detect_insecure_storage(files=...)`；不依赖 `list_app_files(root=True)`。
- `ai_triage` 无 `llm_call` → 离线启发式兜底，不阻塞，告知用户。
- 关联要点：`detect_webview_issues` 已带包名；`attack_paths` 偏少先核对导出组件是否补全限定名。

## 7. 实测结论

- `fingerprint_apk(TestVuln.apk)` 从 DEX 字符串提取库版本（`okhttp/3.10.0`），`match_cve` 命中 **CVE-2021-0341**（okhttp <4.9.2，high）+ gson 2.8.5 → CVE-2022-25647。
- 改包/解 HTTPS 前置：设备已装并信任 mitm CA 且无 SSL pinning；有绑定先 `frida_ssl_pinning_bypass`。
- 实战六功能（读 UI 树/点击/填写/读私有文件/抓包/改包/重放）在 MuMu + SecDroid-TestVuln-debug 全跑通；真 App 端到端需 MuMu 出网 + 装 CA。

## 8. CVE 关联（库指纹 → finding）

```python
fp = A.fingerprint_apk(apk)                          # 吃 APK，不是 findings
cve = A.match_cve(fingerprint=fp["data"], online=False)
# 命中并入 findings 的 `cve` 字段
```
