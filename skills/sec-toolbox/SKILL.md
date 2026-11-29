---
name: "sec-toolbox"
description: "网安工具调度器：一句话说要干什么，自动匹配最合适的 C:\\Tools CLI 工具并安全运行（检测模式优先、限速、WAF 防拦截、输出落地）。工作流中需要 CLI 工具时统一转交本 skill；也可单独调用。内置「工具 vs secbrowser 决策原则」与 skill 协作路由，token 友好。"
status: active
version: "v1-sec-toolbox"
date: "2026-08-25T11:45:00.000Z"
---
**执行契约（照 sec-workflow 执行）**：本 skill 在 `sec-workflow` 统一编排下加载（路由索引见其 §3.2 / `references/skill-registry.md`）。本 skill 不重复路由/合规/防幻觉规则——相关纪律以 `sec-workflow`「安全测试准则」与「§4 防幻觉」为准。**其中的命令/载荷/工具调用块均须原样使用，禁止擅自改动 flag/参数/工具**（确需调整须先对照 sec-workflow §3.3）。涉及落库 finding 时须对照对应专项 playbook 的 checklist / CWE·OWASP 口径，输出对齐 `sec-report` schema。


# sec-toolbox · 网安工具调度器

> 定位：**所有网安 CLI 工具的统一入口**。你（或工作流）说「要干什么」，本 skill 解析意图 → 选工具 → 套命令模板 → 安全执行 → 引用真实输出。
> 不抢浏览器活（那归 `secbrowser-agent`），不抢资产枚举（归 `sec-recon`），不抢报告（归 `sec-report`）。

> **执行纪律（防幻觉/防自创）**：命令模板**原样使用，仅替换占位符** `URL`/`HOST`/`SERVICE`/`WORDLIST`/`TOKEN`/`TARGET`/`FILE`/`CODE`/`N`(网卡序号)；**禁止自增/自删 flag、禁止自换工具、禁止凭记忆拼命令**——需要本表未覆盖的用法，去 §2.1 找对应模板，找不到就说明「无模板」并按 §3 降级，不许自行发挥。缺 exe 不换同类工具、不硬刚：转 secbrowser 原生 RPC 按 playbook 验证，或 Python 兜底（仅 4 类：业务链/响应语义/环境校验/JS签名）并注明原因。结论只来自工具真实 stdout/stderr，未跑不写结论。

---

## 0. 何时调用本 skill
- 用户说：「爆破 X / 检测 X 注入 / 破解这份 hash / 抓 X 的包 / 看看 X 暴露了什么 …」
- `sec-workflow` 进入「需要 CLI 工具」分支（见下方 §1 工具优于浏览器的场景）
- 任何需要 C:\Tools 专用工具、且 secbrowser 性价比低的场景

---

## 1. 何时用工具而非 secbrowser（决策原则）
> **用工具**：高并发/批量/字典驱动、纯命令行协议(抓包)、需系统级权限(逆向/固件)、浏览器做不到的(抓包/APK 逆向/固件提取/离线哈希破解)。
> **用 `secbrowser-agent`**：需真实登录态、验证码/滑块人工、前端 JS 动态渲染 DOM、多步业务串联、XSS 浏览器行为验证、需会话的改包重放。
> 具体「意图 → 工具 → 命令模板」映射见 §2，本节约原则、不重复列工具。

---

## 2. 意图 → 工具 路由表（核心）
> 占位符：`URL`(含协议全路径) `HOST`(ip/域名) `SERVICE`(ssh/rdp/ftp/mysql…) `WORDLIST` `TOKEN`(JWT) `N`(网卡序号) `FILE` `CODE` `TARGET`
> **调用形式（硬性）**：`X.bat` / `X.exe` 是 `C:\Tools` 下的包装器，**必须带扩展名**——Git Bash 里裸写 `hydra`/`sqlmap`/`hashcat` 会 `command not found`。
> **URL 含 `&` 时禁用 `.bat`**：`.bat` 里的 `%*` 不保留引号，cmd 会把 `&` 当命令分隔符（报 `'submit' 不是内部或外部命令`）。接 URL 的参数一律走 `python "C:\Tools\xxx.py"` 直调（sqlmap / jwt_tool 见 §2.1.1、§2.1.7）；`.exe` 包装器不受影响。
> `WORDLIST` 默认取 `C:\Tools\wfuzz-master\wordlist\general\common.txt`（951 行），大字典换同目录 `big.txt`。
> 所有命令输出落地 `tmp/`。检测模式默认；红级需用户确认。

| 意图关键词 | 首选 | 命令模板 | 必带/模式 | 风险 |
|---|---|---|---|---|
| SQL注入检测 | sqlmap | `python "C:\Tools\sqlmap\sqlmap.py" -u "URL" --batch --level=1 --risk=1 --output-dir=tmp/sm` | **仅证明注入存在**：`--output-dir`必带；**严禁**`--dump`/`-D -T -C`/`--columns`/`--schema`/`--sql-query`/`--sql-shell`/`--os-shell`/`--file-read`/`--file-write` 等读/改/删库操作；**删数据绝对禁止** | 黄 |
| XSS fuzz | dalfox | `dalfox.exe scan "URL" --rate-limit 5 -o tmp/xss.txt` | `--rate-limit`限速；命中只算候选，终判回 secbrowser | 黄 |
| 目录/接口爆破 | ffuf | `ffuf.exe -u URL/FUZZ -w WORDLIST -t 20 -fc 404 -o tmp/ffuf.json` | `-t`线程 `-fc`过滤；与 extractEndpoints 互补，通用词表覆盖不到业务端点 | 黄 |
| 配置错误/暴露面/默认凭证 | nuclei | `nuclei.exe -u URL -tags misconfig,exposure,default-login -rl 5 -c 3 -o tmp/nu.txt`（批量：`-l targets.txt`） | `-tags` 收窄必带；**不用 CVE 模板**（组件已知漏洞转 `sec-fingerprint`）；命中只算候选 | 黄 |
| 弱口令(单服务) | hydra | `hydra.bat -L users.txt -P pass.txt -t 4 -o tmp/hydra.txt SERVICE://HOST` | `-t 4`；确认无锁定策略 | 红(需确认) |
| 端口/服务扫描 | fscan | `fscan.exe -h HOST -nobr -nopoc -time 3 -o tmp/fscan.txt` | `-nobr` `-nopoc` 必带（禁爆破/禁 POC）；授权才开爆破参数 | 红(需确认) |
| JWT 解析/攻击 | jwt_tool | `jwttool.bat "TOKEN" -M at` | `-M at` 全测；伪造后需 `-t` 打目标才成证据 | 绿 |
| 哈希破解 | hashcat | `hashcat.bat -m 1000 -a 0 hash.txt WORDLIST --force -o tmp/h.txt` | 仅本地已获 hash；`-m` 类型必对应 | 绿 |
| 流量抓包 | tshark | `tshark -i N -w tmp/cap.pcapng -a duration:60` | 只读不注入；网卡序号先 `tshark -D` | 绿 |
| APK逆向 | jadx | `jadx.bat -d tmp/apk_out target.apk` | 输出临时目录；安卓流直调 | 绿 |
| 固件提取 | binwalk | `binwalk.bat -e -C tmp/fw firmware.bin` | `-C` 指定提取目录 | 绿 |
| CVE/exp 检索 | searchsploit | `searchsploit.bat "CVE-2021-44228"` | 只检索不执行 exp | 绿 |
| 编解码(Base64/Hex) | cai-tools | `cai-tools.bat decode64 "..."` / `cai-tools.bat decodehex "..."` | 离线 | 绿 |
| 二进制字符串提取 | cai-tools | `cai-tools.bat strings "FILE" 6` | 离线（Windows 无原生 strings，核心价值） | 绿 |
| Python 代码执行 | cai-tools | `cai-tools.bat exec "CODE"` | 仅授权目标/自用代码，禁执行来源不可信脚本 | 黄 |

> exe 缺失 → 不替换工具、不硬刚：转 secbrowser 原生 RPC 按 playbook 验证，或进入 Python 兜底（仅 4 类：业务链/响应语义/环境校验/JS签名），并注明原因。

---

## 2.1 常用功能模板（按工具，flag 均已对齐本机二进制）

### 2.1.1 sqlmap（`python "C:\Tools\sqlmap\sqlmap.py"`）
| 场景 | 模板 |
|---|---|
| GET 参数检测 | `python "C:\Tools\sqlmap\sqlmap.py" -u "URL" --batch --level=1 --risk=1 --output-dir=tmp/sm` |
| POST 表单/JSON | `python "C:\Tools\sqlmap\sqlmap.py" -u "URL" --data="u=1&p=2" --batch --level=1 --risk=1 --output-dir=tmp/sm` |
| 带 Cookie/自定义头 | `python "C:\Tools\sqlmap\sqlmap.py" -u "URL" --cookie="SID=xxx" --headers="X-Forwarded-For: 127.0.0.1" --batch --level=2 --risk=1` |
| 原始请求文件（浏览器导出最准） | `python "C:\Tools\sqlmap\sqlmap.py" -r tmp/req.txt --batch --level=3 --risk=1` |
| 指定注入点/DBMS/技术 | `python "C:\Tools\sqlmap\sqlmap.py" -u "URL" -p id --dbms=mysql --technique=BEU --batch` |
| 批量 URL 文件 | `python "C:\Tools\sqlmap\sqlmap.py" -m tmp/urls.txt --batch --level=1 --risk=1` |
| 表单自动探测 | `python "C:\Tools\sqlmap\sqlmap.py" -u "URL" --forms --batch --level=2 --risk=1` |
| WAF 变形编码 | `python "C:\Tools\sqlmap\sqlmap.py" -u "URL" --tamper=space2comment,between --batch --delay=1` |
| 只测注入参数特征（不取数据） | `python "C:\Tools\sqlmap\sqlmap.py" -u "URL" --batch --fingerprint` |
> 用直调形式而非 `sqlmap.bat`：URL 普遍带 `&`，经 `.bat` 会被 cmd 拆断。URL 无 `&` 时才可用 `sqlmap.bat`。
> 上限仍是「证明存在」：`--technique` 只用 `B/E/U`（布尔/报错/联合）；`--tamper` 仅用于正常测试被 WAF 误杀时的编码变形。
> 入口缺损时从 `C:\Tools\sqlmap_fix\sqlmap-master`（同版本 1.10.8.55）整目录补齐后再跑。

### 2.1.2 dalfox（`dalfox.exe scan`）
| 场景 | 模板 |
|---|---|
| 单 URL 反射扫描 | `dalfox.exe scan "URL" --rate-limit 5 -o tmp/xss.txt` |
| 指定参数 + 延迟 | `dalfox.exe scan "URL" -p q --delay 300 --workers 2` |
| POST 表单 | `dalfox.exe scan "URL" -d "q=test&submit=1" --rate-limit 3` |
| 登录态（Cookie/Header） | `dalfox.exe scan "URL" --cookies "SID=xxx" --headers "X-Token: xxx"` |
| 盲打 XSS（OOB 回调） | `dalfox.exe scan "URL" -b "https://OOB-CALLBACK"` |
| 自定义 payload | `dalfox.exe scan "URL" --custom-payload tmp/px.txt --only-custom-payload` |
| 只看可利用结论 | `dalfox.exe scan "URL" --only-poc v,r -S` |
| WAF 自适应规避 | `dalfox.exe scan "URL" --waf-evasion --rate-limit 2` |
| JSON 落盘供复验 | `dalfox.exe scan "URL" -f json -o tmp/xss.json` |
> `--rate-limit` 单位 req/s；`--delay` 单位毫秒；`--only-poc` 取值 `v/r/a/i`。**命中时退出码为 1**（不是报错），判读看 `-o` 文件里的 `[POC][V]` 行。

### 2.1.3 ffuf（`ffuf.exe`）
| 场景 | 模板 |
|---|---|
| 目录/文件枚举 | `ffuf.exe -u URL/FUZZ -w WORDLIST -t 20 -fc 404 -o tmp/ffuf.json` |
| 加扩展名 | `ffuf.exe -u URL/FUZZ -w WORDLIST -e .php,.bak,.zip,.txt -fc 404` |
| 递归（URL 须以 FUZZ 结尾） | `ffuf.exe -u URL/FUZZ -w WORDLIST -recursion -recursion-depth 2` |
| vhost 枚举 | `ffuf.exe -u http://HOST/ -H "Host: FUZZ.TARGET" -w tmp/subs.txt -fs 0` |
| 参数名爆破 | `ffuf.exe -u "URL?FUZZ=1" -w tmp/params.txt -ac` |
| POST JSON fuzz | `ffuf.exe -u "URL" -X POST -H "Content-Type: application/json" -d "{\"k\":\"FUZZ\"}" -fr "error"` |
| 按原始请求 fuzz | `ffuf.exe -request tmp/req.txt -request-proto https -w tmp/params.txt` |
| 自动校噪（滤掉同尺寸噪声） | 任意模板追加 `-ac` |
| 限速（秒级延迟 / 每秒请求数） | 追加 `-p 0.1-0.5` 或 `-rate 10` |
> `-p` 单位是**秒**（`0.1` 或 `0.1-2.0`），不是百分比；`-fs` 按响应体积过滤，`-fw` 按词数。

### 2.1.4 nuclei（`nuclei.exe`）
| 场景 | 模板 |
|---|---|
| 配置/暴露/默认凭据（本 skill 唯一用途） | `nuclei.exe -u URL -tags misconfig,exposure,default-login -rl 5 -c 3 -o tmp/nu.txt` |
| 再排除危险/组件类 | 追加 `-etags cve,rce,dos,fuzz` |
| 批量目标 | `nuclei.exe -l targets.txt -tags misconfig,exposure -rl 5 -c 3 -o tmp/nu.txt` |
| 只跑指定模板 | `nuclei.exe -u URL -t "<USERPROFILE>\nuclei-templates\http\exposures\..." -rl 5` |
| 严重度筛选 | 追加 `-s info,low` |
| 带登录态 | 追加 `-H "Cookie: SID=xxx"` |
| JSONL 导出 | 追加 `-jle tmp/nu.jsonl` |
| 查可用 tags | `nuclei.exe -tgl` |
> 模板库在本机 `<USERPROFILE>\nuclei-templates`。该 tags 组合实测加载约 2300 个模板，`-rl 5 -c 3` 打单目标要十几分钟——授权目标放宽到 `-rl 20 -c 10`，或再细分 `-tags` 收窄。**禁用 CVE 利用模板**：组件已知漏洞不属 SRC 通用收录，且属红级利用，转 `sec-fingerprint` 只做指纹→版本匹配。

### 2.1.5 hydra（`hydra.bat`）
| 场景 | 模板 |
|---|---|
| 单账号口令验证 | `hydra.bat -l USER -p PASS SERVICE://HOST -s PORT -o tmp/hydra.txt` |
| 双字典（默认首选） | `hydra.bat -L users.txt -P pass.txt -t 4 -f -o tmp/hydra.txt SERVICE://HOST` |
| 空密码/同名/反序 | 追加 `-e nsr` |
| 多主机 | `hydra.bat -L users.txt -P pass.txt -M tmp/hosts.txt -t 4` |
| 组合字典（login:pass 单行） | `hydra.bat -C tmp/combos.txt -t 4 SERVICE://HOST` |
| HTTP 表单 | `hydra.bat -l admin -P pass.txt HOST http-post-form "/login:user=^USER^&pass=^PASS^:F=incorrect"` |
| JSON 结果 | 追加 `-o tmp/hydra.json -b json` |
| 防锁低速 | 用 `-t 2 -w 3 -c 5` 替代默认并发 |
| 查服务模块参数 | `hydra.bat -U SERVICE` |
> 默认并发 16 会打锁账号：**始终显式 `-t`**。`-f` 命中即停，避免继续冲刷。

### 2.1.6 fscan（`fscan.exe`）
| 场景 | 模板 |
|---|---|
| 存活探测 | `fscan.exe -h HOST -m icmp -o tmp/fscan_alive.txt` |
| 指定端口（禁爆破禁 POC） | `fscan.exe -h HOST -p 80,443,8080,3306 -nobr -nopoc -time 3 -o tmp/fscan.txt` |
| C 段常规端口 | `fscan.exe -h 192.168.1.0/24 -nobr -nopoc -time 3 -o tmp/fscan.txt` |
| 主机文件 | `fscan.exe -hf tmp/hosts.txt -nobr -nopoc -o tmp/fscan.txt` |
| 指定插件/模式 | `fscan.exe -h HOST -m web -nobr -nopoc` |
| 列可用插件 | `fscan.exe -list-plugins` |
| URL 模式（单 Web 目标） | `fscan.exe -u "URL" -nobr -nopoc` |
| 调线程/超时 | 追加 `-t 200 -time 3` |
> `-h` 是**主机**不是 help（help 用 `-help`）。`-nobr`/`-nopoc` 是红线必带；只有用户明确授权爆破才可去掉 `-nobr` 并配 `-user`/`-pwd`。

### 2.1.7 jwt_tool（`jwttool.bat`）
| 场景 | 模板 |
|---|---|
| 解码看 header/payload | `jwttool.bat "TOKEN"` |
| 全量攻击面审计 | `jwttool.bat "TOKEN" -M at` |
| alg:none 伪造 | `jwttool.bat "TOKEN" -X a` |
| 空签名伪造 | `jwttool.bat "TOKEN" -X n` |
| 弱密钥字典破解 | `jwttool.bat "TOKEN" -C -d "C:\Tools\jwt_tool\jwt-common.txt"` |
| 指定密钥验证 | `jwttool.bat "TOKEN" -C -p SECRET` |
| 篡改 claim 并重签 | `jwttool.bat "TOKEN" -T -S hs256 -p SECRET` |
| 注入 claim 并重签 | `jwttool.bat "TOKEN" -I -pc role -pv admin -S hs256 -p SECRET` |
| 伪造后回打目标验权限 | `jwttool.bat "TOKEN" -X a -t "URL" -rc "SID=xxx" -cv "Welcome"` |
| 验签 | `jwttool.bat "TOKEN" -V -pk pub.pem` |
> 入口是 `jwt_tool.py`（依赖装在 WorkBuddy 托管 venv，`jwttool.bat` 已指向它）。`-t` 回打的 URL 若含 `&`，改直调 `<USERPROFILE>\.workbuddy\binaries\python\envs\default\Scripts\python.exe "C:\Tools\jwt_tool\jwt_tool.py" ...`（理由同 §2 调用形式）。伪造只是候选，**必须 `-t` 打到目标看响应差异**才算越权证据。

### 2.1.8 hashcat（`hashcat.bat`）
| 场景 | 模板 |
|---|---|
| 字典攻击（示例 NTLM） | `hashcat.bat -m 1000 -a 0 hash.txt WORDLIST --force -o tmp/h.txt` |
| 字典 + 规则 | `hashcat.bat -m 0 -a 0 hash.txt WORDLIST -r "C:\Tools\hashcat-7.1.2\rules\best66.rule" --force -o tmp/h.txt` |
| 掩码暴力 | `hashcat.bat -m 0 -a 3 hash.txt ?a?a?a?a?a?a --force -o tmp/h.txt` |
| 字典 + 掩码组合 | `hashcat.bat -m 0 -a 6 hash.txt WORDLIST ?d?d --force -o tmp/h.txt` |
| 增量长度 | 追加 `--increment --increment-min 4 --increment-max 8` |
| 查看已破解 | `hashcat.bat -m 1000 hash.txt --show` |
| 会话保存/恢复 | 追加 `--session s1`；恢复用 `--restore` |
| 进度与状态 | 追加 `--status --status-timer 10` |
> 必须经 `.bat`（会 `cd` 进安装目录，否则 `OpenCL` 相对路径报错）。仅破解**已合法获取**的 hash（泄露文件/源码硬编码/本机导出）。

### 2.1.9 tshark（`tshark`）
| 场景 | 模板 |
|---|---|
| 列网卡（先取 `N`） | `tshark -D` |
| 限时抓包 | `tshark -i N -w tmp/cap.pcapng -a duration:60` |
| 只抓目标流量 | `tshark -i N -f "host HOST and tcp port 443" -w tmp/cap.pcapng -a duration:60` |
| 限包数 | 追加 `-c 500` |
| 读包提取 HTTP 请求 | `tshark -r tmp/cap.pcapng -Y "http.request" -T fields -e http.host -e http.request.uri` |
| 提取响应码 | `tshark -r tmp/cap.pcapng -Y "http.response" -T fields -e http.response.code` |
| 跟随 TCP 流还原明文 | `tshark -r tmp/cap.pcapng -z follow,tcp,ascii,0 -q` |
> 只读不注入；抓包仅在授权环境（本机/靶场/自有 App 调试）。

### 2.1.10 jadx（`jadx.bat`）
| 场景 | 模板 |
|---|---|
| 全量反编译（源码+资源） | `jadx.bat -d tmp/apk_out target.apk` |
| 只要源码 | `jadx.bat -d tmp/apk_src -r target.apk` |
| 只要资源 | `jadx.bat -d tmp/apk_res -s target.apk` |
| 去混淆 | 追加 `--deobf` |
| 显示反编译异常代码（便于找混淆点） | 追加 `--show-bad-code` |
| 内存不足/崩溃时降并发 | 追加 `-j 1` |
| 导出 gradle 工程 | 追加 `-e --export-gradle-type auto` |
> 反编译后按「组件/端点/密钥」检索：`strings`+grep 定位 `http(s)://`、`AKID`、`secret`、`exported="true"`。

### 2.1.11 binwalk（`binwalk.bat`）
| 场景 | 模板 |
|---|---|
| 签名扫描（不提取） | `binwalk.bat firmware.bin` |
| 自动提取 | `binwalk.bat -e -C tmp/fw firmware.bin` |
| 递归提取（套娃） | `binwalk.bat -e -M -C tmp/fw firmware.bin` |
| 熵分析（定位加密/压缩段） | `binwalk.bat -E firmware.bin` |
| 只看文件系统 | `binwalk.bat -y filesystem firmware.bin` |
| 列支持的签名 | `binwalk.bat -L` |
| JSON 结果落盘 | 追加 `-l tmp/bw.json` |
> 提取目录用 `-C`（不是 `-o`）；提取后转 `jadx`/`strings`/`ghidra` 类工具继续。

### 2.1.12 searchsploit（`searchsploit.bat`）
| 场景 | 模板 |
|---|---|
| 关键词检索 | `searchsploit.bat "apache 2.4"` |
| 按 CVE 检索 | `searchsploit.bat -c 2021-44228` |
| 只看标题（降噪） | `searchsploit.bat -t "tomcat"` |
| 精确匹配 | 追加 `-e` |
| JSON 导出 | `searchsploit.bat "jenkins" -j > tmp/exp.json` |
| 外链（去 Exploit-DB 看原文） | 追加 `-w` |
| 复制 PoC 到本地（不执行） | `searchsploit.bat -m EDB-ID` |
| 翻页 | 追加 `-o 20` |
> `-o` 是**偏移量整数**不是输出文件，导出必须用重定向。复制下来的 PoC 只读不跑；要验证须在授权靶场自行改写。

### 2.1.13 cai-tools（`cai-tools.bat`）
| 场景 | 模板 |
|---|---|
| Base64 解码/编码 | `cai-tools.bat decode64 "aGVsbG8="` |
| Hex 解码 | `cai-tools.bat decodehex "68656c6c6f"` |
| 从文件提取可读字符串 | `cai-tools.bat strings "FILE" 6` |
| 跑一段 Python（计算/解析） | `cai-tools.bat exec "CODE"` |
| 看子命令 | `cai-tools.bat help` |
> 子命令只有 `exec`/`decode64`/`decodehex`/`strings` 四个；`CODE` 内引号需转义。

---

## 3. 执行 SOP（单独调用或工作流转交都走这套）
1. **解析意图**：从用户原话提取「目标 + 动作 + 隐含风险等级」。
2. **查 §2 路由表**选首选工具；需要具体用法再查 §2.1 对应工具表；命中多个时按风险/准确度择优。
3. **Preflight 自检**（强制）：
   - 授权？localhost 靶场(如 127.0.0.1/pikachu)已授权可测，公网/内网需书面授权；
   - 入口存在？`X.bat`/`X.exe` 是否在 `C:\Tools`（**调用必须带扩展名**）；不存在按 §2 末行降级；
   - 依赖参数齐备？`WORDLIST`/`TOKEN`/`N` 是否已取得真实值，禁止用占位符直接跑；
   - 检测模式？默认只读/只检测；**利用/脱库/爆破=红级，必须用户确认**；
   - **WAF 初探**？先发无害请求判断是否有 WAF/风控（见 §4.1），据此套用 §4.2 防护参数；
   - 限速？外网必须带 `-rl/-rate-limit/-t`；
   - 输出落地 `tmp/`。
4. **运行**：套命令模板（替换占位符），实时引用真实 stdout/stderr。
5. **判读**：基于真实输出给结论；阳性结果**建议转交对应专项 skill** 做二次分析（见 §5）。
6. **未执行不结论**：没跑/没输出，不写「存在/不存在漏洞」。

---

## 4. WAF 感知与安全执行（防止被拦截）

> 本节目标：**避免测试过程被 WAF/风控误伤中断**（限速、降噪、保活、拦截即退避），保证测试完整、不触发业务封禁。涉及"绕过 WAF 利用"属单独授权项，不在本节范围。

### 4.1 执行前 WAF 初探（轻量、必做）
- 发一个**无害**请求（如首页 GET），观察：
  - 响应头：`Server: cloudflare` / `X-CDN-*` / `X-WAF-*` / `cf-ray` / `Set-Cookie` 含 `__cf*` → 疑似 CDN/WAF 前置；
  - 状态码：406 / 419 / 999 / 突然 403 → 疑似拦截；
  - Body：含 `blocked` / `captcha` / `Access Denied` / `security challenge` → 疑似 WAF 拦截页。
- 需精确指纹时转 `sec-fingerprint`（其 CLI 交叉校验）或 secbrowser `recon.fingerprint`。

### 4.2 工具层默认防护参数（在 §2 模板基础上追加）
| 工具 | 追加安全参数 | 作用 |
|---|---|---|
| sqlmap | `--delay=1 --safe-url=URL --safe-freq=2 --random-agent --retries=1` | 降速、保活、随机 UA，避免规则命中后中断 |
| ffuf | `-p 0.1-0.5`（秒级随机延迟）或 `-rate 10` + 降低 `-t` | 平摊请求，规避频率阈值 |
| nuclei | `-rl 3 -c 2`（比默认更保守） | 降低请求速率 |
| hydra | `-t 2`（弱口令本就需低速防锁） | 防账号锁定/封 IP |
| dalfox | `--rate-limit 2 --delay 500` 或 `--waf-evasion` | 二进制限速 + 自适应退避 |
| fscan/通用 | 默认限速，授权才放开 | 防内网风控 |

### 4.3 拦截信号 → 立即退避
出现以下任一：**连续 403/429/Block 页、超时/连接重置激增、验证码频繁弹出** →
1. 立即降并发、增大 `--delay` / `-p` / `-rate-limit`；
2. 暂停 30–60s 再续；
3. 仍持续 → 停止该目标，向用户报告并询问是否调整策略（换源 IP/降低强度/申请白名单）。

### 4.4 假阴性意识
WAF 可能**静默丢弃**测试 payload（返回 200 正常页而非命中），导致工具报"无漏洞"。验证阶段须在 `secbrowser` 内手动重放一次确认，避免漏报。

---

## 5. 与其他 skill 的协作（单一真相源 = sec-workflow §3）
本 skill 是 `sec-workflow` 的「工具执行」子节点，路由/协作以 `sec-workflow` §3 为准，不重复全量索引：编排→`sec-workflow`；浏览器→`secbrowser-agent`；资产枚举→`sec-recon`；指纹→`sec-fingerprint`；报告→`sec-report`；专项漏洞类由 §3.2 加载对应 playbook（playbook 内决定浏览器还是工具）。**执行纪律**：命令模板原样使用仅替换占位符；禁自增 flag/自换工具/自创参数；缺 exe 不换同类工具、不硬刚，转 secbrowser 原生 RPC 按 playbook 验证或 Python 兜底（仅 4 类）并注明原因。

### 5.1 阳性 → playbook 映射（工具出结果后强制走这一步）

> 工具阳性**一律是候选**，不得直接落 finding。按本表转对应专项 playbook，对照其 checklist 二次验证后才算完成（`sec-workflow` §3.3 契约 B）。

| 工具 | 阳性 / 产出 | 转交 |
|---|---|---|
| sqlmap | 确认注入点 | `sqli-sql-injection`；后端为 Mongo/NoSQL → `nosql-injection` |
| dalfox | 反射 / 存储 XSS POC | `xss-cross-site-scripting` |
| ffuf | 新端点 / 新参数 | **不直接产 finding**：回喂资产清单与假设清单（通道 A 素材）；命中备份/配置/源码包 → `insecure-source-code-management` 或 `file-access-vuln` |
| nuclei | `misconfig`/`exposure`/`default-login` | 按命中类分转：暴露面板 → `non-web-targets-methodology`；默认凭证 → `authbypass-authentication-flaws`；目录列表/备份 → `file-access-vuln`；安全头 → `security-headers`；CORS → `cors-cross-origin-misconfiguration` |
| hydra | 弱口令命中 | `authbypass-authentication-flaws` |
| fscan | 开放端口 / 服务 | infra 类资产 → `non-web-targets-methodology`；Web 端口回喂资产清单 |
| jwt_tool | alg none / 弱密钥 / 过期不验 / 伪造成功 | `jwt-oauth-token-attacks`；若属 API 层字段篡改 → `api-auth-and-jwt-abuse` |
| hashcat | 破出明文口令 | `authbypass-authentication-flaws`（弱口令佐证） |
| tshark | 明文传输 / 敏感字段 | 按字段类型转：`privacy-pii-disclosure`（PII 明文）/ `cookie-attributes`（Cookie 缺 Secure·HttpOnly）/ `tls-configuration`（明文协议） |
| jadx | 硬编码密钥 / 敏感逻辑 | 安卓流：`android-insecure-storage` / `android-crypto-misuse`；硬编码凭证 → `authbypass-authentication-flaws` |
| binwalk | 固件内容 / 硬编码凭证 | `non-web-targets-methodology` |
| searchsploit | CVE / exp 命中 | `sec-fingerprint` 做版本比对与可达性验证 |
| cai-tools | 解码 / 字符串提取结果 | 本身不产 finding；解码产物按内容转对应 playbook |

### 5.2 网页流两条通路的选用（与 secbrowser F9 的分工）

| 通路 | 适用 | 约束 |
|---|---|---|
| **F9 `handoff.tool`** | 浏览器已拿到精确请求、只需一次性检测模式取证；**仅 `sqlmap`/`ffuf`/`hydra`** | `target` 可用 `{method,url,headers,body}` 或 `{packetId:N}`；`extra` 是**白名单透传**（hydra 需 `{user,passlist,service}`），自定义词表/超时/额外 flag 传不进去 |
| **本 skill 直调** | 其余 10 个工具；或需要自定义词表 / 自定义输出 / 非默认参数 | 按 §3 SOP 执行，`Skill` 加载本 skill 后取 §2.1 对应模板 |

> **F9 的 `proved` 只证明命令跑通，不等于漏洞成立**——仍须按 §5.1 转 playbook。
> **URL 含 `&` 时不走 `.bat`**：`.bat` 的 `%*` 不保留引号，cmd 会把 `&` 当命令分隔符 → sqlmap / jwt_tool 接 URL 一律直调 `python "C:\Tools\sqlmap\sqlmap.py"`。
> Git Bash 下调用**必须带扩展名**（`hydra.bat` / `dalfox.exe`），裸命令名不可解析。

---

## 6. 防幻觉（总则见 sec-workflow §6）
结论只来自工具真实返回，不臆造状态码/响应/Cookie；「已证实」必附可复现命令+关键输出片段；报错先看 stderr 再降级/兜底；只测授权资产。

---

## 7. 全局约束
- 红级（批量爆破/口令喷洒）**必须用户明确确认**才执行。
- **sqlmap 安全限制（强制）**：仅用于**证明 SQL 注入漏洞存在**，默认 `--level=1 --risk=1` 检测模式；**严禁**拖库/读数据（`--dump`/`-D -T -C`/`--columns`/`--schema`/`--sql-query`/`--sql-shell`/`--os-shell`/`--file-read`/`--file-write`）、**绝对禁止删除数据**；即便红级确认也只到"证明存在"。
- 工具默认检测模式；测试前确认 WAF/风控、全程限速、拦截即退避；测试后清理临时文件；资产枚举全委托 `sec-recon`。
