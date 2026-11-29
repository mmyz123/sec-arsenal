# SpawnWindow 命令证据图流水线（2026-09-26 实战固化）

适用：adb/CLI 类漏洞证据——开「Windows PowerShell」窗口、命令以 `PS C:\...>` 输入行回显、真实输出、截图→标注→回填 vulbox 草稿。可直接复用已验证脚本：`<USERPROFILE>\Documents\_evid\lc42130\`（`spawn_evidence.py` / `make_ann_r22.py` / `reupload_tight.py` / `repair_24.py` / `save_exact.py`），换目标时只改 FIGS/MAP 与路径。

## 硬规则（每条都是实测踩坑换来，违反必返工）

1. **开窗必须 `wt -M` 启动即最大化**：默认窗格 ~30 行，输出稍长就把输入行滚出视口；程序化 MoveWindow/ShowWindow 事后 resize **窗格不重排**（帧变大内容仍 770px），早/延迟 resize 均无效。做法：`control_ps.ps1 -SpawnWindow -NoClose` 生成 run.ps1 → 关首窗 → `wt.exe -M -w new -p "Windows PowerShell" powershell.exe -NoExit -ExecutionPolicy Bypass -File <run.ps1>` 重开（命令须幂等/只读）。
2. **输出体量先离线预算**：终端行距 ~24px、最大化视口 ~40 行。`Select-Object -First N` 限的是**对象数**不是行数（`Select-String -Context 0,6` 每个 MatchInfo 渲染 7 行）——先在本地对存盘输出预演行数再定 N。
3. **root 前置**：拉起未导出组件类 PoC 需 `adb root`（uid 2000 会 SecurityException not exported）；报告正文若写"设备已 root"，采集时必须处于 root 态。
4. **标注窄框**（用户固化默认）：竖向内收 `y0+4..y0+21`（高 ~17px）+ 横向外扩 3px + `stroke=2`；禁 OCR bbox 外扩 6px+描边 4 的大框。OCR 行级坐标用 RapidOCR 落盘 JSON，**只取关键字段**（startswith 匹配输出行，勿匹配到含同关键词的输入命令行）。
5. **回填防错三件套**：
   - PROBE 判"新上传"必须用**未知 src 集合过滤**（write_body 重写后 wangEditor 会剥 `data-baked`，旧图会被误认成新图回填错位）；
   - 替换定位用**前文锚点**（"…："后第一个 `<p><img></p>`），不用 src 匹配（src 会变）；
   - 每次 write_body 后**校验 imgs 张数 +1**，多出即按锚点删错位副本（wangEditor 异步插图会重复插入）。
6. **预存按钮**：按去空格文本 `==='预存'` 精确匹配（§form_mechanics 已固化），点击后 **0.4s 间隔轮询 toast ~12s**（antd message 存活期短）。
7. **断言与选框只认输出行**（2026-09-26 fig5 实测）：`AssertPattern`/标注匹配**不得用输入回显里也包含的词**——输出缺失时 assert 会误 PASS 且框住输入行；输出特征要带上下文（如 `class="android.webkit.WebView"` 带引号，输入行里是单引号包着不匹配）。OCR 合并换行续行时 gap 须 `0 <= gap < 10`（不设下限会把标题行等上方行并进来出巨框）。run.ps1 现以 `. Invoke-Echo` 点源执行（2026-09-26 修复 control_ps.ps1 作用域 bug），`$f = '...'` 等变量赋值跨命令持久。
8. **开工先 precheck（2026-09-26 R23 复盘）**：盲目开采会浪费整轮截图。开工前确认四件事，任一不过即停：① MuMu 在线（`adb devices` 含 `127.0.0.1:16384`，无则 SecDroid `mumu_launch`）；② `adb root` 后 `id -u` 为 `0`（未导出组件 PoC 必现 SecurityException）；③ 反编译源文件存在且已复制到中性路径（见规则 10）；④ `control_ps.ps1 -SpawnWindow` 就绪（窗口标题须为原生「Windows PowerShell」、输入行回显）。
9. **报告 `<pre>` 与画面逐字对齐（2026-09-26 R23 复盘）**：截图命令的源文件、行号（`Skip`/`First`）、截断管道（`-First N`）必须与报告 `<pre>` 完全一致，重渲染前先 diff 报告 `<pre>` 与真实源。fig7 曾把 `onPageFinished` 所在文件误写 f.java（实际在 e.java 144-154 行），截图与正文须同步修正；ga/a.java、z9/a.java 调用点行号也须核实。dumpsys 全量 filter 组数、`query-activities` 输出行数超视口时，截断管道与报告"前 N 处"说法须同数。
10. **中性路径 + 成品固定目录（2026-09-26 R23 复盘）**：反编译源复制到 `Documents/lecheng_src/sources/...`（与原始 md5 一致），截图命令里引用中性路径，避免暴露 `WorkBuddy/<日期>/` 工作区路径。成品图统一落 `_final_<批次>/`，核查临时图落 `_inspect_<批次>/`，勿把成品与临时散落两层目录。
11. **`-Commands` 内容纯 ASCII + 源码行用 `#` 注释呈现（2026-09-27 O-9 复盘）**：control_ps 用 `ASCIIEncoding` 落盘 run.ps1，`-Commands` 传中文必乱码；且 `Invoke-Echo` 对每条命令 `Invoke-Expression`——源码/含反引号、`${}`、`&` 的行直接当命令会执行报错，必须以 `#` 注释呈现（既逐字显示又不执行）。取景只呈现**真实源码片段（带 `#` 注释窄框）当作证据**，不要渲染成「复现步骤 Step 1/2/3」指引图——步骤指引写进报告正文；禁 `Get-Content 本地路径` 式呈现（暴露本地环境、对审核员无复现价值）；复杂命令数组写驱动 .ps1（内容一律单引号字符串，防 `$`/反引号被外层展开）再调用。

12. **证据图必须是真实证据，禁止「指令式」PowerShell 截图（2026-09-27 O-9 复盘）**：只有当 PowerShell 本身就是复现 / 取证的执行介质（确实在 PowerShell 里执行了命令并产出输出）时，才开「Windows PowerShell」窗口截图。若复现是浏览器侧操作（DevTools / Network / 页面交互），**不得开 PowerShell 窗口伪造「复现指引」图**——应要么截取真实浏览器证据（DevTools 源代码 / Network 请求响应），要么把步骤写成报告正文文字。凡「图的作用只是告诉审核员要干什么」的，一律改为文字步骤，不截图。涉及实时浏览器操作（登录、点选、DevTools 截图）按 §0.6 交用户动手，Agent 不代操作、不伪造。

## 流程（一次跑通）

```
① SecDroid 环境就绪（mumu_status → mumu_launch → reconnect_adb；stay_on_while_plugged_in 7）
② spawn_evidence.py：wt -M 开窗跑命令 → PrintWindow 截图（OCR 断言 AssertPattern）
③ 标注门控：vb.py annotate --img <shot> --spec <spec.json> --out-ann <ann> --out-img <out>
   （spec 驱动：boxes 按 contains/startswith 匹配 OCR 行自动出窄框 + notes 图注；内置 annotate+verify）
④ 回填：vb.py dump / write（组稿带 <p>PH_N</p> 占位）→ vb.py bake --map "PH_1=a.png;..."
⑤ vb.py save → vb.py draftbox → reload-check（服务端重载权威校验）
```

> **单张重试 / OCR 缓存失效（2026-09-26 R23 复盘）**：某张采集或标注失败可单张重跑采集/标注脚本（传入单图名），不必整批重来；**重采图后必须 `rm` 对应 `ocr_lines.json` 再跑标注**——否则标注会基于旧图（R23 fig2 从 5 组改 4 组后缓存未清导致误标）。

> ③④⑤ 已并入 `scripts/vb.py`（用法见 SKILL.md 资源表）；②依赖 VulnShot 的 `control_ps.ps1`（`-Maximized` 待 R23 落地前用 spawn_evidence.py 的关窗重开法）。
