# 多图批处理与验收门控（实战复盘衍生）

> 本文件为 SKILL.md 的按需参考。**报告需要 3 张以上证据图时必读**。
> 来源：2026-09-19 草稿 42130 重写（10 张带标注图）的实测复盘；2026-09-20 增补**完整门控链**与**多图合并**（VulnShot 新增门控能力）。

## 0. 总览：多图任务的四件事

| # | 事项 | 章节 |
|---|---|---|
| 1 | 批处理上传（别手工循环） | §1 |
| 2 | **验收门控**（先程序化、再抽样看图） | §2 + §2·补 |
| 3 | 编码纪律（`--out` 落盘再 Read） | §3 |
| 4 | 标注一次做对（坐标只能来自 probe/OCR） | §4 / §5 |

## 1. 多图上传：用 `scripts/bake_images.py`，别手工循环

§6.3.1 的 src 回填法原理正确，但**手工逐张操作**（点按钮→上传→取 src→重写正文）每张 4 次 RPC，
10 张就是 40 次 RPC + 固定 `sleep`，且中途任一步失败难以定位。

**改用 `scripts/bake_images.py`**：单个 Python 进程直连 RPC 完成整轮。

```powershell
$PY "scripts/bake_images.py" --manifest "C:/path/manifest.json"
# 退出码 0=全部成功；1=中途失败（已烘焙的图保留，可修完 manifest 续跑）
```

manifest.json（**UTF-8，不要 BOM**）：

```json
{
  "editor_label": "复现",
  "html_file": "C:/path/body.html",
  "images": [
    {"ph": "PH_FLOW",   "file": "C:/path/a_flow.png"},
    {"ph": "PH_BRIDGE", "file": "C:/path/a_bridge.png"}
  ],
  "timeout": 40
}
```

要点：
- `body.html` 里按插图位置留 `<p>PH_FLOW</p>` 占位；脚本按 `images` 顺序逐张替换。
- 脚本用**轮询**等 CDN 回填（`naturalWidth>0` 且无 `data-baked`），替代固定 sleep —— 又快又稳。
- 断点续跑：已烘焙的段落不再含 `PH_`，脚本遇缺失占位会 `SKIP`，可安全重跑。
- **为什么不用 PowerShell 包一层**：实测 PS 5.x 在 here-string 内嵌 Python 时会吞参数/报缺括号，
  且每次 `powershell.exe` 起进程 ~1.5s。纯 Python 直连最省事。

## 2. 验收门控：**先跑 `verify.py`，再看图**

这是本次复盘**最大的 token 浪费点**。

当时为确认标注没压字、没重叠，把 10 张标注图**逐张 Read 进上下文**目视验收。
但 `verify.py` 本来就能程序化检出这类问题：

```powershell
$PY "verify.py" <标注后图> <annotations.json> --out verify.json
```

实测它能报出（2026-09-19 验证）：

| 输出 | 含义 |
|---|---|
| `[#1] 标注边框覆盖第2行: '...'` | **标注压住了正文**（本次手工返工两次的问题）|
| `[#x] 与 [#y] 重叠 N%` | 标注之间互相重叠 |
| `[#x] bbox 超出图像范围` / `label 溢出图界` | 越界 |
| `[#x] 红色标注在深色背景上可能对比度不足` | 配色问题 |
| `[#x] 标签估算溢出图界` | 标签放不下 |

**纪律**：
1. `annotate.py` 出图后**先** `verify.py --out verify.json`，读这个**小 JSON**（通常 <1KB）。
2. `issues` 非空 → 必须改；`warnings` 逐条判断。
3. 只有 verify 通过、且是**首次使用某种版式**时，才 Read 一张图做最终观感确认。
4. 不要为"确认标注好不好看"而逐张看图 —— 那是 verify + 抽样 1 张就够的事。

> 注意：`verify.py` 的遮挡检测依赖 probe 数据；自取 probe 来自输出图时它会提示
> `遮挡检测已跳过（自取 probe 来自输出图...）`。要精确检测，显式传源图的 probe JSON。
> 若目录内混有多图 probe 缓存，请显式传 `--probe <源图>.probe.json`（不要依赖自动匹配；`--no-probe-cache` 可彻底关缓存）。

## 2·补、完整门控链（2026-09-20 新增能力）

`verify.py` 只是第一关。VulnShot 现在还提供**证据包级**门控，多图交付时**建议全部跑一遍**
（命令与参数见 `VulnShot` skill 的 §2.2 与 `references/contracts.md` 一·补）：

```powershell
$VD = "<USERPROFILE>\Desktop\VulnShot"
# 1. 单图标注质量（含 warnings 也判失败）
& $PY "$VD\verify.py" out1.png ann1.json --strict --out verify1.json
# 2. 证明标注区外源像素未被改动（防"改图"质疑）
& $PY "$VD\verify.py" out1.png ann1.json --prove-immutable --source-img shot1.png --out immut1.json
# 3. 证据包完整性（图/标注/清单是否齐全）
& $PY "$VD\integrity_gate.py" "C:\out\evidence"
# 4. 通用合规检查
& $PY "$VD\compliance_gate.py" "C:\out\evidence" --annotations "C:\out\ann1.json"
# 5. 脱敏双向断言（既不漏码也不过度打码）
& $PY "$VD\redact_assert.py" --source raw.txt --annotated redacted.txt
# 6. 报告与证据一致性
& $PY "$VD\report_validate.py" report.json --evidence-dir "C:\out\evidence"
```

**通过标准**：`verify` 的 `ok=true`（`--strict` 下 warnings 也须清空）、`integrity_gate` 无缺件、`compliance_gate` 不 block、`redact_assert` 双向通过、`report_validate` 一致。
**失败即返工，不得"看着差不多就交"** —— 这是本次刻意加入的纪律，专门针对"靠眼睛看图漏检"。

## 2·补二、多图合二为一（可选）

若某几步画面高度相关（如"输入图 + 输出图"），可先合成单图再上传，减少插图数量：

```powershell
& $PY "$VD\compose.py" --images in.png out.png --out step1.png --layout vertical --labels "输入" "输出"
```

多张图共用同一套标注规则时，改走批量渲染（单进程一次渲完，比逐张调 annotate 快）：

```powershell
& $PY "$VD\batch_render.py" --images a.png b.png --annotations ann.json --out "C:\out"
```

> ⚠️ **合成 ≠ 降低要求**：§0.8.8 A（含输入与输出）与 D（标注规范）对合成图**同样适用**；
> `compose` 只是把两张已合格的图并排，**不能**用来掩盖"某张图本身缺输入/缺证据"。

## 3. 编码纪律：`--out` 落盘再 Read

**所有 VulnShot / RPC 工具的产物一律走 `--out <file>` 落盘，再用 Read 读文件。**

反例（本次踩到）：把 `verify.py` 的 stdout 经 `Out-String | Out-File -Encoding utf8` 转存，
中文变成 `鏍囨敞杈规瑕嗙洓` 这类乱码 —— 因为 PowerShell 已按错误编码解码过一遍。
正解：`--out verify.json` 由 Python 直接以 UTF-8 写盘，Read 出来是干净中文。

同理适用于 `probe.py --out`、`annotate.py --out`。

## 4. OCR 坐标：先脚本提取，别整份读

`probe.py <img> --ocr --out x.json` 的产物含**词级 bbox**，终端截图动辄 15KB+ / 数百行。
**不要**把整份 JSON 读进上下文 —— 只需按关键字取几个 bbox：

```python
import json
d = json.load(open(r"x.json", encoding="utf-8"))   # 注意：文件可能带 BOM，用 utf-8-sig
for line in d["lines"]:
    for w in line.get("words", []):
        if "registerHandler" in w["text"]:
            print(w["bbox"], w["text"])
```

对比：整份读 15KB（约 600 行）vs 提取后回 15 行 —— 差一个数量级。

## 5. 标注一次做对的三条硬规矩

来自本次三轮返工的教训：

1. **坐标只能来自 probe/OCR 输出**，不得从外部文本（如 `pkg.txt`）的行号推断 ——
   图上行号与源文件行号无关，本次第一轮全废就是这个原因。
   终端图**必须** `--ocr`：heuristic 模式会把整块终端文字当成一行（实测全屏只出 2 个"行"）。
2. **`rect` 不写 `desc`**：desc 默认画在框上方，会盖住被框的原文。说明统一放图底 `text`
   （红=结论、黄=命令来源）。
3. **浅色底图给 `text` 传 `"bg":"light"`**：默认黑底衬底在白底截图上会让文字发灰不可读。

## 6. 环境前置检查（Android/模拟器类任务）

跑 App 类任务前先确认 VM 真的起来了，否则会在端口上白试半天：

```powershell
& "C:\Program Files\Netease\MuMu\nx_main\MuMuManager.exe" info -v 0   # 看 is_android_started
& "C:\Program Files\Netease\MuMu\nx_main\MuMuManager.exe" control -v 0 launch
```

`is_android_started:false` 时 adb 端口（7555/16384/5555）会全部连接失败。
且 adb 的 `connect` 必须与后续命令**在同一次 shell 调用内**顺序执行（daemon 会重启、丢 TCP 映射）。
