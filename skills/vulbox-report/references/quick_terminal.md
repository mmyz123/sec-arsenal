# 终端证据极简路径（80% 场景）

> 本文件为终端截图类证据的**默认 Read**，替代 `VulnShot` skill 的 `references/annotations.md` + `references/contracts.md`。
> 复杂标注（zoom/裁剪/PII 预设/多图拼接）时再按需读 `VulnShot` 的全量 references。

---

## 三步出证

```
Step 1: 生成 evidence.bat
  python make_evidence_bat.py --cmd "curl ..." --cmd "..." --out evidence.bat

Step 2: 开窗截图
  explorer.exe "evidence.bat"
  # Agent 等待窗口渲染（-Wait 8 -SettleSeconds 3）
  # capture.ps1 截图 → evidence.png

Step 3: 标注+验证
  python pipeline.py --img evidence.png --annotations ann.json --ocr --out pipeline.json
```

## 标注速查（终端场景）

| 目标 | type | locate | 关键字段 |
|---|---|---|---|
| 命令行输入高亮 | rect | line | line=N (probe 输出的 cmdline 行号) |
| 响应内容框 | rect | line | line=N+1 |
| 状态码/错误提示 | badge | line | line=N+1, num="auto" |
| 请求→响应箭头 | arrow | line | tail=line N, tip=line N+1 |

> **红框几何（用户固化 2026-09-26，默认必用）**：窄框——竖向内收（约 `y0+4..y0+21`，高 ~17px）、横向外扩 ~3px、`stroke=2`。终端行距 ~24px，大框（外扩 6px+描边 4）会盖住上下行文字，禁用。

## probe 行号用法

```bash
# 先探行号（默认 heuristic，无需 OCR）
python probe.py evidence.png --out evidence.probe.json

# 查看行号映射
cat evidence.probe.json | python -m json.tool
# 返回 lines[{n, y, x, text, role}]
```

## 关键约束

> **取证规则见 `vulbox-report` §0.8.8**（复现图必须同时含输入与输出、必须直接输原生命令不脚本包装、取证目录与窗口纪律、打码与标注偏好）。本文件只列工具侧技术要点。

- **输入可见**：bat 中 `@echo on`，使 cmd 回显命令行 —— 规则依据见 §0.8.8
- **无路径泄露**：`cd /d "%USERPROFILE%"`，不暴露 WorkBuddy 工作区路径
- **默认标题**：不加 `title` 命令
- **单窗单截**：截完关窗再开，或用 `-NoClose` 复用
