# VulnShot

漏洞证据截图 + 智能标注工具链（CLI，无 GUI 框架）。S1 起采用 `src/` 布局。

## 布局

```
VulnShot/
├── <script>.py           # 根入口垫片（regression/gate/技能文档的路径契约，勿删）
├── src/vulnshot/         # 全部真实实现（包）
│   ├── cli/app.py        # 唯一 CLI 调度入口（进程内直调，不再转发子进程）
│   ├── core/             # 业务逻辑（utils、structured_block；后续 annotator/ocr/…）
│   └── __main__.py       # python -m vulnshot <script>
├── tests/                # pytest + 子进程集成测试
├── benchmarks/           # §10 性能基线（bench.py / baseline.md）
├── packaging/            # PyInstaller .spec（S10）
├── var/                  # 运行时可写数据（.gitignore）
├── pyproject.toml        # 依赖/工具单一事实来源（PEP 621）
└── requirements.lock.txt # 依赖快照
```

## 用法（三种等价入口）

```powershell
python <root>\doctor.py            # 根垫片（外部契约路径，行为不变）
python -m vulnshot doctor          # 包入口（cwd=项目根）
vulnshot doctor                    # pip install -e . 后的 console 入口
```

## secbrowser 联动 · DevTools 子区域标注

`annotate` / `probe` 支持标注并探测 DevTools 面板**内部**子区域，rect 只来自 secbrowser
`withDevTools` 合成截图返回的 debug（或显式 `--rects-json`），**不做任何比例猜测**。

```powershell
vulnshot annotate net.png "" out.png --devtools-region preview --from-debug devtools.json
vulnshot annotate net.png "" out.png --devtools-region preview,request --rects-json '{"previewRect":[430,260,480,300]}'
vulnshot probe    net.png --ocr --no-cache --devtools-region preview --from-debug devtools.json
```

- 区域名：`request`（Network 列表区）/ `detail`（请求详情区）/ `preview`（Preview 内容区），逗号组合。
- 字段契约：`requestRect` / `detailRect` / `previewRect` = `[x, y, w, h]`，原点在合成截图左上角，单位像素（已含 dsf）。
- `--from-debug` 宽容三种包法：RPC 完整响应 `{ok, result:{…, debug}}` / result 本体 `{debug}` / 裸 debug 对象。
- rect 缺失（null）→ stderr 输出 `REGION_NOT_AVAILABLE` 并 **rc=3**，不画占位框；参数非法 rc=2。
- 与 `--devtools-panel`（面板外框，按比例）是两个层次，可同时传入。
- `probe --devtools-region` 额外输出 `devtools_region_text` / `devtools_region_line_count` /
  `devtools_region_ocr_status`（`empty` = rect 可得但内容空，不误报成功）/ `devtools_region_has_content`。
- 解析层：`src/vulnshot/core/devtools_rects.py`（annotate 与 probe 共用同一实现）。

## 开发

```powershell
pip install -e ".[dev,ocr]"        # 可编辑安装 + OCR/开发依赖
py -3 benchmarks\bench.py          # 性能基线采集
py -3 -m pytest                    # 测试
py -3 regression.py                # 功能回归（12 项）
```
