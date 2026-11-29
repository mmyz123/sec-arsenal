# VulnShot 性能基线（优化前，方案 §10）

- 日期：2026-10-15 20:49
- 环境：Windows / Python 3.14.3 (`<USERPROFILE>\AppData\Local\Python\pythoncore-3.14-64\python.exe`)，
  第二解释器 Python 3.13.14（`~\.workbuddy\binaries\python\envs\default\Scripts\python.exe`，回归用）
- 采集方式：`py -3 benchmarks\bench.py`（输出 `benchmarks\last_run.json`）、
  `py -3 benchmarks\bench_rss.py`（psutil 含子进程峰值，50ms 轮询）
- 说明：微基准给出**两轮值**（首轮=冷文件缓存，次轮=热缓存），后续对比以热缓存值为主；
  fixture = `benchmarks/fixture.png`（1280×720 合成图，3 行文字）

## §10.2 指标表（优化前）

| 指标 | 优化前 | 采集命令 |
|---|---|---|
| 解释器裸冷启动 | **280 ms**（冷 285） | `subprocess [py, -c, pass]` ×5 中位 |
| `from PIL import Image; import numpy` | **768 ms**（冷 1111） | ×3 中位 |
| `import rapidocr_onnxruntime` | **1189 ms**（冷 2293） | ×3 中位 |
| `RapidOCR()` 引擎构造 | **1664 ms**（冷 2977） | ×1 |
| `import probe`（模块加载） | **443 ms** | spec 加载 ×3 中位 |
| `doctor` 单次（含自身 import 树） | **1488 ms**（冷 2500） | ×5 中位；stdout sha=`beb2ce903f344eea`（存 `doctor_before.txt`，S1 后 diff） |
| `probe` 启发式（fixture，热缓存） | **984 ms** | ×3 中位 |
| `probe --ocr` 单次**冷**（引擎+OCR） | **3638 ms**（rc=0） | 清 fixture 缓存后首跑 |
| `probe --ocr` 单次**热**（缓存命中） | **910 ms** | 紧接再跑 |
| pipeline 全链路（probe→annotate→verify，3 子进程，无 OCR） | **3432 ms**（rc=0） | ×3 中位 |
| pipeline 全链路 `--ocr`（OCR 缓存已热） | **2515 ms**（rc=0） | ×1 |
| 全链路 RSS 峰值（父+全部子步） | **42.8 MB** | psutil 轮询 |
| exe 体积（onedir 关 OCR / 开 OCR） | n/a（未打包） | — |
| exe 冷启动（doctor） | n/a（未打包） | — |
| ruff 报错数 / mypy(core) 报错数 | n/a（未接入） | — |
| pytest 通过 / 覆盖率 | n/a（未接入，无 tests/） | — |

## 现状结构快照（方案 §0 核对）

- 44 个 `.py` / 9,934 非空行（含空行约 11.7k），平铺根目录 + `core/`（2 文件）
- 无 pyproject/setup/.git/.gitignore/tests/README/*.spec；`requirements.txt` 4 行全 `>=`
- `_PROJECT_ROOT = dirname(__file__)` 恰 **9 处**；`__file__` 资源定位点共 29 处（S1 统一改）
- 本地 import 边 10 组（`core.utils`×26 文件 + annotate→pii/validate、verify→verify_checks、
  gate→redact、assert_shot→gate、batch_render→annotate、multi_frame→capture_backend、
  pipeline→browser_ingest/gate/vspj）
- 子进程链：pipeline 3~6 个 Python 进程/次；vulnshot.py 转发 +1 层；probe 自取/工具互调共 11+ 处
- 根目录垃圾：`_draft_*.json`×6、`_e2e_out.annotations.json`、`_env_probe.txt`、`_regen_r23.py`、
  `_test_shots/`、`__pycache__`×2、`.probe_cache` 173 文件 2.1MB、`.telemetry/`

## 复跑

```powershell
$env:PYTHONIOENCODING="utf-8"
py -3 benchmarks\bench.py        # 指标 -> last_run.json
py -3 benchmarks\bench_rss.py    # RSS 峰值
```

优化后（S1–S10 完成后）用同一脚本复跑，对比表见交付报告。
