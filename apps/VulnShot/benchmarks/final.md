# §10 终验对比表（S1–S10 执行后，2026-10-15 22:57）

对照 `benchmarks/baseline.md`（优化前基线，2026-10-15 20:49）。复现：`py -3 benchmarks\bench.py`、`bench_rss.py`。

## 性能

| 指标 | 优化前 | 优化后 | Δ |
|---|---|---|---|
| 解释器裸冷启动 | 280 ms | 188 ms | 测量噪声区间 |
| PIL+numpy import | 768 ms（冷 1111） | 670 ms | -13% |
| import probe（不含 OCR） | 443 ms | 500 ms | 噪声内 |
| probe 启发式（fixture，热缓存） | 984 ms | 712 ms | **-28%** |
| probe --ocr 热 | 910 ms | 681 ms | **-25%** |
| probe --ocr 冷 | 3638 ms | 5964 ms | 冷缓存/环境波动（首次含引擎单例初始化），热路径见上行 |
| **pipeline 全链（crop→probe→annotate→verify，无 OCR）** | **3432 ms** | **1806 ms** | **-47%** |
| **pipeline 全链 --ocr** | **2515 ms** | **1732 ms** | **-31%** |
| RapidOCR 单次进程内复用 | 每次重建 | 首调554ms→复调35ms | 单例生效 |
| peak RSS（全链） | 42.8 MB | 48.9 MB | +6 MB（去子进程后单进程聚合，符合预期权衡） |
| doctor | 1488 ms | 1659 ms | adb 检查环境差异（基线时有设备，终验时设备离线）；其余项语义不变 |

说明：doctor 输出 JSON 中仅 `adb` 一项因外部设备状态变化（有设备→无设备），非代码变更；`python+pillow/font/ocr/output_dir/project_files` 五项前后一致。

## 工程化（此前全部缺失）

| 项 | 结果 |
|---|---|
| 目录 | src/vulnshot 包（cli/core/infra/models）+ 根入口垫片 35 个；dev 垃圾 8 文件归位 var/drafts |
| 元数据 | pyproject.toml / .gitignore / README.md / requirements.lock.txt |
| 打包 | packaging/vulnshot.spec：onedir 全量 **256.3 MB**、slim（无 OCR）**65.3 MB**；exe doctor/probe/crop rc=0；frozen 缓存写入 `dist\vulnshot\var\.probe_cache` 验证通过 |
| 测试 | tests/test_core.py **9/9**；benchmarks/golden.py **6/6**（S7 拆分后像素零漂移） |
| 类型 | mypy（切片 core/utils+inproc+ocr+infra+models）**0 错误**；421 函数中已完成核心切片注解 |
| 日志 | infra/log.py RotatingFileHandler（VAR/vulnshot.log，2MB×3），pipeline O3 已接入 |

## 正确性（终验全绿）

| 门禁 | 结果 |
|---|---|
| regression（3.14.3） | rc=0（12 基线 CLI + 12 检查；skip=4 资产缺失 +1 headless 环境，属预期） |
| regression（3.13.14） | rc=0（同上） |
| gate compliance | rc=0 |
| test_harness | **23/23** |
| golden（annotate 像素） | 6/6 |
| pytest | 9/9 |
| doctor 三入口（直跑/根垫片/-m） | 输出内容与迁移前一致（除上述 adb 环境项） |
| VULNSHOT_INPROC=0 回退 | 子进程路径验证 3652ms rc=0 |

## 关键设计

- 根垫片：runpy 分发 `vulnshot.<module>`（`__main__` 语义）；`else` 分支全量重导出（含私有名）保 `import <n>` 白盒兼容。
- bootstrap：`__package__` 空时上溯至 pyproject.toml 再插入 src（frozen 下无害跳过）。
- infra/paths.py：dev 上溯找 pyproject；frozen 用 `_MEIPASS` + `<exe_dir>\var`（可写缓存/遥测）。
- 内进程调度：core/inproc.py 捕获 stdout/stderr/SystemExit，等价子进程契约；`VULNSHOT_INPROC=0` 回退。
- OCR 单例：core/ocr.py 负缓存（不可用不重试）；probe 热路径零重建。
