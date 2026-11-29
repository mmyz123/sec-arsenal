# ReconBot

授权资产枚举与待办清单生成工具。针对授权范围（域名 / 通配符 / IP / CIDR）做多源
子域名枚举、存活检测、WAF 识别、指纹识别、端口扫描与漏洞类覆盖探测，最终产出
Markdown + JSON + TSV 三份报告，并逐资产标注"已测 / 未测"及原因。

> 仅用于**已授权**资产。未测 ≠ 安全：未测类会在报告中明确标出原因，不应视为安全。

## 功能

- 多源子域名枚举（7 个来源，三级降级，域外结果自动过滤）
- 存活检测（HEAD 优先，DNS 缓存）
- WAF 识别与速率自适应退避
- 技术指纹识别（40+ 模式）
- 端口扫描（naabu → nmap → socket 三级降级，非 0 退出也降级）
- CIDR 展开（边界截断，惰性切片避免内存爆炸）
- 漏洞类覆盖探测（CORS / 开放重定向 / 反射 XSS / 敏感文件 / 栈帧泄露）
- 单实例锁、断点续跑、Ctrl-C 中断续扫
- 工具自动下载（GitHub Releases，sha256 校验）

## 安装

```bash
pip install reconbot
# 开发依赖（ruff / mypy / pytest / 覆盖率）
pip install -e .[dev]
```

## 使用

```bash
reconbot -d example.com
reconbot -d example.com --quick --no-portscan
reconbot -d example.com --json-only -v
reconbot -d "192.168.1.0/24"
reconbot -d example.com --resume          # 断点续跑，跳过已完成主机
reconbot -d example.com --install-tools   # 自动下载缺失的外部工具
```

### 主要参数

| 参数 | 说明 |
|------|------|
| `-d/--domain` | 授权域名 / 通配符 / IP / CIDR，可多次指定 |
| `-o/--output` | 输出目录（默认 `./recon_todo`，可用 `RECONBOT_OUTPUT_DIR` 覆盖）|
| `--quick` | 快速模式（跳过 katana / theHarvester / amass 等慢速源）|
| `--no-fingerprint` / `--no-portscan` / `--no-waf` / `--no-vulnpass` | 跳过对应阶段 |
| `--smoke N` | 冒烟模式：只取前 N 台主机跑全阶段 |
| `--resume` | 断点续跑：读取已有 TSV/JSON，跳过已完成主机 |
| `--vulnpass-concurrency N` | Phase 7 并发主机数（默认 1 = 串行；请求间隔仍受限速约束）|
| `--parallel-phases` | 实验特性：Phase 4 指纹与 Phase 5 端口并行 |
| `--no-tsv` | 关闭 TSV 导出（默认开启）|
| `--install-tools` | 自动下载缺失的外部工具 |

## 报告

- `资产待办清单_<scope>_<date>.md`：人工可读的待办清单
- `资产待办清单_<scope>_<date>.json`：机器可读的完整结果（14 个顶层键）
- `资产待办清单_<scope>_<date>.hosts.tsv`：固定 16 列的逐资产表，便于脚本处理

## 开发

```bash
ruff check .
mypy reconbot
pytest -q --cov=reconbot --cov-report=term
```

## License

[MIT](LICENSE)
