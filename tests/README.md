# 测试说明

测试没有物理集中到一个目录，而是跟着各自的包走——各项目的 pytest 配置、相对路径与 fixture 都依赖原地位置，强行搬动会破坏可运行性。这里给出统一索引。

| 位置 | 覆盖 |
|---|---|
| `apps/reconbot/tests/` | reconbot 限速、审计、报告等 |
| `apps/VulnShot/tests/` | VulnShot 脱敏、证据台账、门禁等 |
| `apps/SecDroid/tests/` | SecDroid 单测（791 例）与集成测试，配套门禁在 `apps/SecDroid/tools/` |
| `apps/SecBrowser/tests/` | SecBrowser C# 侧测试 |
| `skills/secbrowser-agent/tests/` | 浏览器代理 skill 的测试 |
| `skills/xbrowser/scripts/src/test/` | xbrowser 工具自带测试 |

运行示例：

```bash
python -m pytest apps/reconbot/tests -q
python -m pytest apps/VulnShot/tests -q
cd apps/SecDroid && PYTHONPATH=src python -m pytest tests/unit -q
```

SecDroid 的完整门禁（ruff + mypy + pytest + 架构契约）在项目根目录运行：

```bash
cd apps/SecDroid && python tools/quality_gate.py
```

依赖未安装时（如 PIL / uvicorn）会有跳过或导入失败，属于环境差异，不代表代码缺失。发布门禁用 `python tools/verify_release.py`，它检查的是脱敏与 JSON 完整性，不替代单元测试。
