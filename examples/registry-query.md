# 机器可读索引的使用方式

`registry.json` 由 `tools/build_registry.py` 从 `SKILLS.md` 生成，安装后位于统一根目录的 `registry.json`，同时复制到 Agent 的 `skills/` 目录。

## 1. 命令行（安装后）

```bash
secars list --json          # 输出完整索引
secars list --json idor     # 只输出名字或「什么时候用」含 idor 的 skill
secars list idor            # 人读版本，直接过滤 SKILLS.md
```

## 2. Python

```python
import json
from pathlib import Path

data = json.loads(Path("registry.json").read_text(encoding="utf-8"))

# 按场景列出 skill
for group in data["groups"]:
    print(group["title"], group["skills"])

# 按名字取触发时机
print(data["skills"]["sec-workflow"]["when"])
```

## 3. 校验一致性

贡献流程中不要手改 `registry.json`。改完 `SKILLS.md` 后：

```bash
python tools/build_registry.py         # 重新生成
python tools/build_registry.py --check # 校验三方零差异
```

`--check` 同时验证：索引与 `SKILLS.md` 一致、每个 skill 的 `SKILL.md` 存在、磁盘上没有未登记的 skill。CI 与 pre-commit 都会跑它。
