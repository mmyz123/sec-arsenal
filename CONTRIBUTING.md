# 贡献指南

SecArsenal 是授权渗透测试工作流套件。所有贡献都必须符合"仅用于授权范围"的前提。

## 你可以贡献什么

| 类型 | 放在哪里 | 要求 |
|---|---|---|
| 新增 skill / playbook | `skills/<name>/SKILL.md` | frontmatter 写清 `name` / `description`；说明触发时机，不只是文件名；同步更新根目录 `SKILLS.md` 的功能目录 |
| 改进专家提示词 | `experts/vuln-hunter/` | 保持与运行时副本一致；可视化只做只读投影，不替代门禁 |
| 新增 app / 工具 | `apps/<name>/` | 保留原入口；公共能力（HTTP、限速、日志、JSON、脱敏、契约、自检）放进 `src/secars/core/`，不要在各 app 内重写一份 |
| 修复安装 / 适配 | `install.ps1` / `install.sh` / `tools/` | 三个安装入口（PowerShell / shell / 跨 Agent 适配器）行为要一致；改动后跑端到端安装验证 |

## 提交前检查

```bash
python tools/verify_release.py .   # 合规门禁，必须 BLOCK 0；WARN 跳过测试夹具
python tools/build_registry.py --check  # 索引与 SKILLS.md / 磁盘零差异
python tools/pack.py --check       # 版本真相源与输入清单校验，不写 zip
python tools/pack.py               # 生成 zip 与 SHA256（版本取自 src/secars/__init__.py）
python -m py_compile src/secars/*.py src/secars/core/*.py tools/*.py
```

也可以装好 `pre-commit` 后执行 `pre-commit install`，让上述门禁在每次提交前自动跑。

这些检查由根级 `.github/workflows/ci.yml` 在每次 push / PR 自动执行：合规门禁 + 打包检查 + reconbot / VulnShot / SecDroid 单测（Ubuntu）+ SecBrowser 构建与测试（Windows）。子项目原有的 `ci.yml` 保留，负责各自的 lint / mypy 等更细门禁。

新增或改名 skill 后，先在 `SKILLS.md` 对应分组补一行「什么时候用」，再跑 `python tools/build_registry.py` 重新生成 `registry.json`。`--check` 会校验 `SKILLS.md`、索引与磁盘三方零差异（零遗漏、零多余），不要目测。

## 合规红线

- 不提交真实客户域名、SRC 名称、用户 ID、本机绝对路径、API key 或私钥。发布副本用 `<USERPROFILE>`、`example.com`、`SRC-A` 等占位符。
- 不提交测试台账、findings、evidence、报告等运行产物（`.gitignore` 已覆盖）。
- 不提交含"禁止分发"声明的第三方内容。
- 发现问题按 [SECURITY.md](SECURITY.md) 的方式报告，不要公开披露细节。

## 目录约定

先看 [ARCHITECTURE.md](docs/ARCHITECTURE.md) 了解分层：专家是大脑、sec-workflow 是中枢、skill 是方法论、四个 app 是手脚、`src/secars` 是共享基座。领域专属代码留在 `apps/`，公共能力才进 `secars/core`，且 core 不 import 任何具体项目。
