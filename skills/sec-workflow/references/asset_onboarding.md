# 新资产类型一键注册模板（sec-workflow P2-⑧ · 降四环摩擦）

> **目的**：新增一类资产（如新出现的 SaaS / 新协议 / 新云组件）时，过去要手动改四处
> （§3.2 E 列 + `route-triggers.md` + `skill-registry.md` + `ledger_schema.json`），
> 易漏改触发 `verify_consistency.py` C6 四环一致性 FAIL。
> 本模板把"四处"收敛成**一份填表 + 一次同步**，让新增资产类型不再靠记忆改四个文件。

## 四环对应关系（改前先读这四个文件确认当前结构）

| 环 | 文件 | 本资产类型要加什么 |
|---|---|---|
| 环1 E 列 | `SKILL.md` §3.2 E 列 | 新增一行 playbook 触发（若复用已有 playbook 则只加触发特征，不新增 leaf） |
| 环2 触发表 | `references/route-triggers.md` | 新增一个「目标特征 → 加载哪个 playbook」触发条件 |
| 环3 映射表 | `references/skill-registry.md` | 新增一行分层映射 + 去重结论 |
| 环4 schema | `references/ledger_schema.json` | 若该类型引入新字段则扩 schema（两层：派生 Markdown 的字段契约 + `ledger_json` 的结构化模型），否则不动 |

## 注册清单（逐项勾，禁止跳）

1. [ ] **判定是否真要新增 leaf**：若已有 playbook 能覆盖（如新 SaaS 本质还是 Web 越权）→ 只加触发特征，**不新增 E 列 leaf**（避免重复 leaf 触发 C6）。
2. [ ] **环2 route-triggers.md**：新增触发条件行，写明"目标含 XX 特征 → 加载 YY playbook"。**必须是表格「加载」列里的数据行**——C6 环2 只认这一形态；把 playbook 名写进散文或消歧表**不算**有触发条件（"提及"≠"什么时候调"）。
3. [ ] **环3 skill-registry.md**：新增映射行，写清分层 + 去重结论（与谁重复/不重复）。
4. [ ] **环1 SKILL.md §3.2**：若确为新增 leaf，在对应分组下加一行；**不新增则跳过**。
5. [ ] **环4 ledger_schema.json**：仅当引入新台账字段才改；否则不动（动 schema 须同步 `ledgerlib.py` 的解析/渲染与 `verify_ledger.py` 的 E 段；新增 S 不变量还须补 `s_checks` 条目——C14 会核对注册表与代码实际报出的 S 编号集合）。
6. [ ] **资产模板（M1）**：若该类型要进入矩阵模板（对象/角色/不变量），在 `references/asset_templates/` 对应子文件里写不变量定义行 `I-xxx 描述 (CWE) → playbook`，再跑 `python scripts/render_routes.py --write` 重新渲染 `_index.md` 的路由总表——**总表不要手改**（C20 逐字比对渲染结果，手改即 FAIL）。新增的不变量 id 必须有一条真实 playbook 出口。
7. [ ] **一致性自检**：跑 `python scripts/verify_consistency.py` —— C6 环1↔环2 / 环1↔环3 必须 PASS（FAIL 0），C14 机检注册表、C20 不变量路由、C21 标准映射须 PASS。
8. [ ] **门禁回归**：若动了 `verify_ledger.py` 解析，跑 `python scripts/test_verify_ledger.py`（105 项必过）；若动了 `ledgerlib.py`，跑 `python scripts/test_ledgerlib.py`（254 项必过）。

## 常见错误（踩过）

- **只改 §3.2 忘了 route-triggers** → C6 环1↔环2 FAIL（E 列 leaf 在 route-triggers 找不到触发条件）。
- **route-triggers 加了但 skill-registry 没加** → C6 环1↔环3 FAIL。
- **为凑"覆盖"新增重复 leaf**（与已有 playbook 同义）→ 触发去重结论冲突，§3.2 去重段告警。
- **动了 schema 没动 verify_ledger.py** → 台账解析错位，E4 连锁假 FAIL。
- **在 `_index.md` 里手改路由总表** → C20 FAIL（该表是 `render_routes.py` 的渲染产物，下次渲染还会被覆盖）。
- **新不变量只写了描述、没写 `→ playbook`** → C20 FAIL（无出口的不变量在实战中等于没写，agent 不知道加载谁）。

> 本模板本身不进四环；但当它引导你改了上述四环文件，**必须重跑 `verify_consistency.py`** 才能交付。
