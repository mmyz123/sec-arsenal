# GraphQL and Hidden Parameters — 完整载荷 · 工具链 · 利用细节

> 本文件是 `graphql-and-hidden-parameters` playbook 的**参考细节层**（P3 拆分产物）。薄核心 `SKILL.md` 只保留可执行核心（思路·执行契约·指纹·路由·检测方法论）；**具体查询模板/利用步骤**在此处，按需 `Read`。

---

## 1. GRAPHQL FIRST PASS（完整查询模板）

```graphql
query { __typename }
query {
  __schema {
    types { name }
  }
}
```

If introspection is restricted, continue with:

- field suggestions and error-based discovery
- known type probes like `__type(name: "User")`
- JS and mobile bundle route extraction
