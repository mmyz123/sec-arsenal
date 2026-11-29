# api-auth-and-jwt-abuse — 完整载荷 · 工具链 · 利用细节

> 本文件是 `api-auth-and-jwt-abuse` playbook 的参考细节层（P3 拆分产物）。薄核心 `SKILL.md` 只保留可执行核心（思路·执行契约·指纹·检测方法论·测试清单）；具体载荷/命令/利用步骤在此处，按需 Read。

---

### 速查（基于原文）

  ```text
  X-Forwarded-For: 1.2.3.4
  X-Real-IP: 5.6.7.8
  Forwarded: for=9.9.9.9
  ```

### Mass assignment field picks

```text
role
isAdmin
admin
verified
plan
tier
permissions
org
owner
```

### Rate limit and batch abuse picks

```text
X-Forwarded-For: 1.2.3.4
X-Real-IP: 5.6.7.8
Forwarded: for=9.9.9.9
```

## 4. RATE LIMIT BYPASS FAMILIES

```text
X-Forwarded-For
X-Real-IP
Forwarded
User-Agent rotation
Path case / slash variants
```
