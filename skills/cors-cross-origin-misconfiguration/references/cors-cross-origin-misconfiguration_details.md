# CORS Misconfiguration — 完整载荷 · 工具链 · 利用细节

> 本文件是 `cors-cross-origin-misconfiguration` playbook 的**参考细节层**（P3 拆分产物）。薄核心 `SKILL.md` 只保留可执行核心（思路·执行契约·速查·加载时机·检查表·快速分流·关联路由）；本文件索引**扩展场景**（这些场景的完整正文在配套 `SCENARIOS.md`），按需 `Read`。

> 本 playbook 自身无独立载荷/命令代码块；利用细节主要来自配套 `SCENARIOS.md`。下方为原版 `SKILL.md` 中「Extended Scenarios」索引。

---

## Extended Scenarios（索引）

Also load [SCENARIOS.md](./SCENARIOS.md) when you need:

- JSONP hijacking complete attack scenario — watering hole + `<script>` cross-origin data theft
- Honeypot de-anonymization via JSONP — use social platform JSONP endpoints to identify anonymous visitors
- Same-origin policy deep dive — protocol/hostname/port definition, `document.domain` subdomain relaxation and its security risks
- CORS vs JSONP technical comparison — methods, error handling, credential behavior, migration path
- CORS exploitation payloads — reflected origin with `credentials: include`, null origin via sandboxed iframe
- Dual-site attack lab pattern — localhost:8981 (target) + localhost:8982 (attacker) testing setup
