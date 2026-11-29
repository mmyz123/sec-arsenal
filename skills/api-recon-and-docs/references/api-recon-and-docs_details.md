# api-recon-and-docs — 完整载荷 · 工具链 · 利用细节

> 本文件是 `api-recon-and-docs` playbook 的参考细节层（P3 拆分产物）。薄核心 `SKILL.md` 只保留可执行核心（思路·执行契约·指纹·检测方法论·测试清单）；具体载荷/命令/利用步骤在此处，按需 Read。

---

### 速查（基于原文）

  ```
  # 1) 先让浏览器产生流量（登录态页面，JS/XHR 才会暴露真端点）
  browser.navigateAndCapture {"url":"https://target/","waitMs":1500,"maxPackets":100}
  # 2) 在已捕获的响应正文里直接搜端点路径（等价 curl | grep -oE '/api|/rest|/graphql'）
  packet.search {"keyword":"/api","scope":"response","limit":200}
  packet.search {"keyword":"/graphql","scope":"response","limit":200}
  # 3) 已捕获的 JS 响应可直接按 path 读全文再搜（source.* 走 HTTP 响应来源，非服务端源码）
  source.search {"keyword":"/api"}
  source.readFile {"path":"target/app.js","start":1,"end":200}
  ```

### JavaScript and client mining

```text
# 端点提取：抓 app.js 后在 secbrowser 侧做正则提取（等价 curl | grep -oE | sort -u）
# 1) 抓取：browser.navigateAndCapture / packet.search 定位并导出 JS 正文
# 2) 提取：在响应正文上做 regex，匹配 (/api|/rest|/graphql)[^"' ]+ 并去重
# 3) 校验：对提取出的每条路径 repeater.send {"includeBody":false} 看状态码
```

### Common documentation and schema paths

```text
/swagger.json
/openapi.json
/api-docs
/docs
/.well-known/
/graphql
/gql
```

### Version and product drift

```text
/api/v1/
/api/v2/
/api/mobile/v1/
/legacy/
```
