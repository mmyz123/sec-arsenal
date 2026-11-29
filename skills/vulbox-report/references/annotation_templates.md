# VulnShot 常见漏洞标注模板

> 本文件为 SKILL.md 的按需参考。写 annotations JSON 时再 Read。
> 以下模板中的 `locate:text` 仅表示"意图位置"，实际执行请改用 `locate:coord` 或 `locate:line` 并填入 probe.py 返回的坐标。

SQL 注入（终端/响应截图）：

```json
[
  {"type":"rect","locate":"line","line":3,"color":"#FF0000","desc":"注入点参数"},
  {"type":"arrow","locate":"line","line":4,"point":[300,400],"desc":"数据库报错证明注入"},
  {"type":"text","content":"SQL 报错证明注入存在","point":[40,40],"color":"#FF0000","font_size":22}
]
```

XSS（浏览器截图）：

```json
[
  {"type":"rect","locate":"coord","bbox":[120,300,540,360],"desc":"地址栏未过滤 payload"},
  {"type":"badge","num":1,"point":[120,290],"content":"触发输入框"},
  {"type":"badge","num":2,"point":[560,400],"content":"弹窗/注入执行证据"},
  {"type":"text","content":"未过滤 script 标签","point":[40,40],"color":"#FF0000"}
]
```

越权（IDOR/水平越权，页面截图）：

```json
[
  {"type":"rect","locate":"line","line":5,"color":"#FF0000","desc":"越权访问他人 ID"},
  {"type":"arrow","locate":"line","line":6,"point":[500,500],"desc":"返回非本人数据"},
  {"type":"mosaic","locate":"line","line":7,"block":12,"desc":"打码他人手机号"},
  {"type":"text","content":"越权访问他人数据","point":[40,40],"color":"#FF0000"}
]
```

信息泄露（响应/配置文件截图）：

```json
[
  {"type":"rect","locate":"line","line":3,"color":"#FF0000","desc":"泄露敏感字段"},
  {"type":"mosaic","locate":"line","line":4,"block":10,"desc":"打码具体密钥值，保留字段名"},
  {"type":"text","content":"泄露敏感字段","point":[40,40],"color":"#FF0000"}
]
```

文件上传（终端/响应截图）：

```json
[
  {"type":"rect","locate":"line","line":2,"color":"#FF0000","desc":"允许的危险后缀"},
  {"type":"arrow","locate":"line","line":3,"point":[400,300],"desc":"上传成功返回 webshell 路径"},
  {"type":"text","content":"任意文件上传成功","point":[40,40],"color":"#FF0000"}
]
```

## 终端截图通用标注范式

> **标注规则（红框=关键证据、不做输入/输出分色、输入不打码、desc 不压字）见 `vulbox-report` §0.8.8。** 本节只给可直接改用的 JSON 形态。

```json
[
  {"type":"rect","locate":"line","line":3,"color":"#FF0000"},
  {"type":"arrow","locate":"line","line":4,"point":[420,260]},
  {"type":"text","content":"日志中明文输出账号与密钥","point":[40,40],"color":"#FF0000"}
]
```

## 浏览器/GUI 截图范式

- 地址栏完整 URL、抓包面板请求行/请求体、表单已填 payload 与响应结果同框（理由与要求见 §0.8.8）
- 浏览器截图用 `browser.screenshot` 时先确保地址栏与请求内容在视口内，必要时配合 DevTools 的 Network/Request 面板同框取证
