# 表单字段与填表机制（§1–§7 全文）

> 本文件为 `vulbox-report` SKILL.md 的按需参考（原 §1 / §1.1 / §2–§7 全文）。
> **实际动手填表前必读**；其中 §6（富文本）与 §7（SOP / 存草稿）是核心。
> RPC 调用封装（`$rpc`、`Invoke-SecAgent`、启动、`agent.setEconomy`）见 `secbrowser-agent`，本文件不重复。

## 1. 表单字段全图（本页实测）

> ⚠️ 本表是 **公益SRC 通用提交页**（`www.vulbox.com/management/submit` 无厂商上下文）的字段。走 §0.5 draftBox 流程进入的是**厂商专属页（§1.1）**，字段更少、没有厂商/地区/分类/协议——**不要照搬本表**。目标厂商有专属 SRC 时一律以 §1.1 为准。

| 字段 | 选择器 | 控件类型 | 填法 | 真实值 / 注意 |
|---|---|---|---|---|
| 项目名称 | `#register_task_id` | Ant Select（本地选项） | `browser.select` | 真实选项 = **`公益SRC`**（`\u516C\u76CA`），不是 `公CASRC` |
| 厂商 | `#register_bug_firm_name input` | Ant Select（**远程搜索**） | `browser.select` | 实测 `漏洞盒子` → `漏洞盒子https://www.vulbox.com` |
| 漏洞类型 | `#register_bug_type` | Ant Cascader **三级** | `browser.fill`（路径数组） | `["Web漏洞","XSS","存储型XSS"]` |
| 地区 | `#register_area` | Ant Cascader **二级** | `browser.fill`（路径数组） | 省 + 市，如 `["河北","石家庄"]` |
| 漏洞分类 | `#register_bug_category` | Ant Radio 组 | `browser.radio` | `1`=事件型漏洞 / `2`=通用型漏洞 |
| 漏洞等级 | `#register_bug_level` | Ant Radio 组 | `browser.radio` | `4`=严重(**disabled，不可选**) / `3`=高危 / `2`=中危 / `1`=低危。**填之前必读 §0.7**：等级来源优先级 = 用户当场给的规则 ＞ 目标厂商官方标准 ＞ 默认评级矩阵；正常直接采用 `sec-report` 定好的 `severity` |
| 协议 | `#register_protocol` | checkbox | `browser.check` | 默认已勾选，幂等 |
| 漏洞标题 | `#register_bug_title` | input | `browser.fill` | 中文用 `\uXXXX` |
| 域名 | `#register_domain` | input | `browser.fill` | 同上 |
| 复现步骤 | wangEditor（**label 定位**） | contenteditable | §6 | 富文本，支持样式 + 插图 |
| 修复建议 | wangEditor（**label 定位**） | contenteditable | §6 | 机制同「复现步骤」 |
| 附件 | `label.uploader-btn` 内 `input[type=file]` | file | `browser.uploadFile` | 1×1 隐藏，与编辑器无关；**只收 `.rar .zip .doc .docx .pdf .xls .xlsx`（200MB 内），不收图片**——截图放「复现步骤」栏（§0.8.1） |
| CVSS 向量 | `#AV_*` `#AC_*` `#CR_*` `#MAV_*`…（70+） | 隐藏计算器 | **不填** | 整组 `display:none`，非用户可填项 |

**铁律**：任何 picker 字段，**先 `browser.eval` 读出该控件真实选项**再填——`browser.select` 的报错会回传 `options=[…]`，拿它核对文案；入参与真实选项不一致只会失败（不会假成功）。

### 1.1 ISRC 专属任务页差异（实测 2026-09-12，乐橙 ISRC task 3873）

若提交页 URL 为 `user.vulbox.com/management/submit/<任务ID>`（某厂商 ISRC 专属任务，而非 `www.vulbox.com/management/submit` 公益SRC 通用页），**字段集不同，不能照搬 §1 全图表**：

- **不存在/视任务而定**的字段：厂商 `#register_bug_firm_name`、地区 `#register_area`、漏洞分类 `#register_bug_category` 一般固定无需填；**协议 `#register_protocol` 视具体 ISRC 任务页而定**（3873 页无，本次乐橙页有）——一律以现场探测为准，不要记死。
- **真实存在**的可填字段与 id：`#register_bug_title`(text) / `#register_domain`(text) / `#register_bug_type`(cascader) / `#register_bug_level`(radio：4严重/3高危/2中危/1低危，**本页严重未 disabled**) / `#register_bug_paper`(**textarea 非富文本，对应"漏洞简述"**) / `#register_bug_url`(text，对应"漏洞url/功能点") / `#register_bug_equipment`(text，设备) / `#register_bug_platform`(text，平台) / `#register_bug_version`(text，版本) / 复现步骤·修复建议(wangeditor)。
- `#register_bug_type` 级联**实测只有 2 级**（如 `移动客户端漏洞 → 组件暴露/权限漏洞` 即叶子，点击即收面板）；填 **2 级路径数组**即可，不要给 3 级（否则 `CASCADER_COLUMN_NOT_MATCHED`）。
- 另有一整块 `AV_*`/`AC_*`/… 70+ 隐藏 id 的 CVSS 计算器（空 label 的 `.ant-form-item`），`display:none`，**不填**。
- 填前先用 `enum_fillable`/`enum_compact` 类脚本确认本页真实 `label→id` 映射，再动手；这些客户端字段可放心填，**不触服务端、不触发账号限流**（429 只挡服务端交互：导航重载/厂商远程搜索/提交）。
- ⚠️ **字段条件渲染（2026-09-12 实测踩坑）**：`漏洞url/功能点`=`#register_bug_url` 等字段**在选完漏洞类型之后才渲染进 DOM**（不同 ISRC 任务页字段集还彼此不同）。填表顺序务必：**先选类型 → 再二次探测字段清单 → 再填其余**；不要选类型前就固定字段清单，否则会漏掉后渲染的字段（本次即漏填了 `register_bug_url`，后补）。
- ⚠️ **`#register_bug_url` 的必填性随漏洞类型变化（2026-09-16 实测）**：`硬编码敏感信息` / `SSL证书验证错误` / `客户端信息泄露` 下留空也能预存成功；选 `组件暴露/权限漏洞` 时**变必填**，留空则预存静默失败（详见 §7.1 与陷阱清单）。**稳妥做法：只要该字段渲染出来就填**（填功能点入口 URL 或 `包名/Activity + deeplink`），别赌它不 required。

## 2. 文本字段

```powershell
# 原样使用（中文务必 \uXXXX 转义）
& $rpc 'browser.fill' '{"selector":"#register_bug_title","value":"\u6d4b\u8bd5\u578bXSS\u6f0f\u6d1e"}'
& $rpc 'browser.fill' '{"selector":"#register_domain","value":"www.example.com"}'
```

回读：`browser.eval {"script":"document.getElementById(\"register_bug_title\").value"}`。

## 3. 级联字段（Cascader）

### 3.1 漏洞类型（三级，必须整条路径）

```powershell
# 原样使用
& $rpc 'browser.fill' '{"selector":"#register_bug_type","value":["Web漏洞","XSS","存储型XSS"]}'
```

- 只给叶子文本（`"存储型XSS"`）会因第 1 级匹配不上而报 `CASCADER_COLUMN_NOT_MATCHED`。
- **回读只看标签**：Ant Cascader 的 `input.value` 恒为空，值在兄弟节点：
  `browser.eval {"script":"(function(){var el=document.getElementById(\"register_bug_type\");var p=el.closest(\".ant-cascader-picker\");return p.querySelector(\".ant-cascader-picker-label\").textContent.trim();})()"}` → 期望 `Web漏洞 / XSS / 存储型XSS`。

### 3.2 地区（二级，省 + 市）

```powershell
# 原样使用
& $rpc 'browser.fill' '{"selector":"#register_area","value":["河北","石家庄"]}'
```

- **标量只在「L2 名 = L1 名 + 市」时能模糊命中**：`"北京"` / `"天津"` / `"上海"` 可只给一个词；`"河北"` 这类**必须给完整路径**，否则报 `CASCADER_COLUMN_NOT_MATCHED`。
- 级联失败会自愈（失败也关面板，不毒化后续），但每次失败都算一次无效调用——别靠试错。

## 4. 下拉字段（Ant Select）

### 4.1 远程搜索型（厂商 `#register_bug_firm_name`）

- 结构：容器有 id、`input` 无 id → 选择器写 **`#register_bug_firm_name input`**（`ant-select-search__field`）。
- **v9 起单次调用即可**（内部自动打关键字触发异步加载并轮询），无需再用两步法：

```powershell
# 原样使用
& $rpc 'browser.select' '{"selector":"#register_bug_firm_name input","value":"\u6f0f\u6d1e\u76d2\u5b50"}'
# → {ok:true,result:"FILLED",actual:"漏洞盒子https://www.vulbox.com"}
```

- **关键字给 ≥2 字**：1 字（如 `"漏"`）远程可能返回空 → `OPTION_NOT_FOUND options=[（下拉为空）]`。
- 该接口会把**输入关键字本身回显成一个可点选项**（0 结果时尤其明显）——控件设计上允许录入任意厂商名。**要填真实厂商就给 ≥2 字真实关键字**，别把关键字当厂商名提交。
- 多命中取最优（实测稳定）：`科技→卡路里科技`、`信息→重庆都会信息科技有限公司`、`北京→北京君禾科技有限公司…`。

### 4.2 本地选项（项目名称 `#register_task_id`）

```powershell
# 原样使用
& $rpc 'browser.select' '{"selector":"#register_task_id","value":"\u516c\u76caSRC"}'
```

- 已预选值的 AntSelect 再 select 走**幂等**：`{ok:true,result:"FILLED",actual:<当前选中值>}`。
- 回读：`browser.eval {"script":"(function(){var s=document.getElementById(\"register_task_id\");return s.querySelector(\".ant-select-selection-selected-value\").textContent.trim();})()"}`。

> 候选与失败扫描在 v9 起**已限定在本控件下拉内**（不会误点左侧导航 `.ant-menu-item`，也不会串到别的控件的选项）；但**填之前先把其他打开的下拉关掉**（`browser.eval` 派 `document.body.click()` + `Escape`）更稳。

## 5. 单选 / 复选

```powershell
# 原样使用：单选（推荐 browser.radio）
& $rpc 'browser.radio' '{"selector":"#register_bug_category input[value=\"1\"]","value":"1"}'
& $rpc 'browser.radio' '{"selector":"#register_bug_level input[value=\"3\"]","value":"3"}'
# → {ok:true,result:"RADIO_SET",isChecked:true,verified:true}

# 复选（幂等，已勾选再调不翻转，双向可切）
& $rpc 'browser.check' '{"selector":"#register_protocol","checked":true}'
# → {ok:true,result:"CHECKED:true",isChecked:true}
```

- **`#register_bug_level` 的 value=`4`（严重）是 `disabled`**：打它会返回 `ok:false / RADIO_DISABLED` 且不置位（不会污染同组双 checked）。想选严重得由页面规则解锁，别硬打。
- `browser.check` 打单选也可用（v8 起内联实现、尊重 `checked`），但单选**优先用 `browser.radio`**（语义更明确、带 `verified`）。
- 回读单选组：`browser.eval {"script":"(function(){var g=document.getElementById(\"register_bug_level\");return Array.from(g.querySelectorAll(\"input[type=radio]\")).filter(function(e){return e.checked;}).map(function(e){return e.value;}).join(\",\");})()"}`。

## 6. 富文本字段（复现步骤 / 修复建议）

编辑器是 **wangEditor v4**：容器 `.w-e-text-container`、编辑区 `.w-e-text`（`contenteditable`）、**工具栏是容器的 `previousElementSibling`**（`.w-e-toolbar`，不在容器内）。

### 6.1 定位：用 label，不要用索引

`.w-e-text` 的 `id="text-elem<随机>"` 每次初始化都变，数量还会随 Vue 重渲染漂移（实测出现 2→1）——按 `querySelectorAll('.w-e-text')[0]` 取会读错编辑器。**原样使用**这段定位前缀（它的结果变量是 `box`）：

```javascript
var boxes=document.querySelectorAll('.w-e-text-container');var box=null;var bi=-1;boxes.forEach(function(b,ix){var f=b.closest('.ant-form-item');var l=f?f.querySelector('.ant-form-item-label'):null;if(l&&l.textContent.trim().indexOf('\u590d\u73b0')>=0){box=b;bi=ix;}});
```

- `\u590d\u73b0` = 「复现」，命中「复现步骤」；修复建议换成 `\u4fee\u590d`（「修复」）。
- 编辑器 = `box.querySelector('.w-e-text')`；工具栏 = `box.previousElementSibling`（兜底 `box.parentElement.querySelector('.w-e-toolbar')`）。

### 6.2 写入内容 + 样式：用 `execCommand`，**不要点工具栏菜单**

⚠️ **P0 坑**：程序化写入内容后再点工具栏菜单（如「标题」下拉选 H2），**会把整个编辑器清空**（内容变 `<p data-we-empty-p=""><br></p>`）——wangEditor 内部选区/状态与外部改动的 DOM 不同步。

**工具栏按钮同样不可靠**（2026-09-12 复测）：程序化写入 `<p>A</p><p>B</p>` 后点「引用」按钮，内容没被清空，但按钮作用到了 **wangEditor 内部选区记的那一段（A）**、而非外部设的光标位置 → 产物变成 `B` 在前、`blockquote(A)` 在后（顺序与预期不符）。**结论：样式一律走 `execCommand`（选区由我们控制），工具栏按钮只留给人工使用。**

**原样使用**（写入 4 段 + 依次套 H2 / 加粗 / 斜体 / 下划线）：

```javascript
(function(){<loc>if(!box)return 'NO_BOX';var ed=box.querySelector('.w-e-text');ed.innerHTML='<p>漏洞复现步骤</p><p>第一，访问目标站点</p><p>第二，观察返回内容</p><p>第三，截图如下</p>';ed.dispatchEvent(new Event('input',{bubbles:true}));function st(i,cmd,val){ed.focus();var t=ed.children[i];if(!t)return 'X';var r=document.createRange();r.selectNodeContents(t);var s=window.getSelection();s.removeAllRanges();s.addRange(r);return val?document.execCommand(cmd,false,val):document.execCommand(cmd);}st(0,'formatBlock','H2');st(1,'bold');st(2,'italic');st(3,'underline');return 'REBUILT:'+ed.children.length;})()
```

（把 `<loc>` 替换为 6.1 的定位前缀；中文实际传参写成 `\uXXXX`。）

实测产物：

```html
<h2>漏洞复现步骤</h2><p><b>第一，访问目标站点</b></p><p><i>第二，观察返回内容</i></p><p><u>第三，截图如下</u></p>
```

四种样式命令均返回 `true`：`formatBlock(H2)` / `bold` / `italic` / `underline`。

### 6.2b 支持的全部样式（2026-09-12 逐项实测，二次执行同样成功）

工具栏 17 个按钮覆盖的样式，除表格外**全部能用 `execCommand` 做出来**：

| 样式 | 命令 | 产物 |
|---|---|---|
| 删除线 | `strikeThrough` | `<strike>`（`text-decoration: line-through`） |
| 字号 | `fontSize` + `'4'` | `<font size="4">` |
| 字体 | `fontName` + `'SimSun'` | `<font face="SimSun">` |
| 文字颜色 | `foreColor` + `'#ff0000'` | `<font color="#ff0000">` |
| 背景颜色 | `hiliteColor` + `'#ffff00'` | `<span style="background-color: rgb(255,255,0)">` |
| 链接 | `createLink` + URL | `<a href="...">`（蓝色） |
| 对齐 | `justifyRight` / `justifyCenter` / `justifyLeft` | `<p style="text-align: right;">` |
| 有序序列 | `insertOrderedList` | `<ol><li>` |
| 无序序列 | `insertUnorderedList` | `<ul><li>` |
| 引用 | `formatBlock` + `'blockquote'` | `<blockquote>`（灰底 + 8px 左边框） |
| 代码 | `formatBlock` + `'pre'` | `<pre>`（灰底） |
| 分割线 | `insertHorizontalRule` | `<hr>` |
| 表格 | `insertHTML` + `<table>…` | `<table>`（**`execCommand` 没有建表命令，必须走 `insertHTML`**） |

**原样使用**（一次跑完全部样式 + 两处修复；`<loc>` 换成 6.1 的定位前缀）：

```javascript
(function(){<loc>if(!box)return 'NO_BOX';var ed=box.querySelector('.w-e-text');ed.innerHTML='';
function sel(n,fold){ed.focus();var r=document.createRange();r.selectNodeContents(n);if(fold)r.collapse(false);var s=window.getSelection();s.removeAllRanges();s.addRange(r);}
function add(t){var p=document.createElement('p');p.textContent=t;ed.appendChild(p);return p;}
function T(n,f){try{return n+'='+f();}catch(e){return n+'=ERR';}}
var L=[];
L.push(T('h2',function(){var p=add('TITLE');sel(p,1);return document.execCommand('formatBlock',false,'h2');}));
L.push(T('bold',function(){var p=add('BOLD');sel(p);return document.execCommand('bold',false,null);}));
L.push(T('italic',function(){var p=add('ITALIC');sel(p);return document.execCommand('italic',false,null);}));
L.push(T('underline',function(){var p=add('UNDERLINE');sel(p);return document.execCommand('underline',false,null);}));
L.push(T('strike',function(){var p=add('STRIKE');sel(p);return document.execCommand('strikeThrough',false,null);}));
L.push(T('fontSize',function(){var p=add('FS4');sel(p);return document.execCommand('fontSize',false,'4');}));
L.push(T('fontName',function(){var p=add('FONT');sel(p);return document.execCommand('fontName',false,'SimSun');}));
L.push(T('foreColor',function(){var p=add('RED');sel(p);return document.execCommand('foreColor',false,'#ff0000');}));
L.push(T('hilite',function(){var p=add('BG');sel(p);return document.execCommand('hiliteColor',false,'#ffff00');}));
L.push(T('link',function(){var p=add('LINK');sel(p);return document.execCommand('createLink',false,'https://example.com/');}));
L.push(T('alignRight',function(){var p=add('RIGHT');sel(p,1);return document.execCommand('justifyRight',false,null);}));
L.push(T('ol',function(){var p=add('ITEM');sel(p,1);return document.execCommand('insertOrderedList',false,null);}));
L.push(T('ul',function(){var p=add('ITEM');sel(p,1);return document.execCommand('insertUnorderedList',false,null);}));
L.push(T('quote',function(){var p=add('QUOTE');sel(p,1);return document.execCommand('formatBlock',false,'blockquote');}));
L.push(T('pre',function(){var p=add('CODE');sel(p,1);return document.execCommand('formatBlock',false,'pre');}));
L.push(T('hr',function(){var p=add('');sel(p,1);return document.execCommand('insertHorizontalRule',false,null);}));
L.push(T('table',function(){var p=add('');sel(p,1);return document.execCommand('insertHTML',false,'<table><tbody><tr><td>A1</td><td>B1</td></tr><tr><td>A2</td><td>B2</td></tr></tbody></table>');}));
Array.prototype.forEach.call(ed.querySelectorAll('ol'),function(o){o.setAttribute('style','list-style-type:decimal;padding-left:22px;margin:0 0 10px 0');});
Array.prototype.forEach.call(ed.querySelectorAll('ul'),function(u){u.setAttribute('style','list-style-type:disc;padding-left:22px;margin:0 0 10px 0');});
Array.prototype.forEach.call(ed.querySelectorAll('li'),function(l){l.setAttribute('style','list-style-type:'+(l.closest('ol')?'decimal':'disc')+';display:list-item');});
Array.prototype.forEach.call(ed.querySelectorAll('table'),function(t){t.setAttribute('style','border-collapse:collapse;width:100%');Array.prototype.forEach.call(t.querySelectorAll('td'),function(d){d.setAttribute('style','border:1px solid #cccccc;padding:4px 8px');});});
Array.prototype.forEach.call(ed.querySelectorAll('hr'),function(h){h.removeAttribute('id');});
ed.dispatchEvent(new Event('input',{bubbles:true}));
return L.join(',')+'|BQ:'+!!ed.querySelector('blockquote')+'|TB:'+!!ed.querySelector('table');})()
```

- **选区取向别搞反**：**行内**命令（删除线/字号/字体/颜色/背景/链接）要 `Range.selectNodeContents(块)` 选中文字；**块级**命令（对齐/序列/引用/代码/分割线）用**折叠光标**（`collapse(false)` 落在块内）。搞反会作用到错误位置。
- **两处站点级样式坑**（DOM 与内容都在，但不补样式则视觉不符预期）：
  - **列表符号被页面 CSS 压成 `none`**：站点把 `li` 的 `list-style-type` 置为 `none`（实测只给 `ol` 加内联无效，`computed` 仍是 `none`）→ **不补就看不到序号/圆点**。做法：给 **`li`** 直接加内联 `style="list-style-type:decimal|disc;display:list-item"`（`ol`→decimal、`ul`→disc），再给 `ol`/`ul` 加 `padding-left:22px;margin:0 0 10px 0`。
  - **表格宽度塌缩**：`insertHTML` 直插的 `<table>` 实测只有 **55px** 宽且无边框 → 给它 `style="border-collapse:collapse;width:100%"`、给每个 `td` 加 `border:1px solid #cccccc;padding:4px 8px`（宽度恢复 573–588px）。
  - 小瑕疵：`insertHorizontalRule` 产出的 `<hr>` 会带 `id="null"`（Chromium 行为），`hr.removeAttribute('id')` 可清掉。

### 6.3 插入截图

> **放哪里：一律进「复现步骤」富文本栏，不放附件**（附件区只收 `.rar .zip .doc .docx .pdf .xls .xlsx`，**不收图片**）——见 §0.8.1。
> 需要「命令回显 / 终端输出 / 本地窗口」类证据图时，先用 **VulnShot** skill 生成并标注（裁剪 / 红框 / 箭头 / 文字 / 马赛克脱敏）再上传——它产出的 PNG 直接喂下面这步。

**铁律：证据图必须是真实截图，禁止自行生成**。

- ✅ 可接受的来源：`capture.ps1` 截的 **cmd / PowerShell / 终端 / 工具 / 浏览器窗口**；`browser.screenshot` 的页面证据；Burp/mitmproxy/浏览器 DevTools 等真实工具截图。
- ❌ **禁止**用 Pillow/Photoshop/画图等工具把"文字/响应片段"渲染成图片（**例外**：VulnShot 的 `zoom` 放大镜、以及"代码片段证据图"这类由真实抓取数据渲染并注明来源的辅助图，需保证内容逐字来自真实响应，不得手写编造）。需要图文配合就：真实截图（截 cmd 输出 / 工具界面）→ 用 **VulnShot** 标注（红框/箭头/马赛克脱敏）→ 再上传，绝不手写源码当图。
- 代入报告前本机路径、用户名、内网 IP 一律马赛克脱敏（VulnShot 的 `--suggest-pii` + `annotate.py` 流程）。
- **cmd/终端类证据优先用真实命令**：需要 cmd 截图作证据时，直接在 `cmd.exe` 里运行真实命令（`ipconfig /all`、`systeminfo`、`netstat -ano`、`whoami`、`dir` 等）并截窗，**不要写 Python 脚本 `print` 回显命令来"模拟"命令行**——真实输入+输出留在窗口里才是有效证据。VulnShot 的 probe/annotate/verify 只是标注工具层、允许使用；本条只约束“取证阶段”不要用 Python 包一层冒充 cmd。PowerShell 窗口同理——直接打 PowerShell 命令，不要套 `powershell -Command "..."` 包装（§0.8.8 B）。
- **GUI 工具证据（Burp/DevTools 等）**：照 §0.6 分工——用户在界面上操作到位，Agent 负责截图 + VulnShot 标注 + 脱敏 + 上传；用户不会时 Agent 截图读图教他定位（§0.6.3）。

**原样使用**（① 点图片按钮）：

```javascript
(function(){<loc>if(!box)return 'NO_BOX';var tb=box.previousElementSibling;if(!tb||(tb.className||'').toString().indexOf('w-e-toolbar')<0)tb=box.parentElement.querySelector('.w-e-toolbar');var btn=null;tb.querySelectorAll('.w-e-menu').forEach(function(m){if(m.querySelector('.w-e-icon-image'))btn=m;});if(!btn)return 'NO_BTN';var rr=btn.getBoundingClientRect();var opt={bubbles:true,cancelable:true,clientX:rr.left+6,clientY:rr.top+6,view:window};btn.dispatchEvent(new MouseEvent('mousedown',opt));btn.dispatchEvent(new MouseEvent('mouseup',opt));btn.dispatchEvent(new MouseEvent('click',opt));return 'BTN_OK';})()
```

点击后页面**动态生成** `input[type=file][accept="image/jpg,image/jpeg,image/png,image/gif,image/bmp"]`，随即赋值：

```powershell
# 原样使用（截图先落盘，再取 savedPath 转正斜杠）
& $rpc 'browser.screenshot' '{}'                  # 经济开关开启时返回 savedPath（data 已置 null）
& $rpc 'browser.uploadFile' '{"selector":"input[type=file][accept*=\"image\"]","filePath":"<USERPROFILE>/AppData/Local/PentestBrowser/screenshots/shot_xxx.png"}'
# → {ok:true,selector:...,files:[...]}；等待 4-8s 让 CDN 回填
```

- ⚠️ **不要用 `browser.click` 直点 file input**（会弹系统文件对话框）。
- **图片固定插到编辑器开头**：回填走 wangEditor 内部选区，外部先设光标/选区无效（实测两次都插到最前）。要挪到末尾就读实时 DOM 移动：
  ```javascript
  (function(){<loc>var ed=box.querySelector('.w-e-text');var img=ed.querySelector('img');if(!img)return 'NO_IMG';ed.appendChild(img);ed.dispatchEvent(new Event('input',{bubbles:true}));return ed.querySelectorAll('img').length;})()
  ```
- 判成功：回读 `box.querySelector('.w-e-text').querySelectorAll('img')` 的 `src`（CDN 地址，形如 `https://i.3001.net/uploads/Up_imgs/<日期>-<hash>.png!small`）+ `naturalWidth>0`。
- 页面初始那 1 个 `input[type=file]` 在 `label.uploader-btn` 内（1×1 隐藏，对应「附件」字段），**与编辑器无关**；编辑器用的 image input 只在点了图片按钮后才存在。

### 6.3.1 ✅ 推荐做法：`src` 回填法（2026-09-15 实测，多图必用）

**移动 DOM 节点的老路子有两个坑（本次连踩）**：

1. **连传两张图时，第 2 张会"顶掉"第 1 张**：回填走 wangEditor 内部选区，第 1 张还没挪走时，第 2 张上传回填的是**同一个占位 img 元素**（实测 DOM 里只剩 1 个 `img`，`src` 已是第 2 张的）。
2. 单次 eval 里做 `ed.insertBefore(img, ph.nextSibling)` + 删占位段落的 DOM 手术，**RPC 不回结果**（脚本挂住/被杀），且图片会被塞进第一个块（实测塞进 `<h2>` 里）。

**可靠流程（图多图少都适用）**：

1. 先用 `innerHTML` 写入正文，把要插图的位置留成占位段落 `<p>PH_1</p>` / `<p>PH_2</p>`。
2. 点图片按钮 → `browser.uploadFile` 传图 → **只读它回填后的 `src`**（`naturalWidth>0`；实测 `vefile.3001.net/...` 是原图，**没有 `!small` 后缀、就是 1938px 原分辨率**）。
3. 把该 `src` 填进正文 HTML 的占位段落（`<p><img data-baked="1" src="<CDN>" style="max-width:100%;height:auto;"/></p>`），**整段用 `innerHTML` 重写一次**（正文一次性写入不触发 §6.2 的选区/清空坑）。
4. 需要第 2 张就再点按钮、再上传、再取 `src`、再重写一次正文；`data-baked="1"` 用于区分"已落盘写的图"和"刚上传待取 src 的图"（取 `src` 时过滤掉已 baked 的）。
5. 回读校验：`imgs=N`、每个 `naturalWidth>0`、正文里不再残留 `PH_` 占位文本。

> **执行时直接用 `vb.py bake --map "PH_1=a.png;PH_2=b.png" --out final.html`**——已内置本节全部规则（未知 src 过滤防旧图误认、每张张数+1 校验、wangEditor 重复插入自动去重、完成落盘正文）。首传插图：组稿时在目标位置写 `<p>PH_N</p>` 占位 → `vb.py write` → `vb.py bake`，无需单独"插入"命令。

> 为什么不直接把图片 base64 塞进 `innerHTML`：vulbox 的图是上传到自家 CDN 后再回填 URL，报告提交后 CDN 链接需长期可访问；base64 内联既撑大正文，也可能被服务端清洗。

## 7. 端到端 SOP

> ⚠️ **执行层优先用 `scripts/vb.py`**（一条 CLI 固化了本文件全部加固逻辑：字段回读/填写/多图烘焙/预存/复核）。下文各节的手写 RPC 片段保留作**机制说明与兜底**，仅在 vb.py 未覆盖的字段形态时手工使用。

> ⭐ **整份报告首选"本地成稿 → 一键填充"**：先在本地写 `report.md`（+`images/` 证据图），`python scripts/vbreport.py lint --case <目录>` 过门控后 `fill` 一条命令完成填字段+插图+预存+复核（见 SKILL.md 资源表 `vbreport.py`）。**本节下述逐字段手填流程用于**：局部修补、vbreport 未覆盖的特殊字段形态、或需要逐步人工介入的场景。

> 全流程遵守 **§0.6 协作分工**：Agent 能做的直接做；遇到浏览器登录 / Burp / DevTools / GUI 工具操作，停下说明并等用户「继续」；用户不会就截图读图教他；截图 / 标注 / 脱敏 / 上传一律 Agent 做。

1. 探活 + `agent.setEconomy` 开经济开关。
2. **先走 §0.5 的 draftBox 流程进入提交界面**（不要直接 navigate 到公益SRC 通用 `submit/<id>`）。进入后轮询 `#register_bug_title` 出现（页面未就绪时 `browser.select` 返回 `NO_ELEMENT` 且无 `ok` 字段）。
3. **备齐证据图**（Agent 主动做，勿等用户）：终端类证据 → `-SpawnWindow` 流水线（见 `references/spawn_evidence_pipeline.md`）；页面类 → `browser.screenshot`；Burp/DevTools 类 → 用户在界面上摆好位置（不会就截图读图教）→ Agent 截窗。全部经 VulnShot 标注（`vb.py annotate`，窄框默认）+ 脱敏 + 自检后备用。**位置按 §0.8.1：截图进「复现步骤」栏，不放附件。**
4. 只读勘探：**`vb.py fields`** 一次读出标题/域名/级联/下拉/单选组的当前值与**真实选项文案**（不要凭印象写值）；选项全集仍需 `browser.eval` 勘探。
5. **先按 §0.7 定级**（用户给了评级规则就用用户的规则；否则用目标厂商官方标准；都没有才用默认评级矩阵 / `sec-report` 的 `severity`）。**等级不得凭感觉填**，且要在回报里写明定级依据 + 评级标准来源。**定级落在「无影响/不收录」的直接剔除**——不提交、不填表，只记入「已跳过」清单（§0.7.5）。
6. 逐字段填（顺序随意，但 **picker 类字段前先关掉其他下拉**）：项目名称 → 厂商 → 漏洞类型 → 地区 → 分类 → 等级（=第 5 步结论）→ 协议 → 标题 → 域名。**`vb.py field --kind text|cascader|select|radio|check --selector <sel> --value <v> --readback "<回读JS>"`**（内置各类型分发与回读校验；文本内容照 **§0.8** 写）。
7. 富文本：**复现步骤按 §0.8.3 编号分步 + 每步就近插图 + 附 HTTP raw 包**（`vb.py dump` 取现正文 → 组稿（图片位置留 `<p>PH_N</p>` 占位）→ `vb.py write` → **`vb.py bake --map "PH_1=a.png;PH_2=b.png"`** 自动上传回填；样式仍按 §6.2 用 `execCommand`）；**修复建议按 §0.8.4 写落地可执行的分条建议**。
8. **逐项回读校验**（§速查「校验要点」五项）：**`vb.py fields`** 一遍读回，**核对等级回读值 = 第 5 步结论**。
9. **存草稿（收尾必做，细则见 §7.1）**：**`vb.py save`**（文本精确匹配「预存」+ 0.4s 轮询 toast）→ **`vb.py draftbox`** 复核草稿卡片（id/标题/等级）。**不做这步＝报告随时会丢**（内容只活在标签页内存里，导航即清空）。
10. 汇总回报：列出「字段 = 回读值」、附证据图清单、标注任何 `ok:false` 项，**并单列「已跳过（无影响/不收录）」清单**（§0.7.5）；说明**已自动存入草稿箱**（可附 draftBox 截图），**停在未提交状态**，等用户决定是否提交。
11. 若用户要求提交：先 `browser.screenshot` 存证全表，再按其指示提交。

### 7.1 填写完成后自动存入草稿箱（⭐用户固化规则，2026-09-15）

**为什么必须做**：表单内容只活在当前标签页内存里——不点「预存」，服务端 `GET /api/hacker/bugs/draft` 始终为空，**任何一次导航/刷新/关页都会让整份报告彻底消失**（2026-09-15 实测：填完整表后跳到 draftBox 再回来，标题/域名/正文/两张图全部归零）。所以**每次填完必须落草稿**，这也是默认交付给用户的成果物。

**按钮**：提交页底部 `p.submit-view` 内、文案「**预 存**」（ant-design 双字自动加空格）的按钮，无 id、无独立 class：

```html
<button class="ant-btn" style="margin-left:-213px"><span>预 存</span></button>
```

- ⚠️ **定位禁用 `p.submit-view > button.ant-btn`（2026-09-26 事故固化）**：该选择器取 first match，而**页面变体**（如"提交高危漏洞兑换积分券"横幅出现时）会把「提交漏洞」按钮也直接放进 `p.submit-view` 且排在前——实测误点了「提交漏洞」3 次（幸有确认弹层兜底未成真提交）。**一律按去空格文本精确匹配**：

```python
# 唯一安全定位法：遍历 button，textContent 去空格后 === '预存'
script = ("(function(){var btn=null;"
          "document.querySelectorAll('button').forEach(function(b){"
          "if(b.textContent.replace(/\\s+/g,'')==='预存')btn=b;});"
          "if(!btn)return 'NO_BTN';"
          "btn.scrollIntoView({block:'center'});"
          "var r=btn.getBoundingClientRect();"
          "var o={bubbles:true,cancelable:true,clientX:r.left+10,clientY:r.top+10,view:window};"
          "btn.dispatchEvent(new MouseEvent('mousedown',o));"
          "btn.dispatchEvent(new MouseEvent('mouseup',o));"
          "btn.dispatchEvent(new MouseEvent('click',o));return 'CLICKED';})()")
rpc("browser.eval", {"script": script})
```

**标准动作（首选 `vb.py save`，内置三步全部逻辑）**

```bash
python "<USERPROFILE>\.workbuddy\skills\vulbox-report\scripts\vb.py" save    # rc=0 即成功
python "<USERPROFILE>\.workbuddy\skills\vulbox-report\scripts\vb.py" draftbox # 复核草稿卡片
```

`vb.py save` 等价于下面三步（兜底时手工用）：

```python
# 1) 滚动 + 点击：按去空格文本精确匹配「预存」（滚动与点击一体；按钮在页面底部
#    实测 top≈1501 而 innerHeight≈510，不滚动直接 click 会返回 CLICKED 但无请求无 toast）
# 2) 点击后高频轮询 toast（0.4s 间隔采 ~12s，antd message 存活期短，等 3s 再读常扑空）
# 3) 断言
rpc("browser.eval", {"script": "JSON.stringify({errs:[].map.call(document.querySelectorAll('.ant-form-item-explain-error'),e=>e.textContent.trim()),msgs:[].map.call(document.querySelectorAll('.ant-message-notice'),m=>m.textContent.trim())})"})
```

**判定成功（两个都要）**

1. 出现 toast **「漏洞信息保存成功」**，且 `.ant-form-item-explain-error` 为空（有红字 = 必填没过，**服务端根本没被调用**，草稿没落库）。
2. 打开 `draftBox` 复核：出现草稿卡片（`项目类型 / 项目名称：<厂商> / 漏洞名称：<标题> / 漏洞级别：<等级> / 编辑日期`），页面不再显示「草稿箱空啦」；也可看 `GET /api/hacker/bugs/draft?page=1&per_page=11` 的条目。

**常见误判**

- `browser.click` 返回 `{"ok":true,"result":"CLICKED"}` **不等于保存成功**——只代表点到了元素。必须靠 **toast / 校验红字 / draftBox** 三重确认（口径同速查「校验要点」：只认 `ok:true`，不信回显）。
- 必填未齐时点击**不产生任何网络请求**，最容易被误判成"按钮点了没反应"：这时去看表单里的红色校验提示，补齐 `标题 / 域名 / 漏洞类型 / 漏洞等级 / 漏洞简述`（+ 复现步骤正文）后再点。
- **必填字段会随「漏洞类型」变化（2026-09-16 实测）**：`漏洞url/功能点`=`#register_bug_url` 在多数类型（硬编码敏感信息 / SSL证书验证错误 / 客户端信息泄露）下**不填也能存**，但选 `组件暴露/权限漏洞` 时**变必填**。漏填时的现象是"点了没反应"的**极纯净版**：`CLICKED` + 无 toast + `.ant-form-item-explain-error` **也返回空数组** + 连点 3 次全无反应 + draftBox 无新卡片。**这类"三重都空"的静默失败，唯一可靠定位手段是 `browser.screenshot` 看表单实际画面**（本次即靠截图看到 `漏洞url/功能点` 的红框「请输入漏洞url/功能点」才破案）——不要只在 DOM 里翻 error 文案，该页的必填提示不一定带 `ant-form-item-explain-error` 类。
- 返回 `NO_ELEMENT` 或无 `ok` 字段 = 页面未就绪，先轮询 `#register_bug_title` 再重试。
- **存草稿 ≠ 提交**：预存只落草稿、不进审核队列，不违反「只填不提交」红线。

### 7.2 修改已存的草稿（编辑页入口，2026-09-16 实测）

草稿卡片**没有「编辑」按钮**，但**点卡片标题即进编辑页**：

```python
# 卡片结构：.draft-view > .item-top > p.top-p > span
# 取第 3 个 span（漏洞名称），打 id 后真实点击
rpc("browser.eval", {"script": "(function(){var c=document.querySelectorAll('.draft-view')[i];var sp=c.querySelectorAll('.top-p span')[2];sp.id='__edit';sp.scrollIntoView({block:'center'});return 'TAGGED';})()"})
rpc("browser.click", {"selector": "#__edit"})
# → 跳转到 https://user.vulbox.com/management/submit/<taskId>?id=<draftId>
```

进编辑页后可读改任意字段，再点「预 存」= **更新同一条草稿**（`id` 不变，draftBox 条数不增、`编辑日期` 刷新）。这是**修复既有草稿的正路**（例如补图、清掉正文里的占位符）。

**不要走的死路**：卡片上的「删除」控件（`div.bottom-left`）对 `elementFromPoint` 命中正常，但**对任何触发方式都无响应**——JS `.click()`、完整 `mousedown/mouseup/click` 序列、`browser.click` 真实点击（已先 `scrollIntoView`）全部无效且无网络请求。别在删除上耗时间，直接走编辑页更正。

**单张换图（2026-09-26 新增）**：已烘焙完成的某一张图要替换，不必 `dump→占位→write→bake` 四步——直接：

```python
# 按序号（1-based）换复现栏第 5 张
python "<USERPROFILE>\.workbuddy\skills\vulbox-report\scripts\vb.py" replace-img --label 复现 --index 5 --file 新图.png --reload --url "https://user.vulbox.com/management/submit/<taskId>?id=<draftId>"
# 或按旧 src 子串定位（不知道序号时）
python "...scripts\vb.py" replace-img --label 复现 --oldsrc <旧图src子串> --file 新图.png
# 连续换多张后统一预存：--no-save 跳过预存，最后再 `vb.py save`
```

内部自动定位目标 `<p><img>` → 占位 `PH_R1` → 复用 `bake`（上传+只认新 src 去重，兜住 wangEditor 重复插入）→ 默认「预存」→ 可选 `--reload --url` 服务端重载校验。新图须已按 §0.8.8 D 窄框标注。终点=预存不提交。
