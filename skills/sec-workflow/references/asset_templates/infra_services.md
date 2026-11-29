# 基础设施 / 中间件 / 管理面资产类型模板

> 本文件收录「运维基础服务 / 中间件 / 监控 / 邮件 / DNS / 虚拟化 / 网络安全管理面 / 备份 / 协作 / 大数据 / 企业应用 / 信息泄露暴露面」15 类模板。
> 按 `references/asset_templates/_index.md` 的「类型 → 文件映射」读取对应类型。
> 这些类绝大多数是「非 Web 业务应用」，漏洞多为**未授权访问 / 默认口令 / 已知 CVE / 配置暴露**，路由到 `non-web-targets-methodology` 或具体专项检查；本模板只定对象/角色/不变量/流壳 + ⑥ 证伪观测点。
> 资料依据：2026 攻击面暴露统计（Redis/ES/Grafana/MySQL/MongoDB 为 top 暴露）、运维基础服务安全（百度安全）、SRC 实战「捡垃圾」低危高频项。

---

## §基础服务未授权访问模板（Redis/Mongo/ES/ZooKeeper/Hadoop/Docker/Kibana/Solr/RPCBind/Rsync/NFS/CouchDB/Spark/Memcached）

```
对象:   redis / mongo / elasticsearch / zookeeper / hadoop / docker-api / kibana / solr /
        rpcbind / rsync / nfs / couchdb / spark / memcached / etcd(另见 cloud.md)
角色:   匿名 / 低权 / 自己
必测写端点:
        写公钥到 redis( Getshell ) / 删 ES 索引 / 改 Hadoop 数据 / Docker 创建容器
不变量:
  I-unauth  服务不匿名可达/不匿名读写      (CWE-284/306)  → non-web-targets-methodology(§服务暴露)
  I-default 无弱口令/默认口令              (CWE-1392/798)  → authbypass-authentication-flaws + non-web-targets-methodology
  I-expose  不暴露版本/集群信息            (CWE-200)  → non-web-targets-methodology
  I-bind    不绑定 0.0.0.0 公网            (CWE-284)  → non-web-targets-methodology
流:
  探测端口 → 匿名连 → 读/写数据或 Getshell（如 redis 写公钥）
⑥ 证伪观测点:
  - 无凭证直连返回数据/可执行命令 → 违反 I-unauth
  - redis CONFIG GET 可改 / FLUSHALL 成功 → 违反 I-unauth/I-default
  - ES _search 匿名返回业务数据 → 违反 I-unauth
```

---

## §数据库管理面板模板（phpMyAdmin/MySQL/PostgreSQL/MSSQL/Mongo Express/Adminer）

```
对象:   phpmyadmin / mysql / postgres / mssql / mongo-express / adminer / db-user
角色:   匿名 / 低权 / DBA
必测写端点:
        登录(弱口令/默认) / 执行 SQL(写文件) / 导出(泄数据)
不变量:
  I-unauth  管理面板不匿名可达            (CWE-284)  → non-web-targets-methodology
  I-default 不弱口令/默认口令(root/空)    (CWE-1392/798)  → authbypass-authentication-flaws + non-web-targets-methodology
  I-sql     不越权查他人库/不写 webshell   (CWE-89/94)  → sqli-sql-injection + non-web-targets-methodology
  I-export  导出不泄露敏感数据             (CWE-200)  → privacy-pii-disclosure
流:
  访问面板 → 弱口令登录 → SQL 写文件 Getshell / 拖库
⑥ 证伪观测点:
  - /phpMyAdmin 未登录可进 → 违反 I-unauth
  - root/空口令登录成功 → 违反 I-default
  - 导出接口返回他人库表 → 违反 I-export
```

---

## §应用服务器 / 中间件模板（WebLogic/Tomcat/WebSphere/Axis2/JBoss/SpringBoot Actuator）

```
对象:   weblogic / tomcat / websphere / axis2 / jboss / actuator / console / manager
角色:   匿名 / 低权 / 管理员
必测写端点:
        WAR/AAR 部署( RCE ) / 反序列化入口 / Actuator env 未授权读
不变量:
  I-default  不默认口令(manager/system)   (CWE-1392)  → authbypass-authentication-flaws + non-web-targets-methodology
  I-deser    反序列化入口不暴露/不 RCE     (CWE-502)  → deserialization-insecure
  I-actuator SpringBoot Actuator 不暴露 env/heapdump (CWE-200)  → non-web-targets-methodology
  I-deploy   不任意部署 webshell            (CWE-94)  → non-web-targets-methodology
  I-cve      已知中间件 CVE 已修            (CWE-94)  → sec-fingerprint + non-web-targets-methodology
流:
  访问控制台 → 默认口令/部署 → webshell → RCE
⑥ 证伪观测点:
  - /actuator/env 未授权返回配置(含密钥) → 违反 I-actuator
  - 控制台默认口令登录 → 违反 I-default
  - 反序列化端点报错回显 → 违反 I-deser
```

---

## §监控 / 可观测性模板（Grafana/Prometheus/Zabbix/Nagios/Kibana/Cacti/MRTG）

```
对象:   grafana / prometheus / zabbix / nagios / kibana / cacti / datasource
角色:   匿名 / 低权 / 管理员
必测写端点:
        Grafana 登录/插件路由(任意文件读 CVE-2021-43798) / 数据源凭据读
不变量:
  I-unauth  监控面板不匿名可达            (CWE-284)  → non-web-targets-methodology
  I-fileread 不任意文件读(如 /api/plugins 路径穿越) (CWE-22)  → non-web-targets-methodology
  I-cred    数据源/API 凭据不泄露         (CWE-522/200)  → privacy-pii-disclosure + non-web-targets-methodology
  I-default  不默认口令(admin/admin)       (CWE-1392)  → authbypass-authentication-flaws + non-web-targets-methodology
流:
  访问面板 → 未授权进 → 任意文件读/取数据源密钥 → 横向
⑥ 证伪观测点:
  - Grafana /api/plugins/.. 返回系统文件 → 违反 I-fileread
  - 面板无需登录可见业务指标/拓扑 → 违反 I-unauth
```

---

## §邮件系统模板（SMTP/Webmail/IMAP/POP3 + SPF/DKIM/DMARC）

```
对象:   smtp / webmail / imap / pop3 / mx / spf / dkim / dmarc / user-enum
角色:   匿名 / 外部发件人 / 自己 / 其他用户
必测写端点:
        VRFY/EXPN/RCPT TO(用户枚举) / 开放中继(Open Relay) / Webmail 越权读信
不变量:
  I-relay   不开放中继(不被当跳板)        (CWE-93/285)  → non-web-targets-methodology(§邮件)
  I-enum-mail    不通过 VRFY/EXPN 枚举账号      (CWE-200)  → non-web-targets-methodology(§邮件)
  I-spf     SPF/DKIM/DMARC 齐全不被伪造    (CWE-345)  → non-web-targets-methodology(§邮件)
  I-webmail Webmail 不越权读他人邮件       (CWE-639)  → idor-broken-object-authorization
  I-mail-auth    邮件登录不弱口令/暴力          (CWE-307)  → business-risk-control-bypass
流:
  连 SMTP → VRFY 枚举 → 开放中继发伪造信 / Webmail 越权读
⑥ 证伪观测点:
  - VRFY 返回用户存在 → 违反 I-enum
  - 从外部发件被当成内部域收件(无 DMARC 拦) → 违反 I-spf
  - Webmail 改 uid 读到他人邮件 → 违反 I-webmail
```

---

## §DNS 基础设施模板（权威 DNS / 域传送 / 子域接管）

```
对象:   ns / zone / axfr / cname / dangling / mx / txt(spf/dkim)
角色:   匿名 / 低权
必测写端点:
        AXFR(域传送) / 死 CNAME 接管 / NS 接管
不变量:
  I-zone    不允许匿名 AXFR 域传送         (CWE-200)  → non-web-targets-methodology(§DNS)
  I-dead    CNAME 不指向已弃用/可注册域名    (CWE-641)  → non-web-targets-methodology(§DNS)
  I-spf     TXT 中 SPF/DKIM 记录完整        (CWE-345)  → non-web-targets-methodology(§邮件)
流:
  dig axfr → 泄露全量子域 → 打内部测试域名
⑥ 证伪观测点:
  - dig @ns 域 axfr 返回全部记录 → 违反 I-zone
  - 子域 CNAME 指向未注册域名(可买下接管) → 违反 I-dead
```

---

## §虚拟化 / 云平台管理模板（vCenter/ESXi/OpenStack/CloudStack）

```
对象:   vcenter / esxi / openstack / datacenter / vm / api-explorer
角色:   匿名 / 低权 / 管理员
必测写端点:
        vCenter 未授权/CVE(如 CVE-2021-22005 OVA 上传) / ESXi 管理接口
不变量:
  I-unauth  管理平台不匿名可达             (CWE-284)  → non-web-targets-methodology(§虚拟化管理)
  I-cve     已知虚拟化 CVE 已修            (CWE-94)  → sec-fingerprint + non-web-targets-methodology
  I-default 不默认口令/不弱口令            (CWE-1392)  → authbypass-authentication-flaws + non-web-targets-methodology
流:
  访问管理平台 → 未授权/CVE → 控宿主机/虚拟机 → 横向
⑥ 证伪观测点:
  - /ui 未登录可见管理功能 → 违反 I-unauth
  - OVA 上传接口未鉴权 → 违反 I-cve/I-unauth
```

---

## §网络 / 安全设备管理面模板（路由器/交换机/防火墙/WAF/IDS/IPS/堡垒机/4A）

```
对象:   router / switch / firewall / waf / ids / ips / bastion(堡垒机) / 4a
角色:   匿名 / 低权 / 管理员
必测写端点:
        管理登录(默认口令) / 配置读取 / 规则绕过(经 WAF 走私)
不变量:
  I-unauth  管理面不暴露公网/不匿名达      (CWE-284)  → non-web-targets-methodology(§设备管理)
  I-default 不默认口令(admin/admin)        (CWE-1392)  → authbypass-authentication-flaws + non-web-targets-methodology
  I-waf     WAF 规则可被走私/绕过          (CWE-290)  → security-headers + non-web-targets-methodology
  I-bastion 堡垒机审计不可绕过(直连后端)   (CWE-285)  → non-web-targets-methodology(§设备管理)
流:
  扫描管理端口 → 默认口令 → 改配置/绕过审计
⑥ 证伪观测点:
  - 管理端口公网可达且默认口令进 → 违反 I-unauth/I-default
  - 绕 WAF 成功打到后端漏洞 → 违反 I-waf
  - 绕过堡垒机直连目标主机 → 违反 I-bastion
```

---

## §备份系统模板（Veeam/Commvault/NBU/备份控制台）

```
对象:   backup-console / repository / catalog / job / credential
角色:   匿名 / 低权 / 管理员
必测写端点:
        备份控制台登录(默认口令) / 恢复(任意恢复) / 凭据库读
不变量:
  I-unauth  备份控制台不匿名可达           (CWE-284)  → non-web-targets-methodology(§备份)
  I-default 不默认口令                     (CWE-1392)  → authbypass-authentication-flaws + non-web-targets-methodology
  I-cred    备份凭据库不越权读             (CWE-522)  → privacy-pii-disclosure + non-web-targets-methodology
  I-restore 不任意恢复他系统              (CWE-639)  → idor-broken-object-authorization + non-web-targets-methodology
流:
  访问控制台 → 默认口令 → 读凭据/恢复 → 控生产
⑥ 证伪观测点:
  - 控制台未登录可见作业/凭据 → 违反 I-unauth/I-cred
  - 默认口令登录成功 → 违反 I-default
```

---

## §文档协作模板（Confluence/SharePoint/Wiki/知识库/Notion 类）

```
对象:   page / space / attachment / search / comment / user-directory / api
角色:   匿名 / 低权 / 自己 / 他人 / 管理员
必测写端点:
        页面越权读(空间权限) / 附件下载 / 搜索越权 / 已知 CVE
不变量:
  I-space   空间/页面权限隔离(不越权读)   (CWE-639)  → idor-broken-object-authorization
  I-search  搜索不跨权限返回               (CWE-639)  → idor-broken-object-authorization
  I-upload  附件不路径穿越/不 RCE          (CWE-434/22)  → upload-insecure-files + file-access-vuln
  I-cve     已知协作平台 CVE 已修          (CWE-94)  → sec-fingerprint + non-web-targets-methodology
  I-doc     文档仓库不泄露凭据/密钥         (CWE-200)  → privacy-pii-disclosure
流:
  空间列表 → 越权读他人空间页 → 搜到内部凭据
⑥ 证伪观测点:
  - 改 pageId 读到无权限页面 → 违反 I-space
  - 搜索返回无权限空间内容 → 违反 I-search
```

---

## §大数据平台模板（Hadoop/Spark/Hive/HBase/Yarn）

```
对象:   namenode / datanode / yarn / spark-master / hive / hbase / webui
角色:   匿名 / 低权 / 管理员
必测写端点:
        Hadoop WebUI 未授权(50070/8088) / Yarn 提交任务 / HDFS REST 操作
不变量:
  I-unauth  大数据 WebUI 不匿名可达         (CWE-284)  → non-web-targets-methodology(§大数据)
  I-hdfs    HDFS 不匿名读/写/删             (CWE-639/284)  → non-web-targets-methodology(§大数据)
  I-job     不任意提交任务执行代码           (CWE-94)  → non-web-targets-methodology(§大数据)
流:
  访问 WebUI → 未授权 → 提交恶意 job → 控集群
⑥ 证伪观测点:
  - NameNode UI 匿名看集群状态/下文件 → 违反 I-unauth/I-hdfs
  - Yarn 提交应用成功执行命令 → 违反 I-job
```

---

## §低代码 / 零代码平台模板

```
对象:   app / form / data-source / api(后端) / role / export / workflow
角色:   匿名 / 低权 / 自己 / 他人 / 管理员
必测写端点:
        后端 API 越权(改记录 id) / 数据源查询越权 / 导出越权
不变量:
  I1      只能操作自己应用/数据           (CWE-639)  → idor-broken-object-authorization
  I-ds    数据源查询不越权(不拖全表)      (CWE-639)  → idor-broken-object-authorization + privacy-pii-disclosure
  I-export    导出不越权/不出网              (CWE-639)  → privacy-pii-disclosure
  I-wf     工作流权限不越权跳转            (CWE-840)  → business-logic-vulnerabilities
流:
  抓包 → 改记录 id → 越权读他人应用数据
⑥ 证伪观测点:
  - 改 formId/recordId 读到他人应用数据 → 违反 I1
  - 导出接口返回跨应用全量 → 违反 I-exp
```

---

## §ERP / CRM 企业应用模板（SAP/Oracle EBS/Salesforce/用友/金蝶）

```
对象:   module / transaction / report / api / user-role / sso / webdynpro
角色:   匿名 / 低权员工 / 自己 / 其他员工 / 管理员
必测写端点:
        事务码越权(SE38 等) / 报表越权查 / 接口 SSRF / 附件
不变量:
  I-vbac  事务/模块垂直越权              (CWE-269)  → authbypass-authentication-flaws + idor-broken-object-authorization
  I1      只能操作本职/本数据            (CWE-639)  → idor-broken-object-authorization
  I-ssrf  报表/接口 SSRF 打内网          (CWE-918)  → non-web-targets-methodology
  I-report 报表不越权查(不泄全公司)      (CWE-639)  → privacy-pii-disclosure
  I-cve   已知 ERP CVE 已修              (CWE-94)  → sec-fingerprint + non-web-targets-methodology
流:
  登录 → 调高权限事务码 → 越权 / 报表跨公司查
⑥ 证伪观测点:
  - 普通员工调管理员事务码成功 → 违反 I-vbac
  - 报表参数改公司代码查到他公司数据 → 违反 I-report
```

---

## §BI / 报表系统模板（帆软/Superset/Tableau/自研报表）

```
对象:   report / dataset / datasource / sql-editor / schedule / export
角色:   匿名 / 低权 / 自己 / 其他用户 / 管理员
必测写端点:
        SQL 编辑器注入 / 数据集越权 / 导出越权 / 数据源 SSRF
不变量:
  I-sql    SQL 编辑器不注入/不越权查库    (CWE-89)  → sqli-sql-injection + non-web-targets-methodology
  I-ds    数据集不越权(不跨用户/租户)     (CWE-639)  → idor-broken-object-authorization
  I-ssrf  数据源连接不 SSRF 打内网        (CWE-918)  → non-web-targets-methodology
  I-export 导出不越权/不出网              (CWE-639)  → privacy-pii-disclosure
流:
  进报表 → SQL 编辑器注入 / 改数据集 id 越权查
⑥ 证伪观测点:
  - SQL 编辑器执行 `select ... from 他人库` 成功 → 违反 I-sql/I-ds
  - 改 datasetId 读到他人数据集 → 违反 I-ds
```

---

## §信息泄露暴露面模板（SRC「捡垃圾」高频项 · 通用保底补充）

```
对象:   swagger / phpinfo / backup-file / .git/.svn / dir-list / robots / error / user-enum /
        sql-err / debug-api / sensitive-file / nginx.conf / web.config
角色:   匿名 / 低权
必测写端点:
        /swagger-ui.html / /phpinfo.php / 备份.zip / /.git/ / 目录浏览 / 错误页
不变量:
  I-info   不泄露接口文档/备份/源码/.git   (CWE-200/538/548)  → insecure-source-code-management + api-recon-and-docs
  I-err    错误页不泄露栈/路径/库结构       (CWE-209)  → insecure-source-code-management + security-headers
  I-enum   登录/注册不用户名枚举            (CWE-203)  → authbypass-authentication-flaws
  I-cors   同 CORS 误配(见 web/API)        (CWE-942)  → security-headers
  I-redirect 同开放重定向(见 web)          (CWE-601)  → open-redirect
流:
  目录枚举 → 命中 Swagger/备份/.git → 拖接口/源码/密钥
⑥ 证伪观测点:
  - /swagger-ui.html 未授权可见全量 API → 违反 I-info
  - 下载 /.git/ 还原源码 → 违反 I-info
  - 错误参数返回 SQL 报错栈 → 违反 I-err
```

---

> 路由总表与这些新增不变量的映射见 `_index.md`。
