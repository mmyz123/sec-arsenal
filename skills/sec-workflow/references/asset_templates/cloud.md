# 云原生 / 基础设施资产类型模板（镜像仓库 / 代码仓库 / 对象存储 / 云IAM / K8s / CD-CI）

> 本文件收录云原生与基础设施侧 6 类模板。按 `references/asset_templates/_index.md` 的「类型 → 文件映射」读取对应类型。
> 非 Web 类的「怎么测」路由到 `non-web-targets-methodology`，本模板只定对象/角色/不变量/流壳。
> v3.1 扩充：每类补齐「云上提权链（PassRole+Lambda / IMDSv1 / K8s 逃逸）/ 配置与密钥泄露 / 供应链投毒」等原模板未列的漏洞出现位置。不变量路由统一见 `_index.md` 路由总表。

---

## §镜像仓库模板（Harbor / Artifactory 类）

```
对象:   image / repo / project / robot-account / tag / pull / push
        [+v3.1] vulnerability-scan / webhook / gc / quota / robot-token
角色:   匿名 / 低权 / 自己 / 管理员
必测写端点:
        push / delete-tag / create-robot
        [+v3.1] webhook(触发 SSRF) / robot-token(越权生成)
不变量:
  I4   匿名不可达受保护资源      (CWE-284)  → authbypass-authentication-flaws + idor-broken-object-authorization
  I1   只能操作自己项目          (CWE-639)  → idor-broken-object-authorization
  [+v3.1] I-robot   robot 账号不过度特权/可越权建  (CWE-269)  → non-web-targets-methodology
  [+v3.1] I-anon-push 匿名不可推送覆盖镜像         (CWE-284)  → non-web-targets-methodology
  [+v3.1] I-webhook  webhook 目标不可打内网(SSRF)  (CWE-918)  → non-web-targets-methodology
  [+v3.1] I-default  默认 admin 口令不存在          (CWE-1392)  → authbypass-authentication-flaws
流:
  pull（匿名可达性 — 默认匿名可拉？状态/序列型）
  [+v3.1] 匿名 push → 覆盖官方镜像 → 供应链投毒
```

---

## §代码仓库模板（GitLab / Gitea 类）

```
对象:   repo / branch / file / PR / CI-secret / webhook
        [+v3.1] issue / wiki / pipeline / runner / mirror / protected-branch
角色:   匿名 / 低权 / 自己 / 管理员
必测写端点:
        push / delete-branch / delete-repo
        [+v3.1] wiki(泄露) / runner(逃逸) / mirror(凭据泄露)
不变量:
  I4     匿名不可达受保护资源    (CWE-284)  → authbypass-authentication-flaws
  I1     只能操作自己仓库        (CWE-639)  → idor-broken-object-authorization
  I-secret CI secret / webhook 不越权读取 (CWE-639)  → privacy-pii-disclosure
  [+v3.1] I-wiki    wiki/issue 不泄露内部信息        (CWE-200)  → privacy-pii-disclosure
  [+v3.1] I-runner  CI runner 不被逃逸/接管           (CWE-269)  → non-web-targets-methodology
  [+v3.1] I-mirror  镜像仓库凭据不泄露               (CWE-798)  → non-web-targets-methodology
  [+v3.1] I-merge   保护分支不被绕过强制合入          (CWE-840)  → business-logic-vulnerabilities
流:
  低权 → push 受保护分支(绕过 → 违反 I-merge)
  [+v3.1] fork PR → runner 执行恶意 step → 逃逸(违反 I-runner)
```

---

## §对象存储模板（S3 / OSS / MinIO / COS）

```
对象:   bucket / object / presign-url / acl / upload / multipart
        [+v3.1] lifecycle / versioning / cors / bucket-policy / object-metadata
角色:   匿名 / 跨账号 / 自己 / 管理员
必测写端点:
        upload（匿名上传覆盖）
        delete（匿名删）
        列举（匿名列对象）
        [+v3.1] versioning(覆盖+删版本) / bucket-policy(改公开)
不变量:
  I4       匿名不可读/写桶            (CWE-284)  → authbypass-authentication-flaws + idor-broken-object-authorization
  I-presign 预签名 URL 不可枚举/越权  (CWE-639)  → idor-broken-object-authorization
  I-acl    ACL 不暴露他人对象         (CWE-639)  → idor-broken-object-authorization
  [+v3.1] I-cors    桶 CORS 配置不允任意域          (CWE-942)  → security-headers
  [+v3.1] I-version 版本控制不被覆盖/删版本绕过      (CWE-639)  → non-web-targets-methodology
  [+v3.1] I-policy  bucket policy 不开放 public/*    (CWE-732)  → non-web-targets-methodology
  [+v3.1] I-metadata 对象元数据(含 PII) 不泄露       (CWE-200)  → privacy-pii-disclosure
流:
  pull: 匿名列举/直读（默认公开？）
  upload: 匿名 PUT 覆盖
  [+v3.1] 匿名写 bucket-policy → 整桶公开(违反 I-policy)
```

---

## §云配置 / IAM 身份模板

```
对象:   role / policy / user / assume-role / ak-sk / bucket-policy
        [+v3.1] group / instance-profile / trust-policy / imds / lambda / kms / quota
角色:   匿名 / 低权 / 自己 / 管理员
必测写端点:
        assume-role（提权）
        policy 改通配 `*:*`
        AK/SK 泄露利用
        [+v3.1] trust-policy(改信任) / lambda(部署提权) / kms(越权解密)
不变量:
  I-iam  最小权限(无 `*:*`)          (CWE-269)  → non-web-targets-methodology
  I1     只能操作自己资源  → idor-broken-object-authorization
  I-cred AK/SK 不硬编码/不泄露       (CWE-798)  → non-web-targets-methodology
  [+v3.1] I-passrole  iam:PassRole+Lambda/EC2 不可提权到 admin (CWE-269)  → non-web-targets-methodology
  [+v3.1] I-imds     IMDSv1 经 SSRF 取临时凭证        (CWE-918)  → non-web-targets-methodology
  [+v3.1] I-kms      KMS 密钥不过宽授权/可越权解密     (CWE-269)  → non-web-targets-methodology
  [+v3.1] I-trust    role trust policy 不被外部账号接管 (CWE-639)  → non-web-targets-methodology
  [+v3.1] I-enum     用户/角色/组可枚举(接管路径)      (CWE-200)  → authbypass-authentication-flaws
  [+v3.1] I-quota    资源创建无配额限制(资源耗尽)      (CWE-770)  → business-logic-vulnerabilities
流:
  低权 → assume-role → 提权到 admin
  [+v3.1] SSRF → IMDSv1 → 临时凭证 → PassRole+Lambda → 控实例(违反 I-imds/I-passrole)
```

---

## §容器 / K8s 模板

```
对象:   pod / secret / namespace / rbac / apiserver / serviceaccount
        [+v3.1] networkpolicy / admission / kubelet / etcd / pv / configmap
角色:   匿名 / 低权 / 自己 / 管理员
必测写端点:
        exec pod（命令执行）
        read secret（读密钥）
        create privileged pod（逃逸）
        [+v3.1] kubelet(匿名 API) / etcd(未授权) / configmap(密钥泄露)
不变量:
  I-rbac  RBAC 不过宽(跨 ns)         (CWE-269)  → non-web-targets-methodology
  I-secret Secret 不越权读           (CWE-639)  → non-web-targets-methodology + privacy-pii-disclosure
  I-apiserver API Server 不匿名暴露  (CWE-284)  → non-web-targets-methodology
  [+v3.1] I-escape  privileged/hostPath/可写 SA token 逃逸 (CWE-269)  → non-web-targets-methodology
  [+v3.1] I-kubelet  kubelet 10250/10255 不匿名       (CWE-284)  → non-web-targets-methodology
  [+v3.1] I-etcd     etcd 2379 不未授权访问            (CWE-284)  → non-web-targets-methodology
  [+v3.1] I-networkpolicy 跨 ns 流量不过宽            (CWE-269)  → non-web-targets-methodology
  [+v3.1] I-configmap configmap 不存敏感(替代 secret)  (CWE-312)  → non-web-targets-methodology + privacy-pii-disclosure
流:
  低权 SA → exec → 读 secret → 逃逸
  [+v3.1] 创建特权 pod → hostPath 挂根 → 逃逸节点(违反 I-escape)
```

---

## §CD/CI 流水线模板（GitHub Actions / GitLab CI / Jenkins）

```
对象:   pipeline / workflow / secret / webhook / artifact / runner
        [+v3.1] cache / variable / job / trigger / job-token
角色:   匿名 / 外部贡献者 / 自己 / 管理员
必测写端点:
        pipeline 触发器注入(未授权执行)
        secret 读取(流水线泄露)
        webhook 伪造
        [+v3.1] cache(投毒) / variable(注入) / job-token(越权 API)
不变量:
  I-cicd 流水线触发须校验            (CICD-SEC-1)  → non-web-targets-methodology
  I-sa   SA 不过度特权(横向)         (CICD-SEC-2)  → non-web-targets-methodology
  I-dep  依赖链不被投毒              (CICD-SEC-3)  → non-web-targets-methodology
  [+v3.1] I-cache-cicd   构建缓存不被投毒(跨流水线复用)   (CICD-SEC-3)  → non-web-targets-methodology
  [+v3.1] I-variable 流水线变量不被注入/覆盖         (CWE-94)  → non-web-targets-methodology
  [+v3.1] I-artifact 产物不被篡改/替换               (CWE-494)  → non-web-targets-methodology
  [+v3.1] I-trigger  fork/外部触发不越权执行敏感 job  (CICD-SEC-1)  → non-web-targets-methodology
流:
  fork PR → 触发器执行恶意 step（供应链投毒）
  [+v3.1] 恶意 PR → 污染 cache → 下游流水线加载恶意依赖(违反 I-cache)
```

---

## §M4 证伪观测点（共性 · 适用本文件所有模板）

> v3.2 起新模板在各模板内写 ⑥ 证伪观测点；云/基础设施类多数为"连接/端口"观测，构建矩阵/状态机时对照：
> - 无凭证直连服务（redis/mongo/es/k8s/etcd）可读写数据 → 证伪 I-unauth / I-rbac / I-apiserver
> - 默认口令/弱口令登录管理面/控制台成功 → 证伪 I-default / I-default-cred
> - 低权角色 assume-role / PassRole+Lambda / 创建特权 pod 成功 → 证伪 I-iam / I-passrole / I-escape
> - SSRF 打到 IMDSv1 取临时凭证 / 打内网服务成功 → 证伪 I-imds / I-ssrf
> - 匿名列举/直读对象存储或改 bucket policy 为公开 → 证伪 I4 / I-policy
> - CI runner/缓存/变量被外部 PR 接管或注入 → 证伪 I-runner / I-cache-cicd / I-variable
> 详见 `infra_services.md` 各模板 ⑥ 证伪观测点（端口/连接型）。
