# File Access & Upload — 完整载荷 · 工具链 · 利用细节

> 本文件是 `file-access-vuln` playbook 的**参考细节层**（P3 拆分产物）。薄核心 `SKILL.md` 只保留可执行核心（思路·执行契约·指纹·路由）；本 router 为 P1 分类入口，**具体路径穿越 / 任意文件读 / 上传绕过的完整载荷与变体样本已下沉到专题子 skill**：
> - [Path Traversal LFI](../path-traversal-lfi/SKILL.md)：路径穿越、文件读取、`file://`/wrapper、包含链
> - [Upload Insecure Files](../upload-insecure-files/SKILL.md)：上传校验、存储路径、处理链、覆盖、预览与分享边界
>
> 穿越 / 编码变体矩阵（如 `../` / `....//` / `..%2f` / `%2e%2e/` / `..;/` / `%252e%252e%252f` 等）已在薄核心「网页流执行适配 · 本类 secbrowser 验证思路 ②」内联给出，可对照使用；需要时显式 Read 上述子 skill 取完整 payload 与场景步骤。
