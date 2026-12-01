# 第三方权利声明

本仓库是聚合与脱敏分发，不构成对第三方组件的重新授权。各组件权利归原作者或权利人所有。

## 本仓库原创部分

安装器（`install.ps1` / `install.sh` / `安装.bat`）、适配与校验脚本（`tools/`）、统一 Python 包（`src/secars/`）、编排配置、文档与聚合结构，适用根目录 [LICENSE](../LICENSE) 所声明的 MIT 许可，适用范围以该文件为准。

## 聚合的第三方组件

| 组件 | 权利状态 | 说明 |
|---|---|---|
| reconbot | MIT | 见 `apps/reconbot/LICENSE` |
| VulnShot | 源码随附 | 构建产物与第三方依赖不在本仓库 |
| SecDroid | 源码随附 | 从历史版本补齐，已脱敏本机路径 |
| SecBrowser | 源码随附 | C# / WinUI3，仅通过 JSON-RPC 桥接调用 |
| 88 个 skill / playbook | 多数未显式声明许可 | 按原作者权利保留；本仓库仅做聚合与脱敏，不因聚合重新授权 |

## 外部依赖

外部安全工具与浏览器运行时二进制（SecBrowser CEF、adb、frida-server、MuMu 等）**不在本仓库**，由使用者按各自许可自行获取。本项目的安装器不会自动下载这些二进制。

## 下架请求

若某组件的权利人要求下架，请按 [SECURITY.md](../SECURITY.md) 的联系方式提出，将立即移除。打包范围与脱敏处理细节见 [MANIFEST.md](MANIFEST.md)。
