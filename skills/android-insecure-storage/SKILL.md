---
name: android-insecure-storage
description: >-
  Android insecure / cleartext storage testing playbook. Use when auditing APK for plaintext secrets in SharedPreferences/SQLite/external storage, world-readable files, backup extraction of private data, and hardcoded credentials. Driven by sec-workflow Part 2 + secdroid base (detect_insecure_storage / list_app_files / backup_extract / read_file). Maps to OWASP MASVS-STORAGE.
---

**执行契约（照 sec-workflow 执行）**：须在 `sec-workflow` **第二部分（软件测试）** 编排下加载，由 `secdroid` 底座提供机械+智能层（模块 ⑩ 不安全存储 / 模块 ④ 文件）。落库 finding 前须对照本 playbook checklist / CWE / MASVS·MASTG 口径，并满足 `secdroid` §D 四字段。输出对齐 `sec-report` §1.2 Android 专项。

# SKILL: Android Insecure / Cleartext Storage

> **AI LOAD INSTRUCTION**: Load for any APK during static+dynamic audit. Focus on plaintext tokens/PII in SharedPreferences/SQLite, `MODE_WORLD_READABLE` files, `adb backup` extractable private data, and hardcoded secrets in dex/resources. Base is `secdroid` (module ⑩ `detect_insecure_storage`; module ④ `list_app_files` / `backup_extract` / `read_file`; `detect_hardcoded_secrets`). Standard baseline: OWASP **MASVS-STORAGE** (MSTG-STORAGE-1/2: logs/device files contain no sensitive data).

### 速查（基于原文）

- **触发关键词**：明文存储、SharedPreferences/SQLite 明文、MODE_WORLD_READABLE、adb backup、硬编码密钥
- **核心检测**：
  ```
  secdroid detect_insecure_storage / detect_hardcoded_secrets / list_app_files / backup_extract
  ```
- **验证要点**：
  - 令牌/密码明文写 SharedPreferences/SQLite = 中–高危；`allowBackup=true` 无 `backupRules` = 中危
  - 动态（root/run-as）`backup_extract` 抽私有数据；无设备 `state=pending_dynamic`

## 1. WHEN TO LOAD THIS SKILL

Load at `sec-workflow` Part 2 static enumeration — storage surface inventory, then dynamic verify (root/run-as → `backup_extract`; if none, mark `pending_dynamic`).

## 2. CHECKLIST (CWE / MASVS)

| Check | Vuln | CWE | MASVS / severity base |
|---|---|---|---|
| Token/password in plaintext SharedPreferences/SQLite | Cleartext sensitive data | CWE-312 / CWE-522 | MASVS-STORAGE; Medium–High |
| File `MODE_WORLD_READABLE/WRITEABLE` | Over-authorization | CWE-276 | MASVS-STORAGE; Medium |
| `allowBackup=true` without `backupRules` | Private data backup-exportable | CWE-200 / CWE-922 | MASVS-STORAGE; Medium |
| Sensitive data on external storage | Readable by other apps | CWE-922 | MASVS-STORAGE; Medium |
| Hardcoded key/token in dex/resources | Credential leak | CWE-798 / CWE-259 | MASVS-STORAGE / MASVS-CRYPTO; Medium–High |
| Logging sensitive data | Log leak (violates MSTG-STORAGE-1) | CWE-532 | MASVS-STORAGE; Low–Medium |

**Hardening baseline**: store sensitive data in `EncryptedSharedPreferences` / Android Keystore; `allowBackup="false"` or configure `backupRules`; external storage only for non-sensitive; never log PII.

## 3. QUICK TRIAGE

1. `detect_insecure_storage` → risky storage points; `detect_hardcoded_secrets` → hardcoded.
2. `list_app_files` + `read_file` sample-read files to verify real plaintext sensitive data (mask after record).
3. Dynamic verify: `backup_extract` pull private data (root fails → auto `run-as` fallback, `data.access_mode` marks actual channel); no device → `state=pending_dynamic`.
4. False-positive filter (`secdroid` §B): exclude `R.java`/`BuildConfig` noise; confirm sink in business class.

## 4. RELATED ROUTES

- Cleartext transmission: [android-cleartext-transmission](../android-cleartext-transmission/SKILL.md)
- Permission / privacy: [android-permission-privacy](../android-permission-privacy/SKILL.md)
- Base capability overview: [secdroid](../secdroid/SKILL.md)

## 5. REFERENCES

- OWASP MASVS-STORAGE: https://mas.owasp.org/MASVS/
- OWASP MASTG (Android data storage testing, MSTG-STORAGE-1/2): https://mas.owasp.org/MASTG/
- Android developer storage risks (Improperly Exposed Directories / Sensitive Data in External Storage): https://developer.android.com/privacy-and-security/risks
