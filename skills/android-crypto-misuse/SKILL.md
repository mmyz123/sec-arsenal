---
name: android-crypto-misuse
description: >-
  Android cryptographic misuse testing playbook. Use when auditing APK for weak ciphers (DES/3DES/RC4), hardcoded keys, ECB mode, broken hash (MD5/SHA1), insecure random, and flawed key derivation. Driven by sec-workflow Part 2 + secdroid base (detect_crypto_misuse / frida_cipher_hook_script). Maps to OWASP MASVS-CRYPTO.
---

**执行契约（照 sec-workflow 执行）**：须在 `sec-workflow` **第二部分（软件测试）** 编排下加载，由 `secdroid` 底座提供机械+智能层（模块 ⑬ 加密误用）。落库 finding 前须对照本 playbook checklist / CWE / MASVS·MASTG 口径，并满足 `secdroid` §D 四字段。输出对齐 `sec-report` §1.2 Android 专项。

# SKILL: Android Cryptographic Misuse

> **AI LOAD INSTRUCTION**: Load for any APK during static enumeration. Focus on weak ciphers (DES/3DES/RC4), hardcoded/embedded keys, ECB mode, broken hashes (MD5/SHA1), `SecureRandom` seeding flaws, and weak KDF (PBKDF2 iterations too low). Base is `secdroid` (module ⑬ `detect_crypto_misuse`; frida `frida_cipher_hook_script` for dynamic key extraction). Standard baseline: OWASP **MASVS-CRYPTO** (MSTG-CRYPTO-1 strong algorithms only).

### 速查（基于原文）

- **触发关键词**：弱加密、DES/3DES/RC4、硬编码密钥、ECB 模式、MD5/SHA1、弱 KDF、SecureRandom 弱种子
- **核心检测**：
  ```
  secdroid detect_crypto_misuse / frida_cipher_hook_script
  ```
- **验证要点**：
  - 硬编码密钥/IV = 高–中危；DES/3DES/RC4 / ECB / MD5/SHA1 = 中危
  - 动态（需设备+frida）hook `Cipher.doFinal` 抽密钥/明文证明可解密

## 1. WHEN TO LOAD THIS SKILL

Load at `sec-workflow` Part 2 static enumeration — crypto surface inventory, then dynamic verify (frida extract runtime key to prove decryptable).

## 2. CHECKLIST (CWE / MASVS)

| Check | Vuln | CWE | MASVS / severity base |
|---|---|---|---|
| Hardcoded key/IV in dex/assets | Key leak | CWE-321 / CWE-798 | MASVS-CRYPTO; High–Medium |
| DES/3DES/RC4 used | Weak cipher | CWE-327 | MASVS-CRYPTO (MSTG-CRYPTO-1); Medium |
| ECB mode (no random IV) | Mode flaw | CWE-327 | MASVS-CRYPTO; Medium |
| MD5/SHA1 for integrity/password | Broken hash | CWE-328 | MASVS-CRYPTO; Medium |
| `SecureRandom` weak/fixed seed | Predictable key | CWE-330 / CWE-320 | MASVS-CRYPTO; Medium–High |
| PBKDF2/scrypt/argon2 iterations too low / weak params | Weak KDF | CWE-326 | MASVS-CRYPTO; Low–Medium |

**Hardening baseline**: use AES-256-GCM / ChaCha20 (AEAD); store keys in Android Keystore, never hardcode; password hash Argon2id / scrypt / bcrypt (cost≥12); KDF iterations per NIST current guidance; `SecureRandom` default CSP, never `Math.random()` / fixed `setSeed`.

## 3. QUICK TRIAGE

1. `detect_crypto_misuse` → static misuse points (algorithm/mode/hardcoded).
2. Dynamic verify (needs device + frida): `frida_cipher_hook_script` hook `Cipher.doFinal` to extract key/plaintext, prove protected data decryptable.
3. No root/frida: `state=pending_dynamic` mark "theoretical risk / conditional inclusion" (`secdroid` §C/§D).
4. False-positive filter (`secdroid` §B): exclude 3rd-party SDK required compat algorithms misjudged as business defect.

## 4. RELATED ROUTES

- Cleartext storage: [android-insecure-storage](../android-insecure-storage/SKILL.md)
- Cleartext transmission: [android-cleartext-transmission](../android-cleartext-transmission/SKILL.md)
- Base capability overview: [secdroid](../secdroid/SKILL.md)

## 5. REFERENCES

- OWASP MASVS-CRYPTO: https://mas.owasp.org/MASVS/
- OWASP MASTG (Android crypto testing, MSTG-CRYPTO-1): https://mas.owasp.org/MASTG/
- Android developer Cryptography risks (Weak PRNG / Hardcoded Cryptographic Secrets / Broken or risky cryptographic algorithm): https://developer.android.com/privacy-and-security/risks
