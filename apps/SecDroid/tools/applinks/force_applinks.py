#!/usr/bin/env python3
# force_applinks.py  —  绕过系统浏览器截胡，强制 App Links 归属目标 App
# 痛点1: 模拟器无 App Links 验证 -> https 深链被系统浏览器截胡
# 用法:
#   python force_applinks.py com.example.target
#   python force_applinks.py com.example.target "https://example.com/path" .SplashActivity
#
# 注意: 必须与 MuMu 实例 0 的 adb 端点通信（裸 `adb` 在此环境无法解析）。
import subprocess
import sys

ADB = "C:/Program Files/Netease/MuMu/nx_main/adb.exe"
ADB_EP = "127.0.0.1:16384"
PKG = sys.argv[1] if len(sys.argv) > 1 else "com.example.target"
URL = sys.argv[2] if len(sys.argv) > 2 else None
CLS = sys.argv[3] if len(sys.argv) > 3 else None  # 例如 .SplashActivity 或 com.xxx.SplashActivity


def run(cmd):
    print(">", " ".join(cmd))
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.stdout.strip():
        print(r.stdout.strip())
    if r.returncode != 0 and r.stderr.strip():
        print("[stderr]", r.stderr.strip())


# 1) 声明 App Links 全部由本应用处理（覆盖系统默认浏览器）
run([ADB, "-s", ADB_EP, "shell", f"pm set-app-links --package {PKG} 1 all"])
run([ADB, "-s", ADB_EP, "shell", f"am set-app-links --set 1 {PKG}"])

# 2) 直接强拉组件，规避系统选择器
if URL:
    comp = f"{PKG}/{CLS}" if CLS else f"{PKG}"
    run([ADB, "-s", ADB_EP, "shell", f"am start -n {comp} -d '{URL}' -W"])
    print(f"[+] 已尝试将 {URL} 直接送往 {comp}")
else:
    print("[*] 未提供 URL，仅完成 App Links 归属声明。")

# 3) 回读确认归属状态（验证脚本确实生效）
print("[*] 回读 App Links 状态:")
run([ADB, "-s", ADB_EP, "shell", f"pm get-app-links {PKG}"])
