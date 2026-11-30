#!/usr/bin/env python3
# verify_env.py  —  自动探测黄金环境状态并写回 env_manifest.json
import json
import subprocess
import os

ADB = "adb"
EP = "127.0.0.1:16384"
HERE = os.path.dirname(os.path.abspath(__file__))


def sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=20)
    except Exception as e:
        return None


def probe():
    m = {}
    # root
    r = sh(f'{ADB} -s {EP} shell id')
    m["rooted"] = bool(r and "uid=0(root)" in r.stdout)
    # android version
    r = sh(f'{ADB} -s {EP} shell getprop ro.build.version.sdk')
    m["sdk"] = r.stdout.strip() if r else "?"
    # frida server running
    r = sh(f'{ADB} -s {EP} shell "ps -ef | grep frida-server | grep -v grep"')
    m["frida_server"] = bool(r and "frida-server" in r.stdout)
    # frida client connectivity
    r = sh("frida-ps -U 2>&1 | findstr /i android")
    m["frida_client_ok"] = bool(r and r.stdout.strip())
    # proxy setting
    r = sh(f'{ADB} -s {EP} shell settings get global http_proxy')
    m["device_proxy"] = r.stdout.strip() if r else "?"
    # user CA
    r = sh(f'{ADB} -s {EP} shell "test -f /data/misc/user/0/cacerts-added/c8750f0d.0 && echo YES"')
    m["user_ca_installed"] = bool(r and "YES" in r.stdout)
    # mitmproxy port
    r = sh('powershell -c "(Test-NetConnection 127.0.0.1 8080).TcpTestSucceeded"')
    m["mitmproxy_8080"] = "True" in (r.stdout if r else "")
    return m


def main():
    m = probe()
    out = os.path.join(HERE, "env_manifest_check.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"check": m, "pass": all([
            m["rooted"], m["frida_server"], m["frida_client_ok"],
            m["device_proxy"] == "10.0.2.2:8080", m["user_ca_installed"]
        ])}, f, ensure_ascii=False, indent=2)
    print(json.dumps(m, ensure_ascii=False, indent=2))
    print("\n[+] 写入", out)


if __name__ == "__main__":
    main()
