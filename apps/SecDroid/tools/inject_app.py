import sys, time, subprocess, frida

HOST = "127.0.0.1:27042"
ADB = "C:/Program Files/Netease/MuMu/nx_main/adb.exe"
S = "127.0.0.1:16384"

BYPASS = [
    r"<USERPROFILE>/Desktop/SecDroid/golden_env/frida/ssl_pinning_bypass.js",
    r"<USERPROFILE>/Desktop/SecDroid/golden_env/frida/okhttp_proxy_bypass.js",
]

def on_msg(m, data):
    lvl = m.get("type")
    if lvl == "send":
        print("[script]", m.get("payload"))
    elif lvl == "error":
        print("[error]", m.get("description"))
    else:
        print("[msg]", lvl, m)

def get_pid(pkg):
    out = subprocess.run([ADB, "-s", S, "shell", "pidof", pkg],
                         capture_output=True, text=True, encoding="utf-8", errors="replace").stdout.strip()
    parts = [p for p in out.split() if p.isdigit()]
    return int(parts[0]) if parts else None

def main():
    pkg = sys.argv[1]
    hold = int(sys.argv[2]) if len(sys.argv) > 2 else 45
    trigger = sys.argv[3] if len(sys.argv) > 3 else None
    pid = get_pid(pkg)
    if pid is None:
        print("[!] cannot resolve pid for", pkg)
        sys.exit(2)
    dev = frida.get_device_manager().add_remote_device(HOST)
    print("[*] attaching", pkg, "pid", pid)
    sess = dev.attach(pid)
    sess.on("detached", lambda r: print("[!] detached:", r))
    scripts = list(BYPASS)
    if trigger:
        scripts.append(trigger)
    for s in scripts:
        try:
            with open(s, encoding="utf-8") as f:
                code = f.read()
            sc = sess.create_script(code)
            sc.on("message", on_msg)
            sc.load()
            print("[+] loaded", s.split("/")[-1])
        except Exception as e:
            print("[!] load failed", s, repr(e))
    print("[*] holding %ds for capture..." % hold)
    while hold > 0:
        time.sleep(5)
        hold -= 5
        print("[*] alive, %ds left" % hold)
    sess.detach()
    print("[*] done")

if __name__ == "__main__":
    main()
