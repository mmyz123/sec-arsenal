import sys, time, subprocess, frida

HOST = "127.0.0.1:27042"
PKG = "com.example.target"
ADB = "C:/Program Files/Netease/MuMu/nx_main/adb.exe"
S = "127.0.0.1:16384"

scripts = [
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

def get_pid():
    out = subprocess.run([ADB, "-s", S, "shell", "pidof", PKG],
                         capture_output=True, text=True, encoding="utf-8", errors="replace").stdout.strip()
    parts = [p for p in out.split() if p.isdigit()]
    return int(parts[0]) if parts else None

def main():
    hold = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    pid = int(sys.argv[2]) if len(sys.argv) > 2 else get_pid()
    if pid is None:
        print("[!] cannot resolve pid for %s" % PKG)
        sys.exit(2)
    dev = frida.get_device_manager().add_remote_device(HOST)
    print("[*] device:", dev.name, dev.id, "| attaching pid", pid)
    sess = dev.attach(pid)
    sess.on("detached", lambda r: print("[!] detached:", r))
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
    print("[*] holding %ds for traffic capture..." % hold)
    while hold > 0:
        time.sleep(5)
        hold -= 5
        print("[*] alive, %ds left" % hold)
    sess.detach()
    print("[*] done")

if __name__ == "__main__":
    main()
