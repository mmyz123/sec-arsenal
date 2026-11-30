import sys, time, frida

HOST = "127.0.0.1:27042"
PKG = "com.example.target"

scripts = [
    r"<USERPROFILE>/Desktop/SecDroid/golden_env/defeat_lc_crash.js",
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

def main():
    hold = int(sys.argv[1]) if len(sys.argv) > 1 else 80
    dev = frida.get_device_manager().add_remote_device(HOST)
    print("[*] spawning", PKG)
    pid = dev.spawn(PKG)
    print("[*] spawned pid", pid)
    sess = dev.attach(pid)
    sess.on("detached", lambda r: print("[!] detached:", r))
    print("[*] resuming (so Java runtime is ready)")
    dev.resume(pid)
    time.sleep(1.5)  # let the runtime initialize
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
