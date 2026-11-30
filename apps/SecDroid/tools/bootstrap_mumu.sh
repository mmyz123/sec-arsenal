#!/usr/bin/env bash
set +e
ADB="C:/Program Files/Netease/MuMu/nx_main/adb.exe"
S=127.0.0.1:16384
echo "[1] wait for adb $S"
for i in $(seq 1 30); do
  p=$("$ADB" -s $S get-state 2>/dev/null)
  if [ "$p" = "device" ]; then echo "  adb online"; break; fi
  sleep 2
done
echo "[2] root check"; "$ADB" -s $S shell "id" 2>&1 | head -1
echo "[3] frida-server"; 
FS=$("$ADB" -s $S shell "ls /data/local/tmp/ 2>/dev/null | grep -i frida | head -1" 2>/dev/null | tr -d '\r')
echo "  found: $FS"
if [ -z "$("$ADB" -s $S shell "pidof frida-server" 2>/dev/null | tr -d '\r')" ]; then
  echo "  starting frida-server..."
  "$ADB" -s $S shell "nohup setsid /data/local/tmp/$FS -D >/data/local/tmp/frida.log 2>&1 &" 2>&1 | head -1
  sleep 3
fi
echo "  frida pid=$("$ADB" -s $S shell "pidof frida-server" 2>/dev/null | tr -d '\r')"
echo "[4] forward tcp:27042"; "$ADB" -s $S forward tcp:27042 tcp:27042 2>&1 | head -1
echo "[5] launch 示例应用"; "$ADB" -s $S shell "am start -n com.example.target/com.example.target.login.SplashActivity" 2>&1 | head -2
for i in 1 2 3 4 5 6; do
  pid=$("$ADB" -s $S shell "pidof com.example.target" 2>/dev/null | tr -d '\r' | head -1)
  echo "  [$i] lchg pid=$pid"; [ -n "$pid" ] && break; sleep 2
done
echo "[done]"
