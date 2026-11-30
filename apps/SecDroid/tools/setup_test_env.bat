@echo off
REM start_golden_env.bat  —  一键拉起黄金测试环境
REM 依赖: mumu-cli (MuMu 12), C:\Tools\adb.exe, frida(本机), mitmproxy(本机)
setlocal
set MUMU=C:\Program Files\Netease\MuMu\nx_main\mumu-cli.exe
set ADB=C:\Tools\adb.exe
set PKG=%1
if "%PKG%"=="" set PKG=com.example.target

echo [1/5] 启动 MuMu 实例 0
"%MUMU%" control --vmindex 0 launch
:wait
"%MUMU%" info --vmindex 0 | findstr "is_android_started" | findstr "true" >nul || (timeout /t 5 >nul & goto wait)

echo [2/5] adb root
"%ADB%" -s 127.0.0.1:16384 reconnect offline >nul 2>&1
"%ADB%" -s 127.0.0.1:16384 root
timeout /t 3 >nul
"%ADB%" -s 127.0.0.1:16384 reconnect offline >nul 2>&1

echo [3/5] 启动 frida-server
"%ADB%" -s 127.0.0.1:16384 shell "nohup /data/local/tmp/frida-server -D >/data/local/tmp/frida.log 2>&1 &"

echo [4/5] 设置设备代理 -> 主机 10.0.2.2:8080
"%ADB%" -s 127.0.0.1:16384 shell "settings put global http_proxy 10.0.2.2:8080"

echo [5/5] App Links 强制归属 %PKG%
"%ADB%" -s 127.0.0.1:16384 shell "am set-app-links --set 1 %PKG%"

echo.
echo 完成。请在另一个终端:
echo   启动抓包:  mitmdump --listen-port 8080 --mode regular
echo   注入绕过:  frida -U -f %PKG% -l frida/ssl_pinning_bypass.js -l frida/okhttp_proxy_bypass.js
endlocal
