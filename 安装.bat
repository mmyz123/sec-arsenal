@echo off
setlocal
chcp 65001 >nul
echo.
echo   SecArsenal - one-click local install
echo   Installing from the folder this .bat file lives in.
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" -Source Local %*
set RC=%ERRORLEVEL%
echo.
if "%RC%"=="0" (
  echo   Done. Restart WorkBuddy, then select the vuln-hunter expert.
) else (
  echo   Install FAILED. Read the messages above.
)
echo.
echo   Press any key to close...
pause >nul
exit /b %RC%
