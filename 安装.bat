@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"

if not "%~1"=="" goto direct

echo.
echo   SecArsenal - one-click local install
echo.
echo   Choose target agent:
echo     1. WorkBuddy (default)
echo     2. Claude Code
echo     3. Codex CLI
echo     4. Gemini CLI
echo     5. Cursor
echo     6. GitHub Copilot
echo     7. OpenCode
echo     8. Agent Skills (~/.agents)
echo.
set "AGENT_NUM="
set /p "AGENT_NUM=Enter number [1]: "
if "%AGENT_NUM%"=="" set "AGENT_NUM=1"
set "AGENT=workbuddy"
if "%AGENT_NUM%"=="2" set "AGENT=claude"
if "%AGENT_NUM%"=="3" set "AGENT=codex"
if "%AGENT_NUM%"=="4" set "AGENT=gemini"
if "%AGENT_NUM%"=="5" set "AGENT=cursor"
if "%AGENT_NUM%"=="6" set "AGENT=copilot"
if "%AGENT_NUM%"=="7" set "AGENT=opencode"
if "%AGENT_NUM%"=="8" set "AGENT=agents"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" -Source Local -Agent %AGENT%
set RC=%ERRORLEVEL%
goto done

:direct
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" -Source Local %*
set RC=%ERRORLEVEL%

:done
echo.
if "%RC%"=="0" (
  echo   Done. Restart your agent and select the vuln-hunter expert.
  echo   Feature catalog: SKILLS.md in your agent's skills directory.
  echo   Try: "I have written authorization for example.com, run sec-workflow and show each step"
) else (
  echo   Install FAILED. Read the messages above.
)
echo.
echo   Press any key to close...
pause >nul
exit /b %RC%
