@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo.
echo  ============================================
echo   SOC L1 Agent - setup
echo   بينزّل Ollama والموديل مرة واحدة بس (حوالي 4 جيجا)
echo  ============================================
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1"
echo.
pause
