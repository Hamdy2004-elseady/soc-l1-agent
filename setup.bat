@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo.
echo  ============================================
echo   SOC L1 Agent - setup
echo   بيتأكد من Ollama، وينزّل الموديل مرة واحدة (~5 جيجا)
echo   مش بيغيّر أي إعداد في ويندوز
echo  ============================================
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1"
echo.
pause
