@echo off
chcp 65001 >nul
set PYTHONIOENCODING=utf-8
cd /d "%~dp0"
py -3 --version >nul 2>nul
if errorlevel 1 (
  python agent.py %*
) else (
  py -3 agent.py %*
)
pause
