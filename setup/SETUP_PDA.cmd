@echo off
setlocal
chcp 65001 >nul
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0SETUP_PDA.ps1" %*
set "RC=%ERRORLEVEL%"
exit /b %RC%
