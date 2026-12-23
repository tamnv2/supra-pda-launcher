@echo off
setlocal
chcp 65001 >nul
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0SETUP_PDA.ps1" %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" echo Cai dat PDA chua hoan tat hoac gap loi (ma %RC%). Xem chi tiet trong thu muc setup-logs.
if /I not "%~1"=="-Silent" pause
exit /b %RC%
