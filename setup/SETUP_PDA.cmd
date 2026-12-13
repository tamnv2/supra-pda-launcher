@echo off
setlocal
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0SETUP_PDA.ps1" %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" echo Setup completed with errors. See setup-logs.
if /I not "%~1"=="-Silent" pause
exit /b %RC%
