@echo off
setlocal
title XGTX Uninstall
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Uninstall-XGTX.ps1"
set "XGTX_EXIT=%ERRORLEVEL%"
if not "%XGTX_EXIT%"=="0" (
  echo.
  echo XGTX uninstall stopped with error %XGTX_EXIT%.
  pause
)
exit /b %XGTX_EXIT%
