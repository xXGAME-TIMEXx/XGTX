@echo off
setlocal
title XGTX Windows Setup
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-XGTX.ps1"
set "XGTX_EXIT=%ERRORLEVEL%"
if not "%XGTX_EXIT%"=="0" (
  echo.
  echo XGTX setup stopped with error %XGTX_EXIT%.
  echo Read the message above. Do not share wallet passwords or recovery words.
  pause
)
exit /b %XGTX_EXIT%
