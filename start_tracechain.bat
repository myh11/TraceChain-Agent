@echo off
setlocal
title TraceChain-Agent Launcher
set "ROOT=%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%tools\judge_local_web.ps1"
set "RESULT=%ERRORLEVEL%"
if not "%RESULT%"=="0" (
  echo [ERROR] Current cockpit and causal chain were not verified. See the reason above.
  pause
)
endlocal & exit /b %RESULT%

