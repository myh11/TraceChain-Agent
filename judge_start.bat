@echo off
setlocal
set "PROJECT=%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%PROJECT%tools\judge_preflight.ps1"
echo.
echo [1] Web and WSL/strace controlled experiments
echo [2] Docker eBPF Web (explicit host PID and BPF capabilities)
echo [3] Exit
choice /C 123 /N /M "Select mode: "
if errorlevel 3 exit /b 0
if errorlevel 2 (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%PROJECT%tools\judge_ebpf_web.ps1" -BuildImage
  if errorlevel 1 (
    echo [ERROR] eBPF Web did not start. See the reason above.
    pause
    exit /b 1
  )
  exit /b 0
)
call "%PROJECT%start_tracechain.bat"
if errorlevel 1 pause
endlocal
