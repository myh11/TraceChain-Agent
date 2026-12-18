[CmdletBinding()]
param()
$ErrorActionPreference = 'Continue'
$project = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'judge_ui_contract.ps1')
Write-Host 'TraceChain-Agent 评委环境检查'
Write-Host "项目：$project"

$python = Get-Command py, python -ErrorAction SilentlyContinue | Select-Object -First 1
if ($python) { Write-Host "[OK] Python 启动器：$($python.Source)" } else { Write-Host '[BLOCK] 未找到 Python 3.10+' }

try {
    $health = Invoke-RestMethod 'http://127.0.0.1:8765/api/health' -TimeoutSec 2
    $ui = Test-JudgeUiContract -Candidate 8765 -ProjectRoot $project
    if ($ui.ok) { Write-Host '[OK] 8765 已提供当前驾驶舱与因果链。' }
    else { Write-Host "[INFO] 8765 服务健康但不是当前评委版：$($ui.reason)；启动器会选择独立端口。" }
} catch { Write-Host '[INFO] 8765 端口尚无健康的项目服务，启动器将创建服务。' }

$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if ($wsl) {
    $distros = & wsl.exe --list --quiet 2>$null
    if ($LASTEXITCODE -eq 0 -and $distros) { Write-Host '[OK] WSL 可用；在线任务仍需在实际 Linux 中检查 strace/GCC。' }
    else { Write-Host '[INFO] WSL 未就绪；可以先查看页面和留存证据。' }
} else { Write-Host '[INFO] 未找到 WSL；Windows 只能查看页面和留存证据。' }

$docker = Get-Command docker -ErrorAction SilentlyContinue
if ($docker) {
    & docker info --format '{{.ServerVersion}}' *> $null
    if ($LASTEXITCODE -eq 0) {
        Write-Host '[OK] Docker Engine 可用。'
        & docker image inspect 'tracechain-agent-competition:2026-p0' *> $null
        if ($LASTEXITCODE -eq 0) { Write-Host '[OK] 比赛镜像已存在。' }
        else { Write-Host '[INFO] 比赛镜像尚未构建；eBPF 模式不可直接运行。' }
    } else { Write-Host '[INFO] Docker Engine 未运行；不会自动启动或提升权限。' }
} else { Write-Host '[INFO] 未找到 Docker；完整 eBPF 容器模式不可用。' }
Write-Host '预检只读取环境；不会挂载 bpffs、提权或启动 eBPF 探针。'
