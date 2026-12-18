[CmdletBinding()]
param([ValidateRange(0,65535)][int]$Port = 0, [switch]$NoBrowser)
$ErrorActionPreference = 'Stop'
$project = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'judge_ui_contract.ps1')

$candidates = if ($Port -gt 0) { @($Port) } else { @(8765,8766,8768,8771) }
$selected = $null
foreach ($candidate in $candidates) {
    $listener = Get-NetTCPConnection -LocalPort $candidate -State Listen -ErrorAction SilentlyContinue
    if ($listener) {
        $ui = Test-JudgeUiContract -Candidate $candidate -ProjectRoot $project
        if ($ui.ok) {
            Write-Host "[OK] 复用已通过界面验收的服务：http://127.0.0.1:$candidate/"
            if (-not $NoBrowser) { Start-Process "http://127.0.0.1:$candidate/" }
            exit 0
        }
        Write-Host "[SKIP] $candidate 上是旧版或其他服务：$($ui.reason)"
        if ($Port -gt 0) { throw '指定端口不可复用；不会打开旧版页面。' }
        continue
    }
    $selected = $candidate
    break
}
if (-not $selected) { throw '没有可用的评委版 Web 端口；不会打开旧版页面。' }

$python = Get-Command py -ErrorAction SilentlyContinue | Select-Object -First 1
$arguments = @('-3','-m','webapp.server','--host','127.0.0.1','--port',"$selected")
if (-not $python) {
    $python = Get-Command python -ErrorAction SilentlyContinue | Select-Object -First 1
    $arguments = @('-m','webapp.server','--host','127.0.0.1','--port',"$selected")
}
if (-not $python) { throw '缺少 Python 3.10+；无法启动评委版 Web。' }
$logDir = Join-Path $project 'webapp\data\judge-local'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$stdout = Join-Path $logDir "web-$selected-$stamp.out.log"
$stderr = Join-Path $logDir "web-$selected-$stamp.err.log"
Write-Host "[START] 启动当前源码的 Web、SQLite 与因果链接口，端口 $selected。"
$serverProcess = Start-Process -FilePath $python.Source -ArgumentList $arguments -WorkingDirectory $project -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
for ($attempt = 0; $attempt -lt 90; $attempt++) {
    $ui = Test-JudgeUiContract -Candidate $selected -ProjectRoot $project
    if ($ui.ok) {
        Write-Host "[OK] $($ui.reason)：http://127.0.0.1:$selected/"
        if (-not $NoBrowser) { Start-Process "http://127.0.0.1:$selected/" }
        exit 0
    }
    if ($serverProcess.HasExited -and $attempt -gt 4) { break }
    Start-Sleep -Seconds 1
}
Write-Host "[ERROR] 评委版 Web 未通过界面验收：$($ui.reason)"
Write-Host "后端日志：$stderr"
throw '启动失败；未打开浏览器。'
