[CmdletBinding()]
param([switch]$Stop, [switch]$BuildImage, [switch]$NoBrowser, [ValidateRange(1024,65535)][int]$Port = 8765)
$ErrorActionPreference = 'Stop'
$image = 'tracechain-agent-competition:2026-p0'
$project = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'judge_ui_contract.ps1')
$judgeSuffix = if ($Port -eq 8765) { 'judge-web' } else { "judge-web-$Port" }
$judgeRuns = Join-Path $project "runs\$judgeSuffix"
$judgeData = Join-Path $project "webapp\data\$judgeSuffix"
if ($Stop) {
    $name = "tracechain-judge-ebpf-web-$Port"
    if ($Port -eq 8767 -and -not (& docker ps -a --filter "name=^/$name$" --format '{{.Names}}')) { $name = 'tracechain-judge-ebpf-web' }
    & docker stop $name
    exit $LASTEXITCODE
}
function Test-JudgeEbpfWeb([int]$Candidate) {
    $matching = & docker ps --filter 'name=tracechain-judge-ebpf-web' --format '{{.Ports}}' 2>$null
    if ($LASTEXITCODE -ne 0 -or -not ($matching | Where-Object { $_ -match "127\.0\.0\.1:$Candidate->8765/tcp" })) { return $false }
    try {
        $health = Invoke-RestMethod "http://127.0.0.1:$Candidate/api/health" -TimeoutSec 3
        if ($health.status -ne 'ok') { return $false }
        $ui = Test-JudgeUiContract -Candidate $Candidate -ProjectRoot $project
        if (-not $ui.ok) { Write-Host "[INFO] $Candidate 上的服务不满足评委版界面要求：$($ui.reason)" }
        return $ui.ok
    } catch { return $false }
}
if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) {
    if (Test-JudgeEbpfWeb $Port) {
        Write-Host "eBPF 演示 Web 已在运行：http://127.0.0.1:$Port/"
        if (-not $NoBrowser) { Start-Process "http://127.0.0.1:$Port/" }
        exit 0
    }
    if ($Port -ne 8765) { throw "$Port 端口被其他服务占用。" }
    Write-Host '8765 已有不符合当前源码的服务；寻找具备驾驶舱与因果链的独立端口。'
    $alternates = @(8767,8770,8768,8771)
    foreach ($candidate in $alternates) {
        if ((Get-NetTCPConnection -LocalPort $candidate -State Listen -ErrorAction SilentlyContinue) -and (Test-JudgeEbpfWeb $candidate)) {
            Write-Host "已复用符合评委版要求的 eBPF Web：http://127.0.0.1:$candidate/"
            if (-not $NoBrowser) { Start-Process "http://127.0.0.1:$candidate/" }
            exit 0
        }
    }
    $freePort = $alternates | Where-Object { -not (Get-NetTCPConnection -LocalPort $_ -State Listen -ErrorAction SilentlyContinue) } | Select-Object -First 1
    if (-not $freePort) { throw '评委版可用端口均被占用；旧服务不会被替换，请退出占用服务后重试。' }
    $Port = [int]$freePort
}
$name = "tracechain-judge-ebpf-web-$Port"
& docker info --format '{{.ServerVersion}}' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Docker Engine 不可用' }
& docker image inspect $image *> $null
if ($LASTEXITCODE -ne 0) {
    if (-not $BuildImage) { throw '比赛镜像尚不存在。首次运行请显式使用 -BuildImage；构建可能需要联网。' }
    & docker build --pull=false -t $image -f (Join-Path $project 'docker\competition\Dockerfile') $project
    if ($LASTEXITCODE -ne 0) { throw '比赛镜像构建失败' }
}
Write-Host '将启动显式授权的 eBPF 演示容器：host PID、BPF/PERFMON/SYS_ADMIN、seccomp=unconfined。'
Write-Host '宿主源码只读挂载；仅 runs 和 webapp/data 可写；本模式不使用 Codex 凭据。'
New-Item -ItemType Directory -Force -Path $judgeRuns,$judgeData | Out-Null
$args = @(
    'run','--rm','-d','--name',$name,'--user','0:0','--pid','host',
    '--cap-add','BPF','--cap-add','PERFMON','--cap-add','SYS_ADMIN',
    '--security-opt','seccomp=unconfined','--security-opt','label=disable',
    '--network','bridge','-p',"127.0.0.1:${Port}:8765",
    '--tmpfs','/tmp:rw,nosuid,nodev,exec,size=1g',
    '--mount',"type=bind,source=$project,target=/source,readonly",
    '--mount',"type=bind,source=$judgeRuns,target=/workspace/runs",
    '--mount',"type=bind,source=$judgeData,target=/workspace/webapp/data",
    '--workdir','/workspace','--entrypoint','/bin/sh',$image,
    '/source/tools/judge_ebpf_web_entrypoint.sh'
)
& docker @args | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'eBPF 演示容器启动失败' }
for ($i=0; $i -lt 90; $i++) {
    $health = $null
    try { $health = Invoke-RestMethod "http://127.0.0.1:$Port/api/health" -TimeoutSec 2 } catch { }
    if ($health -and $health.status -eq 'ok') {
        $ui = Test-JudgeUiContract -Candidate $Port -ProjectRoot $project
        if (-not $ui.ok) {
            & docker stop $name | Out-Null
            throw "评委版界面验收失败：$($ui.reason)"
        }
        Write-Host "eBPF 演示 Web 已就绪，驾驶舱与因果链已核对：http://127.0.0.1:$Port/"
        if (-not $NoBrowser) { Start-Process "http://127.0.0.1:$Port/" }
        exit 0
    }
    Start-Sleep -Seconds 1
}
& docker logs --tail 60 $name
throw 'eBPF 演示服务启动超时；请查看容器日志和内核权限。'
