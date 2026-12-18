[CmdletBinding()]
param(
    [ValidateRange(15, 200)]
    [int]$Repeat = 30,
    [string]$OutDir = "runs/proj32-docker-competition-final",
    [string]$Image = "tracechain-agent-competition:2026-p0",
    [string]$CodexAuth = "$env:USERPROFILE\.codex\auth.json",
    [switch]$RealAgentTaskset,
    [string]$Model = "",
    [ValidateSet("", "collaboration", "repair", "audit", "shell", "delete", "competition", "loop")]
    [string]$TaskPair = "",
    [switch]$Rebuild
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$project = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$output = [IO.Path]::GetFullPath((Join-Path $project $OutDir))
$runsRoot = [IO.Path]::GetFullPath((Join-Path $project "runs"))
if (-not $output.StartsWith($runsRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw "OutDir 必须位于项目 runs 目录内"
}
if ((Test-Path -LiteralPath $output) -and (Get-ChildItem -LiteralPath $output -Force | Select-Object -First 1)) {
    throw "拒绝复用非空验收目录：$output"
}
if (-not (Test-Path -LiteralPath $CodexAuth -PathType Leaf)) {
    throw "未找到 Codex 认证文件：$CodexAuth"
}

docker version | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Docker Desktop 不可用" }

$imageExists = $false
docker image inspect $Image *> $null
if ($LASTEXITCODE -eq 0) { $imageExists = $true }
if ($Rebuild -or -not $imageExists) {
    docker build --pull=false -t $Image -f (Join-Path $project "docker\competition\Dockerfile") $project
    if ($LASTEXITCODE -ne 0) { throw "比赛验收镜像构建失败" }
}

$relative = [IO.Path]::GetRelativePath($project, $output).Replace('\', '/')
$containerOut = "/workspace/" + $relative
$name = "tracechain-p0-" + [Guid]::NewGuid().ToString("N").Substring(0, 12)
$imageId = (docker image inspect --format '{{.Id}}' $Image).Trim()
$started = [DateTimeOffset]::UtcNow

$arguments = @(
    "run", "--name", $name,
    "--entrypoint", "/bin/sh", "--user", "0:0", "--pid", "host",
    "--cap-add", "BPF", "--cap-add", "PERFMON", "--cap-add", "SYS_ADMIN",
    "--security-opt", "seccomp=unconfined", "--security-opt", "label=disable",
    "--network", "bridge",
    "--tmpfs", "/tmp:rw,nosuid,nodev,exec,size=2g",
    "--mount", "type=bind,source=$project,target=/source,readonly",
    "--mount", "type=bind,source=$CodexAuth,target=/run/secrets/codex-auth.json,readonly",
    "--env", "TRACECHAIN_OUT_DIR=$containerOut",
    "--env", "TRACECHAIN_REPEAT=$Repeat",
    "--env", "TRACECHAIN_REAL_AGENT_TASKSET=$([int]$RealAgentTaskset.IsPresent)",
    "--env", "TRACECHAIN_AGENT_MODEL=$Model",
    "--env", "TRACECHAIN_TASK_PAIR=$TaskPair",
    "--workdir", "/workspace",
    $Image, "/source/tools/docker_competition_entrypoint.sh"
)

$containerRemoved = $false
try {
    & docker @arguments
    $containerExit = $LASTEXITCODE
    $finished = [DateTimeOffset]::UtcNow

    New-Item -ItemType Directory -Path $output -Force | Out-Null
    & docker cp "${name}:${containerOut}/." $output
    if ($LASTEXITCODE -ne 0) { throw "无法从一次性容器导出验收证据" }
}
finally {
    & docker rm $name *> $null
    $containerRemoved = ($LASTEXITCODE -eq 0)
}

$attestation = [ordered]@{
    schema_version = "tracechain-docker-competition-attestation-1.0"
    created_utc = $finished.ToString("o")
    started_utc = $started.ToString("o")
    image = $Image
    image_id = $imageId
    container_removed = $containerRemoved
    privileged = $false
    user = "0:0"
    pid_mode = "host"
    network_mode = "bridge"
    cap_add = @("BPF", "PERFMON", "SYS_ADMIN")
    security_options = @("seccomp=unconfined", "label=disable")
    source_handling = "host project read-only bind; copied to disposable container layer; only evidence exported after exit"
    credential_handling = "host auth.json read-only bind; copied to container tmpfs; value never recorded"
    repeat = $Repeat
    mode = $(if ($RealAgentTaskset) { "real-agent-taskset" } else { "competition" })
    model = $(if ($RealAgentTaskset -and $Model) { $Model } else { "unresolved CLI default" })
    task_pair = $TaskPair
    output = $relative
    exit_code = $containerExit
}
$attestation | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $output "docker-attestation.json") -Encoding utf8

Write-Host "Docker 比赛验收退出码：$containerExit"
Write-Host "证据目录：$output"
exit $containerExit
