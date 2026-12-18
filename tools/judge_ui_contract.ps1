function Test-JudgeUiContract {
    param([ValidateRange(1024,65535)][int]$Candidate, [string]$ProjectRoot)
    $base = "http://127.0.0.1:$Candidate"
    $client = New-Object System.Net.WebClient
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $health = Invoke-RestMethod "$base/api/health" -TimeoutSec 3
        if ($health.status -ne 'ok') { return @{ ok = $false; reason = '后端健康接口未返回 ok' } }
        $assets = @(
            @{ local = 'index.html'; remote = '/' },
            @{ local = 'kernel-cockpit.css'; remote = '/kernel-cockpit.css' },
            @{ local = 'js/features/kernel-cockpit.js'; remote = '/js/features/kernel-cockpit.js' },
            @{ local = 'js/features/agent-monitor.js'; remote = '/js/features/agent-monitor.js' },
            @{ local = 'js/features/live-graph.js'; remote = '/js/features/live-graph.js' }
        )
        foreach ($asset in $assets) {
            $localPath = Join-Path (Join-Path $ProjectRoot 'frontend') $asset.local
            if (-not (Test-Path -LiteralPath $localPath -PathType Leaf)) {
                return @{ ok = $false; reason = "本地缺少 $($asset.local)" }
            }
            $localBytes = [System.IO.File]::ReadAllBytes($localPath)
            $remoteBytes = $client.DownloadData($base + $asset.remote)
            $localHash = [BitConverter]::ToString($sha.ComputeHash($localBytes))
            $remoteHash = [BitConverter]::ToString($sha.ComputeHash($remoteBytes))
            if ($localHash -ne $remoteHash) {
                return @{ ok = $false; reason = "运行中页面版本与源码不一致：$($asset.local)" }
            }
            if ($asset.local -eq 'index.html') {
                $html = [System.Text.Encoding]::UTF8.GetString($remoteBytes)
                foreach ($id in @('kernelCockpit', 'cockpitStoryMark', 'agentCausalPreview', 'liveGraph')) {
                    if (-not $html.Contains("id=`"$id`"")) {
                        return @{ ok = $false; reason = "页面缺少核心模块：$id" }
                    }
                }
            }
        }
        $runs = Invoke-RestMethod "$base/api/agents/runs?limit=1" -TimeoutSec 3
        if ($null -eq $runs.items) { return @{ ok = $false; reason = '多 Agent 因果链接口不可用' } }
        $streamRoute = $false
        try {
            $client.DownloadString("$base/api/tasks/00000000000000000000000000000000/stream") | Out-Null
        } catch [System.Net.WebException] {
            $response = $_.Exception.Response
            if ($response -and [int]$response.StatusCode -eq 404) {
                $reader = New-Object System.IO.StreamReader($response.GetResponseStream(), [System.Text.Encoding]::UTF8)
                try {
                    $body = $reader.ReadToEnd() | ConvertFrom-Json
                    $streamRoute = $body.error -eq '多智能体任务不存在'
                } finally { $reader.Dispose(); $response.Dispose() }
            }
        }
        if (-not $streamRoute) { return @{ ok = $false; reason = '驾驶舱实时事件流接口不可用' } }
        return @{ ok = $true; reason = '驾驶舱、告警因果链与当前源码一致' }
    } catch {
        return @{ ok = $false; reason = $_.Exception.Message }
    } finally {
        $client.Dispose()
        $sha.Dispose()
    }
}
