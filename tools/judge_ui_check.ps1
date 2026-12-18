[CmdletBinding()]
param([ValidateRange(1024,65535)][int]$Port = 8765, [switch]$Quiet)
$ErrorActionPreference = 'Stop'
$project = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'judge_ui_contract.ps1')
$result = Test-JudgeUiContract -Candidate $Port -ProjectRoot $project
if (-not $Quiet) { Write-Host "[$Port] $($result.reason)" }
if ($result.ok) { exit 0 }
exit 1
