param([int]$FrontendPort = 18080, [int]$BackendPort = 18788, [switch]$VerifyOnly)
$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'tools/environment/start_local_console.ps1') -FrontendPort $FrontendPort -BackendPort $BackendPort -VerifyOnly:$VerifyOnly
