# Compatibility entry point for an explicitly migrated profile. It does not
# rewrite old tasks, discover/kill SSH processes, or import keys/secrets.
[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')][string]$TunnelProfile = 'dsh',
    [string]$ProfilePath,
    [string]$RuntimePath,
    [string]$SourceEntryPath,
    [ValidateSet('run','watchdog','check','status')][string]$Mode = 'run',
    [string]$ConfigPath,
    [ValidateRange(1,600)][int]$BackoffStartSec = 5,
    [ValidateRange(1,600)][int]$BackoffMaxSec = 300,
    [ValidateRange(1,600)][int]$StableResetSec = 120,
    [ValidateRange(1,12)][int]$MaxAttemptsPerMinute = 8,
    [switch]$DirectOnly,
    [ValidateSet('auto','direct','relay','wss')][string]$Route = 'auto'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([string]::IsNullOrWhiteSpace($ProfilePath)) {
    $ProfilePath = Join-Path $env:LOCALAPPDATA "Blazar\tunnels\$TunnelProfile\profile.json"
}
if ([string]::IsNullOrWhiteSpace($RuntimePath)) {
    $RuntimePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'BLAZAR-Portable.exe'
}
foreach ($value in @($ProfilePath, $RuntimePath)) {
    if (-not [IO.Path]::IsPathRooted($value) -or -not (Test-Path -LiteralPath $value -PathType Leaf)) {
        throw 'Explicit migration required: provide absolute -ProfilePath and -RuntimePath from install-tunnel.ps1.'
    }
}
$tunnelProfileData = Get-Content -LiteralPath $ProfilePath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($tunnelProfileData.schema_version -ne 1 -or $tunnelProfileData.profile -cne $TunnelProfile) {
    throw 'Profile identity/schema mismatch; no connection started.'
}
# An immutable installed profile is authoritative. Old explicit options must
# agree with it; they cannot silently mutate a pinned installation at launch.
$mapping = @{ BackoffStartSec='backoff_initial_seconds'; BackoffMaxSec='backoff_max_seconds';
              StableResetSec='stable_reset_seconds'; MaxAttemptsPerMinute='attempts_per_minute' }
$defaults = @{ backoff_initial_seconds=2; backoff_max_seconds=60; stable_reset_seconds=120; attempts_per_minute=6 }
foreach ($parameter in $mapping.Keys) {
    if ($PSBoundParameters.ContainsKey($parameter)) {
        $key = $mapping[$parameter]
        $property = if ($null -ne $tunnelProfileData.PSObject.Properties['timing']) { $tunnelProfileData.timing.PSObject.Properties[$key] } else { $null }
        $expected = if ($null -ne $property) { [int]$property.Value } else { $defaults[$key] }
        if ([int]$PSBoundParameters[$parameter] -ne $expected) { throw "Explicit $parameter differs from the installed profile; update through the installer." }
    }
}
if ($PSBoundParameters.ContainsKey('ConfigPath') -and
    [IO.Path]::GetFullPath($ConfigPath) -ine [IO.Path]::GetFullPath($tunnelProfileData.ssh.config_file)) {
    throw 'ConfigPath differs from the installed profile; update through the installer.'
}
if ($DirectOnly -or $PSBoundParameters.ContainsKey('Route')) {
    $requested = if ($DirectOnly) { 'direct' } else { $Route }
    $configured = if ($null -ne $tunnelProfileData.ssh.PSObject.Properties['route']) { $tunnelProfileData.ssh.route } else { 'auto' }
    if ($requested -cne $configured) { throw 'Route differs from the installed profile; update through the installer.' }
}
$arguments = @('--tunnel-supervisor', $Mode, '--config', [IO.Path]::GetFullPath($ProfilePath))
if (-not [string]::IsNullOrWhiteSpace($SourceEntryPath)) {
    if (-not [IO.Path]::IsPathRooted($SourceEntryPath) -or -not (Test-Path -LiteralPath $SourceEntryPath -PathType Leaf)) {
        throw 'SourceEntryPath must be an existing absolute tunnel_runtime.py path.'
    }
    $arguments = @('-I','-S','-B','-u',[IO.Path]::GetFullPath($SourceEntryPath),$Mode,'--config',[IO.Path]::GetFullPath($ProfilePath))
}
& $RuntimePath @arguments
exit $LASTEXITCODE
