param(
    [Parameter(Mandatory=$true)][string]$Config,
    [Parameter(Mandatory=$true)][string]$Target,
    [switch]$Apply,
    [switch]$SkipDependencies
)
$ErrorActionPreference = 'Stop'
$Installer = Join-Path $PSScriptRoot 'install.py'
$Arguments = @($Installer, 'agent', '--config', $Config, '--target', $Target)
if ($Apply) { $Arguments += '--apply' }
if ($SkipDependencies) { $Arguments += '--skip-dependencies' }
& python @Arguments
exit $LASTEXITCODE
