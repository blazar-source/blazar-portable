#requires -Version 5.1
param()
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\installers\install-tunnel.ps1')
Initialize-BlazarTaskNative
$owner=Get-BlazarOwnerSid
$base=Join-Path ([IO.Path]::GetTempPath()) ('BLAZAR-PrivateFiles-Fixture-'+[Guid]::NewGuid().ToString('N'))
New-BlazarPrivateDirectory $base $owner
try {
    $target=Join-Path $base 'record.txt'
    Write-BlazarNewPrivateFile $target ([Text.Encoding]::UTF8.GetBytes('fixture-only')) $owner
    $held=Open-BlazarPinnedFile $target $owner -Private
    $held.stream.Dispose()
    $failed=$false
    try { Write-BlazarNewPrivateFile $target ([Text.Encoding]::UTF8.GetBytes('overwrite')) $owner }
    catch { $failed=$true }
    if(-not $failed -or [IO.File]::ReadAllText($target) -cne 'fixture-only'){throw 'NO_CLOBBER_FAILED'}
    New-BlazarPrivateDirectory (Join-Path $base 'task-scheduler') $owner
    $fixture=[pscustomobject]@{data=[pscustomobject]@{state_directory=$base;owner_sid=$owner;profile='fixture'}}
    Write-BlazarTaskEvent $fixture 'created' 'test'
    Write-BlazarTaskEvent $fixture 'checked' 'test'
    $log=Join-Path $base 'task-scheduler\watchdog.jsonl'
    $held=Open-BlazarPinnedFile $log $owner -Private
    $held.stream.Dispose()
    $events=@(Get-Content -LiteralPath $log | ForEach-Object {$_ | ConvertFrom-Json})
    if($events.Count -ne 2 -or $events[0].event -ne 'created' -or $events[1].event -ne 'checked'){throw 'LOG_FAILED'}
    # An existing foreign-readable log must stay unchanged.
    $acl=[IO.File]::GetAccessControl($log)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new('S-1-1-0'),'Read','Allow'))
    [IO.File]::SetAccessControl($log,$acl)
    $before=[IO.File]::ReadAllText($log)
    Write-BlazarTaskEvent $fixture 'must-not-write'
    if([IO.File]::ReadAllText($log) -cne $before){throw 'FOREIGN_ACL_CHANGED'}
    Write-Output 'PRIVATE_TUNNEL_PS51_FILES_AND_EVENTS_PASS'
} finally {
    # Only the unique disposable fixture created above.
    Remove-Item -LiteralPath $base -Recurse -Force
}
