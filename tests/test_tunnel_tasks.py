"""Native Windows Task Scheduler acceptance, isolated from real tunnel profiles.

Ordinary discovery parses the two PowerShell programs on Windows. Explicitly set
BLAZAR_RUN_TASK_SCHEDULER_TESTS=1 and BLAZAR_TASK_TEST_PARENT to an existing folder
to exercise two newly named fixture tasks. The fake runtime never opens a socket.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
POWERSHELL = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"

# The CI parent can be PowerShell 7; Python inherits its PSModulePath, and
# Windows PowerShell 5.1 can then discover incompatible Core modules.
# Let the native child reconstruct its own module search path. Do not
# change machine/user policy, profile, PATH, or the installed tasks.
def native_powershell_env():
    return {key: value for key, value in os.environ.items()
            if key.casefold() != "psmodulepath"}


FIXTURE = r'''
param([string]$RepositoryRoot,[string]$PythonExe,[string]$FixtureParent)
$ErrorActionPreference='Stop'
. (Join-Path $RepositoryRoot 'installers\install-tunnel.ps1')
Initialize-BlazarTaskNative
function Assert-Fixture($Condition,[string]$Code) { if(-not $Condition){throw $Code} }
function Is-FixtureAlive([int]$ProcessId) { return $null -ne (Get-Process -Id $ProcessId -ErrorAction SilentlyContinue) }
function Wait-FixturePid([string]$Path,[int]$Previous=0) {
    $deadline=[DateTime]::UtcNow.AddSeconds(12)
    while([DateTime]::UtcNow -lt $deadline) {
        if([IO.File]::Exists($Path)) {
            try { $record=[IO.File]::ReadAllText($Path)|ConvertFrom-Json; if($record.pid -ne $Previous -and (Is-FixtureAlive $record.pid)){return [int]$record.pid} } catch {}
        }
        Start-Sleep -Milliseconds 100
    }
    throw 'FIXTURE_RUN_NOT_STARTED'
}
function New-FixtureText([string]$Path,[string]$Text) { Write-BlazarNewPrivateFile $Path ([Text.Encoding]::UTF8.GetBytes($Text)) $owner }
function Rewrite-FixtureText([string]$Path,[string]$Text) { [IO.File]::WriteAllText($Path,$Text,[Text.UTF8Encoding]::new($false)) }
function Restore-FixtureAcl([string]$Path,$Saved) {
    $access=[Security.AccessControl.AccessControlSections]::Access
    $sddl=$Saved.GetSecurityDescriptorSddlForm($access)
    if([IO.Directory]::Exists($Path)) {
        $restored=[Security.AccessControl.DirectorySecurity]::new()
        $restored.SetSecurityDescriptorSddlForm($sddl,$access)
        [IO.Directory]::SetAccessControl($Path,$restored)
    } else {
        $restored=[Security.AccessControl.FileSecurity]::new()
        $restored.SetSecurityDescriptorSddlForm($sddl,$access)
        [IO.File]::SetAccessControl($Path,$restored)
    }
}

$owner=Get-BlazarOwnerSid
$id=[Guid]::NewGuid().ToString('N')
$base=Join-Path $FixtureParent ('BLAZAR-TunnelTask-Fixture-'+$id)
$profile='task-fixture-'+$id.Substring(0,8)
$cases=[Collections.Generic.List[string]]::new()
$installationCreated=$false
$savedTaskXml=$null
$taskDrift=$false
$savedReceipt=$null
$fixtureReceipt=$null
$cleanupOk=$false
$tasksRemoved=$false
$failure=$null
$failureLocation=$null
$cleanupFailure=$null
$names=Get-BlazarTaskNames $profile $owner
$scheduler=Connect-BlazarScheduler
$folder=$scheduler.GetFolder('\')
Assert-Fixture ($null -eq (Get-BlazarExactTask $folder $names.run -AllowMissing)) 'FIXTURE_TASK_COLLISION'
Assert-Fixture ($null -eq (Get-BlazarExactTask $folder $names.watchdog -AllowMissing)) 'FIXTURE_TASK_COLLISION'
New-BlazarPrivateDirectory $base $owner
try {
    foreach($relative in @('agents','agents\windows','installers')) { New-BlazarPrivateDirectory (Join-Path $base $relative) $owner }
    foreach($name in @('install-tunnel.ps1','tunnel-task-watchdog.ps1')) {
        Write-BlazarNewPrivateFile (Join-Path $base ('installers\'+$name)) ([IO.File]::ReadAllBytes((Join-Path $RepositoryRoot ('installers\'+$name)))) $owner
    }
    . (Join-Path $base 'installers\install-tunnel.ps1')
    foreach($relative in @('agents\windows\tunnel_policy.py','agents\windows\tunnel_process.py','agents\windows\agent_channel.py','agents\windows\agent_settings.py','installers\safe_files.py')) {
        New-FixtureText (Join-Path $base $relative) '# Isolated scheduler fixture: intentionally unused import.'
    }
    $SourceScript=Join-Path $base 'agents\windows\tunnel_runtime.py'
    $fake=@'
import ctypes, hashlib, json, os, pathlib, sys, time
mode=sys.argv[1]
cfgpath=pathlib.Path(sys.argv[3])
cfg=json.loads(cfgpath.read_text(encoding='utf-8'))
state=pathlib.Path(cfg['state_directory'])
record=state/'fixture-run.json'
digest=hashlib.sha256(json.dumps(cfg,sort_keys=True,separators=(',',':')).encode()).hexdigest()
result=dict(ok=True,protocol='blazar-tunnel-supervisor-v1',runtime_version='fixture',profile=cfg['profile'],profile_digest=digest,state_directory=str(state),state_directory_exists=state.is_dir(),health_mode='transport-only',requires_state_directory_creation=not state.is_dir())
def alive(pid):
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    kernel.OpenProcess.argtypes=[ctypes.c_ulong,ctypes.c_int,ctypes.c_ulong]
    kernel.OpenProcess.restype=ctypes.c_void_p
    kernel.WaitForSingleObject.argtypes=[ctypes.c_void_p,ctypes.c_ulong]
    kernel.CloseHandle.argtypes=[ctypes.c_void_p]
    handle=kernel.OpenProcess(0x100000,False,pid)
    if not handle: return False
    try: return kernel.WaitForSingleObject(handle,0)==258
    finally: kernel.CloseHandle(handle)
if mode=='run':
    (state/'fixture-startup-state.txt').unlink(missing_ok=True)
    record.write_text(json.dumps(dict(pid=os.getpid(),started=time.time())),encoding='utf-8')
    time.sleep(180)
elif mode=='watchdog':
    pid=json.loads(record.read_text()).get('pid',0) if record.exists() else 0
    healthy=bool(pid and alive(pid))
    result.update(needs_start=not healthy,action='guard_healthy' if healthy else 'start_required')
    startup=state/'fixture-startup-state.txt'
    if healthy and startup.exists():
        stale=startup.read_text()=='stale'
        result.update(needs_start=False,needs_task_stop=stale,action='guard_startup_stale' if stale else 'guard_starting')
print(json.dumps(result))
'@
    New-FixtureText $SourceScript $fake
    $Config=Join-Path $base 'profile.json'
    $state=Join-Path $base 'state'
    New-FixtureText $Config (([ordered]@{schema_version=1;profile=$profile;state_directory=$state;health=@{mode='transport-only'}})|ConvertTo-Json -Compress)
    # Use a private copy of the test interpreter; hosted tool-cache ACLs
    # are not necessarily suitable for the product's runtime trust policy.
    $runtime=Join-Path $base 'python-runtime'
    New-BlazarPrivateDirectory $runtime $owner
    $stageScript=Join-Path $base 'stage-python.py'
    $stagePython=@'
import pathlib, shutil, sys

source = pathlib.Path(sys.base_prefix)
target = pathlib.Path(sys.argv[1])
for item in [source / 'python.exe', *source.glob('*.dll')]:
    shutil.copyfile(item, target / item.name)

def ignore(directory, names):
    return set(names) & {'site-packages', '__pycache__', 'test', 'tests'}

for name in ('Lib', 'DLLs'):
    shutil.copytree(source / name, target / name,
                    copy_function=shutil.copyfile, ignore=ignore)
'@
    New-FixtureText $stageScript $stagePython
    & $PythonExe -I -S -B $stageScript $runtime
    Assert-Fixture ($LASTEXITCODE -eq 0) 'PRIVATE_PYTHON_STAGE_FAILED'
    $RuntimePath=Join-Path $runtime 'python.exe'
    $runtimePin=Open-BlazarPinnedFile $RuntimePath $owner
    $runtimePin.stream.Dispose()
    $cases.Add('private_fixture_python_pinned')
    $LogonType='InteractiveToken'

    # Argument encoding round trip: spaces, quotes, trailing backslash, Cyrillic.
    $roundTrip=@('with space','quote"inside','trailing\','Юникод')
    $psi=[Diagnostics.ProcessStartInfo]::new($RuntimePath)
    $psi.UseShellExecute=$false; $psi.RedirectStandardOutput=$true
    $psi.Arguments=Join-BlazarArguments (@('-I','-B','-c','import json,sys; print(json.dumps(sys.argv[1:]))')+$roundTrip)
    $p=[Diagnostics.Process]::Start($psi); $observed=$p.StandardOutput.ReadToEnd()|ConvertFrom-Json; $p.WaitForExit(); $p.Dispose()
    Assert-Fixture (($observed -join "`n") -ceq ($roundTrip -join "`n")) 'ARGV_ROUNDTRIP_FAILED'
    $cases.Add('windows_argv_roundtrip')

    # Native filesystem checks reject exposed ACLs and hardlinks before any task action.
    $probe=Join-Path $base 'pin.txt'; New-FixtureText $probe 'original'
    $pin=Open-BlazarPinnedFile $probe $owner -Private; $originalHash=$pin.sha256; $pin.stream.Dispose()
    Rewrite-FixtureText $probe 'mutated'
    $denied=$false; try { $pin=Open-BlazarPinnedFile $probe $owner -Private -ExpectedHash $originalHash; $pin.stream.Dispose() } catch { $denied=$_.Exception.Message -eq 'PINNED_FILE_CHANGED' }
    Assert-Fixture $denied 'HASH_CHANGE_NOT_DENIED'; $cases.Add('pinned_file_change_refused')
    $acl=[IO.File]::GetAccessControl($probe)
    $openAcl=[IO.File]::GetAccessControl($probe)
    $openAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),'Read','Allow'))
    [IO.File]::SetAccessControl($probe,$openAcl)
    $denied=$false; try {$pin=Open-BlazarPinnedFile $probe $owner -Private; $pin.stream.Dispose()} catch {$denied=$_.Exception.Message -eq 'PRIVATE_ACL_REQUIRED'}
    Restore-FixtureAcl $probe $acl
    Assert-Fixture $denied 'EXPOSED_ACL_NOT_DENIED'; $cases.Add('foreign_acl_refused')
    $writableAcl=[IO.File]::GetAccessControl($probe)
    $writableAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),'Write','Allow'))
    [IO.File]::SetAccessControl($probe,$writableAcl)
    $denied=$false; try {$pin=Open-BlazarPinnedFile $probe $owner; $pin.stream.Dispose()} catch {$denied=$_.Exception.Message -eq 'CODE_FILE_WRITABLE'}
    Restore-FixtureAcl $probe $acl
    Assert-Fixture $denied 'FOREIGN_WRITABLE_CODE_ACCEPTED'; $cases.Add('foreign_writable_code_refused_before_execute')
    $unsafeDirectory=Join-Path $base 'unsafe-code-parent'; New-BlazarPrivateDirectory $unsafeDirectory $owner
    $safeChild=Join-Path $unsafeDirectory 'child.py'; New-FixtureText $safeChild '# Safe bytes in an unsafe code directory.'
    $directoryAcl=[IO.Directory]::GetAccessControl($unsafeDirectory)
    $unsafeAcl=[IO.Directory]::GetAccessControl($unsafeDirectory)
    $unsafeAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),'CreateFiles','Allow'))
    [IO.Directory]::SetAccessControl($unsafeDirectory,$unsafeAcl)
    $denied=$false; try {$pin=Open-BlazarPinnedFile $safeChild $owner; $pin.stream.Dispose()} catch {$denied=$_.Exception.Message -eq 'CODE_DIRECTORY_WRITABLE'}
    Restore-FixtureAcl $unsafeDirectory $directoryAcl
    Assert-Fixture $denied 'FOREIGN_WRITABLE_CODE_DIRECTORY_ACCEPTED'; $cases.Add('foreign_writable_code_directory_refused')
    $payloadTree=@([pscustomobject]@{path=$unsafeDirectory;excluded_directories=@()})
    Assert-BlazarCodeTrees $payloadTree $owner
    $childAcl=[IO.File]::GetAccessControl($safeChild)
    $unsafeChildAcl=[IO.File]::GetAccessControl($safeChild)
    $unsafeChildAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),'Write','Allow'))
    [IO.File]::SetAccessControl($safeChild,$unsafeChildAcl)
    $denied=$false; try {Assert-BlazarCodeTrees $payloadTree $owner} catch {$denied=$_.Exception.Message -eq 'CODE_FILE_WRITABLE'}
    Restore-FixtureAcl $safeChild $childAcl
    Assert-Fixture $denied 'FOREIGN_WRITABLE_DEPENDENCY_ACCEPTED'; $cases.Add('foreign_writable_dependency_tree_refused')
    $link=Join-Path $base 'pin-link.txt'; [void](New-Item -ItemType HardLink -Path $link -Target $probe)
    $denied=$false; try {$pin=Open-BlazarPinnedFile $probe $owner -Private; $pin.stream.Dispose()} catch {$denied=$_.Exception.Message.Contains('REGULAR_SINGLE_LINK_REQUIRED')}
    Remove-Item -LiteralPath $link
    Assert-Fixture $denied 'HARDLINK_NOT_DENIED'; $cases.Add('hardlink_refused')

    $Mode='Preflight'; $result=Invoke-BlazarTunnelInstaller
    if(-not $result.ok){
        # Fixture input contains no secrets; retain actionable native failure location.
        try { $debugPlan=Get-BlazarInstallPlan; foreach($entry in $debugPlan.held){$entry.stream.Dispose()} }
        catch { throw ('PREFLIGHT_NATIVE_'+$_.Exception.Message+' @ '+$_.ScriptStackTrace) }
        throw ('PREFLIGHT_FAILED_'+($result|ConvertTo-Json -Compress))
    }
    Assert-Fixture (-not [IO.Directory]::Exists($state)) 'PREFLIGHT_CREATED_STATE'
    Assert-Fixture ($null -eq (Get-BlazarExactTask $folder $names.run -AllowMissing)) 'PREFLIGHT_CREATED_TASK'
    $cases.Add('preflight_no_files_or_tasks')
    $Mode='Install'; $result=Invoke-BlazarTunnelInstaller
    if(-not $result.ok){throw ('INSTALL_FAILED_'+($result|ConvertTo-Json -Compress))}
    $installationCreated=$true
    $fixtureReceipt=$result.receipt
    $Receipt=$fixtureReceipt
    $savedReceipt=[IO.File]::ReadAllText($fixtureReceipt)
    $receiptObject=$savedReceipt|ConvertFrom-Json
    $run=Get-BlazarExactTask $folder $names.run
    $watch=Get-BlazarExactTask $folder $names.watchdog
    $savedTaskXml=$run.Xml
    Assert-Fixture ($run.Definition.Settings.ExecutionTimeLimit -eq 'PT0S') 'RUN_LIFETIME_BAD'
    Assert-Fixture ($watch.Definition.Settings.ExecutionTimeLimit -eq 'PT30S') 'WATCHDOG_LIFETIME_BAD'
    Assert-Fixture ($run.Definition.Settings.MultipleInstances -eq 2 -and $watch.Definition.Settings.MultipleInstances -eq 2) 'MULTIPLE_INSTANCE_BAD'
    $cases.Add('native_task_principals_actions_limits')
    $pidPath=Join-Path $state 'fixture-run.json'
    $firstPid=Wait-FixturePid $pidPath
    $watchStart=[DateTime]::Now.AddSeconds(-1)
    Start-ScheduledTask -TaskPath '\' -TaskName $names.watchdog
    $watchDeadline=[DateTime]::UtcNow.AddSeconds(15)
    $nativeWatchOk=$false
    do {
        $nativeWatch=Get-BlazarExactTask $folder $names.watchdog
        if($nativeWatch.LastRunTime -gt $watchStart -and $nativeWatch.State -notin @(2,4)) {
            $nativeWatchOk=$nativeWatch.LastTaskResult -eq 0
            break
        }
        Start-Sleep -Milliseconds 100
    } while([DateTime]::UtcNow -lt $watchDeadline)
    Assert-Fixture $nativeWatchOk 'NATIVE_WATCHDOG_ACTION_FAILED'
    $cases.Add('registered_watchdog_runs_under_task_policy')
    $Mode='Install'; $result=Invoke-BlazarTunnelInstaller
    Assert-Fixture ($result.ok -and $result.action -eq 'already_installed') 'IDEMPOTENT_INSTALL_FAILED'
    $cases.Add('repeat_install_preserves_tasks')

    # The direct long-lived task must outlive the independent 30s watchdog job.
    Start-Sleep -Seconds 36
    Assert-Fixture (Is-FixtureAlive $firstPid) 'RUN_DIED_AT_WATCHDOG_LIMIT'
    $cases.Add('run_survives_watchdog_30s_limit')
    foreach($attempt in 1..2) {
        $result=Invoke-BlazarTaskWatchdog $fixtureReceipt
        Assert-Fixture ($result.ok -and -not $result.needs_start) 'HEALTHY_GUARD_RESTARTED'
        Assert-Fixture (Is-FixtureAlive $firstPid) 'WATCHDOG_KILLED_RUN'
    }
    $cases.Add('bounded_watchdog_preserves_healthy_run')

    # Scheduler owns the killed fake Run; watchdog starts another separate Run task.
    Stop-BlazarExactTask (Get-BlazarExactTask $folder $names.run)
    $deadline=[DateTime]::UtcNow.AddSeconds(5)
    while((Is-FixtureAlive $firstPid) -and [DateTime]::UtcNow -lt $deadline){Start-Sleep -Milliseconds 100}
    Assert-Fixture (-not (Is-FixtureAlive $firstPid)) 'FIXTURE_STOP_FAILED'
    $result=Invoke-BlazarTaskWatchdog $fixtureReceipt
    Assert-Fixture ($result.ok -and $result.needs_start) 'MISSING_GUARD_NOT_RESTARTED'
    $secondPid=Wait-FixturePid $pidPath $firstPid
    $cases.Add('missing_controller_restarted_via_scheduler')

    $startupMarker=Join-Path $state 'fixture-startup-state.txt'
    New-FixtureText $startupMarker 'starting'
    $result=Invoke-BlazarTaskWatchdog $fixtureReceipt
    Assert-Fixture ($result.ok -and -not $result.needs_start -and (Is-FixtureAlive $secondPid)) 'STARTUP_GRACE_KILLED_RUN'
    Rewrite-FixtureText $startupMarker 'stale'
    $result=Invoke-BlazarTaskWatchdog $fixtureReceipt
    Assert-Fixture ($result.ok -and $result.needs_start) ('STALE_STARTUP_NOT_RECOVERED_'+($result|ConvertTo-Json -Compress))
    $thirdPid=Wait-FixturePid $pidPath $secondPid
    Assert-Fixture (-not (Is-FixtureAlive $secondPid)) 'STALE_STARTUP_PROCESS_LEFT'
    $secondPid=$thirdPid
    $cases.Add('startup_grace_preserved_then_exact_task_recovered')

    # A wrong receipt owner is not accepted, even though its ACL is still private.
    $wrong=$savedReceipt|ConvertFrom-Json; $wrong.owner_sid='S-1-0-0'
    Rewrite-FixtureText $fixtureReceipt ($wrong|ConvertTo-Json -Depth 12)
    $result=Invoke-BlazarTaskWatchdog $fixtureReceipt
    Rewrite-FixtureText $fixtureReceipt $savedReceipt
    Assert-Fixture (-not $result.ok -and $result.code -eq 'RECEIPT_INVALID') 'WRONG_OWNER_ACCEPTED'
    $cases.Add('wrong_receipt_owner_refused')

    $originalConfig=[IO.File]::ReadAllText($Config)
    Rewrite-FixtureText $Config ($originalConfig+"`n ")
    $result=Invoke-BlazarTaskWatchdog $fixtureReceipt
    Rewrite-FixtureText $Config $originalConfig
    Assert-Fixture (-not $result.ok -and $result.code -eq 'PINNED_FILE_CHANGED') 'CONFIG_CHANGE_ACCEPTED'
    $cases.Add('raw_config_mutation_refused')

    $newInit=Join-Path $base 'agents\__init__.py'
    New-FixtureText $newInit '# Newly injected import must fail closed.'
    $result=Invoke-BlazarTaskWatchdog $fixtureReceipt
    Remove-Item -LiteralPath $newInit
    Assert-Fixture (-not $result.ok -and $result.code -eq 'PINNED_ABSENT_FILE_CREATED') 'NEW_IMPORT_ACCEPTED'
    $cases.Add('new_import_module_refused')

    # Change only our newly created fixture action; no foreign or legacy task is touched.
    $definition=$run.Definition
    $definition.Actions.Item(1).Arguments+=' --fixture-drift'
    $sddl="O:${owner}G:${owner}D:P(A;;GA;;;${owner})(A;;GA;;;SY)"
    $taskDrift=$true
    [void]$folder.RegisterTaskDefinition($names.run,$definition,4,$owner,$null,3,$sddl)
    $driftXml=(Get-BlazarExactTask $folder $names.run).Xml
    $result=Invoke-BlazarTaskWatchdog $fixtureReceipt
    Assert-Fixture (-not $result.ok -and $result.code -eq 'TASK_ACTION_MISMATCH') 'UNKNOWN_ACTION_ACCEPTED'
    $Mode='Stop'; $stopResult=Invoke-BlazarTunnelInstaller
    Assert-Fixture (-not $stopResult.ok) 'UNKNOWN_TASK_STOPPED'
    Assert-Fixture ((Get-BlazarExactTask $folder $names.run).Xml -ceq $driftXml) 'UNKNOWN_TASK_WAS_MUTATED'
    Assert-Fixture (Is-FixtureAlive $secondPid) 'UNKNOWN_TASK_PROCESS_WAS_KILLED'
    [void]$folder.RegisterTask($names.run,$savedTaskXml,4,$owner,$null,3,$sddl)
    $taskDrift=$false
    $cases.Add('unknown_action_refused_without_mutation_or_stop')
    # Keep a handle to the exact fixture process before stopping it. Task.Stop
    # may return before Windows has released all of the mapped runtime DLLs.
    $pauseProcess=Get-Process -Id $secondPid -ErrorAction Stop
    try {
        Assert-Fixture ($pauseProcess.Path -ieq $RuntimePath) 'PAUSE_PROCESS_IDENTITY_MISMATCH'
        $null=$pauseProcess.Handle
        $Mode='Stop'; $result=Invoke-BlazarTunnelInstaller
        Assert-Fixture $result.ok 'PAUSE_FAILED'
        $result=Invoke-BlazarTaskWatchdog $fixtureReceipt
        Assert-Fixture ($result.ok -and $result.action -eq 'tasks_paused' -and -not $result.needs_start) 'PAUSE_RESTARTED'
        $cases.Add('explicit_pause_prevents_recovery')
        Assert-Fixture ($pauseProcess.WaitForExit(10000)) 'PAUSED_FIXTURE_RUNTIME_STILL_RUNNING'
        $cases.Add('paused_fixture_runtime_exited')
    } finally { $pauseProcess.Dispose() }
} catch {
    $failure=$_.Exception.Message
    $failureLocation=$_.ScriptStackTrace
}
finally {
    try {
        if($taskDrift -and $savedTaskXml) {
            $sddl="O:${owner}G:${owner}D:P(A;;GA;;;${owner})(A;;GA;;;SY)"
            [void]$folder.RegisterTask($names.run,$savedTaskXml,4,$owner,$null,3,$sddl)
        }
        if($savedReceipt -and $fixtureReceipt){Rewrite-FixtureText $fixtureReceipt $savedReceipt}
        if($installationCreated) {
            $Receipt=$fixtureReceipt; $Mode='Remove'; $removed=Invoke-BlazarTunnelInstaller
            Assert-Fixture $removed.ok 'FIXTURE_REMOVE_FAILED'
        }
        Assert-Fixture ($null -eq (Get-BlazarExactTask $folder $names.run -AllowMissing)) 'FIXTURE_RUN_LEFT'
        Assert-Fixture ($null -eq (Get-BlazarExactTask $folder $names.watchdog -AllowMissing)) 'FIXTURE_WATCHDOG_LEFT'
        $tasksRemoved=$true
        # Only this fresh private UUID directory. Windows may briefly retain
        # handles to mapped DLLs after a task stops; retry cleanup, not the
        # acceptance assertions. Never change ACLs or kill unrelated processes.
        $cleanupDeadline=[DateTime]::UtcNow.AddSeconds(12)
        while([IO.Directory]::Exists($base)) {
            Assert-BlazarPrivateDirectory $base $owner
            try { Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Stop }
            catch {
                if([DateTime]::UtcNow -ge $cleanupDeadline) { throw }
                Start-Sleep -Milliseconds 250
            }
            if([DateTime]::UtcNow -ge $cleanupDeadline -and [IO.Directory]::Exists($base)) {
                throw 'FIXTURE_DIRECTORY_CLEANUP_DEADLINE'
            }
        }
        Assert-Fixture (-not (Test-Path -LiteralPath $base -ErrorAction Stop)) 'FIXTURE_DIRECTORY_LEFT'
        $cleanupOk=$true
        $cases.Add('private_fixture_directory_removed')
    } catch {
        $cleanupFailure=$_.Exception.Message+' @ '+$_.ScriptStackTrace
        if(-not $failure){$failure=$_.Exception.Message; $failureLocation=$_.ScriptStackTrace}
    }
}
[ordered]@{ok=($null -eq $failure -and $cleanupOk); cases=@($cases); cleanup_ok=$cleanupOk; tasks_removed=$tasksRemoved; run_task=$names.run; watchdog_task=$names.watchdog; failure=$failure; failure_location=$failureLocation; cleanup_failure=$cleanupFailure; real_network_used=$false} | ConvertTo-Json -Depth 6 -Compress
if($failure -or -not $cleanupOk){exit 1}
'''


@unittest.skipUnless(os.name == "nt", "Native PowerShell and Windows Task Scheduler required")
class TunnelTaskTests(unittest.TestCase):
    def test_scripts_parse(self):
        command = r"param($root) $failed=$false; foreach($name in @('install-tunnel.ps1','tunnel-task-watchdog.ps1')) {$t=$null;$e=$null;[void][Management.Automation.Language.Parser]::ParseFile((Join-Path $root ('installers\'+$name)),[ref]$t,[ref]$e);if($e.Count){$failed=$true;$e|%{$_.Message}}};if($failed){exit 1}"
        with tempfile.TemporaryDirectory(prefix="blazar-task-parse-") as directory:
            script = Path(directory) / "parse.ps1"
            script.write_text(command, encoding="utf-8-sig")
            result = subprocess.run([str(POWERSHELL), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(script), str(ROOT)], capture_output=True, timeout=30, env=native_powershell_env())
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_native_security_module_loads(self):
        command = r"$ErrorActionPreference='Stop'; $null=Get-ExecutionPolicy -Scope CurrentUser; $module=Get-Module Microsoft.PowerShell.Security; $nativeRoot=(Join-Path $PSHOME 'Modules')+[IO.Path]::DirectorySeparatorChar; if(-not $module -or -not $module.Path.StartsWith($nativeRoot,[StringComparison]::OrdinalIgnoreCase)){throw 'NATIVE_SECURITY_MODULE_REQUIRED'}"
        result = subprocess.run([str(POWERSHELL), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command], capture_output=True, timeout=30, env=native_powershell_env())
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    @unittest.skipUnless(os.environ.get("BLAZAR_RUN_TASK_SCHEDULER_TESTS") == "1", "Explicit opt-in for two isolated temporary tasks")
    def test_native_isolated_scheduler(self):
        parent = os.environ.get("BLAZAR_TASK_TEST_PARENT")
        self.assertTrue(parent and Path(parent).is_dir(), "BLAZAR_TASK_TEST_PARENT must be an existing fixture parent")
        with tempfile.TemporaryDirectory(prefix="blazar-task-fixture-script-") as directory:
            script = Path(directory) / "fixture.ps1"
            script.write_text(FIXTURE, encoding="utf-8-sig")
            result = subprocess.run([str(POWERSHELL), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(script), "-RepositoryRoot", str(ROOT), "-PythonExe", sys.executable, "-FixtureParent", parent], capture_output=True, timeout=150, env=native_powershell_env())
            output = result.stdout.decode("utf-8", errors="replace").strip()
            print(output)
            self.assertEqual(result.returncode, 0, output + "\n" + result.stderr.decode(errors="replace"))
            receipt = json.loads(output.splitlines()[-1])
            self.assertTrue(receipt["ok"] and receipt["cleanup_ok"])
            self.assertTrue(receipt["tasks_removed"])
            self.assertIn("paused_fixture_runtime_exited", receipt["cases"])
            self.assertIn("private_fixture_directory_removed", receipt["cases"])
            self.assertGreaterEqual(len(receipt["cases"]), 23)


if __name__ == "__main__":
    unittest.main(verbosity=2)
