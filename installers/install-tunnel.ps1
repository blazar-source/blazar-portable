#requires -Version 5.1
<# Install only the current owner's two profile-specific tasks. Preflight is read-only.
   No global SSH, Task Scheduler, execution policy, privilege, or network changes. #>
[CmdletBinding()]
param(
    [ValidateSet('Preflight','Install','Check','Start','Stop','Remove')][string]$Mode='Preflight',
    [string]$Config,
    [string]$RuntimePath,
    [string]$SourceScript,
    [string]$QuietLauncher,
    [string]$QuietLauncherSha256,
    [ValidateSet('InteractiveToken','S4U')][string]$LogonType='InteractiveToken',
    [string]$Receipt
)

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'tunnel-task-watchdog.ps1') -Receipt $Receipt

function New-BlazarPrivateDirectory([string]$Path, [string]$OwnerSid) {
    $full = Get-BlazarAbsolutePath $Path -AllowMissing
    if ([IO.File]::Exists($full) -or [IO.Directory]::Exists($full)) { Stop-BlazarTaskOperation 'NEW_DIRECTORY_REQUIRED' }
    $parent = [IO.Path]::GetDirectoryName($full)
    [void](Get-BlazarAbsolutePath $parent)
    if (-not [IO.Directory]::Exists($parent)) { Stop-BlazarTaskOperation 'PARENT_DIRECTORY_REQUIRED' }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new($OwnerSid))
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($OwnerSid, 'S-1-5-18')) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl',
            'ContainerInherit, ObjectInherit', 'None', 'Allow')
        [void]$acl.AddAccessRule($rule)
    }
    # .NET Framework creates the directory with its private DACL, before any bytes.
    [void][IO.Directory]::CreateDirectory($full, $acl)
    Assert-BlazarPrivateDirectory $full $OwnerSid
}

function Write-BlazarNewPrivateFile([string]$Path, [byte[]]$Bytes, [string]$OwnerSid) {
    $full = Get-BlazarAbsolutePath $Path -AllowMissing
    Assert-BlazarPrivateDirectory ([IO.Path]::GetDirectoryName($full)) $OwnerSid
    $stream = Open-BlazarPrivateWriteStream $full $OwnerSid ([IO.FileMode]::CreateNew) ([IO.FileShare]::None)
    try {
        Assert-BlazarPrivateAcl ($stream.GetAccessControl()) $OwnerSid
        [BlazarTunnelTask.Native]::RegularSingleLink($stream.SafeFileHandle)
        $stream.Write($Bytes, 0, $Bytes.Length); $stream.Flush($true)
    } finally { $stream.Dispose() }
}

function Assert-BlazarS4URights {
    Initialize-BlazarTaskNative
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $rights = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($sid in (@($identity.User) + @($identity.Groups))) {
        $bytes = [byte[]]::new($sid.BinaryLength); $sid.GetBinaryForm($bytes, 0)
        foreach ($right in [BlazarTunnelTask.Native]::Rights($bytes)) { [void]$rights.Add($right) }
    }
    if ($rights.Contains('SeDenyBatchLogonRight') -or -not $rights.Contains('SeBatchLogonRight')) {
        Stop-BlazarTaskOperation 'S4U_BATCH_LOGON_RIGHT_REQUIRED'
    }
}

function Assert-BlazarScriptPolicy([string]$ScriptPath) {
    $policy = 'Restricted'
    # A Task Scheduler process does not inherit the caller's Process-scope override.
    foreach ($scope in @('MachinePolicy','UserPolicy','CurrentUser','LocalMachine')) {
        $candidate = [string](Get-ExecutionPolicy -Scope $scope)
        if ($candidate -ne 'Undefined') { $policy = $candidate; break }
    }
    if ($policy -eq 'Restricted') { Stop-BlazarTaskOperation 'SCRIPT_POLICY_RESTRICTED' }
    $zone = Get-Item -LiteralPath $ScriptPath -Stream Zone.Identifier -ErrorAction SilentlyContinue
    if ($policy -eq 'AllSigned' -or ($policy -eq 'RemoteSigned' -and $zone)) {
        if ((Get-AuthenticodeSignature -LiteralPath $ScriptPath).Status -ne 'Valid') { Stop-BlazarTaskOperation 'SCRIPT_SIGNATURE_REQUIRED' }
    }
    return $policy
}

function New-BlazarTaskDefinition($Service, $Data, $Spec, [bool]$Watchdog) {
    $definition = $Service.NewTask(0)
    $definition.RegistrationInfo.Author = $Data.owner_sid
    $definition.RegistrationInfo.Source = 'BLAZAR Tunnel Tasks v1 ' + $Data.install_id
    $definition.RegistrationInfo.Description = 'BLAZAR tunnel profile ' + $Data.profile + '; receipt-owned task.'
    $definition.Principal.UserId = $Data.owner_sid
    $definition.Principal.LogonType = $(if ($Data.logon_type -eq 'S4U') { 2 } else { 3 })
    $definition.Principal.RunLevel = 0
    $settings = $definition.Settings
    $settings.Enabled = $false
    $settings.MultipleInstances = 2 # TASK_INSTANCES_IGNORE_NEW
    $settings.ExecutionTimeLimit = $Spec.execution_time_limit
    $settings.DisallowStartIfOnBatteries = $false
    $settings.StopIfGoingOnBatteries = $false
    $settings.RunOnlyIfIdle = $false
    $settings.RunOnlyIfNetworkAvailable = $false
    $settings.StartWhenAvailable = $true
    $settings.WakeToRun = $false
    $settings.AllowHardTerminate = $true
    $settings.AllowDemandStart = $true
    $action = $definition.Actions.Create(0)
    $action.Path = $Spec.executable
    $action.Arguments = $Spec.arguments
    $action.WorkingDirectory = $Spec.working_directory
    $logon = $definition.Triggers.Create(9)
    $logon.UserId = $Data.owner_sid
    $logon.Enabled = $true
    if ($Watchdog) {
        $logon.Delay = 'PT10S'
        $timer = $definition.Triggers.Create(1)
        $timer.StartBoundary = [DateTime]::Now.AddMinutes(1).ToString('yyyy-MM-ddTHH:mm:ss')
        $timer.Enabled = $true
        $timer.Repetition.Interval = 'PT1M'
        $timer.Repetition.StopAtDurationEnd = $false
        # No Duration: repeat indefinitely; no daily reset or missed-resume gap.
    }
    return $definition
}

function Get-BlazarInstallPlan {
    $ownerSid = Get-BlazarOwnerSid
    $held = [Collections.Generic.List[object]]::new()
    try {
        $configFile = Open-BlazarPinnedFile $Config $ownerSid -Private
        $held.Add($configFile)
        $runtimeFile = Open-BlazarPinnedFile $RuntimePath $ownerSid
        $held.Add($runtimeFile)
        $prefix = @('--tunnel-supervisor')
        $absentFiles = @()
        $runtimeDirectory=[IO.Path]::GetDirectoryName($runtimeFile.path)
        $codeDirectories=@($runtimeDirectory)
        $codeTrees=@()
        # Native dependencies beside an interpreter/bootloader load before runtime
        # can inspect its receipt. Pin and protect those files before first execution.
        foreach ($native in [IO.Directory]::EnumerateFiles($runtimeDirectory,'*.dll')) {
            if ($held.Count -gt 24) { Stop-BlazarTaskOperation 'RUNTIME_NATIVE_INVENTORY_TOO_LARGE' }
            $held.Add((Open-BlazarPinnedFile $native $ownerSid))
        }
        if ($SourceScript) {
            $source = Open-BlazarPinnedFile $SourceScript $ownerSid
            $held.Add($source)
            if ([IO.Path]::GetFileName($source.path) -cne 'tunnel_runtime.py') { Stop-BlazarTaskOperation 'SOURCE_ENTRYPOINT_REQUIRED' }
            $sourceRoot = [IO.Path]::GetFullPath([IO.Path]::Combine([IO.Path]::GetDirectoryName($source.path), '..', '..'))
            $codeDirectories+=@($sourceRoot,([IO.Path]::Combine($sourceRoot,'agents')),([IO.Path]::Combine($sourceRoot,'agents','windows')),([IO.Path]::Combine($sourceRoot,'installers')))
            foreach ($directory in $codeDirectories) { Assert-BlazarCodeDirectory $directory $ownerSid }
            # -B prevents cache writes, not reads. Inspect only caches belonging to
            # the imported packages; unrelated agents and node_modules are excluded.
            foreach ($relative in @('agents\__pycache__','agents\windows\__pycache__','installers\__pycache__')) {
                $cache=Get-BlazarAbsolutePath ([IO.Path]::Combine($sourceRoot,$relative)) -AllowMissing
                if ([IO.Directory]::Exists($cache)) { $codeTrees+=@([ordered]@{path=$cache;excluded_directories=@()}) }
            }
            foreach ($relative in @('agents\windows\tunnel_policy.py', 'agents\windows\tunnel_process.py', 'agents\windows\agent_channel.py', 'agents\windows\agent_settings.py', 'installers\safe_files.py')) {
                $held.Add((Open-BlazarPinnedFile ([IO.Path]::Combine($sourceRoot, $relative)) $ownerSid))
            }
            foreach ($relative in @('agents\__init__.py', 'agents\windows\__init__.py', 'installers\__init__.py', 'agents\__init__.pyc', 'agents\windows\__init__.pyc', 'installers\__init__.pyc')) {
                $module = Get-BlazarAbsolutePath ([IO.Path]::Combine($sourceRoot, $relative)) -AllowMissing
                if ([IO.File]::Exists($module)) { $held.Add((Open-BlazarPinnedFile $module $ownerSid)) }
                elseif ([IO.Directory]::Exists($module)) { Stop-BlazarTaskOperation 'MODULE_PATH_NOT_FILE' }
                else { $absentFiles += $module }
            }
            foreach ($library in @('Lib','DLLs')) {
                $directory=[IO.Path]::Combine($runtimeDirectory,$library)
                if (-not [IO.Directory]::Exists($directory)) { Stop-BlazarTaskOperation 'SOURCE_PYTHON_LAYOUT_UNVERIFIED' }
                $exclusions=@()
                if ($library -eq 'Lib') { $exclusions=@([IO.Path]::Combine($directory,'site-packages')) }
                $codeTrees+=@([ordered]@{path=$directory;excluded_directories=@($exclusions)})
            }
            # No site/.pth/sitecustomize execution; runtime uses only stdlib + pinned sources.
            $prefix = @('-I','-S','-B','-u',$source.path)
        } else {
            $internal=[IO.Path]::Combine($runtimeDirectory,'_internal')
            if ([IO.Directory]::Exists($internal)) { $codeTrees+=@([ordered]@{path=$internal;excluded_directories=@()}) }
        }
        Assert-BlazarCodeTrees @($codeTrees) $ownerSid
        $wrapperSource = Open-BlazarPinnedFile (Join-Path $PSScriptRoot 'tunnel-task-watchdog.ps1') $ownerSid
        $held.Add($wrapperSource)
        $policy = Assert-BlazarScriptPolicy $wrapperSource.path
        $quietSource = $null
        if ($QuietLauncher -or $QuietLauncherSha256) {
            if (-not $QuietLauncher -or $QuietLauncherSha256 -cnotmatch '^[a-f0-9]{64}$') {
                Stop-BlazarTaskOperation 'QUIET_LAUNCHER_REVIEW_REQUIRED'
            }
            $quietSource = Open-BlazarPinnedFile $QuietLauncher $ownerSid -ExpectedHash $QuietLauncherSha256
            $held.Add($quietSource)
            if ($quietSource.stream.Length -lt 1 -or $quietSource.stream.Length -gt 1048576) {
                Stop-BlazarTaskOperation 'QUIET_LAUNCHER_INVALID'
            }
        }
        $runtime = [ordered]@{ executable=$runtimeFile.path; prefix=@($prefix); working_directory=[IO.Path]::GetDirectoryName($runtimeFile.path) }
        $check = Invoke-BlazarRuntime $runtime 'check' $configFile.path
        if ($check.profile_digest -notmatch '^[a-f0-9]{64}$' -or $check.requires_state_directory_creation -isnot [bool]) { Stop-BlazarTaskOperation 'RUNTIME_CHECK_SCHEMA' }
        $stateDirectory = Get-BlazarAbsolutePath $check.state_directory -AllowMissing
        if ([IO.Directory]::Exists($stateDirectory)) { Assert-BlazarPrivateDirectory $stateDirectory $ownerSid }
        else { [void](Get-BlazarAbsolutePath ([IO.Path]::GetDirectoryName($stateDirectory))) }
        $installDirectory = [IO.Path]::Combine($stateDirectory, 'task-scheduler')
        $receiptPath = [IO.Path]::Combine($installDirectory, 'receipt.json')
        $installedScript = [IO.Path]::Combine($installDirectory, 'tunnel-task-watchdog.ps1')
        $names = Get-BlazarTaskNames $check.profile $ownerSid
        if ($LogonType -eq 'S4U') { Assert-BlazarS4URights }
        $powershell = Get-BlazarSystemPowerShell
        $data = [ordered]@{
            schema_version=1; status='installed'; install_id=[Guid]::NewGuid().ToString('N')
            created_utc=[DateTime]::UtcNow.ToString('o'); owner_sid=$ownerSid; profile=$check.profile
            profile_digest=$check.profile_digest; state_directory=$stateDirectory; logon_type=$LogonType
            config=[ordered]@{ path=$configFile.path; sha256=$configFile.sha256 }; runtime=$runtime
            files=@(); absent_files=@($absentFiles); code_directories=@($codeDirectories); code_trees=@($codeTrees); tasks=[ordered]@{}
        }
        $data.tasks.run = [ordered]@{ name=$names.run; executable=$runtime.executable
            arguments=(Join-BlazarArguments (@($prefix) + @('run','--config',$configFile.path)))
            working_directory=$runtime.working_directory; execution_time_limit='PT0S'; fingerprint='' }
        $data.tasks.watchdog = [ordered]@{ name=$names.watchdog; executable=$powershell
            arguments=(Join-BlazarArguments @('-NoLogo','-NoProfile','-NonInteractive','-File',$installedScript,'-Receipt',$receiptPath))
            working_directory=$installDirectory; execution_time_limit='PT30S'; fingerprint='' }
        if ($quietSource) {
            $data.tasks.watchdog.executable = [IO.Path]::Combine($installDirectory, 'tunnel-watchdog-quiet.exe')
            $data.tasks.watchdog.arguments = '--watchdog'
        }
        $data.files = @($held | Where-Object { $_.path -cne $configFile.path -and $_.path -cne $wrapperSource.path -and (-not $quietSource -or $_.path -cne $quietSource.path) } | ForEach-Object {
            [ordered]@{ path=$_.path; sha256=$_.sha256; private=$false }
        }) + @([ordered]@{ path=$installedScript; sha256=$wrapperSource.sha256; private=$true })
        if ($quietSource) {
            $data.files += @([ordered]@{ path=$data.tasks.watchdog.executable; sha256=$quietSource.sha256; private=$true })
        }
        $service = Connect-BlazarScheduler; $folder = $service.GetFolder('\')
        $existingRun = Get-BlazarExactTask $folder $names.run -AllowMissing
        $existingWatchdog = Get-BlazarExactTask $folder $names.watchdog -AllowMissing
        if ($existingRun -or $existingWatchdog -or [IO.Directory]::Exists($installDirectory)) {
            $existing = Open-BlazarInstallation $receiptPath
            try {
                if ($existing.data.config.path -cne $data.config.path -or $existing.data.config.sha256 -cne $data.config.sha256 -or
                    $existing.data.runtime.executable -cne $data.runtime.executable -or
                    ($existing.data.runtime.prefix -join "`n") -cne ($data.runtime.prefix -join "`n") -or
                    $existing.data.profile_digest -cne $data.profile_digest -or $existing.data.logon_type -cne $data.logon_type -or
                    $existing.data.tasks.watchdog.executable -cne $data.tasks.watchdog.executable -or
                    $existing.data.tasks.watchdog.arguments -cne $data.tasks.watchdog.arguments -or
                    ($quietSource -and @($existing.data.files | Where-Object { $_.path -ceq $data.tasks.watchdog.executable -and $_.sha256 -ceq $quietSource.sha256 }).Count -ne 1) -or
                    @($existing.data.files | Where-Object { $_.path -ceq $installedScript -and $_.sha256 -ceq $wrapperSource.sha256 }).Count -ne 1) {
                    Stop-BlazarTaskOperation 'EXISTING_INSTALLATION_DIFFERS'
                }
            } finally { Close-BlazarInstallation $existing }
            return [pscustomobject]@{ held=$held; existing=$true; data=$data; receipt_path=$receiptPath; policy=$policy }
        }
        $runDefinition = New-BlazarTaskDefinition $service $data $data.tasks.run $false
        $watchDefinition = New-BlazarTaskDefinition $service $data $data.tasks.watchdog $true
        $sddl = "O:${ownerSid}G:${ownerSid}D:P(A;;GA;;;${ownerSid})(A;;GA;;;SY)"
        $logonId = $(if ($LogonType -eq 'S4U') { 2 } else { 3 })
        # TASK_VALIDATE_ONLY, Unicode COM object; no files or registrations created.
        [void]$folder.RegisterTaskDefinition($names.run, $runDefinition, 1, $ownerSid, $null, $logonId, $sddl)
        [void]$folder.RegisterTaskDefinition($names.watchdog, $watchDefinition, 1, $ownerSid, $null, $logonId, $sddl)
        return [pscustomobject]@{ held=$held; existing=$false; data=$data; receipt_path=$receiptPath; policy=$policy
            service=$service; folder=$folder; run_definition=$runDefinition; watchdog_definition=$watchDefinition
            sddl=$sddl; logon_id=$logonId; wrapper_source=$wrapperSource; quiet_source=$quietSource; install_directory=$installDirectory }
    } catch { foreach ($entry in $held) { $entry.stream.Dispose() }; throw }
}

function Invoke-BlazarInstall($Plan) {
    if ($Plan.existing) { return [ordered]@{ ok=$true; action='already_installed'; receipt=$Plan.receipt_path } }
    $created = [Collections.Generic.List[object]]::new()
    $data = $Plan.data
    $stageCreated=$false
    try {
        if (-not [IO.Directory]::Exists($data.state_directory)) { New-BlazarPrivateDirectory $data.state_directory $data.owner_sid }
        Assert-BlazarPrivateDirectory $data.state_directory $data.owner_sid
        New-BlazarPrivateDirectory $Plan.install_directory $data.owner_sid
        $stageCreated=$true
        $bytes = [byte[]]::new($Plan.wrapper_source.stream.Length)
        if ($Plan.wrapper_source.stream.Read($bytes, 0, $bytes.Length) -ne $bytes.Length) { Stop-BlazarTaskOperation 'WRAPPER_READ_FAILED' }
        $Plan.wrapper_source.stream.Position=0
        $installedScript = [IO.Path]::Combine($Plan.install_directory, 'tunnel-task-watchdog.ps1')
        Write-BlazarNewPrivateFile $installedScript $bytes $data.owner_sid
        $zone = Get-Item -LiteralPath $Plan.wrapper_source.path -Stream Zone.Identifier -ErrorAction SilentlyContinue
        if ($zone) {
            # Preserve origin policy metadata; copying never unblocks a downloaded script.
            [IO.File]::WriteAllBytes(($installedScript + ':Zone.Identifier'), [IO.File]::ReadAllBytes(($Plan.wrapper_source.path + ':Zone.Identifier')))
        }
        if ($Plan.quiet_source) {
            $quietBytes = [byte[]]::new($Plan.quiet_source.stream.Length)
            if ($Plan.quiet_source.stream.Read($quietBytes, 0, $quietBytes.Length) -ne $quietBytes.Length) {
                Stop-BlazarTaskOperation 'QUIET_LAUNCHER_READ_FAILED'
            }
            $Plan.quiet_source.stream.Position=0
            Write-BlazarNewPrivateFile $data.tasks.watchdog.executable $quietBytes $data.owner_sid
            $quietZone = Get-Item -LiteralPath $Plan.quiet_source.path -Stream Zone.Identifier -ErrorAction SilentlyContinue
            if ($quietZone) {
                [IO.File]::WriteAllBytes(($data.tasks.watchdog.executable + ':Zone.Identifier'), [IO.File]::ReadAllBytes(($Plan.quiet_source.path + ':Zone.Identifier')))
            }
        }
        foreach ($item in @(@($data.tasks.run,$Plan.run_definition), @($data.tasks.watchdog,$Plan.watchdog_definition))) {
            $spec = $item[0]; $definition = $item[1]
            # TASK_CREATE only; a concurrent/unknown task can never be overwritten.
            $task = $Plan.folder.RegisterTaskDefinition($spec.name, $definition, 2, $data.owner_sid, $null, $Plan.logon_id, $Plan.sddl)
            $created.Add([pscustomobject]@{ task=$task; spec=$spec })
            Assert-BlazarTask $task $spec $data.owner_sid $data.logon_type $data.install_id
            $spec.fingerprint = Get-BlazarTaskFingerprint $task
        }
        $receiptBytes = [Text.UTF8Encoding]::new($false).GetBytes(($data | ConvertTo-Json -Depth 12) + "`n")
        Write-BlazarNewPrivateFile $Plan.receipt_path $receiptBytes $data.owner_sid
        $verified = Open-BlazarInstallation $Plan.receipt_path
        try {
            $check = Invoke-BlazarRuntime $data.runtime 'check' $data.config.path
            if ($check.profile_digest -cne $data.profile_digest -or $check.requires_state_directory_creation) { Stop-BlazarTaskOperation 'POST_INSTALL_CHECK_FAILED' }
            $verified.run.Enabled = $true; $verified.watchdog.Enabled = $true
            Assert-BlazarTask $verified.run $data.tasks.run $data.owner_sid $data.logon_type $data.install_id
            Start-ScheduledTask -TaskPath '\' -TaskName $data.tasks.run.name -ErrorAction Stop
            Write-BlazarTaskEvent $verified 'installed_run_requested'
        } finally { Close-BlazarInstallation $verified }
        return [ordered]@{ ok=$true; action='installed'; receipt=$Plan.receipt_path; run_task=$data.tasks.run.name; watchdog_task=$data.tasks.watchdog.name }
    } catch {
        # Only exact tasks created by this invocation. Never task-name-only rollback.
        foreach ($entry in $created) {
            try {
                $task = Get-BlazarExactTask $Plan.folder $entry.spec.name
                Assert-BlazarTask $task $entry.spec $data.owner_sid $data.logon_type $data.install_id
                $task.Enabled=$false; Stop-BlazarExactTask $task; $Plan.folder.DeleteTask($entry.spec.name, 0)
            } catch { }
        }
        # Retain only this invocation's private stage as diagnostic evidence; permit a new attempt.
        if ($stageCreated) {
            try {
                $remaining = @($created | Where-Object { Get-BlazarExactTask $Plan.folder $_.spec.name -AllowMissing })
                if ($remaining.Count -eq 0) {
                    Assert-BlazarPrivateDirectory $Plan.install_directory $data.owner_sid
                    [IO.Directory]::Move($Plan.install_directory, ($Plan.install_directory + '-failed-' + $data.install_id))
                }
            } catch { }
        }
        throw
    }
}

function Invoke-BlazarExistingOperation {
    $installation = Open-BlazarInstallation $Receipt
    $archivePath=$null
    try {
        $data = $installation.data
        if ($Mode -eq 'Check') {
            $check = Invoke-BlazarRuntime $data.runtime 'check' $data.config.path
            if ($check.profile_digest -cne $data.profile_digest) { Stop-BlazarTaskOperation 'RUNTIME_PROFILE_MISMATCH' }
            return [ordered]@{ ok=$true; action='verified'; run_enabled=$installation.run.Enabled; watchdog_enabled=$installation.watchdog.Enabled; receipt=$installation.receipt_path }
        }
        if ($Mode -eq 'Start') {
            $check = Invoke-BlazarRuntime $data.runtime 'check' $data.config.path
            if ($check.profile_digest -cne $data.profile_digest) { Stop-BlazarTaskOperation 'RUNTIME_PROFILE_MISMATCH' }
            $installation.run.Enabled=$true; $installation.watchdog.Enabled=$true
            Assert-BlazarTask (Get-BlazarExactTask $installation.folder $data.tasks.run.name) $data.tasks.run $data.owner_sid $data.logon_type $data.install_id
            Start-ScheduledTask -TaskPath '\' -TaskName $data.tasks.run.name -ErrorAction Stop
            Write-BlazarTaskEvent $installation 'manual_start_requested'
            return [ordered]@{ ok=$true; action='start_requested' }
        }
        # Pause before stopping, so the independent watchdog cannot relaunch Run.
        foreach ($spec in @($data.tasks.watchdog,$data.tasks.run)) {
            $task = Get-BlazarExactTask $installation.folder $spec.name
            Assert-BlazarTask $task $spec $data.owner_sid $data.logon_type $data.install_id
            $task.Enabled=$false
            Stop-BlazarExactTask $task
            if ($Mode -eq 'Remove') { $installation.folder.DeleteTask($spec.name,0) }
        }
        Write-BlazarTaskEvent $installation $(if ($Mode -eq 'Remove') {'tasks_removed'} else {'tasks_paused'})
        if ($Mode -eq 'Remove') { $archivePath=[IO.Path]::Combine($data.state_directory, ('task-scheduler-removed-' + $data.install_id)) }
        return [ordered]@{ ok=$true; action=$(if ($Mode -eq 'Remove') {'tasks_removed_state_retained'} else {'tasks_paused'}); receipt=$installation.receipt_path; archived_installation=$archivePath }
    } finally {
        Close-BlazarInstallation $installation
        if ($archivePath) {
            $directory=[IO.Path]::GetDirectoryName($installation.receipt_path)
            Assert-BlazarPrivateDirectory $directory $installation.data.owner_sid
            [IO.Directory]::Move($directory,$archivePath)
        }
    }
}

function Invoke-BlazarTunnelInstaller {
    $plan = $null
    try {
        if ($PSVersionTable.PSEdition -ne 'Desktop') { Stop-BlazarTaskOperation 'WINDOWS_POWERSHELL_51_REQUIRED' }
        if ($Mode -notin @('Preflight','Install')) { return Invoke-BlazarExistingOperation }
        $plan = Get-BlazarInstallPlan
        if ($Mode -eq 'Preflight') {
            return [ordered]@{ ok=$true; action='preflight'; changes=$false; already_installed=$plan.existing
                profile=$plan.data.profile; owner_sid=$plan.data.owner_sid; state_directory=$plan.data.state_directory
                run_task=$plan.data.tasks.run.name; watchdog_task=$plan.data.tasks.watchdog.name
                logon_type=$plan.data.logon_type; effective_task_script_policy=$plan.policy; receipt=$plan.receipt_path }
        }
        return Invoke-BlazarInstall $plan
    } catch {
        $code = 'TUNNEL_TASK_INSTALL_FAILED'
        if ($_.Exception.Message -match '^[A-Z][A-Z0-9_]{2,80}$') { $code=$_.Exception.Message }
        return [ordered]@{ ok=$false; code=$code; mode=$Mode }
    } finally { if ($plan) { foreach ($entry in $plan.held) { $entry.stream.Dispose() } } }
}

if ($MyInvocation.InvocationName -ne '.') {
    $result=Invoke-BlazarTunnelInstaller
    $result | ConvertTo-Json -Depth 8 -Compress
    if (-not $result.ok) { exit 1 }
}
