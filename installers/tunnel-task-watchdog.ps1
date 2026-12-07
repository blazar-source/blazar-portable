#requires -Version 5.1
<# Bounded Task Scheduler adapter. The runtime owns recovery; this script never
   starts a persistent child. Dot-source only to reuse the installation checks. #>
[CmdletBinding()]
param([string]$Receipt)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-BlazarTaskOperation([string]$Code) { throw [InvalidOperationException]::new($Code) }

function Initialize-BlazarTaskNative {
    if ('BlazarTunnelTask.Native' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace BlazarTunnelTask {
 public static class Native {
  [StructLayout(LayoutKind.Sequential)] struct FileInfo {
   public uint Attributes; public System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;
   public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
  }
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h, out FileInfo info);
  public static void RegularSingleLink(SafeFileHandle h) {
   FileInfo info;
   if (!GetFileInformationByHandle(h,out info) || (info.Attributes & 0x410)!=0 || info.Links!=1)
    throw new InvalidOperationException("REGULAR_SINGLE_LINK_REQUIRED");
  }
  public static void RegularSystemFile(SafeFileHandle h) {
   FileInfo info;
   if (!GetFileInformationByHandle(h,out info) || (info.Attributes & 0x410)!=0 || info.Links<1)
    throw new InvalidOperationException("REGULAR_SYSTEM_FILE_REQUIRED");
  }
  [StructLayout(LayoutKind.Sequential)] struct LsaString { public ushort Length,MaximumLength; public IntPtr Buffer; }
  [StructLayout(LayoutKind.Sequential)] struct LsaAttrs {
   public uint Length; public IntPtr RootDirectory,ObjectName; public uint Attributes; public IntPtr SecurityDescriptor,SecurityQualityOfService;
  }
  [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr system, ref LsaAttrs attrs, uint access, out IntPtr handle);
  [DllImport("advapi32.dll")] static extern uint LsaEnumerateAccountRights(IntPtr h, byte[] sid, out IntPtr rights, out uint count);
  [DllImport("advapi32.dll")] static extern uint LsaFreeMemory(IntPtr p);
  [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr p);
  public static string[] Rights(byte[] sid) {
   IntPtr handle=IntPtr.Zero,rights=IntPtr.Zero; uint count=0; LsaAttrs attrs=new LsaAttrs();
   attrs.Length=(uint)Marshal.SizeOf(typeof(LsaAttrs));
   uint result=LsaOpenPolicy(IntPtr.Zero,ref attrs,0x800,out handle);
   if(result!=0) throw new InvalidOperationException("S4U_RIGHTS_UNVERIFIED");
   try {
    result=LsaEnumerateAccountRights(handle,sid,out rights,out count);
    if(result==0xC0000034) return new string[0];
    if(result!=0 || count>1024) throw new InvalidOperationException("S4U_RIGHTS_UNVERIFIED");
    string[] values=new string[count]; int size=Marshal.SizeOf(typeof(LsaString));
    for(int i=0;i<count;i++) {
     LsaString item=(LsaString)Marshal.PtrToStructure(IntPtr.Add(rights,i*size),typeof(LsaString));
     values[i]=Marshal.PtrToStringUni(item.Buffer,item.Length/2);
    }
    return values;
   } finally { if(rights!=IntPtr.Zero)LsaFreeMemory(rights); LsaClose(handle); }
  }
 }
}
'@
}

function Get-BlazarOwnerSid {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($identity.User.Value -in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')) { Stop-BlazarTaskOperation 'OWNER_ACCOUNT_REQUIRED' }
    return $identity.User.Value
}

function Get-BlazarAbsolutePath([string]$Path, [switch]$AllowMissing) {
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.Length -gt 2048 -or
        $Path -match '[\x00-\x1f"%]' -or $Path -notmatch '^[A-Za-z]:[\\/]' -or
        $Path -match '(^|[\\/])\.\.?([\\/]|$)' -or $Path.Substring(2).Contains(':')) {
        Stop-BlazarTaskOperation 'ABSOLUTE_LOCAL_PATH_REQUIRED'
    }
    $full = [IO.Path]::GetFullPath($Path)
    if ($full.TrimEnd('\') -eq [IO.Path]::GetPathRoot($full).TrimEnd('\')) { Stop-BlazarTaskOperation 'ROOT_PATH_DENIED' }
    $cursor = $full
    while ($cursor) {
        try {
            if (([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                Stop-BlazarTaskOperation 'LINK_DENIED'
            }
        } catch {
            $errorType = $_.Exception
            if ($errorType.InnerException) { $errorType = $errorType.InnerException }
            if ($errorType -isnot [IO.FileNotFoundException] -and $errorType -isnot [IO.DirectoryNotFoundException]) { throw }
        }
        $parent = [IO.Directory]::GetParent($cursor)
        if ($null -eq $parent) { break }
        $cursor = $parent.FullName
    }
    if (-not $AllowMissing -and -not ([IO.File]::Exists($full) -or [IO.Directory]::Exists($full))) {
        Stop-BlazarTaskOperation 'PATH_MISSING'
    }
    return $full
}

function Assert-BlazarPrivateAcl($Acl, [string]$OwnerSid) {
    $owner = $Acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin @($OwnerSid, 'S-1-5-18')) { Stop-BlazarTaskOperation 'PRIVATE_OWNER_REQUIRED' }
    $rules = @($Acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if ($rules.Count -eq 0) { Stop-BlazarTaskOperation 'PRIVATE_ACL_REQUIRED' }
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
            $rule.IdentityReference.Value -notin @($OwnerSid, 'S-1-5-18')) { Stop-BlazarTaskOperation 'PRIVATE_ACL_REQUIRED' }
    }
}

function Assert-BlazarCodeAcl($Acl, [string]$OwnerSid, [int]$WriteMask, [string]$Code) {
    $trusted=@($OwnerSid,'S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    if ($Acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { Stop-BlazarTaskOperation 'CODE_OWNER_UNTRUSTED' }
    $rules=@($Acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if ($rules.Count -eq 0) { Stop-BlazarTaskOperation 'CODE_ACL_UNVERIFIED' }
    foreach ($rule in $rules) {
        if (($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
        if ($rule.AccessControlType -eq 'Allow' -and ([long]$rule.FileSystemRights -band $WriteMask) -ne 0 -and
            $rule.IdentityReference.Value -notin $trusted) { Stop-BlazarTaskOperation $Code }
    }
}

function Assert-BlazarCodeDirectory([string]$Directory, [string]$OwnerSid) {
    $full=Get-BlazarAbsolutePath $Directory
    if (-not [IO.Directory]::Exists($full)) { Stop-BlazarTaskOperation 'CODE_DIRECTORY_REQUIRED' }
    $cursor=$full; $immediate=$true
    while ($cursor) {
        # On higher ancestors, creating an unrelated child is harmless. Replacing an
        # existing ancestor, deleting its child, or changing its ACL is not.
        $mask=if($immediate){0x500D0156}else{0x500D0150}
        Assert-BlazarCodeAcl ([IO.Directory]::GetAccessControl($cursor)) $OwnerSid $mask 'CODE_DIRECTORY_WRITABLE'
        $parent=[IO.Directory]::GetParent($cursor)
        if ($null -eq $parent) { break }
        $cursor=$parent.FullName; $immediate=$false
    }
}

function Assert-BlazarCodeTrees([object[]]$Trees, [string]$OwnerSid) {
    if ($Trees.Count -gt 5) { Stop-BlazarTaskOperation 'CODE_TREE_INVENTORY_INVALID' }
    $watch=[Diagnostics.Stopwatch]::StartNew(); $entries=0
    foreach ($tree in $Trees) {
        $root=Get-BlazarAbsolutePath $tree.path
        Assert-BlazarCodeDirectory $root $OwnerSid
        $excluded=@($tree.excluded_directories)
        if ($excluded.Count -gt 1) { Stop-BlazarTaskOperation 'CODE_TREE_EXCLUSIONS_INVALID' }
        foreach ($exclude in $excluded) {
            if ([IO.Path]::GetFileName($root) -ine 'Lib' -or $exclude -ine [IO.Path]::Combine($root,'site-packages')) { Stop-BlazarTaskOperation 'CODE_TREE_EXCLUSIONS_INVALID' }
        }
        $queue=[Collections.Generic.Queue[string]]::new(); $queue.Enqueue($root)
        while ($queue.Count) {
            $directory=$queue.Dequeue()
            foreach ($item in [IO.DirectoryInfo]::new($directory).EnumerateFileSystemInfos()) {
                if ($watch.ElapsedMilliseconds -gt 3000) { Stop-BlazarTaskOperation 'CODE_TREE_CHECK_DEADLINE' }
                if ($item.FullName -in $excluded) { continue }
                $entries++
                if ($entries -gt 4096) { Stop-BlazarTaskOperation 'CODE_TREE_TOO_LARGE' }
                if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { Stop-BlazarTaskOperation 'CODE_TREE_LINK_DENIED' }
                if (($item.Attributes -band [IO.FileAttributes]::Directory) -ne 0) {
                    Assert-BlazarCodeAcl ([IO.Directory]::GetAccessControl($item.FullName)) $OwnerSid 0x500D0156 'CODE_DIRECTORY_WRITABLE'
                    $queue.Enqueue($item.FullName)
                } else {
                    Assert-BlazarCodeAcl ([IO.File]::GetAccessControl($item.FullName)) $OwnerSid 0x500D0116 'CODE_FILE_WRITABLE'
                }
            }
        }
    }
    if ($watch.ElapsedMilliseconds -gt 3000) { Stop-BlazarTaskOperation 'CODE_TREE_CHECK_DEADLINE' }
}

function Assert-BlazarPrivateDirectory([string]$Path, [string]$OwnerSid) {
    $full = Get-BlazarAbsolutePath $Path
    if (-not [IO.Directory]::Exists($full)) { Stop-BlazarTaskOperation 'DIRECTORY_REQUIRED' }
    Assert-BlazarPrivateAcl ([IO.Directory]::GetAccessControl($full)) $OwnerSid
}

function Get-BlazarSystemPowerShell {
    Initialize-BlazarTaskNative
    $path = Get-BlazarAbsolutePath ([IO.Path]::Combine($env:SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'))
    Assert-BlazarCodeDirectory ([IO.Path]::GetDirectoryName($path)) (Get-BlazarOwnerSid)
    $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        # Windows servicing legitimately hardlinks this protected OS file to WinSxS.
        [BlazarTunnelTask.Native]::RegularSystemFile($stream.SafeFileHandle)
        $acl=$stream.GetAccessControl()
        $trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { Stop-BlazarTaskOperation 'SYSTEM_BINARY_OWNER_INVALID' }
        foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and ([int]$rule.FileSystemRights -band 0xD0116) -ne 0 -and $rule.IdentityReference.Value -notin $trusted) {
                Stop-BlazarTaskOperation 'SYSTEM_BINARY_WRITABLE'
            }
        }
    } finally { $stream.Dispose() }
    return $path
}

function Open-BlazarPinnedFile([string]$Path, [string]$OwnerSid, [switch]$Private, [string]$ExpectedHash) {
    Initialize-BlazarTaskNative
    $full = Get-BlazarAbsolutePath $Path
    $stream = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        [BlazarTunnelTask.Native]::RegularSingleLink($stream.SafeFileHandle)
        if ($Private) { Assert-BlazarPrivateAcl ($stream.GetAccessControl()) $OwnerSid }
        else {
            Assert-BlazarCodeAcl ($stream.GetAccessControl()) $OwnerSid 0x500D0116 'CODE_FILE_WRITABLE'
            Assert-BlazarCodeDirectory ([IO.Path]::GetDirectoryName($full)) $OwnerSid
        }
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hash = ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToLowerInvariant() }
        finally { $sha.Dispose() }
        if ($ExpectedHash -and $hash -cne $ExpectedHash) { Stop-BlazarTaskOperation 'PINNED_FILE_CHANGED' }
        $stream.Position = 0
        return [pscustomobject]@{ path=$full; sha256=$hash; stream=$stream }
    } catch { $stream.Dispose(); throw }
}

function Read-BlazarPinnedJson($Pinned, [int]$Limit=65536) {
    if ($Pinned.stream.Length -gt $Limit) { Stop-BlazarTaskOperation 'JSON_TOO_LARGE' }
    $reader = [IO.StreamReader]::new($Pinned.stream, [Text.UTF8Encoding]::new($false, $true), $true, 4096, $true)
    try { $text = $reader.ReadToEnd(); return ($text | ConvertFrom-Json) }
    finally { $reader.Dispose(); $Pinned.stream.Position = 0 }
}

function Get-BlazarTextHash([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function ConvertTo-BlazarArgument([string]$Value) {
    if ($Value -match '[\x00-\x1f]') { Stop-BlazarTaskOperation 'ARGUMENT_CONTROL_CHARACTER' }
    $out = [Text.StringBuilder]::new(); [void]$out.Append('"'); $slashes = 0
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq '\') { $slashes++; continue }
        if ($character -eq '"') { [void]$out.Append(('\' * ($slashes * 2 + 1))) }
        else { [void]$out.Append(('\' * $slashes)) }
        [void]$out.Append($character); $slashes = 0
    }
    [void]$out.Append(('\' * ($slashes * 2))); [void]$out.Append('"'); return $out.ToString()
}

function Join-BlazarArguments([object[]]$Values) { return (($Values | ForEach-Object { ConvertTo-BlazarArgument ([string]$_) }) -join ' ') }

function Get-BlazarTaskNames([string]$Profile, [string]$OwnerSid) {
    if ($Profile -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$') { Stop-BlazarTaskOperation 'PROFILE_NAME_INVALID' }
    $suffix = (Get-BlazarTextHash ($OwnerSid + "`n" + $Profile)).Substring(0, 12)
    return [pscustomobject]@{ run="BLAZAR-Tunnel-$Profile-$suffix-Run"; watchdog="BLAZAR-Tunnel-$Profile-$suffix-Watchdog" }
}

function Connect-BlazarScheduler {
    $service = New-Object -ComObject 'Schedule.Service'; $service.Connect()
    return $service
}

function Get-BlazarExactTask($Folder, [string]$Name, [switch]$AllowMissing) {
    try { return $Folder.GetTask($Name) }
    catch {
        if ($AllowMissing -and ($_.Exception.HResult -band 0xffff) -eq 2) { return $null }
        throw
    }
}

function Get-BlazarTaskFingerprint($Task) {
    [xml]$xml = $Task.Xml
    $namespace = [Xml.XmlNamespaceManager]::new($xml.NameTable)
    $namespace.AddNamespace('t', 'http://schemas.microsoft.com/windows/2004/02/mit/task')
    $enabled = $xml.SelectSingleNode('/t:Task/t:Settings/t:Enabled', $namespace)
    if ($null -eq $xml.SelectSingleNode('/t:Task/t:Settings', $namespace)) { Stop-BlazarTaskOperation 'TASK_SETTINGS_MISSING' }
    # Scheduler omits the default Enabled=true element. Normalize absent/true/false.
    if ($null -ne $enabled) { [void]$enabled.ParentNode.RemoveChild($enabled) }
    return Get-BlazarTextHash $xml.DocumentElement.OuterXml
}

function Assert-BlazarTaskSecurity($Task, [string]$OwnerSid) {
    $security = [Security.AccessControl.RawSecurityDescriptor]::new($Task.GetSecurityDescriptor(7))
    if ($security.Owner.Value -notin @($OwnerSid, 'S-1-5-18') -or $null -eq $security.DiscretionaryAcl) {
        Stop-BlazarTaskOperation 'TASK_OWNER_MISMATCH'
    }
    foreach ($ace in $security.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce]) { Stop-BlazarTaskOperation 'TASK_ACL_UNSUPPORTED' }
        if ($ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed -and
            $ace.SecurityIdentifier.Value -notin @($OwnerSid, 'S-1-5-18')) { Stop-BlazarTaskOperation 'TASK_ACL_NOT_PRIVATE' }
    }
}

function Assert-BlazarTask($Task, $Spec, [string]$OwnerSid, [string]$LogonType, [string]$InstallId) {
    Assert-BlazarTaskSecurity $Task $OwnerSid
    $definition = $Task.Definition
    $principal = $definition.Principal
    $principalSid = $principal.UserId
    if ($principal.UserId -notmatch '^S-1-') { $principalSid = ([Security.Principal.NTAccount]::new($principal.UserId)).Translate([Security.Principal.SecurityIdentifier]).Value }
    $expectedLogon = if ($LogonType -eq 'S4U') { 2 } else { 3 }
    if ($principalSid -ne $OwnerSid -or $principal.LogonType -ne $expectedLogon -or $principal.RunLevel -ne 0) { Stop-BlazarTaskOperation 'TASK_PRINCIPAL_MISMATCH' }
    if ($Task.Name -cne $Spec.name -or $Task.Path -cne ('\' + $Spec.name) -or $definition.Actions.Count -ne 1) { Stop-BlazarTaskOperation 'TASK_IDENTITY_MISMATCH' }
    $action = $definition.Actions.Item(1)
    if ($action.Type -ne 0 -or $action.Path -cne $Spec.executable -or $action.Arguments -cne $Spec.arguments -or
        $action.WorkingDirectory -cne $Spec.working_directory) { Stop-BlazarTaskOperation 'TASK_ACTION_MISMATCH' }
    if ($definition.RegistrationInfo.Source -cne ('BLAZAR Tunnel Tasks v1 ' + $InstallId)) { Stop-BlazarTaskOperation 'TASK_RECEIPT_MISMATCH' }
    if ($definition.Settings.MultipleInstances -ne 2 -or $definition.Settings.ExecutionTimeLimit -cne $Spec.execution_time_limit) { Stop-BlazarTaskOperation 'TASK_LIFETIME_MISMATCH' }
    if ($Spec.fingerprint -and (Get-BlazarTaskFingerprint $Task) -cne $Spec.fingerprint) { Stop-BlazarTaskOperation 'TASK_DEFINITION_CHANGED' }
}

function Invoke-BlazarRuntime($Runtime, [string]$Mode, [string]$ConfigPath, [int]$TimeoutSeconds=18) {
    $args = @($Runtime.prefix) + @($Mode, '--config', $ConfigPath)
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Runtime.executable; $start.Arguments = Join-BlazarArguments $args
    $start.UseShellExecute = $false; $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true
    $start.WorkingDirectory = $Runtime.working_directory
    $process = [Diagnostics.Process]::new(); $process.StartInfo = $start
    try {
        if (-not $process.Start()) { Stop-BlazarTaskOperation 'RUNTIME_START_FAILED' }
        $stdout = $process.StandardOutput.ReadToEndAsync(); $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            $process.Kill(); [void]$process.WaitForExit(2000); Stop-BlazarTaskOperation 'RUNTIME_DEADLINE'
        }
        if (-not $stdout.Wait(1000) -or -not $stderr.Wait(1000) -or $stdout.Result.Length -gt 65536) { Stop-BlazarTaskOperation 'RUNTIME_OUTPUT_INVALID' }
        if ($process.ExitCode -ne 0) { Stop-BlazarTaskOperation 'RUNTIME_CHECK_FAILED' }
        $result = $stdout.Result | ConvertFrom-Json
        if ($result.ok -isnot [bool] -or -not $result.ok -or $result.protocol -cne 'blazar-tunnel-supervisor-v1') { Stop-BlazarTaskOperation 'RUNTIME_PROTOCOL_MISMATCH' }
        return $result
    } finally { $process.Dispose() }
}

function Open-BlazarInstallation([string]$ReceiptPath) {
    $ownerSid = Get-BlazarOwnerSid
    $streams = [Collections.Generic.List[object]]::new()
    try {
        $pinned = Open-BlazarPinnedFile $ReceiptPath $ownerSid -Private
        $streams.Add($pinned); $data = Read-BlazarPinnedJson $pinned
        if ($data.schema_version -ne 1 -or $data.owner_sid -cne $ownerSid -or $data.install_id -notmatch '^[a-f0-9]{32}$' -or
            $data.logon_type -notin @('InteractiveToken', 'S4U') -or $data.status -cne 'installed') { Stop-BlazarTaskOperation 'RECEIPT_INVALID' }
        Assert-BlazarPrivateDirectory ([IO.Path]::GetDirectoryName($pinned.path)) $ownerSid
        Assert-BlazarPrivateDirectory $data.state_directory $ownerSid
        $expectedReceipt = [IO.Path]::Combine($data.state_directory, 'task-scheduler', 'receipt.json')
        if ($pinned.path -cne $expectedReceipt) { Stop-BlazarTaskOperation 'RECEIPT_PATH_MISMATCH' }
        $config = Open-BlazarPinnedFile $data.config.path $ownerSid -Private -ExpectedHash $data.config.sha256
        $streams.Add($config)
        if (@($data.files).Count -lt 2 -or @($data.files).Count -gt 32) { Stop-BlazarTaskOperation 'RECEIPT_FILES_INVALID' }
        foreach ($file in $data.files) {
            $streams.Add((Open-BlazarPinnedFile $file.path $ownerSid -Private:([bool]$file.private) -ExpectedHash $file.sha256))
        }
        if (@($data.code_directories).Count -gt 16) { Stop-BlazarTaskOperation 'CODE_DIRECTORIES_INVALID' }
        foreach ($directory in $data.code_directories) { Assert-BlazarCodeDirectory $directory $ownerSid }
        Assert-BlazarCodeTrees @($data.code_trees) $ownerSid
        if (@($data.absent_files).Count -gt 6) { Stop-BlazarTaskOperation 'ABSENCE_PINS_INVALID' }
        foreach ($absent in $data.absent_files) {
            [void](Get-BlazarAbsolutePath $absent -AllowMissing)
            if ([IO.File]::Exists($absent) -or [IO.Directory]::Exists($absent)) { Stop-BlazarTaskOperation 'PINNED_ABSENT_FILE_CREATED' }
        }
        $scriptPath = [IO.Path]::Combine($data.state_directory, 'task-scheduler', 'tunnel-task-watchdog.ps1')
        if (@($data.files | Where-Object { $_.path -ceq $scriptPath -and $_.private -eq $true }).Count -ne 1) { Stop-BlazarTaskOperation 'WRAPPER_PIN_MISSING' }
        if (@($data.files | Where-Object { $_.path -ceq $data.runtime.executable }).Count -ne 1) { Stop-BlazarTaskOperation 'RUNTIME_PIN_MISSING' }
        $names = Get-BlazarTaskNames $data.profile $ownerSid
        $expectedRunArgs = Join-BlazarArguments (@($data.runtime.prefix) + @('run', '--config', $data.config.path))
        $expectedWatchArgs = Join-BlazarArguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $scriptPath, '-Receipt', $pinned.path)
        $expectedWatchExe = Get-BlazarSystemPowerShell
        $quietLauncher = [IO.Path]::Combine($data.state_directory, 'task-scheduler', 'tunnel-watchdog-quiet.exe')
        if ($data.tasks.watchdog.executable -ceq $quietLauncher) {
            if (@($data.files | Where-Object { $_.path -ceq $quietLauncher -and $_.private -eq $true }).Count -ne 1) { Stop-BlazarTaskOperation 'QUIET_LAUNCHER_PIN_MISSING' }
            $expectedWatchExe = $quietLauncher
            $expectedWatchArgs = '--watchdog'
        }
        if ($data.tasks.run.name -cne $names.run -or $data.tasks.watchdog.name -cne $names.watchdog -or
            $data.tasks.run.execution_time_limit -cne 'PT0S' -or $data.tasks.watchdog.execution_time_limit -cne 'PT30S' -or
            $data.tasks.run.executable -cne $data.runtime.executable -or $data.tasks.run.arguments -cne $expectedRunArgs -or
            $data.tasks.watchdog.arguments -cne $expectedWatchArgs -or
            $data.tasks.watchdog.executable -cne $expectedWatchExe) { Stop-BlazarTaskOperation 'RECEIPT_ACTION_MISMATCH' }
        $service = Connect-BlazarScheduler; $folder = $service.GetFolder('\')
        $run = Get-BlazarExactTask $folder $names.run; $watchdog = Get-BlazarExactTask $folder $names.watchdog
        Assert-BlazarTask $run $data.tasks.run $ownerSid $data.logon_type $data.install_id
        Assert-BlazarTask $watchdog $data.tasks.watchdog $ownerSid $data.logon_type $data.install_id
        return [pscustomobject]@{ data=$data; streams=$streams; service=$service; folder=$folder; run=$run; watchdog=$watchdog; receipt_path=$pinned.path }
    } catch { foreach ($entry in $streams) { $entry.stream.Dispose() }; throw }
}

function Close-BlazarInstallation($Installation) { foreach ($entry in $Installation.streams) { $entry.stream.Dispose() } }

function Stop-BlazarExactTask($Task) {
    try { $Task.Stop(0) }
    catch {
        # An already stopped task has no owned processes to stop.
        $exception = $_.Exception
        if ($exception.InnerException) { $exception = $exception.InnerException }
        if (($exception.HResult -band 0xffffffffL) -ne 0x8004130BL) { throw }
    }
}

function Open-BlazarPrivateWriteStream([string]$Path, [string]$OwnerSid, [IO.FileMode]$Mode, [IO.FileShare]$Share) {
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new($OwnerSid))
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($OwnerSid, 'S-1-5-18')) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'Allow')
        [void]$acl.AddAccessRule($rule)
    }
    # Explicit ownership also works with elevated tokens whose default owner
    # is the Administrators group. This never repairs existing foreign ACLs.
    return [IO.FileStream]::new($Path, $Mode,
        [Security.AccessControl.FileSystemRights]::FullControl, $Share, 4096,
        [IO.FileOptions]::None, $acl)
}

function Write-BlazarTaskEvent($Installation, [string]$Event, [string]$Code='') {
    try {
        $path = [IO.Path]::Combine($Installation.data.state_directory, 'task-scheduler', 'watchdog.jsonl')
        [void](Get-BlazarAbsolutePath $path -AllowMissing)
        $stream = Open-BlazarPrivateWriteStream $path $Installation.data.owner_sid ([IO.FileMode]::OpenOrCreate) ([IO.FileShare]::Read)
        try {
            [BlazarTunnelTask.Native]::RegularSingleLink($stream.SafeFileHandle)
            Assert-BlazarPrivateAcl ($stream.GetAccessControl()) $Installation.data.owner_sid
            if ($stream.Length -gt 262144) { $stream.SetLength(0) }
            [void]$stream.Seek(0, [IO.SeekOrigin]::End)
            $line = [ordered]@{ utc=[DateTime]::UtcNow.ToString('o'); profile=$Installation.data.profile; event=$Event; code=$Code } | ConvertTo-Json -Compress
            $bytes = [Text.Encoding]::UTF8.GetBytes($line + "`n"); $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true)
        } finally { $stream.Dispose() }
    } catch { } # Logging failure never authorizes an action or exposes subprocess output.
}

function Invoke-BlazarTaskWatchdog([string]$ReceiptPath) {
    $installation = $null
    try {
        $installation = Open-BlazarInstallation $ReceiptPath
        if (-not $installation.run.Enabled -or -not $installation.watchdog.Enabled) {
            return [ordered]@{ ok=$true; action='tasks_paused'; needs_start=$false }
        }
        $result = Invoke-BlazarRuntime $installation.data.runtime 'watchdog' $installation.data.config.path -TimeoutSeconds 7
        if ($result.profile -cne $installation.data.profile -or $result.profile_digest -cne $installation.data.profile_digest -or
            $result.state_directory -cne $installation.data.state_directory -or $result.needs_start -isnot [bool]) { Stop-BlazarTaskOperation 'RUNTIME_PROFILE_MISMATCH' }
        $stopRequest = $result.PSObject.Properties['needs_task_stop']
        if ($stopRequest -and $stopRequest.Value -eq $true) {
            if ($stopRequest.Value -isnot [bool] -or $result.needs_start -or $result.action -cne 'guard_startup_stale') {
                Stop-BlazarTaskOperation 'RUNTIME_STOP_REQUEST_INVALID'
            }
            # The only identity-free gap is lock acquired before initial state publication.
            # Runtime must observe that gap stale twice; scheduler supplies exact ownership.
            $confirm = Invoke-BlazarRuntime $installation.data.runtime 'watchdog' $installation.data.config.path -TimeoutSeconds 5
            if ($confirm.profile_digest -cne $installation.data.profile_digest -or $confirm.profile -cne $installation.data.profile -or
                $confirm.state_directory -cne $installation.data.state_directory -or
                $confirm.needs_task_stop -isnot [bool] -or -not $confirm.needs_task_stop -or
                $confirm.action -cne 'guard_startup_stale' -or $confirm.needs_start -ne $false) { Stop-BlazarTaskOperation 'STARTUP_RECOVERY_NOT_CONFIRMED' }
            $task = Get-BlazarExactTask $installation.folder $installation.data.tasks.run.name
            Assert-BlazarTask $task $installation.data.tasks.run $installation.data.owner_sid $installation.data.logon_type $installation.data.install_id
            if (-not $task.Enabled) { Stop-BlazarTaskOperation 'RUN_TASK_PAUSED' }
            Stop-BlazarExactTask $task
            $stopDeadline = [DateTime]::UtcNow.AddSeconds(5)
            do {
                $task = Get-BlazarExactTask $installation.folder $installation.data.tasks.run.name
                Assert-BlazarTask $task $installation.data.tasks.run $installation.data.owner_sid $installation.data.logon_type $installation.data.install_id
                if ($task.State -notin @(2,4)) { break }
                Start-Sleep -Milliseconds 100
            } while ([DateTime]::UtcNow -lt $stopDeadline)
            if ($task.State -in @(2,4)) { Stop-BlazarTaskOperation 'STARTUP_TASK_STOP_DEADLINE' }
            # Scheduler can report Ready before the process has released its OS lock.
            $releaseDeadline = [DateTime]::UtcNow.AddSeconds(5)
            do {
                $remaining = [Math]::Max(1, [int][Math]::Ceiling(($releaseDeadline - [DateTime]::UtcNow).TotalSeconds))
                $result = Invoke-BlazarRuntime $installation.data.runtime 'watchdog' $installation.data.config.path -TimeoutSeconds $remaining
                if ($result.profile_digest -cne $installation.data.profile_digest -or $result.profile -cne $installation.data.profile -or
                    $result.state_directory -cne $installation.data.state_directory -or $result.needs_start -isnot [bool]) { Stop-BlazarTaskOperation 'RUNTIME_PROFILE_MISMATCH' }
                if ($result.action -cne 'guard_startup_stale') { break }
                Start-Sleep -Milliseconds 100
            } while ([DateTime]::UtcNow -lt $releaseDeadline)
            if ($result.action -ceq 'guard_startup_stale') { Stop-BlazarTaskOperation 'STARTUP_LOCK_RELEASE_DEADLINE' }
            Write-BlazarTaskEvent $installation 'startup_task_stopped' $result.action
        }
        if ($result.needs_start) {
            # Validate again after recovery, immediately before starting the separate Run task.
            $task = Get-BlazarExactTask $installation.folder $installation.data.tasks.run.name
            Assert-BlazarTask $task $installation.data.tasks.run $installation.data.owner_sid $installation.data.logon_type $installation.data.install_id
            if (-not $task.Enabled) { Stop-BlazarTaskOperation 'RUN_TASK_PAUSED' }
            Start-ScheduledTask -TaskPath '\' -TaskName $installation.data.tasks.run.name -ErrorAction Stop
            Write-BlazarTaskEvent $installation 'run_task_requested' $result.action
        } else { Write-BlazarTaskEvent $installation 'runtime_checked' $result.action }
        return [ordered]@{ ok=$true; action=$result.action; needs_start=$result.needs_start; run_task_requested=$result.needs_start }
    } catch {
        $code = 'WATCHDOG_FAILED'
        if ($_.Exception.Message -match '^[A-Z][A-Z0-9_]{2,80}$') { $code = $_.Exception.Message }
        if ($installation) { Write-BlazarTaskEvent $installation 'failed_closed' $code }
        return [ordered]@{ ok=$false; code=$code; needs_start=$false; run_task_requested=$false }
    } finally { if ($installation) { Close-BlazarInstallation $installation } }
}

if ($MyInvocation.InvocationName -ne '.') {
    $result = Invoke-BlazarTaskWatchdog $Receipt
    $result | ConvertTo-Json -Compress -Depth 6
    if (-not $result.ok) { exit 1 }
}
