# Run the real unsigned NSIS setup under a fresh, non-administrator account.
# ONLY on a disposable GitHub Actions Windows runner. Never on the owner's PC.
[CmdletBinding()]
param(
    [switch]$Child,
    [string]$Installer,
    [string]$Evidence,
    [string]$ExpectedUser,
    [string]$SandboxProfile
)

$ErrorActionPreference = 'Stop'

if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows') {
    throw 'Disposable GitHub-hosted Windows CI only'
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Get-CoreSha256([string]$Path) {
    # No PowerShell modules or profile are needed for this hash check.
    $digest = [Security.Cryptography.SHA256]::Create()
    try { return [Convert]::ToBase64String($digest.ComputeHash([IO.File]::ReadAllBytes($Path))) }
    finally { $digest.Dispose() }
}

function Invoke-AsStandardUser {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $adminRole = [Security.Principal.WindowsBuiltInRole]::Administrator
    Assert-True (-not $principal.IsInRole($adminRole)) 'Child still has administrator privileges'
    Assert-True ($identity.Name.EndsWith("\$ExpectedUser", [StringComparison]::OrdinalIgnoreCase)) 'Wrong child identity'

    # GitHub runner accounts are created without an interactive first logon.
    # Keep the per-user payload fully within this fixture, using a synthetic
    # profile only when normal Windows known folders are unavailable.
    $local = [Environment]::GetFolderPath('LocalApplicationData')
    $roaming = [Environment]::GetFolderPath('ApplicationData')
    if (-not $local -or -not $roaming) {
        Assert-True ([IO.Path]::IsPathRooted($SandboxProfile)) 'Missing synthetic CI profile root'
        $local = Join-Path $SandboxProfile 'AppData\Local'
        $roaming = Join-Path $SandboxProfile 'AppData\Roaming'
        New-Item -ItemType Directory -Path $local -Force | Out-Null
        New-Item -ItemType Directory -Path $roaming -Force | Out-Null
        $env:USERPROFILE = $SandboxProfile
        $shellFolders = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
        New-Item -Path $shellFolders -Force | Out-Null
        New-ItemProperty -Path $shellFolders -Name 'Local AppData' -Value $local -PropertyType ExpandString -Force | Out-Null
        New-ItemProperty -Path $shellFolders -Name 'AppData' -Value $roaming -PropertyType ExpandString -Force | Out-Null
        'STANDARD_USER_SYNTHETIC_PROFILE_CI' | Add-Content -LiteralPath $Evidence
    }
    Assert-True ([IO.Path]::IsPathRooted($local) -and [IO.Path]::IsPathRooted($roaming)) 'No child profile'
    $env:LOCALAPPDATA = $local
    $env:APPDATA = $roaming
    $target = Join-Path $local 'Programs\BLAZAR-MCP-Portable'
    $settings = Join-Path $local 'Blazar\Portable\settings.json'
    $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\BLAZAR-MCP-Portable'
    Assert-True (-not (Test-Path -LiteralPath $target)) 'Unexpected existing user install'
    Assert-True (-not (Test-Path -LiteralPath $settings)) 'Unexpected existing user settings'
    Assert-True (-not (Test-Path -LiteralPath $key)) 'Unexpected per-user registration'

    & $Installer '/S' | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) 'Standard-user installation failed'
    $binary = Join-Path $target 'BLAZAR-Portable.exe'
    $repair = Join-Path $target 'Repair-BLAZAR-Portable.exe'
    $uninstaller = Join-Path $target 'Uninstall-BLAZAR-Portable.exe'
    $owner = Join-Path $target '.blazar-portable-gui.owner'
    Assert-True ((Test-Path $binary) -and (Test-Path $repair) -and (Test-Path $uninstaller) -and (Test-Path $owner)) 'Installed payload missing'
    Assert-True ((Get-ItemProperty -LiteralPath $key).InstallLocation -eq $target) 'HKCU registration mismatch'
    'STANDARD_USER_INSTALL_PASS' | Add-Content -LiteralPath $Evidence

    $savedPath = $env:PATH
    try {
        $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
        $receipt = (& $binary '--package-check' | Out-String | ConvertFrom-Json)
        Assert-True ($LASTEXITCODE -eq 0 -and $receipt.ok -and $receipt.frozen -and $receipt.core_tools -eq 1) 'Bundled Core failed without Python in PATH'
    }
    finally { $env:PATH = $savedPath }
    'STANDARD_USER_NO_PYTHON_PATH_PASS' | Add-Content -LiteralPath $Evidence

    $resource = Join-Path $target '_internal\portable\modules.json'
    Assert-True (Test-Path -LiteralPath $resource) 'Known Core resource absent'
    $before = Get-CoreSha256 $resource
    Set-Content -LiteralPath $resource -Value 'intentionally-corrupted-by-standard-user-CI' -Encoding utf8
    Assert-True ((Get-CoreSha256 $resource) -ne $before) 'Test corruption did not apply'
    & $repair '/S' | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) 'Standard-user offline Repair failed'
    Assert-True ((Get-CoreSha256 $resource) -eq $before) 'Repair failed to restore original Core'
    'STANDARD_USER_OFFLINE_REPAIR_PASS' | Add-Content -LiteralPath $Evidence

    $sentinel = Join-Path $target 'keep-my-note.txt'
    Set-Content -LiteralPath $sentinel -Value 'KEEP' -Encoding ascii
    $settingsDir = Split-Path -Parent $settings
    New-Item -ItemType Directory -Path $settingsDir -Force | Out-Null
    Set-Content -LiteralPath $settings -Value '{"keep":true}' -Encoding ascii
    & $uninstaller '/S' | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) 'Standard-user uninstall failed'
    for ($i = 0; $i -lt 100; $i++) {
        if (-not (Test-Path -LiteralPath $binary) -and -not (Test-Path -LiteralPath $key)) { break }
        Start-Sleep -Milliseconds 200
    }
    Assert-True (-not (Test-Path -LiteralPath $binary) -and -not (Test-Path -LiteralPath $key)) 'Uninstaller left managed files or HKCU entry'
    Assert-True ((Get-Content -LiteralPath $sentinel -Raw).Trim() -eq 'KEEP') 'Uninstaller deleted foreign file'
    Assert-True ((Get-Content -LiteralPath $settings -Raw).Trim() -eq '{"keep":true}') 'Uninstaller deleted user settings'
    $menu = Join-Path $roaming 'Microsoft\Windows\Start Menu\Programs\BLAZAR MCP Bridge Portable'
    Assert-True (-not (Test-Path -LiteralPath $menu)) 'Uninstaller left shortcuts'
    'STANDARD_USER_UNINSTALL_PRESERVES_DATA_PASS' | Add-Content -LiteralPath $Evidence

    # Test-owned user files only; the installed app has removed its own files.
    Remove-Item -LiteralPath $sentinel
    Remove-Item -LiteralPath $target
    Remove-Item -LiteralPath $settings
    Remove-Item -LiteralPath $settingsDir
    Remove-Item -LiteralPath (Split-Path -Parent $settingsDir)
    'STANDARD_USER_INSTALLER_ACCEPTED' | Add-Content -LiteralPath $Evidence
}

if ($Child) {
    try { Invoke-AsStandardUser }
    catch {
        "STANDARD_USER_FAILURE: $($_.Exception.Message)" | Add-Content -LiteralPath $Evidence
        exit 1
    }
    exit 0
}

$sourceInstaller = Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\BLAZAR-Portable-Setup-alpha5-unsigned.exe'
Assert-True (Test-Path -LiteralPath $sourceInstaller) 'Build installer first'
$id = [Guid]::NewGuid().ToString('N').Substring(0, 12)
$userName = "bzport_$id"
$account = "$env:COMPUTERNAME\$userName"
$publicDocuments = [Environment]::GetFolderPath('CommonDocuments')
$sandbox = Join-Path $publicDocuments ("BLAZAR-CI-$id")
Assert-True (-not (Test-Path -LiteralPath $sandbox)) 'Unique CI test sandbox already exists'
$createdAccount = $false
try {
    $rawPassword = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(36)) + 'aA1!'
    $secure = ConvertTo-SecureString -String $rawPassword -AsPlainText -Force
    New-LocalUser -Name $userName -Password $secure -Description 'BLAZAR disposable non-admin installer CI' -PasswordNeverExpires | Out-Null
    $createdAccount = $true
    $credential = [PSCredential]::new($account, $secure)
    $adminMembers = Get-LocalGroupMember -SID 'S-1-5-32-544'
    Assert-True (-not ($adminMembers.Name -contains $account)) 'Test user was unexpectedly granted administrator rights'
    New-Item -ItemType Directory -Path $sandbox | Out-Null
    $aclGrant = "$account" + ':(OI)(CI)M'
    & icacls.exe $sandbox /grant $aclGrant | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) 'Cannot grant test user access to CI fixture'
    $copiedInstaller = Join-Path $sandbox 'BLAZAR-Portable-Setup-alpha5-unsigned.exe'
    $childScript = Join-Path $sandbox 'standard-user-test.ps1'
    $evidenceFile = Join-Path $sandbox 'evidence.txt'
    Copy-Item -LiteralPath $sourceInstaller -Destination $copiedInstaller
    Copy-Item -LiteralPath $PSCommandPath -Destination $childScript
    $profileFixture = Join-Path $sandbox 'profile'
    $args = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $childScript + '" -Child -Installer "' + $copiedInstaller + '" -Evidence "' + $evidenceFile + '" -ExpectedUser "' + $userName + '" -SandboxProfile "' + $profileFixture + '"'
    $proc = Start-Process -FilePath "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $credential -LoadUserProfile -ArgumentList $args -PassThru -Wait
    Assert-True (Test-Path -LiteralPath $evidenceFile) 'Standard-user child returned no evidence'
    $observed = Get-Content -LiteralPath $evidenceFile
    foreach ($line in $observed) { Write-Host $line }
    Assert-True ($observed -contains 'STANDARD_USER_INSTALLER_ACCEPTED') "Standard-user child failed (exit code: $($proc.ExitCode))"
}
finally {
    if ($createdAccount) { Remove-LocalUser -Name $userName }
    if (Test-Path -LiteralPath $sandbox) { Remove-Item -LiteralPath $sandbox -Recurse -Force }
}
