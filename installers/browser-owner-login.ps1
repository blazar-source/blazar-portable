# Run locally as the dedicated browser workspace owner. Not an MCP tool.
[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$BrowserRoot,
 [Parameter(Mandatory=$true)][string]$Url
)
$ErrorActionPreference='Stop'
function Assert-Plain([string]$Path,[bool]$Directory) {
 $item=Get-Item -LiteralPath $Path -Force
 if([bool]$item.PSIsContainer -ne $Directory){throw 'Unexpected file type'}
 while($null -ne $item){
  if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse point denied'}
  $item=if($item.PSIsContainer){$item.Parent}else{$item.Directory}
 }
}
if(-not [Environment]::UserInteractive){throw 'Run this command yourself in an interactive desktop'}
if(-not [IO.Path]::IsPathRooted($BrowserRoot) -or $BrowserRoot.StartsWith('\\')){throw 'Absolute local browser root required'}
$root=(Get-Item -LiteralPath $BrowserRoot).FullName
Assert-Plain $root $true
$folder=Join-Path $root 'browser-workspaces\default'
$data=Join-Path $folder 'chrome-data'
$manifest=Join-Path $folder 'profile.json'
$worker=Join-Path $root 'browser-worker\server.cjs'
$policyFile=Join-Path $root 'gui_apps.json'
Assert-Plain $data $true
Assert-Plain $manifest $false
Assert-Plain $worker $false
Assert-Plain $policyFile $false
$p=Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
if($p.version -ne 2 -or $p.enabled -ne $true -or $p.name -ne 'default' -or $p.scope -ne 'public_https' -or $null -ne $p.hosts){throw 'Only the dedicated public HTTPS default workspace is supported'}
if((Get-Content -LiteralPath $worker -Raw) -notmatch 'const VERSION = "0\.4\.3";'){throw 'Install Browser Worker 0.4.3 first; older workers do not honor the lease'}
$policy=Get-Content -LiteralPath $policyFile -Raw | ConvertFrom-Json
if($policy.chrome.enabled -ne $true -or @($policy.chrome.executable_paths).Count -ne 1){throw 'Exact enrolled Chrome required'}
$chrome=[string]$policy.chrome.executable_paths[0]
Assert-Plain $chrome $false
if([IO.Path]::GetFileName($chrome) -ine 'chrome.exe'){throw 'Chrome required'}
$sig=Get-AuthenticodeSignature -LiteralPath $chrome
if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(?i)(?:^|,\s*)O=Google LLC(?:,|$)'){throw 'Google Chrome signature not verified'}
$uri=$null
if(-not [Uri]::TryCreate($Url,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -ne 'https' -or $uri.Port -ne 443 -or $uri.UserInfo -or $uri.HostNameType -ne [UriHostNameType]::Dns -or $uri.Query -or $uri.Fragment -or $Url -match '[\s"]'){throw 'Enter a normal HTTPS service landing page without OAuth query or credentials'}
if($uri.Host -ieq 'accounts.google.com'){throw 'Start at the service landing page and sign in manually'}
$owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
$acl=Get-Acl -LiteralPath $folder
if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $owner.Value){throw 'Workspace is not owned by this Windows account'}
$allowed=@($owner.Value,'S-1-5-18','S-1-5-32-544')
foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
 if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $allowed){throw 'Workspace ACL is not private'}
}
function ProfileProcesses {
 @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" | Where-Object {
  $_.CommandLine -and $_.CommandLine.IndexOf($data,[StringComparison]::OrdinalIgnoreCase) -ge 0
 })
}
Write-Host 'Close the BLAZAR browser session first. This opens ordinary signed Chrome, with the dedicated profile, no remote debugging or Playwright. Sign in yourself. Native mode has normal Chrome networking, not the automation proxy. Close every window of this dedicated profile before handing it back.'
if((Read-Host 'Type OWNER-LOGIN to continue') -cne 'OWNER-LOGIN'){throw 'Cancelled'}
$marker=Join-Path $folder 'profile-use.lock'
$token=('owner:'+$PID+':'+[Guid]::NewGuid().ToString('N'))
$f=[IO.File]::Open($marker,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try{$bytes=[Text.Encoding]::UTF8.GetBytes($token);$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
try{
 if(@(ProfileProcesses).Count){throw 'Dedicated Chrome profile already in use'}
 $process=Start-Process -FilePath $chrome -ArgumentList @('--user-data-dir="'+$data+'"','--new-window',$uri.AbsoluteUri) -PassThru
 Write-Host 'Complete login and security checks in Chrome yourself. Close the dedicated Chrome windows when finished.'
 $process.WaitForExit()
 while(@(ProfileProcesses).Count){Start-Sleep -Seconds 1}
 Write-Host 'Native profile closed. If the service permits automation, reopen it using browser_start(profile=default). No credentials or cookies are exported.'
}finally{
 if(@(ProfileProcesses).Count -eq 0 -and (Get-Content -LiteralPath $marker -Raw) -ceq $token){Remove-Item -LiteralPath $marker}
}
