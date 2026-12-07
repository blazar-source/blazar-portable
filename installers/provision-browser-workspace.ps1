# Run locally as the same Windows account that owns the BLAZAR Agent.
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param(
 [Parameter(Mandatory=$true)][string]$AgentDir,
 [ValidatePattern('^[a-z][a-z0-9-]{0,31}$')][string]$Name='default',
 [string[]]$Hosts,
 [switch]$PublicHttps
)
$ErrorActionPreference='Stop'
if($PublicHttps){if($Name -ne 'default' -or $Hosts.Count -gt 0){throw 'Public HTTPS scope requires the default workspace and no explicit hosts.'}}elseif (!$Hosts -or $Hosts.Count -lt 1 -or $Hosts.Count -gt 4) { throw 'Expected 1-4 exact public DNS names.' }
$normalized=@()
if(!$PublicHttps){$normalized=@($Hosts | ForEach-Object {
  $h=$_.ToLowerInvariant().TrimEnd('.')
  if($h -notmatch '^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$' -or $h -match '\.(local|localhost|internal|lan|home|test|invalid)$'){throw 'Use exact public DNS names only.'}
  $h
} | Sort-Object -Unique)}
if(-not [IO.Path]::IsPathRooted($AgentDir) -or $AgentDir.StartsWith('\\')){throw 'Local absolute agent directory required.'}
$agent=Get-Item -LiteralPath $AgentDir
if(-not $agent.PSIsContainer -or -not (Test-Path -LiteralPath (Join-Path $agent.FullName 'browser_proxy.py') -PathType Leaf)){throw 'Not an installed Agent directory.'}
function Assert-PlainDirectory([string]$Path) {
  $item=Get-Item -LiteralPath $Path
  while($null -ne $item){
    if(-not ($item.Attributes -band [IO.FileAttributes]::Directory) -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Reparse or non-directory path denied.'}
    $item=$item.Parent
  }
}
Assert-PlainDirectory $agent.FullName
$root=Join-Path $agent.FullName 'browser-workspaces'
$folder=Join-Path $root $Name
if(Test-Path -LiteralPath $folder){throw 'Profile already exists; never overwrite or reuse an imported profile.'}
$description=if($PublicHttps){'Create default persistent workspace for all public HTTPS sites'}else{'Create a dedicated browser workspace with exact domain policy'}
if(-not $PSCmdlet.ShouldProcess($folder,$description)){return}
$owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
$acl=New-Object Security.AccessControl.DirectorySecurity
$acl.SetOwner($owner)
$acl.SetAccessRuleProtection($true,$false)
foreach($sid in @($owner,(New-Object Security.Principal.SecurityIdentifier('S-1-5-18')),(New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))){
  $rule=New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
  $acl.AddAccessRule($rule)
}
if(-not(Test-Path -LiteralPath $root)){
  [void][IO.Directory]::CreateDirectory($root)
  Set-Acl -LiteralPath $root -AclObject $acl
}
Assert-PlainDirectory $root
$existing=Get-Acl -LiteralPath $root
if(-not $existing.AreAccessRulesProtected -or $existing.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $owner.Value){throw 'Existing workspace root is not owner-provisioned.'}
$permitted=@($owner.Value,'S-1-5-18','S-1-5-32-544')
foreach($rule in $existing.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
  if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $permitted){throw 'Unexpected root ACL; refusing to create profile.'}
}
[void][IO.Directory]::CreateDirectory($folder)
[void][IO.Directory]::CreateDirectory((Join-Path $folder 'chrome-data'))
$manifest=if($PublicHttps){[ordered]@{version=2;enabled=$true;name='default';scope='public_https';hosts=$null} | ConvertTo-Json -Depth 4}else{[ordered]@{version=1;enabled=$true;name=$Name;hosts=$normalized} | ConvertTo-Json -Depth 4}
[IO.File]::WriteAllText((Join-Path $folder 'profile.json'),$manifest,(New-Object Text.UTF8Encoding($false)))
Write-Output "Workspace provisioned: $Name. Open with browser_start(profile=$Name, mode=headed) after deployment; sign in locally."
