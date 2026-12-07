# Run locally as the Agent's Windows user. The selected source is copied only after consent.
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param(
 [Parameter(Mandatory=$true)][string]$AgentDir,
 [Parameter(Mandatory=$true)][string]$WorkspaceRoot,
 [Parameter(Mandatory=$true)][string]$File,
 [Parameter(Mandatory=$true)][ValidatePattern('^s4g-[a-f0-9]{24}$')][string]$SessionId,
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{16}$')][string]$TabId,
 [Parameter(Mandatory=$true)][string]$Origin,
 [Parameter(Mandatory=$true)][ValidatePattern('^#[A-Za-z][A-Za-z0-9_-]{0,79}$')][string]$Selector
)
$ErrorActionPreference='Stop'
function Plain([string]$Path,[bool]$Directory){
 if(-not [IO.Path]::IsPathRooted($Path) -or $Path.StartsWith('\\')){throw 'Absolute local path required.'}
 $item=Get-Item -LiteralPath $Path
 if([bool]($item.Attributes -band [IO.FileAttributes]::Directory) -ne $Directory){throw 'Unexpected file type.'}
 $current=$item
 while($null -ne $current){
  if($current.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse points denied.'}
  if($current -is [IO.FileInfo]){$current=$current.Directory}else{$current=$current.Parent}
 }
 return $item
}
$agent=Plain $AgentDir $true
if(-not(Test-Path -LiteralPath (Join-Path $agent.FullName 'browser_proxy.py') -PathType Leaf)){throw 'Not an Agent directory.'}
$workspace=Plain $WorkspaceRoot $true
$source=Plain $File $false
$prefix=$workspace.FullName.TrimEnd('\')+'\'
if(-not $source.FullName.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){throw 'File must be inside the explicitly selected workspace.'}
if($source.FullName -match '(?i)[\\/](?:\.git|secrets|browser-workspaces|chrome-data|browser-upload-grants)[\\/]'){throw 'Private runtime data denied.'}
if($source.Length -lt 1 -or $source.Length -gt 2GB){throw 'File must be 1 byte to 2 GiB.'}
if($source.Extension.ToLowerInvariant() -notin @('.png','.jpg','.jpeg','.webp','.gif','.mp4','.mov','.webm','.wav','.mp3','.ogg','.flac','.glb','.pdf')){throw 'Unsupported media file extension.'}
$uri=[Uri]$Origin
if(-not $uri.IsAbsoluteUri -or $uri.Scheme -ne 'https' -or $uri.Port -ne 443 -or $uri.HostNameType -ne 'Dns' -or $uri.UserInfo -or $uri.AbsolutePath -ne '/' -or $uri.Query -or $uri.Fragment -or $uri.Host -notmatch '\.' -or $uri.Host -match '\.(local|localhost|internal|lan|home|test|invalid)$'){throw 'Exact public HTTPS origin required.'}
$originValue=$uri.GetLeftPart([UriPartial]::Authority)
$root=Join-Path $agent.FullName 'browser-upload-grants'
if(-not $PSCmdlet.ShouldProcess("$originValue / $Selector","Authorize one upload of $($source.FullName) ($($source.Length) bytes), session $SessionId tab $TabId; valid 10 minutes")){return}
$owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
$acl=New-Object Security.AccessControl.DirectorySecurity
$acl.SetOwner($owner)
$acl.SetAccessRuleProtection($true,$false)
foreach($sid in @($owner,(New-Object Security.Principal.SecurityIdentifier('S-1-5-18')),(New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))){
 $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
}
if(-not(Test-Path -LiteralPath $root)){
 [void][IO.Directory]::CreateDirectory($root)
 Set-Acl -LiteralPath $root -AclObject $acl
}
[void](Plain $root $true)
$existing=Get-Acl -LiteralPath $root
if(-not $existing.AreAccessRulesProtected -or $existing.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $owner.Value){throw 'Grant root ACL is not owner-provisioned.'}
$permitted=@($owner.Value,'S-1-5-18','S-1-5-32-544')
foreach($rule in $existing.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
 if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $permitted){throw 'Unexpected grant root ACL.'}
}
$id=[guid]::NewGuid().ToString('N')
$folder=Join-Path $root $id
[void][IO.Directory]::CreateDirectory($folder)
try{
 $payload=Join-Path $folder 'payload.bin'
 $stream=[IO.File]::Open($source.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  if($stream.Length -lt 1 -or $stream.Length -gt 2GB){throw 'Source size changed.'}
  $length=$stream.Length
  $disk=New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($root))
  if($disk.AvailableFreeSpace -lt ($length+1GB)){throw 'Insufficient free space for staging plus 1 GiB reserve.'}
  $out=[IO.File]::Open($payload,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try{
   $stream.CopyTo($out,1048576)
   if($out.Length -ne $length){throw 'Source size changed during staging.'}
   $out.Flush()
  }finally{$out.Dispose()}
 }finally{$stream.Dispose()}
 $copy=Get-Item -LiteralPath $payload
 $hash=(Get-FileHash -LiteralPath $payload -Algorithm SHA256).Hash.ToLowerInvariant()
 $manifest=[ordered]@{version=1;grant_id=$id;session_id=$SessionId;tab_id=$TabId;origin=$originValue;selector=$Selector;name=$source.Name;bytes=$copy.Length;sha256=$hash;expires_ms=[DateTimeOffset]::UtcNow.AddMinutes(10).ToUnixTimeMilliseconds()} | ConvertTo-Json
 [IO.File]::WriteAllText((Join-Path $folder 'grant.json'),$manifest,(New-Object Text.UTF8Encoding($false)))
 Write-Output "UPLOAD_GRANT_ID=$id"
}catch{Remove-Item -LiteralPath $folder -Recurse -Force;throw}
