$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\.github\scripts\sa01-r7-b04-validation-functions.ps1')
$root=Join-Path ([IO.Path]::GetTempPath()) ('sa01-r7-b04-fixtures-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$passed=0
function Pass([string]$Name){$script:passed++;Write-Output ('PASS '+$Name)}
function Expect-Throw([string]$Name,[scriptblock]$Action){$thrown=$false;try{& $Action|Out-Null}catch{$thrown=$true};if(-not $thrown){throw ('fixture expected failure: '+$Name)};Pass $Name}
try{
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $payload=Join-Path $root 'payload';New-Item -ItemType Directory -Path $payload|Out-Null;[IO.File]::WriteAllText((Join-Path $payload 'fixture.txt'),'synthetic')
  $nested=Join-Path $root 'download/nested/path';New-Item -ItemType Directory -Force -Path $nested|Out-Null;$zipPath=Join-Path $nested 'evidence.zip';[IO.Compression.ZipFile]::CreateFromDirectory($payload,$zipPath)
  $digest=(Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
  $selected=Resolve-ExpectedArtifactZip -Directory (Join-Path $root 'download') -ExpectedSha256 $digest
  if($selected.FullName -ne $zipPath){throw 'nested ZIP selection mismatch'};Pass 'ZIP found in actual nested download directory'
  $empty=Join-Path $root 'empty';New-Item -ItemType Directory -Path $empty|Out-Null;Expect-Throw 'missing ZIP fails closed' {Resolve-ExpectedArtifactZip -Directory $empty -ExpectedSha256 $digest}
  Expect-Throw 'wrong ZIP digest fails closed' {Resolve-ExpectedArtifactZip -Directory (Join-Path $root 'download') -ExpectedSha256 ('0'*64)}
  Copy-Item -LiteralPath $zipPath -Destination (Join-Path $nested 'duplicate.zip');Expect-Throw 'ambiguous matching ZIPs fail closed' {Resolve-ExpectedArtifactZip -Directory (Join-Path $root 'download') -ExpectedSha256 $digest}
  $row=[pscustomobject]@{ID='2026-Dec';InitialReleaseDate='2026-12-08T08:00:00Z';CurrentReleaseDate='2026-12-19T01:20:08Z';CvrfUrl='https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec'}
  $v2=[pscustomobject]@{Value=@($row)};$parsed=Get-MsrcRecords -Response $v2 -ApiVersion '2.0';if($parsed.Schema -ne 'v2.0-response-Value-array' -or $parsed.Records.Count -ne 1){throw 'v2 parser mismatch'};Pass 'MSRC v2.0 Value-array response accepted'
  $v3=[pscustomobject]@{'@odata.context'='https://api.msrc.microsoft.com/$metadata#Updates';value=@($row)};$parsed=Get-MsrcRecords -Response $v3 -ApiVersion '3.0';if($parsed.Schema -ne 'v3.0-OData-envelope-value-array'){throw 'v3 envelope parser mismatch'};Pass 'MSRC v3.0 response envelope accepted'
  $direct=@($row);$parsed=Get-MsrcRecords -Response $direct -ApiVersion '3.0';if($parsed.Schema -ne 'v3.0-response-root-array'){throw 'v3 direct parser mismatch'};Pass 'MSRC v3.0 direct response array accepted'
  Expect-Throw 'incomplete MSRC response fails closed' {Get-MsrcRecords -Response ([pscustomobject]@{message='incomplete'}) -ApiVersion '3.0'}
  $missingDate=[pscustomobject]@{ID='2026-Dec';InitialReleaseDate='';CurrentReleaseDate='2026-12-19T01:20:08Z';CvrfUrl=$row.CvrfUrl};Expect-Throw 'missing MSRC publication date fails closed' {Get-MsrcRecords -Response ([pscustomobject]@{value=@($missingDate)}) -ApiVersion '3.0'}
  Expect-Throw 'duplicate MSRC records fail closed' {Get-MsrcRecords -Response ([pscustomobject]@{value=@($row,$row)}) -ApiVersion '3.0'}
  if(Test-AdvisoryCoverage -Assessment @()){throw 'unresolved advisory coverage must remain blocked'};Pass 'unknown advisory applicability remains blocked'
  $ok=[pscustomobject]@{component_id='fixture';version='1.0';disposition='NOT_AFFECTED';source='Microsoft MSRC';source_sha256=('a'*64);source_age_minutes='1'};if(-not(Test-AdvisoryCoverage -Assessment @($ok))){throw 'complete synthetic coverage should validate'};Pass 'complete synthetic advisory evidence validates'
  "FIXTURE_TESTS=$passed"
}finally{$resolved=[IO.Path]::GetFullPath($root);$temp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath());if($resolved.StartsWith($temp,[StringComparison]::OrdinalIgnoreCase) -and (Split-Path -Leaf $resolved).StartsWith('sa01-r7-b04-fixtures-',[StringComparison]::Ordinal)){Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction SilentlyContinue}}