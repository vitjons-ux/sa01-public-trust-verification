$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../.github/scripts/sa01-sign-tool-route-a-run.ps1')
$script:passed=0
function Check([bool]$Condition,[string]$Name){if(-not $Condition){throw ('FAIL '+$Name)};$script:passed++;Write-Output ('PASS '+$Name)}
function Reject([scriptblock]$Action,[string]$Name){$rejected=$false;try{& $Action|Out-Null}catch{$rejected=$true};Check $rejected $Name}
$hash='a'*64
[xml]$empty='<cvrfdoc><ProductTree /></cvrfdoc>'
[xml]$ambiguous='<cvrfdoc><ProductTree><FullProductName ProductID="1">Windows Server 2022</FullProductName><FullProductName ProductID="2">Windows Server 2022</FullProductName></ProductTree></cvrfdoc>'
foreach($doc in @($empty,$ambiguous)){
  $r=Get-Sa01WindowsAdvisoryEvidence -Document $doc -SourceSha256 $hash -SourceAgeMinutes 0 -Build '20348.6019' -InstalledKb 'KB5143584' -EvidenceDirectory $env:TEMP -WindowsReleaseRows @() -ReleaseHistorySha256 $hash
  Assert-Sa01MsrcComponentResult $r 'Windows'
  Check ($r.result -ceq 'BLOCKED' -and $r.unknown -eq 1 -and $r.blockers.Count -gt 0) 'windows missing or ambiguous product blocked'
}
$r=Get-Sa01SdkAdvisoryMapping -Document $empty -ExpectedVersion '10.0.26100.9457' -CvrfSha256 $hash -SourceAgeMinutes 0 -OfficialSdkSeriesReference $false -PackageFiles @()
Assert-Sa01MsrcComponentResult $r 'SDK'
Check ($r.result -ceq 'UNKNOWN' -and $r.unknown -eq 1 -and $r.blockers.Count -gt 0) 'sdk missing reference blocked'
$r=Get-Sa01SdkAdvisoryMapping -Document $empty -ExpectedVersion '10.0.26100.9457' -CvrfSha256 $hash -SourceAgeMinutes 0 -OfficialSdkSeriesReference $true -PackageFiles @()
Assert-Sa01MsrcComponentResult $r 'SDK'
Check ($r.result -ceq 'UNKNOWN' -and $r.unknown -eq 1) 'sdk missing files blocked'
$r=New-Sa01AbsentMsrcComponentResult 'test' '1' 'doc' $hash 'authenticated product tree absence'
Assert-Sa01MsrcComponentResult $r 'test'
Check ($r.result -ceq 'NOT_APPLICABLE_WITH_EVIDENCE' -and $r.coverage_rows -eq 1) 'explicit absence schema'
$r=New-Sa01BlockedMsrcComponentResult 'test' '1' 'doc' $hash 'incomplete coverage'
Assert-Sa01MsrcComponentResult $r 'test'
Check ($r.unknown -eq 1 -and $r.blockers.Count -eq 1) 'blocked schema'
$r.unknown=0
Reject {Assert-Sa01MsrcComponentResult $r 'test'} 'counter mismatch'
Check ((Confirm-Sa01ArtifactDigest $hash ('sha256:'+$hash.ToUpperInvariant())) -ceq $hash) 'prefixed digest'
Check ((Confirm-Sa01ArtifactDigest $hash $hash) -ceq $hash) 'bare digest'
Reject {Confirm-Sa01ArtifactDigest $hash ('b'*64)} 'digest mismatch'
foreach($bad in @('',('a'*63),('g'*64),('sha256:'+$hash+' '))){Reject {ConvertTo-Sa01ArtifactDigest $bad} 'invalid digest'}
$mod=@{name='kernel.dll';resolution='WINDOWS_SYSTEM32';path=(Join-Path $env:TEMP 'kernel.dll');bytes=1;sha256=$hash;architecture='AMD64';authenticode_status='Valid';profile_match=$true;code_signing_eku=$true}
$api=@{name='api-ms-win-test-l1-1-0';resolution='WINDOWS_API_SET_CONTRACT';result='HOST_RESOLVED_FROM_RUNNING_WINDOWS_SCHEMA';host='kernel.dll';host_path=$mod.path}
$graph=Test-Sa01DependencyGraph -Modules @($mod,$api) -Edges @(@{from='ROOT';to='kernel.dll';kind='ROOT'},@{from='kernel.dll';to='api-ms-win-test-l1-1-0.dll';kind='NORMAL_IMPORT'})
Check ($graph.Complete -and $graph.UnboundEdges.Count -eq 0) 'api alias bound'
$api.result='UNKNOWN_HOST_MAPPING'
$graph=Test-Sa01DependencyGraph -Modules @($mod,$api) -Edges @(@{from='kernel.dll';to='api-ms-win-test-l1-1-0.dll';kind='DELAY_IMPORT'})
Check (-not $graph.Complete -and $graph.UntrustedEdges.Count -eq 1) 'unknown api host blocked'
$graph=Test-Sa01DependencyGraph -Modules @($mod) -Edges @(@{from='kernel.dll';to='missing.dll';kind='DELAY_IMPORT'})
Check (-not $graph.Complete -and $graph.UnboundEdges.Count -eq 1) 'missing physical endpoint blocked'
$api2=@{name='api-ms-win-test-l1-1-0.dll';resolution='WINDOWS_API_SET_CONTRACT';result='UNKNOWN_HOST_MAPPING'}
$graph=Test-Sa01DependencyGraph -Modules @($mod,$api,$api2) -Edges @(@{from='ROOT';to='kernel.dll';kind='ROOT'})
Check (-not $graph.Complete -and $graph.DuplicateKeys.Count -eq 1) 'duplicate api alias blocked'
Write-Output ('CORRECTIVE_25_TESTS_PASS='+$script:passed)
