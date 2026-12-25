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

# Exercise the producer/consumer schema boundary without network or verifier execution.
function Get-Sa01MsrcMultiRevisionPlan {
  [pscustomobject]@{required_records=@([pscustomobject]@{ID='2026-Dec'});removed_requires_resolution=$false}
}
function Get-RouteAMsrcCvrfSet {
  [pscustomobject]@{Result='PASS';Count=1;FailureCount=0;Failures=@();TotalBytes=1;Documents=@([pscustomobject]@{
    id='2026-Dec';document=$script:fixtureDocument;xml_schema_result='PASS'
    revision_binding=$script:fixtureBinding;source_sha256=$hash;age_minutes=0;current_release_date='2026-12-01T00:00:00Z'
    initial_release_date='2026-12-01T00:00:00Z';source_url='https://api.msrc.microsoft.com/fixture'
    retrieved_utc='2026-12-01T00:00:00Z';http_status=200;response_date_utc='2026-12-01T00:00:00Z';source_bytes=1
  })}
}
function Read-Sa01BoundMsrcDocument([object]$Item){return $Item.document}
function Get-Sa01RuntimeModuleAssessment {param($Modules,$WindowsCoverage,$SdkCoverage,$WindowsBuild,$InstalledKb);[pscustomobject]@{result='PASS';unknown_module_count=0;unknown_modules=@();module_assessments=@();mapped_module_count=@($Modules).Count}}
function Get-RouteAMsrcMetadata { [pscustomobject]@{Records=@();Pages=@();Pagination=@{};MetadataHash=$hash} }
function Test-Sa01MsrcMultiRevisionStability { [pscustomobject]@{Result='PASS';Rationale='fixture'} }
function Get-Sa01WindowsAdvisoryEvidence {
  [pscustomobject]@{result='PASS';fixed=1;not_applicable=0;affected=0;unknown=0;coverage_rows=1;blockers=@()
    assessment=@([pscustomobject]@{component_id='Windows Server 2022';version='20348.6019';advisory_id='CVE-2026-12345';status='FIXED';source_sha256=$hash})}
}
[xml]$script:fixtureDocument='<cvrfdoc><ProductTree><FullProductName ProductID="1">Windows Server 2022</FullProductName></ProductTree></cvrfdoc>'
$script:fixtureBinding='PASS'
$multi=Invoke-Sa01MsrcMultiRevisionAssessment -BaselineRecords @() -BeforeRecords @() -CurrentMonth '2026-Dec' -EvidenceDirectory $env:TEMP -Build '20348.6019' -InstalledKb 'KB5143584' -OfficialSdkSeriesReference $false -PackageFiles @() -RuntimeModules @(@{name='kernel.dll';resolution='WINDOWS_SYSTEM32'}) -WindowsReleaseRows @() -WindowsReleaseHistorySha256 $hash -DependencyClosure @{Complete=$true;Unknown=@()}
Check ($multi.result -ceq 'PASS' -and $multi.coverage.windows.result -ceq 'PASS' -and $multi.coverage.sdk.result -ceq 'PASS') 'producer schema and bound product tree accepted'
$script:fixtureBinding='UNKNOWN'
$multi=Invoke-Sa01MsrcMultiRevisionAssessment -BaselineRecords @() -BeforeRecords @() -CurrentMonth '2026-Dec' -EvidenceDirectory $env:TEMP -Build '20348.6019' -InstalledKb 'KB5143584' -OfficialSdkSeriesReference $false -PackageFiles @() -RuntimeModules @(@{name='kernel.dll';resolution='WINDOWS_SYSTEM32'}) -WindowsReleaseRows @() -WindowsReleaseHistorySha256 $hash -DependencyClosure @{Complete=$true;Unknown=@()}
Check ($multi.result -ceq 'BLOCKED' -and $multi.coverage.windows.unknown -eq 1 -and $multi.coverage.sdk.unknown -eq 1) 'unbound revision remains blocked'
Write-Output ('CORRECTIVE_25_LOCAL_TESTS_PASS='+$script:passed)

[xml]$dateDoc='<cvrfdoc><DocumentTracking><Identification><ID>2016-Apr</ID></Identification><InitialReleaseDate>2016-04-12T07:00:00Z</InitialReleaseDate><CurrentReleaseDate>2026-12-06T01:07:49</CurrentReleaseDate></DocumentTracking></cvrfdoc>'
$dateMeta=[pscustomobject]@{ID='2016-Apr';InitialReleaseDate='2016-04-12T07:00:00Z';CurrentReleaseDate='2026-12-06T01:07:49Z'}
Check ((Get-MsrcCvrfMetadataAssessment $dateDoc $dateMeta).Result -ceq 'PASS') 'legacy mixed XML UTC notation'
$dateMeta.InitialReleaseDate='2016-04-12T07:00:01Z'
Reject {Get-MsrcCvrfMetadataAssessment $dateDoc $dateMeta} 'different UTC instant'
$dateMeta.InitialReleaseDate='2016-04-12T07:00:00+00:00'
Reject {Get-MsrcCvrfMetadataAssessment $dateDoc $dateMeta} 'metadata must retain UTC Z'
$dateMeta.InitialReleaseDate='2016-02-31T07:00:00Z'
Reject {Get-MsrcCvrfMetadataAssessment $dateDoc $dateMeta} 'invalid calendar date'
Write-Output ('CORRECTIVE_25_LOCAL_TESTS_FINAL_PASS='+$script:passed)

Check (Test-Sa01ApiSetHostLeaf 'winspool.drv') 'loader driver basename accepted for subsequent identity checks'
Check (Test-Sa01ApiSetHostLeaf 'kernelbase.dll') 'loader DLL basename accepted'
foreach($invalid in @('..\winspool.drv','C:\Windows\System32\winspool.drv','evil..drv','x.exe','winspool.drv/other')){Check (-not (Test-Sa01ApiSetHostLeaf $invalid)) 'unsafe or unsupported host name rejected'}
Write-Output ('CORRECTIVE_25_LOCAL_TESTS_TOTAL_PASS='+$script:passed)
