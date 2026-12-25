$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../.github/scripts/sa01-sign-tool-route-a-run.ps1')
$script:passed=0
function Check([bool]$Condition,[string]$Name){if(-not $Condition){throw ('FAIL '+$Name)};$script:passed++;Write-Output ('PASS '+$Name)}
function Reject([scriptblock]$Action,[string]$Name){$failed=$false;try{& $Action|Out-Null}catch{$failed=$true};Check $failed $Name}
$root=Join-Path $env:TEMP ('sa01-r26-test-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root|Out-Null
$script:fixture='<cvrfdoc><DocumentTracking><Identification><ID>2026-Dec</ID></Identification><InitialReleaseDate>2026-12-01T00:00:00Z</InitialReleaseDate><CurrentReleaseDate>2026-12-02T00:00:00Z</CurrentReleaseDate></DocumentTracking><ProductTree><FullProductName ProductID="9">Unrelated Product</FullProductName></ProductTree></cvrfdoc>'
$script:update=[pscustomobject]@{ID='2026-Dec';InitialReleaseDate='2026-12-01T00:00:00Z';CurrentReleaseDate='2026-12-02T00:00:00Z';CvrfUrl='https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec'}
$script:fixtureText=$script:fixture
function Get-Sa01MsrcCvrfSnapshot {
  param([string]$Uri,[string]$Destination,[long]$MaximumBytes)
  [IO.File]::WriteAllText($Destination,$script:fixtureText,[Text.UTF8Encoding]::new($false))
  [pscustomobject]@{Uri=$Uri;StatusCode=200;ResponseDateUtc=[DateTimeOffset]::UtcNow.ToString('o');Bytes=(Get-Item -LiteralPath $Destination).Length;Sha256=(Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash.ToLowerInvariant();Path=$Destination}
}
function Get-Sa01MsrcMultiRevisionPlan { [pscustomobject]@{required_records=@($script:update);removed_requires_resolution=$false;dispositions=@()} }
function Get-RouteAMsrcMetadata { [pscustomobject]@{Records=@($script:update);Pages=@();MetadataHash='a'*64} }
function Test-Sa01MsrcMultiRevisionStability { [pscustomobject]@{Result='PASS';Rationale='fixture'} }
try{
  $result=Invoke-Sa01MsrcMultiRevisionAssessment -BaselineRecords @() -BeforeRecords @($script:update) -CurrentMonth '2026-Dec' -EvidenceDirectory $root -Build '20348.6019' -InstalledKb 'KB5143584' -OfficialSdkSeriesReference $false -PackageFiles @() -RuntimeModules @() -WindowsReleaseRows @() -WindowsReleaseHistorySha256 ('a'*64) -DependencyClosure @{Complete=$false;Unknown=@('fixture')}
  Check ($result.documents.Count -eq 1 -and $result.documents.Documents[0].xml_schema_result -ceq 'PASS') 'real producer schema'
  Check ($result.document_assessments[0].revision_binding -ceq 'PASS' -and $result.coverage.windows.result -ceq 'PASS' -and $result.coverage.sdk.result -ceq 'PASS') 'producer to evaluator binding'
  Check ($result.coverage.runtime.result -ceq 'UNKNOWN' -and $result.result -ceq 'BLOCKED') 'empty runtime cannot clear gate'
  $item=$result.documents.Documents[0]
  $bad=[pscustomobject]@{xml_schema_result='NOT_VERIFIED';revision_binding='PASS'}
  Reject {Read-Sa01BoundMsrcDocument $bad} 'unverified schema rejected'
  $copy=Join-Path $root 'tampered.xml';[IO.File]::WriteAllText($copy,'<cvrfdoc/>')
  Reject {Read-Sa01VerifiedMsrcXml -Path $copy -Sha256 $item.source_sha256 -Bytes $item.source_bytes} 'hash and byte binding rejected'
  $dtd=Join-Path $root 'dtd.xml';[IO.File]::WriteAllText($dtd,'<!DOCTYPE cvrfdoc [<!ENTITY x "a">]><cvrfdoc>&x;</cvrfdoc>')
  $df=Get-Item -LiteralPath $dtd;$dh=(Get-FileHash -LiteralPath $dtd -Algorithm SHA256).Hash.ToLowerInvariant()
  Reject {Read-Sa01VerifiedMsrcXml -Path $dtd -Sha256 $dh -Bytes $df.Length} 'DTD rejected'
  $script:fixtureText=$script:fixture.Replace('2026-12-02T00:00:00Z','2026-12-03T00:00:00Z')
  New-Item -ItemType Directory -Path (Join-Path $root 'bad')|Out-Null
  $badSet=Get-RouteAMsrcCvrfSet -RequiredRecords @($script:update) -EvidenceDirectory (Join-Path $root 'bad') -NowUtc ([DateTimeOffset]::UtcNow)
  Check ($badSet.Result -ceq 'BLOCKED' -and $badSet.FailureCount -eq 1) 'revision mismatch blocked'
  $delays=@(Get-Sa01OperationDelayEvidence -Edges @(@{from='ROOT';to='signtool.exe';kind='ROOT'},@{from='signtool.exe';to='a.dll';kind='DELAY_IMPORT'}) -Unresolved @(@{importer='a.dll';module='missing.dll';contract=$null;symbols=@('F');symbols_complete=$true}))
  Check ($delays.Count -eq 1 -and $delays[0].importer_path_state -ceq 'STATIC_DELAY_PATH_TO_IMPORTER' -and $delays[0].result -ceq 'BLOCKED') 'delay reachability stays blocked'
  $api=@{name='api-ms-test-l1-1-0';resolution='WINDOWS_API_SET_CONTRACT';host='winspool.drv';host_path='C:\outside\winspool.drv';result='HOST_RESOLVED_FROM_LOADER_BINDING'}
  $bindings=@(Get-Sa01DriverHostBindings -Modules @($api) -Edges @())
  Check ($bindings.Count -eq 1 -and $bindings[0].result -ceq 'BLOCKED') 'driver outside System32 rejected'
  $runtime=Get-Sa01RuntimeModuleAssessment -Modules @(@{name='missing.dll';resolution='WINDOWS_SYSTEM32';path='C:\missing.dll';sha256='a'*64;architecture='AMD64';authenticode_status='Valid';profile_match=$true;code_signing_eku=$true}) -WindowsCoverage @{result='PASS'} -SdkCoverage @{result='PASS'} -WindowsBuild '20348.6019' -InstalledKb 'KB5143584'
  Check ($runtime.result -ceq 'UNKNOWN' -and $runtime.unknown_module_count -eq 1) 'missing physical module blocked'
  # Synthetic PE data only. No executable is invoked.
  $pe=[byte[]]::new(1536)
  function Put16([int]$Offset,[uint16]$Value){[BitConverter]::GetBytes($Value).CopyTo($pe,$Offset)}
  function Put32([int]$Offset,[uint32]$Value){[BitConverter]::GetBytes($Value).CopyTo($pe,$Offset)}
  Put16 0 0x5a4d;Put32 0x3c 0x80;Put32 0x80 0x4550;Put16 0x84 0x8664;Put16 0x86 1;Put16 0x94 0xf0
  Put16 0x98 0x20b;Put32 0xd4 0x200;Put32 0x108 0x1000;Put32 0x10c 0x80
  Put32 0x190 0x400;Put32 0x194 0x1000;Put32 0x198 0x400;Put32 0x19c 0x200
  Put32 0x210 1;Put32 0x214 1;Put32 0x218 1;Put32 0x21c 0x1040;Put32 0x220 0x1044;Put32 0x224 0x1048
  Put32 0x240 0x1100;Put32 0x244 0x1050;Put16 0x248 0
  [Text.Encoding]::ASCII.GetBytes('Example').CopyTo($pe,0x250)
  $oldWindir=$env:WINDIR
  try{
    $env:WINDIR=Join-Path $root 'windows';$sys=Join-Path $env:WINDIR 'System32';New-Item -ItemType Directory -Path $sys|Out-Null
    $driver=Join-Path $sys 'winspool.drv';[IO.File]::WriteAllBytes($driver,$pe)
    $sha=(Get-FileHash -LiteralPath $driver -Algorithm SHA256).Hash.ToLowerInvariant()
    $exports=Get-Sa01PeExportIdentities -Path $driver -ExpectedSha256 $sha
    Check ($exports.Contains('Example') -and $exports.Contains('#1')) 'synthetic PE named and ordinal exports'
    Reject {Get-Sa01PeExportIdentities -Path $driver -ExpectedSha256 ('b'*64)} 'PE identity mismatch'
    $module=@{name='winspool.drv';resolution='WINDOWS_SYSTEM32';path=$driver;sha256=$sha;architecture='AMD64';authenticode_status='Valid';profile_match=$true;code_signing_eku=$true;product_version='10.0.20348.1'}
    $contract=@{name='api-ms-test-l1-1-0';resolution='WINDOWS_API_SET_CONTRACT';host='winspool.drv';host_path=$driver;result='HOST_RESOLVED_FROM_LOADER_BINDING'}
    $edges=@(@{from='a.dll';to='api-ms-test-l1-1-0';kind='NORMAL_IMPORT';source_symbols=@('Example');symbols_complete=$true},@{from='api-ms-test-l1-1-0';to='winspool.drv';kind='API_SET_HOST';resolver_status='HOST_RESOLVED_FROM_LOADER_BINDING'},@{from='api-ms-test-l1-1-0';to='winspool.drv';kind='API_SET_HOST'})
    $bound=@(Get-Sa01DriverHostBindings -Modules @($module,$contract) -Edges $edges)
    Check ($bound.Count -eq 1 -and $bound[0].result -ceq 'PASS' -and $bound[0].sha256 -ceq $sha) 'synthetic driver host and export bound'
    $conflict=@($edges)+@(@{from='api-ms-test-l1-1-0';to='other.dll';kind='API_SET_HOST'});$ambiguous=@(Get-Sa01DriverHostBindings -Modules @($module,$contract) -Edges $conflict)
    Check ($ambiguous[0].result -ceq 'BLOCKED') 'conflicting driver host edge blocked'
    $edges[0].source_symbols=@('Missing')
    $bound=@(Get-Sa01DriverHostBindings -Modules @($module,$contract) -Edges $edges)
    Check ($bound[0].result -ceq 'BLOCKED') 'missing driver export blocked'
    function Get-Sa01WindowsProtectedFileEvidence([string]$Path){return $true}
    $proof=@{result='PASS';evidence_sha256=('a'*64)}
    $mapped=Get-Sa01RuntimeModuleAssessment -Modules @($module,$contract) -WindowsCoverage $proof -SdkCoverage $proof -WindowsBuild '20348.6019' -InstalledKb 'KB5143584'
    Check ($mapped.result -ceq 'PASS' -and $mapped.mapped_module_count -eq 2) 'synthetic runtime scope and API host binding'
    $mapped=Get-Sa01RuntimeModuleAssessment -Modules @($module,$contract) -WindowsCoverage @{result='PASS'} -SdkCoverage $proof -WindowsBuild '20348.6019' -InstalledKb 'KB5143584'
    Check ($mapped.result -ceq 'UNKNOWN') 'runtime without advisory source binding blocked'
  }finally{$env:WINDIR=$oldWindir}
  $idsDir=Join-Path $root 'legacy-ids';New-Item -ItemType Directory -Path $idsDir|Out-Null
  $legacy=@(foreach($id in @('2017-May-B','Dec-2026')){[pscustomobject]@{ID=$id;InitialReleaseDate=$script:update.InitialReleaseDate;CurrentReleaseDate=$script:update.CurrentReleaseDate;CvrfUrl=('https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/'+$id)}})
  function Get-Sa01MsrcCvrfSnapshot {param([string]$Uri,[string]$Destination,[long]$MaximumBytes);$id=[IO.Path]::GetFileNameWithoutExtension($Destination).Substring(10);$text=$script:fixture.Replace('2026-Dec',$id);[IO.File]::WriteAllText($Destination,$text,[Text.UTF8Encoding]::new($false));[pscustomobject]@{Uri=$Uri;StatusCode=200;ResponseDateUtc=[DateTimeOffset]::UtcNow.ToString('o');Bytes=(Get-Item -LiteralPath $Destination).Length;Sha256=(Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash.ToLowerInvariant();Path=$Destination}}
  $legacySet=Get-RouteAMsrcCvrfSet -RequiredRecords $legacy -EvidenceDirectory $idsDir -NowUtc ([DateTimeOffset]::UtcNow)
  Check ($legacySet.Result -ceq 'PASS' -and $legacySet.Count -eq 2) 'supported legacy MSRC IDs preserve identity'
  New-Item -ItemType Directory -Path (Join-Path $root 'duplicate')|Out-Null
  $duplicateSet=Get-RouteAMsrcCvrfSet -RequiredRecords @($legacy[0],$legacy[0]) -EvidenceDirectory (Join-Path $root 'duplicate') -NowUtc ([DateTimeOffset]::UtcNow)
  Check ($duplicateSet.Result -ceq 'BLOCKED' -and $duplicateSet.Count -eq 1 -and $duplicateSet.FailureCount -eq 1) 'duplicate legacy IDs blocked'
  $caseDuplicate=[pscustomobject]@{ID='2017-may-b';InitialReleaseDate=$script:update.InitialReleaseDate;CurrentReleaseDate=$script:update.CurrentReleaseDate;CvrfUrl='https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2017-may-b'}
  New-Item -ItemType Directory -Path (Join-Path $root 'case-duplicate')|Out-Null
  $caseSet=Get-RouteAMsrcCvrfSet -RequiredRecords @($legacy[0],$caseDuplicate) -EvidenceDirectory (Join-Path $root 'case-duplicate') -NowUtc ([DateTimeOffset]::UtcNow)
  Check ($caseSet.Result -ceq 'BLOCKED' -and $caseSet.FailureCount -eq 1) 'case-variant duplicate MSRC ID blocked'
  & {
    $fixtureDoc=[xml]'<cvrfdoc><ProductTree><FullProductName ProductID="1">Windows Server 2022</FullProductName></ProductTree><Vulnerability><CVE>CVE-2026-12345</CVE><ProductStatuses><Status Type="Known Affected"><ProductID>1</ProductID></Status></ProductStatuses><Remediations><Remediation Type="Vendor Fix"><Description>KB5133464</Description><ProductID>1</ProductID></Remediation></Remediations></Vulnerability></cvrfdoc>'
    function Get-Sa01WindowsKbSnapshot {param($Uri,$Name,$Destination,$ExpectedKb,$EvidenceDirectory,$Kind);[pscustomobject]@{Text='fixture';Sha256=('a'*64);FinalHost=([uri]$Uri).Host;SourceMode='SYNTHETIC_FIXTURE'}}
    function Get-WindowsSupportKbEvidence {param($Html,$CatalogHtml,$ExpectedKb,$ReleaseRow,$SupportSha256,$CatalogSha256,$ReleaseHistorySha256,[switch]$RequireCatalogUpdateId);[pscustomobject]@{result='PASS';cumulative='YES';kb=$ExpectedKb;product='Windows Server 2022';architecture='x64';servicing_branch='LTSC';build=$ReleaseRow.build;source_sha256=('a'*64);support_sha256=('a'*64);catalog_sha256=('a'*64);release_history_sha256=('a'*64);source_url='https://support.microsoft.com/help/fixture';includes_kbs=@($ReleaseRow.includes_kbs)}}
    $releaseRows=@(@{kb='KB5143584';build='20348.6019';source_url='https://support.microsoft.com/help/fixture';includes_kbs=@('KB5133464')},@{kb='KB5133464';build='20348.6016';source_url='https://support.microsoft.com/help/fixture';includes_kbs=@()})
    $assessment=Get-Sa01WindowsAdvisoryEvidence -Document $fixtureDoc -SourceSha256 ('a'*64) -SourceAgeMinutes 1 -Build '20348.6019' -InstalledKb 'KB5143584' -EvidenceDirectory $root -WindowsReleaseRows $releaseRows -ReleaseHistorySha256 ('a'*64)
    Check ($assessment.result -ceq 'PASS' -and $assessment.fixed -eq 1 -and @($assessment.evidence_rows|Where-Object{$_.kb -ceq 'KB5143584'}).Count -eq 1) 'installed KB included in remediation evidence'
    $naDoc=[xml]'<cvrfdoc><Vulnerability><CVE>CVE-2026-12345</CVE><ProductStatuses><Status Type="Known Not Affected"><ProductID>1</ProductID></Status></ProductStatuses></Vulnerability></cvrfdoc>'
    $na=@(Get-CvrfAdvisoryAssessment -Document $naDoc -ComponentId 'Windows Server 2022' -ComponentVersion '20348.6019' -ProductIds @('1') -SourceSha256 ('a'*64) -SourceAgeMinutes 1 -ComponentKind 'WindowsServer2022' -InstalledWindowsBuild '20348.6019' -InstalledWindowsKb 'KB5143584')
    Check ($na.Count -eq 1 -and $na[0].status -ceq 'NOT_APPLICABLE_WITH_EVIDENCE' -and @($na[0].remediation_groups).Count -eq 0) 'explicit nonaffected result handles optional properties'
  }
  $emptyRoot=Join-Path $root 'empty-evidence';$decisionRoot=Join-Path $root 'decision-blocked'
  New-Item -ItemType Directory -Path $emptyRoot|Out-Null
  $savedOutput=$env:GITHUB_OUTPUT
  try{
    $env:GITHUB_OUTPUT=$null
    & (Join-Path $PSScriptRoot '../.github/scripts/sa01-route-a-phase-a-corrective-26-decision.ps1') -EvidenceRoot $emptyRoot -DecisionRoot $decisionRoot|Out-Null
    $decision=Get-Content -LiteralPath (Join-Path $decisionRoot 'decision-evidence.json') -Raw|ConvertFrom-Json
    $manifest=@(Get-Content -LiteralPath (Join-Path $decisionRoot 'SHA256SUMS'))
    Check (-not $decision.phase_a_ready -and $manifest.Count -eq 2 -and (Test-Path -LiteralPath (Join-Path $decisionRoot 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_26.txt'))) 'blocked decision and manifest preserved'
    foreach($line in $manifest){if($line -notmatch '^([a-f0-9]{64})  (.+)$'){throw 'decision manifest format'};$expected=$Matches[1];$name=$Matches[2];Check ((Get-FileHash -LiteralPath (Join-Path $decisionRoot $name) -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $expected) 'blocked decision file hash'}
    $evidence=Join-Path $root 'synthetic-evidence';New-Item -ItemType Directory -Path (Join-Path $evidence 'evidence') -Force|Out-Null
    $gates=@{};foreach($name in @('artifact_recovery','package_identity','sign_tool_identity','app_local_identity','pe_architecture','manifest_binding','system_dependency_closure','authenticode_v0','windows_os_identity','windows_advisory_coverage','sign_tool_advisory_coverage','runtime_advisory_coverage')){$gates[$name]=@{status='PASS';evidence_sha256=('a'*64);complete=$true;unknown_count=0;affected_count=0}}
    foreach($entry in @(@('phase-a-corrective-26-result.json',@{phase_a_ready=$true;phase_a_result='PASS';blockers=@()}),@('phase-a-static-admission.json',@{msrc=@{}}),@('phase-a-readiness-gates.json',$gates),@('static-module-closure.json',@{}))){
      [IO.File]::WriteAllText((Join-Path (Join-Path $evidence 'evidence') $entry[0]),(ConvertTo-Json -InputObject $entry[1] -Depth 20))
    }
    $positive=Join-Path $root 'decision-positive'
    & (Join-Path $PSScriptRoot '../.github/scripts/sa01-route-a-phase-a-corrective-26-decision.ps1') -EvidenceRoot $evidence -DecisionRoot $positive|Out-Null
    $d=Get-Content -LiteralPath (Join-Path $positive 'decision-evidence.json') -Raw|ConvertFrom-Json
    Check ($d.phase_a_ready -and @($d.readiness_gates.PSObject.Properties).Count -eq 12) 'synthetic complete readiness decision'
    $gates.runtime_advisory_coverage.status='NOT_VERIFIED'
    [IO.File]::WriteAllText((Join-Path (Join-Path $evidence 'evidence') 'phase-a-readiness-gates.json'),(ConvertTo-Json -InputObject $gates -Depth 20))
    $negative=Join-Path $root 'decision-negative'
    & (Join-Path $PSScriptRoot '../.github/scripts/sa01-route-a-phase-a-corrective-26-decision.ps1') -EvidenceRoot $evidence -DecisionRoot $negative|Out-Null
    $d=Get-Content -LiteralPath (Join-Path $negative 'decision-evidence.json') -Raw|ConvertFrom-Json
    Check (-not $d.phase_a_ready -and (Test-Path -LiteralPath (Join-Path $negative 'SHA256SUMS'))) 'unknown readiness preserved with decision evidence'
  }finally{$env:GITHUB_OUTPUT=$savedOutput}
  Write-Output ('CORRECTIVE_26_TESTS_PASS='+$script:passed)
}finally{
  foreach($file in @(Get-ChildItem -LiteralPath $root -File -Recurse -Force)){Remove-Item -LiteralPath $file.FullName -Force}
  foreach($dir in @(Get-ChildItem -LiteralPath $root -Directory -Recurse -Force|Sort-Object {$_.FullName.Length} -Descending)){[IO.Directory]::Delete($dir.FullName)}
  [IO.Directory]::Delete($root)
}
