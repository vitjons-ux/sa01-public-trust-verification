$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../.github/scripts/sa01-sign-tool-route-a-run.ps1')
$script:passed=0
function Check([bool]$Condition,[string]$Name){if(-not $Condition){throw ('FAIL '+$Name)};$script:passed++;Write-Output ('PASS '+$Name)}
function Reject([scriptblock]$Action,[string]$Name){$failed=$false;try{& $Action|Out-Null}catch{$failed=$true};Check $failed $Name}
$policy=Get-Sa01WindowsCumulativePolicy -Snapshot @{Uri='https://learn.microsoft.com/en-us/windows/deployment/update/servicing-stack-updates';FinalHost='learn.microsoft.com';StatusCode=200;Sha256=('a'*64);Text='Windows Server. Each cumulative update includes the changes and fixes from all previous updates.'}
Check ($policy.result -ceq 'PASS') 'official cumulative policy statement bound'
Reject {Get-Sa01WindowsCumulativePolicy -Snapshot @{Uri='https://example.org/';FinalHost='example.org';StatusCode=200;Sha256=('a'*64);Text='Windows Server'}} 'untrusted policy source rejected'
function New-Row([string]$Kb,[string]$Build){
 [pscustomobject]@{result='PASS';kb=$Kb;build=$Build;product='Windows Server 2022';architecture='x64';servicing_branch='LTSC';cumulative='YES';source_sha256=('b'*64);support_sha256=('c'*64);catalog_sha256=('d'*64);release_history_sha256=('e'*64);source_url=('https://support.microsoft.com/kb/'+$Kb.Substring(2));includes_kbs=@();cumulative_policy=$policy}
}
$current=New-Row 'KB5143584' '20348.6019'
$target=New-Row 'KB5133464' '20348.6016'
$fix=Get-WindowsCumulativeFixDisposition -RequiredFixIds @('KB5133464') -EvidenceRows @($current,$target) -InstalledBuild '20348.6019' -InstalledKb 'KB5143584'
Check ($fix.Status -ceq 'FIXED' -and $fix.Evidence[0].path_edges[0].relation -ceq 'SAME_BRANCH_CUMULATIVE_POLICY_AND_BUILD') 'same-branch cumulative policy path'
$target.cumulative_policy=$null
$fix=Get-WindowsCumulativeFixDisposition -RequiredFixIds @('KB5133464') -EvidenceRows @($current,$target) -InstalledBuild '20348.6019' -InstalledKb 'KB5143584'
Check ($fix.Status -ceq 'UNKNOWN') 'missing cumulative policy cannot prove supersedence'
$target.cumulative_policy=$policy;$target.servicing_branch='Hotpatch'
$fix=Get-WindowsCumulativeFixDisposition -RequiredFixIds @('KB5133464') -EvidenceRows @($current,$target) -InstalledBuild '20348.6019' -InstalledKb 'KB5143584'
Check ($fix.Status -ceq 'UNKNOWN') 'different servicing branch blocked'
$target.servicing_branch='LTSC';$target.build='20348.6020'
$fix=Get-WindowsCumulativeFixDisposition -RequiredFixIds @('KB5133464') -EvidenceRows @($current,$target) -InstalledBuild '20348.6019' -InstalledKb 'KB5143584'
Check ($fix.Status -ceq 'UNKNOWN') 'newer target cannot be fixed by older build'
$target.build='20348.6016';$target.cumulative='UNKNOWN'
$fix=Get-WindowsCumulativeFixDisposition -RequiredFixIds @('KB5133464') -EvidenceRows @($current,$target) -InstalledBuild '20348.6019' -InstalledKb 'KB5143584'
Check ($fix.Status -ceq 'UNKNOWN') 'standalone or unclassified remediation not cumulative'
$target.cumulative='YES';$target.product='Windows Server 2019'
$fix=Get-WindowsCumulativeFixDisposition -RequiredFixIds @('KB5133464') -EvidenceRows @($current,$target) -InstalledBuild '20348.6019' -InstalledKb 'KB5143584'
Check ($fix.Status -ceq 'UNKNOWN') 'different product blocked'
$target.product='Windows Server 2022'
$release=[pscustomobject]@{kb='KB5133464';build='20348.6016';source_url='https://support.microsoft.com/kb/5133464';cumulative_policy=$policy}
$support='KB5133464 (OS Build 20348.6016) Applies To Windows Server 2022. This cumulative update is for Windows Server 2022.'
$targetRow='<tr><td>2026-12 Cumulative Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5133464)</td><td>Microsoft Server operating system-21H2</td><td>Security Updates</td></tr>'
$otherRow='<tr><td>2026-12 Cumulative Update for Microsoft server operating system version 22H2 for x64-based Systems (KB5133464)</td><td>Microsoft Server operating system-22H2</td><td>Security Updates</td></tr>'
function Parse-Catalog([string]$Html){Get-WindowsSupportKbEvidence -Html $support -CatalogHtml ('<table>'+$Html+'</table>') -ExpectedKb 'KB5133464' -ReleaseRow $release -SupportSha256 ('a'*64) -CatalogSha256 ('b'*64) -ReleaseHistorySha256 ('c'*64)}
$parsed=Parse-Catalog ($otherRow+$targetRow)
Check ($parsed.result -ceq 'PASS' -and $parsed.catalog_product -ceq 'Microsoft Server operating system-21H2') 'distinct other release does not make target ambiguous'
Reject {Parse-Catalog ($targetRow+$targetRow)} 'duplicate target rows rejected'
Reject {Parse-Catalog ($otherRow.Replace('version 22H2','version 21H2')+$targetRow)} 'conflicting target and product rejected'
Reject {Parse-Catalog ($targetRow.Replace('x64-based','arm64-based'))} 'wrong target architecture rejected'
Reject {Parse-Catalog ($targetRow.Replace('KB5133464','KB5133465'))} 'wrong target KB rejected'
function New-SdkDoc([string]$Build,[string]$Status='Known Affected'){
 [xml]('<cvrfdoc><Vulnerability><CVE>CVE-2025-47962</CVE><ProductStatuses><Status Type="'+$Status+'"><ProductID>16764</ProductID></Status></ProductStatuses><Remediations><Remediation Type="Vendor Fix"><SubType>Security Update</SubType><FixedBuild>'+$Build+'</FixedBuild><ProductID>16764</ProductID></Remediation></Remediations></Vulnerability></cvrfdoc>')
}
$row=[pscustomobject]@{advisory_id='CVE-2025-47962';status='UNKNOWN';fixed_version=$null;rationale='unmapped'}
$resolved=@(Resolve-Sa01SdkFixedBuildAssessment -Document (New-SdkDoc '10.0.26100.4188') -Assessment @($row) -ProductId '16764' -ExpectedVersion '10.0.26100.9457' -SourceSha256 ('a'*64))
Check ($resolved[0].status -ceq 'FIXED' -and $resolved[0].fixed_version -ceq '10.0.26100.4188') 'exact SDK fixed build bound'
foreach($build in @('10.0.26200.4188','10.0.26100.9999','not-a-version')){
 $r=@(Resolve-Sa01SdkFixedBuildAssessment -Document (New-SdkDoc $build) -Assessment @($row) -ProductId '16764' -ExpectedVersion '10.0.26100.9457' -SourceSha256 ('a'*64))
 Check ($r[0].status -ceq 'UNKNOWN') ('SDK unproven build rejected '+$build)
}
$r=@(Resolve-Sa01SdkFixedBuildAssessment -Document (New-SdkDoc '10.0.26100.4188' 'Known Not Affected') -Assessment @($row) -ProductId '16764' -ExpectedVersion '10.0.26100.9457' -SourceSha256 ('a'*64))
Check ($r[0].status -ceq 'UNKNOWN') 'SDK status mismatch rejected'
$supportSnapshot=[pscustomobject]@{Uri='https://support.microsoft.com/help/5042881';FinalHost='support.microsoft.com';StatusCode=200;Sha256=('a'*64);Text='<h1>September 10, 2024 - KB5042881 (OS Build 20348.2700)</h1>'}
$identity=Get-Sa01WindowsSupportKbIdentity -Snapshot $supportSnapshot -ExpectedKb 'KB5042881'
Check ($identity.build -ceq '20348.2700' -and $identity.kb_identity_basis -ceq 'SUPPORT_TITLE_AND_CATALOG') 'out of band support title binds build'
$supportSnapshot.Text='<h1>September 10, 2024 - Hotpatch KB5042881 (OS Build 20348.2700)</h1>'
Reject {Get-Sa01WindowsSupportKbIdentity -Snapshot $supportSnapshot -ExpectedKb 'KB5042881'} 'hotpatch cannot establish LTSC identity'
$supportSnapshot.Text='<h1>September 10, 2024 - KB5042882 (OS Build 20348.2700)</h1>'
Reject {Get-Sa01WindowsSupportKbIdentity -Snapshot $supportSnapshot -ExpectedKb 'KB5042881'} 'wrong support KB rejected'
$supportSnapshot.Text='<h1>KB5042881 (OS Build 20348.2700)</h1><h1>KB5042881 (OS Build 20348.2701)</h1>'
Reject {Get-Sa01WindowsSupportKbIdentity -Snapshot $supportSnapshot -ExpectedKb 'KB5042881'} 'ambiguous support title rejected'
$supportSnapshot.Text='<h1>KB5042881 (OS Build 20348.2700)</h1>'
$supportSnapshot.FinalHost='example.org'
Reject {Get-Sa01WindowsSupportKbIdentity -Snapshot $supportSnapshot -ExpectedKb 'KB5042881'} 'redirect to untrusted host rejected'
$advDoc=[xml]'<cvrfdoc><Vulnerability><CVE>ADV190023</CVE><ProductStatuses><Status Type="Known Not Affected"><ProductID>1</ProductID></Status></ProductStatuses></Vulnerability></cvrfdoc>'
$adv=@(Get-CvrfAdvisoryAssessment -Document $advDoc -ComponentId 'Windows Server 2022' -ComponentVersion '20348.6019' -ProductIds @('1') -SourceSha256 ('a'*64) -SourceAgeMinutes 1 -ComponentKind WindowsServer2022)
Check ($adv[0].advisory_id -ceq 'ADV190023' -and $adv[0].status -ceq 'NOT_APPLICABLE_WITH_EVIDENCE') 'exact Microsoft ADV identifier retains explicit product status'
Check (Test-AdvisoryCoverageComplete -Assessment $adv -ExpectedComponents @('Windows Server 2022')) 'Microsoft ADV accepted only within Windows MSRC coverage'
$otherAdv=$adv[0].PSObject.Copy();$otherAdv.component_id='Unrelated';Check (-not (Test-AdvisoryCoverageComplete -Assessment @($otherAdv) -ExpectedComponents @('Unrelated'))) 'ADV identity rejected outside Windows scope'
$badAdvDoc=[xml]'<cvrfdoc><Vulnerability><CVE>CVE-2023-38039 mariner - do not use this one</CVE><ProductStatuses><Status Type="Known Not Affected"><ProductID>1</ProductID></Status></ProductStatuses></Vulnerability></cvrfdoc>'
$adv=@(Get-CvrfAdvisoryAssessment -Document $badAdvDoc -ComponentId 'Windows Server 2022' -ComponentVersion '20348.6019' -ProductIds @('1') -SourceSha256 ('a'*64) -SourceAgeMinutes 1 -ComponentKind WindowsServer2022)
Check ($adv[0].status -ceq 'UNKNOWN') 'malformed CVE identity remains unknown'
$numeric=[xml]'<Remediation Type="Vendor Fix"><Description>5042322</Description><URL>https://support.microsoft.com/help/5042322</URL></Remediation>'
Check (@(Get-Sa01CvrfRemediationKbIds $numeric.DocumentElement)[0] -ceq 'KB5042322') 'numeric MSRC remediation binds exact Microsoft Support URL'
$numericCatalog=[xml]'<Remediation Type="Vendor Fix"><Description>5041160</Description><URL>https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5041160</URL></Remediation>'
Check (@(Get-Sa01CvrfRemediationKbIds $numericCatalog.DocumentElement)[0] -ceq 'KB5041160') 'numeric MSRC remediation binds exact Catalog query'
$numericCatalog=[xml]'<Remediation Type="Vendor Fix"><Description>5041160</Description><URL>https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5041161</URL></Remediation>'
Check (@(Get-Sa01CvrfRemediationKbIds $numericCatalog.DocumentElement).Count -eq 0) 'conflicting Catalog query rejected'
$numeric=[xml]'<Remediation Type="Vendor Fix"><Description>5042322</Description><URL>https://support.microsoft.com/help/5046399</URL></Remediation>'
Check (@(Get-Sa01CvrfRemediationKbIds $numeric.DocumentElement).Count -eq 0) 'conflicting numeric remediation rejected'
$numeric=[xml]'<Remediation Type="Vendor Fix"><Description>5042322</Description><URL>https://example.org/KB5042322</URL></Remediation>'
Check (@(Get-Sa01CvrfRemediationKbIds $numeric.DocumentElement).Count -eq 0) 'numeric remediation with untrusted source rejected'
$numericDoc=[xml]'<cvrfdoc><Vulnerability><CVE>CVE-2024-38163</CVE><ProductStatuses><Status Type="Known Affected"><ProductID>11923</ProductID></Status></ProductStatuses><Remediations><Remediation Type="Vendor Fix"><Description>5042322</Description><URL>https://support.microsoft.com/help/5042322</URL><ProductID>11923</ProductID></Remediation></Remediations></Vulnerability></cvrfdoc>'
$assessment=@(Get-CvrfAdvisoryAssessment -Document $numericDoc -ComponentId 'Windows Server 2022' -ComponentVersion '20348.6019' -ProductIds @('11923') -SourceSha256 ('a'*64) -SourceAgeMinutes 1 -ComponentKind WindowsServer2022 -WindowsFixEvidence @($current,(New-Row 'KB5042322' '20348.2600')) -InstalledWindowsBuild '20348.6019' -InstalledWindowsKb 'KB5143584')

Check ($assessment[0].status -ceq 'FIXED' -and $assessment[0].required_fix_ids[0] -ceq 'KB5042322') 'numeric remediation producer to assessment binding'
& {
 function Get-RouteAHttpText {param($Uri,$Name,$Destination,$MaximumBytes);if($Uri -like '*/9999999'){throw 'fixture unavailable'};[pscustomobject]@{Text='fixture';Sha256=('a'*64);FinalHost=([uri]$Uri).Host}}
 function Get-WindowsSupportKbEvidence {param($Html,$CatalogHtml,$ExpectedKb,$ReleaseRow,$SupportSha256,$CatalogSha256,$ReleaseHistorySha256,[switch]$RequireCatalogUpdateId);$current}
 $doc=[xml]'<cvrfdoc><ProductTree><FullProductName ProductID="11923">Windows Server 2022</FullProductName></ProductTree><Vulnerability><CVE>CVE-2024-38163</CVE><ProductStatuses><Status Type="Known Affected"><ProductID>11923</ProductID></Status></ProductStatuses><Remediations><Remediation Type="Vendor Fix"><Description>KB5143584</Description><ProductID>11923</ProductID></Remediation><Remediation Type="Vendor Fix"><Description>KB9999999</Description><ProductID>11923</ProductID></Remediation></Remediations></Vulnerability></cvrfdoc>'
 $r=Get-Sa01WindowsAdvisoryEvidence -Document $doc -SourceSha256 ('a'*64) -SourceAgeMinutes 1 -Build '20348.6019' -InstalledKb 'KB5143584' -EvidenceDirectory $env:TEMP -WindowsReleaseRows @($current) -ReleaseHistorySha256 ('a'*64)
 Check ($r.result -ceq 'PASS' -and @($r.kb_source_failures).Count -eq 1 -and $r.fixed -eq 1) 'verified complete remediation retains failed alternative as diagnostic'
 $onlyMissing=[xml]($doc.OuterXml.Replace('KB5143584','KB9999999'))
 $r=Get-Sa01WindowsAdvisoryEvidence -Document $onlyMissing -SourceSha256 ('a'*64) -SourceAgeMinutes 1 -Build '20348.6019' -InstalledKb 'KB5143584' -EvidenceDirectory $env:TEMP -WindowsReleaseRows @($current) -ReleaseHistorySha256 ('a'*64)
 Check ($r.result -ceq 'BLOCKED' -and $r.unknown -gt 0) 'no verified remediation remains blocked'
}
$api=@([pscustomobject]@{contract='ext-ms-test';resolver_status='API_SET_NOT_IMPLEMENTED';references=@([pscustomobject]@{importer='a.dll';module='ext-ms-test';symbol='Example';symbols_complete=$true;import_type='DELAY_IMPORT'})},[pscustomobject]@{contract='api-ms-unbound';resolver_status='API_SET_NOT_IMPLEMENTED';references=@()})
Add-Sa01ApiOperationEvidence -Contracts $api -Edges @(@{from='ROOT';to='signtool.exe';kind='ROOT'},@{from='signtool.exe';to='a.dll';kind='NORMAL_IMPORT'})
Check ($api[0].operation_result -ceq 'BLOCKED' -and $api[0].operation_evidence[0].importer_path_state -ceq 'STATIC_NON_DELAY_PATH_TO_IMPORTER' -and $api[0].operation_evidence[0].symbols[0] -ceq 'Example') 'API contract binds symbol and static importer path without claiming execution'
Check ($api[1].operation_result -ceq 'BLOCKED' -and @($api[1].operation_evidence).Count -eq 0) 'API contract without references remains blocked'
Write-Output ('CORRECTIVE_27_TESTS_PASS='+$script:passed)
