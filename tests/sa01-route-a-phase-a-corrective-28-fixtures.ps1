$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../.github/scripts/sa01-sign-tool-route-a-run.ps1')
$passed=0
function Check([bool]$Condition,[string]$Name){if(-not $Condition){throw ('FAIL '+$Name)};$script:passed++}
function New-Remediation([string]$Description,[string]$Url){$x=[xml]'<Remediation Type="Vendor Fix"><Description/><URL/></Remediation>';$x.Remediation.Description=$Description;$x.Remediation.URL=$Url;$x.DocumentElement}
foreach($url in @('https://catalog.update.microsoft.com/Search.aspx?q=KB5131090','https://www.catalog.update.microsoft.com/Search.aspx?q=KB5131090','https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5131090','https://support.microsoft.com/help/5131090')){
 $ids=@(Get-Sa01CvrfRemediationKbIds (New-Remediation '5131090' $url))
 Check ($ids.Count -eq 1 -and $ids[0] -ceq 'KB5131090') ('official exact URL '+$url)
}
foreach($url in @('https://catalog.update.microsoft.com/Search.aspx?q=KB5126655','https://evil.example/Search.aspx?q=KB5131090','https://catalog.update.microsoft.com/Search.aspx?q=KB5131090&x=1','http://catalog.update.microsoft.com/Search.aspx?q=KB5131090','https://catalog.update.microsoft.com/other/Search.aspx?q=KB5131090','https://support.microsoft.com/help/5126655')){
 $ids=@(Get-Sa01CvrfRemediationKbIds (New-Remediation '5131090' $url))
 Check ($ids.Count -eq 0) ('unbound URL rejected '+$url)
}
$failed=$false
try{Get-Sa01WindowsKbSnapshot -Uri 'https://support.microsoft.com/help/5131090' -Name test -Destination (Join-Path $env:TEMP 'unused-r28-test') -ExpectedKb 'KB5131090' -EvidenceDirectory (Join-Path $env:TEMP ('absent-'+[guid]::NewGuid().ToString('N'))) -Kind Support|Out-Null}catch{$failed=$true}
Check $failed 'missing pinned baseline fails closed'
$failed=$false
try{Get-Sa01WindowsKbSnapshot -Uri 'https://evil.example/help/5131090' -Name test -Destination (Join-Path $env:TEMP 'unused-r28-test') -ExpectedKb 'KB5131090' -EvidenceDirectory $env:TEMP -Kind Support|Out-Null}catch{$failed=$true}
Check $failed 'historical source URI mismatch rejected'
& {
 $root=Join-Path $env:TEMP ('sa01-r28-decision-test-'+[guid]::NewGuid().ToString('N'))
 $input=Join-Path $root 'input';$output=Join-Path $root 'output'
 New-Item -ItemType Directory -Path (Join-Path $input 'evidence') -Force|Out-Null
 $utf=[Text.UTF8Encoding]::new($false)
 $phase=@{phase_a_result='BLOCKED';phase_a_ready=$false;blockers=@('fixture')}
 $msrc=@{windows_kb_source_evidence=@(@{kb='KB1111111';failure='fixture failure';failure_stage='SUPPORT_FETCH';result=@{result='BLOCKED'}},@{kb='KB2222222';failure=$null;result=@{kb='KB2222222';result='PASS'}});windows_advisory_assessment=@{assessment=@(@{status='UNKNOWN';document_id='2026-Dec';advisory_id='CVE-2026-12345';rationale='fixture';required_fix_ids=@('KB1111111');source_sha256=('a'*64)})}}
 foreach($pair in @(@('phase-a-corrective-28-result.json',$phase),@('phase-a-static-admission.json',@{msrc=$msrc}),@('phase-a-readiness-gates.json',@{}),@('static-module-closure.json',@{}))){
   [IO.File]::WriteAllText((Join-Path (Join-Path $input 'evidence') $pair[0]),(ConvertTo-Json -InputObject $pair[1] -Depth 20),$utf)
 }
 $savedOutput=$env:GITHUB_OUTPUT
 try{
   $env:GITHUB_OUTPUT=$null
   & (Join-Path $PSScriptRoot '../.github/scripts/sa01-route-a-phase-a-corrective-28-decision.ps1') -EvidenceRoot $input -DecisionRoot $output|Out-Null
   $decision=Get-Content -Raw -LiteralPath (Join-Path $output 'decision-evidence.json')|ConvertFrom-Json
   Check (@($decision.advisory.windows_kb_source_failures).Count -eq 1 -and $decision.advisory.windows_kb_source_failures[0].failure_stage -ceq 'SUPPORT_FETCH') 'complete source failure retained'
   Check (@($decision.advisory.windows_kb_evidence_rows).Count -eq 1 -and $decision.advisory.windows_kb_evidence_rows[0].kb -ceq 'KB2222222') 'source evidence row retained'
   Check (@($decision.advisory.windows_unknown_rows).Count -eq 1 -and $decision.advisory.windows_unknown_rows[0].advisory_id -ceq 'CVE-2026-12345') 'unknown row retained without passing'
   Check (-not $decision.phase_a_ready -and (Test-Path -LiteralPath (Join-Path $output 'SHA256SUMS'))) 'blocked decision and manifest retained'
 }finally{
   $env:GITHUB_OUTPUT=$savedOutput
   $absolute=[IO.Path]::GetFullPath($root);$temp=[IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')+'\'
   if($absolute.StartsWith($temp,[StringComparison]::OrdinalIgnoreCase) -and (Split-Path -Leaf $absolute) -match '^sa01-r28-decision-test-[a-f0-9]{32}$'){Remove-Item -LiteralPath $absolute -Recurse -Force}
 }
}
"R28_FIXTURES=$passed/$passed PASS"
