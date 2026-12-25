param([Parameter(Mandatory)][string]$EvidenceRoot,[Parameter(Mandatory)][string]$DecisionRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'sa01-sign-tool-route-a.ps1')
if(Test-Path -LiteralPath $DecisionRoot){throw 'decision destination already exists'}
New-Item -ItemType Directory -Path $DecisionRoot|Out-Null
$issues=[Collections.Generic.List[string]]::new()
function Read-DecisionJson([string]$Name){
  $p=Join-Path (Join-Path $EvidenceRoot 'evidence') $Name
  if(-not(Test-Path -LiteralPath $p -PathType Leaf)){$issues.Add('NOT_PRODUCED:'+ $Name);return $null}
  try{Get-Content -LiteralPath $p -Raw|ConvertFrom-Json -AsHashtable -Depth 100}catch{$issues.Add('INVALID_JSON:'+ $Name);return $null}
}
function Field($Object,[string]$Name,$Default='NOT_PRODUCED'){
  if($Object -is [Collections.IDictionary] -and $Object.Contains($Name)){return $Object[$Name]}
  return $Default
}
$phase=Read-DecisionJson 'phase-a-corrective-28-result.json'
$admission=Read-DecisionJson 'phase-a-static-admission.json'
$gates=Read-DecisionJson 'phase-a-readiness-gates.json'
$closure=Read-DecisionJson 'static-module-closure.json'
$names=@('artifact_recovery','package_identity','sign_tool_identity','app_local_identity','pe_architecture','manifest_binding','system_dependency_closure','authenticode_v0','windows_os_identity','windows_advisory_coverage','sign_tool_advisory_coverage','runtime_advisory_coverage')
$gateRows=[ordered]@{}
foreach($n in $names){$gateRows[$n]=Field $gates $n}
$ready=$false
if($gates -is [Collections.IDictionary] -and $issues.Count -eq 0){
  try{$r=Test-Sa01PhaseAReadiness -Gates $gates;$ready=($r.Ready -and (Field $phase 'phase_a_ready') -eq $true);foreach($b in $r.Blockers){$issues.Add('READINESS_GATE:'+ $b)}}catch{$issues.Add('READINESS_SCHEMA_INVALID')}
}
if(-not $ready -and $issues.Count -eq 0){$issues.Add('PHASE_A_NOT_READY')}
$blockers=@(Field $phase 'blockers' @())
$msrc=Field $admission 'msrc' @{}
$runtime=Field $msrc 'runtime_advisory_coverage' @{}
$documentFailures=@(Field $msrc 'cvrf_failures' @())
$assessmentBlockers=@(foreach($document in @(Field $msrc 'document_assessments' @())){
  foreach($component in @('windows','sdk')){
    foreach($reason in @(Field $document ($component+'_blockers') @())){
      [ordered]@{document_id=(Field $document 'document_id');component=$component;reason=[string]$reason}
    }
  }
})
$decision=[ordered]@{
  schema='sa01-phase-a-decision-v1';run_id=$env:GITHUB_RUN_ID;commit_sha=$env:GITHUB_SHA
  phase_a_ready=$ready;phase_a_result=(Field $phase 'phase_a_result');readiness_gates=$gateRows
  dependency=[ordered]@{api_total=(Field $phase 'api_set_contracts_total');api_resolved=(Field $phase 'api_set_contracts_resolved');api_unknown=(Field $phase 'api_set_contracts_unknown');required_unresolved=(Field $phase 'required_imports_unresolved');delay_unresolved=(Field $phase 'delay_imports_unresolved');unbound_edges=(Field $closure 'unbound_edge_count');untrusted_edges=(Field $closure 'untrusted_edge_count');result=(Field $phase 'dependency_closure_result');unresolved_api=@(Field $closure 'unresolved_api_set_contracts' @());unresolved_delay=@(Field $closure 'unresolved_delay_imports' @());unbound_records=@(Field $closure 'unbound_edges' @());untrusted_records=@(Field $closure 'untrusted_edges' @());driver_host_bindings=@(Field $closure 'driver_host_bindings' @());operation_delay_assessment=@(Field $closure 'operation_delay_assessment' @());runtime_verification_recommendation='For unresolved delay imports, a separately authorized operation-specific trace of the exact pinned SignTool verification command, file hashes, loaded modules, import resolution, event completeness and unexpected loads is required; static absence of required imports is insufficient. No trace was run in Phase A.'}
  advisory=[ordered]@{windows=(Field $phase 'windows_advisory_result');sdk=(Field $phase 'sdk_advisory_result');runtime=(Field $phase 'runtime_advisory_result');freshness=(Field $phase 'msrc_snapshot_freshness');revision_binding=(Field $phase 'msrc_revision_binding');windows_coverage=(Field $msrc 'windows_advisory_coverage');sdk_mapping=(Field $msrc 'sdk_product_mapping');runtime_coverage=$runtime;document_failures=$documentFailures;document_dispositions=@(Field $msrc 'document_dispositions' @());document_assessments=@(Field $msrc 'document_assessments' @());assessment_blockers=$assessmentBlockers;required_documents=(Field $msrc 'required_cvrf_count');bound_documents=(Field $msrc 'bound_cvrf_count');failed_documents=(Field $msrc 'failed_cvrf_count');metadata_stability=(Field $msrc 'metadata_stable_before_after');windows_kb_source_failures=@(foreach($entry in @(Field $msrc 'windows_kb_source_evidence' @())){if($null -ne (Field $entry 'failure' $null)){$entry}});windows_kb_evidence_rows=@(foreach($entry in @(Field $msrc 'windows_kb_source_evidence' @())){if($null -eq (Field $entry 'failure' $null)){Field $entry 'result' @{}}});windows_unknown_rows=@(foreach($row in @(Field (Field $msrc 'windows_advisory_assessment' @{}) 'assessment' @{})){if((Field $row 'status') -ceq 'UNKNOWN'){[ordered]@{document_id=(Field $row 'document_id');advisory_id=(Field $row 'advisory_id');rationale=(Field $row 'rationale');required_fix_ids=@(Field $row 'required_fix_ids' @());source_sha256=(Field $row 'source_sha256')}}})}
  blockers=@($blockers)+@($issues.ToArray());phase_b='NOT_RUN';phase_c='NOT_RUN';r7_b04='PASS_WITH_LIMITATIONS';production_authorization='NOT_GRANTED'
}
$utf=[Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $DecisionRoot 'decision-evidence.json'),(ConvertTo-Json -InputObject $decision -Depth 40),$utf)
$reportName='JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_28.txt'
$source=Join-Path $EvidenceRoot $reportName
$target=Join-Path $DecisionRoot $reportName
if(Test-Path -LiteralPath $source -PathType Leaf){[IO.File]::Copy($source,$target)}else{[IO.File]::WriteAllLines($target,@('PHASE_A_RESULT=BLOCKED','PRIMARY_REPORT=NOT_PRODUCED','PHASE_B=NOT_RUN','PHASE_C=NOT_RUN','PRODUCTION_AUTHORIZATION=NOT_GRANTED'),$utf)}
$reportHash=(Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
$rows=@(Get-ChildItem -LiteralPath $DecisionRoot -File|Sort-Object Name|ForEach-Object{(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()+'  '+$_.Name})
[IO.File]::WriteAllLines((Join-Path $DecisionRoot 'SHA256SUMS'),$rows,$utf)
Write-Output ('PHASE_A_READY='+$ready.ToString().ToLowerInvariant())
Write-Output ('PHASE_A_RESULT='+(Field $phase 'phase_a_result'))
Write-Output ('REPORT_SHA256='+$reportHash)
foreach($name in $names){$g=$gateRows[$name];Write-Output ('READINESS_GATE='+$name+';STATUS='+(Field $g 'status'))}
foreach($b in @($decision.blockers)){Write-Output ('BLOCKER='+([string]$b -replace '[\r\n]',' '))}
foreach($failure in $documentFailures){Write-Output ('MSRC_DOCUMENT_BLOCKER='+[string](Field $failure 'id')+';PHASE='+(Field $failure 'phase')+';REASON='+([string](Field $failure 'reason') -replace '[\r\n]',' '))}
foreach($binding in @(Field $closure 'driver_host_bindings' @())){Write-Output ('DRIVER_HOST_BINDING='+(Field $binding 'contract')+';RESULT='+(Field $binding 'result')+';REASON='+([string](Field $binding 'reason') -replace '[\r\n]',' '))}
$delayRows=@(Field $closure 'operation_delay_assessment' @());foreach($group in @($delayRows|Group-Object platform_disposition,operation_disposition)){Write-Output ('DELAY_DISPOSITION='+$group.Name+';COUNT='+$group.Count)}
if($env:GITHUB_OUTPUT){Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value ('ready='+$ready.ToString().ToLowerInvariant())}
