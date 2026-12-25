param(
  [Parameter(Mandatory=$true)][string]$R7B03DownloadPath,
  [Parameter(Mandatory=$true)][string]$R7B03DownloadOutcome,
  [Parameter(Mandatory=$true)][string]$Run24BaselineDownloadPath,
  [Parameter(Mandatory=$true)][string]$Run24BaselineDownloadOutcome,
  [Parameter(Mandatory=$true)][string]$EvidenceRoot,
  [string]$PreflightDirectory,
  [switch]$SmokeTest,
  [string]$SmokeMarkerPath
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$runScript=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'sa01-sign-tool-route-a-run.ps1'))
if(-not(Test-Path -LiteralPath $runScript -PathType Leaf)){throw 'Phase A runner script is not present beside the wrapper'}
. $runScript
$phaseACommand=Get-Command -Name Invoke-Sa01PhaseA -CommandType Function -ErrorAction Stop
if($SmokeTest){
  if([string]::IsNullOrWhiteSpace($SmokeMarkerPath)){throw 'wrapper smoke test marker path is required'}
  $smokeFunction={
    param([string]$DownloadPath,[string]$DownloadOutcome,[string]$BaselineDownloadPath,[string]$BaselineDownloadOutcome,[string]$EvidenceDirectory,[string]$SmokeMarkerPath)
    $marker=[ordered]@{runner_function_loaded=$true;runner_source_file=$script:Sa01WrapperRunnerPath;phase_a_invoked=$true;phase_b_invoked=$false;phase_c_invoked=$false;network_requested=$false;candidate_execution=$false}
    [IO.File]::WriteAllText($SmokeMarkerPath,(ConvertTo-Json -InputObject $marker -Compress),[Text.UTF8Encoding]::new($false))
    [pscustomobject]@{Evidence=[ordered]@{status='SMOKE_BLOCKED';blockers=@('SMOKE_TEST_STUB_ONLY');phase_a_readiness_blockers=@('SMOKE_TEST_STUB_ONLY');msrc=[ordered]@{}};Ready=$false}
  }
  $script:Sa01WrapperRunnerPath=$runScript
  Set-Item -LiteralPath 'Function:\Invoke-Sa01PhaseA' -Value $smokeFunction -ErrorAction Stop
}
$exportRoot=[IO.Path]::GetFullPath($EvidenceRoot)
if(Test-Path -LiteralPath $exportRoot){throw 'Phase A evidence export destination already exists'}
New-Item -ItemType Directory -Path (Join-Path $exportRoot 'evidence') -ErrorAction Stop|Out-Null
$evidenceDirectory=Join-Path $exportRoot 'evidence'
$copyCount=0
if($PreflightDirectory -and (Test-Path -LiteralPath $PreflightDirectory -PathType Container)){
  $preflightRoot=[IO.Path]::GetFullPath($PreflightDirectory);$preflightFiles=@(Get-ChildItem -LiteralPath $preflightRoot -File -Recurse -Force)
  if($preflightFiles.Count -gt 20){throw 'preflight evidence file count exceeds 20'}
  $totalBytes=0L
  foreach($file in $preflightFiles){if(($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'preflight evidence reparse point rejected'};$totalBytes+=$file.Length;if($totalBytes -gt 20000000L){throw 'preflight evidence exceeds 20 MB'};$relative=$file.FullName.Substring($preflightRoot.Length).TrimStart('\','/');$destination=Join-Path (Join-Path $exportRoot 'preflight') $relative;$parent=Split-Path -Parent $destination;if(-not(Test-Path -LiteralPath $parent -PathType Container)){New-Item -ItemType Directory -Path $parent -Force|Out-Null};Copy-Item -LiteralPath $file.FullName -Destination $destination -ErrorAction Stop;$copyCount++}
}
$phaseArgs=@{DownloadPath=$R7B03DownloadPath;DownloadOutcome=$R7B03DownloadOutcome;BaselineDownloadPath=$Run24BaselineDownloadPath;BaselineDownloadOutcome=$Run24BaselineDownloadOutcome;EvidenceDirectory=$evidenceDirectory}
if($SmokeTest){$phaseArgs.SmokeMarkerPath=[IO.Path]::GetFullPath($SmokeMarkerPath)}
$phase=Invoke-Sa01PhaseA @phaseArgs
$value=$phase.Evidence
function Get-PhaseField([object]$Object,[string]$Name,[object]$Default='NOT_PRODUCED'){
  if($null -eq $Object){return $Default}
  if($Object -is [System.Collections.IDictionary]){if($Object.Contains($Name)){return $Object[$Name]};return $Default}
  $property=$Object.PSObject.Properties[$Name];if($property){return $property.Value};return $Default
}
function Get-PhaseCountField([object]$Object,[string]$Name){
  if($null -eq $Object){return 'NOT_PRODUCED'}
  if($Object -is [System.Collections.IDictionary]){if(-not $Object.Contains($Name)){return 'NOT_PRODUCED'};$fieldValue=$Object[$Name]}
  else{$property=$Object.PSObject.Properties[$Name];if(-not $property){return 'NOT_PRODUCED'};$fieldValue=$property.Value}
  if($null -eq $fieldValue -or $fieldValue -is [string] -or $fieldValue -isnot [System.Collections.IEnumerable]){return 'NOT_PRODUCED'}
  @($fieldValue).Count
}
$msrc=Get-PhaseField $value 'msrc' ([ordered]@{})
$runtime=Get-PhaseField $msrc 'runtime_advisory_coverage' ([ordered]@{})
$blockers=@(Get-PhaseField $value 'blockers' @())
$readinessBlockers=@(Get-PhaseField $value 'phase_a_readiness_blockers' @())
$apiTotal=Get-PhaseField $value 'system_dependency_api_set_contracts_total'
$apiResolved=Get-PhaseField $value 'system_dependency_api_set_contracts_resolved'
$apiUnknown=Get-PhaseField $value 'system_dependency_api_set_contracts_unknown'
$requiredUnresolved=Get-PhaseCountField $value 'system_dependency_required_imports_unresolved'
$delayUnresolved=Get-PhaseCountField $value 'system_dependency_delay_imports_unresolved'
$cyclesResolved=Get-PhaseField $value 'system_dependency_cycles_resolved'
$cyclesUnknown=Get-PhaseField $value 'system_dependency_cycles_unknown'
$phaseAResult=[ordered]@{
  schema='sa01-route-a-phase-a-corrective-26-v1'
  run_id=[string]$env:GITHUB_RUN_ID
  commit_sha=[string]$env:GITHUB_SHA
  phase_a_result=[string]$value.status
  phase_a_ready=[bool]$phase.Ready
  api_set_contracts_total=$apiTotal
  api_set_contracts_resolved=$apiResolved
  api_set_contracts_unknown=$apiUnknown
  required_imports_unresolved=$requiredUnresolved
  delay_imports_unresolved=$delayUnresolved
  dependency_cycles_resolved=$cyclesResolved
  dependency_cycles_unknown=$cyclesUnknown
  dependency_closure_result=[string](Get-PhaseField $value 'system_dependency_closure')
  windows_advisory_result=[string](Get-PhaseField $msrc 'windows_os_assessment')
  sdk_advisory_result=[string](Get-PhaseField $msrc 'sign_tool_advisory_coverage')
  runtime_advisory_result=[string](Get-PhaseField $runtime 'result')
  msrc_snapshot_freshness=[string](Get-PhaseField $msrc 'freshness')
  msrc_revision_binding=[string](Get-PhaseField $msrc 'advisory_snapshot_complete')
  blockers=$blockers
  phase_b='NOT_RUN'
  phase_c='NOT_RUN'
  route_a='NOT_RUN'
  r7_b04='PASS_WITH_LIMITATIONS'
  production_authorization='NOT_GRANTED'
  preflight_file_count=$copyCount
  evidence_files=@(Get-ChildItem -LiteralPath $exportRoot -File -Recurse -Force|ForEach-Object{$_.FullName.Substring($exportRoot.Length).TrimStart('\','/').Replace('\','/')})
}
$resultPath=Join-Path $evidenceDirectory 'phase-a-corrective-26-result.json'
$null=Write-JsonEvidence -Path $resultPath -Value $phaseAResult
$reportPath=Join-Path $exportRoot 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_26.txt'
$lines=[Collections.Generic.List[string]]::new()
$lines.Add('FAST-SA01-ROUTE-A-PHASE-A-CORRECTIVE-26')|Out-Null
$lines.Add('RUN_ID='+[string]$env:GITHUB_RUN_ID)|Out-Null
$lines.Add('COMMIT_SHA='+[string]$env:GITHUB_SHA)|Out-Null
$lines.Add('API_SET_CONTRACTS_TOTAL='+[string]$apiTotal)|Out-Null
$lines.Add('API_SET_CONTRACTS_RESOLVED='+[string]$apiResolved)|Out-Null
$lines.Add('API_SET_CONTRACTS_UNKNOWN='+[string]$apiUnknown)|Out-Null
$lines.Add('REQUIRED_IMPORTS_UNRESOLVED='+[string]$requiredUnresolved)|Out-Null
$lines.Add('DELAY_IMPORTS_UNRESOLVED='+[string]$delayUnresolved)|Out-Null
$lines.Add('DEPENDENCY_CYCLES_RESOLVED='+[string]$cyclesResolved)|Out-Null
$lines.Add('DEPENDENCY_CYCLES_UNKNOWN='+[string]$cyclesUnknown)|Out-Null
$lines.Add('DEPENDENCY_CLOSURE_RESULT='+[string](Get-PhaseField $value 'system_dependency_closure'))|Out-Null
$lines.Add('WINDOWS_ADVISORY_RESULT='+[string](Get-PhaseField $msrc 'windows_os_assessment'))|Out-Null
$lines.Add('SDK_ADVISORY_RESULT='+[string](Get-PhaseField $msrc 'sign_tool_advisory_coverage'))|Out-Null
$lines.Add('RUNTIME_ADVISORY_RESULT='+[string](Get-PhaseField $runtime 'result'))|Out-Null
$lines.Add('MSRC_SNAPSHOT_FRESHNESS='+[string](Get-PhaseField $msrc 'freshness'))|Out-Null
$lines.Add('MSRC_REVISION_BINDING='+[string](Get-PhaseField $msrc 'advisory_snapshot_complete'))|Out-Null
$lines.Add('PHASE_A_RESULT='+[string]$value.status)|Out-Null
$lines.Add('MSRC_REQUIRED_DOCUMENTS='+[string](Get-PhaseField $msrc 'required_cvrf_count'))|Out-Null
$lines.Add('MSRC_BOUND_DOCUMENTS='+[string](Get-PhaseField $msrc 'bound_cvrf_count'))|Out-Null
$lines.Add('MSRC_FAILED_DOCUMENTS='+[string](Get-PhaseField $msrc 'failed_cvrf_count'))|Out-Null
$lines.Add('READINESS_BLOCKERS='+($readinessBlockers -join ' | '))|Out-Null
$lines.Add('PHASE_B=NOT_RUN')|Out-Null
$lines.Add('PHASE_C=NOT_RUN')|Out-Null
$lines.Add('EXACT_REMAINING_BLOCKERS='+($blockers -join ' | '))|Out-Null
$lines.Add('R7_B04=PASS_WITH_LIMITATIONS')|Out-Null
$lines.Add('PHASE_A_READY='+$phase.Ready.ToString().ToLowerInvariant())|Out-Null
$lines.Add('SA01_FINAL_ACCEPTANCE=BLOCKED')|Out-Null
$lines.Add('PRODUCTION_AUTHORIZATION=NOT_GRANTED')|Out-Null
[IO.File]::WriteAllLines($reportPath,$lines,[Text.UTF8Encoding]::new($false))
$reportHash=(Get-FileHash -LiteralPath $reportPath -Algorithm SHA256).Hash.ToLowerInvariant()
$summary=@('# FAST-SA01 Route A Phase A corrective run','','RUN_ID: '+[string]$env:GITHUB_RUN_ID,'COMMIT_SHA: '+[string]$env:GITHUB_SHA,'API_SET_CONTRACTS: '+[string]$apiResolved+'/'+[string]$apiTotal+' resolved; UNKNOWN='+[string]$apiUnknown,'REQUIRED_IMPORTS_UNRESOLVED: '+[string]$requiredUnresolved,'DELAY_IMPORTS_UNRESOLVED: '+[string]$delayUnresolved,'DEPENDENCY_CYCLES: RESOLVED='+[string]$cyclesResolved+'; UNKNOWN='+[string]$cyclesUnknown,'DEPENDENCY_CLOSURE_RESULT: '+[string](Get-PhaseField $value 'system_dependency_closure'),'WINDOWS_ADVISORY_RESULT: '+[string](Get-PhaseField $msrc 'windows_os_assessment'),'SDK_ADVISORY_RESULT: '+[string](Get-PhaseField $msrc 'sign_tool_advisory_coverage'),'RUNTIME_ADVISORY_RESULT: '+[string](Get-PhaseField $runtime 'result'),'MSRC_SNAPSHOT_FRESHNESS: '+[string](Get-PhaseField $msrc 'freshness'),'MSRC_REVISION_BINDING: '+[string](Get-PhaseField $msrc 'advisory_snapshot_complete'),'PHASE_A_RESULT: '+[string]$value.status,'EXACT_BLOCKER_CATEGORIES: '+($readinessBlockers -join ', '),'REPORT_SHA256: '+$reportHash,'PHASE_B: NOT_RUN','PHASE_C: NOT_RUN','R7_B04: PASS_WITH_LIMITATIONS','PRODUCTION_AUTHORIZATION: NOT_GRANTED')
[IO.File]::WriteAllLines((Join-Path $exportRoot 'SUMMARY.md'),$summary,[Text.UTF8Encoding]::new($false))
$manifest=Join-Path $exportRoot 'SHA256SUMS';$manifestRows=[Collections.Generic.List[string]]::new();Get-ChildItem -LiteralPath $exportRoot -File -Recurse -Force|Where-Object{[IO.Path]::GetFullPath($_.FullName) -cne [IO.Path]::GetFullPath($manifest)}|Sort-Object FullName|ForEach-Object{$relative=$_.FullName.Substring($exportRoot.Length).TrimStart('\','/').Replace('\','/');$manifestRows.Add(((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())+'  '+$relative)|Out-Null};[IO.File]::WriteAllLines($manifest,$manifestRows,[Text.UTF8Encoding]::new($false))
if($env:GITHUB_STEP_SUMMARY){[IO.File]::WriteAllLines($env:GITHUB_STEP_SUMMARY,$summary,[Text.UTF8Encoding]::new($false))}
if($env:GITHUB_OUTPUT){Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value ('phase_a_result='+[string]$value.status);Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value ('phase_a_ready='+[string]$phase.Ready.ToString().ToLowerInvariant());Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value ('report_sha256='+$reportHash)}
Write-Output ('REPORT_SHA256='+$reportHash)
Write-Output ('PHASE_A_RESULT='+[string]$value.status)
Write-Output ('PHASE_B=NOT_RUN; PHASE_C=NOT_RUN')
