$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repoRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$wrapper=[IO.Path]::GetFullPath((Join-Path $repoRoot '.github/scripts/sa01-route-a-phase-a-corrective-25.ps1'))
$runner=[IO.Path]::GetFullPath((Join-Path $repoRoot '.github/scripts/sa01-sign-tool-route-a-run.ps1'))
if(-not(Test-Path -LiteralPath $wrapper -PathType Leaf) -or -not(Test-Path -LiteralPath $runner -PathType Leaf)){throw 'wrapper smoke source files are missing'}
$pwshCommand=Get-Command -Name pwsh -CommandType Application -ErrorAction Stop
$tempBase=[IO.Path]::GetFullPath($env:TEMP).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar
$tempRoot=[IO.Path]::GetFullPath((Join-Path $env:TEMP ('sa01-phase-a-wrapper-smoke-'+[guid]::NewGuid().ToString('N'))))
if(-not$tempRoot.StartsWith($tempBase,[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $tempRoot)){throw 'wrapper smoke temporary destination is unsafe or already exists'}
New-Item -ItemType Directory -Path $tempRoot -ErrorAction Stop|Out-Null
try{
  $exportRoot=Join-Path $tempRoot 'export';$markerPath=Join-Path $tempRoot 'phase-a-invocation.json'
  $start=[Diagnostics.ProcessStartInfo]::new();$start.FileName=$pwshCommand.Source;$start.UseShellExecute=$false;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true;$start.CreateNoWindow=$true
  foreach($arg in @('-NoLogo','-NoProfile','-File',$wrapper,'-R7B03DownloadPath',(Join-Path $tempRoot 'input-r7b03'),'-R7B03DownloadOutcome','success','-Run24BaselineDownloadPath',(Join-Path $tempRoot 'input-run24'),'-Run24BaselineDownloadOutcome','success','-EvidenceRoot',$exportRoot,'-SmokeTest','-SmokeMarkerPath',$markerPath)){$start.ArgumentList.Add([string]$arg)}
  $start.Environment['GITHUB_RUN_ID']='phase-a-wrapper-smoke';$start.Environment['GITHUB_SHA']='phase-a-wrapper-smoke';$null=$start.Environment.Remove('GITHUB_STEP_SUMMARY');$null=$start.Environment.Remove('GITHUB_OUTPUT')
  $process=[Diagnostics.Process]::new();$process.StartInfo=$start;if(-not$process.Start()){throw 'could not start the isolated wrapper smoke process'};$stdout=$process.StandardOutput.ReadToEnd();$stderr=$process.StandardError.ReadToEnd();$process.WaitForExit();$exitCode=$process.ExitCode
  if($exitCode -ne 0){throw ('wrapper smoke child exited '+$exitCode+': '+(($stderr+$stdout).Trim()))}
  if(-not(Test-Path -LiteralPath $markerPath -PathType Leaf)){throw 'Phase A stub invocation marker was not produced'}
  $marker=Get-Content -LiteralPath $markerPath -Raw|ConvertFrom-Json -Depth 8
  if(-not$marker.runner_function_loaded -or -not$marker.phase_a_invoked -or $marker.phase_b_invoked -or $marker.phase_c_invoked -or $marker.network_requested -or $marker.candidate_execution){throw 'wrapper smoke marker does not prove Phase A-only, offline, stubbed invocation'}
  if([IO.Path]::GetFullPath([string]$marker.runner_source_file) -ine $runner){throw 'wrapper loaded an unexpected Phase A runner script path'}
  $resultPath=Join-Path $exportRoot 'evidence/phase-a-corrective-25-result.json';if(-not(Test-Path -LiteralPath $resultPath -PathType Leaf)){throw 'wrapper did not persist Phase A smoke result'}
  $result=Get-Content -LiteralPath $resultPath -Raw|ConvertFrom-Json -Depth 12
  foreach($field in @('api_set_contracts_total','api_set_contracts_resolved','api_set_contracts_unknown','required_imports_unresolved','delay_imports_unresolved','dependency_cycles_resolved','dependency_cycles_unknown','dependency_closure_result','windows_advisory_result','sdk_advisory_result','runtime_advisory_result','msrc_snapshot_freshness','msrc_revision_binding')){if([string]$result.$field -cne 'NOT_PRODUCED'){throw ('absent smoke field '+$field+' was not preserved as NOT_PRODUCED')}}
  if([string]$result.phase_a_result -cne 'SMOKE_BLOCKED' -or [string]$result.phase_b -cne 'NOT_RUN' -or [string]$result.phase_c -cne 'NOT_RUN'){throw 'Phase A smoke status or Phase B/C non-execution marker is invalid'}
  $reportPath=Join-Path $exportRoot 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_25.txt';$actualReportHash=(Get-FileHash -LiteralPath $reportPath -Algorithm SHA256).Hash.ToLowerInvariant();$summaryPath=Join-Path $exportRoot 'SUMMARY.md';$summaryText=Get-Content -LiteralPath $summaryPath -Raw;$summaryHashMatch=[regex]::Match($summaryText,'(?m)^REPORT_SHA256:\s*(?<hash>[a-f0-9]{64})\s*$');if(-not$summaryHashMatch.Success -or $actualReportHash -cne $summaryHashMatch.Groups['hash'].Value){throw 'wrapper smoke report SHA-256 does not match the recorded summary hash'}
  Write-Output 'PASS wrapper direct-path import loads the expected runner in a separate PowerShell process'
  Write-Output 'PASS wrapper reaches only the Phase A stub; Phase B/C, network, and candidate execution remain false'
  Write-Output 'PASS absent dependency and advisory counters are NOT_PRODUCED, not zero'
  Write-Output 'WRAPPER_SMOKE=PASS'
}finally{
  $resolvedRoot=[IO.Path]::GetFullPath($tempRoot);if(-not$resolvedRoot.StartsWith($tempBase,[StringComparison]::OrdinalIgnoreCase)){throw 'wrapper smoke cleanup target escaped TEMP'}
  if(Test-Path -LiteralPath $resolvedRoot){$item=Get-Item -LiteralPath $resolvedRoot -Force;if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'wrapper smoke cleanup root is a reparse point'};Remove-Item -LiteralPath $resolvedRoot -Recurse -Force}
}
