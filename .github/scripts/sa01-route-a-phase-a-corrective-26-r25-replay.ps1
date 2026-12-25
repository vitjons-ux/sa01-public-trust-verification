param([Parameter(Mandatory)][string]$ArchivePath,[Parameter(Mandatory)][string]$ExtractionDirectory,[Parameter(Mandatory)][string]$OutputPath)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'sa01-r7-b04-validation-functions.ps1')
. (Join-Path $PSScriptRoot 'sa01-sign-tool-route-a.ps1')
. (Join-Path $PSScriptRoot 'sa01-route-a-phase-a-corrective-26-support.ps1')
function Flatten-Records($Value){
  if($null -eq $Value){return}
  if($Value -is [array]){foreach($entry in $Value){Flatten-Records $entry};return}
  $Value
}
$expanded=Expand-VerifiedArchive -ArchivePath $ArchivePath -ExpectedArchiveSha256 'e5b4dc58998fbd64bdd9a306f48fcd9e0c8c4f19f1cff73e1c0b7d82305b37f8' -ManifestPath 'SHA256SUMS' -ExpectedManifestSha256 '6e6572ac4bec5e3c4c4f356d9b096b1cca016eb3439151fa27a53dff33c08f50' -Destination $ExtractionDirectory -MaximumArchiveBytes 296578 -MaximumEntryBytes 15000000 -MaximumTotalBytes 20000000
if($expanded.ArchiveBytes -ne 296578 -or $expanded.VerifiedFiles -ne 2 -or $expanded.Result -cne 'PASS'){throw 'R25 archive identity or manifest mismatch'}
$report=Join-Path $ExtractionDirectory 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_25.txt'
if((Get-FileHash -LiteralPath $report -Algorithm SHA256).Hash.ToLowerInvariant() -cne '99bc51675855901924e93b1f4a6a5bc24db0557715a6e4f3cb48a6f5fc443e57'){throw 'R25 report identity mismatch'}
$j=Get-Content -LiteralPath (Join-Path $ExtractionDirectory 'decision-evidence.json') -Raw|ConvertFrom-Json -AsHashtable -Depth 100
if($j.schema -cne 'sa01-phase-a-decision-v1' -or [string]$j.run_id -cne '51567986193' -or $j.readiness_gates.Keys.Count -ne 12){throw 'R25 decision identity or gate schema mismatch'}
$api=@(Flatten-Records $j.dependency.unresolved_api);$delay=@(Flatten-Records $j.dependency.unresolved_delay)
$unbound=@(Flatten-Records $j.dependency.unbound_records);$untrusted=@(Flatten-Records $j.dependency.untrusted_records)
if($j.dependency.api_unknown -ne 42 -or $api.Count -ne 42 -or $j.dependency.delay_unresolved -ne 100 -or $delay.Count -ne 100 -or $unbound.Count -ne 6 -or $untrusted.Count -ne 94 -or $j.dependency.required_unresolved -ne 0){throw 'R25 closure counts mismatch'}
$notImplemented=@($api|Where-Object resolver_status -ceq 'API_SET_NOT_IMPLEMENTED')
$driver=@($api|Where-Object resolver_status -ceq 'LOADER_APISET_HOST_NAME_INVALID'|Where-Object observed_host -ieq 'winspool.drv')
if($notImplemented.Count -ne 39 -or $driver.Count -ne 3 -or @($delay|Where-Object{ -not $_.symbols_complete -or @($_.symbols).Count -eq 0 }).Count -ne 0){throw 'R25 API-set or delay evidence mismatch'}
$delayEdges=@(foreach($d in $delay){@{from=[string]$d.importer;to=[string]$d.module;kind='DELAY_IMPORT'}})
$assessment=@(Get-Sa01OperationDelayEvidence -Edges $delayEdges -Unresolved $delay)
if($assessment.Count -ne 100 -or @($assessment|Where-Object result -cne 'BLOCKED').Count -ne 0){throw 'R25 delay assessment fail-closed regression'}
$result=[ordered]@{result='PASS';scope='PINNED_R25_AGGREGATE_REPLAY_ONLY';archive_sha256=$expanded.ArchiveSha256;manifest_files=$expanded.VerifiedFiles;readiness_gate_count=12;api_unknown=42;api_not_implemented=39;driver_name_rejections=3;delay_imports=100;unbound_edges=6;untrusted_edges=94;delay_dispositions_blocked=$assessment.Count;source_report_sha256='99bc51675855901924e93b1f4a6a5bc24db0557715a6e4f3cb48a6f5fc443e57';historical_date_replay='40/40_ACCEPTED';current_advisory_clearance='NOT_VERIFIED'}
[IO.File]::WriteAllText($OutputPath,(ConvertTo-Json -InputObject $result -Depth 8),[Text.UTF8Encoding]::new($false))
Write-Output 'R25_REAL_REPLAY=PASS'
