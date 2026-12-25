param([Parameter(Mandatory)][string]$ArchivePath,[Parameter(Mandatory)][string]$ExtractionDirectory,[Parameter(Mandatory)][string]$OutputPath)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'sa01-r7-b04-validation-functions.ps1')
. (Join-Path $PSScriptRoot 'sa01-sign-tool-route-a.ps1')
. (Join-Path $PSScriptRoot 'sa01-route-a-phase-a-corrective-26-support.ps1')
$x=Expand-VerifiedArchive -ArchivePath $ArchivePath -ExpectedArchiveSha256 '751768ba393559cf263c1e779d5cf382c52f9efa0099e93f9a45bbf83fe6a710' -ManifestPath 'SHA256SUMS' -ExpectedManifestSha256 'b3966d752b949a75a27fd7fb0e2777b3f1cbe0608232c756ed4b7a367b6e9546' -Destination $ExtractionDirectory -MaximumArchiveBytes 84256 -MaximumEntryBytes 15000000 -MaximumTotalBytes 20000000
if($x.ArchiveBytes -ne 84256 -or $x.VerifiedFiles -ne 2 -or $x.Result -cne 'PASS'){throw 'R26 archive or manifest mismatch'}
$report=Join-Path $ExtractionDirectory 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_26.txt'
if((Get-FileHash -LiteralPath $report -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'b07073a4c129ff0264f7b21288dfc84cfb3cc8c1ba3caaffc45a0fe5a6f8f1e8'){throw 'R26 report mismatch'}
$j=Get-Content -LiteralPath (Join-Path $ExtractionDirectory 'decision-evidence.json') -Raw|ConvertFrom-Json
if($j.schema -cne 'sa01-phase-a-decision-v1' -or [string]$j.run_id -cne '51746558747' -or $j.commit_sha -cne '762bca68123ea70ace9f75d9e7d2137e42620248' -or @($j.readiness_gates.PSObject.Properties).Count -ne 12){throw 'R26 decision identity mismatch'}
$d=$j.dependency
if($d.api_total -ne 679 -or $d.api_resolved -ne 640 -or $d.api_unknown -ne 39 -or $d.required_unresolved -ne 0 -or $d.delay_unresolved -ne 94 -or @($d.unresolved_api).Count -ne 39 -or @($d.unresolved_delay).Count -ne 94){throw 'R26 dependency counters mismatch'}
if(@($d.unresolved_api|Where-Object resolver_status -cne 'API_SET_NOT_IMPLEMENTED').Count -ne 0){throw 'R26 API-set disposition mismatch'}
if(@($d.unresolved_delay|Where-Object{-not $_.symbols_complete -or @($_.symbols).Count -eq 0}).Count -ne 0){throw 'R26 delay symbol identity incomplete'}
$blocked=@($d.operation_delay_assessment|Where-Object result -cne 'BLOCKED')
if($blocked.Count -ne 0 -or @($d.operation_delay_assessment).Count -ne 94){throw 'R26 operation assessment mismatch'}
$result=[ordered]@{result='PASS';scope='R26_PINNED_EVIDENCE_INTEGRITY_AND_SCHEMA_ONLY';archive_sha256=$x.ArchiveSha256;manifest_files=$x.VerifiedFiles;source_report_sha256='b07073a4c129ff0264f7b21288dfc84cfb3cc8c1ba3caaffc45a0fe5a6f8f1e8';api_total=679;api_resolved=640;api_unknown=39;required_unresolved=0;delay_unresolved=94;operation_reachability='NOT_PROVEN';phase_a_ready=$false}
[IO.File]::WriteAllText($OutputPath,(ConvertTo-Json -InputObject $result -Depth 8),[Text.UTF8Encoding]::new($false))
Write-Output 'R26_REAL_REPLAY=PASS'
