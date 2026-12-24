param([Parameter(Mandatory)][string]$ArchivePath,[Parameter(Mandatory)][string]$ExtractionDirectory,[Parameter(Mandatory)][string]$OutputPath)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'sa01-r7-b04-validation-functions.ps1')
. (Join-Path $PSScriptRoot 'sa01-sign-tool-route-a.ps1')
$expanded=Expand-VerifiedArchive -ArchivePath $ArchivePath -ExpectedArchiveSha256 '5efc73b78f6b85d57bfd34e2a8bb2ab3fb532807cc959866867fe1548a1aac94' -ManifestPath 'SHA256SUMS' -ExpectedManifestSha256 '32724d7643038f137721eeefc1ebdfcaf4087a4d8f8771110d586cd64aff2dcf' -Destination $ExtractionDirectory -MaximumArchiveBytes 1083859 -MaximumEntryBytes 15000000 -MaximumTotalBytes 20000000
if($expanded.ArchiveBytes -ne 1083859 -or $expanded.VerifiedFiles -ne 11 -or $expanded.Result -cne 'PASS'){throw 'R4 archive identity or root manifest mismatch'}
$primary=Join-Path $ExtractionDirectory 'primary'
$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach($line in [IO.File]::ReadAllLines((Join-Path $primary 'SHA256SUMS'))){
  if($line -cnotmatch '^([a-f0-9]{64})  (.+)$'){throw 'R4 primary manifest format invalid'}
  $hash=$Matches[1];$relative=$Matches[2]
  $safe=ConvertTo-SafeZipPath $relative
  if(-not $seen.Add($safe)){throw 'R4 primary manifest duplicate'}
  $file=Join-Path $primary $safe
  if(-not(Test-Path -LiteralPath $file -PathType Leaf) -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() -cne $hash){throw 'R4 primary manifest payload mismatch'}
}
if($seen.Count -ne 7){throw 'R4 primary manifest count mismatch'}
$report=Join-Path $primary 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt'
if((Get-FileHash -LiteralPath $report -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'b0886fc8a8c5a43d91a0d83c39b1e51be80d8bd137623925bcea4429a0b7d095'){throw 'R4 hosted report hash mismatch'}
$j=Get-Content -LiteralPath (Join-Path $primary 'evidence/static-module-closure.json') -Raw|ConvertFrom-Json -AsHashtable -Depth 80
if($j.api_set_contract_unknown -ne 42 -or $j.delay_import_unresolved_count -ne 100 -or $j.unbound_edge_count -ne 156 -or $j.required_import_unresolved_count -ne 0){throw 'R4 historical closure counters mismatch'}
$graph=Test-Sa01DependencyGraph -Modules @($j.modules) -Edges @($j.edges)
if($graph.UnboundEdges.Count -ne 6 -or $graph.UntrustedEdges.Count -ne 94 -or $graph.UnknownCycleCount -ne 0){throw 'R4 graph replay disposition differs from expected'}
$delayBound=0
foreach($item in @($j.unresolved_delay_imports)){
  $importer=[string]$item.importer
  $name=[string]$item.name
  $modules=@($j.modules|Where-Object{$_.name -ieq $importer})
  $bindings=@($modules|ForEach-Object{$_.import_bindings}|Where-Object{$_.kind -ceq 'DELAY_IMPORT' -and ([string]$_.module -replace '(?i)\.dll$','') -ieq ($name -replace '(?i)\.dll$','') -and $_.symbols_complete -eq $true -and @($_.symbols).Count -gt 0})
  if($bindings.Count -eq 1){$delayBound++}
}
if($delayBound -ne 100){throw ('R4 delay symbol replay mismatch: '+$delayBound)}
$result=[ordered]@{result='PASS';scope='HISTORICAL_REPLAY_ONLY';archive_sha256=$expanded.ArchiveSha256;root_manifest_files=$expanded.VerifiedFiles;primary_manifest_files=$seen.Count;historical_api_unknown=42;historical_delay_imports=100;historical_unbound_edges=156;delay_symbol_bindings=$delayBound;endpoint_unbound=$graph.UnboundEdges.Count;endpoint_evidence_incomplete=$graph.UntrustedEdges.Count;cycles_resolved=$graph.ResolvedCycleCount;cycles_unknown=$graph.UnknownCycleCount;dependency_closure='BLOCKED';report_sha256='b0886fc8a8c5a43d91a0d83c39b1e51be80d8bd137623925bcea4429a0b7d095'}
[IO.File]::WriteAllText($OutputPath,(ConvertTo-Json -InputObject $result -Depth 8),[Text.UTF8Encoding]::new($false))
Write-Output 'R4_REAL_REPLAY=PASS'
