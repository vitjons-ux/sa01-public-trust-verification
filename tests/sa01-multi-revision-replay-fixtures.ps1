param(
  [Parameter(Mandatory=$true)][string]$Run24ArtifactPath,
  [Parameter(Mandatory=$true)][string]$Run512788ArtifactPath,
  [Parameter(Mandatory=$true)][string]$Run512816ArtifactPath,
  [Parameter(Mandatory=$true)][string]$EvidenceRoot
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\.github\scripts\sa01-sign-tool-route-a.ps1')
. (Join-Path $PSScriptRoot '..\.github\scripts\sa01-r7-b04-validation-functions.ps1')
. (Join-Path $PSScriptRoot '..\.github\scripts\sa01-sign-tool-route-a-run.ps1')

function Get-VerifiedZip([string]$Path,[string]$Sha256,[long]$Bytes){
  if(Test-Path -LiteralPath $Path -PathType Leaf){$file=Get-Item -LiteralPath $Path -Force;if(($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'historical ZIP reparse point rejected'};$actual=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant();if($file.Length -ne $Bytes -or $actual -cne $Sha256){throw 'historical ZIP identity mismatch'};return $Path}
  $resolved=Resolve-ExpectedArtifactZip -Directory $Path -ExpectedSha256 $Sha256 -MaximumBytes $Bytes
  if($resolved.Length -ne $Bytes){throw 'historical artifact byte count mismatch'}
  $resolved.FullName
}
function Expand-Historical([string]$Source,[string]$ExpectedHash,[long]$ExpectedBytes,[string]$ManifestPath,[string]$ManifestHash,[int]$ExpectedFiles,[string]$Destination,[long]$MaximumExpanded){
  $zipPath=Get-VerifiedZip -Path $Source -Sha256 $ExpectedHash -Bytes $ExpectedBytes
  $parent=Split-Path -Parent $Destination;if(-not(Test-Path -LiteralPath $parent -PathType Container)){New-Item -ItemType Directory -Path $parent -Force|Out-Null}
  $expanded=Expand-VerifiedArchive -ArchivePath $zipPath -ExpectedArchiveSha256 $ExpectedHash -ManifestPath $ManifestPath -ExpectedManifestSha256 $ManifestHash -Destination $Destination -MaximumArchiveBytes $ExpectedBytes -MaximumEntryBytes 100000000L -MaximumTotalBytes $MaximumExpanded
  if($expanded.Result -cne 'PASS' -or $expanded.VerifiedFiles -ne $ExpectedFiles -or $expanded.ArchiveBytes -ne $ExpectedBytes){throw 'historical archive, manifest, or payload recovery mismatch'}
  $expanded
}
function Read-MsrcSnapshot([string]$Path){
  if(-not(Test-Path -LiteralPath $Path -PathType Leaf)){throw ('historical metadata snapshot missing: '+$Path)}
  $text=[IO.File]::ReadAllText($Path,[Text.UTF8Encoding]::new($false,$true));$parsed=ConvertFrom-MsrcJsonResponse -Json $text
  @(Get-MsrcRecords -Response $parsed.Data -ApiVersion '3.0' -NowUtc ([DateTimeOffset]::UtcNow)).Records
}

if(Test-Path -LiteralPath $EvidenceRoot){throw 'historical replay evidence destination already exists'}
New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
$run24=Expand-Historical -Source $Run24ArtifactPath -ExpectedHash 'e0458ad07678ab29e3a899961e5c405e9f8f23dea12262dab40ce36217324ccc' -ExpectedBytes 2461736L -ManifestPath 'evidence/SHA256SUMS' -ManifestHash 'b9ae52942eeeed4d935eb9c4be257eda6f8ea3b980ee656fe74dd2a2a2d67237' -ExpectedFiles 53 -Destination (Join-Path $EvidenceRoot 'run24') -MaximumExpanded 250000000L
$run512788=Expand-Historical -Source $Run512788ArtifactPath -ExpectedHash 'bb0c6f44a9dc767c8fadedbabf41d33422009e03231cf418d3ed017c6f65e6de' -ExpectedBytes 477832L -ManifestPath 'SHA256SUMS' -ManifestHash 'd7c37a3c4f28eeca71aa97541694e76402de77bf0f2c384b80f6c05c5ce080e3' -ExpectedFiles 12 -Destination (Join-Path $EvidenceRoot 'run512788') -MaximumExpanded 25000000L
$run512816=Expand-Historical -Source $Run512816ArtifactPath -ExpectedHash 'c80e81c97ce7d2d90efc3baf68577fc897e7046da3e5a9efaf3635b6b7e80aba' -ExpectedBytes 478039L -ManifestPath 'SHA256SUMS' -ManifestHash '44e29ae674181da0f0303516ff4c7e922b03a11d5eb1bd615e8188b9a3b2b383' -ExpectedFiles 12 -Destination (Join-Path $EvidenceRoot 'run512816') -MaximumExpanded 25000000L
$baseline=Read-MsrcSnapshot (Join-Path $run24.Destination 'evidence\msrc-updates-1.json')
$changedExpected=@('2024-Aug','2025-Dec','2025-May','2026-Apr','2026-Dec','2026-Jun','2026-Mar','2026-May','2026-Nov','2026-Oct','2026-Sep')
$results=[Collections.Generic.List[object]]::new()
foreach($spec in @([pscustomobject]@{Run='51278880472';Path=(Join-Path $run512788.Destination 'evidence\before-msrc-updates-1.json')},[pscustomobject]@{Run='51281678910';Path=(Join-Path $run512816.Destination 'evidence\before-msrc-updates-1.json')})){
  $records=Read-MsrcSnapshot $spec.Path
  $plan=Get-Sa01MsrcMultiRevisionPlan -BaselineRecords $baseline -CurrentRecords $records -CurrentMonth '2026-Dec' -AcceptedCoverageById @{}
  $changed=@($plan.dispositions|Where-Object disposition -ceq 'CHANGED'|ForEach-Object id|Sort-Object)
  if($plan.baseline_count -ne 221 -or $plan.current_count -ne 221 -or $plan.counts.NEW -ne 0 -or $plan.counts.REMOVED -ne 0 -or $plan.counts.CHANGED -ne 11 -or $plan.counts.UNCHANGED -ne 210 -or $plan.scope_excluded_count -ne 89 -or $plan.required_records.Count -ne 132){throw ('historical multi-revision counts differ for Run '+$spec.Run)}
  if(@(Compare-Object $changed $changedExpected).Count -ne 0){throw ('historical changed-ID set differs for Run '+$spec.Run)}
  $current=@($records|Where-Object ID -ceq '2026-Dec');if($current.Count -ne 1){throw ('current-month ID missing or ambiguous in Run '+$spec.Run)}
  if($spec.Run -ceq '51278880472'){$tieIds=@($records|Where-Object CurrentReleaseDate -ceq $current[0].CurrentReleaseDate|ForEach-Object ID);if(@($tieIds|Where-Object{$_ -in @('2026-Oct','2026-Nov','2026-Dec')}).Count -ne 3){throw 'Run 512788 shared-date release tie not replayed'}}
  if($spec.Run -ceq '51281678910'){$latest=@($records|Sort-Object { [DateTimeOffset]::Parse([string]$_.CurrentReleaseDate) } -Descending|Select-Object -First 1);if($latest.Count -ne 1 -or [string]$latest[0].ID -cne '2026-Jun' -or [string]$current[0].CurrentReleaseDate -cne '2026-12-22T08:00:00Z'){throw 'Run 512816 older-month revision blocker was not replayed'}}
  $results.Add([ordered]@{run_id=$spec.Run;record_count=$records.Count;new=$plan.counts.NEW;changed=$plan.counts.CHANGED;unchanged=$plan.counts.UNCHANGED;removed=$plan.counts.REMOVED;primary_scope_exclusions=$plan.scope_excluded_count;required=$plan.required_records.Count;changed_ids=$changed;current_month_id=[string]$current[0].ID;current_month_revision=[string]$current[0].CurrentReleaseDate;latest_revision_date=$plan.latest_metadata_revision_date;archive_result='PASS';manifest_result='PASS'})|Out-Null
}
$report=[ordered]@{result='PASS';baseline_run=50841367635;baseline_archive_sha256='e0458ad07678ab29e3a899961e5c405e9f8f23dea12262dab40ce36217324ccc';baseline_records=$baseline.Count;historical_replays=@($results.ToArray());run24_payload_verified=$run24.VerifiedFiles;run512788_payload_verified=$run512788.VerifiedFiles;run512816_payload_verified=$run512816.VerifiedFiles}
Write-Output (ConvertTo-Json -InputObject $report -Depth 8 -Compress)
