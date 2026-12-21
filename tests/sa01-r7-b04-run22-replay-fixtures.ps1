param([Parameter(Mandatory=$true)][string]$ArchivePath)
$ErrorActionPreference='Stop'
$repoRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
. (Join-Path $repoRoot '.github/scripts/sa01-r7-b04-validation-functions.ps1')
$archive=[IO.Path]::GetFullPath($ArchivePath)
if(-not(Test-Path -LiteralPath $archive -PathType Leaf)){throw 'Pinned Run 22 ZIP is absent'}
$root=Join-Path ([IO.Path]::GetTempPath()) ('sa01-run22-replay-fixtures-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root|Out-Null
$passed=0
function Pass([string]$Name){$script:passed++;Write-Output ('PASS '+$Name)}
function Expect-Throw([string]$Name,[scriptblock]$Action){$thrown=$false;try{& $Action|Out-Null}catch{$thrown=$true};if(-not $thrown){throw ('fixture expected failure: '+$Name)};Pass $Name}
try{
  $expanded=Join-Path $root 'production-replay'
  $replay=Invoke-Run22V03EvidenceReplay -ArchivePath $archive -Destination $expanded -ClassifierPath (Join-Path $repoRoot '.github/scripts/sa01-r7-b04-v03-classifier.ps1') -ClassifierFixtureScriptPath (Join-Path $repoRoot 'tests/sa01-r7-b04-v03-classifier-fixtures.ps1')
  if(-not $replay.Ready -or $replay.Replay.result -cne 'PASS_HISTORICAL_REPLAY_ONLY'){throw ('production Run 22 replay failed: '+$replay.Replay.failure_phase+' / '+$replay.Replay.failure_message)}
  Pass 'actual Run 22 ZIP completed the shared production replay step'
  if($replay.Replay.archive_bytes -ne 2456201 -or $replay.Replay.archive_sha256 -cne 'c1fbf071e65a846fa27d8044874ea53755aa185f00dbd8d47dc911e8d2bf997e'){throw 'Run 22 archive identity mismatch'}
  Pass 'actual Run 22 ZIP size and SHA-256 match the authorized pins'
  if($replay.Replay.manifest.path -cne 'evidence/SHA256SUMS' -or $replay.Replay.manifest.sha256 -cne '0c8e1ad1e59d53743f390f55e3973a20c1385e2eac01a1fc6468590222bfcc32' -or $replay.Replay.manifest.path_base -cne 'archive-root' -or $replay.Replay.manifest.files_verified -ne 52 -or $replay.Replay.manifest.expanded_bytes -ne 48541514){throw 'Run 22 manifest or expansion evidence mismatch'}
  Pass 'nested manifest path/base, digest, 52 entries, and expanded bytes match'
  if($replay.Replay.stdout_bytes -ne 8731 -or $replay.Replay.stdout_sha256 -cne '88f44783e960d0de01c3173f332706cbd7fcb6fbe635e5d625ec10af57ed7a22' -or $replay.Replay.stderr_bytes -ne 0 -or $replay.Replay.stderr_sha256 -cne 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'){throw 'Run 22 stdout/stderr pin mismatch'}
  Pass 'actual stdout and empty stderr match the pinned evidence'
  if($replay.Replay.selected_sdk -cne '10.0.405' -or $replay.Replay.nuget_verifier_version -cne '7.9.1-rc.57119'){throw 'Run 22 SDK or NuGet verifier identity mismatch'}
  Pass 'actual V-02 evidence binds SDK 10.0.405 and NuGet verifier 7.9.1-rc.57119'
  if($replay.Replay.stored_v03_result -cne 'BLOCKED_PENDING_EVIDENCE' -or $replay.Replay.stored_v03_explicit_success -ne $false -or $replay.Replay.v03_result_sha256 -cne '142a3dac12219315f4e201fb748bd8ab622b180b249ecd88c1c0c5852c58ba41'){throw 'Run 22 recorded V-03 disposition was not preserved'}
  Pass 'stored V03 BLOCKED result remains distinct from current classifier replay'
  if($replay.Replay.classifier_result -cne 'PASS_WITH_LIMITATIONS' -or $replay.Replay.controls.Count -ne 17 -or @($replay.Replay.controls.Values|Where-Object{$_ -cne 'PASS'}).Count -ne 0){throw 'Run 22 classifier replay failed one or more of its 17 controls'}
  Pass 'current V0 classifier replay records all 17 controls without claiming new cryptographic execution'
  if($replay.Replay.tests -cne 'V03_CLASSIFIER_TESTS=31'){throw 'Run 22 classifier regression count mismatch'}
  Pass 'Run 22 production replay ran all 31 classifier regression cases'
  $limitRoot=Join-Path $root 'negative'
  Expect-Throw 'archive byte limit one byte below the pinned ZIP fails closed' {Expand-VerifiedArchive -ArchivePath $archive -ExpectedArchiveSha256 'c1fbf071e65a846fa27d8044874ea53755aa185f00dbd8d47dc911e8d2bf997e' -ManifestPath 'evidence/SHA256SUMS' -ExpectedManifestSha256 '0c8e1ad1e59d53743f390f55e3973a20c1385e2eac01a1fc6468590222bfcc32' -Destination (Join-Path $limitRoot 'archive') -MaximumArchiveBytes 2456200L -MaximumEntryBytes 40029681L -MaximumTotalBytes 48541514L}
  Expect-Throw 'entry limit one byte below the largest pinned payload fails closed' {Expand-VerifiedArchive -ArchivePath $archive -ExpectedArchiveSha256 'c1fbf071e65a846fa27d8044874ea53755aa185f00dbd8d47dc911e8d2bf997e' -ManifestPath 'evidence/SHA256SUMS' -ExpectedManifestSha256 '0c8e1ad1e59d53743f390f55e3973a20c1385e2eac01a1fc6468590222bfcc32' -Destination (Join-Path $limitRoot 'entry') -MaximumArchiveBytes 2456201L -MaximumEntryBytes 40029680L -MaximumTotalBytes 48541514L}
  Expect-Throw 'expanded total limit one byte below the pinned payload fails closed' {Expand-VerifiedArchive -ArchivePath $archive -ExpectedArchiveSha256 'c1fbf071e65a846fa27d8044874ea53755aa185f00dbd8d47dc911e8d2bf997e' -ManifestPath 'evidence/SHA256SUMS' -ExpectedManifestSha256 '0c8e1ad1e59d53743f390f55e3973a20c1385e2eac01a1fc6468590222bfcc32' -Destination (Join-Path $limitRoot 'total') -MaximumArchiveBytes 2456201L -MaximumEntryBytes 40029681L -MaximumTotalBytes 48541513L}
  Expect-Throw 'wrong root-relative manifest path is rejected' {Expand-VerifiedArchive -ArchivePath $archive -ExpectedArchiveSha256 'c1fbf071e65a846fa27d8044874ea53755aa185f00dbd8d47dc911e8d2bf997e' -ManifestPath 'SHA256SUMS' -ExpectedManifestSha256 '0c8e1ad1e59d53743f390f55e3973a20c1385e2eac01a1fc6468590222bfcc32' -Destination (Join-Path $limitRoot 'wrong-base') -MaximumArchiveBytes 2456201L -MaximumEntryBytes 40029681L -MaximumTotalBytes 48541514L}
  Expect-Throw 'missing explicit manifest path is rejected' {Expand-VerifiedArchive -ArchivePath $archive -ExpectedArchiveSha256 'c1fbf071e65a846fa27d8044874ea53755aa185f00dbd8d47dc911e8d2bf997e' -ManifestPath 'evidence/missing-SHA256SUMS' -ExpectedManifestSha256 '0c8e1ad1e59d53743f390f55e3973a20c1385e2eac01a1fc6468590222bfcc32' -Destination (Join-Path $limitRoot 'missing') -MaximumArchiveBytes 2456201L -MaximumEntryBytes 40029681L -MaximumTotalBytes 48541514L}
  "RUN22_REPLAY_TESTS=$passed"
}finally{
  $resolved=[IO.Path]::GetFullPath($root);$temp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
  if($resolved.StartsWith($temp,[StringComparison]::OrdinalIgnoreCase) -and (Split-Path -Leaf $resolved).StartsWith('sa01-run22-replay-fixtures-',[StringComparison]::Ordinal)){Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction SilentlyContinue}
}