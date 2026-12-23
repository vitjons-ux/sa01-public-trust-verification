param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$scriptPath = Join-Path $repoRoot '.github/scripts/sa01-route-a-evidence-recovery.ps1'
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('sa01-route-a-recovery-fixtures-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($tempRoot)
. $scriptPath -ArtifactPath 'fixture.zip' -OutputDirectory (Join-Path $tempRoot 'dot-source-only') -ExpectedBytes 1 -ExpectedSha256 ('0' * 64)

function Assert-Fixture {
  param([string]$Name, [bool]$Condition)
  if (-not $Condition) { throw ('FAIL ' + $Name) }
  Write-Output ('PASS ' + $Name)
}

function New-FixtureZip {
  param([string]$Name, [object[]]$Payload, [switch]$NoManifest, [switch]$BadManifestHash, [switch]$UnsafeLink, [switch]$OmitOneManifestRecord)
  $zipPath = Join-Path $tempRoot ($Name + '.zip')
  $stream = [IO.File]::Open($zipPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
  try {
    $archive = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Create, $true)
    try {
      $manifestRows = [Collections.Generic.List[string]]::new()
      foreach ($item in $Payload) {
        $entry = $archive.CreateEntry([string]$item.Path, [IO.Compression.CompressionLevel]::NoCompression)
        if ($UnsafeLink -and [string]$item.Path -ceq 'evidence/phase-a-static-admission.json') { $entry.ExternalAttributes = [int]-1610612736 }
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes([string]$item.Content)
        $entryStream = $entry.Open()
        try { $entryStream.Write($bytes, 0, $bytes.Length) } finally { $entryStream.Dispose() }
        $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
        if ($BadManifestHash -and [string]$item.Path -ceq 'SUMMARY.md') { $hash = '0' * 64 }
        if (-not ($OmitOneManifestRecord -and [string]$item.Path -ceq 'SUMMARY.md')) { $manifestRows.Add(($hash + '  ' + [string]$item.Path)) | Out-Null }
      }
      if (-not $NoManifest) {
        $manifestEntry = $archive.CreateEntry('SHA256SUMS', [IO.Compression.CompressionLevel]::NoCompression)
        $manifestBytes = [Text.UTF8Encoding]::new($false).GetBytes(($manifestRows -join "`n") + "`n")
        $manifestStream = $manifestEntry.Open()
        try { $manifestStream.Write($manifestBytes, 0, $manifestBytes.Length) } finally { $manifestStream.Dispose() }
      }
    } finally { $archive.Dispose() }
  } finally { $stream.Dispose() }
  return $zipPath
}

function Invoke-FixtureRecovery {
  param([string]$ZipPath, [string]$Name, [string]$ExpectedDigestOverride, [string]$ExpectedRootManifestDigest = '', [int]$ExpectedRootManifestCount = 0, [string]$ExpectedNestedManifestDigest = '', [int]$ExpectedNestedManifestCount = 0)
  $digest = if ($ExpectedDigestOverride) { $ExpectedDigestOverride } else { (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant() }
  return Invoke-Sa01EvidenceRecovery -Path $ZipPath -Destination (Join-Path $tempRoot ($Name + '-output')) -ExpectedLength (Get-Item -LiteralPath $ZipPath).Length -ExpectedDigest $digest -ExpectedRootManifestSha256 $ExpectedRootManifestDigest -ExpectedRootManifestEntries $ExpectedRootManifestCount -ExpectedNestedManifestSha256 $ExpectedNestedManifestDigest -ExpectedNestedManifestEntries $ExpectedNestedManifestCount
}

function New-NestedManifestFixtureZip {
  param([string]$Name, [switch]$OmitOtherRootRecord, [switch]$ChangedNestedPayload, [switch]$RootNestedConflict, [switch]$DuplicateNestedRecord)
  $zipPath = Join-Path $tempRoot ($Name + '.zip')
  $files = [Collections.Generic.List[object]]::new()
  $files.Add([pscustomobject]@{ Path = 'SUMMARY.md'; Content = "# Historical summary`n" }) | Out-Null
  $files.Add([pscustomobject]@{ Path = 'evidence/qualification-result-final.json'; Content = '{"phase_a":{"status":"PASS","blockers":[]},"phase_b":{"status":"BLOCKED","blockers":["runtime closure incomplete"]},"phase_c":{"status":"NOT_RUN","reason":"Phase B blocked"}}' }) | Out-Null
  $files.Add([pscustomobject]@{ Path = 'evidence/qualification-result.json'; Content = '{"phase_a":{"status":"PASS"}}' }) | Out-Null
  $files.Add([pscustomobject]@{ Path = 'evidence/phase-a-static-admission.json'; Content = '{"status":"PASS","msrc":{"aggregate_unknown":0}}' }) | Out-Null
  $files.Add([pscustomobject]@{ Path = 'evidence/phase-a-readiness-gates.json'; Content = '{"ready":true}' }) | Out-Null
  $files.Add([pscustomobject]@{ Path = 'evidence/phase-b-diagnostic.json'; Content = '{"status":"BLOCKED","blockers":["runtime closure incomplete"]}' }) | Out-Null
  $files.Add([pscustomobject]@{ Path = 'evidence/phase-c-route-a.json'; Content = '{"status":"NOT_RUN","reason":"Phase B blocked"}' }) | Out-Null
  $files.Add([pscustomobject]@{ Path = 'evidence/static-module-closure.json'; Content = '{"result":"UNKNOWN"}' }) | Out-Null
  for ($index = 1; $index -le 53; $index++) {
    $path = 'evidence/input-run24-baseline/evidence/payload-{0:D3}.txt' -f $index
    $content = 'nested-payload-{0:D3}' -f $index
    if ($ChangedNestedPayload -and $index -eq 1) { $content = 'mutated-payload-{0:D3}' -f $index }
    $files.Add([pscustomobject]@{ Path = $path; Content = $content }) | Out-Null
  }
  for ($index = 1; $index -le 137; $index++) {
    $files.Add([pscustomobject]@{ Path = ('evidence/filler/file-{0:D3}.dat' -f $index); Content = ('filler-{0:D3}' -f $index) }) | Out-Null
  }
  if ($files.Count -ne 198) { throw 'nested fixture must contain exactly 198 root-manifest payload files' }
  $rootRows = [Collections.Generic.List[string]]::new()
  $nestedRows = [Collections.Generic.List[string]]::new()
  foreach ($file in $files) {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes([string]$file.Content)
    $actualHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    $rootHash = $actualHash
    if ($ChangedNestedPayload -and [string]$file.Path -ceq 'evidence/input-run24-baseline/evidence/payload-001.txt') { $rootHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.UTF8Encoding]::new($false).GetBytes('nested-payload-001'))).ToLowerInvariant() }
    if ($RootNestedConflict -and [string]$file.Path -ceq 'evidence/input-run24-baseline/evidence/payload-001.txt') { $rootHash = '0' * 64 }
    if ($OmitOtherRootRecord -and [string]$file.Path -ceq 'evidence/filler/file-001.dat') { continue }
    $rootRows.Add(($rootHash + '  ' + [string]$file.Path)) | Out-Null
    if (([string]$file.Path).StartsWith('evidence/input-run24-baseline/', [StringComparison]::Ordinal)) {
      $relative = ([string]$file.Path).Substring('evidence/input-run24-baseline/'.Length)
      $nestedHash = $actualHash
      if ($ChangedNestedPayload -and [string]$file.Path -ceq 'evidence/input-run24-baseline/evidence/payload-001.txt') { $nestedHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.UTF8Encoding]::new($false).GetBytes('nested-payload-001'))).ToLowerInvariant() }
      if ($RootNestedConflict -and [string]$file.Path -ceq 'evidence/input-run24-baseline/evidence/payload-001.txt') { $nestedHash = $actualHash }
      $nestedRows.Add(($nestedHash + '  ' + $relative)) | Out-Null
    }
  }
  if ($DuplicateNestedRecord) { $nestedRows.Insert(1, $nestedRows[0]); $nestedRows.RemoveAt($nestedRows.Count - 1) }
  $nestedBytes = [Text.UTF8Encoding]::new($false).GetBytes(($nestedRows -join "`n") + "`n")
  $rootBytes = [Text.UTF8Encoding]::new($false).GetBytes(($rootRows -join "`n") + "`n")
  $rootSha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($rootBytes)).ToLowerInvariant()
  $nestedSha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($nestedBytes)).ToLowerInvariant()
  $stream = [IO.File]::Open($zipPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
  try {
    $archive = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Create, $true)
    try {
      foreach ($file in $files) {
        $entry = $archive.CreateEntry([string]$file.Path, [IO.Compression.CompressionLevel]::NoCompression)
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes([string]$file.Content)
        $entryStream = $entry.Open()
        try { $entryStream.Write($bytes, 0, $bytes.Length) } finally { $entryStream.Dispose() }
      }
      $nestedEntry = $archive.CreateEntry('evidence/input-run24-baseline/evidence/SHA256SUMS', [IO.Compression.CompressionLevel]::NoCompression)
      $nestedStream = $nestedEntry.Open()
      try { $nestedStream.Write($nestedBytes, 0, $nestedBytes.Length) } finally { $nestedStream.Dispose() }
      $rootEntry = $archive.CreateEntry('SHA256SUMS', [IO.Compression.CompressionLevel]::NoCompression)
      $rootStream = $rootEntry.Open()
      try { $rootStream.Write($rootBytes, 0, $rootBytes.Length) } finally { $rootStream.Dispose() }
    } finally { $archive.Dispose() }
  } finally { $stream.Dispose() }
  return [pscustomobject]@{ Path = $zipPath; RootSha256 = $rootSha; RootEntries = $rootRows.Count; NestedSha256 = $nestedSha; NestedEntries = $nestedRows.Count }
}

try {
  $fullPayload = @(
    [pscustomobject]@{ Path = 'SUMMARY.md'; Content = "# Source summary`nPhase A: BLOCKED`n" },
    [pscustomobject]@{ Path = 'evidence/qualification-result-final.json'; Content = '{"phase_a":{"status":"BLOCKED","ready":false,"blockers":["window advisory UNKNOWN"]},"phase_b":{"status":"NOT_RUN","reason":"Phase A has not passed"},"phase_c":{"status":"NOT_RUN","reason":"Phase B has not passed"},"r7_b04_acceptance":"PASS_WITH_LIMITATIONS"}' },
    [pscustomobject]@{ Path = 'evidence/qualification-result.json'; Content = '{"phase_a":{"status":"BLOCKED"}}' },
    [pscustomobject]@{ Path = 'evidence/phase-a-static-admission.json'; Content = '{"status":"BLOCKED","system_dependency_closure":"PASS"}' },
    [pscustomobject]@{ Path = 'evidence/phase-a-readiness-gates.json'; Content = '{"artifact_recovery":{"status":"PASS"}}' },
    [pscustomobject]@{ Path = 'evidence/phase-b-diagnostic.json'; Content = '{"status":"NOT_RUN","reason":"Phase A has not passed"}' },
    [pscustomobject]@{ Path = 'evidence/phase-c-route-a.json'; Content = '{"status":"NOT_RUN","reason":"Phase B has not passed"}' },
    [pscustomobject]@{ Path = 'evidence/static-module-closure.json'; Content = '{"result":"PASS","modules":[]}' }
  )
  $goodZip = New-FixtureZip -Name 'good' -Payload $fullPayload
  $good = Invoke-FixtureRecovery -ZipPath $goodZip -Name 'good'
  Assert-Fixture 'valid archive, full manifest, phase files and summary recover' ($good.result -ceq 'PASS' -and $good.archive_verification -ceq 'PASS' -and $good.manifest_result -ceq 'PASS' -and $good.manifest_files_verified -eq $fullPayload.Count)
  Assert-Fixture 'phase blockers are recovered without re-running Route A' ($good.phase_a.result -ceq 'BLOCKED' -and $good.phase_b.result -ceq 'NOT_RUN' -and $good.phase_c.result -ceq 'NOT_RUN')

  $wrongDigest = Invoke-FixtureRecovery -ZipPath $goodZip -Name 'wrong-digest' -ExpectedDigestOverride ('f' * 64)
  Assert-Fixture 'wrong archive digest fails closed' ($wrongDigest.result -ceq 'BLOCKED' -and $wrongDigest.archive_verification -ceq 'BLOCKED')
  $missingFailureFields = @(@('source_summary_sha256', 'phase_a', 'phase_b', 'phase_c', 'phase_a_readiness_gates', 'root_manifest_coverage', 'nested_manifest_sha256_match', 'reconciled_payload_coverage') | Where-Object { $_ -notin $wrongDigest.PSObject.Properties.Name })
  Assert-Fixture 'failure result initializes summary and phase fields for StrictMode logging' ($missingFailureFields.Count -eq 0)

  $missingManifestZip = New-FixtureZip -Name 'missing-manifest' -Payload @([pscustomobject]@{ Path = 'SUMMARY.md'; Content = 'x' }, [pscustomobject]@{ Path = 'evidence/extra.json'; Content = '{}' }) -NoManifest
  $missingManifest = Invoke-FixtureRecovery -ZipPath $missingManifestZip -Name 'missing-manifest'
  Assert-Fixture 'missing root manifest fails closed' ($missingManifest.result -ceq 'BLOCKED' -and $missingManifest.failure -match 'SHA256SUMS')

  $badHashZip = New-FixtureZip -Name 'bad-file-hash' -Payload @([pscustomobject]@{ Path = 'SUMMARY.md'; Content = 'x' }) -BadManifestHash
  $badHash = Invoke-FixtureRecovery -ZipPath $badHashZip -Name 'bad-file-hash'
  Assert-Fixture 'payload digest mismatch fails closed' ($badHash.result -ceq 'BLOCKED' -and $badHash.failure -match 'SHA-256 mismatch')

  $unlistedZip = New-FixtureZip -Name 'unlisted-payload' -Payload @([pscustomobject]@{ Path = 'SUMMARY.md'; Content = 'x' }, [pscustomobject]@{ Path = 'evidence/extra.json'; Content = '{}' }) -OmitOneManifestRecord
  $unlisted = Invoke-FixtureRecovery -ZipPath $unlistedZip -Name 'unlisted-payload'
  Assert-Fixture 'unlisted archive payload fails full-manifest coverage' ($unlisted.result -ceq 'BLOCKED' -and $unlisted.failure -match 'uncovered archive payload')

  $unsafeZip = New-FixtureZip -Name 'unsafe-path' -Payload @([pscustomobject]@{ Path = '../outside.txt'; Content = 'x' })
  $unsafe = Invoke-FixtureRecovery -ZipPath $unsafeZip -Name 'unsafe-path'
  Assert-Fixture 'path traversal fails closed' ($unsafe.result -ceq 'BLOCKED' -and $unsafe.failure -match 'traversal|path')

  $duplicateZip = New-FixtureZip -Name 'duplicate-entry' -Payload @([pscustomobject]@{ Path = 'SUMMARY.md'; Content = 'x' }, [pscustomobject]@{ Path = 'summary.md'; Content = 'y' })
  $duplicate = Invoke-FixtureRecovery -ZipPath $duplicateZip -Name 'duplicate-entry'
  Assert-Fixture 'case-colliding archive entries fail closed' ($duplicate.result -ceq 'BLOCKED' -and $duplicate.failure -match 'duplicate|case-colliding')

  $symlinkZip = New-FixtureZip -Name 'symlink' -Payload @([pscustomobject]@{ Path = 'SUMMARY.md'; Content = 'x' }, [pscustomobject]@{ Path = 'evidence/phase-a-static-admission.json'; Content = '{}' }) -UnsafeLink
  $symlink = Invoke-FixtureRecovery -ZipPath $symlinkZip -Name 'symlink'
  Assert-Fixture 'symlink archive entry fails closed' ($symlink.result -ceq 'BLOCKED' -and $symlink.failure -match 'symlink')

  $partialPayload = @([pscustomobject]@{ Path = 'SUMMARY.md'; Content = 'present' })
  $partialZip = New-FixtureZip -Name 'partial' -Payload $partialPayload
  $partial = Invoke-FixtureRecovery -ZipPath $partialZip -Name 'partial'
  Assert-Fixture 'absent requested phase reports NOT_PRODUCED without inventing values' ($partial.result -ceq 'PASS' -and $partial.missing_expected_files -contains 'evidence/qualification-result-final.json')

  $duplicateJsonPayload = @(
    [pscustomobject]@{ Path = 'SUMMARY.md'; Content = 'x' },
    [pscustomobject]@{ Path = 'evidence/qualification-result-final.json'; Content = '{"phase_a":{"status":"PASS","status":"BLOCKED"}}' }
  )
  $duplicateJsonZip = New-FixtureZip -Name 'duplicate-json-key' -Payload $duplicateJsonPayload
  $duplicateJson = Invoke-FixtureRecovery -ZipPath $duplicateJsonZip -Name 'duplicate-json-key'
  Assert-Fixture 'duplicate JSON keys are not silently accepted' ($duplicateJson.result -ceq 'BLOCKED' -and $duplicateJson.failure -match 'duplicate JSON property')

  $nestedFixture = New-NestedManifestFixtureZip -Name 'historical-nested-shape'
  $nested = Invoke-FixtureRecovery -ZipPath $nestedFixture.Path -Name 'historical-nested-shape' -ExpectedRootManifestDigest $nestedFixture.RootSha256 -ExpectedRootManifestCount $nestedFixture.RootEntries -ExpectedNestedManifestDigest $nestedFixture.NestedSha256 -ExpectedNestedManifestCount $nestedFixture.NestedEntries
  Assert-Fixture 'historical nested layout reconciles root 198 and nested 53 entries with one root limitation' ($nested.result -ceq 'PASS_WITH_LIMITATIONS' -and $nested.root_manifest_coverage -ceq 'INCOMPLETE' -and $nested.root_manifest_files_verified -eq 198 -and $nested.nested_manifest_sha256_match -ceq 'YES' -and $nested.nested_manifest_files_verified -eq 53 -and $nested.root_uncovered_payload_count -eq 1 -and $nested.unaccounted_payload_count -eq 0 -and $nested.reconciled_payload_coverage -ceq 'PASS_WITH_LIMITATIONS')
  Assert-Fixture 'historical nested layout recovers source report, readiness gates, and exact phase blockers' ($nested.source_summary_sha256 -match '^[a-f0-9]{64}$' -and $nested.phase_a.result -ceq 'PASS' -and $nested.phase_b.exact_blockers -contains 'runtime closure incomplete' -and $nested.phase_c.result -ceq 'NOT_RUN' -and $nested.phase_a_readiness_gates.ready -eq $true)

  $wrongNestedPinFixture = New-NestedManifestFixtureZip -Name 'wrong-nested-pin'
  $wrongNestedPin = Invoke-FixtureRecovery -ZipPath $wrongNestedPinFixture.Path -Name 'wrong-nested-pin' -ExpectedRootManifestDigest $wrongNestedPinFixture.RootSha256 -ExpectedRootManifestCount $wrongNestedPinFixture.RootEntries -ExpectedNestedManifestDigest ('f' * 64) -ExpectedNestedManifestCount $wrongNestedPinFixture.NestedEntries
  Assert-Fixture 'wrong nested manifest SHA-256 pin fails closed' ($wrongNestedPin.result -ceq 'BLOCKED' -and $wrongNestedPin.nested_manifest_sha256_match -ceq 'NO')

  $otherUnaccountedFixture = New-NestedManifestFixtureZip -Name 'other-unaccounted' -OmitOtherRootRecord
  $otherUnaccounted = Invoke-FixtureRecovery -ZipPath $otherUnaccountedFixture.Path -Name 'other-unaccounted' -ExpectedRootManifestDigest $otherUnaccountedFixture.RootSha256 -ExpectedRootManifestCount $otherUnaccountedFixture.RootEntries -ExpectedNestedManifestDigest $otherUnaccountedFixture.NestedSha256 -ExpectedNestedManifestCount $otherUnaccountedFixture.NestedEntries
  Assert-Fixture 'a second root-uncovered file is not accepted as the nested-manifest exception' ($otherUnaccounted.result -ceq 'BLOCKED' -and $otherUnaccounted.failure -match 'unexpected uncovered archive payload')

  $changedNestedFixture = New-NestedManifestFixtureZip -Name 'changed-nested-payload' -ChangedNestedPayload
  $changedNested = Invoke-FixtureRecovery -ZipPath $changedNestedFixture.Path -Name 'changed-nested-payload' -ExpectedRootManifestDigest $changedNestedFixture.RootSha256 -ExpectedRootManifestCount $changedNestedFixture.RootEntries -ExpectedNestedManifestDigest $changedNestedFixture.NestedSha256 -ExpectedNestedManifestCount $changedNestedFixture.NestedEntries
  Assert-Fixture 'modified nested payload fails both recorded digest evidence and replay' ($changedNested.result -ceq 'BLOCKED' -and $changedNested.failure -match 'nested manifest SHA-256 mismatch')

  $conflictFixture = New-NestedManifestFixtureZip -Name 'root-nested-conflict' -RootNestedConflict
  $conflict = Invoke-FixtureRecovery -ZipPath $conflictFixture.Path -Name 'root-nested-conflict' -ExpectedRootManifestDigest $conflictFixture.RootSha256 -ExpectedRootManifestCount $conflictFixture.RootEntries -ExpectedNestedManifestDigest $conflictFixture.NestedSha256 -ExpectedNestedManifestCount $conflictFixture.NestedEntries
  Assert-Fixture 'different root and nested hashes for one payload are rejected' ($conflict.result -ceq 'BLOCKED' -and $conflict.failure -match 'conflicting root and Run 24 nested manifest')

  $duplicateNestedFixture = New-NestedManifestFixtureZip -Name 'duplicate-nested-path' -DuplicateNestedRecord
  $duplicateNested = Invoke-FixtureRecovery -ZipPath $duplicateNestedFixture.Path -Name 'duplicate-nested-path' -ExpectedRootManifestDigest $duplicateNestedFixture.RootSha256 -ExpectedRootManifestCount $duplicateNestedFixture.RootEntries -ExpectedNestedManifestDigest $duplicateNestedFixture.NestedSha256 -ExpectedNestedManifestCount $duplicateNestedFixture.NestedEntries
  Assert-Fixture 'duplicate nested path is rejected' ($duplicateNested.result -ceq 'BLOCKED' -and $duplicateNested.failure -match 'duplicate or case-colliding')

  Write-Output 'SA01_ROUTE_A_EVIDENCE_RECOVERY_FIXTURES=19/19_PASS'
} finally {
  $fullTemp = [IO.Path]::GetFullPath($tempRoot)
  $allowedTemp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
  if (-not $fullTemp.StartsWith($allowedTemp, [StringComparison]::OrdinalIgnoreCase) -or $fullTemp -eq $allowedTemp) { throw 'fixture cleanup target is outside the exact temp root' }
  if (Test-Path -LiteralPath $fullTemp -PathType Container) { Remove-Item -LiteralPath $fullTemp -Recurse -Force -ErrorAction Stop }
}
