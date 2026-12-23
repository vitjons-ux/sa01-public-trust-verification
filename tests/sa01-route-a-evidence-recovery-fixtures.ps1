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
  param([string]$ZipPath, [string]$Name, [string]$ExpectedDigestOverride)
  $digest = if ($ExpectedDigestOverride) { $ExpectedDigestOverride } else { (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant() }
  return Invoke-Sa01EvidenceRecovery -Path $ZipPath -Destination (Join-Path $tempRoot ($Name + '-output')) -ExpectedLength (Get-Item -LiteralPath $ZipPath).Length -ExpectedDigest $digest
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

  $missingManifestZip = New-FixtureZip -Name 'missing-manifest' -Payload @([pscustomobject]@{ Path = 'SUMMARY.md'; Content = 'x' }, [pscustomobject]@{ Path = 'evidence/extra.json'; Content = '{}' }) -NoManifest
  $missingManifest = Invoke-FixtureRecovery -ZipPath $missingManifestZip -Name 'missing-manifest'
  Assert-Fixture 'missing root manifest fails closed' ($missingManifest.result -ceq 'BLOCKED' -and $missingManifest.failure -match 'SHA256SUMS')

  $badHashZip = New-FixtureZip -Name 'bad-file-hash' -Payload @([pscustomobject]@{ Path = 'SUMMARY.md'; Content = 'x' }) -BadManifestHash
  $badHash = Invoke-FixtureRecovery -ZipPath $badHashZip -Name 'bad-file-hash'
  Assert-Fixture 'payload digest mismatch fails closed' ($badHash.result -ceq 'BLOCKED' -and $badHash.failure -match 'SHA-256 mismatch')

  $unlistedZip = New-FixtureZip -Name 'unlisted-payload' -Payload @([pscustomobject]@{ Path = 'SUMMARY.md'; Content = 'x' }, [pscustomobject]@{ Path = 'evidence/extra.json'; Content = '{}' }) -OmitOneManifestRecord
  $unlisted = Invoke-FixtureRecovery -ZipPath $unlistedZip -Name 'unlisted-payload'
  Assert-Fixture 'unlisted archive payload fails full-manifest coverage' ($unlisted.result -ceq 'BLOCKED' -and $unlisted.failure -match 'not completely cover|not covered')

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

  Write-Output 'SA01_ROUTE_A_EVIDENCE_RECOVERY_FIXTURES=10/10_PASS'
} finally {
  $fullTemp = [IO.Path]::GetFullPath($tempRoot)
  $allowedTemp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
  if (-not $fullTemp.StartsWith($allowedTemp, [StringComparison]::OrdinalIgnoreCase) -or $fullTemp -eq $allowedTemp) { throw 'fixture cleanup target is outside the exact temp root' }
  if (Test-Path -LiteralPath $fullTemp -PathType Container) { Remove-Item -LiteralPath $fullTemp -Recurse -Force -ErrorAction Stop }
}
