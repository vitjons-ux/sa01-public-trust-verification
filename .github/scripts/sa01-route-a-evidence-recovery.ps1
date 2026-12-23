param(
  [Parameter(Mandatory = $true)][string]$ArtifactPath,
  [Parameter(Mandatory = $true)][string]$OutputDirectory,
  [long]$ExpectedBytes = 591591067,
  [string]$ExpectedSha256 = '0571f39272bdcdda0c892988b15c0f40493374ca73369a1a62d55a734dad7cc3',
  [string]$ExpectedRootManifestSha256 = '0ec219d4b67c4e93f18a3c33fb9bae518279bebc838112c0f7703e3a558e4c01',
  [int]$ExpectedRootManifestEntries = 198,
  [string]$ExpectedNestedManifestSha256 = 'b9ae52942eeeed4d935eb9c4be257eda6f8ea3b980ee656fe74dd2a2a2d67237',
  [int]$ExpectedNestedManifestEntries = 53
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-Sa01RecoverySafeText {
  param([string]$Text)
  $safe = [string]$Text -replace '[\r\n|]', ' '
  $safe = [regex]::Replace($safe, 'https?://[^\s"'']+', '<redacted-url>')
  $safe = [regex]::Replace($safe, '(?i)(token|authorization|password|secret)\s*[:=]\s*[^\s;]+', '$1=<redacted>')
  if ($safe.Length -gt 1200) { $safe = $safe.Substring(0, 1200) }
  return $safe
}

function Resolve-Sa01RecoveryArchive {
  param([Parameter(Mandatory = $true)][string]$Path)
  $fullPath = [IO.Path]::GetFullPath($Path)
  if (Test-Path -LiteralPath $fullPath -PathType Leaf) {
    $candidate = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
    if ($candidate.Extension -cne '.zip') { throw 'downloaded artifact is not a ZIP file' }
    if (($candidate.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'artifact ZIP reparse point rejected' }
    return $candidate
  }
  if (-not (Test-Path -LiteralPath $fullPath -PathType Container)) { throw 'actions/download-artifact output path is absent' }
  $archives = @(Get-ChildItem -LiteralPath $fullPath -File -Filter '*.zip' -Force -ErrorAction Stop)
  if ($archives.Count -ne 1) { throw ('artifact ZIP selection is ambiguous: found ' + $archives.Count) }
  if (($archives[0].Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'artifact ZIP reparse point rejected' }
  return $archives[0]
}

function Assert-Sa01ArchivePath {
  param([Parameter(Mandatory = $true)][string]$Path, [switch]$Directory)
  if ([string]::IsNullOrWhiteSpace($Path) -or $Path.Contains('\') -or $Path.Contains(':') -or $Path.Contains([char]0)) {
    throw 'archive path contains an empty or forbidden path form'
  }
  if ($Path.StartsWith('/') -or $Path.StartsWith('//')) { throw 'archive absolute path rejected' }
  $checked = if ($Directory) { $Path.TrimEnd('/') } else { $Path }
  if ([string]::IsNullOrWhiteSpace($checked)) { throw 'archive root entry path rejected' }
  foreach ($segment in $checked.Split('/')) {
    if ([string]::IsNullOrWhiteSpace($segment) -or $segment -ceq '.' -or $segment -ceq '..') {
      throw 'archive traversal or empty path segment rejected'
    }
    if ($segment.EndsWith(' ') -or $segment.EndsWith('.') -or $segment -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$') {
      throw 'archive path contains a Windows-reserved or ambiguous path segment'
    }
  }
}

function Get-Sa01StreamSha256 {
  param([Parameter(Mandatory = $true)][IO.Stream]$Stream)
  $sha = [Security.Cryptography.SHA256]::Create()
  try { return [Convert]::ToHexString($sha.ComputeHash($Stream)).ToLowerInvariant() }
  finally { $sha.Dispose() }
}

function Read-Sa01ZipManifest {
  param([Parameter(Mandatory = $true)][IO.Compression.ZipArchiveEntry]$Entry)
  if ($Entry.Length -gt 5000000L) { throw 'root manifest exceeds the 5 MB limit' }
  $stream = $Entry.Open()
  try {
    $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false, $true), $true, 4096, $false)
    try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
  } finally { if ($stream) { $stream.Dispose() } }
  $records = [Collections.Generic.List[object]]::new()
  $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  $manifestText = $text
  if ($manifestText.EndsWith("`n", [StringComparison]::Ordinal)) { $manifestText = $manifestText.Substring(0, $manifestText.Length - 1) }
  if ($manifestText.EndsWith("`r", [StringComparison]::Ordinal)) { $manifestText = $manifestText.Substring(0, $manifestText.Length - 1) }
  if ([string]::IsNullOrWhiteSpace($manifestText)) { throw 'root manifest is empty' }
  $manifestLines = @($manifestText -split "`n")
  foreach ($line in $manifestLines) {
    $row = $line.TrimEnd("`r")
    if ([string]::IsNullOrWhiteSpace($row)) { throw 'manifest contains an empty record' }
    if ($row -notmatch '^(?<hash>[a-f0-9]{64})  (?<path>.+)$') { throw 'manifest line does not match the pinned SHA256SUMS format' }
    $path = [string]$Matches.path
    Assert-Sa01ArchivePath -Path $path
    if (-not $seen.Add($path)) { throw 'manifest contains duplicate or case-colliding paths' }
    $records.Add([pscustomobject]@{ Path = $path; Sha256 = [string]$Matches.hash }) | Out-Null
  }
  return $records.ToArray()
}

function Test-Sa01JsonDuplicateProperties {
  param([Parameter(Mandatory = $true)][Text.Json.JsonElement]$Element, [string]$Path = '$')
  if ($Element.ValueKind -eq [Text.Json.JsonValueKind]::Object) {
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($property in $Element.EnumerateObject()) {
      if (-not $seen.Add($property.Name)) { throw ('duplicate JSON property at ' + $Path + '.' + $property.Name) }
      Test-Sa01JsonDuplicateProperties -Element $property.Value -Path ($Path + '.' + $property.Name)
    }
  } elseif ($Element.ValueKind -eq [Text.Json.JsonValueKind]::Array) {
    $index = 0
    foreach ($item in $Element.EnumerateArray()) {
      Test-Sa01JsonDuplicateProperties -Element $item -Path ($Path + '[' + $index + ']')
      $index++
    }
  }
}

function ConvertFrom-Sa01StrictJsonText {
  param([Parameter(Mandatory = $true)][string]$Text)
  $document = [Text.Json.JsonDocument]::Parse($Text)
  try { Test-Sa01JsonDuplicateProperties -Element $document.RootElement }
  finally { $document.Dispose() }
  return ConvertFrom-Json -InputObject $Text -AsHashtable -ErrorAction Stop
}

function Get-Sa01ObjectField {
  param([object]$Object, [Parameter(Mandatory = $true)][string]$Name)
  if ($null -eq $Object) { return $null }
  if ($Object -is [Collections.IDictionary]) {
    foreach ($key in $Object.Keys) { if ([string]$key -ieq $Name) { return $Object[$key] } }
  } else {
    $property = $Object.PSObject.Properties | Where-Object { $_.Name -ieq $Name } | Select-Object -First 1
    if ($property) { return $property.Value }
  }
  return $null
}

function Get-Sa01CoverageSummary {
  param([object]$Coverage)
  if ($null -eq $Coverage) { return [ordered]@{ result = 'NOT_PRODUCED' } }
  $summary = [ordered]@{}
  foreach ($field in @('result', 'coverage_rows', 'fixed', 'not_applicable', 'affected', 'unknown', 'status_conflict_count', 'unknown_module_count', 'component_count', 'complete')) {
    $value = Get-Sa01ObjectField -Object $Coverage -Name $field
    if ($null -ne $value) { $summary[$field] = $value }
  }
  return $summary
}

function Get-Sa01PhaseDisposition {
  param([object]$Result, [object]$Fallback, [string]$Name)
  $phase = Get-Sa01ObjectField -Object $Result -Name $Name
  if ($null -eq $phase) { $phase = $Fallback }
  if ($null -eq $phase) { return [ordered]@{ result = 'NOT_PRODUCED'; exact_blockers = @('phase JSON and qualification result do not contain this phase') } }
  $status = [string](Get-Sa01ObjectField -Object $phase -Name 'status')
  if ([string]::IsNullOrWhiteSpace($status)) { $status = 'NOT_PRODUCED' }
  $blockers = [Collections.Generic.List[string]]::new()
  foreach ($field in @('blockers', 'exact_blockers', 'phase_a_readiness_blockers', 'phase_b_blockers', 'phase_c_blockers', 'failure_reasons', 'errors')) {
    $items = Get-Sa01ObjectField -Object $phase -Name $field
    if ($null -ne $items) {
      foreach ($item in @($items)) {
        if ($null -ne $item -and -not [string]::IsNullOrWhiteSpace([string]$item)) { $blockers.Add((Get-Sa01RecoverySafeText -Text ([string]$item))) | Out-Null }
      }
    }
  }
  foreach ($field in @('reason', 'failure_message', 'failure_category', 'failure')) {
    $reason = Get-Sa01ObjectField -Object $phase -Name $field
    if ($null -ne $reason -and -not [string]::IsNullOrWhiteSpace([string]$reason)) { $blockers.Add((Get-Sa01RecoverySafeText -Text ($field + ': ' + [string]$reason))) | Out-Null }
  }
  return [ordered]@{ result = $status; ready = Get-Sa01ObjectField -Object $phase -Name 'ready'; exact_blockers = @($blockers.ToArray() | Select-Object -Unique) }
}

function Get-Sa01MsrcSummary {
  param([object]$PhaseA)
  $msrc = Get-Sa01ObjectField -Object $PhaseA -Name 'msrc'
  if ($null -eq $msrc) { return [ordered]@{ result = 'NOT_PRODUCED' } }
  $windows = Get-Sa01CoverageSummary -Coverage (Get-Sa01ObjectField -Object $msrc -Name 'windows_advisory_assessment')
  $sdk = Get-Sa01CoverageSummary -Coverage (Get-Sa01ObjectField -Object $msrc -Name 'sdk_product_mapping')
  $runtime = Get-Sa01CoverageSummary -Coverage (Get-Sa01ObjectField -Object $msrc -Name 'runtime_advisory_coverage')
  return [ordered]@{
    freshness = Get-Sa01ObjectField -Object $msrc -Name 'freshness'
    latest_revision = Get-Sa01ObjectField -Object $msrc -Name 'latest_revision'
    latest_revision_confirmed = Get-Sa01ObjectField -Object $msrc -Name 'latest_revision_confirmed'
    metadata_stable_before_after = Get-Sa01ObjectField -Object $msrc -Name 'metadata_stable_before_after'
    metadata_record_count = Get-Sa01ObjectField -Object $msrc -Name 'metadata_record_count'
    required_cvrf_count = Get-Sa01ObjectField -Object $msrc -Name 'required_cvrf_count'
    fetched_cvrf_count = Get-Sa01ObjectField -Object $msrc -Name 'fetched_cvrf_count'
    bound_cvrf_count = Get-Sa01ObjectField -Object $msrc -Name 'bound_cvrf_count'
    assessed_cvrf_count = Get-Sa01ObjectField -Object $msrc -Name 'assessed_cvrf_count'
    documents_complete = Get-Sa01ObjectField -Object $msrc -Name 'documents_complete'
    advisory_snapshot_complete = Get-Sa01ObjectField -Object $msrc -Name 'advisory_snapshot_complete'
    windows = $windows
    sdk = $sdk
    runtime = $runtime
    sign_tool_advisory_coverage = Get-Sa01ObjectField -Object $msrc -Name 'sign_tool_advisory_coverage'
    aggregate_unknown = Get-Sa01ObjectField -Object $msrc -Name 'aggregate_unknown'
    aggregate_affected = Get-Sa01ObjectField -Object $msrc -Name 'aggregate_affected'
  }
}

function New-Sa01RecoveryManifest {
  param([Parameter(Mandatory = $true)][string]$Root)
  $manifestPath = Join-Path $Root 'SHA256SUMS'
  $files = @(Get-ChildItem -LiteralPath $Root -File -Recurse -Force | Where-Object { $_.FullName -cne $manifestPath } | Sort-Object FullName)
  $rows = [Collections.Generic.List[string]]::new()
  foreach ($file in $files) {
    if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'compact evidence contains a reparse point' }
    $relative = $file.FullName.Substring($Root.Length).TrimStart('\', '/').Replace('\', '/')
    Assert-Sa01ArchivePath -Path $relative
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $rows.Add(($hash + '  ' + $relative)) | Out-Null
  }
  [IO.File]::WriteAllLines($manifestPath, $rows, [Text.UTF8Encoding]::new($false))
  return [ordered]@{ path = 'SHA256SUMS'; files = $files.Count; sha256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant() }
}

function Invoke-Sa01EvidenceRecovery {
  [CmdletBinding()]
  param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Destination, [long]$ExpectedLength, [string]$ExpectedDigest, [string]$ExpectedRootManifestSha256 = '', [int]$ExpectedRootManifestEntries = 0, [string]$ExpectedNestedManifestSha256 = '', [int]$ExpectedNestedManifestEntries = 0)
  $out = [ordered]@{
    result = 'BLOCKED'
    source_run_id = 51293923938
    source_job_id = 158451816875
    source_commit = 'e556b73bab836be1f734c4d89e2eef1a3d6b848d'
    source_artifact_id = 17645143989
    source_archive_bytes = $null
    source_archive_sha256 = $null
    archive_verification = 'NOT_VERIFIED'
    manifest_result = 'NOT_VERIFIED'
    manifest_path = 'SHA256SUMS'
    manifest_bytes = $null
    manifest_sha256 = $null
    manifest_entries = $null
    manifest_files_verified = 0
    root_manifest_coverage = 'NOT_VERIFIED'
    root_manifest_files_verified = 0
    nested_manifest_path = 'evidence/input-run24-baseline/evidence/SHA256SUMS'
    nested_manifest_sha256 = $null
    nested_manifest_sha256_match = 'NOT_VERIFIED'
    nested_manifest_entries = $null
    nested_manifest_files_verified = 0
    root_uncovered_payload_count = 0
    reconciled_payload_coverage = 'BLOCKED'
    unaccounted_payload_count = $null
    source_summary_sha256 = 'NOT_PRODUCED'
    phase_a = [ordered]@{ result = 'NOT_ASSESSED'; exact_blockers = @('Archive and manifest gates have not completed') }
    phase_b = [ordered]@{ result = 'NOT_ASSESSED'; exact_blockers = @('Archive and manifest gates have not completed') }
    phase_c = [ordered]@{ result = 'NOT_ASSESSED'; exact_blockers = @('Archive and manifest gates have not completed') }
    phase_a_readiness_gates = [ordered]@{ result = 'NOT_RECOVERED' }
    msrc_coverage = [ordered]@{ result = 'NOT_RECOVERED' }
    sdk_advisory_coverage = [ordered]@{ result = 'NOT_RECOVERED' }
    system_dependency_closure = [ordered]@{ result = 'NOT_RECOVERED' }
    recovered_files = @()
    missing_expected_files = @()
    failure = $null
  }
  $selectedBytes = [ordered]@{}
  try {
    if (Test-Path -LiteralPath $Destination) { throw 'compact evidence destination already exists' }
    [void][IO.Directory]::CreateDirectory($Destination)
    [void][IO.Directory]::CreateDirectory((Join-Path $Destination 'original'))
    $archiveFile = Resolve-Sa01RecoveryArchive -Path $Path
    $out.source_archive_bytes = [long]$archiveFile.Length
    $out.source_archive_sha256 = (Get-FileHash -LiteralPath $archiveFile.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($archiveFile.Length -ne $ExpectedLength) { throw 'source archive byte count does not match the authorized pin' }
    if ($out.source_archive_sha256 -cne $ExpectedDigest) { throw 'source archive SHA-256 does not match the authorized pin' }

    $zip = [IO.Compression.ZipFile]::OpenRead($archiveFile.FullName)
    try {
      if ($zip.Entries.Count -lt 2 -or $zip.Entries.Count -gt 4096) { throw 'archive entry count is outside the accepted bounds' }
      $entries = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
      $allPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
      $directoryPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
      $totalBytes = 0L
      $manifestEntry = $null
      foreach ($entry in $zip.Entries) {
        $isDirectory = $entry.FullName.EndsWith('/', [StringComparison]::Ordinal)
        Assert-Sa01ArchivePath -Path $entry.FullName -Directory:$isDirectory
        $normalizedEntryName = if ($isDirectory) { $entry.FullName.TrimEnd('/') } else { $entry.FullName }
        if (-not $allPaths.Add($normalizedEntryName)) { throw 'archive contains duplicate or case-colliding entry paths' }
        $unixMode = ([int64]$entry.ExternalAttributes -shr 16) -band 0xF000
        if ($unixMode -eq 0xA000) { throw 'archive symlink entry rejected' }
        if ($entry.Length -lt 0 -or $entry.Length -gt 100000000L) { throw 'archive entry size exceeds the 100 MB limit' }
        if ($isDirectory) { $directoryPaths.Add($normalizedEntryName) | Out-Null; continue }
        if ($directoryPaths.Contains($normalizedEntryName)) { throw 'archive file and directory path collision' }
        if (-not $isDirectory) {
          if ($entries.ContainsKey($entry.FullName)) { throw 'archive contains duplicate or case-colliding file paths' }
          $entries.Add($entry.FullName, $entry)
          $totalBytes += [long]$entry.Length
          if ($totalBytes -gt 1000000000L) { throw 'archive expanded payload exceeds the 1 GB limit' }
          if ($entry.FullName -ceq 'SHA256SUMS') {
            if ($null -ne $manifestEntry) { throw 'multiple root manifests found' }
            $manifestEntry = $entry
          }
        }
      }
      foreach ($name in $entries.Keys) {
        $parts = $name.Split('/')
        if ($parts.Count -gt 1) {
          for ($index = 1; $index -lt $parts.Count; $index++) {
            $parent = ($parts[0..($index - 1)] -join '/')
            if ($entries.ContainsKey($parent)) { throw 'archive file path is also used as a parent directory' }
          }
        }
      }
      if ($null -eq $manifestEntry) { throw 'exact root SHA256SUMS manifest is absent' }
      $out.archive_verification = 'PASS'
      $out.manifest_bytes = [long]$manifestEntry.Length
      $manifestHashStream = $manifestEntry.Open()
      try { $out.manifest_sha256 = Get-Sa01StreamSha256 -Stream $manifestHashStream }
      finally { $manifestHashStream.Dispose() }
      $manifestRecords = @(Read-Sa01ZipManifest -Entry $manifestEntry)
      $out.manifest_entries = $manifestRecords.Count
      if (-not [string]::IsNullOrWhiteSpace($ExpectedRootManifestSha256) -and $out.manifest_sha256 -cne $ExpectedRootManifestSha256) { throw 'root manifest SHA-256 does not match the authorized pin' }
      $listed = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
      foreach ($record in $manifestRecords) {
        if (-not $entries.ContainsKey([string]$record.Path)) { throw ('manifest references a missing archive entry: ' + [string]$record.Path) }
        $entry = $entries[[string]$record.Path]
        if ($entry.FullName -cne [string]$record.Path) { throw 'manifest path case does not exactly match the archive entry' }
        if (-not $listed.TryAdd([string]$record.Path, $record)) { throw 'manifest has duplicate or case-colliding paths' }
      }
      $rootUncovered = [Collections.Generic.List[string]]::new()
      foreach ($name in $entries.Keys) {
        if ($name -ceq 'SHA256SUMS') { continue }
        if (-not $listed.ContainsKey($name)) { $rootUncovered.Add($name) | Out-Null }
      }
      if ($ExpectedRootManifestEntries -gt 0 -and $manifestRecords.Count -ne $ExpectedRootManifestEntries) { throw 'root manifest entry count does not match the authorized pin' }
      $out.root_uncovered_payload_count = $rootUncovered.Count
      $out.root_manifest_coverage = if ($rootUncovered.Count -eq 0) { 'COMPLETE' } else { 'INCOMPLETE' }
      $nestedPath = 'evidence/input-run24-baseline/evidence/SHA256SUMS'
      $nestedManifestEntry = $null
      if ($entries.ContainsKey($nestedPath)) { $nestedManifestEntry = $entries[$nestedPath] }
      if ($rootUncovered.Count -gt 0) {
        if ($rootUncovered.Count -ne 1 -or $rootUncovered[0] -cne $nestedPath) { throw ('root manifest has unexpected uncovered archive payload: ' + ($rootUncovered -join ', ')) }
        if ($null -eq $nestedManifestEntry) { throw 'the sole root-uncovered path is not the expected Run 24 nested manifest' }
      }
      if ($null -ne $nestedManifestEntry) {
        $nestedStream = $nestedManifestEntry.Open()
        try { $out.nested_manifest_sha256 = Get-Sa01StreamSha256 -Stream $nestedStream }
        finally { $nestedStream.Dispose() }
        if (-not [string]::IsNullOrWhiteSpace($ExpectedNestedManifestSha256) -and $out.nested_manifest_sha256 -cne $ExpectedNestedManifestSha256) { $out.nested_manifest_sha256_match = 'NO'; throw 'Run 24 nested manifest SHA-256 does not match the authorized pin' }
        $out.nested_manifest_sha256_match = if ([string]::IsNullOrWhiteSpace($ExpectedNestedManifestSha256)) { 'UNPINNED' } else { 'YES' }
      } elseif ($rootUncovered.Count -gt 0) { throw 'Run 24 nested manifest is missing' }

      $expectedPaths = @(
        'SUMMARY.md',
        'evidence/qualification-result-final.json',
        'evidence/qualification-result.json',
        'evidence/phase-a-static-admission.json',
        'evidence/phase-a-readiness-gates.json',
        'evidence/phase-b-diagnostic.json',
        'evidence/phase-c-route-a.json',
        'evidence/static-module-closure.json'
      )
      $verifiedHashes = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
      $nestedRecords = @()
      $nestedListed = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
      if ($null -ne $nestedManifestEntry) {
        $nestedRecords = @(Read-Sa01ZipManifest -Entry $nestedManifestEntry)
        $out.nested_manifest_entries = $nestedRecords.Count
        if ($ExpectedNestedManifestEntries -gt 0 -and $nestedRecords.Count -ne $ExpectedNestedManifestEntries) { throw 'Run 24 nested manifest entry count does not match the authorized pin' }
        foreach ($record in $nestedRecords) {
          $relative = [string]$record.Path
          if (-not $relative.StartsWith('evidence/', [StringComparison]::Ordinal)) { throw ('Run 24 nested manifest path is outside its pinned evidence root: ' + $relative) }
          $archivePath = 'evidence/input-run24-baseline/' + $relative
          Assert-Sa01ArchivePath -Path $archivePath
          if (-not $entries.ContainsKey($archivePath)) { throw ('Run 24 nested manifest references a missing archive payload: ' + $archivePath) }
          if (-not $nestedListed.TryAdd($archivePath, $record)) { throw ('Run 24 nested manifest has duplicate or ambiguous paths: ' + $archivePath) }
          if ($listed.ContainsKey($archivePath) -and [string]$listed[$archivePath].Sha256 -cne [string]$record.Sha256) { throw ('conflicting root and Run 24 nested manifest SHA-256 values: ' + $archivePath) }
        }
      }
      if ($null -ne $nestedManifestEntry) {
        foreach ($archivePath in $nestedListed.Keys) {
          $record = $nestedListed[$archivePath]
          if ($verifiedHashes.ContainsKey($archivePath)) { $actualHash = $verifiedHashes[$archivePath] }
          else {
            $entry = $entries[$archivePath]
            $hashStream = $entry.Open()
            try { $actualHash = Get-Sa01StreamSha256 -Stream $hashStream }
            finally { $hashStream.Dispose() }
            $verifiedHashes[$archivePath] = $actualHash
          }
          if ($actualHash -cne [string]$record.Sha256) { throw ('Run 24 nested manifest SHA-256 mismatch for ' + $archivePath) }
          $out.nested_manifest_files_verified++
        }
      }
      foreach ($record in $manifestRecords) {
        $archivePath = [string]$record.Path
        if ($verifiedHashes.ContainsKey($archivePath)) { $actualHash = $verifiedHashes[$archivePath] }
        else {
          $entry = $entries[$archivePath]
          $hashStream = $entry.Open()
          try { $actualHash = Get-Sa01StreamSha256 -Stream $hashStream }
          finally { $hashStream.Dispose() }
          $verifiedHashes[$archivePath] = $actualHash
        }
        if ($actualHash -cne [string]$record.Sha256) { throw ('root manifest SHA-256 mismatch for ' + $archivePath) }
        $out.root_manifest_files_verified++
        $out.manifest_files_verified++
      }
      $coverageNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
      foreach ($name in $listed.Keys) { $coverageNames.Add($name) | Out-Null }
      foreach ($name in $nestedListed.Keys) { $coverageNames.Add($name) | Out-Null }
      if ($null -ne $nestedManifestEntry -and $out.nested_manifest_sha256_match -eq 'YES') { $coverageNames.Add($nestedPath) | Out-Null }
      $unaccounted = [Collections.Generic.List[string]]::new()
      foreach ($name in $entries.Keys) { if ($name -cne 'SHA256SUMS' -and -not $coverageNames.Contains($name)) { $unaccounted.Add($name) | Out-Null } }
      $out.unaccounted_payload_count = $unaccounted.Count
      if ($unaccounted.Count -gt 0) { throw ('archive has payload not covered by verified manifests: ' + ($unaccounted -join ', ')) }
      if ($rootUncovered.Count -gt 0) {
        if ($out.nested_manifest_sha256_match -cne 'YES' -or $out.nested_manifest_files_verified -ne $ExpectedNestedManifestEntries) { throw 'nested manifest reconciliation is incomplete' }
        $out.reconciled_payload_coverage = 'PASS_WITH_LIMITATIONS'
      } else { $out.reconciled_payload_coverage = 'PASS' }

      $manifestStream = $manifestEntry.Open()
      try {
        $manifestMemory = [IO.MemoryStream]::new()
        try { $manifestStream.CopyTo($manifestMemory); $selectedBytes['SHA256SUMS'] = $manifestMemory.ToArray() }
        finally { $manifestMemory.Dispose() }
      } finally { $manifestStream.Dispose() }
      if ($null -ne $nestedManifestEntry) {
        $nestedManifestStream = $nestedManifestEntry.Open()
        try { $nestedManifestMemory = [IO.MemoryStream]::new(); try { $nestedManifestStream.CopyTo($nestedManifestMemory); $selectedBytes[$nestedPath] = $nestedManifestMemory.ToArray() } finally { $nestedManifestMemory.Dispose() } }
        finally { $nestedManifestStream.Dispose() }
      }
      foreach ($record in $manifestRecords) {
        $name = [string]$record.Path
        $isSelected = $expectedPaths -ccontains $name
        if (-not $isSelected) { continue }
        $sourceEntry = $entries[$name]
        $actualHash = $verifiedHashes[$name]
        if ([long]$sourceEntry.Length -gt 10000000L) { throw ('selected evidence file exceeds the 10 MB limit: ' + $name) }
        $capture = $sourceEntry.Open()
        try {
          $memory = [IO.MemoryStream]::new()
          try { $capture.CopyTo($memory); $selectedBytes[$name] = $memory.ToArray() }
          finally { $memory.Dispose() }
        } finally { $capture.Dispose() }
        $out.recovered_files += [ordered]@{ path = $name; bytes = [long]$sourceEntry.Length; sha256 = $actualHash }
      }
      $out.recovered_files += [ordered]@{ path = 'SHA256SUMS'; bytes = [long]$out.manifest_bytes; sha256 = [string]$out.manifest_sha256; role = 'root manifest; excludes itself' }
      if ($null -ne $nestedManifestEntry) { $out.recovered_files += [ordered]@{ path = $nestedPath; bytes = [long]$nestedManifestEntry.Length; sha256 = [string]$out.nested_manifest_sha256; role = 'Run 24 nested manifest; separately pinned' } }
      if ($out.manifest_files_verified -ne $manifestRecords.Count -or ($null -ne $nestedManifestEntry -and $out.nested_manifest_files_verified -ne $nestedRecords.Count)) { throw 'manifest payload verification count mismatch' }
      $out.manifest_result = if ($out.reconciled_payload_coverage -eq 'PASS_WITH_LIMITATIONS') { 'PASS_WITH_LIMITATIONS' } else { 'PASS' }
    } finally { $zip.Dispose() }

    foreach ($name in @($selectedBytes.Keys | Sort-Object)) {
      $targetRelative = if ($name -ceq 'SUMMARY.md') { 'original/SUMMARY.md' } elseif ($name -ceq 'SHA256SUMS') { 'original/SHA256SUMS' } else { 'original/' + $name }
      $targetPath = Join-Path $Destination ($targetRelative.Replace('/', [IO.Path]::DirectorySeparatorChar))
      [void][IO.Directory]::CreateDirectory((Split-Path -Parent $targetPath))
      [IO.File]::WriteAllBytes($targetPath, [byte[]]$selectedBytes[$name])
    }
    foreach ($path in $expectedPaths) {
      if (-not $selectedBytes.Contains($path)) { $out.missing_expected_files += $path }
    }
    if (-not $selectedBytes.Contains('SUMMARY.md')) { $out.missing_expected_files += 'SUMMARY.md' }

    $finalPath = Join-Path $Destination 'original/evidence/qualification-result-final.json'
    $result = $null
    if (Test-Path -LiteralPath $finalPath -PathType Leaf) {
      $jsonBytes = [IO.File]::ReadAllBytes($finalPath)
      $jsonText = [Text.UTF8Encoding]::new($false, $true).GetString($jsonBytes)
      $result = ConvertFrom-Sa01StrictJsonText -Text $jsonText
    } elseif (Test-Path -LiteralPath (Join-Path $Destination 'original/evidence/qualification-result.json') -PathType Leaf) {
      $fallbackText = [IO.File]::ReadAllText((Join-Path $Destination 'original/evidence/qualification-result.json'), [Text.UTF8Encoding]::new($false, $true))
      $result = ConvertFrom-Sa01StrictJsonText -Text $fallbackText
    }
    $phaseA = Get-Sa01PhaseDisposition -Result $result -Fallback $(if (Test-Path -LiteralPath (Join-Path $Destination 'original/evidence/phase-a-static-admission.json')) { ConvertFrom-Sa01StrictJsonText -Text ([IO.File]::ReadAllText((Join-Path $Destination 'original/evidence/phase-a-static-admission.json'), [Text.UTF8Encoding]::new($false, $true))) } else { $null }) -Name 'phase_a'
    $phaseB = Get-Sa01PhaseDisposition -Result $result -Fallback $(if (Test-Path -LiteralPath (Join-Path $Destination 'original/evidence/phase-b-diagnostic.json')) { ConvertFrom-Sa01StrictJsonText -Text ([IO.File]::ReadAllText((Join-Path $Destination 'original/evidence/phase-b-diagnostic.json'), [Text.UTF8Encoding]::new($false, $true))) } else { $null }) -Name 'phase_b'
    $phaseC = Get-Sa01PhaseDisposition -Result $result -Fallback $(if (Test-Path -LiteralPath (Join-Path $Destination 'original/evidence/phase-c-route-a.json')) { ConvertFrom-Sa01StrictJsonText -Text ([IO.File]::ReadAllText((Join-Path $Destination 'original/evidence/phase-c-route-a.json'), [Text.UTF8Encoding]::new($false, $true))) } else { $null }) -Name 'phase_c'
    $phaseAObject = Get-Sa01ObjectField -Object $result -Name 'phase_a'
    if ($null -eq $phaseAObject -and (Test-Path -LiteralPath (Join-Path $Destination 'original/evidence/phase-a-static-admission.json'))) { $phaseAObject = ConvertFrom-Sa01StrictJsonText -Text ([IO.File]::ReadAllText((Join-Path $Destination 'original/evidence/phase-a-static-admission.json'), [Text.UTF8Encoding]::new($false, $true))) }
    $readinessPath = Join-Path $Destination 'original/evidence/phase-a-readiness-gates.json'
    $readinessGates = if (Test-Path -LiteralPath $readinessPath -PathType Leaf) { ConvertFrom-Sa01StrictJsonText -Text ([IO.File]::ReadAllText($readinessPath, [Text.UTF8Encoding]::new($false, $true))) } else { [ordered]@{ result = 'NOT_PRODUCED' } }
    $msrc = Get-Sa01MsrcSummary -PhaseA $phaseAObject
    $systemClosure = [ordered]@{
      result = Get-Sa01ObjectField -Object $phaseAObject -Name 'system_dependency_closure'
      evidence_sha256 = Get-Sa01ObjectField -Object $phaseAObject -Name 'system_dependency_evidence_sha256'
      module_count = Get-Sa01ObjectField -Object $phaseAObject -Name 'system_dependency_module_count'
      physical_file_count = Get-Sa01ObjectField -Object $phaseAObject -Name 'system_dependency_physical_file_count'
      api_set_contract_count = Get-Sa01ObjectField -Object $phaseAObject -Name 'system_dependency_api_set_contract_count'
      cycle_count = Get-Sa01ObjectField -Object $phaseAObject -Name 'system_dependency_cycle_count'
      unresolved_required = Get-Sa01ObjectField -Object $phaseAObject -Name 'system_dependency_unresolved_required'
      unresolved_delay = Get-Sa01ObjectField -Object $phaseAObject -Name 'system_dependency_unresolved_delay'
      unknown = Get-Sa01ObjectField -Object $phaseAObject -Name 'system_dependency_unknown'
    }
    $disposition = [ordered]@{
      source_run_id = 51293923938
      source_job_id = 158451816875
      source_commit = 'e556b73bab836be1f734c4d89e2eef1a3d6b848d'
      source_artifact_id = 17645143989
      source_archive_bytes = $out.source_archive_bytes
      source_archive_sha256 = $out.source_archive_sha256
      source_archive_url = 'https://github.com/vitjons-ux/sa01-public-trust-verification/actions/runs/51293923938/artifacts/17645143989'
      archive_verification = $out.archive_verification
      manifest_verification = $out.manifest_result
      source_manifest_path = 'SHA256SUMS'
      source_manifest_sha256 = $out.manifest_sha256
      source_manifest_entries = $out.manifest_entries
      source_manifest_files_verified = $out.manifest_files_verified
      root_manifest_coverage = $out.root_manifest_coverage
      root_manifest_files_verified = $out.root_manifest_files_verified
      root_uncovered_payload_count = $out.root_uncovered_payload_count
      nested_manifest_path = $out.nested_manifest_path
      nested_manifest_sha256 = $out.nested_manifest_sha256
      nested_manifest_sha256_match = $out.nested_manifest_sha256_match
      nested_manifest_entries = $out.nested_manifest_entries
      nested_manifest_files_verified = $out.nested_manifest_files_verified
      unaccounted_payload_count = $out.unaccounted_payload_count
      reconciled_payload_coverage = $out.reconciled_payload_coverage
      source_summary_sha256 = if ($selectedBytes.Contains('SUMMARY.md')) { (Get-FileHash -LiteralPath (Join-Path $Destination 'original/SUMMARY.md') -Algorithm SHA256).Hash.ToLowerInvariant() } else { 'NOT_PRODUCED' }
      phase_a = $phaseA
      phase_a_readiness_gates = $readinessGates
      phase_b = $phaseB
      phase_c = $phaseC
      msrc_coverage = $msrc
      sdk_advisory_coverage = Get-Sa01ObjectField -Object $msrc -Name 'sdk'
      system_dependency_closure = $systemClosure
      missing_expected_files = @($out.missing_expected_files | Select-Object -Unique)
      production_authorization = 'NOT_GRANTED'
      overall_route_a = if ($phaseC.result -eq 'PASS_WITH_LIMITATIONS') { 'PASS_WITH_LIMITATIONS' } else { 'BLOCKED' }
    }
    $out.result = if ($out.reconciled_payload_coverage -eq 'PASS_WITH_LIMITATIONS') { 'PASS_WITH_LIMITATIONS' } else { 'PASS' }
    $out.phase_a = $phaseA
    $out.phase_b = $phaseB
    $out.phase_c = $phaseC
    $out.phase_a_readiness_gates = $readinessGates
    $out.msrc_coverage = $msrc
    $out.sdk_advisory_coverage = $disposition.sdk_advisory_coverage
    $out.system_dependency_closure = $systemClosure
    $out.source_summary_sha256 = $disposition.source_summary_sha256
    $out.disposition = $disposition
    $compactJson = ConvertTo-Json -InputObject $disposition -Depth 20
    [IO.File]::WriteAllText((Join-Path $Destination 'evidence-recovery-summary.json'), $compactJson + "`n", [Text.UTF8Encoding]::new($false))
    $report = [Collections.Generic.List[string]]::new()
    $report.Add('# FAST-SA01 Route A evidence recovery 22') | Out-Null
    $report.Add('') | Out-Null
    $report.Add('SOURCE_RUN=51293923938') | Out-Null
    $report.Add('SOURCE_JOB=158451816875') | Out-Null
    $report.Add('SOURCE_COMMIT=e556b73bab836be1f734c4d89e2eef1a3d6b848d') | Out-Null
    $report.Add(('SOURCE_ARTIFACT_BYTES=' + $out.source_archive_bytes)) | Out-Null
    $report.Add(('SOURCE_ARTIFACT_SHA256=' + $out.source_archive_sha256)) | Out-Null
    $report.Add(('ARCHIVE_VERIFICATION=' + $out.archive_verification)) | Out-Null
    $report.Add(('MANIFEST_VERIFICATION=' + $out.manifest_result)) | Out-Null
    $report.Add(('SOURCE_MANIFEST_SHA256=' + $out.manifest_sha256)) | Out-Null
    $report.Add(('ROOT_MANIFEST_COVERAGE=' + $out.root_manifest_coverage)) | Out-Null
    $report.Add(('ROOT_MANIFEST_FILES_VERIFIED=' + $out.root_manifest_files_verified)) | Out-Null
    $report.Add(('NESTED_MANIFEST_SHA256_MATCH=' + $out.nested_manifest_sha256_match)) | Out-Null
    $report.Add(('NESTED_MANIFEST_FILES_VERIFIED=' + $out.nested_manifest_files_verified)) | Out-Null
    $report.Add(('UNACCOUNTED_PAYLOAD_COUNT=' + $out.unaccounted_payload_count)) | Out-Null
    $report.Add(('RECONCILED_PAYLOAD_COVERAGE=' + $out.reconciled_payload_coverage)) | Out-Null
    $report.Add(('PHASE_A_READINESS_GATES=' + (ConvertTo-Json -InputObject $readinessGates -Compress -Depth 12))) | Out-Null
    foreach ($phaseName in @('phase_a', 'phase_b', 'phase_c')) {
      $phase = $disposition[$phaseName]
      $report.Add('') | Out-Null
      $report.Add(($phaseName.ToUpperInvariant() + '_RESULT=' + [string]$phase.result)) | Out-Null
      if (@($phase.exact_blockers).Count -eq 0) { $report.Add($phaseName.ToUpperInvariant() + '_EXACT_BLOCKERS=None recorded') | Out-Null }
      else { foreach ($blocker in @($phase.exact_blockers)) { $report.Add(($phaseName.ToUpperInvariant() + '_EXACT_BLOCKER=' + [string]$blocker)) | Out-Null } }
    }
    $report.Add('') | Out-Null
    $report.Add(('MSRC_COVERAGE=' + (ConvertTo-Json -InputObject $msrc -Compress -Depth 12))) | Out-Null
    $report.Add(('SDK_ADVISORY_COVERAGE=' + (ConvertTo-Json -InputObject $disposition.sdk_advisory_coverage -Compress -Depth 12))) | Out-Null
    $report.Add(('SYSTEM_DEPENDENCY_CLOSURE=' + (ConvertTo-Json -InputObject $systemClosure -Compress -Depth 12))) | Out-Null
    $report.Add(('MISSING_EXPECTED_FILES=' + (@($disposition.missing_expected_files) -join ','))) | Out-Null
    $report.Add(('NEXT_MINIMAL_CORRECTION=' + $(if (@($phaseA.exact_blockers).Count -gt 0) { 'Resolve only the recorded Phase A blockers; no later phase can be accepted before Phase A passes.' } elseif (@($phaseB.exact_blockers).Count -gt 0) { 'Resolve only the recorded Phase B blockers; keep Phase C gated.' } elseif (@($phaseC.exact_blockers).Count -gt 0) { 'Resolve only the recorded Phase C blockers.' } else { 'No correction inferred; review the recovered final qualification result and report.' }))) | Out-Null
    [IO.File]::WriteAllLines((Join-Path $Destination 'recovery-report.md'), $report, [Text.UTF8Encoding]::new($false))
    $compactManifest = New-Sa01RecoveryManifest -Root $Destination
    $out.compact_manifest_sha256 = $compactManifest.sha256
    $out.compact_manifest_files = $compactManifest.files
    return [pscustomobject]$out
  } catch {
    $out.failure = Get-Sa01RecoverySafeText -Text ($_.Exception.GetType().Name + ': ' + $_.Exception.Message)
    if ($out.archive_verification -cne 'PASS') { $out.archive_verification = 'BLOCKED' }
    if ($out.manifest_result -cne 'PASS' -and $null -ne $out.manifest_bytes) { $out.manifest_result = 'BLOCKED' }
    if (-not (Test-Path -LiteralPath $Destination -PathType Container)) { [void][IO.Directory]::CreateDirectory($Destination) }
    if (Test-Path -LiteralPath $Destination -PathType Container) {
      $fallback = ConvertTo-Json -InputObject $out -Depth 16
      [IO.File]::WriteAllText((Join-Path $Destination 'evidence-recovery-summary.json'), $fallback + "`n", [Text.UTF8Encoding]::new($false))
      [IO.File]::WriteAllText((Join-Path $Destination 'recovery-report.md'), ('ARCHIVE_VERIFICATION=BLOCKED' + "`n" + 'FAILURE=' + [string]$out.failure + "`n"), [Text.UTF8Encoding]::new($false))
      try { $compactManifest = New-Sa01RecoveryManifest -Root $Destination; $out.compact_manifest_sha256 = $compactManifest.sha256; $out.compact_manifest_files = $compactManifest.files } catch {}
    }
    return [pscustomobject]$out
  }
}

if ($MyInvocation.InvocationName -cne '.') {
  $resolvedOutput = [IO.Path]::GetFullPath($OutputDirectory)
  $result = Invoke-Sa01EvidenceRecovery -Path $ArtifactPath -Destination $resolvedOutput -ExpectedLength $ExpectedBytes -ExpectedDigest $ExpectedSha256 -ExpectedRootManifestSha256 $ExpectedRootManifestSha256 -ExpectedRootManifestEntries $ExpectedRootManifestEntries -ExpectedNestedManifestSha256 $ExpectedNestedManifestSha256 -ExpectedNestedManifestEntries $ExpectedNestedManifestEntries
  foreach ($field in @('result', 'archive_verification', 'manifest_result', 'source_archive_bytes', 'source_archive_sha256', 'manifest_sha256', 'manifest_entries', 'manifest_files_verified', 'root_manifest_coverage', 'root_manifest_files_verified', 'nested_manifest_sha256', 'nested_manifest_sha256_match', 'nested_manifest_entries', 'nested_manifest_files_verified', 'root_uncovered_payload_count', 'unaccounted_payload_count', 'reconciled_payload_coverage', 'source_summary_sha256', 'compact_manifest_sha256', 'compact_manifest_files')) {
    $value = Get-Sa01ObjectField -Object $result -Name $field
    $label = switch ($field) { 'result' { 'RECOVERY_RESULT' } 'manifest_result' { 'MANIFEST_VERIFICATION' } 'source_summary_sha256' { 'SOURCE_REPORT_SHA256' } default { $field.ToUpperInvariant() } }
    Write-Output ($label + '=' + [string]$value)
  }
  Write-Output ('NESTED_MANIFEST_PATH=' + [string]$result.nested_manifest_path)
  foreach ($phaseName in @('phase_a', 'phase_b', 'phase_c')) {
    $phase = Get-Sa01ObjectField -Object $result -Name $phaseName
    if ($null -eq $phase) { Write-Output ($phaseName.ToUpperInvariant() + '_RESULT=NOT_PRODUCED'); continue }
    Write-Output ($phaseName.ToUpperInvariant() + '_RESULT=' + [string]$phase.result)
    if (@($phase.exact_blockers).Count -eq 0) { Write-Output ($phaseName.ToUpperInvariant() + '_EXACT_BLOCKERS=None recorded') }
    else { foreach ($blocker in @($phase.exact_blockers)) { Write-Output ($phaseName.ToUpperInvariant() + '_EXACT_BLOCKER=' + [string]$blocker) } }
  }
  Write-Output ('MSRC_COVERAGE=' + (ConvertTo-Json -InputObject (Get-Sa01ObjectField -Object $result -Name 'msrc_coverage') -Compress -Depth 12))
  Write-Output ('SDK_ADVISORY_COVERAGE=' + (ConvertTo-Json -InputObject (Get-Sa01ObjectField -Object $result -Name 'sdk_advisory_coverage') -Compress -Depth 12))
  Write-Output ('SYSTEM_DEPENDENCY_CLOSURE=' + (ConvertTo-Json -InputObject (Get-Sa01ObjectField -Object $result -Name 'system_dependency_closure') -Compress -Depth 12))
  Write-Output ('PHASE_A_READINESS_GATES=' + (ConvertTo-Json -InputObject (Get-Sa01ObjectField -Object $result -Name 'phase_a_readiness_gates') -Compress -Depth 12))
  Write-Output ('MISSING_EXPECTED_FILES=' + (@(Get-Sa01ObjectField -Object $result -Name 'missing_expected_files') -join ','))
  $phaseAResult = Get-Sa01ObjectField -Object $result -Name 'phase_a'
  $phaseBResult = Get-Sa01ObjectField -Object $result -Name 'phase_b'
  $phaseCResult = Get-Sa01ObjectField -Object $result -Name 'phase_c'
  $nextCorrection = if ($phaseAResult -and @($phaseAResult.exact_blockers).Count -gt 0) { 'Resolve only the recorded Phase A blockers; no later phase can be accepted before Phase A passes.' } elseif ($phaseBResult -and @($phaseBResult.exact_blockers).Count -gt 0) { 'Resolve only the recorded Phase B blockers; keep Phase C gated.' } elseif ($phaseCResult -and @($phaseCResult.exact_blockers).Count -gt 0) { 'Resolve only the recorded Phase C blockers.' } else { 'No correction inferred; review the recovered final qualification result and report.' }
  Write-Output ('NEXT_MINIMAL_CORRECTION=' + $nextCorrection)
  Write-Output ('FAILURE=' + [string](Get-Sa01ObjectField -Object $result -Name 'failure'))
  Write-Output ('SOURCE_ARCHIVE_URL=https://github.com/vitjons-ux/sa01-public-trust-verification/actions/runs/51293923938/artifacts/17645143989')
  $reportPath = Join-Path $resolvedOutput 'recovery-report.md'
  if (Test-Path -LiteralPath $reportPath -PathType Leaf) { Get-Content -LiteralPath $reportPath | Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -ErrorAction SilentlyContinue }
  if ($env:GITHUB_OUTPUT) {
    Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value ('result=' + [string]$result.result)
    Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value ('archive_verification=' + [string]$result.archive_verification)
    Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value ('manifest_result=' + [string]$result.manifest_result)
    Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value ('source_report_sha256=' + [string]$result.source_summary_sha256)
    foreach ($field in @('root_manifest_coverage', 'root_manifest_files_verified', 'nested_manifest_sha256_match', 'nested_manifest_files_verified', 'unaccounted_payload_count', 'reconciled_payload_coverage')) { Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value ($field + '=' + [string](Get-Sa01ObjectField -Object $result -Name $field)) }
    foreach ($phaseName in @('phase_a', 'phase_b', 'phase_c')) {
      $phaseValue = Get-Sa01ObjectField -Object $result -Name $phaseName
      $phaseStatus = if ($phaseValue) { [string]$phaseValue.result } else { 'NOT_PRODUCED' }
      Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value ($phaseName + '=' + $phaseStatus)
    }
  }
  if ([string]$result.result -cnotin @('PASS', 'PASS_WITH_LIMITATIONS') -or [string]$result.manifest_result -cnotin @('PASS', 'PASS_WITH_LIMITATIONS') -or [string]$result.reconciled_payload_coverage -cnotin @('PASS', 'PASS_WITH_LIMITATIONS')) { exit 1 }
}
