function ConvertTo-SafeZipPath {
  param([Parameter(Mandatory=$true)][string]$Name)
  $n=$Name.Replace([char]92,[char]47)
  if([string]::IsNullOrWhiteSpace($n) -or $n.StartsWith('/') -or $n.Contains(':') -or $n.Contains([char]0) -or $n.Length -gt 1024){throw 'unsafe ZIP path'}
  foreach($part in $n.TrimEnd('/').Split('/')){
    $stem=$part.Split('.')[0].TrimEnd(' ','.')
    if([string]::IsNullOrWhiteSpace($part) -or $part -in @('.','..') -or $part.EndsWith('.') -or $part.EndsWith(' ') -or $part.Length -gt 255 -or $stem -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$'){throw 'unsafe ZIP path segment'}
  }
  return $n
}

function Resolve-ExpectedArtifactZip {
  param([Parameter(Mandatory=$true)][string]$Directory,[Parameter(Mandatory=$true)][string]$ExpectedSha256,[long]$MaximumBytes=100000000)
  if($ExpectedSha256 -notmatch '^[A-Fa-f0-9]{64}$'){throw 'invalid expected ZIP digest'}
  if(-not(Test-Path -LiteralPath $Directory -PathType Container)){throw 'artifact ZIP directory missing'}
  $archives=@(Get-ChildItem -LiteralPath $Directory -Filter '*.zip' -File -Recurse -Force -ErrorAction Stop)
  if($archives.Count -eq 0){throw 'artifact ZIP missing'}
  $matches=[System.Collections.Generic.List[object]]::new()
  foreach($archive in $archives){
    if(($archive.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'artifact ZIP reparse point rejected'}
    if($archive.Length -gt $MaximumBytes){throw 'artifact ZIP size limit'}
    $hash=(Get-FileHash -LiteralPath $archive.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if($hash -eq $ExpectedSha256.ToLowerInvariant()){$matches.Add($archive)|Out-Null}
  }
  if($matches.Count -eq 0){throw 'no artifact ZIP matches expected SHA-256'}
  if($matches.Count -ne 1){throw 'ambiguous artifact ZIP digest match'}
  return $matches[0]
}

function Get-MsrcRecords {
  param([Parameter(Mandatory=$true)][object]$Response,[Parameter(Mandatory=$true)][ValidateSet('2.0','3.0')][string]$ApiVersion,[DateTimeOffset]$NowUtc=[DateTimeOffset]::UtcNow)
  $collection=$null;$shape=$null
  if($ApiVersion -eq '2.0'){
    $prop=@($Response.PSObject.Properties|Where-Object{$_.Name -ieq 'Value'})|Select-Object -First 1
    if(-not $prop){throw 'MSRC v2.0 response.Value missing'}
    $collection=$prop.Value;$shape='v2.0-response-Value-array'
  }else{
    if($Response -is [System.Array]){$collection=$Response;$shape='v3.0-response-root-array'}
    else{
      $prop=@($Response.PSObject.Properties|Where-Object{$_.Name -ieq 'value'})|Select-Object -First 1
      if(-not $prop){throw 'MSRC v3.0 response schema missing array'}
      $collection=$prop.Value;$shape='v3.0-OData-envelope-value-array'
    }
  }
  if($collection -isnot [System.Array] -or @($collection).Count -eq 0){throw 'MSRC response record array missing or empty'}
  $rows=@($collection);$seen=@{}
  foreach($row in $rows){
    if($null -eq $row){throw 'MSRC null record'}
    $id=[string]$row.ID;$initial=[string]$row.InitialReleaseDate;$current=[string]$row.CurrentReleaseDate;$cvrf=[string]$row.CvrfUrl
    if([string]::IsNullOrWhiteSpace($id)){throw 'MSRC record ID missing'}
    if($seen.ContainsKey($id)){throw ('MSRC duplicate record ID '+$id)};$seen[$id]=$true
    if($row.InitialReleaseDate -isnot [string] -or $row.CurrentReleaseDate -isnot [string]){throw ('MSRC release dates must retain their original JSON string types for '+$id)}
    $initialDate=[DateTimeOffset]::MinValue;$currentDate=[DateTimeOffset]::MinValue
    $utcPattern='^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z$'
    if($initial -notmatch $utcPattern -or -not [DateTimeOffset]::TryParse($initial,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$initialDate) -or $initialDate.Offset -ne [TimeSpan]::Zero){throw ('MSRC InitialReleaseDate must be a valid UTC Z timestamp for '+$id)}
    if($current -notmatch $utcPattern -or -not [DateTimeOffset]::TryParse($current,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$currentDate) -or $currentDate.Offset -ne [TimeSpan]::Zero){throw ('MSRC CurrentReleaseDate must be a valid UTC Z timestamp for '+$id)}
    if($currentDate -lt $initialDate -and $current -cnotin @('1753-01-01T00:00:00Z','1601-01-01T00:00:00Z')){throw ('MSRC CurrentReleaseDate precedes InitialReleaseDate for '+$id)}
    if($initialDate -gt $NowUtc.AddMinutes(5) -or $currentDate -gt $NowUtc.AddMinutes(5)){throw ('MSRC release date is in the future for '+$id)}
    $uri=$null
    if(-not [uri]::TryCreate($cvrf,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -ne 'https' -or $uri.Host -ne 'api.msrc.microsoft.com'){throw ('MSRC CvrfUrl missing or untrusted for '+$id)}
  }
  return [pscustomobject]@{ApiVersion=$ApiVersion;Schema=$shape;Records=$rows}
}

function ConvertFrom-MsrcJsonResponse {
  param([Parameter(Mandatory=$true)][string]$Json)
  $convertCommand=Get-Command ConvertFrom-Json -ErrorAction Stop
  if($convertCommand.Parameters.ContainsKey('DateKind')){
    return [pscustomobject]@{Data=(ConvertFrom-Json -InputObject $Json -DateKind String -ErrorAction Stop);Mode='ConvertFrom-Json -DateKind String'}
  }
  $data=ConvertFrom-Json -InputObject $Json -ErrorAction Stop
  $document=[System.Text.Json.JsonDocument]::Parse($Json)
  try{
    $root=$document.RootElement;$rows=$null
    if($root.ValueKind -eq [System.Text.Json.JsonValueKind]::Array){$rows=$root}
    elseif($root.ValueKind -eq [System.Text.Json.JsonValueKind]::Object){$rows=$root.GetProperty('value')}
    if($null -eq $rows -or $rows.ValueKind -ne [System.Text.Json.JsonValueKind]::Array){throw 'MSRC raw JSON record array missing'}
    $parsedRows=if($data -is [System.Array]){@($data)}else{@($data.value)}
    if($parsedRows.Count -ne $rows.GetArrayLength()){throw 'MSRC raw JSON and parsed row counts differ'}
    for($i=0;$i -lt $parsedRows.Count;$i++){
      $rawRow=$rows[$i]
      foreach($field in @('InitialReleaseDate','CurrentReleaseDate')){
        $rawValue=$rawRow.GetProperty($field)
        if($rawValue.ValueKind -eq [System.Text.Json.JsonValueKind]::String){$parsedRows[$i].$field=$rawValue.GetString()}
        else{$parsedRows[$i].$field=[pscustomobject]@{JsonValueKind=[string]$rawValue.ValueKind}}
      }
    }
    return [pscustomobject]@{Data=$data;Mode='System.Text.Json raw timestamp restoration'}
  }finally{$document.Dispose()}
}

function Get-MsrcSnapshotFreshness {
  param([string]$ResponseDateUtc,[string]$InitialReleaseDate,[string]$CurrentReleaseDate,[DateTimeOffset]$NowUtc=[DateTimeOffset]::UtcNow,[double]$MaximumAgeMinutes=1445.0)
  $snapshot=Get-TextSnapshotFreshness -ResponseDateUtc $ResponseDateUtc -NowUtc $NowUtc -MaximumAgeMinutes $MaximumAgeMinutes
  $initial=[DateTimeOffset]::MinValue;$current=[DateTimeOffset]::MinValue
  $pattern='^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z$'
  if($InitialReleaseDate -notmatch $pattern -or -not [DateTimeOffset]::TryParse($InitialReleaseDate,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$initial) -or $CurrentReleaseDate -notmatch $pattern -or -not [DateTimeOffset]::TryParse($CurrentReleaseDate,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$current) -or $current -lt $initial -or $initial -gt $NowUtc.AddMinutes(5) -or $current -gt $NowUtc.AddMinutes(5)){
    return [pscustomobject]@{Result='BLOCKED';SnapshotAgeMinutes=$snapshot.AgeMinutes;RevisionAgeMinutes=$null;Rationale='MSRC revision dates are missing, invalid, future, or inconsistent'}
  }
  if($snapshot.Result -ne 'PASS'){return [pscustomobject]@{Result='BLOCKED';SnapshotAgeMinutes=$snapshot.AgeMinutes;RevisionAgeMinutes=[Math]::Round(($NowUtc-$current).TotalMinutes,2);Rationale=$snapshot.Rationale}}
  return [pscustomobject]@{Result='PASS';SnapshotAgeMinutes=$snapshot.AgeMinutes;RevisionAgeMinutes=[Math]::Round(($NowUtc-$current).TotalMinutes,2);Rationale='MSRC data retrieval is fresh; publication revision age is recorded separately'}
}

function Get-MsrcCurrentRelease {
  param([Parameter(Mandatory=$true)][object[]]$Records,[Parameter(Mandatory=$true)][string]$CurrentMonth)
  if($CurrentMonth -notmatch '^\d{4}-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$' -or $null -eq $Records -or @($Records).Count -eq 0){throw 'MSRC current release selection inputs are invalid'}
  $current=@($Records|Where-Object{[string]$_.ID -ceq $CurrentMonth})
  if($current.Count -ne 1){throw 'MSRC current-month release is missing or ambiguous'}
  if([string]$current[0].CurrentReleaseDate -cin @('1753-01-01T00:00:00Z','1601-01-01T00:00:00Z')){throw 'MSRC selected current-month release has an uninitialized CurrentReleaseDate sentinel'}
  $dated=@($Records|Where-Object{[string]$_.CurrentReleaseDate -cnotin @('1753-01-01T00:00:00Z','1601-01-01T00:00:00Z')}|ForEach-Object{[pscustomobject]@{ID=[string]$_.ID;Date=[DateTimeOffset]::Parse([string]$_.CurrentReleaseDate,[Globalization.CultureInfo]::InvariantCulture)}})
  if($dated.Count -eq 0){throw 'MSRC complete metadata set has no dated revisions'}
  $currentMonthDate=[DateTime]::ParseExact($CurrentMonth,'yyyy-MMM',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None)
  $latestDate=($dated|Measure-Object -Property Date -Maximum).Maximum
  $currentDate=[DateTimeOffset]::Parse([string]$current[0].CurrentReleaseDate,[Globalization.CultureInfo]::InvariantCulture)
  if($currentDate -ne $latestDate){throw 'MSRC current-month release is older than the latest published metadata revision'}
  $laterMonthRecords=[Collections.Generic.List[string]]::new()
  foreach($row in $dated){
    $revisionId=[string]$row.ID;$yearFirst=[regex]::Match($revisionId,'^(?<year>\d{4})-(?<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)(?:-[A-Z])?$');$monthFirst=[regex]::Match($revisionId,'^(?<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-(?<year>\d{4})$')
    if($yearFirst.Success){$rowMonthText=$yearFirst.Groups['year'].Value+'-'+$yearFirst.Groups['month'].Value;$rowMonthDate=[DateTime]::ParseExact($rowMonthText,'yyyy-MMM',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None)}
    elseif($monthFirst.Success){$rowMonthText=$monthFirst.Groups['month'].Value+'-'+$monthFirst.Groups['year'].Value;$rowMonthDate=[DateTime]::ParseExact($rowMonthText,'MMM-yyyy',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None)}
    else{if($row.Date -ge $currentDate){throw ('MSRC revision ID has unknown month ordering at or after the current release: '+$revisionId)};continue}
    if($rowMonthDate -gt $currentMonthDate){$laterMonthRecords.Add([string]$row.ID)|Out-Null}
    if($rowMonthDate -eq $currentMonthDate -and $revisionId -cne $CurrentMonth -and $row.Date -ge $currentDate){throw ('MSRC has an ambiguous current-month revision at or after the selected record: '+$revisionId)}
  }
  if($laterMonthRecords.Count -gt 0){throw ('MSRC metadata contains later published monthly revisions: '+(@($laterMonthRecords|Sort-Object -Unique)-join ','))}
  return $current[0]
}

function Test-MsrcPaginationCompleteness {
  param([object]$ExpectedCount,[int]$ActualCount,[int]$PageCount,[bool]$HasNextLink,[int]$MinimumRecordCount=221)
  $expected=$null
  if($null -ne $ExpectedCount -and -not [string]::IsNullOrWhiteSpace([string]$ExpectedCount)){$parsedCount=0;if(-not [int]::TryParse([string]$ExpectedCount,[ref]$parsedCount) -or $parsedCount -lt 1){return [pscustomobject]@{Result='BLOCKED';Rationale='MSRC pagination advertised total count is invalid'}};$expected=$parsedCount}
  if($PageCount -lt 1 -or $ActualCount -lt 1){return [pscustomobject]@{Result='BLOCKED';Rationale='MSRC pagination returned no pages or records'}}
  if($HasNextLink){return [pscustomobject]@{Result='BLOCKED';Rationale='MSRC pagination has an unconsumed next link'}}
  if($ActualCount -lt $MinimumRecordCount){return [pscustomobject]@{Result='BLOCKED';Rationale='MSRC pagination record count is below the accepted complete-history baseline'}}
  if($null -ne $expected -and $ActualCount -ne $expected){return [pscustomobject]@{Result='BLOCKED';Rationale='MSRC pagination record count does not match the advertised total'}}
  $basis=if($null -ne $expected){'EXHAUSTED_NEXTLINK_AND_ADVERTISED_TOTAL'}else{'EXHAUSTED_NEXTLINK_WITH_MINIMUM_HISTORY_BASELINE'}
  return [pscustomobject]@{Result='PASS';Rationale='MSRC pagination exhausted all next links and met all available count checks';CountBasis=$basis;ExpectedCount=$expected;ActualCount=$ActualCount;MinimumRecordCount=$MinimumRecordCount;PageCount=$PageCount}
}

function Test-MsrcMetadataStability {
  param([Parameter(Mandatory=$true)][object[]]$BeforeRecords,[Parameter(Mandatory=$true)][object[]]$AfterRecords,[Parameter(Mandatory=$true)][string]$CurrentMonth)
  try{
    if(@($BeforeRecords).Count -ne @($AfterRecords).Count){throw 'MSRC record count changed during document retrieval'}
    $beforeFingerprint=Get-MsrcMetadataFingerprint -Records $BeforeRecords
    $afterFingerprint=Get-MsrcMetadataFingerprint -Records $AfterRecords
    if($beforeFingerprint -cne $afterFingerprint){throw 'MSRC metadata changed during document retrieval'}
    $beforeCurrent=Get-MsrcCurrentRelease -Records $BeforeRecords -CurrentMonth $CurrentMonth
    $afterCurrent=Get-MsrcCurrentRelease -Records $AfterRecords -CurrentMonth $CurrentMonth
    foreach($field in @('ID','InitialReleaseDate','CurrentReleaseDate','CvrfUrl')){if([string]$beforeCurrent.$field -cne [string]$afterCurrent.$field){throw ('MSRC current-release '+$field+' changed during document retrieval')}}
    return [pscustomobject]@{Result='PASS';BeforeFingerprint=$beforeFingerprint;AfterFingerprint=$afterFingerprint;BeforeCount=@($BeforeRecords).Count;AfterCount=@($AfterRecords).Count;Rationale='complete metadata set and selected current release remained identical'}
  }catch{
    return [pscustomobject]@{Result='BLOCKED';BeforeFingerprint=$null;AfterFingerprint=$null;BeforeCount=@($BeforeRecords).Count;AfterCount=@($AfterRecords).Count;Rationale=$_.Exception.Message}
  }
}

function Get-MsrcMetadataFingerprint {
  param([Parameter(Mandatory=$true)][object[]]$Records)
  if($null -eq $Records -or @($Records).Count -eq 0){throw 'MSRC metadata fingerprint input is empty'}
  $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);$rows=[Collections.Generic.List[object]]::new();$sortedRecords=@($Records|Sort-Object { [string]$_.ID })
  foreach($record in $sortedRecords){$id=[string]$record.ID;if(-not $id -or -not $seen.Add($id)){throw 'MSRC metadata fingerprint has missing or duplicate IDs'};$rows.Add([ordered]@{ID=$id;Alias=[string]$record.Alias;DocumentTitle=[string]$record.DocumentTitle;InitialReleaseDate=[string]$record.InitialReleaseDate;CurrentReleaseDate=[string]$record.CurrentReleaseDate;CvrfUrl=[string]$record.CvrfUrl})|Out-Null}
  $json=ConvertTo-Json -InputObject @($rows.ToArray()) -Depth 5 -Compress
  $bytes=[Text.UTF8Encoding]::new($false).GetBytes($json)
  return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
}

function Get-MsrcCvrfMetadataAssessment {
  param([Parameter(Mandatory=$true)][xml]$Document,[Parameter(Mandatory=$true)][object]$Update)
  if($Document.DocumentElement.LocalName -cne 'cvrfdoc'){throw 'MSRC CVRF root element is not cvrfdoc'}
  $ids=@($Document.SelectNodes("//*[local-name()='DocumentTracking']/*[local-name()='Identification']/*[local-name()='ID']"));$initial=@($Document.SelectNodes("//*[local-name()='InitialReleaseDate']"));$current=@($Document.SelectNodes("//*[local-name()='CurrentReleaseDate']"))
  if($ids.Count -ne 1 -or [string]$ids[0].InnerText -cne [string]$Update.ID){throw 'MSRC CVRF document ID does not match current metadata'}
  if($initial.Count -ne 1 -or $current.Count -ne 1){throw 'MSRC CVRF initial/current release date fields are missing or ambiguous'}
  $initialText=([string]$initial[0].InnerText).Trim();$currentText=([string]$current[0].InnerText).Trim()
  $expectedInitial=([string]$Update.InitialReleaseDate).Trim();$expectedCurrent=([string]$Update.CurrentReleaseDate).Trim()
  $xmlUtcPattern='^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z?$'
  $metadataUtcPattern='^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z$'
  if($initialText -cnotmatch $xmlUtcPattern -or $currentText -cnotmatch $xmlUtcPattern -or $expectedInitial -cnotmatch $metadataUtcPattern -or $expectedCurrent -cnotmatch $metadataUtcPattern){throw 'MSRC CVRF release date format is not an accepted UTC representation'}
  $styles=[Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
  $culture=[Globalization.CultureInfo]::InvariantCulture
  $actualInitial=[DateTimeOffset]::MinValue;$actualCurrent=[DateTimeOffset]::MinValue;$expectedInitialUtc=[DateTimeOffset]::MinValue;$expectedCurrentUtc=[DateTimeOffset]::MinValue
  if(-not [DateTimeOffset]::TryParse($initialText,$culture,$styles,[ref]$actualInitial) -or -not [DateTimeOffset]::TryParse($currentText,$culture,$styles,[ref]$actualCurrent) -or -not [DateTimeOffset]::TryParse($expectedInitial,$culture,$styles,[ref]$expectedInitialUtc) -or -not [DateTimeOffset]::TryParse($expectedCurrent,$culture,$styles,[ref]$expectedCurrentUtc)){throw 'MSRC CVRF release date is invalid'}
  if($actualInitial -ne $expectedInitialUtc -or $actualCurrent -ne $expectedCurrentUtc -or $actualCurrent -lt $actualInitial){throw 'MSRC CVRF release dates do not match the API metadata UTC instants'}
  return [pscustomobject]@{Result='PASS';Id=[string]$ids[0].InnerText;InitialReleaseDate=$initialText;CurrentReleaseDate=$currentText;DateBinding='exact API and CVRF UTC instants match'}
}

function Get-MsrcNextLink {
  param([Parameter(Mandatory=$true)][object]$Response)
  if($Response -is [System.Array]){return $null}
  $prop=@($Response.PSObject.Properties|Where-Object{$_.Name -ieq '@odata.nextLink'})|Select-Object -First 1
  if(-not $prop -or [string]::IsNullOrWhiteSpace([string]$prop.Value)){return $null}
  return [string]$prop.Value
}

function Test-AdvisoryCoverage {
  param([object[]]$Assessment)
  if($null -eq $Assessment -or @($Assessment).Count -eq 0){return $false}
  foreach($item in $Assessment){
    if([string]::IsNullOrWhiteSpace([string]$item.component_id) -or [string]::IsNullOrWhiteSpace([string]$item.version) -or [string]::IsNullOrWhiteSpace([string]$item.advisory_id) -or [string]::IsNullOrWhiteSpace([string]$item.affected_range)){return $false}
    $isWindowsAdv=([string]$item.component_id -ceq 'Windows Server 2022' -and [string]$item.source -ceq 'Microsoft MSRC' -and [string]$item.advisory_id -cmatch '^ADV\d{6}$')
    if([string]$item.advisory_id -ne 'NONE_REPORTED' -and -not $isWindowsAdv -and [string]$item.advisory_id -notmatch '^(?i:GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}|CVE-\d{4}-\d{4,})$'){return $false}
    if([string]$item.status -notin @('FIXED','NOT_APPLICABLE_WITH_EVIDENCE')){return $false}
    if([string]$item.status -eq 'FIXED' -and [string]::IsNullOrWhiteSpace([string]$item.fixed_version)){return $false}
    if([string]$item.advisory_id -eq 'NONE_REPORTED' -and [string]$item.status -ne 'NOT_APPLICABLE_WITH_EVIDENCE'){return $false}
    if([string]$item.source -notin @('Microsoft MSRC','Microsoft .NET','NuGet official vulnerability feed')){return $false}
    if([string]$item.source_sha256 -notmatch '^[a-f0-9]{64}$'){return $false}
    $minutes=0.0
    if(-not [double]::TryParse([string]$item.source_age_minutes,[Globalization.NumberStyles]::Float,[Globalization.CultureInfo]::InvariantCulture,[ref]$minutes) -or $minutes -lt -5 -or $minutes -gt 1445){return $false}
  }
  return $true
}

function Get-VerifiedArchiveManifest {
  param(
    [Parameter(Mandatory=$true)][IO.Compression.ZipArchive]$Archive,
    [Parameter(Mandatory=$true)][string]$ExpectedSha256,
    [string]$ManifestPath='' ,
    [long]$MaximumEntryBytes=50000000,
    [long]$MaximumTotalBytes=100000000
  )
  if($ExpectedSha256 -notmatch '^[A-Fa-f0-9]{64}$'){throw 'invalid expected manifest SHA-256'}
  if($Archive.Entries.Count -lt 1 -or $Archive.Entries.Count -gt 2000){throw 'ZIP entry count limit'}
  $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  $payload=[Collections.Generic.List[object]]::new()
  $total=[long]0
  $rootManifests=@($Archive.Entries|Where-Object{$_.FullName -ceq 'SHA256SUMS' -or $_.FullName -ceq 'SHA256SUMS.txt'})
  if([string]::IsNullOrWhiteSpace($ManifestPath)){
    if($rootManifests.Count -ne 1){throw 'exactly one root SHA256SUMS or SHA256SUMS.txt required'}
    $ManifestPath=[string]$rootManifests[0].FullName
  }
  if($ManifestPath -cnotin @('SHA256SUMS','SHA256SUMS.txt','evidence/SHA256SUMS')){throw 'unsupported explicit manifest path'}
  if($ManifestPath -cin @('SHA256SUMS','SHA256SUMS.txt')){
    if($rootManifests.Count -ne 1 -or $rootManifests[0].FullName -cne $ManifestPath){throw 'root SHA256SUMS manifest is missing or ambiguous'}
  }elseif($ManifestPath -cne 'evidence/SHA256SUMS'){throw 'unsupported explicit manifest path'}
  $manifestEntries=@($Archive.Entries|Where-Object{$_.FullName -ceq $ManifestPath})
  if($manifestEntries.Count -ne 1){throw 'explicit SHA256SUMS manifest is missing or ambiguous'}
  $manifest=$manifestEntries[0]
  if($manifest.FullName.EndsWith('/') -or $manifest.FullName.EndsWith([string][char]92)){throw 'SHA256SUMS manifest is not a file'}
  foreach($entry in $Archive.Entries){
    $name=ConvertTo-SafeZipPath $entry.FullName
    $key=$name.TrimEnd('/')
    if(-not $seen.Add($key)){throw 'duplicate ZIP path'}
    if((($entry.ExternalAttributes -shr 16) -band 0xF000) -eq 0xA000){throw 'ZIP symlink rejected'}
    $isDirectory=$entry.FullName.EndsWith('/') -or $entry.FullName.EndsWith([string][char]92)
    if(-not $isDirectory){
      $total+=[long]$entry.Length
      if($entry.Length -gt $MaximumEntryBytes -or $total -gt $MaximumTotalBytes){throw 'ZIP expansion limit'}
      if($entry.FullName -cne $ManifestPath){$payload.Add($entry)|Out-Null}
    }
  }
  $stream=$manifest.Open()
  try{$manifestHash=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant()}finally{$stream.Dispose()}
  if($manifestHash -ne $ExpectedSha256.ToLowerInvariant()){throw 'SHA256SUMS manifest hash mismatch'}
  $reader=[IO.StreamReader]::new($manifest.Open(),[Text.UTF8Encoding]::new($false,$true),$true)
  try{$manifestText=$reader.ReadToEnd()}finally{$reader.Dispose()}
  $map=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach($line in $manifestText.Split([char]10)){
    $line=$line.TrimEnd([char]13)
    if([string]::IsNullOrWhiteSpace($line)){continue}
    if($line -notmatch '^(?<sha>[A-Fa-f0-9]{64})  (?<path>.+)$'){throw 'malformed SHA256SUMS line'}
    $path=ConvertTo-SafeZipPath $Matches.path
    $pathKey=$path.TrimEnd('/')
    if(-not $map.TryAdd($pathKey,$Matches.sha.ToLowerInvariant())){throw 'duplicate SHA256SUMS path'}
  }
  if($map.Count -ne $payload.Count){throw 'SHA256SUMS coverage mismatch'}
  foreach($entry in $payload){
    $path=(ConvertTo-SafeZipPath $entry.FullName).TrimEnd('/')
    if(-not $map.ContainsKey($path)){throw ('SHA256SUMS missing '+$path)}
    $stream=$entry.Open()
    try{$actual=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant()}finally{$stream.Dispose()}
    if($actual -ne $map[$path]){throw ('SHA256SUMS mismatch '+$path)}
  }
  return [pscustomobject]@{Entry=$manifest;Name=$manifest.FullName;Sha256=$manifestHash;PathBase='archive-root';PayloadFiles=$payload.Count;VerifiedFiles=$map.Count;ExpandedBytes=$total;Result='PASS'}
}

function Expand-VerifiedArchive {
  param(
    [Parameter(Mandatory=$true)][string]$ArchivePath,
    [Parameter(Mandatory=$true)][string]$ExpectedArchiveSha256,
    [string]$ManifestPath='' ,
    [string]$ExpectedManifestSha256='',
    [Parameter(Mandatory=$true)][string]$Destination,
    [long]$MaximumArchiveBytes=100000000,
    [long]$MaximumEntryBytes=50000000,
    [long]$MaximumTotalBytes=100000000
  )
  if($ExpectedArchiveSha256 -notmatch '^[A-Fa-f0-9]{64}$'){throw 'invalid expected archive SHA-256'}
  if(-not(Test-Path -LiteralPath $ArchivePath -PathType Leaf)){throw 'artifact ZIP missing'}
  $archiveItem=Get-Item -LiteralPath $ArchivePath -Force
  if(($archiveItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'artifact ZIP reparse point rejected'}
  if($archiveItem.Length -gt $MaximumArchiveBytes){throw 'artifact ZIP size limit'}
  $archiveHash=(Get-FileHash -LiteralPath $archiveItem.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  if($archiveHash -cne $ExpectedArchiveSha256.ToLowerInvariant()){throw 'artifact ZIP SHA-256 mismatch'}
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip=[IO.Compression.ZipFile]::OpenRead($archiveItem.FullName)
  try{
    if([string]::IsNullOrWhiteSpace($ExpectedManifestSha256)){
      $selected=@($zip.Entries|Where-Object{$_.FullName -ceq $ManifestPath})
      if($selected.Count -ne 1){throw 'explicit SHA256SUMS manifest is missing or ambiguous'}
      $stream=$selected[0].Open()
      try{$ExpectedManifestSha256=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant()}finally{$stream.Dispose()}
    }
    $manifest=Get-VerifiedArchiveManifest -Archive $zip -ExpectedSha256 $ExpectedManifestSha256 -ManifestPath $ManifestPath -MaximumEntryBytes $MaximumEntryBytes -MaximumTotalBytes $MaximumTotalBytes
    $entryCount=$zip.Entries.Count
  }finally{$zip.Dispose()}
  $destinationFull=[IO.Path]::GetFullPath($Destination)
  if(Test-Path -LiteralPath $destinationFull){throw 'extraction destination already exists'}
  $parent=[IO.Path]::GetDirectoryName($destinationFull)
  if(-not(Test-Path -LiteralPath $parent -PathType Container)){throw 'extraction parent directory missing'}
  $parentItem=Get-Item -LiteralPath $parent -Force
  if(($parentItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'extraction parent reparse point rejected'}
  [IO.Compression.ZipFile]::ExtractToDirectory($archiveItem.FullName,$destinationFull)
  return [pscustomobject]@{ArchivePath=$archiveItem.FullName;ArchiveSha256=$archiveHash;ArchiveBytes=$archiveItem.Length;ManifestPath=$manifest.Name;ManifestSha256=$manifest.Sha256;ManifestPathBase=$manifest.PathBase;PayloadFiles=$manifest.PayloadFiles;VerifiedFiles=$manifest.VerifiedFiles;EntryCount=$entryCount;ExpandedBytes=$manifest.ExpandedBytes;Destination=$destinationFull;Result='PASS'}
}

function Invoke-Run22V03EvidenceReplay {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory=$true)][string]$ArchivePath,
    [Parameter(Mandatory=$true)][string]$Destination,
    [Parameter(Mandatory=$true)][string]$ClassifierPath,
    [Parameter(Mandatory=$true)][string]$ClassifierFixtureScriptPath
  )
  $state=[ordered]@{
    run_id=50822168322;job_id=156847246288;artifact_id=17445079830
    expected_archive_bytes=2456201;expected_archive_sha256='c1fbf071e65a846fa27d8044874ea53755aa185f00dbd8d47dc911e8d2bf997e'
    result='BLOCKED_PENDING_EVIDENCE';archive_bytes=$null;archive_sha256='NOT_VERIFIED'
    manifest=[ordered]@{path='NOT_VERIFIED';sha256='NOT_VERIFIED';path_base='NOT_VERIFIED';files_verified=0;expanded_bytes=$null}
    stdout_bytes=$null;stdout_sha256='NOT_VERIFIED';stderr_bytes=$null;stderr_sha256='NOT_VERIFIED'
    v03_result_sha256='NOT_VERIFIED';stored_v03_result='NOT_VERIFIED';stored_v03_explicit_success=$null
    sdk_selection_sha256='NOT_VERIFIED';selected_sdk='NOT_VERIFIED';nuget_verifier_version='NOT_VERIFIED'
    classifier_result='NOT_RUN';controls=$null;classifier_blockers=@();tests='NOT_RUN'
    failure_phase='ARCHIVE_VERIFY';failure_category=$null;failure_message=$null
  }
  $ready=$false
  try{
    $expanded=Expand-VerifiedArchive -ArchivePath $ArchivePath -ExpectedArchiveSha256 $state.expected_archive_sha256 -ManifestPath 'evidence/SHA256SUMS' -ExpectedManifestSha256 '0c8e1ad1e59d53743f390f55e3973a20c1385e2eac01a1fc6468590222bfcc32' -Destination $Destination -MaximumArchiveBytes 2456201L -MaximumEntryBytes 40029681L -MaximumTotalBytes 48541514L
    $state.archive_bytes=[long]$expanded.ArchiveBytes
    $state.archive_sha256=[string]$expanded.ArchiveSha256
    $state.manifest=[ordered]@{path=[string]$expanded.ManifestPath;sha256=[string]$expanded.ManifestSha256;path_base=[string]$expanded.ManifestPathBase;files_verified=[int]$expanded.VerifiedFiles;expanded_bytes=[long]$expanded.ExpandedBytes}
    if([long]$expanded.ArchiveBytes -ne 2456201 -or [string]$expanded.ArchiveSha256 -cne [string]$state.expected_archive_sha256 -or [string]$expanded.ManifestPath -cne 'evidence/SHA256SUMS' -or [string]$expanded.ManifestPathBase -cne 'archive-root' -or [string]$expanded.ManifestSha256 -cne '0c8e1ad1e59d53743f390f55e3973a20c1385e2eac01a1fc6468590222bfcc32' -or [int]$expanded.VerifiedFiles -ne 52 -or [long]$expanded.ExpandedBytes -ne 48541514 -or [string]$expanded.Result -cne 'PASS'){throw 'Run 22 archive identity, root-based manifest, verified file count, expanded bytes, or safe extraction result mismatch'}
    $state.failure_phase='RUN22_REQUIRED_EVIDENCE'
    $evidenceDir=Join-Path $Destination 'evidence'
    $paths=[ordered]@{
      v02=(Join-Path $evidenceDir 'v02-result.json')
      v03=(Join-Path $evidenceDir 'v03-result.json')
      stdout=(Join-Path $evidenceDir 'v03-stdout.txt')
      stderr=(Join-Path $evidenceDir 'v03-stderr.txt')
      sdk=(Join-Path $evidenceDir 'v03-sdk-selection.txt')
    }
    foreach($entry in $paths.GetEnumerator()){
      if(-not(Test-Path -LiteralPath $entry.Value -PathType Leaf)){throw ('Run 22 required evidence file is missing: '+$entry.Key)}
      $item=Get-Item -LiteralPath $entry.Value -Force
      if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw ('Run 22 evidence file is a reparse point: '+$entry.Key)}
    }
    $stdoutItem=Get-Item -LiteralPath $paths.stdout;$stderrItem=Get-Item -LiteralPath $paths.stderr
    $state.stdout_bytes=[long]$stdoutItem.Length;$state.stdout_sha256=(Get-FileHash -LiteralPath $paths.stdout -Algorithm SHA256).Hash.ToLowerInvariant()
    $state.stderr_bytes=[long]$stderrItem.Length;$state.stderr_sha256=(Get-FileHash -LiteralPath $paths.stderr -Algorithm SHA256).Hash.ToLowerInvariant()
    if([long]$stdoutItem.Length -ne 8731 -or [string]$state.stdout_sha256 -cne '88f44783e960d0de01c3173f332706cbd7fcb6fbe635e5d625ec10af57ed7a22' -or [long]$stderrItem.Length -ne 0 -or [string]$state.stderr_sha256 -cne 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'){throw 'Run 22 stdout/stderr bytes or SHA-256 mismatch'}
    $state.v03_result_sha256=(Get-FileHash -LiteralPath $paths.v03 -Algorithm SHA256).Hash.ToLowerInvariant()
    $v03=Get-Content -LiteralPath $paths.v03 -Raw|ConvertFrom-Json -AsHashtable -ErrorAction Stop
    $state.stored_v03_result=[string]$v03.result
    $state.stored_v03_explicit_success=[bool]$v03.explicit_success
    if([string]$v03.command -cne 'dotnet nuget verify <NUPKG> --all --verbosity diagnostic --configfile <isolated config>' -or [string]$v03.selected_sdk -cne '10.0.405' -or [string]$v03.revocation_mode -cne 'online' -or [int]$v03.exit_code -ne 0 -or [string]$v03.stdout_sha256 -cne [string]$state.stdout_sha256 -or [string]$v03.stderr_sha256 -cne [string]$state.stderr_sha256){throw 'Run 22 v03-result.json does not bind to the pinned command, SDK, online mode, exit code, and actual stdout/stderr'}
    $selectionLines=@([IO.File]::ReadAllLines($paths.sdk)|Where-Object{-not [string]::IsNullOrWhiteSpace($_)})
    if($selectionLines.Count -ne 3){throw 'Run 22 SDK selection file is missing or ambiguous'}
    $globalSelection=[regex]::Match([string]$selectionLines[2],'^global_json_sha256=[a-f0-9]{64}$')
    if([string]$selectionLines[0] -cne '10.0.405' -or [string]$selectionLines[1] -cne 'exit_code=0' -or -not $globalSelection.Success -or [string]$globalSelection.Groups[0].Value -cne ('global_json_sha256='+[string]$v03.global_json_sha256)){throw 'Run 22 SDK selection file is inconsistent with v03-result.json'}
    $state.sdk_selection_sha256=(Get-FileHash -LiteralPath $paths.sdk -Algorithm SHA256).Hash.ToLowerInvariant()
    $state.selected_sdk=[string]$v03.selected_sdk
    $state.failure_phase='RUN22_CLASSIFIER_REPLAY'
    $v02=Get-Content -LiteralPath $paths.v02 -Raw|ConvertFrom-Json -ErrorAction Stop
    $state.nuget_verifier_version=[string]$v02.dotnet.nuget_verifier.version
    if([string]$v02.dotnet.selected_sdk -cne '10.0.405' -or [string]$state.nuget_verifier_version -cne '7.9.1-rc.57119' -or [string]$v02.package.id -cne 'Microsoft.Windows.SDK.BuildTools' -or [string]$v02.package.version -cne '10.0.26100.9457' -or [long]$v02.package.bytes -ne 22749607L -or [string]$v02.package.sha256 -cne '4c2e0d85f3490e7f7c065c35b4c47fe913b1bc9627e9711ae349b2cdc7edc791' -or [string]$v02.package.hash_gate -cne 'PASS'){throw 'Run 22 V-02 package or SDK identity does not match the accepted pins'}
    . $ClassifierPath
    $stdout=Get-Content -LiteralPath $paths.stdout -Raw;$stderr=Get-Content -LiteralPath $paths.stderr -Raw
    $classification=Get-NuGetV03Evidence -V02 $v02 -PackageBytes 22749607L -PackageSha256 '4c2e0d85f3490e7f7c065c35b4c47fe913b1bc9627e9711ae349b2cdc7edc791' -ExitCode ([int]$v03.exit_code) -Stdout $stdout -Stderr $stderr -RevocationMode ([string]$v03.revocation_mode) -ExpectedPackageId 'Microsoft.Windows.SDK.BuildTools' -ExpectedPackageVersion '10.0.26100.9457' -ExpectedPackageBytes 22749607L -ExpectedPackageSha256 '4c2e0d85f3490e7f7c065c35b4c47fe913b1bc9627e9711ae349b2cdc7edc791'
    $state.classifier_result=[string]$classification.result;$state.controls=$classification.controls;$state.classifier_blockers=@($classification.blockers)
    if([string]$classification.result -cne 'PASS_WITH_LIMITATIONS' -or [int]$classification.controls.Count -ne 17 -or @($classification.controls.Values|Where-Object{$_ -cne 'PASS'}).Count -ne 0){throw 'Run 22 current V-0 classifier replay did not pass all 17 controls'}
    $fixtureOutput=@(& $ClassifierFixtureScriptPath -Run22EvidenceDirectory $evidenceDir 2>&1|ForEach-Object{[string]$_})
    $testCountLine=@($fixtureOutput|Where-Object{$_ -match '^V03_CLASSIFIER_TESTS=\d+$'})
    if($testCountLine.Count -ne 1){throw 'Run 22 classifier regression suite did not return exactly one test count'}
    $state.tests=$testCountLine[0]
    $state.failure_phase='COMPLETE'
    $state.result='PASS_HISTORICAL_REPLAY_ONLY'
    $ready=$true
  }catch{
    $state.failure_category=$_.Exception.GetType().Name
    $state.failure_message=Get-SanitizedExceptionMessage -Exception $_.Exception
    $state.result='BLOCKED_PENDING_EVIDENCE'
  }
  return [pscustomobject]@{Ready=$ready;Replay=[pscustomobject]$state}
}
function ConvertTo-ComparableVersion {
  param([Parameter(Mandatory=$true)][string]$Version)
  if($Version -notmatch '^(?<core>\d+(?:\.\d+){1,3})(?:-(?<pre>[0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$'){throw 'unsupported NuGet semantic version'}
  $parts=@($Matches.core.Split('.')|ForEach-Object{[long]::Parse($_,[Globalization.CultureInfo]::InvariantCulture)})
  while($parts.Count -lt 4){$parts+=0L}
  return [pscustomobject]@{Core=$parts;Prerelease=[string]$Matches.pre}
}

function Compare-ComparableVersion {
  param([Parameter(Mandatory=$true)][string]$Left,[Parameter(Mandatory=$true)][string]$Right)
  $a=ConvertTo-ComparableVersion $Left;$b=ConvertTo-ComparableVersion $Right
  for($i=0;$i -lt 4;$i++){if($a.Core[$i] -lt $b.Core[$i]){return -1};if($a.Core[$i] -gt $b.Core[$i]){return 1}}
  if(-not $a.Prerelease -and $b.Prerelease){return 1};if($a.Prerelease -and -not $b.Prerelease){return -1};if(-not $a.Prerelease){return 0}
  $ap=$a.Prerelease.Split('.');$bp=$b.Prerelease.Split('.');$max=[Math]::Max($ap.Count,$bp.Count)
  for($i=0;$i -lt $max;$i++){
    if($i -ge $ap.Count){return -1};if($i -ge $bp.Count){return 1}
    $an=0L;$bn=0L;$ais=[long]::TryParse($ap[$i],[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$an);$bis=[long]::TryParse($bp[$i],[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$bn)
    if($ais -and $bis){if($an -lt $bn){return -1};if($an -gt $bn){return 1};continue}
    if($ais -and -not $bis){return -1};if(-not $ais -and $bis){return 1}
    $cmp=[StringComparer]::OrdinalIgnoreCase.Compare($ap[$i],$bp[$i]);if($cmp -lt 0){return -1};if($cmp -gt 0){return 1}
  }
  return 0
}

function Get-NuGetRangeDisposition {
  param([Parameter(Mandatory=$true)][string]$InstalledVersion,[Parameter(Mandatory=$true)][string]$Range)
  $exact=$null;$lower=$null;$upper=$null;$lowerOpen=$false;$upperOpen=$false
  if($Range -match '^\[(?<exact>[^,\[\]\(\)]+)\]$'){$exact=$Matches.exact.Trim();$lower=$exact;$upper=$exact;$lowerOpen=$false;$upperOpen=$false}
  elseif($Range -match '^(?<left>[\[(])\s*(?<lower>[^,]*)\s*,\s*(?<upper>[^\]\)]*)\s*(?<right>[\])])$'){$lower=$Matches.lower.Trim();$upper=$Matches.upper.Trim();$lowerOpen=($Matches.left -eq '(');$upperOpen=($Matches.right -eq ')')}
  else{return [pscustomobject]@{Status='UNKNOWN';FixedVersion=$null;Rationale='NuGet version range syntax is not recognized'}}
  try{$null=ConvertTo-ComparableVersion $InstalledVersion;if($lower){$null=ConvertTo-ComparableVersion $lower};if($upper){$null=ConvertTo-ComparableVersion $upper}}catch{return [pscustomobject]@{Status='UNKNOWN';FixedVersion=$null;Rationale='NuGet version cannot be compared safely'}}
  if($exact){$cmp=Compare-ComparableVersion $InstalledVersion $exact;if($cmp -eq 0){return [pscustomobject]@{Status='AFFECTED';FixedVersion=$null;Rationale='installed version equals exact vulnerable version'}};return [pscustomobject]@{Status='NOT_APPLICABLE_WITH_EVIDENCE';FixedVersion=$null;Rationale='installed version differs from exact vulnerable version'}}
  if($lower){$cmp=Compare-ComparableVersion $InstalledVersion $lower;if($cmp -lt 0 -or ($cmp -eq 0 -and $lowerOpen)){return [pscustomobject]@{Status='NOT_APPLICABLE_WITH_EVIDENCE';FixedVersion=$null;Rationale='installed version is below affected range'}}}
  if($upper){$cmp=Compare-ComparableVersion $InstalledVersion $upper;if($cmp -gt 0 -or ($cmp -eq 0 -and $upperOpen)){return [pscustomobject]@{Status='FIXED';FixedVersion=$upper;Rationale='installed version is at or beyond the exclusive fixed boundary'}}}
  return [pscustomobject]@{Status='AFFECTED';FixedVersion=$null;Rationale='installed version is within published vulnerable range'}
}

function Get-ComponentAdvisoryDisposition {
  param([Parameter(Mandatory=$true)][string]$AffectedStatus,[string]$ActualVersion,[string]$FixedVersion,[string]$RequiredFixId,[string[]]$ObservedFixIds=@())
  if($AffectedStatus -match '^(?i:Known Not Affected|Not Affected|Known Not Applicable)$'){return [pscustomobject]@{Status='NOT_APPLICABLE_WITH_EVIDENCE';Rationale='authoritative product status explicitly excludes the component'}}
  if($AffectedStatus -notmatch '^(?i:Known Affected|First Affected|Known Affected, Fixed|Affected)$'){return [pscustomobject]@{Status='UNKNOWN';Rationale='authoritative affected status is absent or unrecognized'}}
  if($RequiredFixId -and @($ObservedFixIds|Where-Object{$_ -ieq $RequiredFixId}).Count -gt 0){return [pscustomobject]@{Status='FIXED';Rationale=('required fix '+$RequiredFixId+' is present')}}
  if($FixedVersion -and $ActualVersion){try{$cmp=Compare-ComparableVersion $ActualVersion $FixedVersion;if($cmp -ge 0){return [pscustomobject]@{Status='FIXED';Rationale=('installed version meets fixed version '+$FixedVersion)}};return [pscustomobject]@{Status='AFFECTED';Rationale=('installed version is below fixed version '+$FixedVersion)}}catch{}}
  return [pscustomobject]@{Status='UNKNOWN';Rationale='fixed version or direct installed fix evidence is unavailable'}
}

function Test-AdvisoryCoverageComplete {
  param([object[]]$Assessment,[string[]]$ExpectedComponents)
  if(-not (Test-AdvisoryCoverage -Assessment $Assessment)){return $false}
  if($null -eq $ExpectedComponents -or @($ExpectedComponents).Count -eq 0){return $false}
  $covered=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach($item in $Assessment){if($item.status -notin @('FIXED','NOT_APPLICABLE_WITH_EVIDENCE')){return $false};$null=$covered.Add([string]$item.component_id)}
  foreach($expected in $ExpectedComponents){if(-not $covered.Contains($expected)){return $false}}
  return $true
}

function Get-VerifiedSnapshotSourceDigest {
  param(
    [Parameter(Mandatory=$true)][object[]]$Records,
    [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$ExpectedSource,
    [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$FilePath,
    [Parameter(Mandatory=$true)][ValidateSet('sha256','stored_utf8_sha256')][string]$DigestProperty
  )
  $matches=@($Records|Where-Object{[string]$_.source -ceq $ExpectedSource})
  if($matches.Count -ne 1){throw ('snapshot source record is not unique: '+$ExpectedSource)}
  $record=$matches[0]
  if([string]$record.result -cne 'PASS' -or [int]$record.http_status -ne 200){throw ('snapshot source record did not pass retrieval: '+$ExpectedSource)}
  $property=$null
  if($record -is [System.Collections.IDictionary]){
    if(-not $record.Contains($DigestProperty)){throw ('snapshot digest field is absent: '+$DigestProperty)}
    $property=$record[$DigestProperty]
  }else{
    $digestMember=$record.PSObject.Properties[$DigestProperty]
    if($null -eq $digestMember){throw ('snapshot digest field is absent: '+$DigestProperty)}
    $property=$digestMember.Value
  }
  $digest=[string]$property
  if($digest -cnotmatch '^[a-f0-9]{64}$'){throw ('snapshot digest field is empty or invalid: '+$DigestProperty)}
  $resolvedPath=[IO.Path]::GetFullPath($FilePath)
  if(-not(Test-Path -LiteralPath $resolvedPath -PathType Leaf)){throw ('snapshot source file is absent: '+$ExpectedSource)}
  $actual=(Get-FileHash -LiteralPath $resolvedPath -Algorithm SHA256).Hash.ToLowerInvariant()
  if($actual -cne $digest){throw ('snapshot source digest does not match saved file: '+$ExpectedSource)}
  return $actual
}

function Get-Run18JsonProperty {
  param(
    [Parameter(Mandatory=$true)][System.Text.Json.JsonElement]$Object,
    [Parameter(Mandatory=$true)][string]$Name,
    [Parameter(Mandatory=$true)][string]$Path
  )
  if($Object.ValueKind -ne [System.Text.Json.JsonValueKind]::Object){throw ($Path+' is not a JSON object')}
  $matches=[Collections.Generic.List[System.Text.Json.JsonProperty]]::new()
  foreach($property in $Object.EnumerateObject()){if([string]$property.Name -ieq $Name){$matches.Add($property)|Out-Null}}
  if($matches.Count -gt 1){throw ($Path+' contains duplicate property '+$Name)}
  if($matches.Count -eq 0){return [pscustomobject]@{Exists=$false;Value=$null;Name=$null}}
  if([string]$matches[0].Name -cne $Name){throw ($Path+' has unexpected property casing for '+$Name)}
  return [pscustomobject]@{Exists=$true;Value=$matches[0].Value;Name=[string]$matches[0].Name}
}

function Get-Run18DotNetMappingDisposition {
  param(
    [Parameter(Mandatory=$true)][string]$JsonText,
    [Parameter(Mandatory=$true)][bool]$PriorV02IncompleteConfirmed
  )
  $document=[System.Text.Json.JsonDocument]::Parse($JsonText)
  try{
    $root=$document.RootElement
    if($root.ValueKind -ne [System.Text.Json.JsonValueKind]::Object){throw 'Run 18 v02-result root is not a JSON object'}
    $advisoryProperty=Get-Run18JsonProperty -Object $root -Name 'advisory' -Path '$'
    if(-not $advisoryProperty.Exists -or $advisoryProperty.Value.ValueKind -ne [System.Text.Json.JsonValueKind]::Object){throw 'Run 18 v02-result advisory object is absent or invalid'}
    $mappingProperty=Get-Run18JsonProperty -Object $advisoryProperty.Value -Name 'dotnet_cve_mappings' -Path '$.advisory'
    $mappingType=if(-not $mappingProperty.Exists){'MISSING'}else{$mappingProperty.Value.ValueKind.ToString().ToUpperInvariant()}
    if(-not $mappingProperty.Exists -or $mappingProperty.Value.ValueKind -eq [System.Text.Json.JsonValueKind]::Null -or ($mappingProperty.Value.ValueKind -eq [System.Text.Json.JsonValueKind]::Array -and $mappingProperty.Value.GetArrayLength() -eq 0)){
      if(-not $PriorV02IncompleteConfirmed){throw ('Run 18 dotnet_cve_mappings is '+$mappingType+' without confirmed prior V-02 incompletion')}
      return [pscustomobject]@{Disposition='NOT_PRODUCED';JsonType=$mappingType;RowCount=0;CveIds=@();Reason='Run 18 V-02 was recorded blocked and V-03 was not run; no historical mapping rows were produced'}
    }
    if($mappingProperty.Value.ValueKind -ne [System.Text.Json.JsonValueKind]::Array){throw ('Run 18 $.advisory.dotnet_cve_mappings has invalid JSON type '+$mappingType)}
    $cveIds=[Collections.Generic.List[string]]::new();$seenCves=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);$rowIndex=0
    foreach($row in $mappingProperty.Value.EnumerateArray()){
      if($row.ValueKind -ne [System.Text.Json.JsonValueKind]::Object){throw ('Run 18 .NET mapping row '+$rowIndex+' is not a JSON object')}
      $cveProperty=Get-Run18JsonProperty -Object $row -Name 'cve_id' -Path ('$['+$rowIndex+']')
      $resultProperty=Get-Run18JsonProperty -Object $row -Name 'result' -Path ('$['+$rowIndex+']')
      if(-not $cveProperty.Exists -or $cveProperty.Value.ValueKind -ne [System.Text.Json.JsonValueKind]::String){throw ('Run 18 .NET mapping row '+$rowIndex+' cve_id is missing or not a JSON string')}
      $cveId=$cveProperty.Value.GetString()
      if($cveId -notmatch '^CVE-\d{4}-\d{4,}$'){throw ('Run 18 .NET mapping row '+$rowIndex+' cve_id fails CVE identity validation')}
      if(-not $resultProperty.Exists -or $resultProperty.Value.ValueKind -ne [System.Text.Json.JsonValueKind]::String){throw ('Run 18 .NET mapping row '+$rowIndex+' result is missing or not a JSON string')}
      $mappingResult=$resultProperty.Value.GetString()
      if($mappingResult -cnotin @('MAPPED','UNKNOWN')){throw ('Run 18 .NET mapping row '+$rowIndex+' result enum is invalid')}
      if(-not $seenCves.Add($cveId)){throw ('Run 18 .NET mapping contains duplicate CVE row '+$rowIndex)}
      $cveIds.Add($cveId)|Out-Null
      $rowIndex++
    }
    return [pscustomobject]@{Disposition='REPLAYABLE_RECORDS';JsonType='ARRAY';RowCount=$rowIndex;CveIds=@($cveIds.ToArray());Reason='Raw JSON mapping rows passed identity and enum validation'}
  }finally{$document.Dispose()}
}

function Test-Run18PriorV02Incomplete {
  param(
    [Parameter(Mandatory=$true)][string]$RunStatus,
    [Parameter(Mandatory=$true)][string]$RunConclusion,
    [Parameter(Mandatory=$true)][AllowEmptyString()][string]$SummaryText,
    [Parameter(Mandatory=$true)][object]$V02
  )
  $summaryRun=[regex]::Match($SummaryText,'(?m)^RUN_ID:\s*(?<value>\d+)\s*$')
  $summaryCommit=[regex]::Match($SummaryText,'(?m)^COMMIT_SHA:\s*(?<value>[a-f0-9]{40})\s*$')
  $summaryV02=[regex]::Match($SummaryText,'(?m)^V02_RESULT:\s*(?<value>[A-Z_]+)\s*$')
  $summaryV03=[regex]::Match($SummaryText,'(?m)^V03_RESULT:\s*(?<value>[A-Z_]+)\s*$')
  $blockerCount=0;$blockersAreArray=($V02.blockers -is [array]);if($blockersAreArray){$blockerCount=@($V02.blockers|Where-Object{$_ -is [string] -and -not [string]::IsNullOrWhiteSpace($_)}).Count}
  return ([string]$RunStatus -ceq 'completed' -and [string]$RunConclusion -ceq 'failure' -and $summaryRun.Success -and $summaryRun.Groups['value'].Value -ceq '50754488913' -and $summaryCommit.Success -and $summaryCommit.Groups['value'].Value -ceq 'eae507a4c6b059b7aa05c9b33e40d7d79cd01b18' -and $summaryV02.Success -and $summaryV02.Groups['value'].Value -in @('BLOCKED_PENDING_EVIDENCE','BLOCKED_NO_RESULT') -and $summaryV03.Success -and $summaryV03.Groups['value'].Value -ceq 'NOT_RUN_FAIL_CLOSED' -and [string]$V02.task -ceq 'SA01-R7-B04' -and [string]$V02.stage -ceq 'V-02' -and [string]$V02.v03 -ceq 'NOT_RUN_FAIL_CLOSED' -and $blockersAreArray -and $blockerCount -gt 0)
}

function Write-Run18ReplayProgress {
  param(
    [Parameter(Mandatory=$true)][string]$Path,
    [Parameter(Mandatory=$true)][System.Collections.IDictionary]$State
  )
  if([string]::IsNullOrWhiteSpace($Path)){return}
  $full=[IO.Path]::GetFullPath($Path);$parent=[IO.Path]::GetDirectoryName($full)
  if(-not(Test-Path -LiteralPath $parent -PathType Container)){throw 'Run 18 progress directory is absent'}
  $parentItem=Get-Item -LiteralPath $parent -Force
  if(($parentItem.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){throw 'Run 18 progress directory reparse point rejected'}
  [IO.File]::WriteAllText($full,($State|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
}
function Get-Run18SafeJsonValue {
  param([Parameter(Mandatory=$true)][System.Text.Json.JsonElement]$Value)
  switch($Value.ValueKind){
    String {$text=$Value.GetString()}
    Null {$text='null'}
    True {$text='true'}
    False {$text='false'}
    Number {$text=$Value.GetRawText()}
    Object {$text='<object>'}
    Array {$text='<array>'}
    default {$text='<'+$Value.ValueKind.ToString().ToLowerInvariant()+'>'}
  }
  if($null -eq $text){return $null}
  $text=[string]$text
  if($text.Length -gt 256){return $text.Substring(0,256)}
  return $text
}
function Get-Run18MappingFailureDiagnostic {
  param(
    [Parameter(Mandatory=$true)][AllowEmptyString()][string]$JsonText,
    [Parameter(Mandatory=$true)][string]$Reason
  )
  $diagnostic=[ordered]@{phase='MAPPING_JSON';json_type='NOT_VERIFIED';index=$null;field='$.advisory.dotnet_cve_mappings';field_json_type='NOT_VERIFIED';value=$null;reason=$Reason}
  $document=$null
  try{
    $document=[System.Text.Json.JsonDocument]::Parse($JsonText);$root=$document.RootElement;$diagnostic.json_type=$root.ValueKind.ToString().ToUpperInvariant()
    if($root.ValueKind -ne [System.Text.Json.JsonValueKind]::Object){$diagnostic.field='$';$diagnostic.field_json_type=$diagnostic.json_type;$diagnostic.value=Get-Run18SafeJsonValue -Value $root;return [pscustomobject]$diagnostic}
    $advisoryProperties=[Collections.Generic.List[System.Text.Json.JsonProperty]]::new();foreach($property in $root.EnumerateObject()){if($property.Name -ieq 'advisory'){$advisoryProperties.Add($property)|Out-Null}}
    if($advisoryProperties.Count -ne 1){$diagnostic.field='advisory';$diagnostic.field_json_type=if($advisoryProperties.Count -eq 0){'MISSING'}else{'DUPLICATE'};$diagnostic.value=$advisoryProperties.Count;return [pscustomobject]$diagnostic}
    $advisory=$advisoryProperties[0].Value;if($advisory.ValueKind -ne [System.Text.Json.JsonValueKind]::Object){$diagnostic.field='advisory';$diagnostic.field_json_type=$advisory.ValueKind.ToString().ToUpperInvariant();$diagnostic.value=Get-Run18SafeJsonValue -Value $advisory;return [pscustomobject]$diagnostic}
    $mappingProperties=[Collections.Generic.List[System.Text.Json.JsonProperty]]::new();foreach($property in $advisory.EnumerateObject()){if($property.Name -ieq 'dotnet_cve_mappings'){$mappingProperties.Add($property)|Out-Null}}
    if($mappingProperties.Count -ne 1){$diagnostic.field='$.advisory.dotnet_cve_mappings';$diagnostic.field_json_type=if($mappingProperties.Count -eq 0){'MISSING'}else{'DUPLICATE'};$diagnostic.value=$mappingProperties.Count;return [pscustomobject]$diagnostic}
    $mapping=$mappingProperties[0].Value;$diagnostic.json_type=$mapping.ValueKind.ToString().ToUpperInvariant();$diagnostic.field_json_type=$diagnostic.json_type;$diagnostic.value=Get-Run18SafeJsonValue -Value $mapping
    if($mapping.ValueKind -eq [System.Text.Json.JsonValueKind]::Array){
      $rowMatch=[regex]::Match($Reason,'(?i)(?:mapping row|row)\s+(?<index>\d+)');if(-not $rowMatch.Success){$rowMatch=[regex]::Match($Reason,'\$\[(?<index>\d+)\]')}
      if($rowMatch.Success){$rowIndex=[int]$rowMatch.Groups['index'].Value;if($rowIndex -ge 0 -and $rowIndex -lt $mapping.GetArrayLength()){$row=$mapping[$rowIndex];$diagnostic.index=$rowIndex;$diagnostic.json_type='ARRAY';$diagnostic.field='row';$diagnostic.field_json_type=$row.ValueKind.ToString().ToUpperInvariant();$diagnostic.value=Get-Run18SafeJsonValue -Value $row;$fieldMatch=[regex]::Match($Reason,'(?i)\b(cve_id|result)\b');if($fieldMatch.Success -and $row.ValueKind -eq [System.Text.Json.JsonValueKind]::Object){$fieldName=$fieldMatch.Groups[1].Value;$values=[Collections.Generic.List[System.Text.Json.JsonProperty]]::new();foreach($property in $row.EnumerateObject()){if($property.Name -ieq $fieldName){$values.Add($property)|Out-Null}};$diagnostic.field=$fieldName;if($values.Count -eq 0){$diagnostic.field_json_type='MISSING';$diagnostic.value=$null}elseif($values.Count -gt 1){$diagnostic.field_json_type='DUPLICATE';$diagnostic.value='<duplicate>'}else{$diagnostic.field_json_type=$values[0].Value.ValueKind.ToString().ToUpperInvariant();$diagnostic.value=Get-Run18SafeJsonValue -Value $values[0].Value}}}}
    }
  }catch{$diagnostic.json_type='INVALID_JSON';$diagnostic.field='$';$diagnostic.field_json_type='INVALID_JSON';$diagnostic.value=$null}
  finally{if($null -ne $document){$document.Dispose()}}
  return [pscustomobject]$diagnostic
}
function Get-Run18AssessmentDisposition {
  param(
    [Parameter(Mandatory=$true)][bool]$FilePresent,
    [Parameter(Mandatory=$true)][AllowEmptyString()][string]$JsonText,
    [Parameter(Mandatory=$true)][bool]$PriorV02IncompleteConfirmed
  )
  $base=[ordered]@{Result='BLOCKED';JsonType='NOT_PARSED';RowCount=0;ValidRowCount=0;NotProducedRowIndexes=@();Rows=@();Diagnostic=$null}
  if(-not $FilePresent){
    $base.JsonType='MISSING_FILE'
    if($PriorV02IncompleteConfirmed){$base.Result='NOT_PRODUCED';$base.Diagnostic=[ordered]@{phase='ASSESSMENT_INPUT';json_type='MISSING_FILE';index=$null;field='$';value=$null;reason='Prior V-02 interruption is confirmed and no assessment file was produced'}}
    else{$base.Diagnostic=[ordered]@{phase='ASSESSMENT_INPUT';json_type='MISSING_FILE';index=$null;field='$';value=$null;reason='Assessment file is missing without confirmed prior V-02 interruption'}}
    return [pscustomobject]$base
  }
  if($JsonText.Length -eq 0){
    $base.JsonType='EMPTY_FILE'
    if($PriorV02IncompleteConfirmed){$base.Result='NOT_PRODUCED';$base.Diagnostic=[ordered]@{phase='ASSESSMENT_INPUT';json_type='EMPTY_FILE';index=$null;field='$';value='';reason='Prior V-02 interruption is confirmed; producer wrote an empty assessment file'}}
    else{$base.Diagnostic=[ordered]@{phase='ASSESSMENT_INPUT';json_type='EMPTY_FILE';index=$null;field='$';value='';reason='Empty assessment file is not supported without confirmed prior V-02 interruption'}}
    return [pscustomobject]$base
  }
  $document=$null
  try{$document=[System.Text.Json.JsonDocument]::Parse($JsonText)}catch{
    $base.JsonType='INVALID_JSON';$message=[string]$_.Exception.Message;if($message.Length -gt 256){$message=$message.Substring(0,256)}
    $base.Diagnostic=[ordered]@{phase='ASSESSMENT_JSON_PARSE';json_type='INVALID_JSON';index=$null;field='$';value=$null;reason=$message}
    return [pscustomobject]$base
  }
  try{
    $root=$document.RootElement
    $rowElements=[Collections.Generic.List[System.Text.Json.JsonElement]]::new()
    if($root.ValueKind -eq [System.Text.Json.JsonValueKind]::Null){
      $base.JsonType='NULL'
      if($PriorV02IncompleteConfirmed){$base.Result='NOT_PRODUCED';$base.Diagnostic=[ordered]@{phase='ASSESSMENT_ROOT';json_type='NULL';index=$null;field='$';value='null';reason='Prior V-02 interruption is confirmed; assessment serialized as JSON null'}}
      else{$base.Diagnostic=[ordered]@{phase='ASSESSMENT_ROOT';json_type='NULL';index=$null;field='$';value='null';reason='JSON null is not a completed assessment'}}
      return [pscustomobject]$base
    }elseif($root.ValueKind -eq [System.Text.Json.JsonValueKind]::Array){
      $base.JsonType='ARRAY';foreach($element in $root.EnumerateArray()){$rowElements.Add($element)|Out-Null}
    }elseif($root.ValueKind -eq [System.Text.Json.JsonValueKind]::Object){
      $base.JsonType='OBJECT';$rowElements.Add($root)|Out-Null
    }else{
      $base.JsonType=$root.ValueKind.ToString().ToUpperInvariant()
      $base.Diagnostic=[ordered]@{phase='ASSESSMENT_ROOT';json_type=$base.JsonType;index=$null;field='$';value=(Get-Run18SafeJsonValue -Value $root);reason='Assessment root must be an object or array'}
      return [pscustomobject]$base
    }
    $base.RowCount=$rowElements.Count
    if($rowElements.Count -eq 0){
      if($PriorV02IncompleteConfirmed){$base.Result='NOT_PRODUCED';$base.Diagnostic=[ordered]@{phase='ASSESSMENT_ROWS';json_type=$base.JsonType;index=$null;field='$';value='[]';reason='Prior V-02 interruption is confirmed; assessment contains no rows'}}
      else{$base.Diagnostic=[ordered]@{phase='ASSESSMENT_ROWS';json_type=$base.JsonType;index=$null;field='$';value='[]';reason='Assessment contains no rows without confirmed interruption'}}
      return [pscustomobject]$base
    }
    $notProducedIndexes=[Collections.Generic.List[int]]::new()
    for($i=0;$i -lt $rowElements.Count;$i++){
      $row=$rowElements[$i]
      if($row.ValueKind -ne [System.Text.Json.JsonValueKind]::Object){
        $base.Diagnostic=[ordered]@{phase='ASSESSMENT_ROW_VALIDATE';json_type=$base.JsonType;index=$i;field='$';value=(Get-Run18SafeJsonValue -Value $row);reason='Assessment row is not a JSON object'}
        return [pscustomobject]$base
      }
      $propertyNames=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
      foreach($property in $row.EnumerateObject()){
        if(-not $propertyNames.Add($property.Name)){
          $base.Diagnostic=[ordered]@{phase='ASSESSMENT_ROW_VALIDATE';json_type=$base.JsonType;index=$i;field=[string]$property.Name;value=(Get-Run18SafeJsonValue -Value $property.Value);reason='Duplicate assessment JSON property'}
          return [pscustomobject]$base
        }
      }
      foreach($field in @('component_id','version','advisory_id','affected_range','status','source')){
        $prop=Get-Run18JsonProperty -Object $row -Name $field -Path ('$['+$i+']')
        if(-not $prop.Exists){
          $base.Diagnostic=[ordered]@{phase='ASSESSMENT_ROW_VALIDATE';json_type=$base.JsonType;index=$i;field=$field;field_json_type='MISSING';value=$null;reason='Required assessment field is absent'}
          return [pscustomobject]$base
        }
        if($prop.Value.ValueKind -ne [System.Text.Json.JsonValueKind]::String){
          $base.Diagnostic=[ordered]@{phase='ASSESSMENT_ROW_VALIDATE';json_type=$base.JsonType;index=$i;field=$field;field_json_type=$prop.Value.ValueKind.ToString().ToUpperInvariant();value=(Get-Run18SafeJsonValue -Value $prop.Value);reason=('Required assessment field has JSON type '+$prop.Value.ValueKind.ToString().ToUpperInvariant())}
          return [pscustomobject]$base
        }
        if([string]::IsNullOrWhiteSpace($prop.Value.GetString())){
          $base.Diagnostic=[ordered]@{phase='ASSESSMENT_ROW_VALIDATE';json_type=$base.JsonType;index=$i;field=$field;field_json_type='STRING';value=$prop.Value.GetString();reason='Required assessment field is empty'}
          return [pscustomobject]$base
        }
      }
      $statusProp=Get-Run18JsonProperty -Object $row -Name 'status' -Path ('$['+$i+']')
      $statusValue=$statusProp.Value.GetString()
      if($statusValue -ceq 'NOT_RUN' -and $PriorV02IncompleteConfirmed){$notProducedIndexes.Add($i)|Out-Null;continue}
      if($statusValue -cnotin @('FIXED','NOT_APPLICABLE_WITH_EVIDENCE','AFFECTED','UNKNOWN')){
        $base.Diagnostic=[ordered]@{phase='ASSESSMENT_ROW_VALIDATE';json_type=$base.JsonType;index=$i;field='status';field_json_type='STRING';value=$statusValue;reason='Assessment status is outside the accepted result enum'}
        return [pscustomobject]$base
      }
      $base.ValidRowCount++
    }
    $converted=ConvertFrom-Json -InputObject $JsonText -AsHashtable -ErrorAction Stop
    $allRows=@($converted)
    if($root.ValueKind -eq [System.Text.Json.JsonValueKind]::Object){$allRows=@($converted)}
    $validRows=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $allRows.Count;$i++){if($i -notin $notProducedIndexes){$validRows.Add($allRows[$i])|Out-Null}}
    $base.Rows=@($validRows.ToArray());$base.NotProducedRowIndexes=@($notProducedIndexes.ToArray())
    if($notProducedIndexes.Count -eq $rowElements.Count){$base.Result='NOT_PRODUCED';$base.Diagnostic=[ordered]@{phase='ASSESSMENT_ROW_VALIDATE';json_type=$base.JsonType;index=$null;field='status';value='NOT_RUN';reason='All assessment rows record NOT_RUN and prior V-02 interruption is confirmed'}}
    elseif($notProducedIndexes.Count -gt 0){$base.Result='PARTIAL_NOT_PRODUCED';$base.Diagnostic=[ordered]@{phase='ASSESSMENT_ROW_VALIDATE';json_type=$base.JsonType;index=$null;field='status';value='NOT_RUN';reason='Some rows record NOT_RUN under a confirmed incomplete prior V-02'}}
    else{$base.Result='AVAILABLE_INCOMPLETE_RUN' ;if($base.JsonType -eq 'OBJECT'){$base.Result='AVAILABLE_SINGLE_OBJECT'}}
    return [pscustomobject]$base
  }finally{$document.Dispose()}
}

function Invoke-Run18EvidenceReplay {
  param(
    [Parameter(Mandatory=$true)][string]$ArchivePath,
    [Parameter(Mandatory=$true)][long]$ExpectedArchiveBytes,
    [Parameter(Mandatory=$true)][string]$ExpectedArchiveSha256,
    [Parameter(Mandatory=$true)][string]$Destination,
    [string]$PriorRunStatus='UNKNOWN',
    [string]$PriorRunConclusion='UNKNOWN',
    [string]$ProgressPath='',
    [long]$MaximumExpandedBytes=2500000000L
  )
  $progress=[ordered]@{schema_version=1;run_id=50754488913;phase='INITIALIZE';result='IN_PROGRESS';archive_identity=[ordered]@{status='NOT_RUN';bytes=$null;sha256=$null};manifest=[ordered]@{status='NOT_RUN';path='evidence/SHA256SUMS';sha256=$null;files_verified=$null;expanded_payload_bytes=$null};prior_execution=[ordered]@{status='NOT_RUN'};mapping=[ordered]@{status='NOT_RUN';json_type='NOT_READ';row_count=$null;disposition='NOT_VERIFIED';diagnostic=$null};assessment=[ordered]@{status='NOT_RUN';json_type='NOT_READ';row_count=$null;disposition='NOT_VERIFIED';diagnostic=$null};source_digest_binding=[ordered]@{status='NOT_RUN';cvrf_sha256=$null;dotnet_releases_sha256=$null;aggregate_sha256=$null};cvrf_metadata_binding=[ordered]@{status='NOT_RUN'};failure=$null}
  $zip=$null
  if($ProgressPath){Write-Run18ReplayProgress -Path $ProgressPath -State $progress}
  try{
  $progress.phase='ARCHIVE_IDENTITY';if($ProgressPath){Write-Run18ReplayProgress -Path $ProgressPath -State $progress}
  if($ExpectedArchiveSha256 -notmatch '^[a-f0-9]{64}$'){throw 'Run 18 expected archive digest is invalid'}
  if(-not(Test-Path -LiteralPath $ArchivePath -PathType Leaf)){throw 'Run 18 artifact ZIP is missing'}
  $archiveItem=Get-Item -LiteralPath $ArchivePath -Force
  if(($archiveItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Run 18 artifact ZIP reparse point rejected'}
  if([long]$archiveItem.Length -ne $ExpectedArchiveBytes){throw 'Run 18 artifact ZIP byte count mismatch'}
  $archiveSha=(Get-FileHash -LiteralPath $archiveItem.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  if($archiveSha -cne $ExpectedArchiveSha256){throw 'Run 18 artifact ZIP SHA-256 mismatch'}
  $progress.archive_identity=[ordered]@{status='PASS';bytes=[long]$archiveItem.Length;sha256=$archiveSha};$progress.phase='MANIFEST';if($ProgressPath){Write-Run18ReplayProgress -Path $ProgressPath -State $progress}
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip=[IO.Compression.ZipFile]::OpenRead($archiveItem.FullName)
  try{
    $manifestEntries=@($zip.Entries|Where-Object{$_.FullName -ceq 'evidence/SHA256SUMS'})
    if($manifestEntries.Count -ne 1){throw 'Run 18 requires exactly one evidence/SHA256SUMS manifest'}
    $manifestStream=$manifestEntries[0].Open()
    try{$manifestSha=(Get-FileHash -InputStream $manifestStream -Algorithm SHA256).Hash.ToLowerInvariant()}finally{$manifestStream.Dispose()}
    $manifest=Get-VerifiedArchiveManifest -Archive $zip -ExpectedSha256 $manifestSha -ManifestPath 'evidence/SHA256SUMS' -MaximumEntryBytes 1000000000L -MaximumTotalBytes $MaximumExpandedBytes
    $progress.manifest=[ordered]@{status='PASS';path='evidence/SHA256SUMS';sha256=[string]$manifest.Sha256;files_verified=[int]$manifest.VerifiedFiles;expanded_payload_bytes=[long]$manifest.ExpandedBytes};$progress.phase='JSON_INPUTS';if($ProgressPath){Write-Run18ReplayProgress -Path $ProgressPath -State $progress}
    $required=@('evidence/v02-result.json','evidence/msrc-current-release.xml','evidence/dotnet-10-releases.json')
    $selected=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach($requiredPath in $required){$matches=@($zip.Entries|Where-Object{$_.FullName -ceq $requiredPath});if($matches.Count -ne 1){throw ('Run 18 required evidence file missing or ambiguous: '+$requiredPath)};$selected.Add($requiredPath,$matches[0])}
    $assessmentEntries=@($zip.Entries|Where-Object{$_.FullName -ceq 'evidence/advisory-assessment.json'});if($assessmentEntries.Count -gt 1){throw 'Run 18 advisory-assessment.json is ambiguous'};$assessmentPresent=($assessmentEntries.Count -eq 1);if($assessmentPresent){$selected.Add('evidence/advisory-assessment.json',$assessmentEntries[0])}
    $summaryEntries=@($zip.Entries|Where-Object{$_.FullName -ceq 'evidence/SUMMARY.md'});if($summaryEntries.Count -gt 1){throw 'Run 18 summary evidence is ambiguous'};if($summaryEntries.Count -eq 1){$selected.Add('evidence/SUMMARY.md',$summaryEntries[0])}
    foreach($path in $selected.Keys){if([long]$selected[$path].Length -gt 1000000000L){throw ('Run 18 selected evidence entry size limit: '+$path)}}
    $readEntryBytes={param([IO.Compression.ZipArchiveEntry]$Entry)$memory=[IO.MemoryStream]::new();$entryStream=$Entry.Open();try{$entryStream.CopyTo($memory);if([long]$memory.Length -ne [long]$Entry.Length){throw 'Run 18 ZIP entry length mismatch'};return ,$memory.ToArray()}finally{$entryStream.Dispose();$memory.Dispose()}}
    $bytes=@{};foreach($path in $selected.Keys){$bytes[$path]=& $readEntryBytes $selected[$path]}
    $utf8=[Text.UTF8Encoding]::new($false,$true)
    $v02Text=$utf8.GetString([byte[]]$bytes['evidence/v02-result.json']);$assessmentText='';if($assessmentPresent){$assessmentText=$utf8.GetString([byte[]]$bytes['evidence/advisory-assessment.json'])}
    $v02=ConvertFrom-Json -InputObject $v02Text -AsHashtable -ErrorAction Stop
    $progress.phase='V02_SCHEMA';if($ProgressPath){Write-Run18ReplayProgress -Path $ProgressPath -State $progress}
    $priorSummary='';if($selected.ContainsKey('evidence/SUMMARY.md')){$priorSummary=$utf8.GetString([byte[]]$bytes['evidence/SUMMARY.md'])};$priorBlockerCount=@($v02.blockers).Count;$priorV02IncompleteConfirmed=Test-Run18PriorV02Incomplete -RunStatus $PriorRunStatus -RunConclusion $PriorRunConclusion -SummaryText $priorSummary -V02 $v02
    $progress.prior_execution=[ordered]@{status=if($priorV02IncompleteConfirmed){'INCOMPLETE_CONFIRMED'}else{'NOT_CONFIRMED'};run_status=$PriorRunStatus;run_conclusion=$PriorRunConclusion;blocker_count=$priorBlockerCount};$progress.phase='MAPPING_JSON';if($ProgressPath){Write-Run18ReplayProgress -Path $ProgressPath -State $progress}
    $rawV02=[System.Text.Json.JsonDocument]::Parse($v02Text)
    try{$rawMsrc=$rawV02.RootElement.GetProperty('advisory').GetProperty('msrc');foreach($field in @('month','publication_date','update_date')){$rawValue=$rawMsrc.GetProperty($field);if($rawValue.ValueKind -ne [System.Text.Json.JsonValueKind]::String){throw ('Run 18 MSRC metadata field is not a raw JSON string: '+$field)};$v02.advisory.msrc[$field]=$rawValue.GetString()}}finally{$rawV02.Dispose()}
    if($v02.task -cne 'SA01-R7-B04' -or $v02.stage -cne 'V-02' -or $null -eq $v02.advisory -or $null -eq $v02.advisory.sources){throw 'Run 18 v02-result schema or identity is invalid'}
    try{$mappingDisposition=Get-Run18DotNetMappingDisposition -JsonText $v02Text -PriorV02IncompleteConfirmed $priorV02IncompleteConfirmed;$progress.mapping=[ordered]@{status='PASS';json_type=[string]$mappingDisposition.JsonType;row_count=[int]$mappingDisposition.RowCount;disposition=[string]$mappingDisposition.Disposition;reason=[string]$mappingDisposition.Reason;diagnostic=$null}}
    catch{$mappingFailure=[string]$_.Exception.Message;$mappingDiagnostic=Get-Run18MappingFailureDiagnostic -JsonText $v02Text -Reason $mappingFailure;$progress.mapping=[ordered]@{status='BLOCKED';json_type=[string]$mappingDiagnostic.json_type;row_count=$null;disposition='BLOCKED';reason=$mappingFailure;diagnostic=$mappingDiagnostic}}
    if($ProgressPath){Write-Run18ReplayProgress -Path $ProgressPath -State $progress}
    if($progress.mapping.status -eq 'BLOCKED'){throw ('Run 18 dotnet_cve_mappings diagnostic: '+$mappingFailure)}
    $progress.phase='ASSESSMENT_JSON';$assessmentDisposition=Get-Run18AssessmentDisposition -FilePresent $assessmentPresent -JsonText $assessmentText -PriorV02IncompleteConfirmed $priorV02IncompleteConfirmed
    $progress.assessment=[ordered]@{status=[string]$assessmentDisposition.Result;json_type=[string]$assessmentDisposition.JsonType;row_count=[int]$assessmentDisposition.RowCount;valid_row_count=[int]$assessmentDisposition.ValidRowCount;not_produced_row_indexes=@($assessmentDisposition.NotProducedRowIndexes);disposition=[string]$assessmentDisposition.Result;diagnostic=$assessmentDisposition.Diagnostic}
    if($ProgressPath){Write-Run18ReplayProgress -Path $ProgressPath -State $progress}
    $assessmentRows=@($assessmentDisposition.Rows)
    $destinationFull=[IO.Path]::GetFullPath($Destination)
    if(Test-Path -LiteralPath $destinationFull){throw 'Run 18 replay destination already exists'}
    $parent=[IO.Path]::GetDirectoryName($destinationFull);if(-not(Test-Path -LiteralPath $parent -PathType Container)){throw 'Run 18 replay destination parent is missing'}
    $parentItem=Get-Item -LiteralPath $parent -Force;if(($parentItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Run 18 replay destination parent reparse point rejected'}
    $evidenceDir=Join-Path $destinationFull 'evidence';New-Item -ItemType Directory -Path $evidenceDir -Force|Out-Null
    foreach($path in $selected.Keys){$leaf=Split-Path -Leaf $path;$target=Join-Path $evidenceDir $leaf;[IO.File]::WriteAllBytes($target,[byte[]]$bytes[$path])}
    $cvrfPath=Join-Path $evidenceDir 'msrc-current-release.xml';$dotnetPath=Join-Path $evidenceDir 'dotnet-10-releases.json'
    $progress.phase='SOURCE_DIGEST_BINDING';if($ProgressPath){Write-Run18ReplayProgress -Path $ProgressPath -State $progress}
    $cvrfSha=Get-VerifiedSnapshotSourceDigest -Records @($v02.advisory.sources) -ExpectedSource 'Microsoft MSRC CVRF' -FilePath $cvrfPath -DigestProperty 'stored_utf8_sha256'
    $dotnetSha=Get-VerifiedSnapshotSourceDigest -Records @($v02.advisory.sources) -ExpectedSource 'Microsoft .NET 10.0 release metadata' -FilePath $dotnetPath -DigestProperty 'sha256'
    $aggregateBytes=[Text.UTF8Encoding]::new($false).GetBytes(($cvrfSha+'|'+$dotnetSha));$aggregateSha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($aggregateBytes)).ToLowerInvariant()
    $progress.source_digest_binding=[ordered]@{status='PASS';cvrf_sha256=$cvrfSha;dotnet_releases_sha256=$dotnetSha;aggregate_sha256=$aggregateSha};$progress.phase='CVRF_METADATA_BINDING';if($ProgressPath){Write-Run18ReplayProgress -Path $ProgressPath -State $progress}
    [xml]$cvrfDoc=Get-Content -LiteralPath $cvrfPath -Raw
    $msrc=$v02.advisory.msrc
    $update=[pscustomobject]@{ID=[string]$msrc.month;InitialReleaseDate=[string]$msrc.publication_date;CurrentReleaseDate=[string]$msrc.update_date}
    $cvrfBinding=Get-MsrcCvrfMetadataAssessment -Document $cvrfDoc -Update $update
    if($cvrfBinding.Result -cne 'PASS'){$progress.cvrf_metadata_binding=[ordered]@{status='BLOCKED';result=[string]$cvrfBinding.Result;reason=[string]$cvrfBinding.Rationale};if($ProgressPath){Write-Run18ReplayProgress -Path $ProgressPath -State $progress};throw 'Run 18 CVRF metadata binding failed'}
    $progress.cvrf_metadata_binding=[ordered]@{status='PASS';result='PASS';document_id=[string]$cvrfBinding.Id;initial_release_date=[string]$cvrfBinding.InitialReleaseDate;current_release_date=[string]$cvrfBinding.CurrentReleaseDate};$progress.phase='ASSESSMENT_ROW_REPLAY';if($ProgressPath){Write-Run18ReplayProgress -Path $ProgressPath -State $progress}
    if([string]$assessmentDisposition.Result -like 'BLOCKED*'){throw 'Run 18 advisory-assessment.json is invalid; see persisted row diagnostic'}
    $cveSet=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($node in $cvrfDoc.SelectNodes("//*[local-name()='Vulnerability']/*[local-name()='CVE']")){$id=([string]$node.InnerText).Trim();if($id -match '^CVE-\d{4}-\d{4,}$'){$null=$cveSet.Add($id)}}
    $mappingRows=@();if($mappingDisposition.Disposition -eq 'REPLAYABLE_RECORDS'){$mappingRows=@($v02.advisory.dotnet_cve_mappings)};$mappedEvidence=[Collections.Generic.List[object]]::new();$mappingSources=@($v02.advisory.sources|Where-Object{[string]$_.source -ceq 'Microsoft .NET release notes'})
    foreach($mapping in $mappingRows){
      $id=[string]$mapping.cve_id;if($id -notmatch '^CVE-\d{4}-\d{4,}$' -or $mapping.result -notin @('MAPPED','UNKNOWN')){throw 'Run 18 .NET advisory mapping schema is invalid'}
      if($mapping.result -ceq 'MAPPED'){
        $matches=@($mappingSources|Where-Object{[string]$_.requested_uri -ceq [string]$mapping.source_url})
        if($matches.Count -ne 1 -or [string]$matches[0].result -cne 'PASS' -or [string]$matches[0].stored_utf8_sha256 -cne [string]$mapping.source_sha256){throw ('Run 18 .NET mapping source record mismatch: '+$id)}
        $notePath='evidence/'+[string]$matches[0].file;$noteEntries=@($zip.Entries|Where-Object{$_.FullName -ceq $notePath});if($noteEntries.Count -ne 1){throw ('Run 18 mapped release-note evidence missing or ambiguous: '+$id)}
        $noteStream=$noteEntries[0].Open();try{$noteSha=(Get-FileHash -InputStream $noteStream -Algorithm SHA256).Hash.ToLowerInvariant()}finally{$noteStream.Dispose()};if($noteSha -cne [string]$mapping.source_sha256){throw ('Run 18 mapped release-note digest mismatch: '+$id)}
        $mappedEvidence.Add([pscustomobject]@{cve_id=$id;source='Microsoft .NET release notes';source_sha256=[string]$mapping.source_sha256;source_url=[string]$mapping.source_url;scopes=@($mapping.scopes);sdk_fixed_version=[string]$mapping.fixed_sdk;runtime_fixed_version=[string]$mapping.fixed_runtime;nuget_fixed_version=[string]$mapping.fixed_nuget;release_version=[string]$mapping.release_version})|Out-Null
      }
    }
    $dotnetMap=Get-DotNetCveReleaseMap -Evidence @($mappedEvidence.ToArray()) -SourceSha256 $aggregateSha
    $productNodes=@($cvrfDoc.SelectNodes("//*[local-name()='FullProductName']"));$windowsProductName=if([string]$v02.os.caption -match '(?i)server core'){'Windows Server 2022 (Server Core installation)'}else{'Windows Server 2022'};$windowsProductIds=@($productNodes|Where-Object{$_.InnerText -ceq $windowsProductName}|ForEach-Object{$_.GetAttribute('ProductID')}|Where-Object{$_}|Select-Object -Unique);$dotnetProductIds=@($productNodes|Where-Object{$_.InnerText -ceq '.NET 10.0 installed on Windows'}|ForEach-Object{$_.GetAttribute('ProductID')}|Where-Object{$_}|Select-Object -Unique)
    if($windowsProductIds.Count -eq 0 -or $dotnetProductIds.Count -eq 0){throw 'Run 18 exact Windows or .NET CVRF product mapping is absent'}
    $sourceCvrfRows=@($assessmentRows|Where-Object{[string]$_.source -ceq 'Microsoft MSRC'});$replayedWindows=@()
    if($sourceCvrfRows.Count -eq 0){if($mappingDisposition.Disposition -ne 'NOT_PRODUCED' -and $assessmentDisposition.Result -notin @('NOT_PRODUCED','PARTIAL_NOT_PRODUCED')){throw 'Run 18 Microsoft MSRC assessment rows are absent'}}else{
      $windowsAge=[double]$sourceCvrfRows[0].source_age_minutes;$replayedWindows=Get-CvrfAdvisoryAssessment -Document $cvrfDoc -ComponentId ([string]$sourceCvrfRows[0].component_id) -ComponentVersion ([string]$sourceCvrfRows[0].version) -ProductIds $windowsProductIds -SourceSha256 $cvrfSha -SourceAgeMinutes $windowsAge -Source 'Microsoft MSRC'
      $rowIdentity={param([object[]]$Rows) @($Rows|ForEach-Object{$fixes=@($_.required_fix_ids|ForEach-Object{[string]$_}|Sort-Object -Unique);([string]$_.component_id+'|'+[string]$_.version+'|'+[string]$_.advisory_id+'|'+[string]$_.affected_range+'|'+($fixes -join ','))}|Sort-Object)}
      $storedWindowsIdentity=@(& $rowIdentity $sourceCvrfRows);$replayedWindowsIdentity=@(& $rowIdentity @($replayedWindows));if(($storedWindowsIdentity -join "`n") -cne ($replayedWindowsIdentity -join "`n")){throw 'Run 18 Windows CVRF product-to-advisory mapping replay mismatch'}
    }
    $sourceDotNetRows=@($assessmentRows|Where-Object{[string]$_.source -ceq 'Microsoft .NET'});$replayedDotNet=[Collections.Generic.List[object]]::new();$storedDotNetIdentity=@();$replayedDotNetIdentity=@()
    if($mappingDisposition.Disposition -eq 'REPLAYABLE_RECORDS'){
      foreach($group in @($sourceDotNetRows|Group-Object{[string]$_.component_id+'|'+[string]$_.version})){$first=$group.Group[0];$kind='';if([string]$first.component_id -ceq 'Microsoft .NET SDK'){$kind='DotNetSdk'}elseif([string]$first.component_id -match '^Microsoft \.NET runtime (?<name>Microsoft\.[^ ]+) (?<version>\d+\.\d+\.\d+)$'){$kind='DotNetRuntime';if([string]$Matches.version -cne [string]$first.version){throw 'Run 18 runtime component ID and version do not match'}}else{throw ('Run 18 unsupported Microsoft .NET component: '+[string]$first.component_id)};$actual=Get-CvrfAdvisoryAssessment -Document $cvrfDoc -ComponentId ([string]$first.component_id) -ComponentVersion ([string]$first.version) -ProductIds $dotnetProductIds -SourceSha256 $aggregateSha -SourceAgeMinutes ([double]$first.source_age_minutes) -Source 'Microsoft .NET' -ComponentKind $kind -DotNetCveMap $dotnetMap;foreach($row in $actual){$replayedDotNet.Add($row)|Out-Null}}
      $dotnetIdentity={param([object[]]$Rows) @($Rows|ForEach-Object{([string]$_.component_id+'|'+[string]$_.version+'|'+[string]$_.advisory_id+'|'+[string]$_.affected_range+'|'+[string]$_.fixed_version+'|'+[string]$_.status)}|Sort-Object)}
      $storedDotNetIdentity=@(& $dotnetIdentity $sourceDotNetRows);$replayedDotNetIdentity=@(& $dotnetIdentity @($replayedDotNet.ToArray()));if(($storedDotNetIdentity -join "`n") -cne ($replayedDotNetIdentity -join "`n")){throw 'Run 18 .NET CVRF and published fixed-version mapping replay mismatch'}
    }
    $sourceRows=[Collections.Generic.List[object]]::new()
    foreach($row in $assessmentRows){
      if([string]$row.status -ceq 'NOT_RUN' -and $priorV02IncompleteConfirmed){continue}
      if([string]$row.source -ceq 'Microsoft MSRC'){
        if([string]$row.advisory_id -ne 'NONE_REPORTED' -and -not $cveSet.Contains([string]$row.advisory_id)){throw ('Run 18 MSRC assessment CVE is absent from bound CVRF: '+[string]$row.advisory_id)}
        $row.source_sha256=$cvrfSha
      }elseif([string]$row.source -ceq 'Microsoft .NET'){
        if($mappingDisposition.Disposition -eq 'REPLAYABLE_RECORDS'){if([string]$row.advisory_id -ne 'NONE_REPORTED' -and -not $dotnetMap.ContainsKey([string]$row.advisory_id)){throw ('Run 18 .NET assessment CVE has no authenticated replay mapping: '+[string]$row.advisory_id)};$row.source_sha256=$aggregateSha}
        else{$row.historical_dotnet_mapping='NOT_PRODUCED';$row.source_sha256='NOT_VERIFIED'}
      }elseif([string]$row.source -ceq 'NuGet official vulnerability feed'){
        $nugetHash=[string]$v02.advisory.nuget_snapshot.combined_sha256;if($nugetHash -notmatch '^[a-f0-9]{64}$' -or [string]$row.source_sha256 -cne $nugetHash){throw 'Run 18 NuGet assessment source digest is not bound to the recorded complete snapshot'}
      }
      if([string]$row.status -notin @('FIXED','NOT_APPLICABLE_WITH_EVIDENCE','AFFECTED','UNKNOWN')){throw 'Run 18 assessment contains an unrecognized advisory status'}
      $sourceRows.Add($row)|Out-Null
    }
    $expected=@();if($null -ne $v02.advisory.components -and $null -ne $v02.advisory.components.expected){$expected=@($v02.advisory.components.expected|ForEach-Object{[string]$_}|Select-Object -Unique)}
    $replayResult='PASS';$historicalCoverage='PASS_MAPPING_COVERAGE'
    if($priorV02IncompleteConfirmed -or $mappingDisposition.Disposition -eq 'NOT_PRODUCED' -or $assessmentDisposition.Result -in @('NOT_PRODUCED','PARTIAL_NOT_PRODUCED')){$replayResult='PASS_WITH_LIMITATIONS';$historicalCoverage='NOT_ASSESSED_INCOMPLETE_HISTORICAL_V02'}else{
      if($expected.Count -ne [int]$v02.advisory.component_coverage.expected_count -or $sourceRows.Count -ne [int]$v02.advisory.component_coverage.assessment_rows){throw 'Run 18 component coverage counts do not match stored assessment'}
      $covered=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);foreach($row in $sourceRows){if([string]::IsNullOrWhiteSpace([string]$row.component_id) -or [string]::IsNullOrWhiteSpace([string]$row.version) -or [string]::IsNullOrWhiteSpace([string]$row.advisory_id) -or [string]::IsNullOrWhiteSpace([string]$row.affected_range)){throw 'Run 18 assessment row identity is incomplete'};$null=$covered.Add([string]$row.component_id)};foreach($component in $expected){if(-not $covered.Contains($component)){throw ('Run 18 expected component has no mapped assessment row: '+$component)}}
    }
    $progress.result=$replayResult;$progress.phase='COMPLETE';$progress.assessment_disposition=[string]$assessmentDisposition.Result;$progress.mapping_disposition=[string]$mappingDisposition.Disposition;if($ProgressPath){Write-Run18ReplayProgress -Path $ProgressPath -State $progress}
    return [pscustomobject]@{Result=$replayResult;ArtifactBytes=[long]$archiveItem.Length;ArchiveSha256=$archiveSha;ManifestPath='evidence/SHA256SUMS';ManifestSha256=$manifest.Sha256;ManifestFilesVerified=$manifest.VerifiedFiles;ExpandedPayloadBytes=$manifest.ExpandedBytes;CvrfSha256=$cvrfSha;DotNetReleaseSha256=$dotnetSha;AggregateSourceSha256=$aggregateSha;CvrfBinding='PASS';CvrfMappedRows=$replayedWindows.Count;DotNetMappingDisposition=[string]$mappingDisposition.Disposition;DotNetMappingJsonType=[string]$mappingDisposition.JsonType;DotNetMappingRowCount=[int]$mappingDisposition.RowCount;DotNetMappingReason=[string]$mappingDisposition.Reason;DotNetMappingDiagnostic=$mappingDisposition.Diagnostic;DotNetMappings=$mappedEvidence.Count;DotNetReplayRows=$replayedDotNet.Count;AssessmentRows=$sourceRows.Count;ExpectedComponents=$expected.Count;ComponentCoverage=$historicalCoverage;PriorV02IncompleteConfirmed=$priorV02IncompleteConfirmed;PriorV02BlockerCount=$priorBlockerCount;AssessmentDisposition=[string]$assessmentDisposition.Result;AssessmentJsonType=[string]$assessmentDisposition.JsonType;AssessmentRowCount=[int]$assessmentDisposition.RowCount;AssessmentDiagnostic=$assessmentDisposition.Diagnostic;RecordedAdvisoryClearance=[string]$v02.advisory.clearance;Destination=$destinationFull}
  }finally{if($null -ne $zip){$zip.Dispose()}}
  }catch{
    $progress.result='BLOCKED';$progress.failure=[ordered]@{phase=[string]$progress.phase;exception_type=$_.Exception.GetType().Name;reason=[string]$_.Exception.Message}
    if($ProgressPath){try{Write-Run18ReplayProgress -Path $ProgressPath -State $progress}catch{}}
    throw
  }
}
function Get-NuGetAdvisoryAssessment {
  param([object[]]$Components,[object]$VulnerabilityMap,[string]$SourceSha256,[double]$SourceAgeMinutes)
  $rows=[Collections.Generic.List[object]]::new()
  if($null -eq $Components -or @($Components).Count -eq 0){$rows.Add([pscustomobject]@{component_id='NuGet verifier dependency closure';version='UNKNOWN';advisory_id='UNKNOWN';affected_range='UNKNOWN';fixed_version=$null;status='UNKNOWN';source='NuGet official vulnerability feed';source_sha256=$SourceSha256;source_age_minutes=$SourceAgeMinutes;rationale='dependency closure is empty'})|Out-Null;return $rows.ToArray()}
  foreach($component in $Components){
    $id=[string]$component.component_id;$version=[string]$component.version;$entry=$null;$found=$false
    if($VulnerabilityMap -is [Collections.IDictionary]){foreach($key in $VulnerabilityMap.Keys){if([string]$key -ieq $id){$entry=$VulnerabilityMap[$key];$found=$true;break}}}else{$prop=@($VulnerabilityMap.PSObject.Properties|Where-Object{$_.Name -ieq $id}|Select-Object -First 1);if($prop.Count){$entry=$prop[0].Value;$found=$true}}
    if(-not $found){$rows.Add([pscustomobject]@{component_id=$id;version=$version;advisory_id='NONE_REPORTED';affected_range='No matching package ID in complete official NuGet vulnerability snapshot';fixed_version=$null;status='NOT_APPLICABLE_WITH_EVIDENCE';source='NuGet official vulnerability feed';source_sha256=$SourceSha256;source_age_minutes=$SourceAgeMinutes;rationale='package ID checked against the complete merged base and update snapshots'})|Out-Null;continue}
    if($entry -isnot [System.Array]){$rows.Add([pscustomobject]@{component_id=$id;version=$version;advisory_id='UNKNOWN';affected_range='UNKNOWN';fixed_version=$null;status='UNKNOWN';source='NuGet official vulnerability feed';source_sha256=$SourceSha256;source_age_minutes=$SourceAgeMinutes;rationale='package advisory entry has unsupported schema'})|Out-Null;continue}
    if(@($entry).Count -eq 0){$rows.Add([pscustomobject]@{component_id=$id;version=$version;advisory_id='NONE_REPORTED';affected_range='No active advisories for package ID in complete official snapshot';fixed_version=$null;status='NOT_APPLICABLE_WITH_EVIDENCE';source='NuGet official vulnerability feed';source_sha256=$SourceSha256;source_age_minutes=$SourceAgeMinutes;rationale='package ID checked against the complete merged base and update snapshots'})|Out-Null;continue}
    foreach($advisory in $entry){$url=[string]$advisory.url;$range=[string]$advisory.versions;$advisoryId='UNKNOWN';$trustedUrl=$false;try{$uri=[uri]$url;if($uri.Scheme -eq 'https' -and $uri.Host -in @('github.com','www.cve.org','nvd.nist.gov')){$advisoryId=($uri.AbsolutePath.TrimEnd('/').Split('/')[-1]);$trustedUrl=$true}}catch{};$result=Get-NuGetRangeDisposition -InstalledVersion $version -Range $range;if(-not $trustedUrl -or $advisoryId -notmatch '^(?i:GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}|CVE-\d{4}-\d{4,})'){$result=[pscustomobject]@{Status='UNKNOWN';FixedVersion=$null;Rationale='advisory URL or ID is not recognized as an authenticated public advisory reference'}};$rows.Add([pscustomobject]@{component_id=$id;version=$version;advisory_id=$advisoryId;affected_range=$range;fixed_version=$result.FixedVersion;status=$result.Status;source='NuGet official vulnerability feed';source_sha256=$SourceSha256;source_age_minutes=$SourceAgeMinutes;rationale=$result.Rationale;source_url=$url})|Out-Null}
  }
  return $rows.ToArray()
}
function Test-NuGetPriorUnknownRowResolved {
  param([object]$HistoricalRow,[object[]]$CurrentAssessment)
  if($null -eq $HistoricalRow -or [string]$HistoricalRow.component_id -eq '' -or [string]$HistoricalRow.version -eq '' -or [string]$HistoricalRow.advisory_id -eq ''){return $false}
  $current=@($CurrentAssessment|Where-Object{[string]$_.component_id -ieq [string]$HistoricalRow.component_id -and [string]$_.version -ceq [string]$HistoricalRow.version})
  if($current.Count -eq 0){return $false}
  $matching=@($current|Where-Object{[string]$_.advisory_id -ceq [string]$HistoricalRow.advisory_id})
  if($matching.Count -eq 0){return ($current.Count -eq 1 -and [string]$current[0].advisory_id -ceq 'NONE_REPORTED' -and [string]$current[0].status -ceq 'NOT_APPLICABLE_WITH_EVIDENCE')}
  return (@($matching|Where-Object{$_.status -notin @('FIXED','NOT_APPLICABLE_WITH_EVIDENCE')}).Count -eq 0)
}

function ConvertTo-StrictUtc([string]$Value,[string]$Label) {
  $parsed=[DateTimeOffset]::MinValue
  if([string]::IsNullOrWhiteSpace($Value) -or -not [DateTimeOffset]::TryParse($Value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$parsed)){throw ($Label+' timestamp missing or invalid')}
  return $parsed.ToUniversalTime()
}
function Get-TextSnapshotFreshness {
  param([string]$ResponseDateUtc,[DateTimeOffset]$NowUtc=[DateTimeOffset]::UtcNow,[double]$MaximumAgeMinutes=1445.0)
  $date=[DateTimeOffset]::MinValue
  if([string]::IsNullOrWhiteSpace($ResponseDateUtc) -or -not [DateTimeOffset]::TryParse($ResponseDateUtc,[System.Globalization.CultureInfo]::InvariantCulture,[System.Globalization.DateTimeStyles]::AssumeUniversal,[ref]$date)){return [pscustomobject]@{Result='BLOCKED';FailedPhase='TIMESTAMP_PARSE';AgeMinutes=$null;Rationale='HTTP response Date missing or invalid'}}
  $age=($NowUtc-$date.ToUniversalTime()).TotalMinutes
  if($age -lt -5 -or $age -gt $MaximumAgeMinutes){return [pscustomobject]@{Result='BLOCKED';FailedPhase='FRESHNESS_VALIDATION';AgeMinutes=[Math]::Round($age,2);Rationale='HTTP response Date is outside freshness window'}}
  return [pscustomobject]@{Result='PASS';FailedPhase=$null;AgeMinutes=[Math]::Round($age,2);Rationale='HTTP response Date is within freshness window'}
}
function Get-SanitizedExceptionMessage {
  param([Parameter(Mandatory=$true)][System.Exception]$Exception)
  $message=[string]$Exception.Message
  $message=[regex]::Replace($message,'https?://[^\s"''<>]+','<url>')
  $message=[regex]::Replace($message,'[\r\n\t\x00-\x1f]+',' ')
  $message=[regex]::Replace($message,'\s+',' ').Trim()
  if($message.Length -gt 240){$message=$message.Substring(0,240)}
  return $message
}
function Get-NuGetVerifierVersionFromDeps {
  param([Parameter(Mandatory=$true)][object]$Deps)
  if($Deps.libraries -isnot [System.Collections.IDictionary]){throw 'NuGet verifier deps manifest libraries missing'}
  $versionsFound=[Collections.Generic.List[string]]::new()
  foreach($libraryKey in $Deps.libraries.Keys){if([string]$libraryKey -match '^(?i:NuGet\.CommandLine\.XPlat)/(?<version>[^/]+)$'){$version=[string]$Matches.version;$null=ConvertTo-ComparableVersion $version;$versionsFound.Add($version)|Out-Null}}
  if($versionsFound.Count -ne 1){throw 'NuGet.CommandLine.XPlat exact version is not unique in deps manifest'}
  return $versionsFound[0]
}
function Get-NuGetIndexModel {
  param([object]$Index,[string]$IndexSha256,[string]$ResponseDateUtc,[DateTimeOffset]$NowUtc=[DateTimeOffset]::UtcNow)
  if($Index -isnot [array] -or @($Index).Count -lt 1 -or @($Index).Count -gt 16 -or $IndexSha256 -notmatch '^[a-fA-F0-9]{64}$'){throw 'NuGet index shape or digest invalid'}
  $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);$entries=[Collections.Generic.List[object]]::new();$baseCount=0
  foreach($item in $Index){$name=[string]$item.'@name';$id=[string]$item.'@id';if($name -notmatch '^[A-Za-z0-9_-]{1,32}$' -or -not $seen.Add($name)){throw 'NuGet page name invalid or duplicated'};$uri=$null;if(-not[uri]::TryCreate($id,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -ne 'https' -or $uri.Host -ne 'api.nuget.org' -or $uri.UserInfo){throw ('NuGet page URL untrusted: '+$name)};$updated=ConvertTo-StrictUtc ([string]$item.'@updated') ('NuGet @updated '+$name);if($name -ieq 'base'){$baseCount++};$entries.Add([pscustomobject]@{Name=$name;Uri=$uri.AbsoluteUri;Updated=$updated;UpdatedUtc=$updated.ToString('o')})|Out-Null}
  if($baseCount -ne 1 -or -not $seen.Contains('update') -or @($entries|Where-Object{$_.Name -ieq 'update'}).Count -ne 1){throw 'NuGet index requires unique base and update entries'}
  $response=ConvertTo-StrictUtc $ResponseDateUtc 'NuGet HTTP Date';$responseAge=($NowUtc-$response).TotalMinutes;$updates=@($entries|Where-Object{$_.Name -ine 'base'});$updateAge=0.0
  foreach($entry in $updates){$age=($NowUtc-$entry.Updated).TotalMinutes;if($age -lt -5 -or $age -gt 1445){throw ('NuGet update timestamp stale or future: '+$entry.Name)};$updateAge=[Math]::Max($updateAge,$age)}
  if($responseAge -lt -5 -or $responseAge -gt 1445){throw 'NuGet index HTTP Date stale or future'}
  $base=@($entries|Where-Object{$_.Name -ieq 'base'})[0]
  return [pscustomobject]@{IndexSha256=$IndexSha256.ToLowerInvariant();Entries=@($entries.ToArray());ResponseDateUtc=$response.ToString('o');ResponseAgeMinutes=$responseAge;BaseAgeMinutes=($NowUtc-$base.Updated).TotalMinutes;UpdateAgeMinutes=$updateAge;EffectiveAgeMinutes=[Math]::Max($responseAge,$updateAge)}
}
function Assert-NuGetIndexStable([object]$Before,[object]$After) {
  if([string]$Before.IndexSha256 -cne [string]$After.IndexSha256){throw 'NuGet index SHA-256 changed while fetching pages'}
  $a=@($Before.Entries|Sort-Object Name);$b=@($After.Entries|Sort-Object Name);if($a.Count -ne $b.Count){throw 'NuGet index page count changed during fetch'}
  for($i=0;$i -lt $a.Count;$i++){if($a[$i].Name -cne $b[$i].Name -or $a[$i].Uri -cne $b[$i].Uri -or $a[$i].UpdatedUtc -cne $b[$i].UpdatedUtc){throw 'NuGet index identity or timestamps changed during fetch'}}
  return $true
}
function Get-NuGetEffectiveSnapshot {
  param([object]$Before,[object]$After,[object[]]$Pages,[string]$BaselineUpdateUtc='2026-12-19T09:23:53Z',[string]$BaselineUpdateSha256='44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a',[DateTimeOffset]$NowUtc=[DateTimeOffset]::UtcNow)
  $null=Assert-NuGetIndexStable $Before $After;if(@($Pages).Count -ne @($Before.Entries).Count){throw 'NuGet page set incomplete'}
  $byName=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase);foreach($page in $Pages){if($byName.ContainsKey([string]$page.Name)){throw 'NuGet duplicate downloaded page'};$byName[[string]$page.Name]=$page}
  $merged=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase);$recordIdentity=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);$severityByRange=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase);$evidence=[Collections.Generic.List[object]]::new()
  foreach($entry in $Before.Entries){
    if(-not $byName.ContainsKey($entry.Name)){throw ('NuGet page missing: '+$entry.Name)};$page=$byName[$entry.Name]
    if($page.Uri -cne $entry.Uri -or $page.UpdatedUtc -cne $entry.UpdatedUtc -or $page.Result -cne 'PASS' -or $page.Sha256 -notmatch '^[a-f0-9]{64}$' -or $null -eq $page.Data){throw ('NuGet page binding/schema/digest failure: '+$entry.Name)}
    $pageMap=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase)
    if($page.Data -is [array]){if($page.Data.Count -ne 0){throw 'non-empty NuGet array page invalid'}}
    elseif($page.Data -is [Collections.IDictionary] -or $page.Data -is [pscustomobject]){
      $packagePairs=@();if($page.Data -is [Collections.IDictionary]){$packagePairs=@($page.Data.Keys|ForEach-Object{[pscustomobject]@{Name=[string]$_;Value=$page.Data[$_]}})}else{$packagePairs=@($page.Data.PSObject.Properties|ForEach-Object{[pscustomobject]@{Name=$_.Name;Value=$_.Value}})}
      foreach($prop in $packagePairs){$id=[string]$prop.Name;if(-not $id -or $id -cne $id.ToLowerInvariant() -or $pageMap.ContainsKey($id)){throw ('NuGet package key invalid or duplicate: '+$id)};if($prop.Value -isnot [array]){throw ('NuGet advisory value is not an array: '+$id)};$clean=[Collections.Generic.List[object]]::new();foreach($v in $prop.Value){$severity=0;$url=[string]$v.url;$range=[string]$v.versions;$u=$null;if(-not $url -or -not $range -or -not[int]::TryParse([string]$v.severity,[ref]$severity) -or $severity -lt 0 -or $severity -gt 3 -or -not[uri]::TryCreate($url,[UriKind]::Absolute,[ref]$u) -or $u.Scheme -ne 'https' -or $u.UserInfo){throw ('NuGet advisory record invalid: '+$id)};$clean.Add([pscustomobject]@{url=$u.AbsoluteUri;versions=$range;severity=$severity})|Out-Null};$pageMap[$id]=@($clean.ToArray())}
    }else{throw ('NuGet page is not a vulnerability dictionary: '+$entry.Name)}
    foreach($id in $pageMap.Keys){
      if(-not $merged.ContainsKey($id)){$merged[$id]=[Collections.Generic.List[object]]::new()}
      foreach($v in $pageMap[$id]){
        $rangeKey=$id.ToLowerInvariant()+'|'+$v.url.ToLowerInvariant()+'|'+([string]$v.versions).Trim()
        if($severityByRange.ContainsKey($rangeKey) -and [int]$severityByRange[$rangeKey] -ne [int]$v.severity){throw ('conflicting NuGet severity for '+$id+' '+$v.url+' '+$v.versions)}
        if(-not $severityByRange.ContainsKey($rangeKey)){$severityByRange[$rangeKey]=[int]$v.severity}
        $recordKey=$rangeKey+'|'+[string]$v.severity
        if($recordIdentity.Add($recordKey)){$merged[$id].Add([pscustomobject]@{url=[string]$v.url;versions=([string]$v.versions).Trim();severity=[int]$v.severity})|Out-Null}
      }
    }
    $evidence.Add([pscustomobject]@{name=$entry.Name;uri=$entry.Uri;updated_utc=$entry.UpdatedUtc;sha256=$page.Sha256.ToLowerInvariant()})|Out-Null
  }
  $update=@($Before.Entries|Where-Object{$_.Name -ieq 'update'})[0];$updatePage=$byName[$update.Name];$baseline=ConvertTo-StrictUtc $BaselineUpdateUtc 'accepted NuGet update baseline'
  if($update.Updated -lt $baseline){throw 'NuGet update timestamp rollback'}
  if($update.Updated -eq $baseline -and $updatePage.Sha256 -ine $BaselineUpdateSha256){throw 'NuGet update equivocation at accepted timestamp'}
  $indexAge=$After.ResponseAgeMinutes;$updateAge=($NowUtc-$update.Updated).TotalMinutes
  if($indexAge -lt -5 -or $indexAge -gt 1445 -or $updateAge -lt -5 -or $updateAge -gt 1445){throw 'NuGet effective index/update stream is stale or future'}
  $base=@($Before.Entries|Where-Object{$_.Name -ieq 'base'})[0];$hashInput=[Text.UTF8Encoding]::new($false).GetBytes(([string]$Before.IndexSha256+'|'+(($evidence|Sort-Object name|ForEach-Object{$_.name+':'+$_.sha256}) -join '|')));$sourceHash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($hashInput)).ToLowerInvariant()
  $finalMap=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase);foreach($packageId in $merged.Keys){$finalMap[$packageId]=@($merged[$packageId].ToArray())}
  return [pscustomobject]@{Map=$finalMap;IndexSha256=$Before.IndexSha256;Pages=@($evidence.ToArray());BaseAgeMinutes=($NowUtc-$base.Updated).TotalMinutes;UpdateAgeMinutes=$updateAge;IndexResponseAgeMinutes=$indexAge;EffectiveAgeMinutes=[Math]::Max($indexAge,$updateAge);CombinedSha256=$sourceHash;Result='PASS'}
}
function Get-Sa01WindowsCumulativePolicy {
  param([object]$Snapshot)
  $url='https://learn.microsoft.com/en-us/windows/deployment/update/servicing-stack-updates'
  if([string]$Snapshot.Uri -cne $url -or [string]$Snapshot.FinalHost -cne 'learn.microsoft.com' -or
    [int]$Snapshot.StatusCode -ne 200 -or [string]$Snapshot.Sha256 -notmatch '^[a-f0-9]{64}$'){throw 'Windows cumulative policy source identity is not bound'}
  $text=[Net.WebUtility]::HtmlDecode([regex]::Replace([string]$Snapshot.Text,'(?is)<script\b.*?</script>|<style\b.*?</style>|<[^>]+>',' '))
  $text=[regex]::Replace($text,'\s+',' ')
  if($text -notmatch '(?i)Windows Server' -or $text -notmatch '(?i)Each cumulative update includes the changes and fixes from all previous updates'){
    throw 'Microsoft cumulative update policy statement is missing'
  }
  [pscustomobject]@{result='PASS';source_url=$url;source_sha256=[string]$Snapshot.Sha256;scope='WINDOWS_SERVER_SAME_PRODUCT_ARCHITECTURE_SERVICING_BRANCH'}
}
function Get-WindowsCumulativeFixDisposition {
  param([string[]]$RequiredFixIds,[object[]]$EvidenceRows,[string]$InstalledBuild,[string]$InstalledKb,[string]$Product='Windows Server 2022',[string]$Architecture='x64',[string]$ServicingBranch='LTSC',[object[]]$AlternativeFixGroups=@())
  if($InstalledBuild -notmatch '^20348\.\d+$' -or $InstalledKb -notmatch '^KB\d{6,8}$' -or $Product -cne 'Windows Server 2022' -or $Architecture -cne 'x64' -or $ServicingBranch -cne 'LTSC'){return [pscustomobject]@{Status='UNKNOWN';Evidence=@();RemediationGroups=@();Rationale='installed Windows product/architecture/branch/build not fully bound'}}
  $current=@($EvidenceRows|Where-Object{$_.kb -ieq $InstalledKb -and $_.product -ceq $Product -and $_.architecture -ceq $Architecture -and $_.servicing_branch -ceq $ServicingBranch -and $_.build -ceq $InstalledBuild -and $_.cumulative -ceq 'YES' -and $_.source_sha256 -match '^[a-f0-9]{64}$' -and $_.source_url})
  if($current.Count -ne 1){return [pscustomobject]@{Status='UNKNOWN';Evidence=@();RemediationGroups=@();Rationale='installed cumulative update lacks unique official evidence'}}
  $groups=[Collections.Generic.List[object]]::new()
  if($AlternativeFixGroups -and @($AlternativeFixGroups).Count -gt 0){foreach($group in $AlternativeFixGroups){$ids=@($group.required_fix_ids|ForEach-Object{([string]$_).ToUpperInvariant()}|Select-Object -Unique);$groups.Add([pscustomobject]@{group_id=[string]$group.group_id;relation='ALTERNATIVE_REMEDIATION';required_fix_ids=$ids;description=[string]$group.description;source_basis='one distinct CVRF Vendor Fix remediation record'})|Out-Null}}
  elseif($RequiredFixIds -and @($RequiredFixIds).Count -gt 0){$ids=@($RequiredFixIds|ForEach-Object{([string]$_).ToUpperInvariant()}|Select-Object -Unique);$groups.Add([pscustomobject]@{group_id='CVRF-CUMULATIVE-REQUIRED';relation='CUMULATIVE_REQUIRED';required_fix_ids=$ids;description='All remediation identifiers in this obligation must be evidenced';source_basis='explicit caller-supplied conjunctive requirement'})|Out-Null}
  if($groups.Count -eq 0){return [pscustomobject]@{Status='UNKNOWN';Evidence=@();RemediationGroups=@();Rationale='no CVRF remediation KB is mapped to exact product'}}
  $groupResults=[Collections.Generic.List[object]]::new()
  foreach($group in $groups){
    $groupEvidence=[Collections.Generic.List[object]]::new();$groupStatus='FIXED';$fixes=@($group.required_fix_ids)
    if($fixes.Count -eq 0){$groupStatus='UNKNOWN'}
    foreach($fix in $fixes){
      if($fix -notmatch '^KB\d{6,8}$'){$groupStatus='UNKNOWN';break}
      $targets=@($EvidenceRows|Where-Object{$_.kb -ieq $fix -and $_.product -ceq $Product -and $_.architecture -ceq $Architecture -and $_.servicing_branch -ceq $ServicingBranch -and $_.cumulative -ceq 'YES' -and $_.source_sha256 -match '^[a-f0-9]{64}$' -and $_.source_url})
      if($targets.Count -ne 1){$groupStatus='UNKNOWN';$groupEvidence.Add([pscustomobject]@{required_kb=$fix;result='UNKNOWN';reason='required remediation KB lacks unique same-product official evidence'})|Out-Null;break}
      $policyEdge=$false
      if($fix -ieq $InstalledKb){$pathIds=@($InstalledKb)}else{
        $q=[Collections.Generic.Queue[object]]::new();$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);$q.Enqueue([pscustomobject]@{kb=$InstalledKb;path=@($InstalledKb)});$pathIds=$null
        while($q.Count -gt 0 -and $null -eq $pathIds){$state=$q.Dequeue();$nodeKb=[string]$state.kb;if(-not $seen.Add($nodeKb)){continue};$nodes=@($EvidenceRows|Where-Object{$_.kb -ieq $nodeKb -and $_.product -ceq $Product -and $_.architecture -ceq $Architecture -and $_.servicing_branch -ceq $ServicingBranch -and $_.cumulative -ceq 'YES' -and $_.source_sha256 -match '^[a-f0-9]{64}$' -and $_.source_url});if($nodes.Count -ne 1){continue};foreach($parent in @($nodes[0].includes_kbs)){if([string]$parent -match '^KB\d{6,8}$'){$nextPath=@($state.path)+@([string]$parent);if([string]$parent -ieq $fix){$pathIds=$nextPath;break};$q.Enqueue([pscustomobject]@{kb=[string]$parent;path=$nextPath})}}}
        if($null -eq $pathIds){
          $target=$targets[0];$currentPolicy=if($current[0].PSObject.Properties['cumulative_policy']){$current[0].cumulative_policy}else{$null}
          $targetPolicy=if($target.PSObject.Properties['cumulative_policy']){$target.cumulative_policy}else{$null}
          $policyUrl='https://learn.microsoft.com/en-us/windows/deployment/update/servicing-stack-updates'
          $boundPolicy=($null -ne $currentPolicy -and $null -ne $targetPolicy -and
            $currentPolicy.result -ceq 'PASS' -and $targetPolicy.result -ceq 'PASS' -and
            $currentPolicy.source_url -ceq $policyUrl -and $targetPolicy.source_url -ceq $policyUrl -and
            $currentPolicy.source_sha256 -match '^[a-f0-9]{64}$' -and $currentPolicy.source_sha256 -ceq $targetPolicy.source_sha256)
          $boundNodes=$false
          if($boundPolicy){
            $boundNodes=(@(@($current[0],$target)|Where-Object{
              $_.PSObject.Properties['support_sha256'] -and $_.PSObject.Properties['catalog_sha256'] -and $_.PSObject.Properties['release_history_sha256'] -and
              $_.build -match '^20348\.\d+$' -and $_.support_sha256 -match '^[a-f0-9]{64}$' -and
              $_.catalog_sha256 -match '^[a-f0-9]{64}$' -and $_.release_history_sha256 -match '^[a-f0-9]{64}$'
            })).Count -eq 2
          }
          if($boundPolicy -and $boundNodes -and [version]$InstalledBuild -gt [version]$target.build){
            $pathIds=@($InstalledKb,$fix);$policyEdge=$true
          }
        }
        if($null -eq $pathIds){$groupStatus='UNKNOWN';$groupEvidence.Add([pscustomobject]@{required_kb=$fix;result='UNKNOWN';reason=('no evidence path from '+$InstalledKb+' to '+$fix)})|Out-Null;break}
      }
      $pathNodes=[Collections.Generic.List[object]]::new();$pathEdges=[Collections.Generic.List[object]]::new()
      foreach($nodeKb in $pathIds){$node=@($EvidenceRows|Where-Object{$_.kb -ieq $nodeKb -and $_.product -ceq $Product -and $_.architecture -ceq $Architecture -and $_.servicing_branch -ceq $ServicingBranch -and $_.cumulative -ceq 'YES'});if($node.Count -ne 1){$groupStatus='UNKNOWN';break};$pathNodes.Add([pscustomobject]@{kb=[string]$node[0].kb;build=[string]$node[0].build;source_url=[string]$node[0].source_url;source_sha256=[string]$node[0].source_sha256;support_sha256=[string]$node[0].support_sha256;catalog_sha256=[string]$node[0].catalog_sha256;release_history_sha256=[string]$node[0].release_history_sha256;includes_kbs=@($node[0].includes_kbs)})|Out-Null}
      for($i=0;$i -lt ($pathIds.Count-1);$i++){$from=@($EvidenceRows|Where-Object{$_.kb -ieq $pathIds[$i] -and $_.product -ceq $Product -and $_.architecture -ceq $Architecture -and $_.servicing_branch -ceq $ServicingBranch -and $_.cumulative -ceq 'YES'});if($from.Count -ne 1){$groupStatus='UNKNOWN';break}
        if($policyEdge -and $i -eq 0){
          $pathEdges.Add([pscustomobject]@{from_kb=[string]$pathIds[$i];relation='SAME_BRANCH_CUMULATIVE_POLICY_AND_BUILD';to_kb=[string]$pathIds[$i+1];source_sha256=[string]$currentPolicy.source_sha256;source_url=[string]$currentPolicy.source_url})|Out-Null
        }else{
          if(@($from[0].includes_kbs|Where-Object{$_ -ieq $pathIds[$i+1]}).Count -ne 1){$groupStatus='UNKNOWN';break}
          $pathEdges.Add([pscustomobject]@{from_kb=[string]$pathIds[$i];relation='includes_kb';to_kb=[string]$pathIds[$i+1];source_sha256=[string]$from[0].source_sha256;source_url=[string]$from[0].source_url})|Out-Null
        }}
      if($groupStatus -ne 'FIXED'){break};$groupEvidence.Add([pscustomobject]@{required_kb=$fix;result='FIXED';path=@($pathIds);path_nodes=@($pathNodes.ToArray());path_edges=@($pathEdges.ToArray())})|Out-Null
    }
    $groupResults.Add([pscustomobject]@{group_id=$group.group_id;relation=$group.relation;required_fix_ids=@($group.required_fix_ids);status=$groupStatus;evidence=@($groupEvidence.ToArray());source_basis=$group.source_basis})|Out-Null
  }
  $accepted=@($groupResults|Where-Object{$_.status -eq 'FIXED'});$resultEvidence=if($accepted.Count){@($accepted[0].evidence)}else{@($groupResults|ForEach-Object{$_.evidence})};$status=if($accepted.Count){'FIXED'}else{'UNKNOWN'}
  return [pscustomobject]@{Status=$status;Evidence=$resultEvidence;RemediationGroups=@($groupResults.ToArray());Rationale=if($accepted.Count){'at least one complete alternative remediation group is evidenced; every KB within that group has a verified product/build/architecture/branch path'}else{'no complete remediation group has an authenticated installed cumulative-fix path'};InstalledKb=$InstalledKb;InstalledBuild=$InstalledBuild;Product=$Product;Architecture=$Architecture;ServicingBranch=$ServicingBranch}
}
function Get-PriorWindowsArchitectureEvidence {
  param([Collections.IDictionary]$PriorOs,[Collections.IDictionary]$Run5Evidence,[string]$EvidenceSha256)
  if($null -eq $PriorOs -or $null -eq $Run5Evidence -or $EvidenceSha256 -notmatch '^[a-f0-9]{64}$'){return [pscustomobject]@{Result='UNKNOWN';Architecture=$null;Rationale='prior Windows identity or accepted Run 5 evidence digest is unavailable'}}
  $priorProduct=([string]$PriorOs.caption -replace '^(?i:Microsoft)\s+','').Trim()
  $matches=([long]$Run5Evidence.run_id -eq 50332390499 -and [string]$Run5Evidence.repository -ceq 'vitjons-ux/sa01-public-trust-verification' -and [string]$Run5Evidence.runner_os -ceq 'Windows' -and [string]$Run5Evidence.runner_arch -ceq 'X64' -and [string]$Run5Evidence.image_os -ceq [string]$PriorOs.image_os -and [string]$Run5Evidence.image_version -ceq [string]$PriorOs.image_version -and [string]$Run5Evidence.windows_product -ceq $priorProduct -and [string]$Run5Evidence.windows_build -ceq [string]$PriorOs.build -and [string]$Run5Evidence.os_build_gate -ceq 'PASS')
  if(-not $matches){return [pscustomobject]@{Result='UNKNOWN';Architecture=$null;EvidenceSha256=$EvidenceSha256;SourceRunId=50332390499;Rationale='accepted Run 5 runner OS, architecture, product, image version, or build does not exactly match the historical V-02 Windows identity'}}
  return [pscustomobject]@{Result='IDENTITY_MATCH';Architecture='AMD64';EvidenceSha256=$EvidenceSha256;SourceRunId=50332390499;ImageOs=[string]$Run5Evidence.image_os;ImageVersion=[string]$Run5Evidence.image_version;WindowsProduct=[string]$Run5Evidence.windows_product;WindowsBuild=[string]$Run5Evidence.windows_build;RunnerArchitecture=[string]$Run5Evidence.runner_arch;Rationale='accepted Run 5 evidence matches the historical V-02 Windows product, image OS/version, and build; GitHub X64 runner architecture maps to Windows AMD64'}
}
function Get-DotNetCveReleaseMap {
  param([object[]]$Evidence,[string]$SourceSha256)
  if($SourceSha256 -notmatch '^[a-f0-9]{64}$'){throw 'dotnet CVE source digest missing'}
  $map=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase)
  foreach($e in $Evidence){
    $id=[string]$e.cve_id
    if($id -notmatch '^CVE-\d{4}-\d{4,}$' -or $e.source -cne 'Microsoft .NET release notes' -or $e.source_sha256 -notmatch '^[a-f0-9]{64}$'){throw 'dotnet CVE evidence/source invalid'}
    $scopes=@($e.scopes|ForEach-Object{[string]$_}|Select-Object -Unique)
    if($scopes.Count -eq 0 -or @($scopes|Where-Object{$_ -notin @('DotNetSdk','DotNetRuntime','NuGetVerifier','OutsideVerifierRuntime')}).Count -gt 0){throw ('dotnet CVE component scope unknown: '+$id)}
    foreach($scope in $scopes){
      if($scope -eq 'OutsideVerifierRuntime'){continue}
      $fixed=switch($scope){'DotNetSdk'{[string]$e.sdk_fixed_version}'DotNetRuntime'{[string]$e.runtime_fixed_version}'NuGetVerifier'{[string]$e.nuget_fixed_version}}
      if(-not $fixed){throw ('per-CVE fixed version absent: '+$id+' '+$scope)}
      $null=ConvertTo-ComparableVersion $fixed
    }
    if($map.ContainsKey($id)){throw ('duplicate .NET CVE mapping: '+$id)}
    $map[$id]=[pscustomobject]@{cve_id=$id;scopes=$scopes;sdk_fixed_version=[string]$e.sdk_fixed_version;runtime_fixed_version=[string]$e.runtime_fixed_version;nuget_fixed_version=[string]$e.nuget_fixed_version;release_version=[string]$e.release_version;source_sha256=[string]$e.source_sha256;source_url=[string]$e.source_url;line=[string]$e.line}
  }
  return $map
}
function Get-DotNetFixedVersionForCve {
  param([string]$CveId,[string]$ComponentKind,[object]$CveMap)
  if($CveMap -isnot [Collections.IDictionary] -or -not $CveMap.ContainsKey($CveId)){return [pscustomobject]@{Known=$false;InScope=$false;FixedVersion=$null;Rationale='official per-CVE release-note mapping missing'}}
  $m=$CveMap[$CveId]
  if(@($m.scopes) -notcontains $ComponentKind){return [pscustomobject]@{Known=$true;InScope=$false;FixedVersion=$null;Rationale='official release-note evidence scopes CVE outside this verifier component'}}
  $field=switch($ComponentKind){'DotNetSdk'{'sdk_fixed_version'}'DotNetRuntime'{'runtime_fixed_version'}'NuGetVerifier'{'nuget_fixed_version'}default{$null}}
  if(-not $field -or -not $m.$field){return [pscustomobject]@{Known=$false;InScope=$true;FixedVersion=$null;Rationale='per-CVE component fixed release missing'}}
  return [pscustomobject]@{Known=$true;InScope=$true;FixedVersion=[string]$m.$field;Rationale=('official CVE mapping fixed '+$ComponentKind+' at '+$m.$field)}
}
function ConvertFrom-GitHubDotNetAdvisoryJson {
  param([Parameter(Mandatory=$true)][string]$Json,[string]$ExpectedCveId,[int]$ExpectedIssueNumber=0,[string]$SourceUrl)
  $parsed=$null;$createdRaw=$null;$updatedRaw=$null;$mode='System.Text.Json raw timestamp validation'
  try{
    $document=[System.Text.Json.JsonDocument]::Parse($Json)
    try{
      $root=$document.RootElement;if($root.ValueKind -ne [System.Text.Json.JsonValueKind]::Object){throw 'GitHub advisory JSON root is not an object'}
      $createdElement=[System.Text.Json.JsonElement]::new();$updatedElement=[System.Text.Json.JsonElement]::new()
      if(-not $root.TryGetProperty('created_at',[ref]$createdElement) -or $createdElement.ValueKind -ne [System.Text.Json.JsonValueKind]::String){throw 'created_at is missing or is not a JSON string'}
      if(-not $root.TryGetProperty('updated_at',[ref]$updatedElement) -or $updatedElement.ValueKind -ne [System.Text.Json.JsonValueKind]::String){throw 'updated_at is missing or is not a JSON string'}
      $createdRaw=$createdElement.GetString();$updatedRaw=$updatedElement.GetString()
    }finally{$document.Dispose()}
    $convertCommand=Get-Command ConvertFrom-Json -ErrorAction Stop
    if($convertCommand.Parameters.ContainsKey('DateKind')){$parsed=ConvertFrom-Json -InputObject $Json -AsHashtable -DateKind String -ErrorAction Stop;$mode='ConvertFrom-Json -DateKind String'}
    else{$parsed=ConvertFrom-Json -InputObject $Json -AsHashtable -ErrorAction Stop;if($parsed -is [Collections.IDictionary]){$parsed['created_at']=$createdRaw;$parsed['updated_at']=$updatedRaw}else{throw 'JSON parser did not return an object'};$mode='System.Text.Json raw timestamp fallback'}
  }catch{return [pscustomobject]@{Result='BLOCKED_SCHEMA';Data=$null;ParserMode=$mode;Rationale=('GitHub advisory JSON parse/type failure: '+$_.Exception.Message)}}
  $createdUtc=[DateTimeOffset]::MinValue;$updatedUtc=[DateTimeOffset]::MinValue;$styles=[Globalization.DateTimeStyles]::RoundtripKind
  $createdValid=($createdRaw -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z$') -and [DateTimeOffset]::TryParse($createdRaw,[Globalization.CultureInfo]::InvariantCulture,$styles,[ref]$createdUtc) -and $createdUtc.Offset -eq [TimeSpan]::Zero
  $updatedValid=($updatedRaw -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z$') -and [DateTimeOffset]::TryParse($updatedRaw,[Globalization.CultureInfo]::InvariantCulture,$styles,[ref]$updatedUtc) -and $updatedUtc.Offset -eq [TimeSpan]::Zero
  if(-not $createdValid -or -not $updatedValid){return [pscustomobject]@{Result='BLOCKED_SCHEMA';Data=$null;ParserMode=$mode;Rationale='created_at or updated_at is not a valid UTC ISO-8601 timestamp ending in Z'}}
  if($updatedUtc -lt $createdUtc){return [pscustomobject]@{Result='BLOCKED_SCHEMA';Data=$null;ParserMode=$mode;Rationale='updated_at precedes created_at'}}
  $issueNumber=0;if($parsed.number -is [int] -or $parsed.number -is [long]){$issueNumber=[int]$parsed.number}else{return [pscustomobject]@{Result='BLOCKED_SCHEMA';Data=$null;ParserMode=$mode;Rationale='GitHub advisory issue number is not an integer'}}
  $sourceIssueNumber=0;if($SourceUrl -match '^https://api\.github\.com/repos/dotnet/announcements/issues/(?<n>\d+)$'){$sourceIssueNumber=[int]$Matches.n}else{return [pscustomobject]@{Result='BLOCKED_SCHEMA';Data=$null;ParserMode=$mode;Rationale='GitHub advisory source URL is outside the exact official repository issue path'}}
  if($issueNumber -le 0 -or ($ExpectedIssueNumber -gt 0 -and $issueNumber -ne $ExpectedIssueNumber) -or $sourceIssueNumber -ne $issueNumber -or [string]$parsed.repository_url -cne 'https://api.github.com/repos/dotnet/announcements' -or [string]$parsed.html_url -cne ('https://github.com/dotnet/announcements/issues/'+$issueNumber)){return [pscustomobject]@{Result='BLOCKED_SCHEMA';Data=$null;ParserMode=$mode;Rationale='GitHub advisory repository, issue, or source identity mismatch'}}
  if($ExpectedCveId){if([string]$ExpectedCveId -notmatch '^CVE-\d{4}-\d{4,}$' -or [string]$parsed.title -notmatch ('(?i)(?<![A-Z0-9])'+[regex]::Escape($ExpectedCveId)+'(?!\d)')){return [pscustomobject]@{Result='BLOCKED_SCHEMA';Data=$null;ParserMode=$mode;Rationale='GitHub advisory CVE identity mismatch'}}}
  elseif([string]$parsed.title -notmatch '(?i)CVE-\d{4}-\d{4,}') {return [pscustomobject]@{Result='BLOCKED_SCHEMA';Data=$null;ParserMode=$mode;Rationale='GitHub advisory title has no CVE identity'}}
  if([string]$parsed.body -notmatch '(?im)^##\s+(?:<a\b[^>]*>\s*</a>\s*)?Affected Packages\s*$'){return [pscustomobject]@{Result='BLOCKED_SCHEMA';Data=$null;ParserMode=$mode;Rationale='GitHub advisory Affected Packages section is missing'}}
  $parsed['created_at']=$createdRaw;$parsed['updated_at']=$updatedRaw
  return [pscustomobject]@{Result='PASS';Data=$parsed;ParserMode=$mode;CreatedUtc=$createdRaw;UpdatedUtc=$updatedRaw;IssueNumber=$issueNumber;CveId=if($ExpectedCveId){$ExpectedCveId}else{([regex]::Match([string]$parsed.title,'(?i)CVE-\d{4}-\d{4,}')).Value};Rationale='GitHub advisory schema, identity, UTC timestamp types, chronology, and affected-package section validated from raw JSON'}
}
function ConvertFrom-DotNetAnnouncementAdvisory {
  param([Parameter(Mandatory=$true)][object]$Issue,[Parameter(Mandatory=$true)][string]$CveId,[Parameter(Mandatory=$true)][string]$SourceUrl,[Parameter(Mandatory=$true)][string]$SourceSha256)
  if($CveId -notmatch '^CVE-\d{4}-\d{4,}$' -or $SourceSha256 -notmatch '^[a-f0-9]{64}$' -or $SourceUrl -notmatch '^https://api\.github\.com/repos/dotnet/announcements/issues/\d+$'){return [pscustomobject]@{Result='UNKNOWN';CveId=$CveId;Rationale='official .NET advisory source identity or digest invalid'}}
  $sourceIssueNumber=0;$htmlIssueNumber=0;if($SourceUrl -match '/issues/(?<n>\d+)$'){$sourceIssueNumber=[int]$Matches.n};if([string]$Issue.html_url -match '/issues/(?<n>\d+)$'){$htmlIssueNumber=[int]$Matches.n}
  if([string]$Issue.title -notmatch ('(?i)(?<![A-Z0-9])'+[regex]::Escape($CveId)+'(?!\d)') -or [string]$Issue.repository_url -cne 'https://api.github.com/repos/dotnet/announcements' -or [string]$Issue.html_url -notmatch '^https://github\.com/dotnet/announcements/issues/\d+$' -or [int]$Issue.number -le 0 -or $sourceIssueNumber -ne [int]$Issue.number -or $htmlIssueNumber -ne [int]$Issue.number){return [pscustomobject]@{Result='UNKNOWN';CveId=$CveId;Rationale='GitHub issue identity does not bind to the expected official .NET advisory'}}
  $lines=@(([string]$Issue.body) -split '\r?\n');$inAffected=$false;$headers=[Collections.Generic.List[string]]::new();$records=[Collections.Generic.List[object]]::new();$tableHeaderSeen=$false;$malformed=$false
  foreach($line in $lines){
    if(-not $inAffected){if($line -match '(?i)^##\s+(?:<a\b[^>]*>\s*</a>\s*)?Affected Packages\s*$'){$inAffected=$true};continue}
    if($line -match '(?i)^##\s+' ){break}
    if($line -match '^###\s+(.+?)\s*$'){$headers.Add(([Net.WebUtility]::HtmlDecode($Matches[1])).Trim())|Out-Null;$tableHeaderSeen=$false;continue}
    $trim=$line.Trim();if(-not $trim.Contains('|')){continue};$cells=@($trim.Trim('|').Split('|')|ForEach-Object{([Net.WebUtility]::HtmlDecode(([string]$_).Trim()))})
    if($cells.Count -ne 3){$malformed=$true;break}
    if($cells[0] -match '^(?i:Package|Product)$' -and $cells[1] -match '(?i)Affected' -and $cells[2] -match '(?i)(Patched|Fixed)'){$tableHeaderSeen=$true;continue}
    if(@($cells|Where-Object{$_ -notmatch '^:?-{2,}:?$'}).Count -eq 0){continue}
    if(-not $tableHeaderSeen){$malformed=$true;break}
    $package=[regex]::Replace([string]$cells[0],'\[([^\]]+)\]\([^)]+\)','$1').Trim();$affected=[string]$cells[1];$fixed=[string]$cells[2]
    if($package -notmatch '^[A-Za-z0-9][A-Za-z0-9._ -]{0,127}$' -or $affected -notmatch '^(?:>=|>|=|<=|<|\[|\().+' -or $fixed -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.-]+)?$' -or -not(Test-DotNetPublishedVersionRange -Range $affected)){$malformed=$true;break}
    $records.Add([pscustomobject]@{package_id=$package;affected_range=$affected;fixed_version=$fixed;product_section=if($headers.Count){$headers[$headers.Count-1]}else{'UNSCOPED'}})|Out-Null
  }
  if(-not $inAffected -or $malformed -or $records.Count -eq 0){return [pscustomobject]@{Result='UNKNOWN';CveId=$CveId;Rationale=if(-not $inAffected){'official .NET advisory has no Affected Packages section'}elseif($malformed){'official .NET advisory package table is malformed or ambiguous'}else{'official .NET advisory package table contains no records'};SourceUrl=$SourceUrl;SourceSha256=$SourceSha256}}
  $duplicates=@($records|Group-Object{($_.package_id.ToLowerInvariant()+'|'+$_.affected_range+'|'+$_.fixed_version+'|'+$_.product_section.ToLowerInvariant())}|Where-Object{$_.Count -gt 1});if($duplicates.Count -gt 0){return [pscustomobject]@{Result='UNKNOWN';CveId=$CveId;Rationale='official .NET advisory repeats an identical package-range row';SourceUrl=$SourceUrl;SourceSha256=$SourceSha256}}
  return [pscustomobject]@{Result='PASS';CveId=$CveId;IssueNumber=[int]$Issue.number;Title=[string]$Issue.title;CreatedUtc=[string]$Issue.created_at;UpdatedUtc=[string]$Issue.updated_at;Source='Microsoft .NET announcements';SourceUrl=$SourceUrl;SourceSha256=$SourceSha256;AffectedPackages=@($records.ToArray());Rationale='exact CVE and complete affected-package tables parsed from the official .NET announcement issue'}
}
function ConvertFrom-DotNetPublishedVersionRange {
  param([Parameter(Mandatory=$true)][string]$Range)
  $text=$Range.Trim();if(-not $text){return [pscustomobject]@{Valid=$false;Clauses=@();Rationale='published affected version range is empty'}}
  $parts=@([regex]::Split($text,'\s*(?:,|;|\band\b)\s*',[Text.RegularExpressions.RegexOptions]::IgnoreCase)|ForEach-Object{$_.Trim()}|Where-Object{$_})
  if($parts.Count -eq 0){return [pscustomobject]@{Valid=$false;Clauses=@();Rationale='published affected version range has no clauses'}}
  $clauses=[Collections.Generic.List[object]]::new()
  foreach($part in $parts){if($part -notmatch '^(?<operator>>=|<=|>|<|=)\s*(?<version>\d+(?:\.\d+){2,3}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$'){return [pscustomobject]@{Valid=$false;Clauses=@();Rationale='published affected version range contains an unrecognized clause'}};try{$null=ConvertTo-ComparableVersion ([string]$Matches.version)}catch{return [pscustomobject]@{Valid=$false;Clauses=@();Rationale='published affected version range contains an incomparable version'}};$clauses.Add([pscustomobject]@{Operator=[string]$Matches.operator;Version=[string]$Matches.version})|Out-Null}
  $equal=@($clauses|Where-Object{$_.Operator -eq '='});if($equal.Count -gt 1 -or ($equal.Count -eq 1 -and $clauses.Count -ne 1)){return [pscustomobject]@{Valid=$false;Clauses=@();Rationale='published affected version range has conflicting equality clauses'}}
  $lower=@($clauses|Where-Object{$_.Operator -in @('>','>=')});$upper=@($clauses|Where-Object{$_.Operator -in @('<','<=')});if($lower.Count -gt 1 -or $upper.Count -gt 1){return [pscustomobject]@{Valid=$false;Clauses=@();Rationale='published affected version range has ambiguous bounds'}}
  if($lower.Count -eq 1 -and $upper.Count -eq 1){$cmp=Compare-ComparableVersion ([string]$lower[0].Version) ([string]$upper[0].Version);if($cmp -gt 0 -or ($cmp -eq 0 -and ($lower[0].Operator -eq '>' -or $upper[0].Operator -eq '<'))){return [pscustomobject]@{Valid=$false;Clauses=@();Rationale='published affected version range is empty or contradictory'}}}
  return [pscustomobject]@{Valid=$true;Clauses=@($clauses.ToArray());Rationale='all published version-range clauses are recognized'}
}
function Test-DotNetPublishedVersionRange {
  param([Parameter(Mandatory=$true)][string]$Range)
  return [bool](ConvertFrom-DotNetPublishedVersionRange -Range $Range).Valid
}
function Get-DotNetPublishedRangeDisposition {
  param([Parameter(Mandatory=$true)][string]$ActualVersion,[Parameter(Mandatory=$true)][string]$AffectedRange,[Parameter(Mandatory=$true)][string]$FixedVersion)
  try{$null=ConvertTo-ComparableVersion $ActualVersion;$null=ConvertTo-ComparableVersion $FixedVersion}catch{return [pscustomobject]@{Status='UNKNOWN';Rationale='actual or fixed component version is missing or incomparable'}}
  $parsed=ConvertFrom-DotNetPublishedVersionRange -Range $AffectedRange;if(-not $parsed.Valid){return [pscustomobject]@{Status='UNKNOWN';Rationale=$parsed.Rationale}}
  $insideRange=$true;foreach($clause in $parsed.Clauses){$cmp=Compare-ComparableVersion $ActualVersion ([string]$clause.Version);$inside=switch([string]$clause.Operator){'>'{$cmp -gt 0}'>='{$cmp -ge 0}'<'{$cmp -lt 0}'<='{$cmp -le 0}'='{$cmp -eq 0}default{$false}};if(-not $inside){$insideRange=$false;break}}
  $fixedCmp=Compare-ComparableVersion $ActualVersion $FixedVersion;if($fixedCmp -ge 0){return [pscustomobject]@{Status='FIXED';Rationale=('actual version '+$ActualVersion+' meets fixed version '+$FixedVersion+' for published affected range '+$AffectedRange)}};if(-not $insideRange){return [pscustomobject]@{Status='NOT_APPLICABLE_WITH_EVIDENCE';Rationale=('actual version '+$ActualVersion+' is outside published affected range '+$AffectedRange+' and below its fixed release')}}
  if($fixedCmp -lt 0){return [pscustomobject]@{Status='AFFECTED';Rationale=('actual version '+$ActualVersion+' is inside published affected range '+$AffectedRange+' and below fixed version '+$FixedVersion)}}
  return [pscustomobject]@{Status='FIXED';Rationale=('actual version '+$ActualVersion+' meets fixed version '+$FixedVersion+' for published affected range '+$AffectedRange)}
}
function Get-DotNetHistoricalNuGetDisposition {
  param([string]$CveId,[object]$CveMap,[object]$AdvisoryEvidence,[object[]]$HistoricalDependencyPackages,[object[]]$HistoricalRuntimeFrameworks,[string]$HistoricalNuGetPackageVersion,[string]$HistoricalSdkVersion,[string]$HistoricalDepsSha256,[string]$ExpectedHistoricalDepsSha256,[string]$HistoricalRuntimeConfigSha256,[string]$ExpectedHistoricalRuntimeConfigSha256)
  if($HistoricalSdkVersion -notmatch '^\d+\.\d+\.\d+$' -or $HistoricalNuGetPackageVersion -notmatch '^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$' -or $HistoricalDepsSha256 -notmatch '^[a-f0-9]{64}$' -or $ExpectedHistoricalDepsSha256 -notmatch '^[a-f0-9]{64}$' -or $HistoricalRuntimeConfigSha256 -notmatch '^[a-f0-9]{64}$' -or $ExpectedHistoricalRuntimeConfigSha256 -notmatch '^[a-f0-9]{64}$' -or $HistoricalDepsSha256 -cne $ExpectedHistoricalDepsSha256 -or $HistoricalRuntimeConfigSha256 -cne $ExpectedHistoricalRuntimeConfigSha256){return [pscustomobject]@{Status='UNKNOWN';Rationale='exact historical SDK/deps/runtimeconfig hashes or version binding are missing or mismatched'}}
  $verifierRows=@($HistoricalDependencyPackages|Where-Object{[string]$_.component_id -ieq 'NuGet.CommandLine.XPlat' -and [string]$_.version -ceq $HistoricalNuGetPackageVersion});if($verifierRows.Count -ne 1){return [pscustomobject]@{Status='UNKNOWN';Rationale='historical NuGet.CommandLine.XPlat version does not uniquely match the pinned historical deps closure'}}
  $packageIds=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase);foreach($pkg in $HistoricalDependencyPackages){$id=[string]$pkg.component_id;$version=[string]$pkg.version;if(-not $id -or -not $version -or $packageIds.ContainsKey($id)){return [pscustomobject]@{Status='UNKNOWN';Rationale='historical package dependency closure contains invalid or ambiguous package identities'}};$packageIds[$id]=$version}
  $frameworkIds=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase);foreach($framework in $HistoricalRuntimeFrameworks){$name=[string]$framework.name;$version=if($framework.selected){[string]$framework.selected}else{[string]$framework.version};if(-not $name -or $version -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?$' -or $frameworkIds.ContainsKey($name)){return [pscustomobject]@{Status='UNKNOWN';Rationale='historical runtime framework binding is invalid or ambiguous'}};$frameworkIds[$name]=$version}
  if(-not $frameworkIds.ContainsKey('Microsoft.NETCore.App')){return [pscustomobject]@{Status='UNKNOWN';Rationale='historical NuGet verifier has no exact Microsoft.NETCore.App runtime binding'}}
  $nugetFix=Get-DotNetFixedVersionForCve -CveId $CveId -ComponentKind 'NuGetVerifier' -CveMap $CveMap
  if($nugetFix.Known -and $nugetFix.InScope){$disposition=Get-ComponentAdvisoryDisposition -AffectedStatus 'Known Affected' -ActualVersion $HistoricalNuGetPackageVersion -FixedVersion $nugetFix.FixedVersion;return [pscustomobject]@{Status=$disposition.Status;Rationale=('official CVE mapping compared exact historical NuGet.CommandLine.XPlat '+$HistoricalNuGetPackageVersion+' with fixed package '+$nugetFix.FixedVersion);Evidence=[ordered]@{cve_id=$CveId;mapping_source_sha256=[string]$CveMap[$CveId].source_sha256;mapping_source_url=[string]$CveMap[$CveId].source_url;deps_sha256=$HistoricalDepsSha256;runtimeconfig_sha256=$HistoricalRuntimeConfigSha256;historical_sdk_version=$HistoricalSdkVersion;historical_nuget_version=$HistoricalNuGetPackageVersion;fixed_package_version=$nugetFix.FixedVersion}}}
  $runtimeFix=Get-DotNetFixedVersionForCve -CveId $CveId -ComponentKind 'DotNetRuntime' -CveMap $CveMap
  if($runtimeFix.Known -and $runtimeFix.InScope){$historicalRuntime=[string]$frameworkIds['Microsoft.NETCore.App'];$disposition=Get-ComponentAdvisoryDisposition -AffectedStatus 'Known Affected' -ActualVersion $historicalRuntime -FixedVersion $runtimeFix.FixedVersion;return [pscustomobject]@{Status=$disposition.Status;Rationale=('official CVE mapping compared exact historical Microsoft.NETCore.App '+$historicalRuntime+' with fixed runtime '+$runtimeFix.FixedVersion);Evidence=[ordered]@{cve_id=$CveId;mapping_source_sha256=[string]$CveMap[$CveId].source_sha256;mapping_source_url=[string]$CveMap[$CveId].source_url;deps_sha256=$HistoricalDepsSha256;runtimeconfig_sha256=$HistoricalRuntimeConfigSha256;historical_sdk_version=$HistoricalSdkVersion;historical_nuget_version=$HistoricalNuGetPackageVersion;historical_runtime_version=$historicalRuntime;fixed_runtime_version=$runtimeFix.FixedVersion}}}
  if($null -eq $AdvisoryEvidence -or $AdvisoryEvidence.Result -cne 'PASS' -or [string]$AdvisoryEvidence.CveId -cne $CveId -or [string]$AdvisoryEvidence.SourceSha256 -notmatch '^[a-f0-9]{64}$' -or [string]$AdvisoryEvidence.SourceUrl -notmatch '^https://api\.github\.com/repos/dotnet/announcements/issues/\d+$' -or @($AdvisoryEvidence.AffectedPackages).Count -eq 0){return [pscustomobject]@{Status='UNKNOWN';Rationale='exact official CVE affected-package evidence or runtime/package fixed-version mapping is missing'}}
  $applicable=[Collections.Generic.List[object]]::new();$outOfClosure=[Collections.Generic.List[object]]::new()
  foreach($row in @($AdvisoryEvidence.AffectedPackages)){
    if(-not [string]$row.package_id -or -not [string]$row.affected_range -or -not [string]$row.fixed_version -or -not(Test-DotNetPublishedVersionRange -Range ([string]$row.affected_range)) -or [string]$row.fixed_version -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.-]+)?$'){return [pscustomobject]@{Status='UNKNOWN';Rationale='official advisory has a missing or malformed package/range/fixed-version record'}}
    $pkgId=[string]$row.package_id;$actualVersion=$null;$binding='PACKAGE_DEPENDENCY'
    if($packageIds.ContainsKey($pkgId)){$actualVersion=[string]$packageIds[$pkgId]}
    elseif($pkgId -match '^Microsoft\.AspNetCore\.App\.Runtime\.' -and $frameworkIds.ContainsKey('Microsoft.AspNetCore.App')){$actualVersion=[string]$frameworkIds['Microsoft.AspNetCore.App'];$binding='RUNTIME_FRAMEWORK'}
    elseif($pkgId -ceq 'ASP.NET Core Hosting Bundle' -and $frameworkIds.ContainsKey('Microsoft.AspNetCore.App')){$actualVersion=[string]$frameworkIds['Microsoft.AspNetCore.App'];$binding='RUNTIME_FRAMEWORK'}
    if($actualVersion){$applicable.Add([pscustomobject]@{package_id=$pkgId;actual_version=$actualVersion;affected_range=[string]$row.affected_range;fixed_version=[string]$row.fixed_version;binding=$binding;product_section=[string]$row.product_section})|Out-Null}else{$outOfClosure.Add([pscustomobject]@{package_id=$pkgId;affected_range=[string]$row.affected_range;fixed_version=[string]$row.fixed_version;product_section=[string]$row.product_section})|Out-Null}
  }
  if($applicable.Count -eq 0){return [pscustomobject]@{Status='NOT_APPLICABLE_WITH_EVIDENCE';Rationale=('official advisory package scope does not intersect the pinned historical NuGet verifier closure: SDK '+$HistoricalSdkVersion+', NuGet.CommandLine.XPlat '+$HistoricalNuGetPackageVersion+', runtime '+(($frameworkIds.Keys|Sort-Object|ForEach-Object{$_+' '+$frameworkIds[$_]}) -join ', '));Evidence=[ordered]@{cve_id=$CveId;source_url=[string]$AdvisoryEvidence.SourceUrl;source_sha256=[string]$AdvisoryEvidence.SourceSha256;affected_packages=@($outOfClosure.ToArray());deps_sha256=$HistoricalDepsSha256;runtimeconfig_sha256=$HistoricalRuntimeConfigSha256;historical_sdk_version=$HistoricalSdkVersion;historical_nuget_version=$HistoricalNuGetPackageVersion;runtime_frameworks=@($HistoricalRuntimeFrameworks)}}}
  $decisions=[Collections.Generic.List[object]]::new();foreach($row in $applicable){$disposition=Get-DotNetPublishedRangeDisposition -ActualVersion ([string]$row.actual_version) -AffectedRange ([string]$row.affected_range) -FixedVersion ([string]$row.fixed_version);$decisions.Add([pscustomobject]@{package_id=$row.package_id;actual_version=$row.actual_version;affected_range=$row.affected_range;fixed_version=$row.fixed_version;binding=$row.binding;status=$disposition.Status;rationale=$disposition.Rationale})|Out-Null}
  $affected=@($decisions|Where-Object{$_.status -eq 'AFFECTED'});$unknown=@($decisions|Where-Object{$_.status -eq 'UNKNOWN'});$status=if($affected.Count){'AFFECTED'}elseif($unknown.Count){'UNKNOWN'}else{'FIXED'}
  return [pscustomobject]@{Status=$status;Rationale=('official advisory package scope intersects pinned historical verifier closure; '+$status);Evidence=[ordered]@{cve_id=$CveId;source_url=[string]$AdvisoryEvidence.SourceUrl;source_sha256=[string]$AdvisoryEvidence.SourceSha256;applicable_packages=@($decisions.ToArray());deps_sha256=$HistoricalDepsSha256;runtimeconfig_sha256=$HistoricalRuntimeConfigSha256;historical_sdk_version=$HistoricalSdkVersion;historical_nuget_version=$HistoricalNuGetPackageVersion;runtime_frameworks=@($HistoricalRuntimeFrameworks)}}
}
function Get-Sa01CvrfRemediationKbIds {
  param([Xml.XmlNode]$Remediation)
  $description=$Remediation.SelectSingleNode("./*[local-name()='Description']")
  $url=$Remediation.SelectSingleNode("./*[local-name()='URL']")
  $descriptionText=if($description){[string]$description.InnerText}else{''}
  $urlText=if($url){[string]$url.InnerText}else{''}
  # MSRC numeric descriptions are bound to the matching official KB or Catalog URL.
  if($descriptionText -cmatch '^\d{6,8}$'){
    $u=$null
    if(-not [uri]::TryCreate($urlText,[UriKind]::Absolute,[ref]$u) -or $u.Scheme -cne 'https' -or $u.UserInfo -or $u.Fragment){return @()}
    $support=($u.Host -ceq 'support.microsoft.com' -and $u.AbsolutePath -ceq ('/help/'+$descriptionText) -and -not $u.Query)
    $catalog=($u.Host -cin @('catalog.update.microsoft.com','www.catalog.update.microsoft.com') -and
      $u.AbsolutePath -iin @('/v7/site/Search.aspx','/Search.aspx') -and $u.Query -ieq ('?q=KB'+$descriptionText))
    if($support -or $catalog){return @('KB'+$descriptionText)}
    return @()
  }
  $ids=[Collections.Generic.List[string]]::new()
  foreach($m in [regex]::Matches(($descriptionText+' '+$urlText),'(?i)\bKB\s*(?<id>\d{6,8})\b')){
    $kb='KB'+$m.Groups['id'].Value
    if(-not $ids.Contains($kb)){$ids.Add($kb)|Out-Null}
  }
  @($ids.ToArray())
}
function Get-CvrfAdvisoryAssessment {
  param(
    [Parameter(Mandatory=$true)][xml]$Document,
    [Parameter(Mandatory=$true)][string]$ComponentId,
    [Parameter(Mandatory=$true)][string]$ComponentVersion,
    [Parameter(Mandatory=$true)][string[]]$ProductIds,
    [Parameter(Mandatory=$true)][string]$SourceSha256,
    [Parameter(Mandatory=$true)][double]$SourceAgeMinutes,
    [string]$Source='Microsoft MSRC',
    [string]$FixedVersion,
    [string[]]$ObservedFixIds=@(),
    [ValidateSet('Generic','WindowsServer2022','DotNetSdk','DotNetRuntime','NuGetVerifier')][string]$ComponentKind='Generic',
    [object[]]$WindowsFixEvidence=@(),
    [string]$InstalledWindowsBuild,
    [string]$InstalledWindowsKb,
    [string]$WindowsProduct='Windows Server 2022',
    [string]$WindowsArchitecture='x64',
    [string]$WindowsServicingBranch='LTSC',
    [object]$DotNetCveMap
  )
  $rows=[Collections.Generic.List[object]]::new();$target=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);foreach($id in $ProductIds){$null=$target.Add($id)}
  if($target.Count -eq 0){return @([pscustomobject]@{component_id=$ComponentId;version=$ComponentVersion;advisory_id='UNKNOWN';affected_range='authoritative product mapping absent';fixed_version=$null;status='UNKNOWN';source=$Source;source_sha256=$SourceSha256;source_age_minutes=$SourceAgeMinutes;rationale='no exact product ID matches component'})}
  $matchedRows=0
  foreach($vulnerability in $Document.SelectNodes("//*[local-name()='Vulnerability']")){
    $cveNode=$vulnerability.SelectSingleNode("./*[local-name()='CVE']");$advisoryId=if($cveNode){([string]$cveNode.InnerText).Trim()}else{'UNKNOWN'}
    foreach($statusNode in $vulnerability.SelectNodes("./*[local-name()='ProductStatuses']/*[local-name()='Status']")){
      $matched=$false;foreach($productNode in $statusNode.SelectNodes("./*[local-name()='ProductID']")){if($target.Contains([string]$productNode.InnerText)){$matched=$true;break}};if(-not $matched){continue};$matchedRows++
      $affectedStatus=[string]$statusNode.GetAttribute('Type');$requiredFixes=[Collections.Generic.List[string]]::new();$remediationGroups=[Collections.Generic.List[object]]::new();$remediationIndex=0
      foreach($remediation in $vulnerability.SelectNodes("./*[local-name()='Remediations']/*[local-name()='Remediation']")){
        if($remediation.GetAttribute('Type') -ne 'Vendor Fix'){continue};$remMatches=$false;foreach($productNode in $remediation.SelectNodes("./*[local-name()='ProductID']")){if($target.Contains([string]$productNode.InnerText)){$remMatches=$true;break}};if(-not $remMatches){continue};$remediationIndex++
        $description=$remediation.SelectSingleNode("./*[local-name()='Description']");$url=$remediation.SelectSingleNode("./*[local-name()='URL']");$fixText='';if($description){$fixText=[string]$description.InnerText};if($url){$fixText+=' '+[string]$url.InnerText};$groupFixes=[Collections.Generic.List[string]]::new()
        foreach($kb in @(Get-Sa01CvrfRemediationKbIds $remediation)){if(-not $groupFixes.Contains($kb)){$groupFixes.Add($kb)|Out-Null};if(-not $requiredFixes.Contains($kb)){$requiredFixes.Add($kb)|Out-Null}}
        if($groupFixes.Count -gt 0){$remediationGroups.Add([pscustomobject]@{group_id=('CVRF-'+$advisoryId+'-REMEDIATION-'+$remediationIndex);required_fix_ids=@($groupFixes.ToArray());description=$fixText})|Out-Null}
      }
      $required=@($requiredFixes|Select-Object -Unique);$fixed=$null;$disposition=$null
      if($ComponentKind -eq 'WindowsServer2022'){
        if($affectedStatus -match '^(?i:Known Not Affected|Not Affected|Known Not Applicable)$'){$disposition=[pscustomobject]@{Status='NOT_APPLICABLE_WITH_EVIDENCE';Evidence=@();Rationale='authoritative CVRF status explicitly excludes exact Windows product'}}
        elseif($affectedStatus -match '^(?i:Known Affected|First Affected|Known Affected, Fixed|Affected)$'){$disposition=Get-WindowsCumulativeFixDisposition -RequiredFixIds $required -AlternativeFixGroups @($remediationGroups.ToArray()) -EvidenceRows $WindowsFixEvidence -InstalledBuild $InstalledWindowsBuild -InstalledKb $InstalledWindowsKb -Product $WindowsProduct -Architecture $WindowsArchitecture -ServicingBranch $WindowsServicingBranch}
        else{$disposition=[pscustomobject]@{Status='UNKNOWN';Evidence=@();Rationale='CVRF Windows product status is absent or unrecognized'}}
        $fixed=if($required.Count){$required -join ','}else{$null}
      }elseif($ComponentKind -in @('DotNetSdk','DotNetRuntime','NuGetVerifier')){
        if($affectedStatus -match '^(?i:Known Not Affected|Not Affected|Known Not Applicable)$'){$disposition=[pscustomobject]@{Status='NOT_APPLICABLE_WITH_EVIDENCE';Rationale='authoritative CVRF status explicitly excludes exact .NET product'}}
        elseif($affectedStatus -notmatch '^(?i:Known Affected|First Affected|Known Affected, Fixed|Affected)$'){$disposition=[pscustomobject]@{Status='UNKNOWN';Rationale='CVRF .NET product status is absent or unrecognized'}}
        else{$fix=Get-DotNetFixedVersionForCve -CveId $advisoryId -ComponentKind $ComponentKind -CveMap $DotNetCveMap
          if(-not $fix.Known){$disposition=[pscustomobject]@{Status='UNKNOWN';Rationale=$fix.Rationale}}
          elseif(-not $fix.InScope){$disposition=[pscustomobject]@{Status='NOT_APPLICABLE_WITH_EVIDENCE';Rationale=$fix.Rationale}}
          else{$fixed=$fix.FixedVersion;$disposition=Get-ComponentAdvisoryDisposition -AffectedStatus $affectedStatus -ActualVersion $ComponentVersion -FixedVersion $fixed -RequiredFixId $null -ObservedFixIds @()}}
      }else{
        $requiredFix=$null;if($required.Count -eq 1){$requiredFix=[string]$required[0]}
        if($required.Count -gt 1){$disposition=[pscustomobject]@{Status='UNKNOWN';Rationale='multiple remediation identifiers require explicit component-specific resolution'}}
        else{$disposition=Get-ComponentAdvisoryDisposition -AffectedStatus $affectedStatus -ActualVersion $ComponentVersion -FixedVersion $(if($requiredFix){$null}else{$FixedVersion}) -RequiredFixId $requiredFix -ObservedFixIds $ObservedFixIds}
        $fixed=if($requiredFix){$requiredFix}else{$FixedVersion}
      }
      $range='CVRF product status: '+$affectedStatus+'; per-component remediation required'
      # Windows CVRF also uses Microsoft ADV identifiers in the CVE element.
      # Keep the exact identifier and evaluate its product status and remediation.
      $validCve=$advisoryId -cmatch '^CVE-\d{4}-\d{4,}$'
      $validWindowsAdv=$ComponentKind -ceq 'WindowsServer2022' -and $advisoryId -cmatch '^ADV\d{6}$'
      if(-not $validCve -and -not $validWindowsAdv){$disposition=[pscustomobject]@{Status='UNKNOWN';Rationale='CVRF advisory identifier is missing or invalid'}}
      $remediationEvidence=@();$supersedenceEvidence=@()
      if($ComponentKind -eq 'WindowsServer2022'){
        if($disposition.PSObject.Properties['RemediationGroups']){$remediationEvidence=@($disposition.RemediationGroups)}
        if($disposition.PSObject.Properties['Evidence']){$supersedenceEvidence=@($disposition.Evidence)}
      }
      $rows.Add([pscustomobject]@{component_id=$ComponentId;version=$ComponentVersion;advisory_id=$advisoryId;affected_range=$range;required_fix_ids=$required;fixed_version=$fixed;status=$disposition.Status;source=$Source;source_sha256=$SourceSha256;source_age_minutes=$SourceAgeMinutes;rationale=$disposition.Rationale;remediation_groups=if($ComponentKind -eq 'WindowsServer2022'){@($remediationEvidence)}else{$null};supersedence_evidence=if($ComponentKind -eq 'WindowsServer2022'){@($supersedenceEvidence)}else{$null};source_url='Microsoft MSRC CVRF'})|Out-Null
    }
  }
  if($matchedRows -eq 0){$rows.Add([pscustomobject]@{component_id=$ComponentId;version=$ComponentVersion;advisory_id='NONE_REPORTED';affected_range='Complete CVRF product-status scan contains no matching affected product record';fixed_version=$null;status='NOT_APPLICABLE_WITH_EVIDENCE';source=$Source;source_sha256=$SourceSha256;source_age_minutes=$SourceAgeMinutes;rationale='exact product ID checked in the complete CVRF';source_url='Microsoft MSRC CVRF'})|Out-Null}
  return $rows.ToArray()
}
function Get-WindowsServer2022ReleaseRows {
  param([string]$Html,[string]$SourceSha256)
  if($SourceSha256 -notmatch '^[a-f0-9]{64}$'){throw 'Windows release history digest missing'}
  $expectedHeaders=@('Servicing option','Update type','Availability date','Build','KB article');$candidates=[Collections.Generic.List[object]]::new()
  foreach($tableMatch in [regex]::Matches($Html,'(?is)<table\b[^>]*>.*?</table>')){
    $prefix=$Html.Substring(0,$tableMatch.Index);$contextMatches=@([regex]::Matches($prefix,'(?is)<(?<tag>h[1-6]|summary)\b[^>]*>(?<context>.*?)</\k<tag>\s*>'));$contextText=''
    if($contextMatches.Count -gt 0){$contextText=[Net.WebUtility]::HtmlDecode([regex]::Replace($contextMatches[-1].Groups['context'].Value,'<[^>]+>',' ')).Replace([char]0xA0,' ');$contextText=[regex]::Replace($contextText,'\s+',' ').Trim()}
    if($contextText -notmatch '(?i)Windows Server 2022\s*\(OS build\s*20348\)'){continue}
    $firstRow=[regex]::Match($tableMatch.Value,'(?is)<tr\b[^>]*>(?<row>.*?)</tr>');if(-not $firstRow.Success){continue}
    $headers=@([regex]::Matches($firstRow.Groups['row'].Value,'(?is)<th\b[^>]*>(?<cell>.*?)</th>')|ForEach-Object{[regex]::Replace([Net.WebUtility]::HtmlDecode([regex]::Replace($_.Groups['cell'].Value,'<[^>]+>',' ')).Replace([char]0xA0,' '),'\s+',' ').Trim()})
    if($headers.Count -ne $expectedHeaders.Count -or $tableMatch.Value -match '(?i)Hotpatch'){continue}
    $headerMismatch=$false;for($i=0;$i -lt $expectedHeaders.Count;$i++){if($headers[$i] -cne $expectedHeaders[$i]){$headerMismatch=$true;break}};if($headerMismatch){continue}
    $candidateRows=[Collections.Generic.List[object]]::new()
    foreach($tr in [regex]::Matches($tableMatch.Value,'(?is)<tr\b[^>]*>(?<row>.*?)</tr>')){
      $cells=@([regex]::Matches($tr.Groups['row'].Value,'(?is)<td\b[^>]*>(?<cell>.*?)</td>')|ForEach-Object{[Net.WebUtility]::HtmlDecode([regex]::Replace($_.Groups['cell'].Value,'<[^>]+>',' ')).Replace([char]0xA0,' ').Trim()})
      if($cells.Count -eq 0){continue};if($cells.Count -ne 5){throw 'Windows Server 2022 release-history row column count mismatch'}
      $branch=[string]$cells[0];$type=[string]$cells[1];$build=[string]$cells[3];$kb=if($cells[4] -match '(?i)\bKB(?<n>\d{6,8})\b'){'KB'+$Matches.n}else{$null}
      if($branch -cne 'LTSC' -or $type -notmatch '^\d{4}-\d{2}\s+(?:[A-Z]|OOB)$' -or $build -notmatch '^20348\.\d+$' -or -not $kb){continue}
      $href=$null;$rowHtml=$tr.Groups['row'].Value
      if($rowHtml -match '(?is)href\s*=\s*["''](?<url>https?://[^"'']+)["'']'){$candidate=$Matches.url;$u=$null;if([uri]::TryCreate($candidate,[UriKind]::Absolute,[ref]$u) -and $u.Scheme -eq 'https' -and $u.Host -eq 'support.microsoft.com'){$href=$u.AbsoluteUri}}
      $candidateRows.Add([pscustomobject]@{kb=$kb;product='Windows Server 2022';architecture='UNKNOWN';servicing_branch='LTSC';build=$build;update_type=$type;availability_date=[string]$cells[2];cumulative='UNKNOWN';includes_kbs=@();source_url=$href;source_sha256=$SourceSha256;catalog_sha256=$null;result=if($href){'RELEASE_HISTORY_MATCH'}else{'KB_SOURCE_URL_MISSING'}})|Out-Null
    }
    if($candidateRows.Count -gt 0){$candidates.Add(@($candidateRows.ToArray()))|Out-Null}
  }
  if($candidates.Count -eq 0){throw 'Windows Server 2022 release-history table missing or product/build/branch/header context is not identified'}
  if($candidates.Count -ne 1){throw 'ambiguous Windows Server 2022 LTSC release-history tables'}
  $rows=[Collections.Generic.List[object]]::new();foreach($row in $candidates[0]){$rows.Add($row)|Out-Null}
  if($rows.Count -lt 2){throw 'Windows Server 2022 release-history rows incomplete'}
  $duplicates=@($rows|Group-Object kb|Where-Object{$_.Count -gt 1});if($duplicates.Count){throw 'duplicate Windows Server 2022 release-history KB rows'}
  return $rows.ToArray()
}
function Get-Sa01WindowsSupportKbIdentity {
  param([object]$Snapshot,[string]$ExpectedKb)
  $url='https://support.microsoft.com/help/'+$ExpectedKb.Substring(2)
  if($ExpectedKb -cnotmatch '^KB\d{6,8}$' -or [string]$Snapshot.Uri -cne $url -or
    [string]$Snapshot.FinalHost -cne 'support.microsoft.com' -or [int]$Snapshot.StatusCode -ne 200 -or
    [string]$Snapshot.Sha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Microsoft Support KB identity source invalid'}
  $headings=@([regex]::Matches([string]$Snapshot.Text,'(?is)<h1\b[^>]*>(?<text>.*?)</h1>')|ForEach-Object{[Net.WebUtility]::HtmlDecode([regex]::Replace($_.Groups['text'].Value,'<[^>]+>',' ')).Trim()})
  if($headings.Count -ne 1 -or $headings[0] -match '(?i)\bHotpatch\b'){throw 'Microsoft Support KB title missing, ambiguous or hotpatch'}
  $ids=@([regex]::Matches($headings[0],'(?i)\bKB\d{6,8}\b')|ForEach-Object{$_.Value.ToUpperInvariant()}|Select-Object -Unique)
  $builds=@([regex]::Matches($headings[0],'(?i)\bOS Build\s+(20348\.\d+)\b')|ForEach-Object{$_.Groups[1].Value}|Select-Object -Unique)
  if($ids.Count -ne 1 -or $ids[0] -cne $ExpectedKb -or $builds.Count -ne 1){throw 'Microsoft Support KB title does not uniquely bind the target KB and Server build'}
  [pscustomobject]@{kb=$ExpectedKb;build=$builds[0];source_url=$url;kb_identity_basis='SUPPORT_TITLE_AND_CATALOG';support_title_sha256=$Snapshot.Sha256}
}
function Get-WindowsCatalogTitleIdentity {
  param([Parameter(Mandatory=$true)][AllowEmptyString()][string]$Text)
  $normalized=[Net.WebUtility]::HtmlDecode($Text)
  $normalized=$normalized.Normalize([Text.NormalizationForm]::FormC).Replace([char]0x00A0,' ').Replace([char]0x202F,' ')
  $normalized=[regex]::Replace($normalized,'\s+',' ').Trim()
  $cumulative=($normalized -match '(?i)\bCumulative\s+Update\b' -or $normalized -match '(?i)Mise\s+à\s+jour\s+cumulative\b' -or $normalized -match '累積更新プログラム')
  $security=($normalized -match '(?i)\bSecurity\s+Updates?\b' -or $normalized -match '(?i)Mise\s+à\s+jour\s+de\s+la\s+sécurité\b' -or $normalized -match 'セキュリティ')
  $architectures=[Collections.Generic.List[string]]::new()
  foreach($m in [regex]::Matches($normalized,'(?i)\b(?<architecture>x64|x86|arm64)-based\s+Systems?\b')){$architectures.Add($m.Groups['architecture'].Value.ToLowerInvariant())|Out-Null}
  foreach($m in [regex]::Matches($normalized,'(?i)\bpour\s+les\s+systèmes\s+(?<architecture>x64|x86|arm64)\b')){$architectures.Add($m.Groups['architecture'].Value.ToLowerInvariant())|Out-Null}
  foreach($m in [regex]::Matches($normalized,'(?i)\b(?<architecture>x64|x86|arm64)\s+ベース\s+システム用')){$architectures.Add($m.Groups['architecture'].Value.ToLowerInvariant())|Out-Null}
  return [pscustomobject]@{Normalized=$normalized;Cumulative=$cumulative;Security=$security;Architectures=@($architectures|Select-Object -Unique)}
}

function Get-WindowsCatalogUpdateIdentity {
  param([Parameter(Mandatory=$true)][string]$RowHtml,[string]$ExpectedUpdateId='',[switch]$Required)
  $guid='[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
  $rowTag=[regex]::Match($RowHtml,'(?is)^\s*<tr\b(?<attrs>[^>]*)>')
  $rowId=[regex]::Match([string]$rowTag.Groups['attrs'].Value,'(?i)\bid\s*=\s*["''](?<id>'+ $guid +')_R\d+["'']')
  $linkId=[regex]::Matches($RowHtml,'(?i)\bid\s*=\s*["''](?<id>'+ $guid +')_link["'']')
  $onclickId=[regex]::Matches($RowHtml,'(?i)goToDetails\(\s*["''](?<id>'+ $guid +')["'']\s*\)')
  $downloadId=[regex]::Matches($RowHtml,'(?is)<input\b(?=[^>]*\bid\s*=\s*["''](?<id>'+ $guid +')["''])[^>]*>')
  $allIds=[Collections.Generic.List[string]]::new()
  if($rowId.Success){$allIds.Add($rowId.Groups['id'].Value.ToLowerInvariant())|Out-Null}
  foreach($m in $linkId){$allIds.Add($m.Groups['id'].Value.ToLowerInvariant())|Out-Null}
  foreach($m in $onclickId){$allIds.Add($m.Groups['id'].Value.ToLowerInvariant())|Out-Null}
  foreach($m in $downloadId){$allIds.Add($m.Groups['id'].Value.ToLowerInvariant())|Out-Null}
  if($allIds.Count -eq 0 -and -not $Required -and [string]::IsNullOrWhiteSpace($ExpectedUpdateId)){return ''}
  if(-not $rowId.Success -or $linkId.Count -ne 1 -or $onclickId.Count -ne 1 -or $downloadId.Count -ne 1){throw 'Microsoft Update Catalog target row lacks a unique structural Update ID binding'}
  $uniqueIds=@($allIds|Select-Object -Unique)
  if($uniqueIds.Count -ne 1){throw 'Microsoft Update Catalog target row contains conflicting Update IDs'}
  if(-not [string]::IsNullOrWhiteSpace($ExpectedUpdateId)){
    if($ExpectedUpdateId -notmatch ('^'+$guid+'$') -or $uniqueIds[0] -cne $ExpectedUpdateId.ToLowerInvariant()){throw 'Microsoft Update Catalog Update ID does not match the expected identity'}
  }
  return [string]$uniqueIds[0]
}

function Get-WindowsSupportKbEvidence {
  param([string]$Html,[string]$CatalogHtml,[string]$ExpectedKb,[object]$ReleaseRow,[string]$SupportSha256,[string]$CatalogSha256,[string]$ReleaseHistorySha256,[string]$ExpectedUpdateId='', [switch]$RequireCatalogUpdateId)
  foreach($hash in @($SupportSha256,$CatalogSha256,$ReleaseHistorySha256)){if($hash -notmatch '^[a-f0-9]{64}$'){throw 'Windows KB evidence source digest missing'}}
  $text=[Net.WebUtility]::HtmlDecode([regex]::Replace($Html,'(?is)<script\b.*?</script>|<style\b.*?</style>|<[^>]+>',' ')).Replace([char]0xA0,' ')
  $text=[regex]::Replace($text,'\s+',' ').Trim()
  if($ExpectedKb -notmatch '^KB\d{6,8}$' -or $ReleaseRow.kb -ine $ExpectedKb){throw 'Windows KB is not bound to release-history row'}
  if($text -notmatch ('(?i)\b'+[regex]::Escape($ExpectedKb)+'\b') -or $text -notmatch '(?i)Applies To\s+Windows Server 2022' -or $text -notmatch ('(?i)OS Build\s+'+[regex]::Escape([string]$ReleaseRow.build))){throw 'Microsoft Support KB product/build identity mismatch'}
  $supportIdentity=Get-WindowsCatalogTitleIdentity -Text $text
  $cumulative=([bool]$supportIdentity.Cumulative -or $text -match '(?i)\bcumulative\b')
  $supportUri=$null
  if(-not [uri]::TryCreate([string]$ReleaseRow.source_url,[UriKind]::Absolute,[ref]$supportUri) -or $supportUri.Scheme -ne 'https' -or $supportUri.Host -ne 'support.microsoft.com'){throw 'Microsoft Support source URL is not an exact trusted host'}
  $catalogRows=[Collections.Generic.List[object]]::new()
  foreach($tr in [regex]::Matches($CatalogHtml,'(?is)<tr\b(?<attributes>[^>]*)>(?<row>.*?)</tr>')){
    $cells=@([regex]::Matches($tr.Groups['row'].Value,'(?is)<t[dh]\b[^>]*>(?<cell>.*?)</t[dh]>')|ForEach-Object{[Net.WebUtility]::HtmlDecode([regex]::Replace($_.Groups['cell'].Value,'(?is)<script\b.*?</script>|<style\b.*?</style>|<[^>]+>',' ')).Replace([char]0xA0,' ').Trim()})
    if($cells.Count -eq 0){continue}
    $rowText=[regex]::Replace(($cells -join ' '),'\s+',' ').Trim()
    if($rowText -notmatch ('(?i)\b'+[regex]::Escape($ExpectedKb)+'\b')){continue}
    $identifierOnlyRow=$false
    if($cells.Count -eq 1 -and $cells[0] -match '^\s*["'']?KB\d{6,8}["'']?\s*$'){$identifierOnlyRow=$true}
    if($identifierOnlyRow){continue}
    # A KB can contain distinct 21H2 and 22H2 catalog packages. Skip only a
    # positively identified different server product with matching title and cell.
    $otherProducts=@($cells|Where-Object{$_ -match '(?i)^Microsoft Server operating system-(?<release>\d{2}H\d)$'})
    if($otherProducts.Count -eq 1 -and $otherProducts[0] -match '(?i)^Microsoft Server operating system-(?<release>\d{2}H\d)$'){
      $otherRelease=$Matches.release
      if($otherRelease -ine '21H2' -and $rowText -notmatch '(?i)\b21H2\b' -and
        $rowText -match ('(?i)\bMicrosoft server operating system,?\s+(?:version\s+)?'+[regex]::Escape($otherRelease)+'\b') -and
        $rowText -match ('(?i)\b'+[regex]::Escape($ExpectedKb)+'\b')){continue}
    }
    $rowIdentity=Get-WindowsCatalogTitleIdentity -Text $rowText
    $hasUpdateContext=($rowIdentity.Cumulative -or $rowIdentity.Security -or $rowText -match '(?i)\b(?:Quality|Preview|Out-of-band)\s+Update\b')
    $hasProductContext=($rowText -match '(?i)\bMicrosoft Server operating system-21H2\b|\bWindows Server 20\d{2}\b')
    if(-not $hasUpdateContext -and -not $hasProductContext){throw 'Microsoft Update Catalog target KB row lacks update/product context'}
    if($cells.Count -lt 3){throw 'Microsoft Update Catalog target KB row has fewer than three cells'}
    $titleMatches=[Collections.Generic.List[object]]::new()
    for($cellIndex=0;$cellIndex -lt $cells.Count;$cellIndex++){
      $titleIdentity=Get-WindowsCatalogTitleIdentity -Text ([string]$cells[$cellIndex])
      $cellText=[string]$titleIdentity.Normalized
      if($titleIdentity.Cumulative -and $cellText -match ('(?i)\b'+[regex]::Escape($ExpectedKb)+'\b')){$titleMatches.Add([pscustomobject]@{Index=$cellIndex;Text=$cellText;Identity=$titleIdentity})|Out-Null}
    }
    if($titleMatches.Count -ne 1){throw 'Microsoft Update Catalog target KB row has missing or ambiguous cumulative title'}
    $title=[string]$titleMatches[0].Text
    $titleKbs=@([regex]::Matches($title,'(?i)\bKB(?<n>\d{6,8})\b')|ForEach-Object{'KB'+$_.Groups['n'].Value.ToUpperInvariant()}|Select-Object -Unique)
    if($titleKbs.Count -ne 1 -or $titleKbs[0] -cne $ExpectedKb){throw 'Microsoft Update Catalog title has missing, conflicting, or unexpected KB identity'}
    $productCells=[Collections.Generic.List[string]]::new()
    for($cellIndex=0;$cellIndex -lt $cells.Count;$cellIndex++){
      if($cellIndex -eq $titleMatches[0].Index){continue}
      $productCandidate=[regex]::Replace([string]$cells[$cellIndex],'\s+',' ').Trim()
      if($productCandidate -match '(?i)^(?:Microsoft Server operating system-21H2|Windows Server 20\d{2})$'){$productCells.Add($productCandidate)|Out-Null}
    }
    if($productCells.Count -ne 1){throw 'Microsoft Update Catalog target KB row has missing or ambiguous product cell'}
    $products=[string]$productCells[0]
    $architectureMatches=@($titleMatches[0].Identity.Architectures)
    if($architectureMatches.Count -ne 1){throw 'Microsoft Update Catalog title architecture is missing or ambiguous'}
    $architecture=[string]$architectureMatches[0]
    $productMatch=($products -ieq 'Microsoft Server operating system-21H2')
    $catalogCumulative=[bool]$titleMatches[0].Identity.Cumulative
    $updateId=Get-WindowsCatalogUpdateIdentity -RowHtml ([string]$tr.Value) -ExpectedUpdateId $ExpectedUpdateId -Required:$RequireCatalogUpdateId
    if(-not $productMatch){throw 'Microsoft Update Catalog matching KB has unexpected product'}
    if($architecture -cne 'x64'){throw 'Microsoft Update Catalog matching KB has unexpected architecture'}
    if(-not $catalogCumulative){throw 'Microsoft Update Catalog matching KB is not a cumulative update'}
    $catalogRows.Add([pscustomobject]@{text=$title;product=$products;architecture=$architecture;cumulative='YES';security_classification=[bool]$rowIdentity.Security;update_id=$updateId})|Out-Null
  }
  if($catalogRows.Count -ne 1){throw 'Microsoft Update Catalog must contain exactly one matching KB/product/x64 cumulative row'}
  $catalogEvidence=$catalogRows[0]
  $includes=[Collections.Generic.List[string]]::new()
  foreach($m in [regex]::Matches($text,'(?i)(?:contains fixes and quality improvements from|includes (?:updates|fixes) from|improvements from)\s+(?:the\s+)?(?<kb>KB\d{6,8})')){$includes.Add($m.Groups['kb'].Value.ToUpperInvariant())|Out-Null}
  $includes=@($includes|Select-Object -Unique)
  $hashInput=[Text.UTF8Encoding]::new($false).GetBytes(($SupportSha256+'|'+$CatalogSha256+'|'+$ReleaseHistorySha256))
  $combined=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($hashInput)).ToLowerInvariant()
  return [pscustomobject]@{kb=$ExpectedKb;kb_identity_basis=if($ReleaseRow.PSObject.Properties['kb_identity_basis']){[string]$ReleaseRow.kb_identity_basis}else{'RELEASE_HISTORY_SUPPORT_CATALOG'};product='Windows Server 2022';architecture='x64';servicing_branch='LTSC';build=[string]$ReleaseRow.build;cumulative=if($cumulative -and $catalogCumulative){'YES'}else{'UNKNOWN'};includes_kbs=$includes;source_sha256=$combined;source_url=$ReleaseRow.source_url;support_sha256=$SupportSha256;catalog_sha256=$CatalogSha256;release_history_sha256=$ReleaseHistorySha256;catalog_title=$catalogEvidence.text;catalog_product=$catalogEvidence.product;catalog_architecture=$catalogEvidence.architecture;catalog_security_classification=$catalogEvidence.security_classification;catalog_update_id=$catalogEvidence.update_id;cumulative_policy=if($ReleaseRow.PSObject.Properties['cumulative_policy']){$ReleaseRow.cumulative_policy}else{$null};result=if($cumulative -and $catalogCumulative){'PASS'}else{'UNKNOWN'}}
}

function Get-DotNetCveReleaseNoteEvidence {
  param([string]$Markdown,[string]$CveId,[object]$ReleaseEntry,[string]$SelectedSdkVersion,[string]$SourceSha256,[string]$SourceUrl,[string]$SelectedNuGetVersion)
  if($CveId -notmatch '^CVE-\d{4}-\d{4,}$' -or $SourceSha256 -notmatch '^[a-f0-9]{64}$' -or $SourceUrl -notmatch '^https://raw\.githubusercontent\.com/dotnet/core/'){return [pscustomobject]@{Result='UNKNOWN';CveId=$CveId;Rationale='release-note identity or source not trusted'}}
  $releaseCves=@($ReleaseEntry.'cve-list'|Where-Object{[string]$_.'cve-id' -ceq $CveId})
  if($releaseCves.Count -ne 1){return [pscustomobject]@{Result='UNKNOWN';CveId=$CveId;Rationale='CVE is not uniquely bound to this official .NET release metadata entry'}}
  $lines=@($Markdown -split '\r?\n'|Where-Object{$_ -match [regex]::Escape($CveId)})
  if($lines.Count -ne 1){return [pscustomobject]@{Result='UNKNOWN';CveId=$CveId;Rationale='release note does not contain exactly one CVE description'}}
  $line=[string]$lines[0];$scopes=[Collections.Generic.List[string]]::new()
  if($line -match '(?i)NuGet\s+Client'){$scopes.Add('NuGetVerifier')|Out-Null}
  if($line -match '(?i)\.NET\s+SDK'){$scopes.Add('DotNetSdk')|Out-Null}
  if($line -match '(?i)\.NET\s+runtime'){$scopes.Add('DotNetRuntime')|Out-Null}
  if($line -match '(?i)ASP\.NET Core' -and $scopes.Count -eq 0){$scopes.Add('OutsideVerifierRuntime')|Out-Null}
  $scopeBasis='explicit component named by the official CVE release-note entry'
  if($scopes.Count -eq 0 -and ($line -match '(?i)(?:\.NET\s+(?:Denial of Service|Remote Code Execution|Security Feature Bypass|Information Disclosure)|Microsoft QUIC\s+(?:Denial of Service|Remote Code Execution|Security Feature Bypass|Information Disclosure))')){
    $sdkVersions=@($ReleaseEntry.sdks|Where-Object{[string]$_.version -ceq $SelectedSdkVersion});$runtimeVersion=[string]$ReleaseEntry.runtime.version
    if($sdkVersions.Count -ne 1 -or $runtimeVersion -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?$'){return [pscustomobject]@{Result='UNKNOWN';CveId=$CveId;Rationale='generic .NET CVE lacks a unique selected SDK and runtime version in its release metadata entry';line=$line;source_sha256=$SourceSha256;source_url=$SourceUrl}}
    $scopes.Add('DotNetSdk')|Out-Null;$scopes.Add('DotNetRuntime')|Out-Null;$scopeBasis='exact CVE is listed by the official .NET 10 release metadata; the bound release entry includes the selected SDK and matching runtime versions'
  }
  if($scopes.Count -eq 0){return [pscustomobject]@{Result='UNKNOWN';CveId=$CveId;Rationale='official release note and exact release metadata do not identify verifier-runtime component scope';line=$line;source_sha256=$SourceSha256;source_url=$SourceUrl}}
  $sdkFixed=$null;$runtimeFixed=$null;$nugetFixed=$null
  if($scopes -contains 'DotNetSdk'){
    if($SelectedSdkVersion -notmatch '^\d+\.\d+\.\d+$'){return [pscustomobject]@{Result='UNKNOWN';CveId=$CveId;Rationale='selected SDK version is not comparable'}}
    $selected=[version]$SelectedSdkVersion;$band=[math]::Floor($selected.Build/100);$candidates=@($ReleaseEntry.sdks|Where-Object{$_.version -match '^\d+\.\d+\.\d+$' -and [math]::Floor(([version]$_.version).Build/100) -eq $band})
    if($candidates.Count -ne 1){return [pscustomobject]@{Result='UNKNOWN';CveId=$CveId;Rationale='release metadata has no unique SDK fixed version in selected feature band';line=$line;source_sha256=$SourceSha256;source_url=$SourceUrl}}
    $sdkFixed=[string]$candidates[0].version;$null=ConvertTo-ComparableVersion $sdkFixed
  }
  if($scopes -contains 'DotNetRuntime'){$runtimeFixed=[string]$ReleaseEntry.runtime.version;if($runtimeFixed -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?$'){return [pscustomobject]@{Result='UNKNOWN';CveId=$CveId;Rationale='release metadata runtime fixed version missing';line=$line;source_sha256=$SourceSha256;source_url=$SourceUrl}}}
  if($scopes -contains 'NuGetVerifier'){
    if($SelectedNuGetVersion -notmatch '^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$'){return [pscustomobject]@{Result='UNKNOWN';CveId=$CveId;Rationale='exact NuGet.CommandLine.XPlat version is unavailable from deps manifest';line=$line;source_sha256=$SourceSha256;source_url=$SourceUrl}}
    $sdkInRelease=@($ReleaseEntry.sdks|Where-Object{[string]$_.version -ceq $SelectedSdkVersion})
    if($sdkInRelease.Count -ne 1){return [pscustomobject]@{Result='UNKNOWN';CveId=$CveId;Rationale='NuGet Client fixed release is not bound to the selected SDK release entry';line=$line;source_sha256=$SourceSha256;source_url=$SourceUrl}}
    $nugetFixed=$SelectedNuGetVersion;$null=ConvertTo-ComparableVersion $nugetFixed
  }
  return [pscustomobject]@{Result='PASS';cve_id=$CveId;source='Microsoft .NET release notes';source_sha256=$SourceSha256;source_url=$SourceUrl;line=$line;scopes=@($scopes.ToArray());scope_basis=$scopeBasis;sdk_fixed_version=$sdkFixed;runtime_fixed_version=$runtimeFixed;nuget_fixed_version=$nugetFixed;release_version=[string]$ReleaseEntry.'release-version'}
}
