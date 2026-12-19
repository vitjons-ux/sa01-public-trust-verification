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
  param([Parameter(Mandatory=$true)][object]$Response,[Parameter(Mandatory=$true)][ValidateSet('2.0','3.0')][string]$ApiVersion)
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
    $parsed=[DateTimeOffset]::MinValue
    if([string]::IsNullOrWhiteSpace($initial) -or -not [DateTimeOffset]::TryParse($initial,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$parsed)){throw ('MSRC InitialReleaseDate missing or invalid for '+$id)}
    $parsed=[DateTimeOffset]::MinValue
    if([string]::IsNullOrWhiteSpace($current) -or -not [DateTimeOffset]::TryParse($current,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$parsed)){throw ('MSRC CurrentReleaseDate missing or invalid for '+$id)}
    $uri=$null
    if(-not [uri]::TryCreate($cvrf,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -ne 'https' -or $uri.Host -ne 'api.msrc.microsoft.com'){throw ('MSRC CvrfUrl missing or untrusted for '+$id)}
  }
  return [pscustomobject]@{ApiVersion=$ApiVersion;Schema=$shape;Records=$rows}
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
    if([string]$item.advisory_id -ne 'NONE_REPORTED' -and [string]$item.advisory_id -notmatch '^(?i:GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}|CVE-\d{4}-\d{4,})$'){return $false}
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
  param([Parameter(Mandatory=$true)][IO.Compression.ZipArchive]$Archive,[Parameter(Mandatory=$true)][string]$ExpectedSha256)
  if($ExpectedSha256 -notmatch '^[A-Fa-f0-9]{64}$'){throw 'invalid expected manifest SHA-256'}
  if($Archive.Entries.Count -lt 1 -or $Archive.Entries.Count -gt 2000){throw 'ZIP entry count limit'}
  $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);$rootManifests=[Collections.Generic.List[object]]::new();$payload=[Collections.Generic.List[object]]::new();$total=[long]0
  foreach($entry in $Archive.Entries){
    $name=ConvertTo-SafeZipPath $entry.FullName;$key=$name.TrimEnd('/')
    if(-not $seen.Add($key)){throw 'duplicate ZIP path'}
    if((($entry.ExternalAttributes -shr 16) -band 0xF000) -eq 0xA000){throw 'ZIP symlink rejected'}
    $isDirectory=$entry.FullName.EndsWith('/') -or $entry.FullName.EndsWith([string][char]92)
    if(-not $isDirectory){$total+=[long]$entry.Length;if($entry.Length -gt 50000000 -or $total -gt 100000000){throw 'ZIP expansion limit'}}
    $leaf=[IO.Path]::GetFileName($key)
    if($leaf -ceq 'SHA256SUMS' -or $leaf -ceq 'SHA256SUMS.txt'){
      if($key -cne $leaf){throw 'SHA256SUMS manifest must be at artifact root'}
      $rootManifests.Add($entry)|Out-Null
    }elseif(-not $isDirectory){$payload.Add($entry)|Out-Null}
  }
  if($rootManifests.Count -eq 0){throw 'supported SHA256SUMS or SHA256SUMS.txt manifest missing at artifact root'}
  if($rootManifests.Count -ne 1){throw 'ambiguous root SHA256SUMS manifests'}
  $manifest=$rootManifests[0];$stream=$manifest.Open();try{$manifestHash=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant()}finally{$stream.Dispose()}
  if($manifestHash -ne $ExpectedSha256.ToLowerInvariant()){throw 'SHA256SUMS manifest hash mismatch'}
  $reader=[IO.StreamReader]::new($manifest.Open(),[Text.UTF8Encoding]::new($false,$true),$true)
  try{$text=$reader.ReadToEnd()}finally{$reader.Dispose()}
  $map=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach($line in $text.Split([char]10)){
    $line=$line.TrimEnd([char]13);if([string]::IsNullOrWhiteSpace($line)){continue}
    if($line -notmatch '^(?<sha>[A-Fa-f0-9]{64})  (?<path>.+)$'){throw 'malformed SHA256SUMS line'}
    $path=ConvertTo-SafeZipPath $Matches.path;$pathKey=$path.TrimEnd('/')
    if(-not $map.TryAdd($pathKey,$Matches.sha.ToLowerInvariant())){throw 'duplicate SHA256SUMS path'}
  }
  if($map.Count -ne $payload.Count){throw 'SHA256SUMS coverage mismatch'}
  foreach($entry in $payload){
    $path=(ConvertTo-SafeZipPath $entry.FullName).TrimEnd('/')
    if(-not $map.ContainsKey($path)){throw ('SHA256SUMS missing '+$path)}
    $stream=$entry.Open();try{$actual=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant()}finally{$stream.Dispose()}
    if($actual -ne $map[$path]){throw ('SHA256SUMS mismatch '+$path)}
  }
  return [pscustomobject]@{Entry=$manifest;Name=$manifest.FullName;Sha256=$manifestHash;PayloadFiles=$payload.Count;VerifiedFiles=$map.Count;Result='PASS'}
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

function Get-CvrfAdvisoryAssessment {
  param([Parameter(Mandatory=$true)][xml]$Document,[Parameter(Mandatory=$true)][string]$ComponentId,[Parameter(Mandatory=$true)][string]$ComponentVersion,[Parameter(Mandatory=$true)][string[]]$ProductIds,[Parameter(Mandatory=$true)][string]$SourceSha256,[Parameter(Mandatory=$true)][double]$SourceAgeMinutes,[string]$Source='Microsoft MSRC',[string]$FixedVersion,[string[]]$ObservedFixIds=@())
  $rows=[Collections.Generic.List[object]]::new();$target=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);foreach($id in $ProductIds){$null=$target.Add($id)}
  if($target.Count -eq 0){return @([pscustomobject]@{component_id=$ComponentId;version=$ComponentVersion;advisory_id='UNKNOWN';affected_range='CVRF product mapping absent';fixed_version=$null;status='UNKNOWN';source=$Source;source_sha256=$SourceSha256;source_age_minutes=$SourceAgeMinutes;rationale='no authoritative CVRF product ID matches this component'})}
  foreach($vulnerability in $Document.SelectNodes("//*[local-name()='Vulnerability']")){
    $cveNode=$vulnerability.SelectSingleNode("./*[local-name()='CVE']");$advisoryId=if($cveNode){[string]$cveNode.InnerText}else{'UNKNOWN'}
    foreach($statusNode in $vulnerability.SelectNodes("./*[local-name()='ProductStatuses']/*[local-name()='Status']")){
      $matched=$false;foreach($productNode in $statusNode.SelectNodes("./*[local-name()='ProductID']")){if($target.Contains([string]$productNode.InnerText)){$matched=$true;break}};if(-not $matched){continue}
      $affectedStatus=[string]$statusNode.GetAttribute('Type');$requiredFixes=[Collections.Generic.List[string]]::new()
      foreach($remediation in $vulnerability.SelectNodes("./*[local-name()='Remediations']/*[local-name()='Remediation']")){
        if($remediation.GetAttribute('Type') -ne 'Vendor Fix'){continue};$remMatches=$false;foreach($productNode in $remediation.SelectNodes("./*[local-name()='ProductID']")){if($target.Contains([string]$productNode.InnerText)){$remMatches=$true;break}};if(-not $remMatches){continue}
        $description=$remediation.SelectSingleNode("./*[local-name()='Description']");$url=$remediation.SelectSingleNode("./*[local-name()='URL']");$fixText='';if($description){$fixText=[string]$description.InnerText};if($url){$fixText+=' '+[string]$url.InnerText}
        foreach($match in [regex]::Matches($fixText,'(?i)KB\s*(?<id>\d{6,8})')){$requiredFixes.Add(('KB'+$match.Groups['id'].Value))|Out-Null}
      }
      $requiredFixList=@($requiredFixes|Select-Object -Unique);$requiredFix=$null;if($requiredFixList.Count -eq 1){$requiredFix=[string]$requiredFixList[0]};$result=Get-ComponentAdvisoryDisposition -AffectedStatus $affectedStatus -ActualVersion $ComponentVersion -RequiredFixId $requiredFix -ObservedFixIds $ObservedFixIds
      $range='CVRF product status: '+$affectedStatus+'; exact version range is not stated in source';$fixed=$requiredFix;$rows.Add([pscustomobject]@{component_id=$ComponentId;version=$ComponentVersion;advisory_id=$advisoryId;affected_range=$range;required_fix_ids=$requiredFixList;fixed_version=$fixed;status=$result.Status;source=$Source;source_sha256=$SourceSha256;source_age_minutes=$SourceAgeMinutes;rationale=$result.Rationale;source_url='Microsoft MSRC current CVRF'})|Out-Null
    }
  }
  if($rows.Count -eq 0){$rows.Add([pscustomobject]@{component_id=$ComponentId;version=$ComponentVersion;advisory_id='NONE_REPORTED';affected_range='No CVRF vulnerability lists the matched product as affected';fixed_version=$null;status='NOT_APPLICABLE_WITH_EVIDENCE';source=$Source;source_sha256=$SourceSha256;source_age_minutes=$SourceAgeMinutes;rationale='complete CVRF product-status scan found no affected record for the matched product IDs';source_url='Microsoft MSRC current CVRF'})|Out-Null}
  return $rows.ToArray()
}
