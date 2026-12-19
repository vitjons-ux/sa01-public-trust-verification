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
    if([string]::IsNullOrWhiteSpace([string]$item.component_id) -or [string]::IsNullOrWhiteSpace([string]$item.version)){return $false}
    if([string]$item.disposition -notin @('NOT_AFFECTED','FIXED','NOT_APPLICABLE_WITH_RATIONALE')){return $false}
    if([string]$item.source -notin @('Microsoft MSRC','Microsoft .NET','NuGet official vulnerability feed')){return $false}
    if([string]$item.source_sha256 -notmatch '^[a-f0-9]{64}$'){return $false}
    $minutes=0.0
    if(-not [double]::TryParse([string]$item.source_age_minutes,[Globalization.NumberStyles]::Float,[Globalization.CultureInfo]::InvariantCulture,[ref]$minutes) -or $minutes -lt -5 -or $minutes -gt 1445){return $false}
  }
  return $true
}