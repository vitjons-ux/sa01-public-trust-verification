# Bounded handling of Microsoft CVRF documents.
function Get-Sa01MsrcCvrfSnapshot {
  param([Parameter(Mandatory)][string]$Uri,[Parameter(Mandatory)][string]$Destination,[long]$MaximumBytes=67108864)
  $u=$null
  if(-not [uri]::TryCreate($Uri,[UriKind]::Absolute,[ref]$u) -or $u.Scheme -cne 'https' -or $u.Host -cne 'api.msrc.microsoft.com' -or $u.UserInfo -or $u.Fragment -or $MaximumBytes -lt 1 -or $MaximumBytes -gt 67108864){throw 'MSRC CVRF source or size bound rejected'}
  if(Test-Path -LiteralPath $Destination){throw 'MSRC destination already exists'}
  $partial=$Destination+'.'+[guid]::NewGuid().ToString('N')+'.partial'
  $handler=[Net.Http.HttpClientHandler]::new();$handler.AllowAutoRedirect=$false
  $client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[TimeSpan]::FromMinutes(5)
  $cancel=[Threading.CancellationTokenSource]::new([TimeSpan]::FromMinutes(5))
  $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,$u)
  $request.Headers.Accept.ParseAdd('application/xml');$request.Headers.UserAgent.ParseAdd('sa01-cvrf-evidence')
  $response=$null;$inputStream=$null;$outputStream=$null;$complete=$false
  try{
    $response=$client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead,$cancel.Token).GetAwaiter().GetResult()
    if([int]$response.StatusCode -ne 200){throw ('MSRC CVRF HTTP status '+[int]$response.StatusCode)}
    $date=$response.Headers.Date
    if($null -eq $date -or $date.Offset -ne [TimeSpan]::Zero){throw 'MSRC CVRF HTTP Date missing or not UTC'}
    $length=$response.Content.Headers.ContentLength
    if($null -ne $length -and ($length -lt 1 -or $length -gt $MaximumBytes)){throw ('MSRC CVRF declared size outside bound: '+$length+' / '+$MaximumBytes)}
    $inputStream=$response.Content.ReadAsStreamAsync($cancel.Token).GetAwaiter().GetResult()
    $outputStream=[IO.File]::Open($partial,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    $buffer=[byte[]]::new(65536);$total=0L
    while(($n=$inputStream.ReadAsync($buffer,0,$buffer.Length,$cancel.Token).GetAwaiter().GetResult()) -gt 0){
      $total+=$n;if($total -gt $MaximumBytes){throw 'MSRC CVRF streamed size exceeds bound'}
      $outputStream.Write($buffer,0,$n)
    }
    if($total -lt 1 -or ($null -ne $length -and $total -ne $length)){throw 'MSRC CVRF response truncated or empty'}
    $outputStream.Dispose();$outputStream=$null
    [IO.File]::Move($partial,$Destination);$complete=$true
    [pscustomobject]@{Uri=$u.AbsoluteUri;FinalHost=$u.Host;StatusCode=200;ResponseDateUtc=$date.UtcDateTime.ToString('o');Bytes=$total;Sha256=(Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash.ToLowerInvariant();Path=$Destination}
  }finally{
    if($outputStream){$outputStream.Dispose()};if($inputStream){$inputStream.Dispose()};if($response){$response.Dispose()}
    $request.Dispose();$client.Dispose();$cancel.Dispose()
    if(-not $complete -and [IO.File]::Exists($partial)){[IO.File]::Delete($partial)}
  }
}
function Read-Sa01VerifiedMsrcXml {
  param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)][string]$Sha256,[long]$Bytes)
  if($Sha256 -cnotmatch '^[a-f0-9]{64}$' -or $Bytes -lt 1 -or $Bytes -gt 67108864){throw 'MSRC XML identity or bound invalid'}
  $file=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
  if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $file.Length -ne $Bytes -or (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Sha256){throw 'MSRC XML file identity mismatch'}
  $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=70000000
  $reader=[Xml.XmlReader]::Create($file.FullName,$settings);$xml=[Xml.XmlDocument]::new();$xml.XmlResolver=$null
  try{$xml.Load($reader)}finally{$reader.Dispose()}
  return $xml
}
function Read-Sa01BoundMsrcDocument([object]$Item) {
  if([string]$Item.xml_schema_result -cne 'PASS' -or [string]$Item.revision_binding -cne 'PASS'){throw 'MSRC document schema or revision binding not established'}
  $xml=Read-Sa01VerifiedMsrcXml -Path $Item.path -Sha256 $Item.source_sha256 -Bytes $Item.source_bytes
  $update=[pscustomobject]@{ID=$Item.id;InitialReleaseDate=$Item.initial_release_date;CurrentReleaseDate=$Item.current_release_date}
  $binding=Get-MsrcCvrfMetadataAssessment -Document $xml -Update $update
  if($binding.Result -cne 'PASS'){throw 'MSRC document identity or revision changed'}
  return $xml
}
function Get-Sa01WindowsProtectedFileEvidence([string]$Path) {
  if(-not ('Sa01WfpReader' -as [type])){
    $source=@'
using System;
using System.Runtime.InteropServices;
public static class Sa01WfpReader {
  [DllImport("sfc.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  [return: MarshalAs(UnmanagedType.Bool)]
  public static extern bool SfcIsFileProtected(IntPtr handle, string path);
}
'@
    Add-Type -TypeDefinition $source -ErrorAction Stop
  }
  [Sa01WfpReader]::SfcIsFileProtected([IntPtr]::Zero,[IO.Path]::GetFullPath($Path))
}

function Get-Sa01FieldValue($Object,[string]$Name,$Default=$null){
  if($null -eq $Object){return $Default}
  if($Object -is [Collections.IDictionary]){if($Object.Contains($Name)){return $Object[$Name]};return $Default}
  $p=$Object.PSObject.Properties[$Name];if($p){return $p.Value};return $Default
}
function Get-Sa01PeExportIdentities([string]$Path,[string]$ExpectedSha256){
  $f=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
  if($f.Length -lt 256 -or $f.Length -gt 100000000 -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $ExpectedSha256 -cnotmatch '^[a-f0-9]{64}$' -or (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedSha256){throw 'PE export source identity invalid'}
  $bytes=[IO.File]::ReadAllBytes($f.FullName);$length=$bytes.LongLength
  function Need([long]$p,[long]$n){if($p -lt 0 -or $n -lt 0 -or $p -gt $length -or $n -gt $length-$p){throw 'PE export bounds invalid'}}
  function U16([long]$p){Need $p 2;[BitConverter]::ToUInt16($bytes,[int]$p)}
  function U32([long]$p){Need $p 4;[BitConverter]::ToUInt32($bytes,[int]$p)}
  if((U16 0) -ne 0x5a4d){throw 'PE DOS signature invalid'}
  $pe=[long](U32 0x3c);if((U32 $pe) -ne 0x4550 -or (U16 ($pe+4)) -ne 0x8664){throw 'PE AMD64 identity invalid'}
  $sections=U16 ($pe+6);$optSize=U16 ($pe+20);$opt=$pe+24
  if($sections -lt 1 -or $sections -gt 96 -or $optSize -lt 120 -or (U16 $opt) -ne 0x20b){throw 'PE optional header invalid'}
  $headers=U32 ($opt+60);$sectionTable=$opt+$optSize;Need $sectionTable ([long]$sections*40)
  function Rva([long]$r){
    if($r -lt $headers){Need $r 1;return $r}
    for($i=0;$i -lt $sections;$i++){
      $s=$sectionTable+40*$i;$va=[long](U32 ($s+12));$raw=[long](U32 ($s+16));$virt=[long](U32 ($s+8));$ptr=[long](U32 ($s+20))
      if($r -ge $va -and $r -lt $va+[Math]::Max($raw,$virt)){
        $delta=$r-$va;if($delta -ge $raw){throw 'PE RVA has no file backing'};Need ($ptr+$delta) 1;return ($ptr+$delta)
      }
    }
    throw 'PE RVA not mapped'
  }
  function CString([long]$p){
    Need $p 1;$end=$p
    while($end -lt $length -and $end-$p -lt 4096 -and $bytes[[int]$end] -ne 0){$end++}
    if($end -ge $length -or $end-$p -ge 4096){throw 'PE export name unterminated'}
    [Text.Encoding]::ASCII.GetString($bytes,[int]$p,[int]($end-$p))
  }
  $dirRva=U32 ($opt+112);$dirSize=U32 ($opt+116)
  if($dirRva -eq 0 -or $dirSize -lt 40){throw 'PE export directory missing'}
  $dir=Rva $dirRva;Need $dir 40
  $base=U32 ($dir+16);$count=U32 ($dir+20);$nameCount=U32 ($dir+24)
  if($count -lt 1 -or $count -gt 65536 -or $nameCount -gt 131072){throw 'PE export count invalid'}
  $functions=Rva (U32 ($dir+28));Need $functions ([long]$count*4)
  $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  for($i=0;$i -lt $count;$i++){
    $fn=U32 ($functions+4*$i)
    if($fn -ne 0){$null=Rva $fn;$null=$names.Add('#'+([long]$base+$i))}
  }
  if($nameCount -gt 0){
    $nt=Rva (U32 ($dir+32));$ot=Rva (U32 ($dir+36));Need $nt ([long]$nameCount*4);Need $ot ([long]$nameCount*2)
    for($i=0;$i -lt $nameCount;$i++){
      $idx=U16 ($ot+2*$i);if($idx -ge $count -or (U32 ($functions+4*$idx)) -eq 0){throw 'PE export ordinal invalid'}
      $name=CString (Rva (U32 ($nt+4*$i)));if([string]::IsNullOrWhiteSpace($name)){throw 'PE export name empty'};$null=$names.Add($name)
    }
  }
  return ,$names
}
function Get-Sa01DriverHostBindings([object[]]$Modules,[object[]]$Edges){
  $results=[Collections.Generic.List[object]]::new();$cache=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase)
  $system32=[IO.Path]::GetFullPath((Join-Path $env:WINDIR 'System32'))
  foreach($api in @($Modules|Where-Object{[string](Get-Sa01FieldValue $_ 'resolution') -ceq 'WINDOWS_API_SET_CONTRACT' -and [string](Get-Sa01FieldValue $_ 'host') -match '(?i)\.drv$'})){
    $name=[string](Get-Sa01FieldValue $api 'name');$hostName=[string](Get-Sa01FieldValue $api 'host');$hostPath=[string](Get-Sa01FieldValue $api 'host_path');$resolverResult=[string](Get-Sa01FieldValue $api 'result')
    $record=[ordered]@{contract=$name;host=$hostName;host_path=$hostPath;result='BLOCKED';reason='host identity or symbol binding not established';sha256='NOT_VERIFIED';architecture='NOT_VERIFIED';authenticode='NOT_VERIFIED';symbols=@();import_edges=0}
    try{
      if(-not (Test-Sa01ApiSetHostLeaf $hostName) -or $resolverResult -notin @('HOST_RESOLVED_FROM_RUNNING_WINDOWS_SCHEMA','HOST_RESOLVED_FROM_LOADER_BINDING') -or ($resolverResult -ceq 'HOST_RESOLVED_FROM_LOADER_BINDING' -and [string]::IsNullOrWhiteSpace($hostPath))){throw 'driver loader binding is not established'}
      $expected=[IO.Path]::GetFullPath((Join-Path $system32 $hostName))
      if($hostPath -and -not [string]::Equals([IO.Path]::GetFullPath($hostPath),$expected,[StringComparison]::OrdinalIgnoreCase)){throw 'driver host is outside exact System32 path'}
      $matches=@($Modules|Where-Object{[string](Get-Sa01FieldValue $_ 'name') -ieq $hostName -and [string](Get-Sa01FieldValue $_ 'resolution') -in @('WINDOWS_SYSTEM32','WINDOWS_KNOWN_DLL')})
      if($matches.Count -ne 1){throw 'driver physical identity is missing or ambiguous'}
      $m=$matches[0];$sha=[string](Get-Sa01FieldValue $m 'sha256');$path=[string](Get-Sa01FieldValue $m 'path')
      if(-not [string]::Equals([IO.Path]::GetFullPath($path),$expected,[StringComparison]::OrdinalIgnoreCase) -or [string](Get-Sa01FieldValue $m 'architecture') -cne 'AMD64' -or [string](Get-Sa01FieldValue $m 'authenticode_status') -cne 'Valid' -or -not [bool](Get-Sa01FieldValue $m 'profile_match' $false) -or -not [bool](Get-Sa01FieldValue $m 'code_signing_eku' $false) -or $sha -cnotmatch '^[a-f0-9]{64}$'){throw 'driver PE, signature or physical identity incomplete'}
      if(-not $cache.ContainsKey($sha)){$cache[$sha]=Get-Sa01PeExportIdentities -Path $path -ExpectedSha256 $sha}
      $imports=@($Edges|Where-Object{[string](Get-Sa01FieldValue $_ 'to') -ieq $name -and [string](Get-Sa01FieldValue $_ 'kind') -in @('NORMAL_IMPORT','DELAY_IMPORT','FORWARDED_EXPORT')})
      $hostEdges=@($Edges|Where-Object{[string](Get-Sa01FieldValue $_ 'from') -ieq $name -and [string](Get-Sa01FieldValue $_ 'kind') -ceq 'API_SET_HOST'})
      $resolverEdges=@($hostEdges|Where-Object{[string](Get-Sa01FieldValue $_ 'resolver_status') -ceq $resolverResult})
      if($imports.Count -lt 1 -or $resolverEdges.Count -ne 1 -or @($hostEdges|Where-Object{[string](Get-Sa01FieldValue $_ 'to') -ine $hostName}).Count -ne 0){throw 'driver dependency edges missing or ambiguous'}
      $symbols=@(foreach($edge in $imports){
        if(-not [bool](Get-Sa01FieldValue $edge 'symbols_complete' $false)){throw 'driver import symbol inventory incomplete'}
        foreach($symbol in @(Get-Sa01FieldValue $edge 'source_symbols' @())){[string]$symbol}
      })|Sort-Object -Unique
      $symbols=@($symbols)
      if($symbols.Count -lt 1){throw 'driver imported symbols missing'}
      foreach($symbol in $symbols){if(-not $cache[$sha].Contains($symbol)){throw ('driver export not bound: '+$symbol)}}
      $record.result='PASS';$record.reason='exact System32 PE identity, signature profile, SHA-256, host edge and imported exports bound';$record.sha256=$sha;$record.architecture='AMD64';$record.authenticode='Valid';$record.symbols=$symbols;$record.import_edges=$imports.Count
    }catch{$record.reason=Get-Sa01SafeExceptionText $_.Exception}
    $results.Add([pscustomobject]$record)|Out-Null
  }
  @($results.ToArray())
}
function Get-Sa01OperationDelayEvidence([object[]]$Edges,[object[]]$Unresolved){
  function Key([string]$n){$v=$n.ToLowerInvariant();if($v -match '^(api|ext)-' -and $v.EndsWith('.dll')){return $v.Substring(0,$v.Length-4)};$v}
  $adj=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase)
  foreach($edge in $Edges){
    $from=[string](Get-Sa01FieldValue $edge 'from');$to=[string](Get-Sa01FieldValue $edge 'to');$kind=[string](Get-Sa01FieldValue $edge 'kind')
    if(-not $from -or -not $to -or $kind -notin @('ROOT','NORMAL_IMPORT','DELAY_IMPORT','API_SET_HOST','FORWARDED_EXPORT')){continue}
    $key=Key $from;if(-not $adj.ContainsKey($key)){$adj[$key]=[Collections.Generic.List[object]]::new()}
    $adj[$key].Add([pscustomobject]@{from=$from;to=$to;kind=$kind})|Out-Null
  }
  function Walk([bool]$AllowDelay){
    $paths=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase);$paths['root']=@()
    $q=[Collections.Generic.Queue[string]]::new();$q.Enqueue('root')
    while($q.Count -gt 0){
      $k=$q.Dequeue();if(-not $adj.ContainsKey($k)){continue}
      foreach($edge in $adj[$k]){
        if(-not $AllowDelay -and $edge.kind -ceq 'DELAY_IMPORT'){continue}
        $next=Key $edge.to;if($paths.ContainsKey($next)){continue}
        if($paths.Count -ge 10000){throw 'operation dependency path bound exceeded'}
        $paths[$next]=@($paths[$k])+@($edge);$q.Enqueue($next)
      }
    }
    return $paths
  }
  $required=Walk $false;$all=Walk $true;$rows=[Collections.Generic.List[object]]::new()
  foreach($item in $Unresolved){
    $importer=[string](Get-Sa01FieldValue $item 'importer');$key=Key $importer
    $path=@();$pathState='NO_STATIC_PATH_ESTABLISHED'
    if($required.ContainsKey($key)){$path=@($required[$key]);$pathState='STATIC_NON_DELAY_PATH_TO_IMPORTER'}
    elseif($all.ContainsKey($key)){$path=@($all[$key]);$pathState='STATIC_DELAY_PATH_TO_IMPORTER'}
    $contract=[string](Get-Sa01FieldValue $item 'contract');$resolver=[string](Get-Sa01FieldValue $item 'resolver_status')
    $platform=if($resolver -ceq 'API_SET_NOT_IMPLEMENTED'){'API_SET_NOT_IMPLEMENTED_ON_RUNNER'}elseif($contract){'API_SET_HOST_UNVERIFIED'}else{'PHYSICAL_MODULE_NOT_FOUND_IN_ACCEPTED_PATHS'}
    $rows.Add([pscustomobject]@{importer=$importer;module=(Get-Sa01FieldValue $item 'module');contract=$contract;symbols=@(Get-Sa01FieldValue $item 'symbols' @());symbols_complete=(Get-Sa01FieldValue $item 'symbols_complete' $false);platform_disposition=$platform;importer_path_state=$pathState;importer_path=$path;operation_disposition='CONDITIONAL_OPERATION_REACHABILITY_UNPROVEN';reason='Delay import presence and platform availability do not establish whether the approved SignTool operation calls it';result='BLOCKED'})|Out-Null
  }
  @($rows.ToArray())
}


function Add-Sa01ApiOperationEvidence([object[]]$Contracts,[object[]]$Edges){
  $references=[Collections.Generic.List[object]]::new()
  foreach($contract in $Contracts){
    foreach($reference in @(Get-Sa01FieldValue $contract 'references' @())){
      if($null -eq $reference){continue}
      $references.Add([pscustomobject]@{importer=(Get-Sa01FieldValue $reference 'importer');module=(Get-Sa01FieldValue $reference 'module');contract=(Get-Sa01FieldValue $contract 'contract');resolver_status=(Get-Sa01FieldValue $contract 'resolver_status');symbols=@((Get-Sa01FieldValue $reference 'symbol'));symbols_complete=(Get-Sa01FieldValue $reference 'symbols_complete' $false);import_type=(Get-Sa01FieldValue $reference 'import_type')})|Out-Null
    }
  }
  $assessments=if($references.Count -gt 0){@(Get-Sa01OperationDelayEvidence -Edges $Edges -Unresolved @($references.ToArray()))}else{@()}
  foreach($contract in $Contracts){
    $name=[string](Get-Sa01FieldValue $contract 'contract')
    $items=@($assessments|Where-Object{[string]$_.contract -ceq $name})
    $contract|Add-Member -NotePropertyName operation_evidence -NotePropertyValue $items -Force
    $contract|Add-Member -NotePropertyName operation_disposition -NotePropertyValue 'CONDITIONAL_OPERATION_REACHABILITY_UNPROVEN' -Force
    $contract|Add-Member -NotePropertyName operation_result -NotePropertyValue 'BLOCKED' -Force
  }
}

function Get-Sa01RuntimeModuleAssessment {
  param([object[]]$Modules,[object]$WindowsCoverage,[object]$SdkCoverage,[string]$WindowsBuild,[string]$InstalledKb)
  $records=[Collections.Generic.List[object]]::new()
  $physical=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase)
  $system32=[IO.Path]::GetFullPath((Join-Path $env:WINDIR 'System32'))
  $pins=@{'signtool.exe'='0d0189af3356554a462c2a60d0d59f6006b68d743f5c0cc93c530b083706f075';'mssign32.dll'='5532c1e7ce8320010b1aee94fd6f3c2b07fb18f5eb8daf59c224719a0bdd9bf9';'wintrust.dll'='380c0a0c4eff9e0b267fcf95e77d6d6023c97c0cca26770b64debc9826fc6754';'appxsip.dll'='69cf9267428fe86d596dd3e4c423089cffb399147b5fb549a7d150830950f0a5'}
  foreach($m in @($Modules|Where-Object{[string](Get-Sa01FieldValue $_ 'resolution') -cne 'WINDOWS_API_SET_CONTRACT'})){
    $name=[string](Get-Sa01FieldValue $m 'name');$kind=[string](Get-Sa01FieldValue $m 'resolution')
    $path=[string](Get-Sa01FieldValue $m 'path');$sha=[string](Get-Sa01FieldValue $m 'sha256')
    $row=[ordered]@{name=$name;resolution=$kind;path=$path;sha256=$sha;version=[string](Get-Sa01FieldValue $m 'product_version');identity='NOT_VERIFIED';windows_file_protection='NOT_VERIFIED';advisory_scope='NOT_VERIFIED';advisory_evidence_sha256='NOT_VERIFIED';result='UNKNOWN';reason='module identity or applicable advisory evidence incomplete'}
    try{
      if(-not $name -or [IO.Path]::GetFileName($name) -cne $name -or $sha -cnotmatch '^[a-f0-9]{64}$' -or [string](Get-Sa01FieldValue $m 'architecture') -cne 'AMD64' -or [string](Get-Sa01FieldValue $m 'authenticode_status') -cne 'Valid' -or -not [bool](Get-Sa01FieldValue $m 'profile_match' $false) -or -not [bool](Get-Sa01FieldValue $m 'code_signing_eku' $false)){throw 'physical identity or delegated signature profile incomplete'}
      $file=Get-Item -LiteralPath $path -Force -ErrorAction Stop
      if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $sha){throw 'physical file hash or path mismatch'}
      if($kind -in @('WINDOWS_SYSTEM32','WINDOWS_KNOWN_DLL')){
        $expected=[IO.Path]::GetFullPath((Join-Path $system32 $name))
        if(-not [string]::Equals($file.FullName,$expected,[StringComparison]::OrdinalIgnoreCase) -or $WindowsBuild -notmatch '^20348\.\d+$' -or $InstalledKb -notmatch '^KB\d+$'){throw 'Windows product or exact System32 path not established'}
        $row.identity='PASS';$row.windows_file_protection=if(Get-Sa01WindowsProtectedFileEvidence $file.FullName){'PROTECTED'}else{'NOT_PROTECTED'}
        $row.advisory_scope='Windows Server 2022 '+$WindowsBuild+' '+$InstalledKb;$row.advisory_evidence_sha256=[string](Get-Sa01FieldValue $WindowsCoverage 'evidence_sha256')
        if($row.windows_file_protection -cne 'PROTECTED'){throw 'file not bound to Windows protected servicing scope'}
        if([string](Get-Sa01FieldValue $WindowsCoverage 'result') -cne 'PASS' -or $row.advisory_evidence_sha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Windows servicing advisory assessment blocked or unbound'}
      }elseif($kind -ceq 'APP_LOCAL_PINNED_NUPKG'){
        if(-not $pins.ContainsKey($name) -or $pins[$name] -cne $sha -or $row.version -cne '10.0.26100.9457'){throw 'app-local component not bound to pinned SDK identity'}
        $row.identity='PASS';$row.advisory_scope='Microsoft.Windows.SDK.BuildTools 10.0.26100.9457';$row.advisory_evidence_sha256=[string](Get-Sa01FieldValue $SdkCoverage 'evidence_sha256')
        if([string](Get-Sa01FieldValue $SdkCoverage 'result') -cne 'PASS' -or $row.advisory_evidence_sha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'SDK advisory assessment blocked or unbound'}
      }else{throw 'physical resolution class not accepted'}
      $row.result='PASS';$row.reason='exact file identity bound to assessed servicing product or pinned SDK'
    }catch{$row.reason=Get-Sa01SafeExceptionText $_.Exception}
    $record=[pscustomobject]$row;$records.Add($record)|Out-Null
    if($name){if(-not $physical.ContainsKey($name)){$physical[$name]=[Collections.Generic.List[object]]::new()};$physical[$name].Add($record)|Out-Null}
  }
  foreach($m in @($Modules|Where-Object{[string](Get-Sa01FieldValue $_ 'resolution') -ceq 'WINDOWS_API_SET_CONTRACT'})){
    $name=[string](Get-Sa01FieldValue $m 'name');$hostName=[string](Get-Sa01FieldValue $m 'host');$hostPath=[string](Get-Sa01FieldValue $m 'host_path');$status=[string](Get-Sa01FieldValue $m 'result')
    $row=[ordered]@{name=$name;resolution='WINDOWS_API_SET_CONTRACT';host=$hostName;host_path=$hostPath;sha256='NOT_VERIFIED';identity='NOT_VERIFIED';advisory_scope='HOST_COMPONENT';result='UNKNOWN';reason='unique assessed host not bound'}
    if($status -in @('HOST_RESOLVED_FROM_RUNNING_WINDOWS_SCHEMA','HOST_RESOLVED_FROM_LOADER_BINDING') -and $hostName -and $physical.ContainsKey($hostName) -and $physical[$hostName].Count -eq 1){
      $hostRecord=$physical[$hostName][0]
      if($hostRecord.result -ceq 'PASS' -and (-not $hostPath -or [string]::Equals($hostPath,[string]$hostRecord.path,[StringComparison]::OrdinalIgnoreCase))){
        $row.sha256=$hostRecord.sha256;$row.identity='PASS';$row.result='PASS';$row.reason='resolved API-set host bound to assessed physical module'
      }
    }
    $records.Add([pscustomobject]$row)|Out-Null
  }
  $unknown=@($records|Where-Object result -cne 'PASS')
  [pscustomobject]@{result=if($records.Count -gt 0 -and $unknown.Count -eq 0 -and $records.Count -eq @($Modules).Count){'PASS'}else{'UNKNOWN'};mapped_module_count=($records.Count-$unknown.Count);unknown_module_count=$unknown.Count;unknown_modules=@($unknown|ForEach-Object{$_.name});module_assessments=@($records.ToArray())}
}
