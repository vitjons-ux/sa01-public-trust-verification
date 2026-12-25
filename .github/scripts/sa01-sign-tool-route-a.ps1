Set-StrictMode -Version Latest

function Get-Sa01MsrcControlledFields {
  @('ID','Alias','DocumentTitle','Severity','InitialReleaseDate','CurrentReleaseDate','CvrfUrl')
}

function Get-Sa01MsrcMonthlyOrdinal([string]$Id) {
  $m=[regex]::Match($Id,'^(?<year>\d{4})-(?<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)(?:-[A-Z])?$',[Text.RegularExpressions.RegexOptions]::IgnoreCase)
  if($m.Success){$year=[int]$m.Groups['year'].Value;$month=$m.Groups['month'].Value}
  else{$m=[regex]::Match($Id,'^(?<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-(?<year>\d{4})$',[Text.RegularExpressions.RegexOptions]::IgnoreCase);if(-not $m.Success){throw ('unrecognized MSRC monthly release ID: '+$Id)};$year=[int]$m.Groups['year'].Value;$month=$m.Groups['month'].Value}
  $month=$month.Substring(0,1).ToUpperInvariant()+$month.Substring(1).ToLowerInvariant();$monthIndex=[Array]::IndexOf(@('Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'),$month);if($monthIndex -lt 0){throw ('unrecognized MSRC month: '+$Id)};$year*100+($monthIndex+1)
}

function Get-Sa01MsrcRecordMap {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][object[]]$Records,[Parameter(Mandatory=$true)][string]$Label)
  if($null -eq $Records -or @($Records).Count -lt 1){throw ($Label+' MSRC metadata is empty')}
  $map=@{};$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach($record in $Records){
    if($null -eq $record){throw ($Label+' MSRC metadata contains null row')}
    $id=[string]$record.ID;if(-not $id -or -not $seen.Add($id)){throw ($Label+' MSRC metadata has missing or duplicate ID')}
    $null=Get-Sa01MsrcMonthlyOrdinal $id
    foreach($field in @(Get-Sa01MsrcControlledFields)){if($null -eq $record.PSObject.Properties[$field]){throw ($Label+' MSRC row '+$id+' misses '+$field)}}
    foreach($field in @('ID','Alias','DocumentTitle','CvrfUrl')){if($record.$field -isnot [string]){throw ($Label+' MSRC row '+$id+' has invalid type for '+$field)}}
    if($null -ne $record.Severity -and $record.Severity -isnot [string]){throw ($Label+' MSRC row '+$id+' has invalid type for Severity')}
    if($record.InitialReleaseDate -isnot [string] -or $record.CurrentReleaseDate -isnot [string]){throw ($Label+' MSRC dates must remain raw strings for '+$id)}
    foreach($field in @('InitialReleaseDate','CurrentReleaseDate')){$date=[DateTimeOffset]::MinValue;$value=[string]$record.$field;if($value -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z$' -or -not[DateTimeOffset]::TryParse($value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$date) -or $date.Offset -ne [TimeSpan]::Zero){throw ($Label+' MSRC row '+$id+' has invalid '+$field)}}
    $url=$null;if(-not[uri]::TryCreate([string]$record.CvrfUrl,[UriKind]::Absolute,[ref]$url) -or $url.Scheme -cne 'https' -or $url.Host -cne 'api.msrc.microsoft.com' -or $url.UserInfo){throw ($Label+' MSRC row '+$id+' has untrusted CVRF URL')}
    $map[$id]=$record
  }
  return $map
}

function Get-Sa01MsrcMultiRevisionFingerprint {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][object[]]$Records)
  $map=Get-Sa01MsrcRecordMap -Records $Records -Label 'fingerprint';$rows=[Collections.Generic.List[object]]::new()
  foreach($id in @($map.Keys|Sort-Object -CaseSensitive)){$row=$map[$id];$values=[ordered]@{};foreach($field in @(Get-Sa01MsrcControlledFields)){$value=$row.$field;$values[$field]=if($null -eq $value){[ordered]@{kind='NULL'}}else{[ordered]@{kind=$value.GetType().FullName;value=[string]$value}}};$rows.Add($values)|Out-Null}
  $json=ConvertTo-Json -InputObject @($rows.ToArray()) -Depth 8 -Compress;$bytes=[Text.UTF8Encoding]::new($false).GetBytes($json);[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
}

function Get-Sa01MsrcMultiRevisionPlan {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory=$true)][object[]]$BaselineRecords,
    [Parameter(Mandatory=$true)][object[]]$CurrentRecords,
    [Parameter(Mandatory=$true)][string]$CurrentMonth,
    [System.Collections.IDictionary]$AcceptedCoverageById=@{}
  )
  $baseline=Get-Sa01MsrcRecordMap -Records $BaselineRecords -Label 'baseline'
  $current=Get-Sa01MsrcRecordMap -Records $CurrentRecords -Label 'current'
  $currentOrdinal=Get-Sa01MsrcMonthlyOrdinal $CurrentMonth
  if(-not $current.ContainsKey($CurrentMonth)){throw 'MSRC current-month release ID is absent'}
  $dispositions=[Collections.Generic.List[object]]::new();$required=[Collections.Generic.List[object]]::new();$counts=[ordered]@{NEW=0;CHANGED=0;UNCHANGED=0;REMOVED=0;AMBIGUOUS=0}
  foreach($id in @($current.Keys|Sort-Object)){
    $row=$current[$id];$ordinal=Get-Sa01MsrcMonthlyOrdinal $id
    if($ordinal -gt $currentOrdinal){throw ('MSRC metadata contains a later monthly ID than the current month: '+$id)}
    $date=[DateTimeOffset]::Parse([string]$row.CurrentReleaseDate,[Globalization.CultureInfo]::InvariantCulture)
    $status='NEW';$changedFields=@()
    if($baseline.ContainsKey($id)){
      $diff=[Collections.Generic.List[string]]::new();foreach($field in @(Get-Sa01MsrcControlledFields)){$left=$baseline[$id].$field;$right=$row.$field;$same=($null -eq $left -and $null -eq $right) -or ($null -ne $left -and $null -ne $right -and $left.GetType() -eq $right.GetType() -and [string]$left -ceq [string]$right);if(-not $same){$diff.Add($field)|Out-Null}}
      if($diff.Count){$status='CHANGED';$changedFields=@($diff.ToArray())}else{$status='UNCHANGED'}
    }
    $counts[$status]++
    $coverageComplete=$false
    if($status -ceq 'UNCHANGED' -and $AcceptedCoverageById.Contains($id)){
      $coverage=$AcceptedCoverageById[$id]
      $coverageComplete=($coverage -is [System.Collections.IDictionary] -and @('WindowsServer2022AMD64','SignToolSDK26100AMD64','RuntimeDependencyClosure'|Where-Object{-not $coverage.Contains($_)}).Count -eq 0 -and [bool]$coverage.WindowsServer2022AMD64 -and [bool]$coverage.SignToolSDK26100AMD64 -and [bool]$coverage.RuntimeDependencyClosure)
    }
    $scopeExcluded=([string]$row.DocumentTitle -ceq 'Mariner Release Notes');$scopeReason=if($scopeExcluded){'EXCLUDED_BY_OFFICIAL_MSRC_METADATA_TITLE_MARINER_RELEASE_NOTES_FOR_WINDOWS_AND_SDK_SCOPE'}else{$null}
    $include=(-not $scopeExcluded) -and ($id -ceq $CurrentMonth -or $status -in @('NEW','CHANGED') -or -not $coverageComplete)
    $disposition=[pscustomobject]@{id=$id;disposition=$status;changed_fields=$changedFields;current_release_date=[string]$row.CurrentReleaseDate;source_url=[string]$row.CvrfUrl;primary_scope_exclusion=$scopeReason;required_for_assessment=$include;reused_product_scoped_coverage=$coverageComplete}
    $dispositions.Add($disposition)|Out-Null;if($include){$required.Add($row)|Out-Null}
  }
  foreach($id in @($baseline.Keys|Where-Object{-not $current.ContainsKey($_)}|Sort-Object)){$counts.REMOVED++;$dispositions.Add([pscustomobject]@{id=$id;disposition='REMOVED';changed_fields=@();current_release_date=$null;source_url=[string]$baseline[$id].CvrfUrl;primary_scope_exclusion=$null;required_for_assessment=$false;reused_product_scoped_coverage=$false})|Out-Null}
  $removedCount=[int]$counts.REMOVED;$latestRevisionDate=@($current.Values|ForEach-Object{[DateTimeOffset]::Parse([string]$_.CurrentReleaseDate,[Globalization.CultureInfo]::InvariantCulture)}|Sort-Object -Descending|Select-Object -First 1)[0]
  $excludedCount=@($dispositions|Where-Object{[string]$_.primary_scope_exclusion}).Count
  [pscustomobject]@{current_month=$CurrentMonth;baseline_count=$baseline.Count;current_count=$current.Count;counts=$counts;scope_excluded_count=$excludedCount;dispositions=@($dispositions.ToArray());required_records=@($required.ToArray());removed_requires_resolution=($removedCount -gt 0);latest_metadata_revision_date=$latestRevisionDate.ToString('o')}
}

function Test-Sa01MsrcMultiRevisionStability {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][object[]]$BeforeRecords,[Parameter(Mandatory=$true)][object[]]$AfterRecords)
  try{
    $before=Get-Sa01MsrcRecordMap -Records $BeforeRecords -Label 'before';$after=Get-Sa01MsrcRecordMap -Records $AfterRecords -Label 'after'
    if($before.Count -ne $after.Count){throw 'MSRC record count changed during required CVRF retrieval'}
    $beforeHash=Get-Sa01MsrcMultiRevisionFingerprint -Records $BeforeRecords;$afterHash=Get-Sa01MsrcMultiRevisionFingerprint -Records $AfterRecords
    if($beforeHash -cne $afterHash){throw 'MSRC metadata changed during required CVRF retrieval; documents must be re-dispositioned or refetched in the same run'}
    [pscustomobject]@{Result='PASS';BeforeCount=$before.Count;AfterCount=$after.Count;BeforeFingerprint=$beforeHash;AfterFingerprint=$afterHash;Rationale='complete raw controlled metadata snapshots are byte-semantically identical'}
  }catch{[pscustomobject]@{Result='BLOCKED';BeforeCount=@($BeforeRecords).Count;AfterCount=@($AfterRecords).Count;BeforeFingerprint=$null;AfterFingerprint=$null;Rationale=$_.Exception.Message}}
}

function Get-Sa01PeStaticMetadata {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][byte[]]$Bytes)
  function Need([long]$Offset,[long]$Count,[string]$Label){if($Offset -lt 0 -or $Count -lt 0 -or $Offset -gt $Bytes.LongLength -or $Count -gt ($Bytes.LongLength-$Offset)){throw ('PE bounds check failed: '+$Label)}}
  function U16([long]$Offset,[string]$Label){Need $Offset 2 $Label;[BitConverter]::ToUInt16($Bytes,[int]$Offset)}
  function U32([long]$Offset,[string]$Label){Need $Offset 4 $Label;[BitConverter]::ToUInt32($Bytes,[int]$Offset)}
  function U64([long]$Offset,[string]$Label){Need $Offset 8 $Label;[BitConverter]::ToUInt64($Bytes,[int]$Offset)}
  function CString([long]$Offset,[string]$Label){$limit=[Math]::Min($Bytes.LongLength,$Offset+4096);if($Offset -lt 0 -or $Offset -ge $limit){throw ('PE string offset invalid: '+$Label)};$end=$Offset;while($end -lt $limit -and $Bytes[[int]$end] -ne 0){$end++};if($end -eq $limit){throw ('PE string is unterminated: '+$Label)};[Text.Encoding]::ASCII.GetString($Bytes,[int]$Offset,[int]($end-$Offset))}
  function RvaOffset([uint32]$Rva,[string]$Label){if([long]$Rva -lt $sizeHeaders){return [long]$Rva};foreach($s in $sections){$span=[Math]::Max([long]$s.VirtualSize,[long]$s.RawSize);if([long]$Rva -ge [long]$s.VirtualAddress -and [long]$Rva -lt ([long]$s.VirtualAddress+$span)){$delta=[long]$Rva-[long]$s.VirtualAddress;if($delta -ge [long]$s.RawSize){throw ('PE RVA maps beyond raw section data: '+$Label)};$off=[long]$s.RawPointer+$delta;Need $off 1 $Label;return $off}};throw ('PE RVA is not backed by a file section: '+$Label)}
  function Directory([int]$Index){$off=$dataDirectoryOffset+($Index*8);if($off+8 -gt $optionalEnd){return [pscustomobject]@{Rva=[uint32]0;Size=[uint32]0}};[pscustomobject]@{Rva=(U32 $off 'data directory RVA');Size=(U32 ($off+4) 'data directory size')}}
  function ReadImports([uint32]$Rva,[uint32]$Size,[switch]$Delay){$found=[Collections.Generic.List[string]]::new();if($Rva -eq 0 -and $Size -eq 0){return @()};if($Rva -eq 0 -or $Size -eq 0){throw 'PE import directory has only one zero field'};$entrySize=if($Delay){32}else{20};if($Size -lt $entrySize -or $Size -gt 1048576){throw 'PE import directory size is invalid'};$start=RvaOffset $Rva 'import directory';$maximum=[Math]::Min(4096,[int][Math]::Floor($Size/$entrySize));$terminated=$false;for($i=0;$i -lt $maximum;$i++){$o=$start+($i*$entrySize);Need $o $entrySize 'import descriptor';$allZero=$true;for($j=0;$j -lt $entrySize;$j++){if($Bytes[[int]($o+$j)] -ne 0){$allZero=$false;break}};if($allZero){$terminated=$true;break};if($Delay){$attrs=U32 $o 'delay attributes';$name=U32 ($o+4) 'delay name RVA';if(($attrs -band 1) -eq 0){if([long]$name -lt [long]$imageBase){throw 'delay-import name VA underflow'};$name=[uint32]([long]$name-[long]$imageBase)}}else{$name=U32 ($o+12) 'import name RVA'};if($name -eq 0){throw 'PE import descriptor has no name'};$found.Add((CString (RvaOffset $name 'import name') 'import name'))|Out-Null};if(-not $terminated){throw 'PE import descriptor list lacks terminator'};@($found.ToArray())}
  function ResourceEntries([long]$DirectoryOffset){Need $DirectoryOffset 16 'resource directory header';$named=U16 ($DirectoryOffset+12) 'resource named entry count';$ids=U16 ($DirectoryOffset+14) 'resource id entry count';$count=[int]$named+[int]$ids;if($count -gt 4096){throw 'PE resource directory entry count limit'};Need ($DirectoryOffset+16) ([long]$count*8) 'resource entries';$items=[Collections.Generic.List[object]]::new();for($i=0;$i -lt $count;$i++){$o=$DirectoryOffset+16+($i*8);$nameOrId=U32 $o 'resource name or ID';$offset=U32 ($o+4) 'resource child offset';$isNamed=($nameOrId -band 0x80000000) -ne 0;$isDir=($offset -band 0x80000000) -ne 0;$entryId=if($isNamed){$nameOffset=[long]($nameOrId -band 0x7fffffff);Need ($resourceBase+$nameOffset) 2 'resource string length';$length=U16 ($resourceBase+$nameOffset) 'resource string length';Need ($resourceBase+$nameOffset+2) ([long]$length*2) 'resource string';[Text.Encoding]::Unicode.GetString($Bytes,[int]($resourceBase+$nameOffset+2),[int]($length*2))}else{[int]($nameOrId -band 0xffff)};$items.Add([pscustomobject]@{Id=$entryId;IsDirectory=$isDir;Offset=[long]($offset -band 0x7fffffff)})|Out-Null};$items.ToArray()}
  if($Bytes.LongLength -lt 64 -or (U16 0 'DOS signature') -ne 0x5a4d){throw 'PE DOS header is invalid'};$peOffset=U32 0x3c 'PE header offset';Need $peOffset 24 'PE/COFF header';if((U32 $peOffset 'PE signature') -ne 0x00004550){throw 'PE signature is invalid'};$coff=$peOffset+4;$machine=U16 $coff 'COFF machine';$sectionCount=U16 ($coff+2) 'section count';$optionalSize=U16 ($coff+16) 'optional header size';if($sectionCount -lt 1 -or $sectionCount -gt 96 -or $optionalSize -lt 96 -or $optionalSize -gt 4096){throw 'PE section or optional header count is invalid'};$optional=$coff+20;$optionalEnd=$optional+$optionalSize;Need $optional $optionalSize 'optional header';$magic=U16 $optional 'optional header magic';if($magic -eq 0x20b){$dataDirectoryOffset=$optional+112;$imageBase=U64 ($optional+24) 'PE32+ image base'}elseif($magic -eq 0x10b){$dataDirectoryOffset=$optional+96;$imageBase=U32 ($optional+28) 'PE32 image base'}else{throw 'PE optional-header magic is unsupported'};$sizeHeaders=U32 ($optional+60) 'SizeOfHeaders';$sectionTable=$optional+$optionalSize;Need $sectionTable ([long]$sectionCount*40) 'section table';$sections=[Collections.Generic.List[object]]::new();for($i=0;$i -lt $sectionCount;$i++){$o=$sectionTable+($i*40);$sections.Add([pscustomobject]@{VirtualSize=(U32 ($o+8) 'section virtual size');VirtualAddress=(U32 ($o+12) 'section virtual address');RawSize=(U32 ($o+16) 'section raw size');RawPointer=(U32 ($o+20) 'section raw pointer')})|Out-Null}
  $importDir=Directory 1;$delayDir=Directory 13;$resourceDir=Directory 2;$securityDir=Directory 4;$imports=ReadImports $importDir.Rva $importDir.Size;$delays=ReadImports $delayDir.Rva $delayDir.Size -Delay;$manifests=[Collections.Generic.List[string]]::new()
  if($resourceDir.Rva -ne 0 -and $resourceDir.Size -gt 0){$resourceBase=RvaOffset $resourceDir.Rva 'resource root';$rootEntries=ResourceEntries $resourceBase;foreach($type in @($rootEntries|Where-Object{$_.Id -eq 24 -and $_.IsDirectory})){$typeEntries=ResourceEntries ($resourceBase+$type.Offset);foreach($nameEntry in @($typeEntries|Where-Object{$_.IsDirectory})){$langEntries=ResourceEntries ($resourceBase+$nameEntry.Offset);foreach($lang in @($langEntries|Where-Object{-not $_.IsDirectory})){$dataEntry=$resourceBase+$lang.Offset;Need $dataEntry 16 'manifest resource data entry';$manifestRva=U32 $dataEntry 'manifest resource RVA';$manifestSize=U32 ($dataEntry+4) 'manifest resource size';if($manifestSize -eq 0 -or $manifestSize -gt 1048576){throw 'embedded manifest resource size is invalid'};$manifestOffset=RvaOffset $manifestRva 'manifest resource';Need $manifestOffset $manifestSize 'manifest resource bytes';$raw=$Bytes[[int]$manifestOffset..([int]($manifestOffset+$manifestSize-1))];$text='';if($raw.Length -ge 2 -and $raw[0] -eq 0xff -and $raw[1] -eq 0xfe){$text=[Text.Encoding]::Unicode.GetString($raw,2,$raw.Length-2)}elseif($raw.Length -ge 2 -and $raw[0] -eq 0xfe -and $raw[1] -eq 0xff){$text=[Text.Encoding]::BigEndianUnicode.GetString($raw,2,$raw.Length-2)}else{$text=[Text.UTF8Encoding]::new($false,$true).GetString($raw)};$xml=[xml]$text;$manifests.Add($text)|Out-Null}}}}
  [pscustomobject]@{Machine=$machine;MachineName=if($machine -eq 0x8664){'AMD64'}elseif($machine -eq 0x14c){'I386'}elseif($machine -eq 0xaa64){'ARM64'}else{('UNKNOWN_0x{0:X4}' -f $machine)};OptionalMagic=('{0:X4}' -f $magic);Imports=@($imports|Sort-Object -Unique);DelayImports=@($delays|Sort-Object -Unique);EmbeddedManifestCount=$manifests.Count;EmbeddedManifests=@($manifests.ToArray());CertificateTableOffset=[uint32]$securityDir.Rva;CertificateTableBytes=[uint32]$securityDir.Size}
}

function Get-Sa01ManifestDependencies {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][string]$XmlText)
  [xml]$xml=$XmlText;$nodes=@($xml.SelectNodes("//*[local-name()='dependentAssembly']/*[local-name()='assemblyIdentity']"));$rows=[Collections.Generic.List[object]]::new();foreach($node in $nodes){$name=[string]$node.GetAttribute('name');$version=[string]$node.GetAttribute('version');$processor=[string]$node.GetAttribute('processorArchitecture');if(-not $name -or -not $version){throw 'assembly manifest dependency identity is incomplete'};$rows.Add([pscustomobject]@{Name=$name;Version=$version;ProcessorArchitecture=$processor})|Out-Null};@($rows.ToArray())
}

function Test-Sa01ManifestBinding {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][object[]]$Dependencies)
  $expected=@(
    [pscustomobject]@{Name='Microsoft.Windows.Build.Signing.mssign32.dll';Version='0.0.0.0';ProcessorArchitecture=''}
    [pscustomobject]@{Name='Microsoft.Windows.Build.Signing.wintrust.dll';Version='0.0.0.0';ProcessorArchitecture=''}
    [pscustomobject]@{Name='Microsoft.Windows.Build.Appx.AppxSip.dll';Version='0.0.0.0';ProcessorArchitecture=''}
  )
  if($Dependencies.Count -ne $expected.Count){return $false}
  $expectedByName=@{};foreach($row in $expected){$expectedByName[$row.Name]=$row}
  $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach($row in $Dependencies){
    if($null -eq $row){return $false};if($row -is [Collections.IDictionary]){$hasFields=($row.Contains('Name') -and $row.Contains('Version') -and $row.Contains('ProcessorArchitecture'))}else{$hasFields=($null -ne $row.PSObject.Properties['Name'] -and $null -ne $row.PSObject.Properties['Version'] -and $null -ne $row.PSObject.Properties['ProcessorArchitecture'])};if(-not $hasFields){return $false}
    $name=[string]$row.Name;if(-not $expectedByName.ContainsKey($name) -or -not $seen.Add($name)){return $false}
    $want=$expectedByName[$name];if([string]$row.Version -cne $want.Version -or [string]$row.ProcessorArchitecture -cne $want.ProcessorArchitecture){return $false}
  }
  return ($seen.Count -eq $expected.Count)
}

function Test-Sa01AdmissionGate {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][System.Collections.IDictionary]$Gate)
  $required=@('status','evidence_sha256');foreach($key in $required){if(-not $Gate.Contains($key)){return $false}};if([string]$Gate.status -notin @('PASS','PASS_WITH_LIMITATIONS')){return $false};if([string]$Gate.evidence_sha256 -notmatch '^[a-f0-9]{64}$'){return $false};if($Gate.Contains('unknown_count') -and [int]$Gate.unknown_count -gt 0){return $false};if($Gate.Contains('affected_count') -and [int]$Gate.affected_count -gt 0){return $false};if($Gate.Contains('complete') -and -not [bool]$Gate.complete){return $false};$true
}

function Test-Sa01PhaseAReadiness {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][System.Collections.IDictionary]$Gates)
  $required=@('artifact_recovery','package_identity','sign_tool_identity','app_local_identity','pe_architecture','manifest_binding','system_dependency_closure','authenticode_v0','windows_os_identity','windows_advisory_coverage','sign_tool_advisory_coverage','runtime_advisory_coverage');$missing=[Collections.Generic.List[string]]::new();foreach($name in $required){if(-not $Gates.Contains($name) -or -not(Test-Sa01AdmissionGate -Gate $Gates[$name])){$missing.Add($name)|Out-Null}};[pscustomobject]@{Ready=($missing.Count -eq 0);Blockers=@($missing.ToArray())}
}

function Test-Sa01PhaseBReadiness {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][System.Collections.IDictionary]$Evidence)
  $required=@('phase_a_ready','trace_started','trace_stopped','telemetry_complete','process_identity','module_closure','unexpected_module_count','diagnostic_exit_code','lost_event_count','loaded_module_hashes_verified');$blockers=[Collections.Generic.List[string]]::new()
  foreach($name in $required){if(-not $Evidence.Contains($name) -or $null -eq $Evidence[$name]){$blockers.Add($name+' missing or unknown')|Out-Null}}
  foreach($name in @('phase_a_ready','trace_started','trace_stopped','telemetry_complete','process_identity','module_closure','loaded_module_hashes_verified')){if($Evidence.Contains($name) -and -not [bool]$Evidence[$name]){$blockers.Add($name+' failed')|Out-Null}}
  if($Evidence.Contains('unexpected_module_count') -and $null -ne $Evidence.unexpected_module_count -and [int]$Evidence.unexpected_module_count -ne 0){$blockers.Add('unexpected modules observed')|Out-Null}
  if($Evidence.Contains('lost_event_count') -and $null -ne $Evidence.lost_event_count -and [long]$Evidence.lost_event_count -ne 0){$blockers.Add('ETW event loss observed')|Out-Null}
  if($Evidence.Contains('diagnostic_exit_code') -and $null -ne $Evidence.diagnostic_exit_code -and [int]$Evidence.diagnostic_exit_code -ne 0){$blockers.Add('diagnostic SignTool exit code is not zero')|Out-Null}
  [pscustomobject]@{Ready=($blockers.Count -eq 0);Blockers=@($blockers.ToArray())}
}

function Test-Sa01RouteAReadiness {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][System.Collections.IDictionary]$Evidence)
  $required=@('phase_b_ready','phase_c_telemetry_complete','phase_c_unexpected_module_count','phase_c_lost_event_count','phase_c_loaded_file_hashes_verified','msi_bytes_match','msi_sha256_match','publisher_match','authenticode_integrity','signer_authority','chain','code_signing_eku','rfc3161_timestamp','timestamp_imprint_binding','tsa_chain','revocation','all_signatures_checked','warning_count','exit_code');$blockers=[Collections.Generic.List[string]]::new()
  foreach($name in $required){if(-not $Evidence.Contains($name) -or $null -eq $Evidence[$name]){$blockers.Add($name+' missing or unknown')|Out-Null}}
  if($Evidence.Contains('phase_b_ready') -and -not [bool]$Evidence.phase_b_ready){$blockers.Add('Phase B not ready')|Out-Null}
  foreach($name in @('phase_c_telemetry_complete','phase_c_loaded_file_hashes_verified','msi_bytes_match','msi_sha256_match','publisher_match','authenticode_integrity','signer_authority','chain','code_signing_eku','rfc3161_timestamp','timestamp_imprint_binding','tsa_chain','revocation','all_signatures_checked')){if($Evidence.Contains($name) -and -not [bool]$Evidence[$name]){$blockers.Add($name+' failed or unknown')|Out-Null}}
  if($Evidence.Contains('phase_c_unexpected_module_count') -and $null -ne $Evidence.phase_c_unexpected_module_count -and [int]$Evidence.phase_c_unexpected_module_count -ne 0){$blockers.Add('Phase C unexpected modules observed')|Out-Null}
  if($Evidence.Contains('phase_c_lost_event_count') -and $null -ne $Evidence.phase_c_lost_event_count -and [long]$Evidence.phase_c_lost_event_count -ne 0){$blockers.Add('Phase C ETW event loss observed')|Out-Null}
  if($Evidence.Contains('warning_count') -and $null -ne $Evidence.warning_count -and [int]$Evidence.warning_count -ne 0){$blockers.Add('SignTool reported warnings')|Out-Null}
  if($Evidence.Contains('exit_code') -and $null -ne $Evidence.exit_code -and [int]$Evidence.exit_code -ne 0){$blockers.Add('SignTool exit code is not zero')|Out-Null}
  [pscustomobject]@{Ready=($blockers.Count -eq 0);Blockers=@($blockers.ToArray())}
}

function Test-Sa01PublisherMetadata {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][System.Collections.IDictionary]$Observed,[Parameter(Mandatory=$true)][System.Collections.IDictionary]$Profile)
  $failures=[Collections.Generic.List[string]]::new()
  foreach($field in @('simple_name','subject','issuer','thumbprint','certificate_sha256','code_signing_eku')){if(-not $Observed.Contains($field)){$failures.Add('observed '+$field+' missing')|Out-Null}}
  foreach($field in @('profile_id','expected_simple_name','expected_subject','expected_issuer','expected_thumbprint','expected_certificate_sha256')){if(-not $Profile.Contains($field)){$failures.Add('profile '+$field+' missing')|Out-Null}}
  if($Profile.Contains('expected_simple_name') -and [string]$Profile.expected_simple_name -and [string]$Observed.simple_name -cne [string]$Profile.expected_simple_name){$failures.Add('publisher simple name mismatch')|Out-Null}
  if($Profile.Contains('expected_subject') -and [string]$Profile.expected_subject -and [string]$Observed.subject -cne [string]$Profile.expected_subject){$failures.Add('publisher subject mismatch')|Out-Null}
  if($Profile.Contains('expected_issuer') -and [string]$Profile.expected_issuer -and [string]$Observed.issuer -cne [string]$Profile.expected_issuer){$failures.Add('publisher issuer mismatch')|Out-Null}
  if($Profile.Contains('expected_thumbprint') -and [string]$Profile.expected_thumbprint -and [string]$Observed.thumbprint -cne [string]$Profile.expected_thumbprint){$failures.Add('publisher thumbprint mismatch')|Out-Null}
  if($Profile.Contains('expected_certificate_sha256') -and [string]$Profile.expected_certificate_sha256 -and [string]$Observed.certificate_sha256 -cne [string]$Profile.expected_certificate_sha256){$failures.Add('publisher certificate SHA-256 mismatch')|Out-Null}
  if(-not [bool]$Observed.code_signing_eku){$failures.Add('Code Signing EKU missing')|Out-Null}
  [pscustomobject]@{ProfileId=[string]$Profile.profile_id;Matches=($failures.Count -eq 0);IdentityMatches=(@($failures|Where-Object{$_ -notmatch 'EKU'}).Count -eq 0);Failures=@($failures.ToArray())}
}

function Get-Sa01PublisherProfile {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][ValidateSet('MicrosoftSdkFiles','AppxSip','MicrosoftWindowsSystem','GoogleMsi')][string]$ProfileId)
  switch($ProfileId){
    'MicrosoftSdkFiles' { return [ordered]@{profile_id=$ProfileId;expected_simple_name='Microsoft Corporation';expected_subject='CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US';expected_issuer='CN=Microsoft Windows Code Signing PCA 2024, O=Microsoft Corporation, C=US';expected_thumbprint='0A24A6CC7DDDD7F637BCF9578B6CE274A7AF132A';expected_certificate_sha256=''} }
    'AppxSip' { return [ordered]@{profile_id=$ProfileId;expected_simple_name='Microsoft Windows Kits Publisher';expected_subject='CN=Microsoft Windows Kits Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US';expected_issuer='CN=Microsoft Windows Code Signing PCA 2024, O=Microsoft Corporation, C=US';expected_thumbprint='2C3BD48A6836D6CEBAC6FFB4A972A0A69B5D6B49';expected_certificate_sha256='1317601a3b893a6dbd386f6d5e5800ae7252d3b1683cbcf88ee7c621300c2b7f'} }
    'MicrosoftWindowsSystem' { return [ordered]@{profile_id=$ProfileId;expected_simple_name='Microsoft Windows';expected_subject='CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US';expected_issuer='';expected_thumbprint='';expected_certificate_sha256=''} }
    'GoogleMsi' { return [ordered]@{profile_id=$ProfileId;expected_simple_name='Google LLC';expected_subject='';expected_issuer='';expected_thumbprint='';expected_certificate_sha256=''} }
  }
}

function Get-Sa01CertificateMetadata {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
  $eku=[Collections.Generic.List[string]]::new()
  foreach($ext in @($Certificate.Extensions|Where-Object{$_.Oid.Value -ceq '2.5.29.37'})){
    if($ext -isnot [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]){throw 'certificate EKU extension has an unexpected runtime type'}
    foreach($oid in $ext.EnhancedKeyUsages){$eku.Add([string]$oid.Value)|Out-Null}
  }
  $raw=$Certificate.RawData;$certHash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant()
  [ordered]@{subject=[string]$Certificate.Subject;issuer=[string]$Certificate.Issuer;simple_name=[string]$Certificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false);thumbprint=[string]$Certificate.Thumbprint;certificate_sha256=$certHash;not_before_utc=$Certificate.NotBefore.ToUniversalTime().ToString('o');not_after_utc=$Certificate.NotAfter.ToUniversalTime().ToString('o');eku_oids=@($eku.ToArray()|Sort-Object -Unique);code_signing_eku=($eku -contains '1.3.6.1.5.5.7.3.3');timestamping_eku=($eku -contains '1.3.6.1.5.5.7.3.8')}
}

function Get-Sa01SignatureSummary {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][string]$Path,[Parameter(Mandatory=$true)][System.Collections.IDictionary]$ExpectedProfile)
  $sig=Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop;$signer=$sig.SignerCertificate;$tsa=$sig.TimeStamperCertificate;$signerMeta=$null;$tsaMeta=$null;$profileResult=$null
  if($null -ne $signer){$signerMeta=Get-Sa01CertificateMetadata -Certificate $signer;$profileResult=Test-Sa01PublisherMetadata -Observed $signerMeta -Profile $ExpectedProfile}
  if($null -ne $tsa){$tsaMeta=Get-Sa01CertificateMetadata -Certificate $tsa}
  [pscustomobject]@{Status=[string]$sig.Status;StatusMessage=([string]$sig.StatusMessage -replace '[\r\n|]',' ');ProfileId=[string]$ExpectedProfile.profile_id;ProfileMatch=([bool]($profileResult -and $profileResult.Matches));ProfileIdentityMatch=([bool]($profileResult -and $profileResult.IdentityMatches));ProfileFailures=if($profileResult){@($profileResult.Failures)}else{@('signer certificate missing')};Publisher=if($signerMeta){[string]$signerMeta.simple_name}else{$null};ExpectedPublisher=[string]$ExpectedProfile.expected_simple_name;PublisherMatch=([bool]($profileResult -and $profileResult.IdentityMatches));SignerThumbprint=if($signerMeta){[string]$signerMeta.thumbprint}else{$null};SignerSubject=if($signerMeta){[string]$signerMeta.subject}else{$null};SignerIssuer=if($signerMeta){[string]$signerMeta.issuer}else{$null};SignerCertificateSha256=if($signerMeta){[string]$signerMeta.certificate_sha256}else{$null};SignerNotBeforeUtc=if($signerMeta){[string]$signerMeta.not_before_utc}else{$null};SignerNotAfterUtc=if($signerMeta){[string]$signerMeta.not_after_utc}else{$null};SignerEkuOids=if($signerMeta){@($signerMeta.eku_oids)}else{@()};CodeSigningEku=([bool]($signerMeta -and $signerMeta.code_signing_eku));SignerCertificate=$signer;SignerCertificateMetadata=$signerMeta;TimestampCertificate=$tsa;TimestampCertificateMetadata=$tsaMeta;TimestampEku=if($tsaMeta){@($tsaMeta.eku_oids)}else{@()};TimestampingEku=([bool]($tsaMeta -and $tsaMeta.timestamping_eku))}
}function Test-Sa01ExpectedFileIdentity {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][System.Collections.IDictionary]$Observed,[Parameter(Mandatory=$true)][System.Collections.IDictionary]$Expected)
  $Observed.bytes -eq $Expected.bytes -and [string]$Observed.sha256 -ceq [string]$Expected.sha256 -and [string]$Observed.architecture -ceq [string]$Expected.architecture -and [string]$Observed.product_version -ceq [string]$Expected.product_version
}

function Test-Sa01ApiSetHostLeaf([string]$Name) {
  return ($Name -cmatch '^(?i:[a-z0-9][a-z0-9._-]*\.(?:dll|drv))$' -and -not $Name.Contains('..'))
}
function ConvertTo-Sa01ApiSetContractName {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][string]$Name)
  $value=$Name.Trim()
  if($value.Contains('\') -or $value.Contains('/') -or $value.Contains(':') -or $value -match '[\x00-\x20]' -or $value -notmatch '^(?i:(?:api|ext)-[a-z0-9]+(?:-[a-z0-9]+)*(?:~[a-z0-9]+(?:-[a-z0-9]+)*)?(?:\.dll)?)$'){return $null}
  if($value.EndsWith('.dll',[StringComparison]::OrdinalIgnoreCase)){$value=$value.Substring(0,$value.Length-4)}
  $value.ToLowerInvariant()
}

function Test-Sa01ImportResolution {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][string[]]$Imports,[Parameter(Mandatory=$true)][string[]]$ResolvedModuleNames,[System.Collections.IDictionary]$ResolvedApiSetHosts=@{})
  $resolved=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);foreach($name in $ResolvedModuleNames){$null=$resolved.Add([IO.Path]::GetFileName([string]$name))}
  $unresolved=[Collections.Generic.List[object]]::new();$apiMappings=[Collections.Generic.List[object]]::new()
  foreach($name in $Imports){$leaf=[IO.Path]::GetFileName([string]$name);$contract=ConvertTo-Sa01ApiSetContractName $leaf;if($contract){$apiHostName=$null;foreach($key in @($ResolvedApiSetHosts.Keys)){if((ConvertTo-Sa01ApiSetContractName ([string]$key)) -ceq $contract){$apiHostName=[string]$ResolvedApiSetHosts[$key];break}};if($apiHostName -and $resolved.Contains([IO.Path]::GetFileName($apiHostName))){$apiMappings.Add([pscustomobject]@{contract=$contract;host=[IO.Path]::GetFileName($apiHostName);result='PASS'})|Out-Null}else{$unresolved.Add([pscustomobject]@{name=$leaf;kind='API_SET_HOST_NOT_AUTHENTICATED'})|Out-Null};continue};if(-not $resolved.Contains($leaf)){$unresolved.Add([pscustomobject]@{name=$leaf;kind='PHYSICAL_FILE_NOT_RESOLVED'})|Out-Null}}
  [pscustomobject]@{Complete=($unresolved.Count -eq 0);Unresolved=@($unresolved.ToArray());ApiSetMappings=@($apiMappings.ToArray())}
}

function Test-Sa01DependencyGraph {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][object[]]$Modules,[Parameter(Mandatory=$true)][object[]]$Edges,[int]$MaximumPhysicalModules=512,[int]$MaximumApiSetContracts=1024,[int]$MaximumEdges=50000)
  function Get-GraphField([object]$Value,[string]$Field){if($Value -is [System.Collections.IDictionary]){if($Value.Contains($Field)){return $Value[$Field]};return $null};$property=$Value.PSObject.Properties[$Field];if($property){return $property.Value};$null}
  $physical=@($Modules|Where-Object{[string]$_.resolution -in @('APP_LOCAL_PINNED_NUPKG','WINDOWS_SYSTEM32','WINDOWS_KNOWN_DLL')});$contracts=@($Modules|Where-Object{[string]$_.resolution -ceq 'WINDOWS_API_SET_CONTRACT'});$nodes=[Collections.Generic.List[object]]::new();$nameIndex=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase);$apiNameIndex=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase);$duplicateKeys=[Collections.Generic.List[string]]::new()
  foreach($module in $Modules){$resolution=[string](Get-GraphField $module 'resolution');$isApi=$resolution -ceq 'WINDOWS_API_SET_CONTRACT';$name=[string](Get-GraphField $module 'name');$path=[string](Get-GraphField $module 'path');$bytesValue=Get-GraphField $module 'bytes';$sha=[string](Get-GraphField $module 'sha256');$arch=[string](Get-GraphField $module 'architecture');$auth=[string](Get-GraphField $module 'authenticode_status');$profile=[bool](Get-GraphField $module 'profile_match');$eku=[bool](Get-GraphField $module 'code_signing_eku');$result=[string](Get-GraphField $module 'result');$hostName=[string](Get-GraphField $module 'host');$hostPath=[string](Get-GraphField $module 'host_path');$apiCanonical=if($isApi){ConvertTo-Sa01ApiSetContractName $name}else{$null};$key=if($isApi){if($apiCanonical){'APISET:'+$apiCanonical}else{'INVALID_APISET:'+$name.ToLowerInvariant()}}elseif($path){'FILE:'+$path.ToLowerInvariant()}else{'INVALID:'+$name.ToLowerInvariant()};$bound=$false;if($isApi){$bound=($null -ne $apiCanonical -and $result -in @('HOST_RESOLVED_FROM_RUNNING_WINDOWS_SCHEMA','HOST_RESOLVED_FROM_LOADER_BINDING') -and -not [string]::IsNullOrWhiteSpace($hostName))}else{$length=0L;if($null -ne $bytesValue){try{$length=[long]$bytesValue}catch{}};$bound=([IO.Path]::IsPathFullyQualified($path) -and $length -gt 0 -and $sha -match '^[a-f0-9]{64}$' -and $arch -ceq 'AMD64' -and $auth -ceq 'Valid' -and $profile -and $eku)};$normalizedModule=[ordered]@{name=$name;resolution=$resolution;path=$path;bytes=$bytesValue;sha256=$sha;architecture=$arch;authenticode_status=$auth;profile_match=$profile;code_signing_eku=$eku;result=$result;host=$hostName;host_path=$hostPath};$node=[pscustomobject]@{key=$key;name=$name;is_api=$isApi;bound=$bound;module=$normalizedModule};if(@($nodes|Where-Object key -ceq $key).Count -gt 0){$duplicateKeys.Add($key)|Out-Null;continue};$nodes.Add($node)|Out-Null;if(-not $nameIndex.ContainsKey($name)){$nameIndex[$name]=[Collections.Generic.List[object]]::new()};$nameIndex[$name].Add($node)|Out-Null;if($isApi -and $apiCanonical){if(-not $apiNameIndex.ContainsKey($apiCanonical)){$apiNameIndex[$apiCanonical]=[Collections.Generic.List[object]]::new()};$apiNameIndex[$apiCanonical].Add($node)|Out-Null}}
  foreach($node in @($nodes|Where-Object is_api)){$hostName=[string]$node.module.host;$hostPath=[string]$node.module.host_path;$hostCandidates=@();if($nameIndex.ContainsKey($hostName)){$hostCandidates=@($nameIndex[$hostName]|Where-Object{-not $_.is_api})};if($hostCandidates.Count -ne 1 -or -not $hostCandidates[0].bound){$node.bound=$false}elseif($hostPath){try{if(-not [string]::Equals([IO.Path]::GetFullPath($hostPath),[IO.Path]::GetFullPath([string]$hostCandidates[0].module.path),[StringComparison]::OrdinalIgnoreCase)){$node.bound=$false}}catch{$node.bound=$false}}}
  $unboundEdges=[Collections.Generic.List[object]]::new();$untrustedEdges=[Collections.Generic.List[object]]::new();$adjacency=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase);$boundEdgeRows=[Collections.Generic.List[object]]::new()
  foreach($edge in $Edges){
    $fromName=[string](Get-GraphField $edge 'from');$toName=[string](Get-GraphField $edge 'to');$kind=[string](Get-GraphField $edge 'kind')
    if($kind -notin @('ROOT','NORMAL_IMPORT','DELAY_IMPORT','API_SET_HOST','FORWARDED_EXPORT')){$unboundEdges.Add([pscustomobject]@{from=$fromName;to=$toName;kind=$kind;reason='unrecognized or missing dependency edge kind'})|Out-Null;continue}
    $toCandidates=@();if($nameIndex.ContainsKey($toName)){$toCandidates=@($nameIndex[$toName])}else{$alias=ConvertTo-Sa01ApiSetContractName $toName;if($alias -and $apiNameIndex.ContainsKey($alias)){$toCandidates=@($apiNameIndex[$alias])}};$fromCandidates=@();if($fromName -ceq 'ROOT'){$fromCandidates=@()}elseif($nameIndex.ContainsKey($fromName)){$fromCandidates=@($nameIndex[$fromName])}else{$alias=ConvertTo-Sa01ApiSetContractName $fromName;if($alias -and $apiNameIndex.ContainsKey($alias)){$fromCandidates=@($apiNameIndex[$alias])}}
    if($toCandidates.Count -ne 1 -or ($fromName -cne 'ROOT' -and $fromCandidates.Count -ne 1)){$reason=if($toCandidates.Count -eq 0){'target endpoint not found'}elseif($toCandidates.Count -gt 1){'target endpoint ambiguous'}elseif($fromCandidates.Count -eq 0){'source endpoint not found'}else{'source endpoint ambiguous'};$unboundEdges.Add([pscustomobject]@{from=$fromName;to=$toName;kind=$kind;reason=$reason;source_symbols=@(Get-GraphField $edge 'source_symbols');target_symbol=Get-GraphField $edge 'target_symbol';disposition='BLOCKED_UNBOUND_ENDPOINT'})|Out-Null;continue}
    $toKey=[string]$toCandidates[0].key
    if($fromName -ceq 'ROOT'){if(-not $toCandidates[0].bound){$untrustedEdges.Add([pscustomobject]@{from=$fromName;to=$toName;kind=$kind;reason='root target identity is incomplete';source_bound=$true;target_bound=$false;disposition='BLOCKED_NODE_EVIDENCE'})|Out-Null}else{$boundEdgeRows.Add([pscustomobject]@{from_key='ROOT';to_key=$toKey;from=$fromName;to=$toName;kind=$kind;bound=$true})|Out-Null};continue}
    $fromKey=[string]$fromCandidates[0].key;if(-not $adjacency.ContainsKey($fromKey)){$adjacency[$fromKey]=[Collections.Generic.List[string]]::new()};$adjacency[$fromKey].Add($toKey)|Out-Null;$edgeBound=([bool]$fromCandidates[0].bound -and [bool]$toCandidates[0].bound);$boundEdgeRows.Add([pscustomobject]@{from_key=$fromKey;to_key=$toKey;from=$fromName;to=$toName;kind=$kind;bound=$edgeBound})|Out-Null
    if(-not $edgeBound){$untrustedEdges.Add([pscustomobject]@{from=$fromName;to=$toName;kind=$kind;reason='endpoints uniquely identified but node evidence is incomplete';source_bound=[bool]$fromCandidates[0].bound;target_bound=[bool]$toCandidates[0].bound;source_symbols=@(Get-GraphField $edge 'source_symbols');target_symbol=Get-GraphField $edge 'target_symbol';disposition='BLOCKED_NODE_EVIDENCE'})|Out-Null}
  }
  foreach($node in $nodes){if(-not $adjacency.ContainsKey([string]$node.key)){$adjacency[[string]$node.key]=[Collections.Generic.List[string]]::new()}}
  $indices=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase);$low=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase);$onStack=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);$stack=[Collections.Generic.Stack[string]]::new();$cycles=[Collections.Generic.List[object]]::new();$strong=$null;$strong={param([string]$nodeKey);$indices[$nodeKey]=$indices.Count;$low[$nodeKey]=$indices[$nodeKey];$stack.Push($nodeKey);$null=$onStack.Add($nodeKey);foreach($child in @($adjacency[$nodeKey]|Sort-Object -Unique)){if(-not $indices.ContainsKey([string]$child)){& $strong ([string]$child);$low[$nodeKey]=[Math]::Min([int]$low[$nodeKey],[int]$low[[string]$child])}elseif($onStack.Contains([string]$child)){$low[$nodeKey]=[Math]::Min([int]$low[$nodeKey],[int]$indices[[string]$child])}};if([int]$low[$nodeKey] -eq [int]$indices[$nodeKey]){$component=[Collections.Generic.List[string]]::new();do{$member=$stack.Pop();$null=$onStack.Remove($member);$component.Add($member)|Out-Null}while($member -cne $nodeKey);$selfLoop=$false;if($component.Count -eq 1 -and @($adjacency[$nodeKey]|Where-Object{$_ -ceq $nodeKey}).Count -gt 0){$selfLoop=$true};if($component.Count -gt 1 -or $selfLoop){$memberSet=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);foreach($memberKey in $component){$null=$memberSet.Add($memberKey)};$internal=@($boundEdgeRows|Where-Object{$memberSet.Contains([string]$_.from_key) -and $memberSet.Contains([string]$_.to_key)});$componentNodes=@($nodes|Where-Object{$memberSet.Contains([string]$_.key)});$allBound=(@($componentNodes|Where-Object{-not $_.bound}).Count -eq 0 -and $internal.Count -ge $component.Count -and @($internal|Where-Object{-not $_.bound}).Count -eq 0);$cycles.Add([pscustomobject]@{nodes=@($componentNodes|ForEach-Object{[ordered]@{name=[string]$_.name;key=[string]$_.key;sha256=if($_.is_api){$null}else{[string]$_.module.sha256};host=if($_.is_api){[string]$_.module.host}else{$null}}});internal_edge_count=$internal.Count;result=if($allBound){'RESOLVED_CYCLE'}else{'UNKNOWN_CYCLE'};kind='STRONGLY_CONNECTED_DEPENDENCY_COMPONENT'})|Out-Null}}};foreach($node in $nodes){if(-not $indices.ContainsKey([string]$node.key)){& $strong ([string]$node.key)}}
  $resolvedCycles=@($cycles|Where-Object result -ceq 'RESOLVED_CYCLE').Count;$unknownCycles=@($cycles|Where-Object result -ceq 'UNKNOWN_CYCLE').Count;$limits=[ordered]@{physical=$physical.Count -le $MaximumPhysicalModules;api_set_contracts=$contracts.Count -le $MaximumApiSetContracts;edges=$Edges.Count -le $MaximumEdges;physical_count=$physical.Count;api_set_count=$contracts.Count;edge_count=$Edges.Count;maximum_physical=$MaximumPhysicalModules;maximum_api_set=$MaximumApiSetContracts;maximum_edges=$MaximumEdges};[pscustomobject]@{Complete=($duplicateKeys.Count -eq 0 -and $unboundEdges.Count -eq 0 -and $untrustedEdges.Count -eq 0 -and $unknownCycles -eq 0 -and [bool]$limits.physical -and [bool]$limits.api_set_contracts -and [bool]$limits.edges);Limits=$limits;DuplicateKeys=@($duplicateKeys.ToArray());UnboundEdges=@($unboundEdges.ToArray());UntrustedEdges=@($untrustedEdges.ToArray());CycleCount=$cycles.Count;ResolvedCycleCount=$resolvedCycles;UnknownCycleCount=$unknownCycles;Cycles=@($cycles.ToArray())}
}
function Get-Sa01SignToolOsTarget {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][string]$WindowsBuild)
  if($WindowsBuild -notmatch '^20348(?:\.(?<Ubr>[0-9]{1,6}))?$'){throw 'Windows Server 2022 build/UBR is missing or malformed'}
  [pscustomobject]@{Argument='2:10.0.20348';Build='20348';Ubr=if($Matches.ContainsKey('Ubr') -and $Matches.Ubr){[string]$Matches.Ubr}else{$null}}
}

function Get-Sa01ExpectedImagePaths {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][string]$ToolPath,[Parameter(Mandatory=$true)][object[]]$Modules)
  if(-not [IO.Path]::IsPathFullyQualified($ToolPath)){throw 'SignTool process image path must be absolute'}
  $paths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);$null=$paths.Add([IO.Path]::GetFullPath($ToolPath))
  foreach($module in $Modules){if($null -eq $module){continue};if($module.PSObject.Properties['resolution'] -and [string]$module.resolution -ceq 'WINDOWS_API_SET_CONTRACT'){continue};if($module -is [Collections.IDictionary] -and $module.Contains('resolution') -and [string]$module['resolution'] -ceq 'WINDOWS_API_SET_CONTRACT'){continue};if($module -is [Collections.IDictionary]){$path=[string]$module['path']}else{$path=[string]$module.path};if(-not [string]::IsNullOrWhiteSpace($path)){if(-not [IO.Path]::IsPathFullyQualified($path)){throw 'resolved module path is not absolute'};$null=$paths.Add([IO.Path]::GetFullPath($path))}}
  @($paths|Sort-Object)
}

function Get-Sa01ExpectedImageFileHashes {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][string]$ToolPath,[Parameter(Mandatory=$true)][string]$ToolSha256,[Parameter(Mandatory=$true)][object[]]$Modules)
  if(-not [IO.Path]::IsPathFullyQualified($ToolPath) -or $ToolSha256 -notmatch '^[a-f0-9]{64}$'){throw 'SignTool process identity pin is incomplete'}
  $map=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase);$map[[IO.Path]::GetFullPath($ToolPath)]=$ToolSha256.ToLowerInvariant()
  foreach($module in $Modules){$resolution=[string]$module.resolution;if($resolution -ceq 'WINDOWS_API_SET_CONTRACT'){continue};$path=[string]$module.path;$hash=[string]$module.sha256;if([string]::IsNullOrWhiteSpace($path) -or -not [IO.Path]::IsPathFullyQualified($path) -or $hash -notmatch '^[a-f0-9]{64}$'){throw ('static physical module identity is incomplete: '+[string]$module.name)};$full=[IO.Path]::GetFullPath($path);if($map.ContainsKey($full) -and [string]$map[$full] -cne $hash){throw ('conflicting expected SHA-256 for physical module path '+$full)};$map[$full]=$hash.ToLowerInvariant()}
  return $map
}
function Get-Sa01SafeExceptionText {
  param([Parameter(Mandatory=$true)][Exception]$Exception)
  $message=[string]$Exception.Message -replace '[\r\n|]',' ';$message=[regex]::Replace($message,'https?://[^\s"'']+','<redacted-url>');$message=[regex]::Replace($message,'(?i)(token|authorization|password|secret)\s*[:=]\s*[^\s;]+','$1=<redacted>');if($message.Length -gt 500){$message=$message.Substring(0,500)};$message
}

function ConvertTo-Sa01ArtifactDigest([string]$Value) {
  if($Value -cnotmatch '^(?:sha256:)?(?<hex>[0-9a-fA-F]{64})$'){throw 'invalid artifact SHA-256 format'}
  $Matches.hex.ToLowerInvariant()
}
function Confirm-Sa01ArtifactDigest([string]$ActionDigest,[string]$MetadataDigest) {
  $a=ConvertTo-Sa01ArtifactDigest $ActionDigest
  $b=ConvertTo-Sa01ArtifactDigest $MetadataDigest
  if($a -cne $b){throw 'artifact SHA-256 mismatch'}
  $a
}
