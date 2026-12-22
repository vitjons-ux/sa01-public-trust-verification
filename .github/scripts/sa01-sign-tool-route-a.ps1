Set-StrictMode -Version Latest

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
  $required=@('artifact_recovery','package_identity','sign_tool_identity','app_local_identity','pe_architecture','manifest_binding','system_dependency_closure','authenticode_v0','windows_os_identity','windows_advisory_coverage','sign_tool_advisory_coverage');$missing=[Collections.Generic.List[string]]::new();foreach($name in $required){if(-not $Gates.Contains($name) -or -not(Test-Sa01AdmissionGate -Gate $Gates[$name])){$missing.Add($name)|Out-Null}};[pscustomobject]@{Ready=($missing.Count -eq 0);Blockers=@($missing.ToArray())}
}

function Test-Sa01PhaseBReadiness {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][System.Collections.IDictionary]$Evidence)
  $required=@('phase_a_ready','trace_started','trace_stopped','telemetry_complete','process_identity','module_closure','unexpected_module_count','diagnostic_exit_code');$blockers=[Collections.Generic.List[string]]::new();foreach($name in $required){if(-not $Evidence.Contains($name)){$blockers.Add($name+' missing')|Out-Null}};if($Evidence.Contains('phase_a_ready') -and -not [bool]$Evidence.phase_a_ready){$blockers.Add('Phase A not ready')|Out-Null};foreach($name in @('trace_started','trace_stopped','telemetry_complete','process_identity','module_closure')){if($Evidence.Contains($name) -and -not [bool]$Evidence[$name]){$blockers.Add($name+' failed')|Out-Null}};if($Evidence.Contains('unexpected_module_count') -and [int]$Evidence.unexpected_module_count -ne 0){$blockers.Add('unexpected modules observed')|Out-Null};if($Evidence.Contains('diagnostic_exit_code') -and [int]$Evidence.diagnostic_exit_code -ne 0){$blockers.Add('diagnostic SignTool exit code is not zero')|Out-Null};[pscustomobject]@{Ready=($blockers.Count -eq 0);Blockers=@($blockers.ToArray())}
}

function Test-Sa01RouteAReadiness {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][System.Collections.IDictionary]$Evidence)
  $required=@('phase_b_ready','msi_bytes_match','msi_sha256_match','publisher_match','authenticode_integrity','signer_authority','chain','code_signing_eku','rfc3161_timestamp','timestamp_imprint_binding','tsa_chain','revocation','all_signatures_checked','warning_count','exit_code');$blockers=[Collections.Generic.List[string]]::new();foreach($name in $required){if(-not $Evidence.Contains($name)){$blockers.Add($name+' missing')|Out-Null}};if($Evidence.Contains('phase_b_ready') -and -not [bool]$Evidence.phase_b_ready){$blockers.Add('Phase B not ready')|Out-Null};foreach($name in @('msi_bytes_match','msi_sha256_match','publisher_match','authenticode_integrity','signer_authority','chain','code_signing_eku','rfc3161_timestamp','timestamp_imprint_binding','tsa_chain','revocation','all_signatures_checked')){if($Evidence.Contains($name) -and -not [bool]$Evidence[$name]){$blockers.Add($name+' failed or unknown')|Out-Null}};if($Evidence.Contains('warning_count') -and [int]$Evidence.warning_count -ne 0){$blockers.Add('SignTool reported warnings')|Out-Null};if($Evidence.Contains('exit_code') -and [int]$Evidence.exit_code -ne 0){$blockers.Add('SignTool exit code is not zero')|Out-Null};[pscustomobject]@{Ready=($blockers.Count -eq 0);Blockers=@($blockers.ToArray())}
}

function Get-Sa01SignatureSummary {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][string]$Path,[Parameter(Mandatory=$true)][string]$ExpectedPublisher)
  $sig=Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop;$cert=$sig.SignerCertificate;$thumb=if($cert){$cert.Thumbprint}else{$null};$publisher=if($cert){$cert.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false)}else{$null};$eku=@();if($cert){$ext=@($cert.Extensions|Where-Object{$_.Oid.Value -eq '2.5.29.37'});foreach($item in $ext){if($item -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]){$eku+=@($item.EnhancedKeyUsages|ForEach-Object{$_.Value})}}};[pscustomobject]@{Status=[string]$sig.Status;StatusMessage=([string]$sig.StatusMessage -replace '[\r\n|]',' ');Publisher=$publisher;ExpectedPublisher=$ExpectedPublisher;PublisherMatch=($publisher -ceq $ExpectedPublisher);SignerThumbprint=$thumb;SignerSubject=if($cert){$cert.Subject}else{$null};SignerIssuer=if($cert){$cert.Issuer}else{$null};SignerNotBeforeUtc=if($cert){$cert.NotBefore.ToUniversalTime().ToString('o')}else{$null};SignerNotAfterUtc=if($cert){$cert.NotAfter.ToUniversalTime().ToString('o')}else{$null};SignerEkuOids=@($eku|Sort-Object -Unique);CodeSigningEku=($eku -contains '1.3.6.1.5.5.7.3.3');TimestampCertificate=if($sig.TimeStamperCertificate){[pscustomobject]@{Subject=$sig.TimeStamperCertificate.Subject;Issuer=$sig.TimeStamperCertificate.Issuer;Thumbprint=$sig.TimeStamperCertificate.Thumbprint;NotBeforeUtc=$sig.TimeStamperCertificate.NotBefore.ToUniversalTime().ToString('o');NotAfterUtc=$sig.TimeStamperCertificate.NotAfter.ToUniversalTime().ToString('o')}}else{$null};TimestampEku=if($sig.TimeStamperCertificate){@($sig.TimeStamperCertificate.Extensions|Where-Object{$_.Oid.Value -eq '1.3.6.1.5.5.7.3.8'}|ForEach-Object{$_.Oid.Value})}else{@()}}
}

function Test-Sa01ExpectedFileIdentity {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][System.Collections.IDictionary]$Observed,[Parameter(Mandatory=$true)][System.Collections.IDictionary]$Expected)
  $Observed.bytes -eq $Expected.bytes -and [string]$Observed.sha256 -ceq [string]$Expected.sha256 -and [string]$Observed.architecture -ceq [string]$Expected.architecture -and [string]$Observed.product_version -ceq [string]$Expected.product_version
}

function Test-Sa01ImportResolution {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][string[]]$Imports,[Parameter(Mandatory=$true)][string[]]$ResolvedModuleNames)
  $resolved=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);foreach($name in $ResolvedModuleNames){$null=$resolved.Add([IO.Path]::GetFileName([string]$name))};$unresolved=[Collections.Generic.List[string]]::new();foreach($name in $Imports){$leaf=[IO.Path]::GetFileName([string]$name);if($leaf -match '^(?i:(?:api-ms-win|ext-ms-win)-[a-z0-9._-]+\.dll)$'){continue};if(-not $resolved.Contains($leaf)){$unresolved.Add($leaf)|Out-Null}};[pscustomobject]@{Complete=($unresolved.Count -eq 0);Unresolved=@($unresolved.ToArray())}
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

function Get-Sa01SafeExceptionText {
  param([Parameter(Mandatory=$true)][Exception]$Exception)
  $message=[string]$Exception.Message -replace '[\r\n|]',' ';$message=[regex]::Replace($message,'https?://[^\s"'']+','<redacted-url>');$message=[regex]::Replace($message,'(?i)(token|authorization|password|secret)\s*[:=]\s*[^\s;]+','$1=<redacted>');if($message.Length -gt 500){$message=$message.Substring(0,500)};$message
}
