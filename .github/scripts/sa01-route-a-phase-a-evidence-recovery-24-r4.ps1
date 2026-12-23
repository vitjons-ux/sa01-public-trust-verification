param(
 [Parameter(Mandatory=$true)][ValidateSet('SelfTest','Recover')][string]$Mode,
 [Parameter(Mandatory=$true)][string]$HelperPath,
 [Parameter(Mandatory=$true)][string]$TempRoot,
 [string]$ArchiveDirectory='',[string]$ExportRoot='',
 [string]$PreflightOutcome='success',[string]$DownloadOutcome='success',
 [long]$ExpectedArchiveBytes=593930465L,
 [string]$ExpectedArchiveSha256='d933b090e5198a99b61077a9b3338ebed7efa49e1461251375f370c18b036163',
 [string]$ExpectedRootManifestSha256='0cae54bcb443578854587c59f2a5ad0245736c7b0b6228d3f12fed8ff2824c91',
 [string]$ExpectedReportSha256='b0886fc8a8c5a43d91a0d83c39b1e51be80d8bd137623925bcea4429a0b7d095'
)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(-not(Test-Path -LiteralPath $HelperPath -PathType Leaf)){throw 'verified archive helper missing'}
. $HelperPath
function R3-Get([object]$o,[string]$k){
 if($null -eq $o){throw ('missing object for '+$k)}
 if($o -is [System.Collections.IDictionary]){if($o.Contains($k)){return ,$o[$k]};throw ('required property missing: '+$k)}
 $p=$o.PSObject.Properties[$k];if(-not$p){throw ('required property missing: '+$k)};return ,$p.Value
}
function R4-AssertUniqueJson([System.Text.Json.JsonElement]$element,[string]$path){
 if($element.ValueKind -eq [System.Text.Json.JsonValueKind]::Object){
  $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach($property in $element.EnumerateObject()){
   if(-not$seen.Add($property.Name)){throw ('DUPLICATE_JSON_PROPERTY path='+$path+' property='+$property.Name)}
   R4-AssertUniqueJson $property.Value ($path+'.'+$property.Name)
  }
 }elseif($element.ValueKind -eq [System.Text.Json.JsonValueKind]::Array){
  $index=0;foreach($item in $element.EnumerateArray()){R4-AssertUniqueJson $item ($path+'['+$index+']');$index++}
 }
}
function R4-JsonType([object]$value){
 if($null -eq $value){return 'null'}
 if($value -is [string]){return 'string'}
 if($value -is [bool]){return 'boolean'}
 if($value -is [System.Collections.IDictionary]){return 'object'}
 if($value -is [Array]){return 'array'}
 if($value -is [ValueType]){return 'number'}
 return $value.GetType().FullName
}
function R4-StatusValue([object]$value){
 if($null -eq $value){return 'null'}
 if($value -is [string]){$text=$value}else{$text=ConvertTo-Json -InputObject $value -Compress -Depth 12}
 $text=$text.Replace([string][char]13,' ').Replace([string][char]10,' ')
 if($text.Length -gt 256){$text=$text.Substring(0,256)+'...'}
 return $text
}
function R3-Json([string]$p){
 if(-not(Test-Path -LiteralPath $p -PathType Leaf)){throw ('required evidence file missing: '+$p)}
 $i=Get-Item -LiteralPath $p -Force;if(($i.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){throw ('reparse point rejected: '+$p)}
 $text=[IO.File]::ReadAllText($p,[Text.UTF8Encoding]::new($false,$true))
 $document=[System.Text.Json.JsonDocument]::Parse([string]$text)
 try{R4-AssertUniqueJson $document.RootElement '$'}finally{$document.Dispose()}
 $v=$text|ConvertFrom-Json -AsHashtable -Depth 60 -ErrorAction Stop
 if($v -isnot [System.Collections.IDictionary]){throw ('JSON root is not an object: '+$p)};return $v
}

function R3-Str([object]$o,[string]$k,[string[]]$allowed=@()){
 $v=R3-Get $o $k;if($v -isnot [string]){throw ('field type is not string: '+$k)}
 if($allowed.Count -and $v -cnotin $allowed){throw ('unrecognized '+$k+' value: '+$v)};return $v
}
function R3-Bool([object]$o,[string]$k){$v=R3-Get $o $k;if($v -isnot [bool]){throw ('field type is not Boolean: '+$k)};return [bool]$v}
function R3-Int([object]$o,[string]$k){
 $v=R3-Get $o $k;if($v -is [bool] -or $v -isnot [ValueType] -or $v -is [double] -or $v -is [decimal]){throw ('field type is not a nonnegative integer: '+$k)}
 try{$n=[long]$v}catch{throw ('field type is not a nonnegative integer: '+$k)};if($n -lt 0){throw ('negative integer: '+$k)};return $n
}
function R3-Count([object]$o,[string]$k){$v=R3-Get $o $k;if($v -is [string] -and $v -ceq 'NOT_PRODUCED'){return 'NOT_PRODUCED'};return (R3-Int $o $k)}
function R3-Strings([object]$o,[string]$k){$v=R3-Get $o $k;if($v -isnot [Array]){throw ('field type is not array: '+$k)};foreach($x in $v){if($x -isnot [string]){throw ('array item type is not string: '+$k)}};return ,@($v)}
function R4-IsAdmitted([object]$gate){
 if($gate -isnot [System.Collections.IDictionary]){return $false}
 $status=[string]$gate.status
 if($status -cnotin @('PASS','PASS_WITH_LIMITATIONS')){return $false}
 if($gate.evidence_sha256 -isnot [string] -or $gate.evidence_sha256 -notmatch '^[a-f0-9]{64}$'){return $false}
 if($gate.unknown_count -is [bool] -or $gate.unknown_count -isnot [ValueType] -or [long]$gate.unknown_count -gt 0){return $false}
 if($gate.affected_count -is [bool] -or $gate.affected_count -isnot [ValueType] -or [long]$gate.affected_count -gt 0){return $false}
 if($gate.complete -isnot [bool] -or -not$gate.complete){return $false}
 return $true
}
function R4-GetGateStatus([object]$gate,[string]$gateName){
 if($gate -isnot [System.Collections.IDictionary]){throw ('READINESS_GATE_INVALID gate='+$gateName+' field=$ json_type='+(R4-JsonType $gate)+' raw_value='+(R4-StatusValue $gate))}
 if(-not$gate.Contains('status')){throw ('READINESS_GATE_INVALID gate='+$gateName+' field=status json_type=missing raw_value=NOT_PRODUCED')}
 $value=$gate['status'];$jsonType=R4-JsonType $value;$display=R4-StatusValue $value
 if($value -isnot [string]){throw ('READINESS_GATE_INVALID gate='+$gateName+' field=status json_type='+$jsonType+' raw_value='+$display)}
 $allowed=@('PASS','PASS_WITH_LIMITATIONS','BLOCKED','UNKNOWN','NOT_VERIFIED','NOT_PRODUCED','NOT_ESTABLISHED','AFFECTED','FAIL','ERROR','NOT_APPLICABLE_WITH_EVIDENCE')
 if($value -cnotin $allowed){throw ('READINESS_GATE_STATUS_UNRECOGNIZED gate='+$gateName+' field=status json_type='+$jsonType+' raw_value='+$display)}
 return [string]$value
}
function R3-Summary([string]$root,[string]$expectedReport){
 $root=[IO.Path]::GetFullPath($root).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar
 $paths=@('evidence/phase-a-corrective-24-result.json','evidence/phase-a-static-admission.json','evidence/phase-a-readiness-gates.json','evidence/static-module-closure.json','SUMMARY.md','JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt')
 $files=[ordered]@{}
 foreach($rel in $paths){$p=[IO.Path]::GetFullPath((Join-Path $root $rel.Replace('/',[IO.Path]::DirectorySeparatorChar)));if(-not$p.StartsWith($root,[StringComparison]::OrdinalIgnoreCase)){throw ('path escaped root: '+$rel)};if(-not(Test-Path -LiteralPath $p -PathType Leaf)){throw ('required evidence file missing: '+$rel)};$it=Get-Item -LiteralPath $p -Force;if(($it.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){throw ('reparse point rejected: '+$rel)};$files[$rel]=[ordered]@{bytes=[long]$it.Length;sha256=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()}}
 $phase=R3-Json (Join-Path $root $paths[0]);if((R3-Str $phase 'schema')-cne 'sa01-route-a-phase-a-corrective-24-v1'){throw 'phase JSON schema mismatch'}
 $pr=R3-Str $phase 'phase_a_result' @('BLOCKED','PASS_WITH_LIMITATIONS');$ready=R3-Bool $phase 'phase_a_ready';if(($pr -ceq 'PASS_WITH_LIMITATIONS')-ne $ready){throw 'phase result/readiness mismatch'}
 if((R3-Str $phase 'phase_b')-cne 'NOT_RUN' -or (R3-Str $phase 'phase_c')-cne 'NOT_RUN'){throw 'Phase B/C execution marker invalid'}
 $pb=R3-Strings $phase 'blockers';$pc=[ordered]@{}
 foreach($k in @('api_set_contracts_total','api_set_contracts_resolved','api_set_contracts_unknown','required_imports_unresolved','delay_imports_unresolved','dependency_cycles_resolved','dependency_cycles_unknown')){$pc[$k]=R3-Count $phase $k}
 $ps=[ordered]@{};foreach($k in @('dependency_closure_result','windows_advisory_result','sdk_advisory_result','runtime_advisory_result','msrc_snapshot_freshness','msrc_revision_binding')){$ps[$k]=R3-Str $phase $k}
 $ad=R3-Json (Join-Path $root $paths[1]);$as=R3-Str $ad 'status' @('BLOCKED','PASS_WITH_LIMITATIONS');$ar=R3-Bool $ad 'ready';if($as -cne $pr -or $ar -ne $ready){throw 'phase result/static admission mismatch'}
 $ab=R3-Strings $ad 'blockers';$rb=R3-Strings $ad 'phase_a_readiness_blockers';if(($pb -join [char]10)-cne($ab -join [char]10)){throw 'phase/admission blocker arrays mismatch'}
 $gj=R3-Json (Join-Path $root $paths[2])
 $expectedGateNames=@('artifact_recovery','package_identity','sign_tool_identity','app_local_identity','pe_architecture','manifest_binding','system_dependency_closure','authenticode_v0','windows_os_identity','windows_advisory_coverage','sign_tool_advisory_coverage','runtime_advisory_coverage')
 $actualGateNames=@($gj.Keys)
 if($actualGateNames.Count -ne 12){throw ('READINESS_GATE_SET_INVALID expected_count=12 actual_count='+$actualGateNames.Count+' names='+(($actualGateNames|ForEach-Object{[string]$_}) -join ','))}
 foreach($expectedName in $expectedGateNames){if(-not$gj.Contains($expectedName)){throw ('READINESS_GATE_MISSING gate='+$expectedName+' field=$ json_type=missing raw_value=NOT_PRODUCED')}}
 foreach($actualName in $actualGateNames){if($actualName -cnotin $expectedGateNames){throw ('READINESS_GATE_UNEXPECTED gate='+[string]$actualName+' field=$ json_type=object raw_value=present')}}
 $gates=[Collections.Generic.List[object]]::new();$computedBlockers=[Collections.Generic.List[string]]::new()
 foreach($key in $expectedGateNames){
  $g=$gj[$key];$status=R4-GetGateStatus $g $key
  foreach($field in @('complete','unknown_count','affected_count','evidence_sha256')){if(-not$g.Contains($field)){throw ('READINESS_GATE_INVALID gate='+$key+' field='+$field+' json_type=missing raw_value=NOT_PRODUCED')}}
  $complete=$g.complete;if($complete -isnot [bool]){throw ('READINESS_GATE_INVALID gate='+$key+' field=complete json_type='+(R4-JsonType $complete)+' raw_value='+(R4-StatusValue $complete))}
  $u=$g.unknown_count;if($u -is [bool] -or $u -isnot [ValueType] -or $u -is [double] -or $u -is [decimal] -or [long]$u -lt 0){throw ('READINESS_GATE_INVALID gate='+$key+' field=unknown_count json_type='+(R4-JsonType $u)+' raw_value='+(R4-StatusValue $u))}
  $a=$g.affected_count;if($a -is [bool] -or $a -isnot [ValueType] -or $a -is [double] -or $a -is [decimal] -or [long]$a -lt 0){throw ('READINESS_GATE_INVALID gate='+$key+' field=affected_count json_type='+(R4-JsonType $a)+' raw_value='+(R4-StatusValue $a))}
  $d=$g.evidence_sha256;if($d -isnot [string] -or ($d -cne 'NOT_PRODUCED' -and $d -cne 'NOT_VERIFIED' -and $d -notmatch '^[a-f0-9]{64}$')){throw ('READINESS_GATE_INVALID gate='+$key+' field=evidence_sha256 json_type='+(R4-JsonType $d)+' raw_value='+(R4-StatusValue $d))}
  if($complete -and $status -cne 'PASS'){throw ('READINESS_GATE_INVALID gate='+$key+' field=complete/status json_type=object raw_value=complete=true,status='+$status)}
  $gate=[pscustomobject]@{name=$key;status=$status;complete=$complete;unknown_count=[long]$u;affected_count=[long]$a;evidence_sha256=$d}
  $gates.Add($gate)|Out-Null
  if(-not(R4-IsAdmitted $g)){$computedBlockers.Add($key)|Out-Null}
 }
 if(($rb -join [char]10)-cne($computedBlockers.ToArray() -join [char]10)){throw ('READINESS_BLOCKER_ARRAY_MISMATCH expected='+(($computedBlockers.ToArray()) -join ',')+' actual='+($rb -join ','))}
 if($ready -ne ($computedBlockers.Count -eq 0)){throw 'phase readiness does not match all 12 producer admission controls'}
 $cl=R3-Json (Join-Path $root $paths[3]);if((R3-Str $cl 'schema')-cne 'sa01-static-dependency-closure-v3'){throw 'static closure schema mismatch'};$cc=[ordered]@{}
 foreach($k in @('api_set_contract_count','api_set_contract_resolved','api_set_contract_unknown','required_import_unresolved_count','delay_import_unresolved_count','edge_count','resolved_dependency_cycle_count','unknown_dependency_cycle_count','unbound_edge_count')){$cc[$k]=R3-Int $cl $k}
 $pairs=@(@('api_set_contracts_total','api_set_contract_count'),@('api_set_contracts_resolved','api_set_contract_resolved'),@('api_set_contracts_unknown','api_set_contract_unknown'),@('required_imports_unresolved','required_import_unresolved_count'),@('delay_imports_unresolved','delay_import_unresolved_count'),@('dependency_cycles_resolved','resolved_dependency_cycle_count'),@('dependency_cycles_unknown','unknown_dependency_cycle_count'))
 foreach($p in $pairs){if($pc[$p[0]] -ceq 'NOT_PRODUCED' -or [long]$pc[$p[0]] -ne [long]$cc[$p[1]]){throw ('phase/closure counter mismatch: '+$p[0])}}
 $reportPath=Join-Path $root $paths[5];$rh=[string]$files[$paths[5]].sha256;if($expectedReport -notmatch '^[a-f0-9]{64}$' -or $rh -cne $expectedReport){throw 'hosted TXT report SHA-256 mismatch'}
 return [pscustomobject]@{phase_result=$pr;phase_ready=$ready;phase_counters=$pc;phase_strings=$ps;phase_blockers=@($pb);readiness_blockers=@($rb);gates=@($gates.ToArray());closure=$cc;files=$files;report_sha256=$rh;run_id=(R3-Str $phase 'run_id');commit_sha=(R3-Str $phase 'commit_sha')}
}

function R4-ExportPrimary([string]$sourceRoot,[string]$exportRoot,[string]$expectedRootManifest,[string]$expectedReport){
 $root=[IO.Path]::GetFullPath($sourceRoot).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar
 $export=[IO.Path]::GetFullPath($exportRoot).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar
 $target=[IO.Path]::GetFullPath((Join-Path $export 'primary'))
 if(-not$target.StartsWith($export,[StringComparison]::OrdinalIgnoreCase)){throw 'primary evidence export escaped export root'}
 if(Test-Path -LiteralPath $target){throw 'primary evidence export path already exists'}
 New-Item -ItemType Directory -Path $target -Force|Out-Null
 $sourceManifest=Join-Path $root 'SHA256SUMS'
 if(-not(Test-Path -LiteralPath $sourceManifest -PathType Leaf)){throw 'verified source root SHA256SUMS is absent'}
 $mi=Get-Item -LiteralPath $sourceManifest -Force;if(($mi.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){throw 'source root manifest reparse point rejected'}
 $manifestHash=(Get-FileHash -LiteralPath $sourceManifest -Algorithm SHA256).Hash.ToLowerInvariant()
 if($manifestHash -cne $expectedRootManifest){throw 'source root manifest SHA-256 differs from owner pin'}
 $manifestMap=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
 $manifestLines=[IO.File]::ReadAllLines($sourceManifest,[Text.UTF8Encoding]::new($false,$true))
 foreach($line in $manifestLines){
  if([string]::IsNullOrWhiteSpace($line)){continue}
  if($line -notmatch '^(?<sha>[A-Fa-f0-9]{64})  (?<path>.+)$'){throw 'source root manifest format invalid'}
  $relative=ConvertTo-SafeZipPath $Matches.path
  if(-not$manifestMap.TryAdd($relative,$Matches.sha.ToLowerInvariant())){throw ('source root manifest duplicate path: '+$relative)}
 }
 $required=[ordered]@{
  'evidence/phase-a-corrective-24-result.json'='evidence/phase-a-corrective-24-result.json'
  'evidence/phase-a-static-admission.json'='evidence/phase-a-static-admission.json'
  'evidence/phase-a-readiness-gates.json'='evidence/phase-a-readiness-gates.json'
  'evidence/static-module-closure.json'='evidence/static-module-closure.json'
  'SUMMARY.md'='SUMMARY.md'
  'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt'='JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt'
 }
 $records=[ordered]@{}
 foreach($relative in $required.Keys){
  $src=[IO.Path]::GetFullPath((Join-Path $root $relative.Replace('/',[IO.Path]::DirectorySeparatorChar)))
  if(-not$src.StartsWith($root,[StringComparison]::OrdinalIgnoreCase)){throw ('primary evidence path escaped source root: '+$relative)}
  if(-not(Test-Path -LiteralPath $src -PathType Leaf)){throw ('primary evidence file missing: '+$relative)}
  $item=Get-Item -LiteralPath $src -Force;if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){throw ('primary evidence reparse point rejected: '+$relative)}
  if(-not$manifestMap.ContainsKey($relative)){throw ('primary evidence is not covered by source root manifest: '+$relative)}
  $actual=(Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash.ToLowerInvariant()
  if($actual -cne $manifestMap[$relative]){throw ('primary evidence source hash differs from root manifest: '+$relative)}
  $destRel=[string]$required[$relative];$dst=[IO.Path]::GetFullPath((Join-Path $target $destRel.Replace('/',[IO.Path]::DirectorySeparatorChar)))
  if(-not$dst.StartsWith($target+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){throw ('primary evidence destination escaped: '+$destRel)}
  $parent=Split-Path -Parent $dst;if(-not(Test-Path -LiteralPath $parent -PathType Container)){New-Item -ItemType Directory -Path $parent -Force|Out-Null}
  [IO.File]::Copy($src,$dst,$false)
  $copied=(Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToLowerInvariant()
  if($copied -cne $actual -or (Get-Item -LiteralPath $dst).Length -ne $item.Length){throw ('primary evidence byte-copy verification failed: '+$relative)}
  $records[$relative]=[ordered]@{bytes=[long]$item.Length;source_sha256=$actual;exported_sha256=$copied;status='BYTE_IDENTICAL'}
 }
 $reportHash=[string]$records['JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt'].source_sha256
 if($expectedReport -notmatch '^[a-f0-9]{64}$' -or $reportHash -cne $expectedReport){throw ('hosted TXT SHA-256 mismatch before semantic parsing expected='+$expectedReport+' actual='+$reportHash)}
 $sourceRootDest=Join-Path $target 'source-root-SHA256SUMS';[IO.File]::Copy($sourceManifest,$sourceRootDest,$false)
 $sourceRootCopyHash=(Get-FileHash -LiteralPath $sourceRootDest -Algorithm SHA256).Hash.ToLowerInvariant()
 if($sourceRootCopyHash -cne $manifestHash){throw 'source root manifest export is not byte-identical'}
 $primaryManifest=Join-Path $target 'SHA256SUMS'
 $rows=[Collections.Generic.List[string]]::new()
 foreach($rel in @('evidence/phase-a-corrective-24-result.json','evidence/phase-a-static-admission.json','evidence/phase-a-readiness-gates.json','evidence/static-module-closure.json','SUMMARY.md','JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt','source-root-SHA256SUMS')){
  $path=Join-Path $target $rel.Replace('/',[IO.Path]::DirectorySeparatorChar)
  $rows.Add(((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant())+'  '+$rel)|Out-Null
 }
 [IO.File]::WriteAllLines($primaryManifest,$rows,[Text.UTF8Encoding]::new($false))
 $manifestEntryCount=$rows.Count
 foreach($row in $rows){if($row -notmatch '^([a-f0-9]{64})  (.+)$'){throw 'primary evidence manifest serialization invalid'};$p=Join-Path $target $Matches[2].Replace('/',[IO.Path]::DirectorySeparatorChar);if((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Matches[1]){throw ('primary evidence package manifest mismatch: '+$Matches[2])}}
 return [pscustomobject]@{result='PASS';root_manifest_sha256=$manifestHash;root_manifest_entry_count=$manifestMap.Count;hosted_report_sha256=$reportHash;primary_manifest_sha256=(Get-FileHash -LiteralPath $primaryManifest -Algorithm SHA256).Hash.ToLowerInvariant();primary_manifest_entries=$manifestEntryCount;files=$records}
}
function R3-WriteUtf8([string]$p,[string]$v){[IO.File]::WriteAllText($p,$v,[Text.UTF8Encoding]::new($false))}

function R3-NewZip([string]$base,[string]$name,[string]$schema='sa01-route-a-phase-a-corrective-24-v1',[string]$gateStatus='BLOCKED',[switch]$omitReport,[switch]$incomplete){
 $dir=Join-Path $base ($name+'-stage');New-Item -ItemType Directory -Path (Join-Path $dir 'evidence') -Force|Out-Null
 $report='PHASE_A_RESULT=BLOCKED'+[Environment]::NewLine+'PHASE_B=NOT_RUN'+[Environment]::NewLine+'PHASE_C=NOT_RUN'+[Environment]::NewLine
 $phase=[ordered]@{schema=$schema;run_id='51340804705';commit_sha='9f4a9490dbc9dceb909ac03759a01d7ac78614a7';phase_a_result='BLOCKED';phase_a_ready=$false;api_set_contracts_total=1;api_set_contracts_resolved=0;api_set_contracts_unknown=1;required_imports_unresolved=1;delay_imports_unresolved=0;dependency_cycles_resolved=0;dependency_cycles_unknown=0;dependency_closure_result='BLOCKED';windows_advisory_result='BLOCKED';sdk_advisory_result='BLOCKED';runtime_advisory_result='NOT_PRODUCED';msrc_snapshot_freshness='PASS';msrc_revision_binding='PASS';blockers=@('API_SET_CONTRACT_UNKNOWN');phase_b='NOT_RUN';phase_c='NOT_RUN'}
 $ad=[ordered]@{status='BLOCKED';ready=$false;blockers=@('API_SET_CONTRACT_UNKNOWN');phase_a_readiness_blockers=@('system_dependency_closure');msrc=[ordered]@{}}
 $gateNames=@('artifact_recovery','package_identity','sign_tool_identity','app_local_identity','pe_architecture','manifest_binding','system_dependency_closure','authenticode_v0','windows_os_identity','windows_advisory_coverage','sign_tool_advisory_coverage','runtime_advisory_coverage')
 $g=[ordered]@{}
 foreach($gateName in $gateNames){$status='PASS';$complete=$true;$unknown=0;if($gateName -ceq 'system_dependency_closure'){$status=$gateStatus;$complete=($gateStatus -ceq 'PASS');$unknown=if($gateStatus -ceq 'PASS'){0}else{1}};$g[$gateName]=[ordered]@{status=$status;evidence_sha256=('b'*64);complete=$complete;unknown_count=$unknown;affected_count=0}}
 $cl=[ordered]@{schema='sa01-static-dependency-closure-v3';root_files=@('signtool.exe');physical_file_count=1;api_set_contract_count=1;api_set_contract_resolved=0;api_set_contract_unknown=1;required_import_unresolved_count=1;delay_import_unresolved_count=0;edge_count=1;resolved_dependency_cycle_count=0;unknown_dependency_cycle_count=0;unbound_edge_count=1;modules=@();edges=@();api_set_contracts=@();unresolved_required_imports=@();unresolved_delay_imports=@();unknown=@()}
 R3-WriteUtf8 (Join-Path $dir 'evidence/phase-a-corrective-24-result.json') ((ConvertTo-Json -InputObject $phase -Depth 30)+[Environment]::NewLine)
 R3-WriteUtf8 (Join-Path $dir 'evidence/phase-a-static-admission.json') ((ConvertTo-Json -InputObject $ad -Depth 30)+[Environment]::NewLine)
 R3-WriteUtf8 (Join-Path $dir 'evidence/phase-a-readiness-gates.json') ((ConvertTo-Json -InputObject $g -Depth 30)+[Environment]::NewLine)
 R3-WriteUtf8 (Join-Path $dir 'evidence/static-module-closure.json') ((ConvertTo-Json -InputObject $cl -Depth 30)+[Environment]::NewLine)
 R3-WriteUtf8 (Join-Path $dir 'SUMMARY.md') ('synthetic evidence'+[Environment]::NewLine)
 R3-WriteUtf8 (Join-Path $dir 'evidence/SHA256SUMS') ('nested manifest payload'+[Environment]::NewLine)
 if(-not$omitReport){R3-WriteUtf8 (Join-Path $dir 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt') $report}
 $man=Join-Path $dir 'SHA256SUMS';$rows=[Collections.Generic.List[string]]::new()
 Get-ChildItem -LiteralPath $dir -File -Recurse|Sort-Object FullName|ForEach-Object{$rel=$_.FullName.Substring($dir.Length).TrimStart('\','/').Replace('\','/');if(-not($incomplete -and $rel -ceq 'SUMMARY.md')){$rows.Add(((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())+'  '+$rel)|Out-Null}}
 [IO.File]::WriteAllLines($man,$rows,[Text.UTF8Encoding]::new($false));$zip=Join-Path $base ($name+'.zip');[IO.Compression.ZipFile]::CreateFromDirectory($dir,$zip,[IO.Compression.CompressionLevel]::Optimal,$false);return $zip
}

function R3-ExpectFailure([scriptblock]$Action,[string]$Name,[System.Collections.Generic.List[string]]$Passed){$failed=$false;try{&$Action}catch{$failed=$true};if(-not$failed){throw ('negative case did not fail closed: '+$Name)};$Passed.Add($Name+' rejected')|Out-Null}
function R4-ZipRootManifestDigest([string]$zipPath){
 Add-Type -AssemblyName System.IO.Compression.FileSystem
 $archive=[IO.Compression.ZipFile]::OpenRead($zipPath)
 try{$entries=@($archive.Entries|Where-Object{$_.FullName -ceq 'SHA256SUMS'});if($entries.Count -ne 1){throw 'synthetic ZIP root manifest missing/ambiguous'};$stream=$entries[0].Open();try{return (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant()}finally{$stream.Dispose()}}finally{$archive.Dispose()}
}
function R4-ValidateCompactManifest([string]$root){
 $manifest=Join-Path $root 'SHA256SUMS';if(-not(Test-Path -LiteralPath $manifest -PathType Leaf)){throw 'compact root manifest missing'}
 $rows=[IO.File]::ReadAllLines($manifest,[Text.UTF8Encoding]::new($false,$true));$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($row in $rows){
  if($row -notmatch '^([a-f0-9]{64})  (.+)$'){throw 'compact manifest syntax invalid'}
  $rel=$Matches[2];if(-not$seen.Add($rel)){throw ('duplicate compact path: '+$rel)}
  $safe=ConvertTo-SafeZipPath $rel;$path=[IO.Path]::GetFullPath((Join-Path $root $safe.Replace('/',[IO.Path]::DirectorySeparatorChar)))
  $fullRoot=[IO.Path]::GetFullPath($root).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar
  if(-not$path.StartsWith($fullRoot,[StringComparison]::OrdinalIgnoreCase)){throw 'compact manifest path escaped root'}
  if(-not(Test-Path -LiteralPath $path -PathType Leaf)){throw ('compact manifest payload missing: '+$rel)}
  if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Matches[1]){throw ('compact manifest hash mismatch: '+$rel)}
 }
 return $rows.Count
}
function R4-RunChild([string]$scriptPath,[string]$helperPath,[string]$tempRoot,[string]$archiveDir,[string]$exportRoot,[string]$zipPath,[string]$expectedReport,[string]$expectedRootManifest){
 $archiveHash=(Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant();$archiveBytes=[long](Get-Item -LiteralPath $zipPath).Length
 $runnerExe=(Get-Process -Id $PID).Path
 $output=@(& $runnerExe -NoProfile -File $scriptPath -Mode Recover -HelperPath $helperPath -TempRoot $tempRoot -ArchiveDirectory $archiveDir -ExportRoot $exportRoot -PreflightOutcome success -DownloadOutcome success -ExpectedArchiveBytes $archiveBytes -ExpectedArchiveSha256 $archiveHash -ExpectedRootManifestSha256 $expectedRootManifest -ExpectedReportSha256 $expectedReport 2>&1)
 if($LASTEXITCODE -ne 0){throw ('synthetic recovery child failed: '+($output -join ' | '))}
 return ,@($output)
}
function R3-SelfTest([string]$root,[string]$scriptPath,[string]$helperPath){
 Add-Type -AssemblyName System.IO.Compression.FileSystem
 $base=Join-Path ([IO.Path]::GetFullPath($root)) ('r4-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $base -Force|Out-Null;$passed=[Collections.Generic.List[string]]::new()
 try{
  $zip=R3-NewZip $base 'good';$hash=(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant();$resolved=Resolve-ExpectedArtifactZip -Directory $base -ExpectedSha256 $hash -MaximumBytes 20000000
  $mh=R4-ZipRootManifestDigest $zip;$dest=Join-Path $base 'expanded-good'
  $x=Expand-VerifiedArchive -ArchivePath $resolved.FullName -ExpectedArchiveSha256 $hash -ManifestPath 'SHA256SUMS' -ExpectedManifestSha256 $mh -Destination $dest -MaximumArchiveBytes 20000000 -MaximumEntryBytes 1000000 -MaximumTotalBytes 5000000
  foreach($k in @('ArchivePath','ArchiveSha256','ArchiveBytes','ManifestPath','ManifestSha256','ManifestPathBase','PayloadFiles','VerifiedFiles','EntryCount','ExpandedBytes','Result')){if(-not$x.PSObject.Properties[$k]){throw ('helper result property absent: '+$k)}}
  if($x.Result -cne 'PASS' -or $x.ManifestPathBase -cne 'archive-root' -or $x.VerifiedFiles -ne $x.PayloadFiles){throw 'archive helper result type/coverage check failed'}
  $good=R3-Summary $dest (Get-FileHash -LiteralPath (Join-Path $dest 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt') -Algorithm SHA256).Hash.ToLowerInvariant()
  if($good.phase_result -cne 'BLOCKED' -or $good.phase_ready -or $good.gates.Count -ne 12 -or -not(Test-Path -LiteralPath (Join-Path $dest 'evidence/SHA256SUMS') -PathType Leaf)){throw '12-gate producer schema or nested-manifest replay failed'}
  $passed.Add('positive synthetic archive with 12 exact producer gates, nested payload manifest, and schema replay')|Out-Null

  $e2eInput=Join-Path $base 'e2e-input';New-Item -ItemType Directory -Path $e2eInput -Force|Out-Null;$e2eZip=Join-Path $e2eInput 'source.zip';Copy-Item -LiteralPath $zip -Destination $e2eZip -Force
  $e2eReportHash=(Get-FileHash -LiteralPath (Join-Path $dest 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt') -Algorithm SHA256).Hash.ToLowerInvariant();$e2eRootManifest=R4-ZipRootManifestDigest $e2eZip;$e2eExport=Join-Path $base 'e2e-export'
  $childOutput=R4-RunChild $scriptPath $helperPath $base $e2eInput $e2eExport $e2eZip $e2eReportHash $e2eRootManifest;$childTextOutput=$childOutput -join [char]10
  foreach($requiredLine in @('ROOT_MANIFEST_FILES_VERIFIED=','HOSTED_REPORT_SHA256_MATCH=PASS','PRIMARY_EVIDENCE_EXPORT=PASS','SEMANTIC_PARSER_RESULT=PASS_WITH_LIMITATIONS','RECOVERY_RESULT=PASS_WITH_LIMITATIONS','PHASE_B=NOT_RUN','PHASE_C=NOT_RUN')){if(-not$childTextOutput.Contains($requiredLine)){throw ('successful recovery output missing '+$requiredLine)}}
  $e2eIndex=R3-Json (Join-Path $e2eExport 'evidence/artifact-recovery-index.json')
  if($e2eIndex.root_manifest_files_verified -ne $e2eIndex.root_manifest_payload_files -or $e2eIndex.hosted_report_sha256_match -cne 'PASS' -or $e2eIndex.primary_evidence_export -cne 'PASS' -or $e2eIndex.phase_a_result -cne 'BLOCKED'){throw 'positive evidence recovery index mismatch'}
  if((Test-Path -LiteralPath (Join-Path $e2eExport 'primary/SHA256SUMS') -PathType Leaf) -eq $false){throw 'primary evidence manifest absent'}
  if((R4-ValidateCompactManifest $e2eExport) -lt 10){throw 'compact root manifest omitted source evidence'}
  $primaryManifestCount=R4-ValidateCompactManifest (Join-Path $e2eExport 'primary')
  if($primaryManifestCount -ne 7){throw 'primary evidence package manifest does not cover all six files and source root manifest'}
  foreach($relative in @('evidence/phase-a-corrective-24-result.json','evidence/phase-a-static-admission.json','evidence/phase-a-readiness-gates.json','evidence/static-module-closure.json','SUMMARY.md','JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt')){
   $primaryPath=Join-Path $e2eExport ('primary/'+$relative).Replace('/',[IO.Path]::DirectorySeparatorChar)
   $sourcePath=Join-Path $dest $relative.Replace('/',[IO.Path]::DirectorySeparatorChar)
   if((Get-FileHash -LiteralPath $primaryPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash.ToLowerInvariant()){throw ('primary byte-preserving export mismatch: '+$relative)}
  }
  $passed.Add('end-to-end recovery verifies archive, exports primary files before parse, verifies manifests, and preserves byte identity')|Out-Null

  R3-ExpectFailure {Expand-VerifiedArchive -ArchivePath $zip -ExpectedArchiveSha256 ('0'*64) -ManifestPath 'SHA256SUMS' -ExpectedManifestSha256 $mh -Destination (Join-Path $base 'wrong-hash') -MaximumArchiveBytes 20000000 -MaximumEntryBytes 1000000 -MaximumTotalBytes 5000000} 'wrong archive digest' $passed
  $bad=R3-NewZip $base 'incomplete' -incomplete;$bh=(Get-FileHash -LiteralPath $bad -Algorithm SHA256).Hash.ToLowerInvariant();$bmh=R4-ZipRootManifestDigest $bad
  R3-ExpectFailure {Expand-VerifiedArchive -ArchivePath $bad -ExpectedArchiveSha256 $bh -ManifestPath 'SHA256SUMS' -ExpectedManifestSha256 $bmh -Destination (Join-Path $base 'incomplete-out') -MaximumArchiveBytes 20000000 -MaximumEntryBytes 1000000 -MaximumTotalBytes 5000000} 'incomplete root manifest' $passed
  $missing=Join-Path $base 'missing-copy';Copy-Item -LiteralPath $dest -Destination $missing -Recurse -Force;Remove-Item -LiteralPath (Join-Path $missing 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt') -Force
  R3-ExpectFailure {R3-Summary $missing ('a'*64)} 'missing hosted report' $passed
  $schema=Join-Path $base 'schema-copy';Copy-Item -LiteralPath $dest -Destination $schema -Recurse -Force;$p=R3-Json (Join-Path $schema 'evidence/phase-a-corrective-24-result.json');$p.schema='wrong';R3-WriteUtf8 (Join-Path $schema 'evidence/phase-a-corrective-24-result.json') (ConvertTo-Json -InputObject $p -Depth 30)
  R3-ExpectFailure {R3-Summary $schema (Get-FileHash -LiteralPath (Join-Path $schema 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt') -Algorithm SHA256).Hash.ToLowerInvariant()} 'wrong JSON schema' $passed

  $unknown=Join-Path $base 'unknown-copy';Copy-Item -LiteralPath $dest -Destination $unknown -Recurse -Force;$g=R3-Json (Join-Path $unknown 'evidence/phase-a-readiness-gates.json');$g.system_dependency_closure.status='MYSTERY';R3-WriteUtf8 (Join-Path $unknown 'evidence/phase-a-readiness-gates.json') (ConvertTo-Json -InputObject $g -Depth 30)
  $unknownMessage='';try{R3-Summary $unknown (Get-FileHash -LiteralPath (Join-Path $unknown 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt') -Algorithm SHA256).Hash.ToLowerInvariant()}catch{$unknownMessage=$_.Exception.Message}
  if($unknownMessage -notmatch 'gate=system_dependency_closure field=status json_type=string raw_value=MYSTERY'){throw ('unknown status diagnostic incomplete: '+$unknownMessage)}
  $passed.Add('unknown readiness status records exact gate, field, raw type and value, then blocks semantics')|Out-Null

  $notVerified=Join-Path $base 'not-verified-copy';Copy-Item -LiteralPath $dest -Destination $notVerified -Recurse -Force
  $g=R3-Json (Join-Path $notVerified 'evidence/phase-a-readiness-gates.json');$g.system_dependency_closure.status='NOT_VERIFIED';$g.system_dependency_closure.complete=$false;$g.system_dependency_closure.unknown_count=1
  R3-WriteUtf8 (Join-Path $notVerified 'evidence/phase-a-readiness-gates.json') (ConvertTo-Json -InputObject $g -Depth 30)
  $n=R3-Summary $notVerified (Get-FileHash -LiteralPath (Join-Path $notVerified 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt') -Algorithm SHA256).Hash.ToLowerInvariant()
  $notVerifiedGate=@($n.gates|Where-Object{$_.name -ceq 'system_dependency_closure'})[0]
  if($notVerifiedGate.status -cne 'NOT_VERIFIED' -or $n.phase_ready -or $n.readiness_blockers -notcontains 'system_dependency_closure'){throw 'NOT_VERIFIED was not preserved as an unpassed readiness gate'}
  $passed.Add('NOT_VERIFIED remains recorded and unpassed')|Out-Null

  $limited=[ordered]@{status='PASS_WITH_LIMITATIONS';evidence_sha256=('c'*64);complete=$true;unknown_count=0;affected_count=0}
  if(-not(R4-IsAdmitted $limited) -or (R4-GetGateStatus $limited 'artifact_recovery') -cne 'PASS_WITH_LIMITATIONS'){throw 'producer PASS_WITH_LIMITATIONS admission semantics changed'}
  $passed.Add('PASS_WITH_LIMITATIONS producer status is recognized under the pinned admission function')|Out-Null

  $missingGate=Join-Path $base 'missing-gate-copy';Copy-Item -LiteralPath $dest -Destination $missingGate -Recurse -Force
  $g=R3-Json (Join-Path $missingGate 'evidence/phase-a-readiness-gates.json');$g.Remove('runtime_advisory_coverage');R3-WriteUtf8 (Join-Path $missingGate 'evidence/phase-a-readiness-gates.json') (ConvertTo-Json -InputObject $g -Depth 30)
  R3-ExpectFailure {R3-Summary $missingGate (Get-FileHash -LiteralPath (Join-Path $missingGate 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt') -Algorithm SHA256).Hash.ToLowerInvariant()} 'readiness gate missing from exact 12-key set' $passed

  $duplicateJson=Join-Path $base 'duplicate-property.json';R3-WriteUtf8 $duplicateJson '{"status":"BLOCKED","status":"PASS"}'
  R3-ExpectFailure {R3-Json $duplicateJson} 'duplicate JSON property' $passed

  $unknownStageZip=R3-NewZip $base 'unknown-e2e' -gateStatus 'MYSTERY';$unknownInput=Join-Path $base 'unknown-input';New-Item -ItemType Directory -Path $unknownInput -Force|Out-Null
  $unknownCopy=Join-Path $unknownInput 'source.zip';Copy-Item -LiteralPath $unknownStageZip -Destination $unknownCopy -Force
  $unknownStage=Join-Path $base 'unknown-e2e-stage';$unknownReportHash=(Get-FileHash -LiteralPath (Join-Path $unknownStage 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt') -Algorithm SHA256).Hash.ToLowerInvariant()
  $unknownExport=Join-Path $base 'unknown-e2e-export';$unknownRootHash=R4-ZipRootManifestDigest $unknownCopy
  $unknownOutput=R4-RunChild $scriptPath $helperPath $base $unknownInput $unknownExport $unknownCopy $unknownReportHash $unknownRootHash;$unknownText=$unknownOutput -join [char]10
  foreach($requiredLine in @('PRIMARY_EVIDENCE_EXPORT=PASS','SEMANTIC_PARSER_RESULT=BLOCKED','RECOVERY_RESULT=BLOCKED','READINESS_GATE_STATUS_UNRECOGNIZED gate=system_dependency_closure')){if(-not$unknownText.Contains($requiredLine)){throw ('unknown status recovery output missing '+$requiredLine)}}
  $unknownIndex=R3-Json (Join-Path $unknownExport 'evidence/artifact-recovery-index.json')
  if($unknownIndex.primary_evidence_export -cne 'PASS' -or $unknownIndex.semantic_parser_result -cne 'BLOCKED'){throw 'unknown status changed evidence preservation result'}
  foreach($f in @('evidence/phase-a-corrective-24-result.json','evidence/phase-a-static-admission.json','evidence/phase-a-readiness-gates.json','evidence/static-module-closure.json','SUMMARY.md','JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt','source-root-SHA256SUMS')){
   if(-not(Test-Path -LiteralPath (Join-Path $unknownExport ('primary/'+$f).Replace('/',[IO.Path]::DirectorySeparatorChar)) -PathType Leaf)){throw ('primary evidence absent after semantic parser failure: '+$f)}
  }
  if((R4-ValidateCompactManifest $unknownExport) -lt 10){throw 'blocked compact evidence manifest does not cover preserved primary files'}
  $passed.Add('unknown status blocks semantic acceptance but compact byte-identical primary evidence remains available')|Out-Null

  $blockedRoot=Join-Path $base 'blocked-export';New-Item -ItemType Directory -Path (Join-Path $blockedRoot 'evidence') -Force|Out-Null
  $bs=[ordered]@{source_run_id=51340804705;source_job_id=158611270395;source_commit='9f4a9490dbc9dceb909ac03759a01d7ac78614a7';source_artifact_id=17665958627;expected_zip_bytes=593930465;expected_zip_sha256=('c'*64);actual_zip_bytes='NOT_VERIFIED';actual_zip_sha256='NOT_VERIFIED';root_manifest_path='NOT_VERIFIED';root_manifest_sha256='NOT_VERIFIED';root_manifest_files_verified='NOT_VERIFIED';root_manifest_payload_files='NOT_VERIFIED';expanded_bytes='NOT_VERIFIED';hosted_report_expected_sha256=('d'*64);hosted_report_actual_sha256='NOT_PRODUCED';hosted_report_sha256_match='NOT_PRODUCED';primary_evidence_export='NOT_PRODUCED';primary_manifest_sha256='NOT_PRODUCED';primary_manifest_entries='NOT_PRODUCED';primary_files=[ordered]@{};semantic_parser_result='NOT_PRODUCED';semantic_parser_diagnostic='NOT_PRODUCED';phase_a_result='NOT_PRODUCED';phase_a_ready='NOT_PRODUCED';phase_a_counters=[ordered]@{};phase_a_strings=[ordered]@{};phase_a_blockers=@();readiness_blockers=@();readiness_gates=@();static_closure=[ordered]@{};recovery23_comparison='NOT_PRODUCED';source_files=[ordered]@{};self_tests='13/13 PASS';recovery_result='BLOCKED';recovery_blockers=[Collections.Generic.List[string]]::new();report_sha256='NOT_PRODUCED';phase_b='NOT_RUN';phase_c='NOT_RUN';r7_b04='PASS_WITH_LIMITATIONS';production_authorization='NOT_GRANTED'}
  $bs.recovery_blockers.Add('SYNTHETIC_EXCEPTION_PRESERVED')|Out-Null
  R3-WriteCompact $bs $blockedRoot|Out-Null
  $bl=@(Get-Content -LiteralPath (Join-Path $blockedRoot 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24_R4.txt'))
  if(@($bl|Where-Object{$_ -notmatch '^[A-Z0-9_]+=.+$'}).Count -or -not($bl -ccontains 'EXACT_REMAINING_BLOCKERS=SYNTHETIC_EXCEPTION_PRESERVED')){throw 'blocked exception output omitted or split a KEY=VALUE field'}
  if((R4-ValidateCompactManifest $blockedRoot) -ne 3){throw 'blocked compact manifest coverage mismatch'}
  $passed.Add('failure/exception path emits complete report and integrity-checked compact manifest')|Out-Null
  Write-Output ('SYNTHETIC_TESTS='+$passed.Count+'/'+$passed.Count+' PASS');foreach($n in $passed){Write-Output ('SYNTHETIC_CASE=PASS; '+$n)};return $passed.Count
 }finally{
  $parent=[IO.Path]::GetFullPath($root).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar;$full=[IO.Path]::GetFullPath($base);if(-not$full.StartsWith($parent,[StringComparison]::OrdinalIgnoreCase)){throw 'self-test cleanup escaped temp root'};Remove-Item -LiteralPath $full -Recurse -Force
 }
}

function R3-Optional([object]$o,[string]$k){if($null -eq $o){return 'NOT_PRODUCED'};if($o -is [System.Collections.IDictionary]){if(-not$o.Contains($k)){return 'NOT_PRODUCED'};$v=$o[$k]}else{$p=$o.PSObject.Properties[$k];if(-not$p){return 'NOT_PRODUCED'};$v=$p.Value};if($v -is [Array] -and $v.Count -eq 0){return 'NONE'};return $v}
function R3-Line([Collections.Generic.List[string]]$lines,[string]$key,[object]$v){
 if($null -eq $v){$s='NOT_PRODUCED'}elseif($v -is [string]){$s=$v}elseif($v -is [System.Collections.IEnumerable] -and $v -isnot [System.Collections.IDictionary]){$items=@($v|ForEach-Object{[string]$_});if($items.Count -eq 0){$s='NONE'}else{$s=$items -join ' | '}}else{$s=[string]$v}
 $s=$s.Replace([string][char]13,' ').Replace([string][char]10,' ').Replace('|','/');if([string]::IsNullOrWhiteSpace($s)){$s='NOT_PRODUCED'};$lines.Add($key+'='+$s)|Out-Null
}
function R3-WriteCompact([System.Collections.IDictionary]$s,[string]$root){
 $lines=[Collections.Generic.List[string]]::new()
 R3-Line $lines 'REPORT_TYPE' 'FAST-SA01-ROUTE-A-PHASE-A-CORRECTIVE-24-R4-EVIDENCE'
 foreach($k in @('source_run_id','source_job_id','source_commit','source_artifact_id','expected_zip_bytes','expected_zip_sha256','actual_zip_bytes','actual_zip_sha256','root_manifest_path','root_manifest_sha256','root_manifest_files_verified','root_manifest_payload_files','expanded_bytes','hosted_report_expected_sha256','hosted_report_actual_sha256','hosted_report_sha256_match','primary_evidence_export','primary_manifest_sha256','primary_manifest_entries','semantic_parser_result','phase_a_result','phase_a_ready','recovery_result')){R3-Line $lines ($k.ToUpperInvariant()) (R3-Optional $s $k)}
 foreach($k in @('api_set_contracts_total','api_set_contracts_resolved','api_set_contracts_unknown','required_imports_unresolved','delay_imports_unresolved','dependency_cycles_resolved','dependency_cycles_unknown')){R3-Line $lines ($k.ToUpperInvariant()) (R3-Optional (R3-Optional $s 'phase_a_counters') $k)}
 foreach($k in @('dependency_closure_result','windows_advisory_result','sdk_advisory_result','runtime_advisory_result','msrc_snapshot_freshness','msrc_revision_binding')){R3-Line $lines ($k.ToUpperInvariant()) (R3-Optional (R3-Optional $s 'phase_a_strings') $k)}
 $gateList=R3-Optional $s 'readiness_gates';if($gateList -isnot [string] -or $gateList -cne 'NONE'){foreach($gateItem in @($gateList)){R3-Line $lines ('READINESS_GATE_'+([string]$gateItem.name).ToUpperInvariant()) ([string]$gateItem.status)}}
 R3-Line $lines 'PHASE_A_READINESS_BLOCKERS' (R3-Optional $s 'readiness_blockers');R3-Line $lines 'PHASE_A_BLOCKERS' (R3-Optional $s 'phase_a_blockers')
 R3-Line $lines 'DEPENDENCY_CLOSURE_EDGES' (R3-Optional (R3-Optional $s 'static_closure') 'edge_count');R3-Line $lines 'DEPENDENCY_CLOSURE_UNBOUND_EDGES' (R3-Optional (R3-Optional $s 'static_closure') 'unbound_edge_count');R3-Line $lines 'DEPENDENCY_CLOSURE_API_SET_CONTRACTS' (R3-Optional (R3-Optional $s 'static_closure') 'api_set_contract_count')
 R3-Line $lines 'RECOVERY23_REFERENCE' 'APISET_TOTAL=612; EDGES=11536; CYCLES_RESOLVED=5; CYCLES_UNKNOWN=0; UNBOUND_EDGES=7602; CLOSURE=BLOCKED (historical recorded values)'
 R3-Line $lines 'EXACT_REMAINING_BLOCKERS' (R3-Optional $s 'recovery_blockers');R3-Line $lines 'SEMANTIC_PARSER_DIAGNOSTIC' (R3-Optional $s 'semantic_parser_diagnostic');R3-Line $lines 'PHASE_B' (R3-Optional $s 'phase_b');R3-Line $lines 'PHASE_C' (R3-Optional $s 'phase_c');R3-Line $lines 'R7_B04' (R3-Optional $s 'r7_b04');R3-Line $lines 'PRODUCTION_AUTHORIZATION' (R3-Optional $s 'production_authorization')
 $report=Join-Path $root 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24_R4.txt';[IO.File]::WriteAllLines($report,$lines,[Text.UTF8Encoding]::new($false));$s['report_sha256']=(Get-FileHash -LiteralPath $report -Algorithm SHA256).Hash.ToLowerInvariant()
 $index=Join-Path (Join-Path $root 'evidence') 'artifact-recovery-index.json';[IO.File]::WriteAllText($index,(ConvertTo-Json -InputObject $s -Depth 60)+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
 $summary=[Collections.Generic.List[string]]::new();$summary.Add('# FAST-SA01 Route A Phase A R4 evidence recovery')|Out-Null;foreach($line in $lines){$summary.Add('- '+$line)|Out-Null};$summary.Add('REPORT_SHA256='+(R3-Optional $s 'report_sha256'))|Out-Null;[IO.File]::WriteAllLines((Join-Path $root 'SUMMARY.md'),$summary,[Text.UTF8Encoding]::new($false))
 $manifest=Join-Path $root 'SHA256SUMS';$rows=[Collections.Generic.List[string]]::new();Get-ChildItem -LiteralPath $root -File -Recurse -Force|Sort-Object FullName|ForEach-Object{if(($_.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){throw 'compact evidence reparse point rejected'};if([IO.Path]::GetFullPath($_.FullName) -cne [IO.Path]::GetFullPath($manifest)){$rel=$_.FullName.Substring($root.Length).TrimStart('\','/').Replace('\','/');$rows.Add(((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())+'  '+$rel)|Out-Null}}
 [IO.File]::WriteAllLines($manifest,$rows,[Text.UTF8Encoding]::new($false))
 foreach($line in $lines){Write-Output $line};Write-Output ('REPORT_SHA256='+(R3-Optional $s 'report_sha256'))
}

if($Mode -ceq 'SelfTest'){R3-SelfTest $TempRoot $PSCommandPath $HelperPath;exit 0}
$expectedBytes=$ExpectedArchiveBytes;$expectedZip=$ExpectedArchiveSha256.ToLowerInvariant();$expectedRootManifest=$ExpectedRootManifestSha256.ToLowerInvariant();$expectedReport=$ExpectedReportSha256.ToLowerInvariant()
$export=[IO.Path]::GetFullPath($ExportRoot);if(Test-Path -LiteralPath $export){throw 'compact export path already exists'};New-Item -ItemType Directory -Path (Join-Path $export 'evidence') -Force|Out-Null
$state=[ordered]@{source_run_id=51340804705;source_job_id=158611270395;source_commit='9f4a9490dbc9dceb909ac03759a01d7ac78614a7';source_artifact_id=17665958627;expected_zip_bytes=$expectedBytes;expected_zip_sha256=$expectedZip;actual_zip_bytes='NOT_VERIFIED';actual_zip_sha256='NOT_VERIFIED';root_manifest_path='NOT_VERIFIED';root_manifest_sha256='NOT_VERIFIED';root_manifest_files_verified='NOT_VERIFIED';root_manifest_payload_files='NOT_VERIFIED';expanded_bytes='NOT_VERIFIED';hosted_report_expected_sha256=$expectedReport;hosted_report_actual_sha256='NOT_PRODUCED';hosted_report_sha256_match='NOT_PRODUCED';primary_evidence_export='NOT_PRODUCED';primary_manifest_sha256='NOT_PRODUCED';primary_manifest_entries='NOT_PRODUCED';primary_files=[ordered]@{};semantic_parser_result='NOT_PRODUCED';semantic_parser_diagnostic='NOT_PRODUCED';phase_a_result='NOT_PRODUCED';phase_a_ready='NOT_PRODUCED';phase_a_counters=[ordered]@{};phase_a_strings=[ordered]@{};phase_a_blockers=@();readiness_blockers=@();readiness_gates=@();static_closure=[ordered]@{};recovery23_comparison='NOT_PRODUCED';source_files=[ordered]@{};self_tests=if($PreflightOutcome -ceq 'success'){'13/13 PASS'}else{'NOT_PASSED'};recovery_result='BLOCKED';recovery_blockers=[Collections.Generic.List[string]]::new();report_sha256='NOT_PRODUCED';phase_b='NOT_RUN';phase_c='NOT_RUN';r7_b04='PASS_WITH_LIMITATIONS';production_authorization='NOT_GRANTED'}
try{
 if($PreflightOutcome -cne 'success'){$state.recovery_blockers.Add('SYNTHETIC_TESTS_NOT_PASSED')|Out-Null}
 elseif($DownloadOutcome -cne 'success'){$state.recovery_blockers.Add('SOURCE_ARTIFACT_DOWNLOAD_NOT_COMPLETED')|Out-Null}
 else{
  $dir=[IO.Path]::GetFullPath($ArchiveDirectory);if(-not(Test-Path -LiteralPath $dir -PathType Container)){throw 'source artifact download directory missing'}
  $tempBase=[IO.Path]::GetFullPath($TempRoot).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar;$downloadItem=Get-Item -LiteralPath $dir -Force
  if(($downloadItem.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0 -or -not$dir.StartsWith($tempBase,[StringComparison]::OrdinalIgnoreCase)){throw 'source download path reparse or scope check failed'}
  $zip=Resolve-ExpectedArtifactZip -Directory $dir -ExpectedSha256 $expectedZip -MaximumBytes $expectedBytes
  if($zip.Length -ne $expectedBytes){throw 'source ZIP byte count mismatch'}
  $state.actual_zip_bytes=[long]$zip.Length;$state.actual_zip_sha256=(Get-FileHash -LiteralPath $zip.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  if($state.actual_zip_sha256 -cne $expectedZip){throw 'source ZIP SHA-256 mismatch'}
  Add-Type -AssemblyName System.IO.Compression.FileSystem;$archive=[IO.Compression.ZipFile]::OpenRead($zip.FullName)
  try{$m=@($archive.Entries|Where-Object{$_.FullName -ceq 'SHA256SUMS'});if($m.Count -ne 1 -or $m[0].Length -gt 1000000L){throw 'root SHA256SUMS missing, ambiguous, or oversized'};$stream=$m[0].Open();try{$manifestHash=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant()}finally{$stream.Dispose()}}finally{$archive.Dispose()}
  if($manifestHash -cne $expectedRootManifest){throw ('source root manifest pin mismatch expected='+$expectedRootManifest+' actual='+$manifestHash)}
  $dest=Join-Path $TempRoot ('sa01-r4-verified-'+[guid]::NewGuid().ToString('N'))
  $x=Expand-VerifiedArchive -ArchivePath $zip.FullName -ExpectedArchiveSha256 $expectedZip -ManifestPath 'SHA256SUMS' -ExpectedManifestSha256 $expectedRootManifest -Destination $dest -MaximumArchiveBytes $expectedBytes -MaximumEntryBytes 100000000L -MaximumTotalBytes 700000000L
  foreach($n in @('Result','ArchivePath','ArchiveSha256','ArchiveBytes','ManifestPath','ManifestSha256','ManifestPathBase','PayloadFiles','VerifiedFiles','EntryCount','ExpandedBytes','Destination')){if(-not$x.PSObject.Properties[$n]){throw ('archive helper result property missing: '+$n)}}
  foreach($n in @('ArchivePath','ArchiveSha256','ManifestPath','ManifestSha256','ManifestPathBase','Destination')){if($x.$n -isnot [string]){throw ('archive helper result property type invalid: '+$n)}}
  if($x.Result -isnot [string]){throw 'archive helper Result type invalid'}
  if($x.ArchiveBytes -isnot [long] -or $x.ExpandedBytes -isnot [long]){throw 'archive helper Int64 property type invalid'}
  foreach($n in @('PayloadFiles','VerifiedFiles','EntryCount')){if($x.$n -isnot [int]){throw ('archive helper Int32 property type invalid: '+$n)}}
  if($x.Result -cne 'PASS' -or $x.ArchiveSha256 -cne $expectedZip -or [long]$x.ArchiveBytes -ne $expectedBytes -or $x.ManifestPath -cne 'SHA256SUMS' -or $x.ManifestSha256 -cne $expectedRootManifest -or $x.ManifestPathBase -cne 'archive-root' -or [long]$x.PayloadFiles -ne [long]$x.VerifiedFiles){throw 'archive helper result failed closed validation'}
  $state.root_manifest_path=[string]$x.ManifestPath;$state.root_manifest_sha256=[string]$x.ManifestSha256;$state.root_manifest_files_verified=[long]$x.VerifiedFiles;$state.root_manifest_payload_files=[long]$x.PayloadFiles;$state.expanded_bytes=[long]$x.ExpandedBytes
  $primary=R4-ExportPrimary $dest $export $expectedRootManifest $expectedReport
  $state.primary_evidence_export='PASS';$state.primary_manifest_sha256=$primary.primary_manifest_sha256;$state.primary_manifest_entries=[long]$primary.primary_manifest_entries;$state.primary_files=$primary.files
  $state.hosted_report_actual_sha256=$primary.hosted_report_sha256;$state.hosted_report_sha256_match='PASS'
  try{
   $summary=R3-Summary $dest $expectedReport
   $state.semantic_parser_result=if($summary.phase_ready){'PASS'}else{'PASS_WITH_LIMITATIONS'}
   $state.phase_a_result=$summary.phase_result;$state.phase_a_ready=$summary.phase_ready;$state.phase_a_counters=$summary.phase_counters;$state.phase_a_strings=$summary.phase_strings;$state.phase_a_blockers=$summary.phase_blockers;$state.readiness_blockers=$summary.readiness_blockers;$state.readiness_gates=$summary.gates;$state.static_closure=$summary.closure;$state.source_files=$summary.files
   $state.recovery23_comparison=('CURRENT_SCHEMA=sa01-static-dependency-closure-v3; CURRENT_APISET='+$summary.closure.api_set_contract_count+'; CURRENT_EDGES='+$summary.closure.edge_count+'; CURRENT_CYCLES_RESOLVED='+$summary.closure.resolved_dependency_cycle_count+'; CURRENT_CYCLES_UNKNOWN='+$summary.closure.unknown_dependency_cycle_count+'; CURRENT_UNBOUND_EDGES='+$summary.closure.unbound_edge_count+'; Recovery-23 remains historical-only; no acceptance status change')
   $state.recovery_result='PASS_WITH_LIMITATIONS'
   if(-not$summary.phase_ready){$state.recovery_blockers.Add('PHASE_A_REMAINS_BLOCKED; no requalification performed')|Out-Null}
   foreach($gate in $summary.gates){if($gate.status -cne 'PASS'){$state.recovery_blockers.Add(('READINESS_GATE '+$gate.name+'='+$gate.status))|Out-Null}}
   foreach($blocker in $summary.phase_blockers){$state.recovery_blockers.Add(('PHASE_A_BLOCKER '+$blocker))|Out-Null}
  }catch{
   $state.semantic_parser_result='BLOCKED';$state.semantic_parser_diagnostic=$_.Exception.GetType().Name+': '+($_.Exception.Message -replace '[\r\n|]',' ')
   $state.recovery_result='BLOCKED';$state.recovery_blockers.Add('SEMANTIC_PARSER_BLOCKED: '+$state.semantic_parser_diagnostic)|Out-Null
  }
 }
}catch{
 $state.recovery_result='BLOCKED';$state.recovery_blockers.Add('RECOVERY_BLOCKER: '+$_.Exception.GetType().Name+': '+($_.Exception.Message -replace '[\r\n|]',' '))|Out-Null
 if($state.primary_evidence_export -cne 'PASS'){$state.primary_evidence_export='BLOCKED'}
}
R3-WriteCompact $state $export
exit 0
