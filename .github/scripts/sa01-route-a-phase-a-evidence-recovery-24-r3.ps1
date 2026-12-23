param(
 [Parameter(Mandatory=$true)][ValidateSet('SelfTest','Recover')][string]$Mode,
 [Parameter(Mandatory=$true)][string]$HelperPath,
 [Parameter(Mandatory=$true)][string]$TempRoot,
 [string]$ArchiveDirectory='',[string]$ExportRoot='',
 [string]$PreflightOutcome='success',[string]$DownloadOutcome='success',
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
function R3-Json([string]$p){
 if(-not(Test-Path -LiteralPath $p -PathType Leaf)){throw ('required evidence file missing: '+$p)}
 $i=Get-Item -LiteralPath $p -Force;if(($i.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){throw ('reparse point rejected: '+$p)}
 $v=Get-Content -LiteralPath $p -Raw -Encoding utf8|ConvertFrom-Json -AsHashtable -Depth 60 -ErrorAction Stop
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
 $gj=R3-Json (Join-Path $root $paths[2]);if($gj.Count -eq 0){throw 'readiness gate object empty'}
 $allowed=@('PASS','BLOCKED','UNKNOWN','FAIL','ERROR','NOT_PRODUCED','NOT_ESTABLISHED','AFFECTED','SKIPPED');$gates=[Collections.Generic.List[object]]::new()
 foreach($key in $gj.Keys){$g=$gj[$key];if($g -isnot [System.Collections.IDictionary]){throw ('gate is not an object: '+$key)};$status=R3-Str $g 'status' $allowed;$complete=R3-Bool $g 'complete';$u=R3-Int $g 'unknown_count';$a=R3-Int $g 'affected_count';$d=R3-Str $g 'evidence_sha256';if($d -cne 'NOT_PRODUCED' -and $d -cne 'NOT_VERIFIED' -and $d -notmatch '^[a-f0-9]{64}$'){throw ('bad gate digest: '+$key)};if($complete -and $status -cne 'PASS'){throw ('gate complete/status conflict: '+$key)};$gates.Add([pscustomobject]@{name=[string]$key;status=$status;complete=$complete;unknown_count=$u;affected_count=$a;evidence_sha256=$d})|Out-Null}
 foreach($name in $rb){$m=@($gates|Where-Object{$_.name -ceq $name});if($m.Count -ne 1 -or $m[0].status -ceq 'PASS'){throw ('readiness blocker not bound to non-PASS gate: '+$name)}}
 $cl=R3-Json (Join-Path $root $paths[3]);if((R3-Str $cl 'schema')-cne 'sa01-static-dependency-closure-v3'){throw 'static closure schema mismatch'};$cc=[ordered]@{}
 foreach($k in @('api_set_contract_count','api_set_contract_resolved','api_set_contract_unknown','required_import_unresolved_count','delay_import_unresolved_count','edge_count','resolved_dependency_cycle_count','unknown_dependency_cycle_count','unbound_edge_count')){$cc[$k]=R3-Int $cl $k}
 $pairs=@(@('api_set_contracts_total','api_set_contract_count'),@('api_set_contracts_resolved','api_set_contract_resolved'),@('api_set_contracts_unknown','api_set_contract_unknown'),@('required_imports_unresolved','required_import_unresolved_count'),@('delay_imports_unresolved','delay_import_unresolved_count'),@('dependency_cycles_resolved','resolved_dependency_cycle_count'),@('dependency_cycles_unknown','unknown_dependency_cycle_count'))
 foreach($p in $pairs){if($pc[$p[0]] -ceq 'NOT_PRODUCED' -or [long]$pc[$p[0]] -ne [long]$cc[$p[1]]){throw ('phase/closure counter mismatch: '+$p[0])}}
 $reportPath=Join-Path $root $paths[5];$rh=[string]$files[$paths[5]].sha256;if($expectedReport -notmatch '^[a-f0-9]{64}$' -or $rh -cne $expectedReport){throw 'hosted TXT report SHA-256 mismatch'}
 return [pscustomobject]@{phase_result=$pr;phase_ready=$ready;phase_counters=$pc;phase_strings=$ps;phase_blockers=@($pb);readiness_blockers=@($rb);gates=@($gates.ToArray());closure=$cc;files=$files;report_sha256=$rh;run_id=(R3-Str $phase 'run_id');commit_sha=(R3-Str $phase 'commit_sha')}
}
function R3-WriteUtf8([string]$p,[string]$v){[IO.File]::WriteAllText($p,$v,[Text.UTF8Encoding]::new($false))}
function R3-NewZip([string]$base,[string]$name,[string]$schema='sa01-route-a-phase-a-corrective-24-v1',[string]$gateStatus='BLOCKED',[switch]$omitReport,[switch]$incomplete){
 $dir=Join-Path $base ($name+'-stage');New-Item -ItemType Directory -Path (Join-Path $dir 'evidence') -Force|Out-Null
 $report='PHASE_A_RESULT=BLOCKED'+[Environment]::NewLine+'PHASE_B=NOT_RUN'+[Environment]::NewLine+'PHASE_C=NOT_RUN'+[Environment]::NewLine
 $phase=[ordered]@{schema=$schema;run_id='51340804705';commit_sha='9f4a9490dbc9dceb909ac03759a01d7ac78614a7';phase_a_result='BLOCKED';phase_a_ready=$false;api_set_contracts_total=1;api_set_contracts_resolved=0;api_set_contracts_unknown=1;required_imports_unresolved=1;delay_imports_unresolved=0;dependency_cycles_resolved=0;dependency_cycles_unknown=0;dependency_closure_result='BLOCKED';windows_advisory_result='BLOCKED';sdk_advisory_result='BLOCKED';runtime_advisory_result='NOT_PRODUCED';msrc_snapshot_freshness='PASS';msrc_revision_binding='PASS';blockers=@('API_SET_CONTRACT_UNKNOWN');phase_b='NOT_RUN';phase_c='NOT_RUN'}
 $ad=[ordered]@{status='BLOCKED';ready=$false;blockers=@('API_SET_CONTRACT_UNKNOWN');phase_a_readiness_blockers=@('system_dependency_closure');msrc=[ordered]@{}}
 $g=[ordered]@{artifact_recovery=[ordered]@{status='PASS';evidence_sha256=('a'*64);complete=$true;unknown_count=0;affected_count=0};system_dependency_closure=[ordered]@{status=$gateStatus;evidence_sha256=('b'*64);complete=$false;unknown_count=1;affected_count=0}}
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
function R3-SelfTest([string]$root,[string]$scriptPath,[string]$helperPath){
 Add-Type -AssemblyName System.IO.Compression.FileSystem;$base=Join-Path ([IO.Path]::GetFullPath($root)) ('r3-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $base -Force|Out-Null;$passed=[Collections.Generic.List[string]]::new()
 try{
  $zip=R3-NewZip $base 'good';$hash=(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant();$resolved=Resolve-ExpectedArtifactZip -Directory $base -ExpectedSha256 $hash -MaximumBytes 20000000
  $a=[IO.Compression.ZipFile]::OpenRead($zip);try{$e=@($a.Entries|Where-Object{$_.FullName -ceq 'SHA256SUMS'});$s=$e[0].Open();try{$mh=(Get-FileHash -InputStream $s -Algorithm SHA256).Hash.ToLowerInvariant()}finally{$s.Dispose()}}finally{$a.Dispose()}
  $dest=Join-Path $base 'expanded-good';$x=Expand-VerifiedArchive -ArchivePath $resolved.FullName -ExpectedArchiveSha256 $hash -ManifestPath 'SHA256SUMS' -ExpectedManifestSha256 $mh -Destination $dest -MaximumArchiveBytes 20000000 -MaximumEntryBytes 1000000 -MaximumTotalBytes 5000000
  foreach($k in @('ArchivePath','ArchiveSha256','ArchiveBytes','ManifestPath','ManifestSha256','ManifestPathBase','PayloadFiles','VerifiedFiles','EntryCount','ExpandedBytes','Result')){if(-not$x.PSObject.Properties[$k]){throw ('helper result property absent in positive test: '+$k)}}
  if($x.Result -cne 'PASS' -or $x.ManifestPathBase -cne 'archive-root' -or $x.VerifiedFiles -ne $x.PayloadFiles){throw 'helper result property check failed'}
  $good=R3-Summary $dest (Get-FileHash -LiteralPath (Join-Path $dest 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt') -Algorithm SHA256).Hash.ToLowerInvariant()
  if($good.phase_result -cne 'BLOCKED' -or $good.phase_ready -or $good.gates.Count -ne 2 -or -not(Test-Path -LiteralPath (Join-Path $dest 'evidence/SHA256SUMS') -PathType Leaf)){throw 'producer schema or nested-manifest replay failed'};$passed.Add('positive synthetic archive, nested manifest, and producer schema replay')|Out-Null
  $e2eInput=Join-Path $base 'e2e-input';New-Item -ItemType Directory -Path $e2eInput -Force|Out-Null
  $e2eZip=Join-Path $e2eInput 'source.zip';Copy-Item -LiteralPath $zip -Destination $e2eZip -Force
  $e2eHash=(Get-FileHash -LiteralPath $e2eZip -Algorithm SHA256).Hash.ToLowerInvariant();$e2eBytes=(Get-Item -LiteralPath $e2eZip).Length
  $e2eReportHash=(Get-FileHash -LiteralPath (Join-Path $dest 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt') -Algorithm SHA256).Hash.ToLowerInvariant()
  $scriptText=[IO.File]::ReadAllText($scriptPath,[Text.Encoding]::UTF8)
  $oldPins='$expectedBytes=593930465L;$expectedZip=''d933b090e5198a99b61077a9b3338ebed7efa49e1461251375f370c18b036163'';$expectedReport=''b0886fc8a8c5a43d91a0d83c39b1e51be80d8bd137623925bcea4429a0b7d095'''
  $newPins='$expectedBytes='+[string]$e2eBytes+"L;`$expectedZip='$e2eHash';`$expectedReport='$e2eReportHash'"
  if(([regex]::Matches($scriptText,[regex]::Escape($oldPins))).Count -ne 1){throw 'synthetic end-to-end fixture could not bind exact recovery pins'}
  $childText=$scriptText.Replace($oldPins,$newPins);$childScript=Join-Path $base 'recovery-e2e-child.ps1'
  [IO.File]::WriteAllText($childScript,$childText,[Text.UTF8Encoding]::new($false))
  $e2eExport=Join-Path $base 'e2e-export';$runnerExe=(Get-Process -Id $PID).Path
  $childOutput=@(& $runnerExe -NoProfile -File $childScript -Mode Recover -HelperPath $helperPath -TempRoot $base -ArchiveDirectory $e2eInput -ExportRoot $e2eExport -PreflightOutcome success -DownloadOutcome success -ExpectedReportSha256 $e2eReportHash 2>&1)
  if($LASTEXITCODE -ne 0){throw ('synthetic recovery workflow process failed: '+($childOutput -join ' | '))}
  $childTextOutput=$childOutput -join [char]10
  foreach($requiredLine in @('ROOT_MANIFEST_FILES_VERIFIED=','HOSTED_REPORT_SHA256_MATCH=PASS','PHASE_A_RESULT=BLOCKED','RECOVERY_RESULT=PASS_WITH_LIMITATIONS','PHASE_B=NOT_RUN','PHASE_C=NOT_RUN')){if(-not$childTextOutput.Contains($requiredLine)){throw ('synthetic recovery workflow output missing '+$requiredLine)}}
  $e2eIndex=Get-Content -LiteralPath (Join-Path $e2eExport 'evidence/artifact-recovery-index.json') -Raw -Encoding utf8|ConvertFrom-Json -AsHashtable -Depth 60
  if($e2eIndex.root_manifest_files_verified -ne $e2eIndex.root_manifest_payload_files -or $e2eIndex.hosted_report_sha256_match -cne 'PASS' -or $e2eIndex.phase_a_result -cne 'BLOCKED'){throw 'synthetic recovery workflow index mismatch'}
  $e2eManifest=Get-Content -LiteralPath (Join-Path $e2eExport 'SHA256SUMS') -Encoding utf8
  foreach($entry in $e2eManifest){if($entry -notmatch '^([a-f0-9]{64})  ([^\\/].*)$'){throw 'synthetic recovery compact manifest syntax invalid'};$rel=$Matches[2];if($rel.Split('/') -contains '..'){throw 'synthetic recovery compact manifest path traversal'};$expectedEntryHash=$Matches[1];$payload=Join-Path $e2eExport $rel.Replace('/',[IO.Path]::DirectorySeparatorChar);if(-not(Test-Path -LiteralPath $payload -PathType Leaf) -or (Get-FileHash -LiteralPath $payload -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedEntryHash){throw ('synthetic recovery compact manifest mismatch: '+$rel)}}
  $passed.Add('end-to-end Recover mode verifies archive, nested payload manifest, phase evidence, hosted report, and compact export')|Out-Null
  R3-ExpectFailure {Expand-VerifiedArchive -ArchivePath $zip -ExpectedArchiveSha256 ('0'*64) -ManifestPath 'SHA256SUMS' -ExpectedManifestSha256 $mh -Destination (Join-Path $base 'wrong-hash') -MaximumArchiveBytes 20000000 -MaximumEntryBytes 1000000 -MaximumTotalBytes 5000000} 'wrong archive digest' $passed
  $bad=R3-NewZip $base 'incomplete' -incomplete;$bh=(Get-FileHash -LiteralPath $bad -Algorithm SHA256).Hash.ToLowerInvariant();$ba=[IO.Compression.ZipFile]::OpenRead($bad);try{$be=@($ba.Entries|Where-Object{$_.FullName -ceq 'SHA256SUMS'});$bs=$be[0].Open();try{$bmh=(Get-FileHash -InputStream $bs -Algorithm SHA256).Hash.ToLowerInvariant()}finally{$bs.Dispose()}}finally{$ba.Dispose()}
  R3-ExpectFailure {Expand-VerifiedArchive -ArchivePath $bad -ExpectedArchiveSha256 $bh -ManifestPath 'SHA256SUMS' -ExpectedManifestSha256 $bmh -Destination (Join-Path $base 'incomplete-out') -MaximumArchiveBytes 20000000 -MaximumEntryBytes 1000000 -MaximumTotalBytes 5000000} 'incomplete root manifest' $passed
  $missing=Join-Path $base 'missing-copy';Copy-Item -LiteralPath $dest -Destination $missing -Recurse -Force;Remove-Item -LiteralPath (Join-Path $missing 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt') -Force
  R3-ExpectFailure {R3-Summary $missing ('a'*64)} 'missing hosted report' $passed
  $schema=Join-Path $base 'schema-copy';Copy-Item -LiteralPath $dest -Destination $schema -Recurse -Force;$p=R3-Json (Join-Path $schema 'evidence/phase-a-corrective-24-result.json');$p.schema='wrong';R3-WriteUtf8 (Join-Path $schema 'evidence/phase-a-corrective-24-result.json') (ConvertTo-Json -InputObject $p -Depth 30)
  R3-ExpectFailure {R3-Summary $schema (Get-FileHash -LiteralPath (Join-Path $schema 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt') -Algorithm SHA256).Hash.ToLowerInvariant()} 'wrong JSON schema' $passed
  $unknown=Join-Path $base 'unknown-copy';Copy-Item -LiteralPath $dest -Destination $unknown -Recurse -Force;$g=R3-Json (Join-Path $unknown 'evidence/phase-a-readiness-gates.json');$g.system_dependency_closure.status='MYSTERY';R3-WriteUtf8 (Join-Path $unknown 'evidence/phase-a-readiness-gates.json') (ConvertTo-Json -InputObject $g -Depth 30)
  R3-ExpectFailure {R3-Summary $unknown (Get-FileHash -LiteralPath (Join-Path $unknown 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24.txt') -Algorithm SHA256).Hash.ToLowerInvariant()} 'unknown readiness status' $passed
  $blockedRoot=Join-Path $base 'blocked-export';New-Item -ItemType Directory -Path (Join-Path $blockedRoot 'evidence') -Force|Out-Null
  $bs=[ordered]@{source_run_id=51340804705;source_job_id=158611270395;source_commit='9f4a9490dbc9dceb909ac03759a01d7ac78614a7';source_artifact_id=17665958627;expected_zip_bytes=593930465;expected_zip_sha256=('c'*64);actual_zip_bytes='NOT_VERIFIED';actual_zip_sha256='NOT_VERIFIED';root_manifest_path='NOT_VERIFIED';root_manifest_sha256='NOT_VERIFIED';root_manifest_files_verified='NOT_VERIFIED';root_manifest_payload_files='NOT_VERIFIED';expanded_bytes='NOT_VERIFIED';hosted_report_expected_sha256=('d'*64);hosted_report_actual_sha256='NOT_PRODUCED';hosted_report_sha256_match='NOT_PRODUCED';phase_a_result='NOT_PRODUCED';phase_a_ready='NOT_PRODUCED';phase_a_counters=[ordered]@{};phase_a_strings=[ordered]@{};phase_a_blockers=@();readiness_blockers=@();readiness_gates=@();static_closure=[ordered]@{};recovery23_comparison='NOT_PRODUCED';source_files=[ordered]@{};self_tests='8/8 PASS';recovery_result='BLOCKED';recovery_blockers=[Collections.Generic.List[string]]::new();report_sha256='NOT_PRODUCED';phase_b='NOT_RUN';phase_c='NOT_RUN';r7_b04='PASS_WITH_LIMITATIONS';production_authorization='NOT_GRANTED'}
  $bs.recovery_blockers.Add('SYNTHETIC_EXCEPTION_PRESERVED')|Out-Null
  R3-WriteCompact $bs $blockedRoot|Out-Null
  $bl=@(Get-Content -LiteralPath (Join-Path $blockedRoot 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24_R3.txt'))
  if(@($bl|Where-Object{$_ -notmatch '^[A-Z0-9_]+=.+$'}).Count -or -not($bl -ccontains 'EXACT_REMAINING_BLOCKERS=SYNTHETIC_EXCEPTION_PRESERVED')){throw 'blocked exception output omitted or split a KEY=VALUE field'}
  $mls=@(Get-Content -LiteralPath (Join-Path $blockedRoot 'SHA256SUMS'));if($mls.Count -ne 3){throw 'blocked compact manifest coverage mismatch'}
  foreach($ml in $mls){if($ml -notmatch '^([a-f0-9]{64})  (.+)$'){throw 'blocked compact manifest syntax invalid'};$hash=$Matches[1];$relative=$Matches[2];$mp=Join-Path $blockedRoot $relative.Replace('/',[IO.Path]::DirectorySeparatorChar);if(-not(Test-Path -LiteralPath $mp -PathType Leaf) -or (Get-FileHash -LiteralPath $mp -Algorithm SHA256).Hash.ToLowerInvariant() -cne $hash){throw 'blocked compact manifest digest mismatch'}}
  $passed.Add('exception path writes complete KEY=VALUE report and verified compact manifest')|Out-Null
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
 R3-Line $lines 'REPORT_TYPE' 'FAST-SA01-ROUTE-A-PHASE-A-CORRECTIVE-24-R3-EVIDENCE'
 foreach($k in @('source_run_id','source_job_id','source_commit','source_artifact_id','expected_zip_bytes','expected_zip_sha256','actual_zip_bytes','actual_zip_sha256','root_manifest_path','root_manifest_sha256','root_manifest_files_verified','root_manifest_payload_files','expanded_bytes','hosted_report_expected_sha256','hosted_report_actual_sha256','hosted_report_sha256_match','phase_a_result','phase_a_ready','recovery_result')){R3-Line $lines ($k.ToUpperInvariant()) (R3-Optional $s $k)}
 foreach($k in @('api_set_contracts_total','api_set_contracts_resolved','api_set_contracts_unknown','required_imports_unresolved','delay_imports_unresolved','dependency_cycles_resolved','dependency_cycles_unknown')){R3-Line $lines ($k.ToUpperInvariant()) (R3-Optional (R3-Optional $s 'phase_a_counters') $k)}
 foreach($k in @('dependency_closure_result','windows_advisory_result','sdk_advisory_result','runtime_advisory_result','msrc_snapshot_freshness','msrc_revision_binding')){R3-Line $lines ($k.ToUpperInvariant()) (R3-Optional (R3-Optional $s 'phase_a_strings') $k)}
 $gateList=R3-Optional $s 'readiness_gates';$gateParts=[Collections.Generic.List[string]]::new();if($gateList -isnot [string] -or $gateList -cne 'NONE'){foreach($gateItem in @($gateList)){$gateParts.Add([string]$gateItem.name+':'+[string]$gateItem.status)|Out-Null}};$gateText=$gateParts -join ' | ';R3-Line $lines 'PHASE_A_READINESS_GATES' $gateText
 R3-Line $lines 'PHASE_A_READINESS_BLOCKERS' (R3-Optional $s 'readiness_blockers');R3-Line $lines 'PHASE_A_BLOCKERS' (R3-Optional $s 'phase_a_blockers');R3-Line $lines 'DEPENDENCY_CLOSURE_EDGES' (R3-Optional (R3-Optional $s 'static_closure') 'edge_count');R3-Line $lines 'DEPENDENCY_CLOSURE_UNBOUND_EDGES' (R3-Optional (R3-Optional $s 'static_closure') 'unbound_edge_count');R3-Line $lines 'DEPENDENCY_CLOSURE_API_SET_CONTRACTS' (R3-Optional (R3-Optional $s 'static_closure') 'api_set_contract_count');R3-Line $lines 'RECOVERY23_REFERENCE' 'APISET_TOTAL=612; EDGES=11536; CYCLES_RESOLVED=5; CYCLES_UNKNOWN=0; UNBOUND_EDGES=7602; CLOSURE=BLOCKED (historical recorded values)'
 R3-Line $lines 'EXACT_REMAINING_BLOCKERS' (R3-Optional $s 'recovery_blockers');R3-Line $lines 'RECOVERY23_COMPARISON' (R3-Optional $s 'recovery23_comparison');R3-Line $lines 'PHASE_B' (R3-Optional $s 'phase_b');R3-Line $lines 'PHASE_C' (R3-Optional $s 'phase_c');R3-Line $lines 'R7_B04' (R3-Optional $s 'r7_b04');R3-Line $lines 'PRODUCTION_AUTHORIZATION' (R3-Optional $s 'production_authorization')
 $report=Join-Path $root 'JARVIS_VERIFICATION_SA01_ROUTE_A_PHASE_A_CORRECTIVE_24_R3.txt';[IO.File]::WriteAllLines($report,$lines,[Text.UTF8Encoding]::new($false));$s['report_sha256']=(Get-FileHash -LiteralPath $report -Algorithm SHA256).Hash.ToLowerInvariant()
 $index=Join-Path (Join-Path $root 'evidence') 'artifact-recovery-index.json';[IO.File]::WriteAllText($index,(ConvertTo-Json -InputObject $s -Depth 50)+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
 $summary=[Collections.Generic.List[string]]::new();$summary.Add('# FAST-SA01 Route A Phase A R3 evidence recovery')|Out-Null;foreach($line in $lines){$summary.Add('- '+$line)|Out-Null};$summary.Add('REPORT_SHA256='+(R3-Optional $s 'report_sha256'))|Out-Null;[IO.File]::WriteAllLines((Join-Path $root 'SUMMARY.md'),$summary,[Text.UTF8Encoding]::new($false))
 $manifest=Join-Path $root 'SHA256SUMS';$rows=[Collections.Generic.List[string]]::new();Get-ChildItem -LiteralPath $root -File -Recurse -Force|ForEach-Object{if(($_.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){throw 'compact evidence reparse point rejected'};if([IO.Path]::GetFullPath($_.FullName) -cne [IO.Path]::GetFullPath($manifest)){$rel=$_.FullName.Substring($root.Length).TrimStart('\','/').Replace('\','/');$rows.Add(((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())+'  '+$rel)|Out-Null}};[IO.File]::WriteAllLines($manifest,$rows,[Text.UTF8Encoding]::new($false))
 foreach($line in $lines){Write-Output $line};Write-Output ('REPORT_SHA256='+(R3-Optional $s 'report_sha256'))
}
if($Mode -ceq 'SelfTest'){R3-SelfTest $TempRoot $PSCommandPath $HelperPath;exit 0}
$expectedBytes=593930465L;$expectedZip='d933b090e5198a99b61077a9b3338ebed7efa49e1461251375f370c18b036163';$expectedReport='b0886fc8a8c5a43d91a0d83c39b1e51be80d8bd137623925bcea4429a0b7d095'
$export=[IO.Path]::GetFullPath($ExportRoot);if(Test-Path -LiteralPath $export){throw 'compact export path already exists'};New-Item -ItemType Directory -Path (Join-Path $export 'evidence') -Force|Out-Null
$state=[ordered]@{source_run_id=51340804705;source_job_id=158611270395;source_commit='9f4a9490dbc9dceb909ac03759a01d7ac78614a7';source_artifact_id=17665958627;expected_zip_bytes=$expectedBytes;expected_zip_sha256=$expectedZip;actual_zip_bytes='NOT_VERIFIED';actual_zip_sha256='NOT_VERIFIED';root_manifest_path='NOT_VERIFIED';root_manifest_sha256='NOT_VERIFIED';root_manifest_files_verified='NOT_VERIFIED';root_manifest_payload_files='NOT_VERIFIED';expanded_bytes='NOT_VERIFIED';hosted_report_expected_sha256=$expectedReport;hosted_report_actual_sha256='NOT_PRODUCED';hosted_report_sha256_match='NOT_PRODUCED';phase_a_result='NOT_PRODUCED';phase_a_ready='NOT_PRODUCED';phase_a_counters=[ordered]@{};phase_a_strings=[ordered]@{};phase_a_blockers=@();readiness_blockers=@();readiness_gates=@();static_closure=[ordered]@{};recovery23_comparison='NOT_PRODUCED';source_files=[ordered]@{};self_tests=if($PreflightOutcome -ceq 'success'){'8/8 PASS'}else{'NOT_PASSED'};recovery_result='BLOCKED';recovery_blockers=[Collections.Generic.List[string]]::new();report_sha256='NOT_PRODUCED';phase_b='NOT_RUN';phase_c='NOT_RUN';r7_b04='PASS_WITH_LIMITATIONS';production_authorization='NOT_GRANTED'}
try{
 if($PreflightOutcome -cne 'success'){$state.recovery_blockers.Add('SYNTHETIC_TESTS_NOT_PASSED')|Out-Null}
 elseif($DownloadOutcome -cne 'success'){$state.recovery_blockers.Add('SOURCE_ARTIFACT_DOWNLOAD_NOT_COMPLETED')|Out-Null}
 else{
  $dir=[IO.Path]::GetFullPath($ArchiveDirectory);if(-not(Test-Path -LiteralPath $dir -PathType Container)){throw 'source artifact download directory missing'};$tempBase=[IO.Path]::GetFullPath($TempRoot).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar;$downloadItem=Get-Item -LiteralPath $dir -Force;if(($downloadItem.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0 -or -not$dir.StartsWith($tempBase,[StringComparison]::OrdinalIgnoreCase)){throw 'source download path reparse or scope check failed'}
  $zip=Resolve-ExpectedArtifactZip -Directory $dir -ExpectedSha256 $expectedZip -MaximumBytes $expectedBytes
  if($zip.Length -ne $expectedBytes){throw 'source ZIP byte count mismatch'};$state.actual_zip_bytes=[long]$zip.Length;$state.actual_zip_sha256=(Get-FileHash -LiteralPath $zip.FullName -Algorithm SHA256).Hash.ToLowerInvariant();if($state.actual_zip_sha256 -cne $expectedZip){throw 'source ZIP SHA-256 mismatch'}
  Add-Type -AssemblyName System.IO.Compression.FileSystem;$a=[IO.Compression.ZipFile]::OpenRead($zip.FullName)
  try{$m=@($a.Entries|Where-Object{$_.FullName -ceq 'SHA256SUMS'});if($m.Count -ne 1 -or $m[0].Length -gt 1000000L){throw 'root SHA256SUMS missing, ambiguous, or oversized'};$stream=$m[0].Open();try{$mh=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant()}finally{$stream.Dispose()}}finally{$a.Dispose()}
  if($mh -notmatch '^[a-f0-9]{64}$'){throw 'root manifest digest invalid'};$dest=Join-Path $TempRoot ('sa01-r3-verified-'+[guid]::NewGuid().ToString('N'))
  $x=Expand-VerifiedArchive -ArchivePath $zip.FullName -ExpectedArchiveSha256 $expectedZip -ManifestPath 'SHA256SUMS' -ExpectedManifestSha256 $mh -Destination $dest -MaximumArchiveBytes $expectedBytes -MaximumEntryBytes 100000000L -MaximumTotalBytes 700000000L
  foreach($n in @('Result','ArchivePath','ArchiveSha256','ArchiveBytes','ManifestPath','ManifestSha256','ManifestPathBase','PayloadFiles','VerifiedFiles','EntryCount','ExpandedBytes','Destination')){if(-not$x.PSObject.Properties[$n]){throw ('archive helper result property missing: '+$n)}}
  foreach($n in @('ArchivePath','ArchiveSha256','ManifestPath','ManifestSha256','ManifestPathBase','Destination')){if($x.$n -isnot [string]){throw ('archive helper result property type invalid: '+$n)}}
  if($x.Result -isnot [string]){throw 'archive helper Result type invalid'};if($x.ArchiveBytes -isnot [long] -or $x.ExpandedBytes -isnot [long]){throw 'archive helper Int64 property type invalid'};foreach($n in @('PayloadFiles','VerifiedFiles','EntryCount')){if($x.$n -isnot [int]){throw ('archive helper Int32 property type invalid: '+$n)}}
  if($x.Result -cne 'PASS' -or $x.ArchiveSha256 -cne $expectedZip -or [long]$x.ArchiveBytes -ne $expectedBytes -or $x.ManifestPath -cne 'SHA256SUMS' -or $x.ManifestSha256 -cne $mh -or $x.ManifestPathBase -cne 'archive-root' -or [long]$x.PayloadFiles -ne [long]$x.VerifiedFiles){throw 'archive helper result failed closed validation'}
  $state.root_manifest_path=[string]$x.ManifestPath;$state.root_manifest_sha256=[string]$x.ManifestSha256;$state.root_manifest_files_verified=[long]$x.VerifiedFiles;$state.root_manifest_payload_files=[long]$x.PayloadFiles;$state.expanded_bytes=[long]$x.ExpandedBytes
  $s=R3-Summary $dest $expectedReport;$state.hosted_report_actual_sha256=(R3-Optional $s 'report_sha256');$state.hosted_report_sha256_match='PASS';$state.phase_a_result=$s.phase_result;$state.phase_a_ready=$s.phase_ready;$state.phase_a_counters=$s.phase_counters;$state.phase_a_strings=$s.phase_strings;$state.phase_a_blockers=$s.phase_blockers;$state.readiness_blockers=$s.readiness_blockers;$state.readiness_gates=$s.gates;$state.static_closure=$s.closure;$state.recovery23_comparison=('CURRENT_SCHEMA=sa01-static-dependency-closure-v3; CURRENT_APISET='+$s.closure.api_set_contract_count+'; CURRENT_EDGES='+$s.closure.edge_count+'; CURRENT_CYCLES_RESOLVED='+$s.closure.resolved_dependency_cycle_count+'; CURRENT_CYCLES_UNKNOWN='+$s.closure.unknown_dependency_cycle_count+'; CURRENT_UNBOUND_EDGES='+$s.closure.unbound_edge_count+'; Recovery-23 remains historical-only; no acceptance status change')
  foreach($relative in $s.files.Keys){$src=Join-Path $dest $relative.Replace('/',[IO.Path]::DirectorySeparatorChar);$dst=Join-Path $export $relative.Replace('/',[IO.Path]::DirectorySeparatorChar);$parent=Split-Path -Parent $dst;if(-not(Test-Path -LiteralPath $parent -PathType Container)){New-Item -ItemType Directory -Path $parent -Force|Out-Null};[IO.File]::Copy($src,$dst,$false);$state.source_files[$relative]=$s.files[$relative]}
  $state.recovery_result='PASS_WITH_LIMITATIONS';if(-not$s.phase_ready){$state.recovery_blockers.Add('PHASE_A_REMAINS_BLOCKED; no requalification performed')|Out-Null}
  foreach($g in $s.gates){if($g.status -cne 'PASS'){$state.recovery_blockers.Add(('READINESS_GATE '+$g.name+'='+$g.status))|Out-Null}}
  foreach($b in $s.phase_blockers){$state.recovery_blockers.Add(('PHASE_A_BLOCKER '+$b))|Out-Null}
 }
}catch{$state.recovery_result='BLOCKED';$state.recovery_blockers.Add('RECOVERY_BLOCKER: '+$_.Exception.GetType().Name+': '+$_.Exception.Message)|Out-Null}
R3-WriteCompact $state $export
exit 0
