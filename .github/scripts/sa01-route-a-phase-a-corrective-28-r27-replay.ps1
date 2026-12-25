param(
 [Parameter(Mandatory)][string]$FullArchive,
 [Parameter(Mandatory)][string]$CompactArchive,
 [Parameter(Mandatory)][string]$WorkDirectory,
 [Parameter(Mandatory)][string]$OutputPath
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'sa01-sign-tool-route-a-run.ps1')
if(Test-Path -LiteralPath $WorkDirectory){throw 'replay work directory already exists'}
New-Item -ItemType Directory -Path $WorkDirectory|Out-Null
$full=Expand-VerifiedArchive -ArchivePath $FullArchive -ExpectedArchiveSha256 'e6ec4a38bbe65ebb3d226835edbd11bc38e4fdf0a47e75e8bdd344626367454f' -ManifestPath 'SHA256SUMS' -ExpectedManifestSha256 '695e5995034e219ef6ab1784b258852b7a37dabaa7ef9950cdaa0eec7b6db272' -Destination (Join-Path $WorkDirectory 'full') -MaximumArchiveBytes 50000000 -MaximumEntryBytes 100000000 -MaximumTotalBytes 750000000
$compact=Expand-VerifiedArchive -ArchivePath $CompactArchive -ExpectedArchiveSha256 '4c0c4db920a5b00c6ad08adaef4e20b06fe95f7ecd53ba8b553c17e9f2bb384e' -ManifestPath 'SHA256SUMS' -ExpectedManifestSha256 'ef08e0b7019a51b08c07b42406fe0f513a2a54c3331bfb298ff5d2cea154c0eb' -Destination (Join-Path $WorkDirectory 'compact') -MaximumArchiveBytes 200000 -MaximumEntryBytes 15000000 -MaximumTotalBytes 20000000
if($full.Result -cne 'PASS' -or $full.VerifiedFiles -ne 350 -or $compact.Result -cne 'PASS' -or $compact.VerifiedFiles -ne 2){throw 'R27 archive verification failed'}
$root=Join-Path $WorkDirectory 'full/evidence'
$manifestEntries=@{}
foreach($line in [IO.File]::ReadAllLines((Join-Path $WorkDirectory 'full/SHA256SUMS'))){if($line -cnotmatch '^([a-f0-9]{64})  (.+)$'){throw 'R27 manifest line invalid'};$name=$Matches[2];if($manifestEntries.ContainsKey($name)){throw 'R27 manifest duplicate'};$manifestEntries[$name]=$Matches[1]}
$replay=Join-Path $WorkDirectory 'replay'
$nested=Join-Path $replay 'input-run24-baseline/evidence'
New-Item -ItemType Directory -Path $nested -Force|Out-Null
$sourceNested=Join-Path $root 'input-run24-baseline/evidence'
foreach($f in @('SHA256SUMS','windows-kb5126655-support.html','windows-kb5126655-catalog.html','windows-kb5133464-support.html','windows-kb5133464-catalog.html','windows-kb5122882-support.html','windows-kb5122882-catalog.html','windows-kb5131090-support.html','windows-kb5131090-catalog.html')){
 Copy-Item -LiteralPath (Join-Path $sourceNested $f) -Destination (Join-Path $nested $f)
}
# Offline replay uses only bytes verified by the R27 archive manifest.
# No historical response is eligible for current advisory freshness.
function Get-RouteAHttpText {
 param([string]$Uri,[string]$Name,[string]$Destination,[int]$MaximumBytes)
 $u=[uri]$Uri
 if($u.Scheme -cne 'https' -or $u.Host -cnotin @('support.microsoft.com','www.catalog.update.microsoft.com')){throw 'replay source host rejected'}
 $leaf=Split-Path -Leaf $Destination
 if($leaf -notmatch '^kb\d{6,8}-(support|catalog)\.html$'){throw 'replay source filename rejected'}
 $source=Join-Path $root $leaf
 if(-not(Test-Path -LiteralPath $source -PathType Leaf)){throw ('R27_SOURCE_NOT_RETAINED:'+ $leaf)}
 $key='evidence/'+$leaf
 if(-not $manifestEntries.ContainsKey($key) -or ((Get-Item -LiteralPath $source -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw ('R27 source manifest binding missing: '+$leaf)}
 $bytes=[IO.File]::ReadAllBytes($source)
 $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
 if($sha -cne $manifestEntries[$key]){throw ('R27 source digest mismatch: '+$leaf)}
 [IO.File]::WriteAllBytes($Destination,$bytes)
 [pscustomobject]@{Uri=$Uri;FinalHost=$u.Host;Text=[Text.Encoding]::UTF8.GetString($bytes);Sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant();Path=$Destination;Bytes=$bytes.Length;SourceMode='PINNED_R27_REPLAY';StatusCode=200}
}
$releasePath=Join-Path $root 'windows-server-release-info.html'
$releaseHash=(Get-FileHash -LiteralPath $releasePath -Algorithm SHA256).Hash.ToLowerInvariant()
$rows=@(Get-WindowsServer2022ReleaseRows -Html ([IO.File]::ReadAllText($releasePath)) -SourceSha256 $releaseHash)
$policyPath=Join-Path $root 'windows-cumulative-policy.html'
$policyHash=(Get-FileHash -LiteralPath $policyPath -Algorithm SHA256).Hash.ToLowerInvariant()
$policy=Get-Sa01WindowsCumulativePolicy -Snapshot @{Uri='https://learn.microsoft.com/en-us/windows/deployment/update/servicing-stack-updates';FinalHost='learn.microsoft.com';StatusCode=200;Sha256=$policyHash;Text=[IO.File]::ReadAllText($policyPath)}
foreach($r in $rows){$r|Add-Member -NotePropertyName cumulative_policy -NotePropertyValue $policy}
$admission=[IO.File]::ReadAllText((Join-Path $root 'phase-a-static-admission.json'))|ConvertFrom-Json -AsHashtable -Depth 100
$original=@($admission.msrc.windows_advisory_assessment.assessment|Where-Object {$_.status -ceq 'UNKNOWN'})
$cache=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase)
$assessed=[Collections.Generic.List[object]]::new()
foreach($item in $admission.msrc.document_assessments){
 $path=Join-Path $root ('msrc-cvrf-'+$item.document_id+'.xml')
 if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $item.source_sha256){throw ('CVRF digest mismatch '+$item.document_id)}
 $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
 $reader=[Xml.XmlReader]::Create($path,$settings)
 try{$doc=[Xml.XmlDocument]::new();$doc.XmlResolver=$null;$doc.Load($reader)}finally{$reader.Dispose()}
 $nodes=@($doc.SelectNodes("//*[local-name()='ProductTree']//*[local-name()='FullProductName']"))
 $ids=@($nodes|Where-Object {([string]$_.InnerText).Trim() -ceq 'Windows Server 2022'}|ForEach-Object {[string]$_.GetAttribute('ProductID')}|Where-Object {$_}|Sort-Object -Unique)
 $family=@($nodes|Where-Object {([string]$_.InnerText) -match '(?i)\bWindows Server 2022\b'})
 if($nodes.Count -eq 0 -or @($nodes|Where-Object {[string]::IsNullOrWhiteSpace([string]$_.InnerText) -or [string]::IsNullOrWhiteSpace([string]$_.GetAttribute('ProductID'))}).Count -gt 0){
   $result=New-Sa01BlockedMsrcComponentResult -ComponentId 'Windows Server 2022' -Version '20348.6019' -DocumentId $item.document_id -SourceSha256 $item.source_sha256 -Reason 'Windows CVRF document assessment blocked: CVRF ProductTree is missing, malformed, or not bound to the authenticated revision'
 }elseif($ids.Count -eq 0 -and $family.Count -eq 0){
   $result=New-Sa01AbsentMsrcComponentResult -ComponentId 'Windows Server 2022' -Version '20348.6019' -DocumentId $item.document_id -SourceSha256 $item.source_sha256 -Reason 'authenticated complete CVRF ProductTree contains no Windows Server 2022 product family'
 }elseif($ids.Count -ne 1){
   $result=New-Sa01BlockedMsrcComponentResult -ComponentId 'Windows Server 2022' -Version '20348.6019' -DocumentId $item.document_id -SourceSha256 $item.source_sha256 -Reason 'exact Windows Server 2022 CVRF ProductID is missing or ambiguous'
 }else{
 $result=Get-Sa01WindowsAdvisoryEvidence -Document $doc -SourceSha256 $item.source_sha256 -SourceAgeMinutes 0 -Build '20348.6019' -InstalledKb 'KB5143584' -EvidenceDirectory $replay -WindowsReleaseRows $rows -ReleaseHistorySha256 $releaseHash -KbEvidenceCache $cache
 }
 foreach($row in @($result.assessment)){$assessed.Add([pscustomobject]@{document_id=$item.document_id;advisory_id=$row.advisory_id;status=$row.status;rationale=$row.rationale;required_fix_ids=if($row.PSObject.Properties['required_fix_ids']){@($row.required_fix_ids)}else{@()}})|Out-Null}
 $doc=$null
}
$oldPathRows=@($original|Where-Object {$_.rationale -ceq 'no complete remediation group has an authenticated installed cumulative-fix path'})
$byKey=@{};foreach($r in $assessed){$key=$r.document_id+'|'+$r.advisory_id;if(-not $byKey.ContainsKey($key)){$byKey[$key]=[Collections.Generic.List[object]]::new()};$byKey[$key].Add($r)}
$pathDisposition=@(foreach($r in $oldPathRows){$key=$r.document_id+'|'+$r.advisory_id;$matches=@($byKey[$key]|Where-Object {$_.required_fix_ids -contains $r.required_fix_ids[0]});if($matches.Count -eq 1){[pscustomobject]@{document_id=$r.document_id;advisory_id=$r.advisory_id;required_fix_ids=@($r.required_fix_ids);status=$matches[0].status;rationale=$matches[0].rationale}}else{[pscustomobject]@{document_id=$r.document_id;advisory_id=$r.advisory_id;required_fix_ids=@($r.required_fix_ids);status='UNKNOWN';rationale='historical row binding absent or ambiguous'}}})
$unknown=@($assessed|Where-Object status -ceq 'UNKNOWN')
$sourceRows=@(foreach($k in @($cache.Keys|Sort-Object)){$cache[$k]})
$failures=@($sourceRows|Where-Object {$null -ne $_.failure})
$expectedSpecial=@('KB5012170','KB5026456','KB5042322','KB5046399')
$unresolvedPath=@($pathDisposition|Where-Object status -cne 'FIXED')
if($unresolvedPath.Count -ne 4){throw 'unexpected R27 cumulative path unresolved count'}
foreach($kb in $expectedSpecial){if(@($unresolvedPath|Where-Object {$_.required_fix_ids -contains $kb}).Count -ne 1){throw ('unexpected R27 unresolved KB '+$kb)}}
$noKbRows=@($original|Where-Object {$_.rationale -ceq 'no CVRF remediation KB is mapped to exact product'})
if($noKbRows.Count -ne 73){throw 'unexpected R27 no-KB baseline count'}
$noKbReplay=@(foreach($r in $noKbRows){
 $key=$r.document_id+'|'+$r.advisory_id;$matches=@($byKey[$key])
 if($matches.Count -eq 1){[pscustomobject]@{document_id=$r.document_id;advisory_id=$r.advisory_id;status=$matches[0].status;rationale=$matches[0].rationale;required_fix_ids=$matches[0].required_fix_ids}}
 else{[pscustomobject]@{document_id=$r.document_id;advisory_id=$r.advisory_id;status='UNKNOWN';rationale='historical row binding absent or ambiguous';required_fix_ids=@()}}
})
$legacyPath=Join-Path $root 'msrc-cvrf-2017-May-B.xml'
$legacy=[xml][IO.File]::ReadAllText($legacyPath)
$legacyEvidence=[ordered]@{source_sha256=(Get-FileHash -LiteralPath $legacyPath -Algorithm SHA256).Hash.ToLowerInvariant();product_count=@($legacy.SelectNodes("//*[local-name()='ProductTree']//*[local-name()='FullProductName']")).Count;vulnerability_count=@($legacy.SelectNodes("//*[local-name()='Vulnerability']")).Count;disposition='UNKNOWN_NO_PRODUCT_BINDING'}
$specialEvidence=@(foreach($r in $unresolvedPath){
 $path=Join-Path $root ('msrc-cvrf-'+$r.document_id+'.xml');$d=[xml][IO.File]::ReadAllText($path)
 $v=@($d.SelectNodes("//*[local-name()='Vulnerability']")|Where-Object {[string]$_.SelectSingleNode("./*[local-name()='CVE']").InnerText -ceq $r.advisory_id})
 if($v.Count -ne 1){throw 'special CVRF identity ambiguous'}
 $productIds=@($d.SelectNodes("//*[local-name()='ProductTree']//*[local-name()='FullProductName']")|Where-Object {([string]$_.InnerText).Trim() -ceq 'Windows Server 2022'}|ForEach-Object {$_.GetAttribute('ProductID')}|Sort-Object -Unique)
 $fix=@($v[0].SelectNodes("./*[local-name()='Remediations']/*[local-name()='Remediation']")|Where-Object {$_.GetAttribute('Type') -ceq 'Vendor Fix' -and @($_.SelectNodes("./*[local-name()='ProductID']")|Where-Object {$_.InnerText -in $productIds}).Count -gt 0 -and @(Get-Sa01CvrfRemediationKbIds $_ | Where-Object {$_ -in $r.required_fix_ids}).Count -gt 0})
 if($fix.Count -ne 1){throw 'special CVRF remediation ambiguous'}
 $f=$fix[0]
 [ordered]@{document_id=$r.document_id;advisory_id=$r.advisory_id;required_fix_ids=$r.required_fix_ids;status=$r.status;source_sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant();subtype=[string]$f.SelectSingleNode("./*[local-name()='SubType']").InnerText;fixed_build=[string]$f.SelectSingleNode("./*[local-name()='FixedBuild']").InnerText;url=[string]$f.SelectSingleNode("./*[local-name()='URL']").InnerText;supersedence=[string](Get-Sa01FieldValue @{value=if($f.SelectSingleNode("./*[local-name()='Supercedence']")){$f.SelectSingleNode("./*[local-name()='Supercedence']").InnerText}else{''}} 'value' '')}
})
$report=[ordered]@{schema='sa01-r28-r27-offline-replay-v1';scope='HISTORICAL_REGRESSION_ONLY_NOT_CURRENT_CLEARANCE';full_manifest_files=$full.VerifiedFiles;compact_manifest_files=$compact.VerifiedFiles;original_unknown=$original.Count;original_cumulative_path_unknown=$oldPathRows.Count;no_kb_replay=@($noKbReplay);special_remediation_evidence=@($specialEvidence);legacy_2017_may_b=$legacyEvidence;cumulative_path_replay=@($pathDisposition);current_replay_unknown=@($unknown);replay_status_counts=@($assessed|Group-Object status|ForEach-Object{@{status=$_.Name;count=$_.Count}});kb_source_failures=$failures;evidence_rows=@($sourceRows|Where-Object {$null -eq $_.failure});freshness_claim='NOT_MADE'}
[IO.File]::WriteAllText($OutputPath,(ConvertTo-Json -InputObject $report -Depth 40 -Compress),[Text.UTF8Encoding]::new($false))
"R27_FULL_MANIFEST=$($full.VerifiedFiles)/350"
"R27_COMPACT_MANIFEST=$($compact.VerifiedFiles)/2"
"R27_CUMULATIVE_PATH_ROWS=$($oldPathRows.Count)"
"R27_CUMULATIVE_PATH_FIXED=$(@($pathDisposition|Where-Object status -ceq 'FIXED').Count)"
"R27_REPLAY_UNKNOWN=$($unknown.Count)"
"R27_KB_SOURCE_FAILURES=$($failures.Count)"
"R27_REPLAY_SHA256=$((Get-FileHash -LiteralPath $OutputPath -Algorithm SHA256).Hash.ToLowerInvariant())"
if($oldPathRows.Count -ne 2929){throw 'R27 cumulative path baseline differs'}
