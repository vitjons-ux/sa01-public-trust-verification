param([Parameter(Mandatory=$true)][string]$Run22EvidenceDirectory)
$ErrorActionPreference='Stop'
$tests=0
function Assert-True([string]$Name,[bool]$Condition){if(-not $Condition){throw ('FAILED: '+$Name)};$script:tests++;Write-Output ('PASS: '+$Name)}
$repoRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
. (Join-Path $repoRoot '.github/scripts/sa01-r7-b04-v03-classifier.ps1')
$evidenceRoot=[IO.Path]::GetFullPath($Run22EvidenceDirectory)
foreach($name in @('v02-result.json','v03-stdout.txt','v03-stderr.txt','v03-sdk-selection.txt')){if(-not(Test-Path -LiteralPath (Join-Path $evidenceRoot $name) -PathType Leaf)){throw ('Run 22 replay input missing: '+$name)}}
$v02=Get-Content -LiteralPath (Join-Path $evidenceRoot 'v02-result.json') -Raw|ConvertFrom-Json -ErrorAction Stop
$stdout=Get-Content -LiteralPath (Join-Path $evidenceRoot 'v03-stdout.txt') -Raw
$stderr=Get-Content -LiteralPath (Join-Path $evidenceRoot 'v03-stderr.txt') -Raw
$stdoutHash=(Get-FileHash -LiteralPath (Join-Path $evidenceRoot 'v03-stdout.txt') -Algorithm SHA256).Hash.ToLowerInvariant();$stderrBytes=(Get-Item -LiteralPath (Join-Path $evidenceRoot 'v03-stderr.txt')).Length
if($stdoutHash -cne '88f44783e960d0de01c3173f332706cbd7fcb6fbe635e5d625ec10af57ed7a22' -or $stderrBytes -ne 0 -or (Get-Item -LiteralPath (Join-Path $evidenceRoot 'v03-stdout.txt')).Length -ne 8731){throw 'Pinned Run 22 stdout/stderr size or SHA-256 mismatch'}
$script:expectedId='Microsoft.Windows.SDK.BuildTools';$script:expectedVersion='10.0.26100.9457';$script:expectedBytes=22749607L;$script:expectedSha='4c2e0d85f3490e7f7c065c35b4c47fe913b1bc9627e9711ae349b2cdc7edc791'
function Invoke-TestClassifier {
  param([object]$V02=$script:v02,[string]$Text=$script:stdout,[string]$ErrorText='',[int]$Code=0,[string]$Mode='online',[string]$Id=$script:expectedId,[string]$Version=$script:expectedVersion,[long]$Bytes=$script:expectedBytes,[string]$Sha=$script:expectedSha)
  Get-NuGetV03Evidence -V02 $V02 -PackageBytes $Bytes -PackageSha256 $Sha -ExitCode $Code -Stdout $Text -Stderr $ErrorText -RevocationMode $Mode -ExpectedPackageId $Id -ExpectedPackageVersion $Version -ExpectedPackageBytes $script:expectedBytes -ExpectedPackageSha256 $script:expectedSha
}
$baseline=Invoke-TestClassifier -ErrorText $stderr
Assert-True 'real Run 22 stdout is pinned and stderr is empty' ($stdoutHash -ceq '88f44783e960d0de01c3173f332706cbd7fcb6fbe635e5d625ec10af57ed7a22' -and $stderrBytes -eq 0)
Assert-True 'real Run 22 replay identifies exact package and both signature roles' ($baseline.result -ceq 'PASS_WITH_LIMITATIONS' -and $baseline.signature_blocks.Count -eq 2 -and $baseline.cli_success -ceq 'PASS')
Assert-True 'real Run 22 replay passes all 17 separately named controls' (@($baseline.controls.Values|Where-Object{$_ -cne 'PASS'}).Count -eq 0 -and $baseline.controls.Count -eq 17)
Assert-True 'Run 22 authority pins match without being labeled independent roots' ($baseline.signer_identity_pins.author_match -and $baseline.signer_identity_pins.repository_match -and $baseline.signer_identity_pins.interpretation -match 'not independent trust anchors')
Assert-True 'Run 22 contains separate author and repository timestamps and TSA chains' ($baseline.signature_blocks[0].timestamp_value -and $baseline.signature_blocks[1].timestamp_value -and $baseline.chains.author_tsa -and $baseline.chains.repository_tsa)
Assert-True 'Run 22 revocation result uses online verification and clean diagnostics, not URLs alone' ($baseline.controls.revocation_author -ceq 'PASS' -and $baseline.revocation.mode -ceq 'online' -and $baseline.revocation.cli_diagnostics_clear -and $baseline.revocation.urls_present.author_signer)
$wrongId=Invoke-TestClassifier -Id 'Microsoft.Windows.SDK.BuildTools.Evil'
Assert-True 'wrong package ID is blocked' ($wrongId.result -ceq 'BLOCKED_PENDING_EVIDENCE')
$wrongVersion=Invoke-TestClassifier -Version '10.0.26100.9456'
Assert-True 'wrong package version is blocked' ($wrongVersion.result -ceq 'BLOCKED_PENDING_EVIDENCE')
$nonzero=Invoke-TestClassifier -Code 1
Assert-True 'nonzero exit code is blocked' ($nonzero.result -ceq 'BLOCKED_PENDING_EVIDENCE')
$warning=Invoke-TestClassifier -Text ($stdout+[Environment]::NewLine+'Warning: synthetic advisory warning')
Assert-True 'success line with warning is blocked' ($warning.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $warning.warning_or_error_count -gt 0)
$errorOutput=Invoke-TestClassifier -Text ($stdout+[Environment]::NewLine+'Error: synthetic verification error')
Assert-True 'success line with error is blocked' ($errorOutput.result -ceq 'BLOCKED_PENDING_EVIDENCE')
$repoAt=$stdout.IndexOf("Signature type: Repository",[StringComparison]::Ordinal)
$authorAt=$stdout.IndexOf("Signature type: Author",[StringComparison]::Ordinal)
$successAt=$stdout.IndexOf("Successfully verified package",[StringComparison]::Ordinal)
if($authorAt -lt 0 -or $repoAt -lt 0 -or $successAt -lt 0){throw 'Run 22 role block boundaries missing'}
$withoutAuthor=$stdout.Remove($authorAt,$repoAt-$authorAt)
$missingAuthor=Invoke-TestClassifier -Text $withoutAuthor
Assert-True 'missing Author record is blocked' ($missingAuthor.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $missingAuthor.controls.author_signature_valid -ceq 'BLOCKED')
$withoutRepository=$stdout.Remove($repoAt,$successAt-$repoAt)
$missingRepository=Invoke-TestClassifier -Text $withoutRepository
Assert-True 'missing Repository countersignature is blocked' ($missingRepository.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $missingRepository.controls.repository_countersignature_valid -ceq 'BLOCKED')
$wrongFingerprint=$stdout.Replace('9A1B131BEE0605433056A4EA3815478A8E177961A968C6C0027C1093D1FEB630',('A'*64))
$badFingerprint=Invoke-TestClassifier -Text $wrongFingerprint
Assert-True 'wrong author leaf fingerprint is blocked' ($badFingerprint.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $badFingerprint.controls.author_authority -ceq 'BLOCKED')
$wrongPublisher=$stdout.Replace('CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US','CN=Example Publisher, O=Example Publisher, C=US')
$badPublisher=Invoke-TestClassifier -Text $wrongPublisher
Assert-True 'publisher substitution is blocked' ($badPublisher.result -ceq 'BLOCKED_PENDING_EVIDENCE')
$missingTimestamp=$stdout.Replace('Timestamp: 10/28/2026 5:39:36 PM','')
$noAuthorTimestamp=Invoke-TestClassifier -Text $missingTimestamp
Assert-True 'missing author timestamp is blocked' ($noAuthorTimestamp.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $noAuthorTimestamp.controls.author_rfc3161_timestamp -ceq 'BLOCKED')
$badImprint=Invoke-TestClassifier -Text ($stdout+[Environment]::NewLine+'Error: RFC3161 message imprint did not match the signature value')
Assert-True 'failed RFC3161 message-imprint verification is blocked' ($badImprint.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $badImprint.controls.timestamp_message_imprint_binding -ceq 'BLOCKED')
$badEku=Invoke-TestClassifier -Text ($stdout+[Environment]::NewLine+'Error: certificate does not satisfy the required application policy EKU')
Assert-True 'invalid EKU result is blocked' ($badEku.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $badEku.controls.code_signing_eku -ceq 'BLOCKED')
$badChain=$stdout.Replace('552F7BDCF1A7AF9E6CE672017F4F12ABF77240C78E761AC203D1D9D20AC89988',('0'*64))
$incompleteChain=Invoke-TestClassifier -Text $badChain
Assert-True 'wrong or incomplete signer chain root is blocked' ($incompleteChain.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $incompleteChain.controls.author_certificate_chain -ceq 'BLOCKED')
$revoked=Invoke-TestClassifier -Text ($stdout+[Environment]::NewLine+'Error: certificate is revoked')
Assert-True 'revoked certificate is blocked' ($revoked.result -ceq 'BLOCKED_PENDING_EVIDENCE')
$unknown=Invoke-TestClassifier -Text ($stdout+[Environment]::NewLine+'warning NU3042: revocation status is unknown')
Assert-True 'unknown revocation status is blocked' ($unknown.result -ceq 'BLOCKED_PENDING_EVIDENCE')
$offline=Invoke-TestClassifier -Mode 'offline'
Assert-True 'offline revocation mode is blocked' ($offline.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $offline.controls.revocation_author -ceq 'BLOCKED')
$urlsOnlyText=$stdout.Replace("Successfully verified package 'Microsoft.Windows.SDK.BuildTools.10.0.26100.9457'.",'')
$urlsOnly=Invoke-TestClassifier -Text $urlsOnlyText
Assert-True 'CRL and OCSP URLs without exact successful verification are not revocation PASS' ($urlsOnly.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $urlsOnly.revocation.urls_present.author_signer -and $urlsOnly.controls.revocation_author -ceq 'BLOCKED')
$onePath=Invoke-TestClassifier -Text $withoutRepository
Assert-True 'one verified signer path without the other required role remains blocked' ($onePath.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $onePath.controls.revocation_repository -ceq 'BLOCKED' -and $onePath.controls.revocation_author -ceq 'BLOCKED')
$stderrCase=Invoke-TestClassifier -ErrorText "`n"
Assert-True 'nonempty stderr blocks even when CLI stdout appears successful' ($stderrCase.result -ceq 'BLOCKED_PENDING_EVIDENCE')
$shaMismatch=Invoke-TestClassifier -Sha ('0'*64)
Assert-True 'package digest mismatch blocks V-03' ($shaMismatch.result -ceq 'BLOCKED_PENDING_EVIDENCE')
$duplicateTimestampText=$stdout.Replace('Timestamp: 10/28/2026 5:39:36 PM',"Timestamp: 10/28/2026 5:39:36 PM`r`nTimestamp: 10/28/2026 5:39:36 PM")
$duplicateTimestamp=Invoke-TestClassifier -Text $duplicateTimestampText
Assert-True 'duplicate RFC3161 timestamp field blocks that signature' ($duplicateTimestamp.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $duplicateTimestamp.controls.author_rfc3161_timestamp -ceq 'BLOCKED')
$duplicateServiceIndexText=$stdout.Replace('Service index: https://api.nuget.org/v3/index.json',"Service index: https://api.nuget.org/v3/index.json`r`nService index: https://api.nuget.org/v3/index.json")
$duplicateServiceIndex=Invoke-TestClassifier -Text $duplicateServiceIndexText
Assert-True 'duplicate repository service index field blocks authority' ($duplicateServiceIndex.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $duplicateServiceIndex.controls.repository_authority -ceq 'BLOCKED')
$duplicateOwnersText=$stdout.Replace('Owners: Microsoft, WindowsSDK',"Owners: Microsoft, WindowsSDK`r`nOwners: Microsoft, WindowsSDK")
$duplicateOwners=Invoke-TestClassifier -Text $duplicateOwnersText
Assert-True 'duplicate repository owners field blocks authority' ($duplicateOwners.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $duplicateOwners.controls.repository_authority -ceq 'BLOCKED')
$duplicateAuthorSubjectText=$stdout.Replace('Subject Name: CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US',"Subject Name: CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US`r`nSubject Name: CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",1)
$duplicateAuthorSubject=Invoke-TestClassifier -Text $duplicateAuthorSubjectText
Assert-True 'duplicate author leaf certificate field blocks identity' ($duplicateAuthorSubject.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $duplicateAuthorSubject.controls.author_certificate_chain -ceq 'BLOCKED')
$duplicateSignatureBlock=$stdout.Replace('Signature type: Author',"Signature type: Author`r`nSignature type: Author",1)
$duplicateSignature=Invoke-TestClassifier -Text $duplicateSignatureBlock
Assert-True 'duplicate Author signature block blocks exact signature set' ($duplicateSignature.result -ceq 'BLOCKED_PENDING_EVIDENCE' -and $duplicateSignature.controls.author_signature_valid -ceq 'BLOCKED')
"V03_CLASSIFIER_TESTS=$tests"
