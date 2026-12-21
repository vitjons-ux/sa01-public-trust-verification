function New-NuGetV03CertificateRecord {
  [ordered]@{subject='';sha256='';issued_by='';valid_from='';crl_urls=@();ocsp_urls=@();field_counts=[ordered]@{subject=0;sha256=0;issued_by=0;valid_from=0}}
}

function ConvertFrom-NuGetVerifyDiagnostic {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][AllowEmptyString()][string]$Text)
  $blocks=[Collections.Generic.List[object]]::new()
  $diagnostics=[Collections.Generic.List[string]]::new()
  $current=$null;$section='';$activeCertificate=$null;$activeChain=$null
  foreach($rawLine in ($Text -split "`r?`n")){
    $line=[string]$rawLine
    if($line -match '^\s*Signature type:\s*(?<type>\S+)\s*$'){
      $current=[ordered]@{signature_type=$Matches.type;signer=(New-NuGetV03CertificateRecord);signer_chain=@();timestamp_value='';timestamp_count=0;tsa=(New-NuGetV03CertificateRecord);tsa_chain=@();service_index='';service_index_count=0;owners=@();owners_count=0}
      $blocks.Add($current)|Out-Null;$section='';$activeCertificate=$null;$activeChain=$null
      continue
    }
    if($line -match '(?i)^\s*(?:(?:warning|error)\b|NU30\d{2}\b)'){$diagnostics.Add($line.Trim())|Out-Null}
    if($null -eq $current){continue}
    if($line -match '^\s*Verifying the author primary signature with certificate:\s*$'){$section='signer';$activeCertificate=$current.signer;$activeChain=$null;continue}
    if($line -match '^\s*Verifying the repository countersignature with certificate:\s*$'){$section='signer';$activeCertificate=$current.signer;$activeChain=$null;continue}
    if($line -match "^\s*Verifying (?:the )?author primary signature's timestamp with timestamping service certificate:\s*$"){$section='tsa';$activeCertificate=$current.tsa;$activeChain=$null;continue}
    if($line -match "^\s*Verifying (?:the )?repository countersignature's timestamp with timestamping service certificate:\s*$"){$section='tsa';$activeCertificate=$current.tsa;$activeChain=$null;continue}
    if($line -match '^\s*Timestamp:\s*(?<value>.+?)\s*$'){$current.timestamp_value=$Matches.value.Trim();$current.timestamp_count++;continue}
    if($line -match '^\s*Service index:\s*(?<value>\S+)\s*$'){$current.service_index=$Matches.value;$current.service_index_count++;continue}
    if($line -match '^\s*Owners:\s*(?<value>.*)\s*$'){$current.owners=@($Matches.value -split ','|ForEach-Object{$_.Trim()}|Where-Object{$_});$current.owners_count++;continue}
    if($line -match '^\s*trace:\s*Subject Name:\s*(?<value>.+?)\s*$'){
      if($section -notin @('signer','tsa')){continue}
      $activeCertificate=New-NuGetV03CertificateRecord;$activeCertificate.subject=$Matches.value.Trim();$activeCertificate.field_counts.subject++
      if($section -eq 'signer'){$activeChain=[Collections.Generic.List[object]]::new();foreach($prior in @($current.signer_chain)){$activeChain.Add($prior)|Out-Null};$activeChain.Add($activeCertificate)|Out-Null;$current.signer_chain=@($activeChain.ToArray())}
      else{$activeChain=[Collections.Generic.List[object]]::new();foreach($prior in @($current.tsa_chain)){$activeChain.Add($prior)|Out-Null};$activeChain.Add($activeCertificate)|Out-Null;$current.tsa_chain=@($activeChain.ToArray())}
      continue
    }
    if($null -eq $activeCertificate){continue}
    $fieldLine=$line -replace '^\s*trace:\s*',''
    if($fieldLine -match '^\s*Subject Name:\s*(?<value>.+?)\s*$'){$activeCertificate.subject=$Matches.value.Trim();$activeCertificate.field_counts.subject++;continue}
    if($fieldLine -match '^\s*SHA256 hash:\s*(?<value>[A-Fa-f0-9: ]+)\s*$'){$activeCertificate.sha256=($Matches.value -replace '[:\s]','').ToUpperInvariant();$activeCertificate.field_counts.sha256++;continue}
    if($fieldLine -match '^\s*Issued by:\s*(?<value>.+?)\s*$'){$activeCertificate.issued_by=$Matches.value.Trim();$activeCertificate.field_counts.issued_by++;continue}
    if($fieldLine -match '^\s*Valid from:\s*(?<value>.+?)\s*$'){$activeCertificate.valid_from=$Matches.value.Trim();$activeCertificate.field_counts.valid_from++;continue}
    if($fieldLine -match '^\s*CRL URL:\s*(?<value>https?://\S+)\s*$'){$activeCertificate.crl_urls=@($activeCertificate.crl_urls)+@($Matches.value);continue}
    if($fieldLine -match '^\s*OCSP URL:\s*(?<value>https?://\S+)\s*$'){$activeCertificate.ocsp_urls=@($activeCertificate.ocsp_urls)+@($Matches.value);continue}
  }
  $verified=@([regex]::Matches($Text,"(?im)^\s*Successfully verified package '(?<identity>[^']+)'\.\s*$")|ForEach-Object{$_.Groups['identity'].Value})
  $verifying=@([regex]::Matches($Text,'(?im)^\s*Verifying (?<identity>\S+)\s*$')|ForEach-Object{$_.Groups['identity'].Value})
  $content=@([regex]::Matches($Text,'(?im)^\s*Content hash:\s*\S+\s*$')|ForEach-Object{$_.Value.Trim()})
  [ordered]@{signature_blocks=@($blocks.ToArray());warning_or_error_lines=@($diagnostics.ToArray());content_hash_lines=$content;verified_package_lines=$verified;verifying_package_lines=$verifying}
}

function Test-NuGetV03DiagnosticChain {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory=$true)][object]$Leaf,
    [Parameter(Mandatory=$true)][object[]]$Trace,
    [Parameter(Mandatory=$true)][AllowEmptyString()][string]$ExpectedRootSha256
  )
  if([string]::IsNullOrWhiteSpace([string]$Leaf.issued_by) -or @($Trace).Count -lt 2){return $false}
  foreach($field in @('subject','sha256','issued_by','valid_from')){if([int]$Leaf.field_counts[$field] -ne 1){return $false}}
  if([string]$Trace[0].subject -cne [string]$Leaf.issued_by){return $false}
  foreach($item in @($Trace)){
    foreach($field in @('subject','sha256','issued_by','valid_from')){if([int]$item.field_counts[$field] -ne 1){return $false}}
    if([string]$item.subject -eq '' -or [string]$item.issued_by -eq '' -or [string]$item.sha256 -notmatch '^[A-F0-9]{64}$'){return $false}
  }
  for($i=0;$i -lt @($Trace).Count-1;$i++){
    if([string]$Trace[$i].issued_by -cne [string]$Trace[$i+1].subject){return $false}
  }
  $last=@($Trace)[-1]
  if([string]$last.subject -cne [string]$last.issued_by){return $false}
  if(-not [string]::IsNullOrWhiteSpace($ExpectedRootSha256) -and @($Trace|Where-Object{[string]$_.sha256 -ceq $ExpectedRootSha256}).Count -lt 1){return $false}
  $revocationChecked=@($Leaf)+@($Trace|Select-Object -First (@($Trace).Count-1))
  foreach($cert in $revocationChecked){if(@($cert.crl_urls).Count -lt 1 -or @($cert.ocsp_urls).Count -lt 1){return $false}}
  return $true
}

function Get-NuGetV03Evidence {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory=$true)][object]$V02,
    [Parameter(Mandatory=$true)][long]$PackageBytes,
    [Parameter(Mandatory=$true)][string]$PackageSha256,
    [Parameter(Mandatory=$true)][int]$ExitCode,
    [Parameter(Mandatory=$true)][AllowEmptyString()][string]$Stdout,
    [Parameter(Mandatory=$true)][AllowEmptyString()][string]$Stderr,
    [Parameter(Mandatory=$true)][string]$RevocationMode,
    [Parameter(Mandatory=$true)][string]$ExpectedPackageId,
    [Parameter(Mandatory=$true)][string]$ExpectedPackageVersion,
    [Parameter(Mandatory=$true)][long]$ExpectedPackageBytes,
    [Parameter(Mandatory=$true)][string]$ExpectedPackageSha256,
    [string]$ExpectedSdkVersion='10.0.405',
    [string]$ExpectedNuGetVersion='7.9.1-rc.57119'
  )
  $pins=[ordered]@{
    author_sha256='9A1B131BEE0605433056A4EA3815478A8E177961A968C6C0027C1093D1FEB630'
    repository_sha256='1F4B311D9ACC115C8DC8018B5A49E00FCE6DA8E2855F9F014CA6F34570BC482D'
    tsa_sha256='2DA09DA7F4131F9FE72DB6C5E6E9C9656755AF043F1EA742CC0D2120E141EBFC'
    root_sha256='552F7BDCF1A7AF9E6CE672017F4F12ABF77240C78E761AC203D1D9D20AC89988'
    author_subject='CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
    repository_subject='CN=NuGet.org Repository by Microsoft, O=NuGet.org Repository by Microsoft, L=Redmond, S=Washington, C=US'
    tsa_subject='CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1, O="DigiCert, Inc.", C=US'
    code_signing_oid='1.3.6.1.5.5.7.3.3'
    timestamping_oid='1.3.6.1.5.5.7.3.8'
    service_index='https://api.nuget.org/v3/index.json'
  }
  $controlNames=@('package_signature_integrity','author_signature_valid','author_authority','repository_countersignature_valid','repository_authority','author_certificate_chain','repository_certificate_chain','code_signing_eku','author_rfc3161_timestamp','repository_rfc3161_timestamp','timestamp_message_imprint_binding','tsa_certificate_chain','tsa_timestamping_eku','revocation_author','revocation_repository','revocation_author_tsa','revocation_repository_tsa')
  $controls=[ordered]@{};foreach($name in $controlNames){$controls[$name]='BLOCKED'}
  $blockers=[Collections.Generic.List[string]]::new()
  $packageV02Ok=([string]$V02.package.id -ceq $ExpectedPackageId -and [string]$V02.package.version -ceq $ExpectedPackageVersion -and [long]$V02.package.bytes -eq $ExpectedPackageBytes -and [string]$V02.package.sha256 -ceq $ExpectedPackageSha256 -and [string]$V02.package.hash_gate -ceq 'PASS')
  $packageHashOk=($PackageBytes -eq $ExpectedPackageBytes -and $PackageSha256 -ceq $ExpectedPackageSha256)
  $sdkOk=([string]$V02.dotnet.selected_sdk -ceq $ExpectedSdkVersion -and [string]$V02.dotnet.nuget_verifier.package -ceq 'NuGet.CommandLine.XPlat' -and [string]$V02.dotnet.nuget_verifier.version -ceq $ExpectedNuGetVersion)
  $modeOk=($RevocationMode -ceq 'online')
  if(-not $packageV02Ok){$blockers.Add('V02_PACKAGE_ID_VERSION_OR_PIN_MISMATCH')|Out-Null}
  if(-not $packageHashOk){$blockers.Add('V03_PACKAGE_SIZE_OR_SHA256_MISMATCH')|Out-Null}
  if(-not $sdkOk){$blockers.Add('V03_SDK_OR_NUGET_VERIFIER_VERSION_MISMATCH')|Out-Null}
  if(-not $modeOk){$blockers.Add('REVOCATION_MODE_NOT_ONLINE')|Out-Null}
  $diagnosticText=$Stdout+[Environment]::NewLine+$Stderr
  $parsed=ConvertFrom-NuGetVerifyDiagnostic -Text $diagnosticText
  $identity=$ExpectedPackageId+'.'+$ExpectedPackageVersion
  $successExact=(@($parsed.verified_package_lines|Where-Object{$_ -ceq $identity}).Count -eq 1)
  $verifyExact=(@($parsed.verifying_package_lines|Where-Object{$_ -ceq $identity}).Count -eq 1)
  $contentHashPresent=(@($parsed.content_hash_lines).Count -eq 1)
  $diagnosticsClear=(@($parsed.warning_or_error_lines).Count -eq 0 -and $Stderr.Length -eq 0)
  $byType=@{};foreach($block in @($parsed.signature_blocks)){$key=[string]$block.signature_type;if($byType.ContainsKey($key)){$byType[$key]+=@($block)}else{$byType[$key]=@($block)}}
  $author=$null;$repository=$null
  if($byType.ContainsKey('Author') -and @($byType['Author']).Count -eq 1){$author=@($byType['Author'])[0]}
  if($byType.ContainsKey('Repository') -and @($byType['Repository']).Count -eq 1){$repository=@($byType['Repository'])[0]}
  $signatureSetOk=(@($parsed.signature_blocks).Count -eq 2 -and $null -ne $author -and $null -ne $repository)
  $cliSuccess=($ExitCode -eq 0 -and $successExact -and $verifyExact -and $contentHashPresent -and $diagnosticsClear -and $signatureSetOk -and $packageV02Ok -and $packageHashOk -and $sdkOk -and $modeOk)
  if($ExitCode -ne 0){$blockers.Add('NUGET_VERIFY_EXIT_CODE_NONZERO')|Out-Null}
  if(-not $verifyExact -or -not $successExact){$blockers.Add('EXACT_PACKAGE_SUCCESS_IDENTITY_MISSING_OR_AMBIGUOUS')|Out-Null}
  if(-not $contentHashPresent){$blockers.Add('SIGNED_CONTENT_HASH_EVIDENCE_MISSING_OR_AMBIGUOUS')|Out-Null}
  if(-not $diagnosticsClear){$blockers.Add('NUGET_WARNING_ERROR_OR_STDERR_PRESENT')|Out-Null}
  if(-not $signatureSetOk){$blockers.Add('AUTHOR_OR_REPOSITORY_SIGNATURE_RECORD_MISSING_OR_AMBIGUOUS')|Out-Null}
  if($cliSuccess){$controls.package_signature_integrity='PASS';$controls.author_signature_valid='PASS';$controls.repository_countersignature_valid='PASS'}
  $authorPinOk=($null -ne $author -and [string]$author.signer.sha256 -ceq $pins.author_sha256 -and [string]$author.signer.subject -ceq $pins.author_subject -and [string]$author.signer.issued_by -ceq 'CN=DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1, O="DigiCert, Inc.", C=US')
  $repositoryPinOk=($null -ne $repository -and [string]$repository.signer.sha256 -ceq $pins.repository_sha256 -and [string]$repository.signer.subject -ceq $pins.repository_subject -and [string]$repository.signer.issued_by -ceq 'CN=DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1, O="DigiCert, Inc.", C=US')
  $ownerValues=@();if($null -ne $repository){$ownerValues=@($repository.owners)}
  $ownersExpected=@('Microsoft','WindowsSDK'|Sort-Object -CaseSensitive)
  $ownersValid=($ownerValues.Count -eq 2 -and @($ownerValues|Sort-Object -Unique -CaseSensitive).Count -eq 2 -and (Compare-Object -ReferenceObject $ownersExpected -DifferenceObject @($ownerValues|Sort-Object -CaseSensitive) -CaseSensitive).Count -eq 0)
  $repoAuthorityOk=($repositoryPinOk -and [int]$repository.service_index_count -eq 1 -and [int]$repository.owners_count -eq 1 -and [string]$repository.service_index -ceq $pins.service_index -and $ownersValid)
  if($cliSuccess -and $authorPinOk){$controls.author_authority='PASS'}else{$blockers.Add('AUTHOR_CERTIFICATE_IDENTITY_OR_V0_AUTHORITY_MISMATCH')|Out-Null}
  if($cliSuccess -and $repoAuthorityOk){$controls.repository_authority='PASS'}else{$blockers.Add('REPOSITORY_CERTIFICATE_SERVICE_INDEX_OR_OWNER_MISMATCH')|Out-Null}
  $authorSignerChainOk=($null -ne $author -and (Test-NuGetV03DiagnosticChain -Leaf $author.signer -Trace @($author.signer_chain) -ExpectedRootSha256 $pins.root_sha256))
  $repositorySignerChainOk=($null -ne $repository -and (Test-NuGetV03DiagnosticChain -Leaf $repository.signer -Trace @($repository.signer_chain) -ExpectedRootSha256 $pins.root_sha256))
  $authorTsaIdentityOk=($null -ne $author -and [int]$author.timestamp_count -eq 1 -and -not [string]::IsNullOrWhiteSpace([string]$author.timestamp_value) -and [string]$author.tsa.sha256 -ceq $pins.tsa_sha256 -and [string]$author.tsa.subject -ceq $pins.tsa_subject -and [string]$author.tsa.issued_by -ceq 'CN=DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1, O="DigiCert, Inc.", C=US')
  $repositoryTsaIdentityOk=($null -ne $repository -and [int]$repository.timestamp_count -eq 1 -and -not [string]::IsNullOrWhiteSpace([string]$repository.timestamp_value) -and [string]$repository.tsa.sha256 -ceq $pins.tsa_sha256 -and [string]$repository.tsa.subject -ceq $pins.tsa_subject -and [string]$repository.tsa.issued_by -ceq 'CN=DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1, O="DigiCert, Inc.", C=US')
  $authorTsaChainOk=($authorTsaIdentityOk -and (Test-NuGetV03DiagnosticChain -Leaf $author.tsa -Trace @($author.tsa_chain) -ExpectedRootSha256 ''))
  $repositoryTsaChainOk=($repositoryTsaIdentityOk -and (Test-NuGetV03DiagnosticChain -Leaf $repository.tsa -Trace @($repository.tsa_chain) -ExpectedRootSha256 ''))
  if($cliSuccess -and $authorSignerChainOk){$controls.author_certificate_chain='PASS'}else{$blockers.Add('AUTHOR_CERTIFICATE_CHAIN_INCOMPLETE_OR_UNVERIFIED')|Out-Null}
  if($cliSuccess -and $repositorySignerChainOk){$controls.repository_certificate_chain='PASS'}else{$blockers.Add('REPOSITORY_CERTIFICATE_CHAIN_INCOMPLETE_OR_UNVERIFIED')|Out-Null}
  if($cliSuccess -and $authorSignerChainOk -and $repositorySignerChainOk){$controls.code_signing_eku='PASS'}else{$blockers.Add('CODE_SIGNING_EKU_POLICY_NOT_ESTABLISHED_FOR_BOTH_SIGNERS')|Out-Null}
  if($cliSuccess -and $authorTsaIdentityOk){$controls.author_rfc3161_timestamp='PASS'}else{$blockers.Add('AUTHOR_RFC3161_TIMESTAMP_MISSING_OR_IDENTITY_MISMATCH')|Out-Null}
  if($cliSuccess -and $repositoryTsaIdentityOk){$controls.repository_rfc3161_timestamp='PASS'}else{$blockers.Add('REPOSITORY_RFC3161_TIMESTAMP_MISSING_OR_IDENTITY_MISMATCH')|Out-Null}
  if($cliSuccess -and $authorTsaChainOk -and $repositoryTsaChainOk){$controls.timestamp_message_imprint_binding='PASS';$controls.tsa_certificate_chain='PASS';$controls.tsa_timestamping_eku='PASS'}else{$blockers.Add('RFC3161_IMPRINT_OR_TSA_CHAIN_APPLICATION_POLICY_NOT_ESTABLISHED')|Out-Null}
  $revocationBasis='The pinned NuGet signing implementation ran with NUGET_CERT_REVOCATION_MODE=online. Its verification policy reports unknown revocation as a warning; any warning, error, stderr, nonzero exit, incomplete chain, or missing per-role timestamp blocks this classification. URLs alone are recorded as revocation endpoints, never as a revocation result.'
  $revocationInputsOk=($cliSuccess -and $diagnosticsClear -and $authorSignerChainOk -and $repositorySignerChainOk -and $authorTsaChainOk -and $repositoryTsaChainOk)
  if($revocationInputsOk){$controls.revocation_author='PASS';$controls.revocation_repository='PASS';$controls.revocation_author_tsa='PASS';$controls.revocation_repository_tsa='PASS'}else{$blockers.Add('ONLINE_REVOCATION_RESULT_NOT_ESTABLISHED_FOR_ALL_FOUR_PATHS')|Out-Null}
  $allControlsPass=@($controls.Values|Where-Object{$_ -cne 'PASS'}).Count -eq 0
  $result=if($cliSuccess -and $allControlsPass){'PASS_WITH_LIMITATIONS'}else{'BLOCKED_PENDING_EVIDENCE'}
  $sha=New-Object Security.Cryptography.SHA256Managed
  try{$stdoutSha=[Convert]::ToHexString($sha.ComputeHash([Text.UTF8Encoding]::new($false).GetBytes($Stdout))).ToLowerInvariant();$stderrSha=[Convert]::ToHexString($sha.ComputeHash([Text.UTF8Encoding]::new($false).GetBytes($Stderr))).ToLowerInvariant()}finally{$sha.Dispose()}
  [ordered]@{
    command='dotnet nuget verify <pinned NUPKG> --all --verbosity diagnostic --configfile <empty source config>'
    sdk_version=[string]$V02.dotnet.selected_sdk
    nuget_verifier_version=[string]$V02.dotnet.nuget_verifier.version
    package=[ordered]@{id=$ExpectedPackageId;version=$ExpectedPackageVersion;bytes=$PackageBytes;sha256=$PackageSha256;pin_match=$packageHashOk}
    exit_code=$ExitCode
    stdout_sha256=$stdoutSha
    stderr_sha256=$stderrSha
    cli_success=if($cliSuccess){'PASS'}else{'BLOCKED'}
    warning_or_error_count=@($parsed.warning_or_error_lines).Count
    signature_blocks=@($parsed.signature_blocks)
    content_hash_evidence=$contentHashPresent
    signer_identity_pins=[ordered]@{author_match=$authorPinOk;repository_match=$repositoryPinOk;tsa_match=$authorTsaIdentityOk -and $repositoryTsaIdentityOk;root_sha256=$pins.root_sha256;interpretation='Observed certificate identities matched the owner-approved V0 publisher mapping; leaf/root hashes are comparison evidence, not independent trust anchors.'}
    repository_authority=[ordered]@{service_index=if($null -ne $repository){[string]$repository.service_index}else{''};owners=@($ownerValues);match=$repoAuthorityOk}
    chains=[ordered]@{author_signer=$authorSignerChainOk;repository_signer=$repositorySignerChainOk;author_tsa=$authorTsaChainOk;repository_tsa=$repositoryTsaChainOk;signer_expected_root_sha256=$pins.root_sha256;tsa_author_terminal_root_sha256=if($author -and @($author.tsa_chain).Count){[string]@($author.tsa_chain)[-1].sha256}else{''};tsa_repository_terminal_root_sha256=if($repository -and @($repository.tsa_chain).Count){[string]@($repository.tsa_chain)[-1].sha256}else{''};tsa_trust_basis='NuGet signing implementation accepted the chain against the Windows platform trust store; exact terminal root recorded from diagnostics.'}
    application_policies=[ordered]@{code_signing_oid=$pins.code_signing_oid;timestamping_oid=$pins.timestamping_oid;basis='The accepted NuGet verification implementation applies code-signing application policy to signature chains and timestamping application policy to TSA chains. Successful verification plus the captured four complete chain records is required; absence of an EKU warning by itself is not evidence.'}
    implementation_semantics=[ordered]@{verify_command='dotnet nuget verify --all performs all signature verification supported by this command; verbose output includes signer, signature type, chain and revocation endpoints';repository_counter_signature='Verify policy validates an existing repository countersignature';unknown_revocation='Verify-command policy allows unknown revocation only as a reported warning; unknown/offline status blocks this classifier';revocation_mode='X509 chain validation is online; roots are excluded from certificate revocation checking';timestamp_binding='RFC3161 token verification checks the message imprint against the signature value';source_binding='Official public documentation/source semantics cross-check; exact code revision is not separately asserted as independent evidence';sources=@('https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-nuget-verify','https://learn.microsoft.com/en-us/dotnet/core/tools/nuget-signed-package-verification','https://source.dot.net/NuGet.Packaging/Signing/Utility/CertificateChainUtility.cs.html','https://source.dot.net/NuGet.Packaging/Signing/Verification/SignedPackageVerifierSettings.cs.html','https://source.dot.net/System.Security.Cryptography.Pkcs/System/Security/Cryptography/Pkcs/Rfc3161TimestampRequest.cs.html','https://github.com/NuGet/NuGet.Client/blob/dev/src/NuGet.Core/NuGet.Commands/VerifyCommand/VerifyCommandRunner.cs')}
    revocation=[ordered]@{mode=$RevocationMode;cli_diagnostics_clear=$diagnosticsClear;urls_present=[ordered]@{author_signer=if($null -ne $author){(@($author.signer.crl_urls).Count -gt 0 -and @($author.signer.ocsp_urls).Count -gt 0)}else{$false};repository_signer=if($null -ne $repository){(@($repository.signer.crl_urls).Count -gt 0 -and @($repository.signer.ocsp_urls).Count -gt 0)}else{$false};author_tsa=if($null -ne $author){(@($author.tsa.crl_urls).Count -gt 0 -and @($author.tsa.ocsp_urls).Count -gt 0)}else{$false};repository_tsa=if($null -ne $repository){(@($repository.tsa.crl_urls).Count -gt 0 -and @($repository.tsa.ocsp_urls).Count -gt 0)}else{$false}};result_basis='PASS requires the CLI to run in online mode and complete exact signature/timestamp verification with zero warning/error lines and empty stderr. URLs are metadata, not a revocation status.';basis=$revocationBasis}
    controls=$controls
    result=$result
    blockers=@($blockers|Select-Object -Unique)
  }
}
