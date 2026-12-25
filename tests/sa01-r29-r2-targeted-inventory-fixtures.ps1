param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../.github/scripts/sa01-r29-r2-targeted-inventory.ps1') -LibraryOnly
$defs=@(Get-AdvisoryDefinitions)
if ($defs.Count -ne 13 -or @($defs.id | Sort-Object -Unique).Count -ne 13) { throw 'ADVISORY_ID_COUNT' }
foreach ($d in $defs) {
    if ($d.class -notin @('CONFIGURATION_EVIDENCE','PRODUCT_APPLICABILITY','REMEDIATION_BINDING','HISTORICAL_METADATA_INTEGRITY')) { throw 'INVALID_CLASS' }
    if ([string]::IsNullOrWhiteSpace($d.need)) { throw 'MISSING_EVIDENCE' }
}
if ((Get-RoleLabel 3) -ne 'SERVER_MEMBER' -or (Get-RoleLabel 5) -ne 'DOMAIN_CONTROLLER_PRIMARY' -or (Get-RoleLabel 99) -ne 'NOT_VERIFIED') { throw 'ROLE_MAPPING' }
if ((Get-SafeVersion '20261213.394.1') -ne '20261213.394.1' -or (Get-SafeVersion 'secret.example') -ne 'NOT_VERIFIED') { throw 'VERSION_SANITIZATION' }
$b=Read-FixedBooleanProperties ([pscustomobject]@{ Enabled=$true; Other='secret' }) @('Enabled','Missing')
if ($b.Enabled -ne $true -or $b.Missing -ne 'NOT_VERIFIED' -or $b.Contains('Other')) { throw 'BOOLEAN_SANITIZATION' }
$mock=@{
    role='SERVER_MEMBER'; registry=@{kdc_default_encryption='ABSENT'; kerberos_policy_encryption='NOT_VERIFIED'; ldap_server_integrity=2; ldap_channel_binding=1; dns_max_udp_packet='ABSENT'; wintrust_padding_64=1; wintrust_padding_32=1; refs_policy=1; refs_local='ABSENT'}
    rsop=@{ldap='NOT_OBSERVED'; refs='NOT_VERIFIED'}; features=@{'AD-Domain-Services'=$false; DNS=$false}
    services=@{Kdc='ABSENT'; DNS='ABSENT'}; hotfixes=@{KB5012170='NOT_DIRECTLY_REPORTED'; KB5143584='DIRECTLY_REPORTED'; KB5042322='NOT_VERIFIED'; KB5046399='NOT_VERIFIED'}
    directory_account_policy='NOT_VERIFIED'; secure_boot='NOT_VERIFIED'; dbx_present='NOT_VERIFIED'
    edition='ServerDatacenter'; os_build=20348; os_ubr=6019; winre_default_path_present=$false; winre_image_version='NOT_VERIFIED'
    smb_server=@{RequireSecuritySignature=$true}; smb_client=@{RequireSecuritySignature=$true}; refs_removable_count=0
}
foreach ($d in $defs) {
    $o=Get-Observation $d.id $mock
    if ($null -eq $o -or $o.Count -eq 0) { throw 'EMPTY_OBSERVATION' }
}
$k=Get-Observation 'CVE-2022-37966' $mock
if ($k.account_policy -ne 'NOT_VERIFIED' -or $k.role -ne 'SERVER_MEMBER' -or $k.installed_kb -ne 'DIRECTLY_REPORTED') { throw 'KERBEROS_BINDING' }
if ((Get-Observation 'unknown' $mock).status -ne 'NOT_VERIFIED') { throw 'UNKNOWN_FAIL_CLOSED' }
$wf=Get-Content -LiteralPath (Join-Path $PSScriptRoot '../.github/workflows/sa01-r29-r2-targeted-inventory.yml') -Raw
foreach ($required in @('branches:','sa01/route-a-r29-r2-targeted-evidence','runs-on: windows-2022','contents: read','persist-credentials: false','actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683','actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02')) {
    if (!$wf.Contains($required)) { throw 'WORKFLOW_CONTRACT' }
}
if ($wf -match 'workflow_dispatch|workflow_run|schedule:|write:|secrets\.') { throw 'UNAUTHORIZED_WORKFLOW_TRIGGER_OR_PERMISSION' }
Write-Output 'TARGETED_FIXTURES=PASS'
