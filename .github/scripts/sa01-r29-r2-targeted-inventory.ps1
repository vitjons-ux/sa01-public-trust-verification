param([string]$OutputDirectory, [switch]$LibraryOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function Read-AllowedRegistryValue {
    param([string]$Path,[string]$Name,[ValidateSet('Registry64','Registry32')][string]$View='Registry64',[int[]]$Allowed)
    $base=$null; $key=$null
    try {
        $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::$View)
        $key=$base.OpenSubKey($Path,$false)
        if ($null -eq $key -or $key.GetValueNames() -notcontains $Name) { return 'ABSENT' }
        $v=$key.GetValue($Name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($v -is [int] -or ($v -is [string] -and $v -match '^\d{1,5}$')) {
            $n=[int]$v
            if ($n -ge 0 -and $n -le 65535 -and (!$Allowed -or $Allowed -contains $n)) { return $n }
        }
        return 'UNRECOGNIZED'
    } catch { return 'UNREADABLE' }
    finally { if ($null -ne $key) { $key.Dispose() }; if ($null -ne $base) { $base.Dispose() } }
}
function Read-FixedBooleanProperties {
    param($Object,[string[]]$Names)
    $out=[ordered]@{}
    foreach ($n in $Names) {
        $p=$Object.PSObject.Properties[$n]
        if ($null -ne $p -and $p.Value -is [bool]) { $out[$n]=$p.Value } else { $out[$n]='NOT_VERIFIED' }
    }
    return $out
}
function Get-AdvisoryDefinitions {
    return @(
        @{id='ADV190023'; class='CONFIGURATION_EVIDENCE'; need='LDAP server role and effective signing/channel-binding policy'},
        @{id='ADV200013'; class='CONFIGURATION_EVIDENCE'; need='DNS role and applicable resolver configuration/remediation'},
        @{id='ADV200011'; class='REMEDIATION_BINDING'; need='Secure Boot DBX state and applicable remediation'},
        @{id='CVE-2020-35538'; class='PRODUCT_APPLICABILITY'; need='Exact affected libjpeg-turbo component and version'},
        @{id='CVE-2013-3900'; class='CONFIGURATION_EVIDENCE'; need='Effective WinVerifyTrust certificate padding policy'},
        @{id='CVE-2022-37966'; class='CONFIGURATION_EVIDENCE'; need='KB5021131 role, KDC defaults and account encryption settings'},
        @{id='CVE-2023-24898'; class='PRODUCT_APPLICABILITY'; need='Azure Edition hotpatch applicability and remediation'},
        @{id='CVE-2023-38039 mariner - do not use this one'; class='HISTORICAL_METADATA_INTEGRITY'; need='Authoritative correction of malformed historical identifier'},
        @{id='CVE-2024-38163'; class='REMEDIATION_BINDING'; need='WinRE image identity and applicable KB5042322 remediation'},
        @{id='CVE-2024-43513'; class='REMEDIATION_BINDING'; need='WinRE image identity and applicable KB5046399 remediation'},
        @{id='ADV260003'; class='REMEDIATION_BINDING'; need='Applicable SMB remediation and effective policy'},
        @{id='ADV260001'; class='CONFIGURATION_EVIDENCE'; need='ReFS removable-media applicability and effective policy'},
        @{id='2017-May-B'; class='HISTORICAL_METADATA_INTEGRITY'; need='Authoritative historical CVRF product and vulnerability metadata'}
    )
}
function Get-RoleLabel {
    param($Role)
    switch ($Role) {
        0 { 'WORKSTATION_STANDALONE' }
        1 { 'WORKSTATION_MEMBER' }
        2 { 'SERVER_STANDALONE' }
        3 { 'SERVER_MEMBER' }
        4 { 'DOMAIN_CONTROLLER_BACKUP' }
        5 { 'DOMAIN_CONTROLLER_PRIMARY' }
        default { 'NOT_VERIFIED' }
    }
}
function Get-SafeVersion {
    param([string]$Value)
    if ($Value -match '^\d{1,8}(\.\d{1,6}){0,3}$') { return $Value }
    return 'NOT_VERIFIED'
}
function Get-PolicyPresence {
    param([string]$Name)
    try {
        $rows=@(Get-CimInstance -Namespace 'root/rsop/computer' -ClassName 'RSOP_RegistryPolicySetting' -Filter ("valueName = '"+$Name+"'") -ErrorAction Stop)
        if ($rows.Count -gt 0) { return 'PRESENT' }
        return 'NOT_OBSERVED'
    } catch { return 'NOT_VERIFIED' }
}
function Get-Observation {
    param([string]$Id,$Inventory)
    switch ($Id) {
        'ADV190023' { return @{role=$Inventory.role; ldap_server=$Inventory.registry.ldap_server_integrity; channel_binding=$Inventory.registry.ldap_channel_binding; policy=$Inventory.rsop.ldap} }
        'ADV200013' { return @{dns_feature=$Inventory.features['DNS']; dns_service=$Inventory.services['DNS']; max_udp=$Inventory.registry.dns_max_udp_packet} }
        'ADV200011' { return @{secure_boot=$Inventory.secure_boot; dbx_present=$Inventory.dbx_present; kb5012170=$Inventory.hotfixes['KB5012170']} }
        'CVE-2013-3900' { return @{padding_64=$Inventory.registry.wintrust_padding_64; padding_32=$Inventory.registry.wintrust_padding_32} }
        'CVE-2022-37966' { return @{role=$Inventory.role; kdc_service=$Inventory.services['Kdc']; ad_feature=$Inventory.features['AD-Domain-Services']; kdc_default=$Inventory.registry.kdc_default_encryption; kerberos_policy=$Inventory.registry.kerberos_policy_encryption; account_policy=$Inventory.directory_account_policy; installed_kb=$Inventory.hotfixes['KB5143584']} }
        'CVE-2023-24898' { return @{edition=$Inventory.edition; build=$Inventory.os_build; ubr=$Inventory.os_ubr} }
        'CVE-2024-38163' { return @{winre_default_path=$Inventory.winre_default_path_present; winre_version=$Inventory.winre_image_version; kb=$Inventory.hotfixes['KB5042322']} }
        'CVE-2024-43513' { return @{winre_default_path=$Inventory.winre_default_path_present; winre_version=$Inventory.winre_image_version; kb=$Inventory.hotfixes['KB5046399']} }
        'ADV260003' { return @{server=$Inventory.smb_server; client=$Inventory.smb_client} }
        'ADV260001' { return @{policy=$Inventory.registry.refs_policy; local=$Inventory.registry.refs_local; mounted_removable_count=$Inventory.refs_removable_count; rsop=$Inventory.rsop.refs} }
        default { return @{status='NOT_VERIFIED'} }
    }
}
function Invoke-TargetedInventory {
    param([string]$Directory)
    $r=[ordered]@{
        schema='sa01-r29-r2-1'; collected_utc=[DateTime]::UtcNow.ToString('o')
        run_id='NOT_VERIFIED'; run_attempt='NOT_VERIFIED'; commit='NOT_VERIFIED'
        image_os='NOT_VERIFIED'; image_version='NOT_VERIFIED'; runner_arch='NOT_VERIFIED'
        os_build='NOT_VERIFIED'; os_ubr='NOT_VERIFIED'; edition='NOT_VERIFIED'; installation_type='NOT_VERIFIED'
        role='NOT_VERIFIED'; rsop=[ordered]@{}; hotfixes=[ordered]@{}; features=[ordered]@{}; services=[ordered]@{}; registry=[ordered]@{}
        smb_server=[ordered]@{}; smb_client=[ordered]@{}; secure_boot='NOT_VERIFIED'; dbx_present='NOT_VERIFIED'
        refs_removable_count='NOT_VERIFIED'; winre_default_path_present='NOT_VERIFIED'; winre_image_version='NOT_VERIFIED'
        directory_account_policy='NOT_VERIFIED'; effective_domain_policy='NOT_VERIFIED'
        advisories=@(); limitations=@('Read-only snapshot of this runner only','No account or domain enumeration','No runtime or signature verification','Absence of a registry value does not establish effective policy')
    }
    if ($env:GITHUB_RUN_ID -match '^\d+$') { $r.run_id=$env:GITHUB_RUN_ID }
    if ($env:GITHUB_RUN_ATTEMPT -match '^\d+$') { $r.run_attempt=$env:GITHUB_RUN_ATTEMPT }
    if ($env:GITHUB_SHA -match '^[a-f0-9]{40}$') { $r.commit=$env:GITHUB_SHA }
    if ($env:ImageOS -match '^win(19|22|25)$') { $r.image_os=$env:ImageOS }
    $r.image_version=Get-SafeVersion $env:ImageVersion
    if ($env:RUNNER_ARCH -in @('X64','X86','ARM64','ARM')) { $r.runner_arch=$env:RUNNER_ARCH }
    $r.os_build=Read-AllowedRegistryValue 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'CurrentBuildNumber'
    $r.os_ubr=Read-AllowedRegistryValue 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR'
    try {
        $cv=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        if ($cv.EditionID -in @('ServerStandard','ServerDatacenter','ServerAzureCor','ServerDatacenterAzureEdition','ServerStandardEval','ServerDatacenterEval')) { $r.edition=[string]$cv.EditionID }
        if ($cv.InstallationType -in @('Server','Server Core','Nano Server')) { $r.installation_type=[string]$cv.InstallationType }
    } catch {}
    try {
        $cs=Get-CimInstance -ClassName Win32_ComputerSystem -Property DomainRole
        $r.role=Get-RoleLabel $cs.DomainRole
    } catch {}
    foreach ($name in @('AD-Domain-Services','DNS','FS-FileServer')) {
        try {
            $f=Get-WindowsFeature -Name $name -ErrorAction Stop
            if ($f.Installed -is [bool]) { $r.features[$name]=$f.Installed } else { $r.features[$name]='NOT_VERIFIED' }
        } catch { $r.features[$name]='NOT_VERIFIED' }
    }
    foreach ($name in @('Kdc','DNS','NTDS','LanmanServer','LanmanWorkstation')) {
        try {
            $s=Get-Service -Name $name -ErrorAction Stop
            $v=[string]$s.Status
            if ($v -in @('Running','Stopped','StartPending','StopPending','Paused','PausePending','ContinuePending')) { $r.services[$name]=$v } else { $r.services[$name]='NOT_VERIFIED' }
        } catch {
            if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*') { $r.services[$name]='ABSENT' } else { $r.services[$name]='NOT_VERIFIED' }
        }
    }
    $r.registry['kdc_default_encryption']=Read-AllowedRegistryValue 'SYSTEM\CurrentControlSet\Services\KDC' 'DefaultDomainSupportedEncTypes'
    $r.registry['kerberos_policy_encryption']=Read-AllowedRegistryValue 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' 'SupportedEncryptionTypes'
    $r.registry['kerberos_local_encryption']=Read-AllowedRegistryValue 'SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters' 'SupportedEncryptionTypes'
    $r.registry['ldap_server_integrity']=Read-AllowedRegistryValue 'SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity' -Allowed @(0,1,2)
    $r.registry['ldap_channel_binding']=Read-AllowedRegistryValue 'SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding' -Allowed @(0,1,2)
    $r.registry['ldap_client_integrity']=Read-AllowedRegistryValue 'SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity' -Allowed @(0,1,2)
    $r.registry['dns_max_udp_packet']=Read-AllowedRegistryValue 'SYSTEM\CurrentControlSet\Services\DNS\Parameters' 'MaximumUdpPacketSize'
    $r.registry['wintrust_padding_64']=Read-AllowedRegistryValue 'SOFTWARE\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck' -View Registry64 -Allowed @(0,1)
    $r.registry['wintrust_padding_32']=Read-AllowedRegistryValue 'SOFTWARE\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck' -View Registry32 -Allowed @(0,1)
    $r.registry['refs_policy']=Read-AllowedRegistryValue 'SYSTEM\CurrentControlSet\Policies' 'RefsRemovableDeviceMountPolicy' -Allowed @(0,1,2)
    $r.registry['refs_local']=Read-AllowedRegistryValue 'SYSTEM\CurrentControlSet\Control\FileSystem' 'RefsRemovableDeviceMountPolicy' -Allowed @(0,1,2)
    try { $r.smb_server=Read-FixedBooleanProperties (Get-SmbServerConfiguration) @('EnableSecuritySignature','RequireSecuritySignature','EncryptData','RejectUnencryptedAccess') } catch { $r.smb_server=@{status='NOT_VERIFIED'} }
    try { $r.smb_client=Read-FixedBooleanProperties (Get-SmbClientConfiguration) @('EnableSecuritySignature','RequireSecuritySignature','RequireEncryption') } catch { $r.smb_client=@{status='NOT_VERIFIED'} }
    try { $v=Confirm-SecureBootUEFI -ErrorAction Stop; if ($v -is [bool]) { $r.secure_boot=$v } } catch {}
    try { $db=Get-SecureBootUEFI -Name dbx -ErrorAction Stop; if ($null -ne $db -and $null -ne $db.Bytes) { $r.dbx_present=($db.Bytes.Length -gt 0) }; $db=$null } catch {}
    try {
        $vols=@(Get-CimInstance -ClassName Win32_Volume -Property FileSystem,DriveType)
        $r.refs_removable_count=@($vols | Where-Object { $_.FileSystem -eq 'ReFS' -and $_.DriveType -eq 2 }).Count
    } catch {}
    $winre=Join-Path $env:SystemRoot 'System32\Recovery\Winre.wim'
    try {
        $r.winre_default_path_present=[bool](Test-Path -LiteralPath $winre -PathType Leaf)
        if ($r.winre_default_path_present) {
            $wi=Get-WindowsImage -ImagePath $winre -Index 1 -ErrorAction Stop
            $r.winre_image_version=Get-SafeVersion ([string]$wi.Version)
        }
    } catch {}
    $r.rsop['ldap']=Get-PolicyPresence 'LdapEnforceChannelBinding'
    $r.rsop['kerberos']=Get-PolicyPresence 'SupportedEncryptionTypes'
    $r.rsop['refs']=Get-PolicyPresence 'RefsRemovableDeviceMountPolicy'
    $r.hotfixes=[ordered]@{}
    $kbNames=@('KB5143584','KB5019081','KB5012170','KB5042322','KB5046399','KB5026456')
    try {
        $filter=($kbNames | ForEach-Object { "HotFixID = '$_'" }) -join ' OR '
        $found=@(Get-CimInstance -ClassName Win32_QuickFixEngineering -Filter $filter -ErrorAction Stop | ForEach-Object { $_.HotFixID })
        foreach ($kb in $kbNames) { if ($found -contains $kb) { $r.hotfixes[$kb]='DIRECTLY_REPORTED' } else { $r.hotfixes[$kb]='NOT_DIRECTLY_REPORTED' } }
    } catch { foreach ($kb in $kbNames) { $r.hotfixes[$kb]='NOT_VERIFIED' } }
    foreach ($d in Get-AdvisoryDefinitions) {
        $r.advisories += [ordered]@{id=$d.id; evidence_class=$d.class; required_evidence=$d.need; disposition='UNKNOWN'; observations=(Get-Observation .id ); scope='THIS_RUNNER_SNAPSHOT'}
    }
    if ([string]::IsNullOrWhiteSpace($Directory)) { throw 'OUTPUT_DIRECTORY_REQUIRED' }
    [IO.Directory]::CreateDirectory($Directory) | Out-Null
    $json=ConvertTo-Json -InputObject $r -Depth 12 -Compress
    $utf8=[Text.UTF8Encoding]::new($false)
    $file=Join-Path $Directory 'inventory.json'
    [IO.File]::WriteAllText($file,$json,$utf8)
    $hash=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText((Join-Path $Directory 'SHA256SUMS'),($hash+'  inventory.json'+[char]10),$utf8)
    Write-Output ('SA01_R29_R2_JSON='+$json)
    Write-Output ('SA01_R29_R2_SHA256='+$hash)
}
if (!$LibraryOnly -and $MyInvocation.InvocationName -ne '.') { Invoke-TargetedInventory $OutputDirectory }
