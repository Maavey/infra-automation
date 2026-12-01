#Set-ExecutionPolicy Bypass -Scope Process -Force
#requires -Version 5.1
<#
.SYNOPSIS
 Certificate Operations Toolkit 2.0.0 - discovery, planning, deployment and verification.
.DESCRIPTION
 Windows PowerShell 5.1, Windows Server role management. No automatic deletion,
 reboot, trust policy change, credential persistence or service restart.
 Run elevated. See companion README for limitations and test checklist.
#>
[CmdletBinding()]
param([string]$InventoryPath, [switch]$DiscoveryOnly, [switch]$SelfTest)
cls
$ErrorActionPreference = 'Stop'
$Version = '2.0.0'
$Root = $PSScriptRoot
if (!$Root) { $Root = (Get-Location).Path }
if (!$InventoryPath) { $InventoryPath = Join-Path $Root 'servers.txt' }
$script:Nodes = [ordered]@{}
$script:ExchangeContexts = @{}
$script:PfxCache = @{}
$script:RunPath = $null
$script:Records = [System.Collections.Generic.List[object]]::new()
$script:Discovery = @()
$script:SessionCounter = 0

function Say($Message, $Color='White') { Write-Host $Message -ForegroundColor $Color }
function Section($Message) { Say "`n==== $Message ====" Cyan }
function Ask-Yes($Message) { (Read-Host "$Message [y/N]") -eq 'y' }
function Normalize-Thumb($Value) {
    if ($Value -is [byte[]]) { return ([BitConverter]::ToString($Value) -replace '-', '') }
    return (([string]$Value -replace '[\s\u200e\u200f]', '').ToUpperInvariant())
}
# Decode DNS SAN entries from DER, avoiding locale-dependent certutil/Format output.
function Get-DnsNames($Certificate) {
    $san = @($Certificate.Extensions | Where-Object {$_.Oid.Value -eq '2.5.29.17'})
    if (!$san.Count) {
        $name = $Certificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::DnsName,$false)
        if ($name) { $name.ToLowerInvariant() }; return
    }
    $data = [byte[]]$san[0].RawData
    $pos = 0
    function Read-Length {
        # Cursor is passed by reference, so no PowerShell child-scope assignment issue.
        param([byte[]]$Bytes,[ref]$Index)
        if ($Index.Value -ge $Bytes.Length) { throw 'Truncated SAN' }
        $length = [int]$Bytes[$Index.Value]; $Index.Value++
        if ($length -band 128) {
            $count = $length -band 127; $length = 0
            if ($count -lt 1 -or $count -gt 3) { throw 'Invalid SAN length' }
            for ($j=0;$j -lt $count;$j++) {
                if ($Index.Value -ge $Bytes.Length) { throw 'Truncated SAN' }
                $length = ($length -shl 8) + $Bytes[$Index.Value]; $Index.Value++
            }
        }
        return $length
    }
    if (!$data.Length -or $data[$pos] -ne 48) { throw 'Invalid SAN sequence' }; $pos++
    $length = Read-Length $data ([ref]$pos); $end = $pos + $length
    if ($end -ne $data.Length) { throw 'Invalid SAN sequence length' }
    while ($pos -lt $end) {
        $tag = $data[$pos]; $pos++; $length = Read-Length $data ([ref]$pos)
        if ($pos + $length -gt $end) { throw 'Invalid SAN entry' }
        if ($tag -eq 130 -and $length -gt 0) { [Text.Encoding]::ASCII.GetString($data,$pos,$length).ToLowerInvariant() }
        $pos += $length
    }
}
function Test-NameCoverage($Name, $Names) {
    $n = ([string]$Name).Trim().TrimEnd('.').ToLowerInvariant()
    if (!$n) { return $false }
    foreach ($entry in @($Names)) {
        $c = ([string]$entry).Trim().TrimEnd('.').ToLowerInvariant()
        if ($n -eq $c) { return $true }
        if ($n.StartsWith('*.')) { continue } # old wildcard requires same wildcard
        if ($c.StartsWith('*.') -and $n.EndsWith($c.Substring(1)) -and $n.Split('.').Count -eq $c.Split('.').Count) { return $true }
    }
    return $false
}
function Get-CertMetadata($Certificate, $Store='My') {
    $names = @(Get-DnsNames $Certificate | Sort-Object -Unique)
    $eku = @($Certificate.Extensions | Where-Object {$_.Oid.Value -eq '2.5.29.37'})
    $serverAuth = (!$eku.Count -or @($eku[0].EnhancedKeyUsages | ForEach-Object {$_.Value}) -contains '1.3.6.1.5.5.7.3.1')
    [pscustomobject]@{ Thumb=(Normalize-Thumb $Certificate.Thumbprint); Subject=$Certificate.Subject; Issuer=$Certificate.Issuer; NotBefore=$Certificate.NotBefore; NotAfter=$Certificate.NotAfter; PrivateKey=[bool]$Certificate.HasPrivateKey; Names=$names; Store=$Store; ServerAuth=$serverAuth; SelfIssued=($Certificate.Subject -eq $Certificate.Issuer); TlsName=('<I>'+ $Certificate.Issuer + '<S>'+ $Certificate.Subject) }
}
function Assert-Metadata($Cert, $Names, [switch]$RequireKey) {
    if (!$Cert -or $Cert.NotBefore -gt (Get-Date) -or $Cert.NotAfter -le (Get-Date)) { throw 'Replacement is missing, expired or not yet valid.' }
    if (!$Cert.ServerAuth) { throw 'Replacement lacks Server Authentication EKU.' }
    if ($RequireKey -and !$Cert.PrivateKey) { throw 'Replacement has no private key.' }
    if (!@($Names).Count) { throw 'No trustworthy hostname or certificate names were discovered. Manual validation is required.' }
    foreach ($name in @($Names)) { if (!(Test-NameCoverage $name $Cert.Names)) { throw "Replacement does not cover [$name]." } }
}

# Shared, pure certificate functions are embedded in the remote worker, so no
# script installation or interactive prompts are needed on remote Windows hosts.
$CommonCode = @('Normalize-Thumb','Get-DnsNames','Test-NameCoverage','Get-CertMetadata','Assert-Metadata') | ForEach-Object { "function $_ {`n$((Get-Item ('Function:\'+$_)).Definition)`n}" }
$WorkerBody = {
    param($Action, $Arg)
    $ErrorActionPreference='Stop'
    function Have($Name) { [bool](Get-Command $Name -ErrorAction SilentlyContinue) }
    function Installed($Name) { [bool](Get-Service -Name $Name -ErrorAction SilentlyContinue) }
    function Find-Cert($Thumb,$Store='My') {
        if (!$Thumb) { return $null }
        Get-Item "Cert:\LocalMachine\$Store\$Thumb" -ErrorAction SilentlyContinue
    }
    function Assert-Admin {
        $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        if (!$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevated local administrator rights required on target.' }
    }
    function Thumb($Binding) {
        if ($Binding.CertificateHash) { Normalize-Thumb $Binding.CertificateHash } else { Normalize-Thumb $Binding.Thumbprint }
    }
    function Federation-Name($Config,$Bindings) {
        if ($Config -and $Config.ADFSUrl) {
            $u = [uri]$Config.ADFSUrl
            if ($u.IsAbsoluteUri -and $u.Scheme -eq 'https' -and $u.Host) { return $u.Host }
        }
        $names = @($Bindings | Where-Object {$_.HostName -and $_.HostName -ne 'localhost' -and $_.HostName -notmatch '^(enterpriseregistration|certauth)\.'} | ForEach-Object {$_.HostName} | Sort-Object -Unique)
        if ($names.Count -eq 1) { return [string]$names[0] }
        return ''
    }
    function Test-Federation($Name) {
        $result = [ordered]@{ Name=$Name; Addresses=''; Status='Unknown'; Detail='' }
        if (!$Name) { $result.Detail='Federation hostname not discovered'; return [pscustomobject]$result }
        try {
            $result.Addresses = ([Net.Dns]::GetHostAddresses($Name) | ForEach-Object {$_.IPAddressToString}) -join ', '
            if (!$result.Addresses) { throw 'No DNS/hosts address resolved' }
            $old = [Net.ServicePointManager]::SecurityProtocol
            try {
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
                $request = [Net.HttpWebRequest]::Create("https://$Name/FederationMetadata/2007-06/FederationMetadata.xml")
                $request.Proxy=$null; $request.AllowAutoRedirect=$false; $request.Timeout=12000; $request.ReadWriteTimeout=12000
                $response = $request.GetResponse()
                try { $result.Detail="HTTP $([int]$response.StatusCode)"; if ([int]$response.StatusCode -eq 200) {$result.Status='OK'} else {$result.Status='Failed'} } finally { $response.Close() }
            } finally { [Net.ServicePointManager]::SecurityProtocol=$old }
        } catch { $result.Status='Failed'; $result.Detail=$_.Exception.GetBaseException().Message }
        return [pscustomobject]$result
    }
    function New-Row($Role,$Kind,$Id,$Label,$Hash,$Names,$Evidence,$Eligible,$Scope='Node',$Store='My',$Extra=$null) {
        $hash = Normalize-Thumb $Hash
        $cert = Find-Cert $hash $Store
        $meta = $null
        if ($cert) { try {$meta=Get-CertMetadata $cert $Store} catch { $Evidence += '; certificate parse failed'; $Eligible=$false } }
        if (!$hash) { $Eligible=$false; $Evidence += '; binding thumbprint unresolved' } elseif (!$cert) { $Evidence += '; old certificate missing from store (manual selection)' }
        $names = @($Names | Where-Object {$_} | Sort-Object -Unique)
        if (!$names.Count -and $meta) { $names=@($meta.Names) }
        if (!$names.Count) { $Eligible=$false }
        [pscustomobject]@{Role=$Role;Kind=$Kind;Id=[string]$Id;Label=[string]$Label;Thumb=$hash;Subject=if($meta){$meta.Subject}else{''};Expiry=if($meta){$meta.NotAfter}else{$null};Days=if($meta){[math]::Floor(($meta.NotAfter-(Get-Date)).TotalDays)}else{$null};Names=$names;Evidence=$Evidence;Eligible=[bool]$Eligible;Scope=$Scope;Store=$Store;Extra=$Extra}
    }
    function Iis-Hash($Binding){
        $h=$Binding.certificateHash
        if(!$h -and $Binding.Attributes){$h=$Binding.Attributes['certificateHash'].Value}
        Normalize-Thumb $h
    }
    function Get-IisRows($IsExchange) {
        Import-Module WebAdministration -ErrorAction Stop
        foreach ($site in @(Get-Website -ErrorAction Stop)) {
            foreach ($b in @(Get-WebBinding -Name $site.Name -Protocol https -ErrorAction Stop)) {
                $info=[string]$b.bindingInformation
                # Greedy IP match handles bracketed IPv6 bindings as well.
                if ($info -notmatch '^(.*):(\d+):(.*)$') { continue }
                $bindIp=$Matches[1]; $port=[int]$Matches[2]; $hostname=$Matches[3]
                $store=[string]$b.certificateStoreName; if(!$store -and $b.Attributes){$store=[string]$b.Attributes['certificateStoreName'].Value};if (!$store) {$store='My'}
                $hash=Iis-Hash $b
                $flags=[int]$b.sslFlags
                $kind='IIS'; $role='IIS'; $eligible=($port -eq 443 -and ($flags -band 2) -eq 0 -and $store -eq 'My')
                $evidence='Binding'; $scope='Node'
                $endpoint=if($flags -band 1){'SNI|'+$hostname.ToLowerInvariant()+'|'+$port}else{'IP|'+$bindIp+'|'+$port}
                if ($IsExchange -and $site.Name -eq 'Default Web Site') { $kind='ExchangeIIS'; $role='Exchange'; $scope='Exchange IIS service'; $eligible=($eligible -and $port -eq 443) }
                if ($site.Name -eq 'Exchange Back End' -or $port -eq 444) { $eligible=$false; $evidence='Protected backend'; $kind='Protected' }
                if ($flags -band 2) { $eligible=$false; $evidence='Central certificate store - manual' }
                New-Row $role $kind ($site.Name+'|'+$info) ($site.Name+' '+$info) $hash @($hostname) $evidence $eligible $scope $store ([pscustomobject]@{Site=$site.Name;Binding=$info;Flags=$flags;Port=$port;Endpoint=$endpoint})
            }
        }
    }
    function Get-AdfsState {
        $p=Get-AdfsProperties -ErrorAction Stop
        $b=@(Get-AdfsSslCertificate -ErrorAction Stop)
        $farm=$null; $sync=$null
        try { $farm=Get-AdfsFarmInformation -ErrorAction Stop } catch {}
        try { $sync=Get-AdfsSyncProperties -ErrorAction Stop } catch {}
        $members=@(); $farmKnown=$false
        if ($farm -and $farm.PSObject.Properties['FarmNodes']) {
            foreach ($node in @($farm.FarmNodes)) { if ($node.Fqdn) {$members += [string]$node.Fqdn} elseif ($node.HostName) {$members += [string]$node.HostName} elseif ($node -is [string]) {$members += $node} }
            $members=@($members | Where-Object {$_} | Sort-Object -Unique); $farmKnown=($members.Count -gt 0)
        }
        [pscustomobject]@{Name=[string]$p.HostName;Bindings=$b;Members=$members;FarmKnown=$farmKnown;SyncRole=[string]$sync.Role;Primary=[string]$sync.PrimaryComputerName;Behavior=if($farm){$farm.CurrentFarmBehavior}else{$null};Service=[string](Get-Service adfssrv).Status}
    }
    function Get-WapState {
        $bindings=@(); $config=$null; $apps=@(); $errors=@(); $readOK=$false
        try {$bindings=@(Get-WebApplicationProxySslCertificate -ErrorAction Stop)} catch {$errors += $_.Exception.Message}
        try {$config=Get-WebApplicationProxyConfiguration -ErrorAction Stop} catch {$errors += $_.Exception.Message}
        try {$apps=@(Get-WebApplicationProxyApplication -ErrorAction Stop); $readOK=$true} catch {$errors += $_.Exception.Message}
        $name=Federation-Name $config $bindings
        $svc=[string](Get-Service appproxysvc -ErrorAction Stop).Status
        [pscustomobject]@{Name=$name;Bindings=$bindings;Config=$config;Members=@($config.ConnectedServersName | Where-Object {$_} | ForEach-Object {[string]$_} | Sort-Object -Unique);Apps=$apps;Issues=$errors;Healthy=($svc -eq 'Running' -and $null -ne $config -and $readOK);Service=$svc;Https=(Test-Federation $name)}
    }
    function Get-AdfsRows($State) {
        $sslNames=@($State.Name)+@($State.Bindings | Where-Object {$_.HostName -and $_.HostName -ne 'localhost'} | ForEach-Object {$_.HostName})
        foreach ($b in @($State.Bindings)) { New-Row 'AD FS' 'AdfsSSL' ("$($b.HostName):$($b.PortNumber)") ("SSL $($b.HostName):$($b.PortNumber)") (Thumb $b) $sslNames 'Binding' ([bool]$State.Name) 'AD FS farm' }
        foreach ($c in @(Get-AdfsCertificate -CertificateType Service-Communications -ErrorAction Stop)) { $h=$c.Thumbprint; if (!$h -and $c.Certificate) {$h=$c.Certificate.Thumbprint}; New-Row 'AD FS' 'AdfsComm' 'ServiceCommunications' 'Service Communications' $h @($State.Name) 'Configured' ([bool]$State.Name) 'AD FS farm' }
        foreach ($type in @('Token-Signing','Token-Decrypting')) {
            foreach ($c in @(Get-AdfsCertificate -CertificateType $type -ErrorAction Stop)) { $h=$c.Thumbprint; if (!$h -and $c.Certificate) {$h=$c.Certificate.Thumbprint}; New-Row 'AD FS' 'Protected' "$type|$h" "$type (managed separately)" $h @() 'Protected token certificate' $false }
        }
    }
    function Get-WapRows($State) {
        $sslNames=@($State.Name)+@($State.Bindings | Where-Object {$_.HostName -and $_.HostName -ne 'localhost'} | ForEach-Object {$_.HostName})
        foreach ($b in @($State.Bindings)) { New-Row 'WAP' 'WapSSL' ("$($b.HostName):$($b.PortNumber)") ("Federation SSL $($b.HostName):$($b.PortNumber)") (Thumb $b) $sslNames 'Binding' ([bool]$State.Name) 'WAP node' }
        foreach ($app in @($State.Apps)) {
            $hostname=''; try {$hostname=([uri]$app.ExternalUrl).Host} catch {}
            New-Row 'WAP' 'WapApp' ([string]$app.ID) ("$($app.Name) [$($app.ExternalUrl)]") $app.ExternalCertificateThumbprint @($hostname) 'Configured application' ([bool]$hostname) 'WAP publication (may be farm-wide)' 'My' ([pscustomobject]@{Url=[string]$app.ExternalUrl;Backend=[string]$app.BackendServerUrl;Auth=[string]$app.ExternalPreauthentication})
        }
    }
    function Get-RdsRows {
        if (Installed 'Tssdis') {
            Import-Module RemoteDesktop -ErrorAction Stop
            $broker = $env:COMPUTERNAME
            try { $broker = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName } catch {}
            foreach ($c in @(Get-RDCertificate -ConnectionBroker $broker -ErrorAction Stop)) {
                $row=New-Row 'RDS' 'RdsRole' ([string]$c.Role) ([string]$c.Role) $c.Thumbprint @() 'Configured deployment' ([bool]$c.Thumbprint) 'RDS deployment' 'My' ([pscustomobject]@{Broker=$broker})
                if (!$row.Expiry -and $c.ExpiresOn) {$row.Expiry=[datetime]$c.ExpiresOn;$row.Days=[math]::Floor(($row.Expiry-(Get-Date)).TotalDays)}
                $row
            }
        }
    }
    function Assert-RdpKeyAccess($Certificate) {
        $svc=Get-CimInstance Win32_Service -Filter "Name='TermService'" -ErrorAction Stop
        if($svc.StartName -notmatch '^(NT AUTHORITY\\)?Network\s*Service$'){throw 'RDP service account is nonstandard; review key permissions manually.'}
        $rsa=[System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
        if(!$rsa){throw 'RDP replacement requires a supported RSA software private key for automated ACL check.'}
        try{
            $path=$null
            if($rsa -is [Security.Cryptography.RSACryptoServiceProvider]){
                if(!$rsa.CspKeyContainerInfo.MachineKeyStore){throw 'RDP key is not machine-scoped.'}
                $path=Join-Path $env:ProgramData ('Microsoft\Crypto\RSA\MachineKeys\'+$rsa.CspKeyContainerInfo.UniqueKeyContainerName)
            } elseif($rsa -is [Security.Cryptography.RSACng]){
                if(!$rsa.Key.IsMachineKey){throw 'RDP key is not machine-scoped.'}
                $path=Join-Path $env:ProgramData ('Microsoft\Crypto\Keys\'+$rsa.Key.UniqueName)
            }
            if(!$path -or !(Test-Path -LiteralPath $path)){throw 'Private key file could not be located. Hardware or nonstandard key provider; verify ACL manually.'}
            $rules=@((Get-Acl -LiteralPath $path).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
            $read=[Security.AccessControl.FileSystemRights]::ReadData
            $allow=@($rules|Where-Object {$_.IdentityReference.Value -eq 'S-1-5-20' -and $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band $read) -eq $read})
            $deny=@($rules|Where-Object {$_.IdentityReference.Value -in @('S-1-5-20','S-1-1-0','S-1-5-11') -and $_.AccessControlType -eq 'Deny' -and ($_.FileSystemRights -band $read)})
            if(!$allow.Count -or $deny.Count){throw 'Network Service does not have an explicit readable key ACL (or a relevant deny exists). Grant required key access through Manage Private Keys after approval, then rerun.'}
        } finally {$rsa.Dispose()}
    }
    function Get-RdpRow {
        $rdp=Get-WmiObject -Namespace root\cimv2\terminalservices -Class Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'" -ErrorAction Stop
        $h=Normalize-Thumb $rdp.SSLCertificateSHA1Hash
        if ($h) {
            $c=Find-Cert $h
            $eligible=($c -and $c.Subject -ne $c.Issuer -and [int]$rdp.SSLCertificateSHA1HashType -eq 3)
            if($eligible){New-Row 'RDP' 'Rdp' 'RDP-tcp' 'RDP-Tcp listener' $h @() 'Configured listener (replacement key must already grant service access)' $true 'Node'}else{New-Row 'RDP' 'Protected' 'RDP-tcp' 'RDP-Tcp listener' $h @() 'Protected / default or policy-managed RDP listener' $false 'Node'}
        }
    }
    function Discover {
        $roles=@();$issues=@();$rows=@();$certs=@();$adfs=$null;$wap=$null
        $isExchange=(Installed 'MSExchangeTransport') -or (Installed 'MSExchangeIS')
        if ($isExchange) {$roles+='Exchange'}
        if (Installed 'W3SVC') { $roles+='IIS'; try {
            $iis=@(Get-IisRows $isExchange)
            foreach($g in @($iis|Group-Object {$_.Extra.Endpoint}|Where-Object {$_.Count -gt 1})){
                foreach($r in $g.Group){$r.Eligible=$false;$r.Evidence+='; shared HTTP.sys endpoint - manual review'}
            }
            $rows+=$iis
        } catch {$issues+="IIS: $($_.Exception.Message)"} }
        if (Installed 'adfssrv') { $roles+='AD FS'; try {$adfs=Get-AdfsState; $rows+=@(Get-AdfsRows $adfs)} catch {$issues+="AD FS: $($_.Exception.Message)"} }
        if (Installed 'appproxysvc') { $roles+='WAP'; try {$wap=Get-WapState; $rows+=@(Get-WapRows $wap); $issues+=@($wap.Issues | ForEach-Object {"WAP: $_"}); if(!$wap.Healthy){$issues+='WAP configuration/service unhealthy; applications may be undiscoverable.'}} catch {$issues+="WAP: $($_.Exception.Message)"} }
        if (Installed 'Tssdis') { $roles+='RDS'; try {$rows+=@(Get-RdsRows)} catch {$issues+="RDS: $($_.Exception.Message) (broker/remote delegation may require local execution)"} }
        if (Installed 'TermService') { $roles+='RDP'; try {$rows+=@(Get-RdpRow)} catch {$issues+="RDP: $($_.Exception.Message)"} }
        foreach ($store in @('My','WebHosting')) { if(Test-Path "Cert:\LocalMachine\$store") { foreach($c in @(Get-ChildItem "Cert:\LocalMachine\$store")){try {$certs+=@(Get-CertMetadata $c $store)} catch {$issues+="Certificate $($c.Thumbprint): $($_.Exception.Message)"}} } }
        $fqdn=$env:COMPUTERNAME; try {$fqdn=[Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName} catch {}
        $os='';try {$os=(Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).Caption} catch {}
        [pscustomobject]@{Computer=$env:COMPUTERNAME;Fqdn=$fqdn;OS=$os;Roles=$roles;Rows=$rows;Certs=$certs;Issues=$issues;Adfs=$adfs;Wap=$wap}
    }
    function Assert-Installed($Hash,$Names) {
        $c=Find-Cert $Hash
        if (!$c) { throw "Replacement $Hash not in LocalMachine\My" }
        Assert-Metadata (Get-CertMetadata $c) $Names -RequireKey
        # Use the target's trust configuration; never disable revocation or import roots.
        $chain=New-Object Security.Cryptography.X509Certificates.X509Chain
        try {
            $chain.ChainPolicy.RevocationMode=[System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online
            $chain.ChainPolicy.UrlRetrievalTimeout=[TimeSpan]::FromSeconds(10)
            if(!$chain.Build($c)) { $detail=($chain.ChainStatus|ForEach-Object {"$($_.Status): $($_.StatusInformation.Trim())"}) -join '; '; throw "Replacement chain validation failed on target: $detail" }
        } finally {$chain.Dispose()}
        return $c
    }
    function Import-CertificateSafely($Data,$Password,$Hash,$Names) {
        Assert-Admin
        $existing=Find-Cert $Hash
        if ($existing -and $existing.HasPrivateKey) { $null=Assert-Installed $Hash $Names; return 'Already installed' }
        if (!$Data) { throw 'No PFX supplied and usable certificate not installed.' }
        # Private directory ACL, no plaintext password, remove temporary PFX in finally.
        $dir=Join-Path $env:TEMP ('COT-'+[guid]::NewGuid().ToString('N'))
        $null=New-Item -ItemType Directory -Path $dir -ErrorAction Stop
        try {
            $acl=New-Object Security.AccessControl.DirectorySecurity
            $acl.SetAccessRuleProtection($true,$false)
            $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
            foreach ($identity in @($sid,(New-Object Security.Principal.SecurityIdentifier('S-1-5-18')),(New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))) {
                $rule=New-Object Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow'); $acl.AddAccessRule($rule)
            }
            Set-Acl -LiteralPath $dir -AclObject $acl -ErrorAction Stop
            $file=Join-Path $dir 'certificate.pfx'; [IO.File]::WriteAllBytes($file,[byte[]]$Data)
            $preview=Get-PfxData -FilePath $file -Password $Password -ErrorAction Stop
            $leaves=@($preview.EndEntityCertificates)
            if ($leaves.Count -ne 1 -or (Normalize-Thumb $leaves[0].Thumbprint) -ne $Hash) { throw 'PFX does not contain exactly the selected end-entity certificate.' }
            Assert-Metadata (Get-CertMetadata $leaves[0]) $Names
            # Reject bundled self-issued CA certificates rather than implicitly trusting new roots.
            foreach ($other in @($preview.OtherCertificates)) { if ($other -and $other.Subject -eq $other.Issuer -and !(Test-Path "Cert:\LocalMachine\Root\$($other.Thumbprint)")) { throw 'PFX includes an untrusted self-issued certificate. Review chain and import trust separately.' } }
            $null=Import-PfxCertificate -FilePath $file -CertStoreLocation Cert:\LocalMachine\My -Password $Password -ErrorAction Stop
            $null=Assert-Installed $Hash $Names
            return 'Imported and validated'
        } finally { try {Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction Stop} catch {throw "Encrypted temporary PFX directory cleanup failed; remove securely on target: $dir"} }
    }
    function Assert-Expected($Current,$Expected,$New) {
        if (!$Current) {throw 'Current binding disappeared; rediscover.'}
        if ($Current -eq $New) {return $false}
        if ($Current -ne $Expected) {throw "Binding changed since discovery: $Current. Rediscover before applying."}
        return $true
    }
    function Assert-AdfsScope($State,$Plan) {
        if(!$State.FarmKnown -or !$State.Name -or $State.Name -ne $Plan.FederationName) {throw 'AD FS federation/farm configuration changed.'}
        $diff=@(Compare-Object -ReferenceObject @($Plan.ApprovedMembers|Sort-Object -Unique) -DifferenceObject @($State.Members|Sort-Object -Unique))
        if($diff.Count){throw 'AD FS farm membership changed since approval.'}
        if($State.SyncRole -eq 'SecondaryComputer'){throw 'AD FS secondary cannot own this change.'}
        if(@($State.Members).Count -gt 1 -and ($State.SyncRole -ne 'PrimaryComputer' -or [int]$State.Behavior -lt 3)){throw 'Multi-node operation requires a verified primary and AD FS 2016+ farm behavior.'}
    }
    function Assert-WapScope($State,$Plan) {
        if(!$State.Name -or $State.Name -ne $Plan.FederationName){throw 'WAP federation hostname changed.'}
        if(@($Plan.ApprovedMembers).Count){
            if(!@($State.Members).Count -or @(Compare-Object -ReferenceObject @($Plan.ApprovedMembers|Sort-Object -Unique) -DifferenceObject @($State.Members|Sort-Object -Unique)).Count){throw 'WAP connected server membership changed since approval.'}
        } else {throw 'WAP connected server membership not discovered; automatic shared publication update blocked.'}
    }
    function Apply-Role($Plan) {
        Assert-Admin
        $null=Assert-Installed $Plan.NewThumb $Plan.Names
        $new=$Plan.NewThumb; $expected=@($Plan.Rows); $kind=$Plan.Kind
        switch ($kind) {
            'IIS' {
                $r=$expected[0]; Import-Module WebAdministration -ErrorAction Stop
                $shared=@(Get-IisRows ((Installed 'MSExchangeTransport') -or (Installed 'MSExchangeIS'))|Where-Object {$_.Extra.Endpoint -eq $r.Extra.Endpoint});if($shared.Count -ne 1){throw 'Shared or changed HTTP.sys binding; manual review required.'}
                $b=@(Get-WebBinding -Name $r.Extra.Site -Protocol https -ErrorAction Stop | Where-Object {$_.bindingInformation -eq $r.Extra.Binding})
                if ($b.Count -ne 1 -or [int]$b[0].sslFlags -ne [int]$r.Extra.Flags -or ([int]$b[0].sslFlags -band 2) -or $r.Extra.Port -ne 443) {throw 'IIS binding changed, unsupported or protected.'}
                if (Assert-Expected (Iis-Hash $b[0]) $r.Thumb $new) { $b[0].AddSslCertificate($new,'My') }
            }
            'AdfsSSL' {
                $state=Get-AdfsState
                Assert-AdfsScope $state $Plan
                $current=@($state.Bindings); if($current.Count -ne $expected.Count){throw 'AD FS binding set changed; rediscover.'}
                foreach ($b in $current) { $r=@($expected | Where-Object {$_.Id -eq "$($b.HostName):$($b.PortNumber)"}); if($r.Count -ne 1){throw 'AD FS binding changed'}; $null=Assert-Expected (Thumb $b) $r[0].Thumb $new }
                if(@($current|Where-Object {(Thumb $_) -ne $new}).Count){
                    if(@($current|Where-Object {$_.HostName -eq ('certauth.'+$state.Name) -and [int]$_.PortNumber -eq 443}).Count){
                        Set-AdfsAlternateTlsClientBinding -Thumbprint $new -ErrorAction Stop
                    }else{Set-AdfsSslCertificate -Thumbprint $new -ErrorAction Stop}
                }
            }
            'AdfsComm' {
                $state=Get-AdfsState
                Assert-AdfsScope $state $Plan
                $c=Get-AdfsCertificate -CertificateType Service-Communications -ErrorAction Stop; $hash=$c.Thumbprint; if(!$hash){$hash=$c.Certificate.Thumbprint}
                if (Assert-Expected (Normalize-Thumb $hash) $expected[0].Thumb $new) {Set-AdfsCertificate -CertificateType Service-Communications -Thumbprint $new -ErrorAction Stop}
            }
            'WapSSL' {
                $state=Get-WapState
                if (!$state.Healthy) {throw 'WAP unhealthy. Run explicit trust recovery first, then rediscover.'}
                if ($state.Https.Status -ne 'OK') {throw "Federation HTTPS failed: $($state.Https.Detail)"}
                $current=@($state.Bindings); if($current.Count -ne $expected.Count){throw 'WAP binding set changed; rediscover.'}
                foreach($b in $current){$r=@($expected|Where-Object {$_.Id -eq "$($b.HostName):$($b.PortNumber)"}); if($r.Count -ne 1){throw 'WAP binding changed'}; $null=Assert-Expected (Thumb $b) $r[0].Thumb $new}
                if(@($current|Where-Object {(Thumb $_) -ne $new}).Count){Set-WebApplicationProxySslCertificate -Thumbprint $new -ErrorAction Stop}
            }
            'WapApp' {
                $state=Get-WapState
                if(!$state.Healthy -or $state.Https.Status -ne 'OK'){throw 'WAP trust/service/federation HTTPS unhealthy.'}
                Assert-WapScope $state $Plan
                $r=$expected[0];$app=@($state.Apps|Where-Object {[string]$_.ID -eq $r.Id})
                if($app.Count -ne 1 -or [string]$app[0].ExternalUrl -ne $r.Extra.Url -or [string]$app[0].BackendServerUrl -ne $r.Extra.Backend -or [string]$app[0].ExternalPreauthentication -ne $r.Extra.Auth){throw 'Publication changed since discovery.'}
                if(Assert-Expected (Normalize-Thumb $app[0].ExternalCertificateThumbprint) $r.Thumb $new){Set-WebApplicationProxyApplication -ID $app[0].ID -ExternalCertificateThumbprint $new -ErrorAction Stop}
            }
            'Rdp' {
                $r=$expected[0];$listener=Get-WmiObject -Namespace root\cimv2\terminalservices -Class Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'" -ErrorAction Stop
                if([int]$listener.SSLCertificateSHA1HashType -ne 3){throw 'Listener is not using a custom certificate; refusing to overwrite policy/default binding.'}
                if(Assert-Expected (Normalize-Thumb $listener.SSLCertificateSHA1Hash) $r.Thumb $new){
                    Assert-RdpKeyAccess (Find-Cert $new)
                    $null=Set-WmiInstance -Path $listener.__PATH -Arguments @{SSLCertificateSHA1Hash=$new} -ErrorAction Stop
                }
            }
            'RdsRole' {
                $r=$expected[0];Import-Module RemoteDesktop -ErrorAction Stop
                $c=@(Get-RDCertificate -ConnectionBroker $r.Extra.Broker -ErrorAction Stop|Where-Object {[string]$_.Role -eq $r.Id})
                if($c.Count -ne 1){throw 'RDS role not found.'}
                if(Assert-Expected (Normalize-Thumb $c[0].Thumbprint) $r.Thumb $new){
                    if($Plan.PfxPath){
                        if((Get-FileHash -LiteralPath $Plan.PfxPath -Algorithm SHA256).Hash -ne $Plan.PfxHash){throw 'PFX file changed since plan approval.'}
                        $leaf=@((Get-PfxData -FilePath $Plan.PfxPath -Password $Plan.PfxPassword -ErrorAction Stop).EndEntityCertificates)
                        if($leaf.Count -ne 1 -or (Normalize-Thumb $leaf[0].Thumbprint) -ne $new){throw 'RDS PFX does not match approved replacement.'}
                        Set-RDCertificate -Role $r.Id -ImportPath $Plan.PfxPath -Password $Plan.PfxPassword -ConnectionBroker $r.Extra.Broker -Force -ErrorAction Stop
                    }else{
                        if(!(Get-Command Set-RDCertificate).Parameters.ContainsKey('Thumbprint')){throw 'This RDS version requires a PFX file.'}
                        Set-RDCertificate -Role $r.Id -Thumbprint $new -ConnectionBroker $r.Extra.Broker -Force -ErrorAction Stop
                    }
                }
            }
            default {throw "Unsupported automatic operation: $kind"}
        }
    }
    switch ($Action) {
        'Discover' { Discover }
        'Validate' { Assert-Admin; $null=Assert-Installed $Arg.Thumb $Arg.Names; 'Validated' }
        'Stage' { Import-CertificateSafely $Arg.Data $Arg.Password $Arg.Thumb $Arg.Names }
        'Apply' { Apply-Role $Arg }
        'Probe' { Test-Federation $Arg.Name }
        'Events' {
            foreach($log in @('AD FS/Admin','Microsoft-Windows-WebApplicationProxy/Admin')){
                foreach($e in @(Get-WinEvent -FilterHashtable @{LogName=$log;Level=2,3;StartTime=(Get-Date).AddMinutes(-15)} -MaxEvents 3 -ErrorAction SilentlyContinue)){
                    if(!$e){continue};$message=([string]$e.Message -replace '\s+',' ');if($message.Length -gt 450){$message=$message.Substring(0,450)+'...'}
                    [pscustomobject]@{Log=$log;Time=$e.TimeCreated;Id=$e.Id;Message=$message}
                }
            }
        }
        'StartWap' {
            Assert-Admin;$state=Get-WapState
            if($state.Https.Status -ne 'OK'){throw 'Federation HTTPS not healthy.'}
            if($state.Service -ne 'Running'){Start-Service appproxysvc -ErrorAction Stop}
            $after=Get-WapState
            if(!$after.Healthy){throw 'WAP service/configuration still unhealthy.'}
            'WAP service running and configuration readable.'
        }
        'Trust' {
            Assert-Admin; $state=Get-WapState
            if ($state.Healthy) {throw 'WAP configuration is healthy; automatic trust repair refused.'}
            if (!$state.Name -or $state.Name -ne $Arg.Name) {throw 'Federation name changed or could not be determined from configuration.'}
            if ($state.Https.Status -ne 'OK') {throw "Federation HTTPS failed: $($state.Https.Detail)"}
            $names=@($state.Name)+@($state.Bindings | Where-Object {$_.HostName -and $_.HostName -ne 'localhost'} | ForEach-Object {$_.HostName})
            $null=Assert-Installed $Arg.Thumb $names
            $null=Install-WebApplicationProxy -FederationServiceName $state.Name -CertificateThumbprint $Arg.Thumb -FederationServiceTrustCredential $Arg.Credential -ErrorAction Stop
            $after=Get-WapState
            if(!$after.Healthy){throw 'Trust command returned but WAP is still unhealthy.'}
            if(@($after.Bindings|Where-Object {(Thumb $_) -ne $Arg.Thumb}).Count -or !$after.Bindings.Count){throw 'WAP binding verification failed after trust repair.'}
            'WAP trust repaired; configuration and service verified. External authentication still needs testing.'
        }
        default {throw "Unknown worker action $Action"}
    }
}
# param must be first in the dynamically assembled worker.
$workerText=$WorkerBody.ToString() -replace '^\s*param\(\$Action, \$Arg\)\s*',''
$Worker=[scriptblock]::Create("param(`$Action,`$Arg)`n"+($CommonCode -join "`n")+"`n"+$workerText)

function Close-Node($Node) {
    if ($script:ExchangeContexts.ContainsKey($Node.Name)) {
        $x=$script:ExchangeContexts[$Node.Name]
        if($x.Module){Remove-Module -ModuleInfo $x.Module -Force -ErrorAction SilentlyContinue}
        if($x.Session){Remove-PSSession $x.Session -ErrorAction SilentlyContinue}
        $script:ExchangeContexts.Remove($Node.Name)
    }
    if($Node.Session){Remove-PSSession $Node.Session -ErrorAction SilentlyContinue;$Node.Session=$null}
}
function Invoke-Node($Node,$Action,$Argument) {
    if ($Node.Local) { return (& $Worker $Action $Argument) }
    if (!$Node.Session -or $Node.Session.State -ne 'Opened') { throw "No open WinRM session for $($Node.Name). Rediscover or reconnect." }
    Invoke-Command -Session $Node.Session -ScriptBlock $Worker -ArgumentList @($Action,$Argument) -ErrorAction Stop
}
function Parse-Servers($Text) {
    $out=@()
    foreach($line in @($Text -split "`r?`n")) {
        $clean=($line -split '#',2)[0]
        foreach($name in @($clean -split '[,;\s]+' | Where-Object {$_})) {
            if($name -notmatch '^[a-zA-Z0-9][a-zA-Z0-9.\-]*$' -or $name.Length -gt 253){throw "Invalid server name: $name (use hostname/FQDN or IPv4; no URI or credentials)."}
            if($out -notcontains $name){$out+=$name}
        }
    }
    return $out
}
function Add-Nodes($Names) {
    if(!@($Names).Count){return}
    Section 'Remote authentication'
    Say '1. Current Windows credentials (Kerberos)'
    Say '2. Shared administrator credentials (Kerberos)'
    Say '3. Per-server credentials and transport'
    Say '0. Cancel'
    $mode=Read-Host 'Choice';if($mode -notin @('1','2','3')){return}
    $shared=$null;if($mode -eq '2'){$shared=Get-Credential -Message 'Domain account with remote administrator rights';if(!$shared){return}}
    foreach($name in $Names){
        if($script:Nodes.Contains($name)){continue}
        $cred=$shared;$ssl=$false;$auth='Kerberos'
        if($mode -eq '3'){
            $choice=Read-Host "$name : [K] Kerberos (domain), [H] HTTPS + Negotiate (DMZ), [S] skip"
            if($choice -notin @('K','H')){continue}
            if($choice -eq 'H'){$ssl=$true;$auth='Negotiate'}
            $cred=Get-Credential -Message "Administrator credentials for $name";if(!$cred){continue}
        }
        $node=[pscustomobject]@{Name=$name;Local=$false;Session=$null;Credential=$cred;Ssl=$ssl;Auth=$auth;Error=''}
        $script:Nodes.Add($name,$node)
        Connect-Node $node
    }
}
function Connect-Node($Node) {
    if($Node.Local){return}
    Close-Node $Node
    try {
        $params=@{ComputerName=$Node.Name;Authentication=$Node.Auth;ErrorAction='Stop';SessionOption=(New-PSSessionOption -OpenTimeout 15000 -OperationTimeout 180000)}
        if($Node.Ssl){$params.UseSSL=$true};if($Node.Credential){$params.Credential=$Node.Credential}
        $Node.Session=New-PSSession @params;$Node.Error='';Say "[OK] $($Node.Name) connected" Green
    } catch {$Node.Error=$_.Exception.Message;Say "[FAILED] $($Node.Name): $($Node.Error)" Red}
}
function Add-Local {
    $name=$env:COMPUTERNAME
    if(!$script:Nodes.Contains($name)){$script:Nodes.Add($name,[pscustomobject]@{Name=$name;Local=$true;Session=$null;Credential=$null;Ssl=$false;Auth='Local';Error=''})}
}
function Get-ExchangeContext($Node,$Discovery) {
    if($script:ExchangeContexts.ContainsKey($Node.Name)){return $script:ExchangeContexts[$Node.Name]}
    $commands=@('Get-ExchangeCertificate','Enable-ExchangeCertificate','Get-ReceiveConnector','Set-ReceiveConnector','Get-SendConnector','Set-SendConnector','Get-TransportService','Get-AuthConfig')
    if($Node.Local -and (Get-Command Get-ExchangeCertificate -ErrorAction SilentlyContinue)) {
        $context=[pscustomobject]@{Prefix='';Module=$null;Session=$null;Server=$Discovery.Computer}
    } else {
        if($Node.Ssl){throw 'Exchange management endpoint requires a domain Kerberos connection in this build. Use local Exchange Management Shell.'}
        if(!$Discovery.Fqdn -or $Discovery.Fqdn -notmatch '^[a-zA-Z0-9][a-zA-Z0-9.\-]*$'){throw 'Exchange FQDN not resolved.'}
        $params=@{ConfigurationName='Microsoft.Exchange';ConnectionUri="http://$($Discovery.Fqdn)/PowerShell/";Authentication='Kerberos';ErrorAction='Stop';SessionOption=(New-PSSessionOption -OpenTimeout 15000 -OperationTimeout 180000)}
        if($Node.Credential){$params.Credential=$Node.Credential}
        $session=New-PSSession @params
        try {
            $script:SessionCounter++;$prefix="COT$($script:SessionCounter)"
            $module=Import-PSSession -Session $session -Prefix $prefix -CommandName $commands -DisableNameChecking -AllowClobber -ErrorAction Stop
            # Import into script/global scope because discovery and mutation run in different functions.
            Import-Module -ModuleInfo $module -Global -Prefix $prefix -DisableNameChecking -ErrorAction Stop
            $context=[pscustomobject]@{Prefix=$prefix;Module=$module;Session=$session;Server=$Discovery.Computer}
        } catch {Remove-PSSession $session -ErrorAction SilentlyContinue;throw}
    }
    $script:ExchangeContexts[$Node.Name]=$context;return $context
}
function Ex($Context,$Command,$Parameters=@{}) {
    $parts=$Command -split '-',2;$name=$parts[0]+'-'+$Context.Prefix+$parts[1]
    if(!(Get-Command $name -ErrorAction SilentlyContinue)){throw "Exchange cmdlet unavailable: $Command (RBAC/module)."}
    & $name @Parameters -ErrorAction Stop
}
function Ex-Row($D,$Kind,$Id,$Label,$Hash,$Names,$Evidence,$Eligible,$Scope='Node',$Extra=$null) {
    $hash=Normalize-Thumb $Hash;$c=@($D.Certs|Where-Object {$_.Thumb -eq $hash -and $_.Store -eq 'My'}|Select-Object -First 1)
    if(!$c.Count){$Eligible=$false;$Evidence+='; certificate unresolved'}
    $names=@($Names|Where-Object {$_}|Sort-Object -Unique);if(!$names.Count -and $c.Count){$names=@($c[0].Names)}
    if(!$names.Count){$Eligible=$false}
    [pscustomobject]@{Role='Exchange';Kind=$Kind;Id=[string]$Id;Label=$Label;Thumb=$hash;Subject=if($c.Count){$c[0].Subject}else{''};Expiry=if($c.Count){$c[0].NotAfter}else{$null};Days=if($c.Count){[math]::Floor(($c[0].NotAfter-(Get-Date)).TotalDays)}else{$null};Names=$names;Evidence=$Evidence;Eligible=[bool]$Eligible;Scope=$Scope;Store='My';Extra=$Extra}
}
function Match-ExchangeCert($Certs,$TlsName) { @($Certs|Where-Object {('<I>'+[string]$_.Issuer+'<S>'+[string]$_.Subject) -eq [string]$TlsName}) }
function Invoke-LiveTlsProbe($Address,$Port,$Name,[switch]$StartTls) {
    try {
        if(!$Address -or !$Name -or $Port -lt 1 -or $Port -gt 65535){throw 'Invalid probe address/name/port'}
        if(!('Cot20.TlsObserver' -as [type])){
            Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
namespace Cot20 {
    public sealed class Observation {
        public string Address { get; set; }
        public int Port { get; set; }
        public string Name { get; set; }
        public string Thumb { get; set; }
        public string Subject { get; set; }
        public DateTime? Expiry { get; set; }
        public string Validation { get; set; }
        public string Protocol { get; set; }
        public string Detail { get; set; }
    }
    public static class TlsObserver {
        private static string Line(Stream stream) {
            var bytes = new MemoryStream();
            for (int i=0; i<8192; i++) {
                int b=stream.ReadByte();
                if (b<0) throw new IOException("SMTP closed the connection.");
                if (b==10) return Encoding.ASCII.GetString(bytes.ToArray()).TrimEnd('\r');
                bytes.WriteByte((byte)b);
            }
            throw new IOException("SMTP line limit exceeded.");
        }
        private static string Reply(Stream stream, string code) {
            var text=new StringBuilder();
            for(int i=0;i<60;i++) {
                string line=Line(stream);
                text.AppendLine(line);
                if(line.Length<4 || !line.StartsWith(code, StringComparison.Ordinal)) throw new IOException("Unexpected SMTP reply: " + line);
                if(line[3]==' ') return text.ToString();
                if(line[3]!='-') throw new IOException("Unexpected SMTP reply format.");
            }
            throw new IOException("SMTP response limit exceeded.");
        }
        private static void Send(Stream stream, string line) {
            byte[] data=Encoding.ASCII.GetBytes(line+"\r\n");
            stream.Write(data,0,data.Length); stream.Flush();
        }
        public static Observation Run(string address, int port, string name, bool startTls) {
            var result=new Observation { Address=address, Port=port, Name=name, Thumb="", Validation="Not evaluated", Detail="" };
            try {
                using(var client=new TcpClient()) {
                    IAsyncResult pending=client.BeginConnect(address,port,null,null);
                    using(var wait=pending.AsyncWaitHandle) {
                        if(!wait.WaitOne(5000)) throw new TimeoutException("TCP connection timed out.");
                        client.EndConnect(pending);
                    }
                    result.Address=client.Client.RemoteEndPoint.ToString();
                    using(var stream=client.GetStream()) {
                        stream.ReadTimeout=5000; stream.WriteTimeout=5000;
                        if(startTls) {
                            Reply(stream,"220"); Send(stream,"EHLO cot-probe.invalid");
                            string capabilities=Reply(stream,"250");
                            if(capabilities.IndexOf("STARTTLS",StringComparison.OrdinalIgnoreCase)<0) throw new IOException("STARTTLS not advertised on this route.");
                            Send(stream,"STARTTLS"); Reply(stream,"220");
                        }
                        RemoteCertificateValidationCallback callback=delegate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) {
                            result.Validation=errors.ToString();
                            if(certificate!=null) using(var leaf=new X509Certificate2(certificate)) {
                                result.Thumb=leaf.Thumbprint; result.Subject=leaf.Subject; result.Expiry=leaf.NotAfter;
                            }
                            // Observation only. Invalid certificates are NOT accepted.
                            return errors==SslPolicyErrors.None;
                        };
                        using(var ssl=new SslStream(stream,false,callback)) {
                            ssl.ReadTimeout=5000; ssl.WriteTimeout=5000;
                            // The probe sends no credentials or mail. No revocation network check here;
                            // target-side replacement validation uses an online revocation check.
                            ssl.AuthenticateAsClient(name,null,SslProtocols.Tls12,false);
                            result.Protocol=ssl.SslProtocol.ToString(); result.Detail="TLS handshake succeeded (revocation not checked by probe).";
                        }
                    }
                }
            } catch(Exception e) { result.Detail=e.GetBaseException().Message; }
            return result;
        }
    }
}
'@ -ErrorAction Stop
        }
        [Cot20.TlsObserver]::Run([string]$Address,[int]$Port,[string]$Name,[bool]$StartTls)
    }catch{[pscustomobject]@{Address=$Address;Port=$Port;Name=$Name;Thumb='';Subject='';Expiry=$null;Validation='Unknown';Protocol='';Detail=$_.Exception.Message}}
}
function Discover-Exchange($Node,$D) {
    $rows=@();$issues=@();$context=Get-ExchangeContext $Node $D;$server=$context.Server
    $certs=@(Ex $context 'Get-ExchangeCertificate' @{Server=$server})
    if(!$certs.Count){throw 'No Exchange certificate inventory returned. Try local Exchange Management Shell; remote cmdlet limitations/RBAC may apply.'}
    $transport=Ex $context 'Get-TransportService' @{Identity=$server}
    $internal=Normalize-Thumb $transport.InternalTransportCertificateThumbprint
    $auth='';try {$auth=Normalize-Thumb (Ex $context 'Get-AuthConfig').CurrentCertificateThumbprint} catch {$issues+="OAuth certificate query: $($_.Exception.Message)"}
    if($internal){$rows+=@(Ex-Row $D 'Protected' 'InternalTransport' 'Internal transport certificate' $internal @() 'Protected internal transport' $false)}
    if($auth){$rows+=@(Ex-Row $D 'Protected' 'OAuth' 'OAuth signing certificate' $auth @() 'Protected OAuth' $false)}
    $receive=@(Ex $context 'Get-ReceiveConnector' @{Server=$server})
    $allSend=@(Ex $context 'Get-SendConnector')
    $send=@($allSend|Where-Object { @($_.SourceTransportServers|ForEach-Object {if($_.Name){[string]$_.Name}else{[string]$_}}) -contains $server })
    foreach($c in $certs) {
        $hash=Normalize-Thumb $c.Thumbprint;$services=[string]$c.Services
        if($services -eq 'None' -or !$services){continue}
        $protected=($c.IsSelfSigned -or $hash -eq $internal -or $hash -eq $auth -or $services -match 'Federation')
        $evidence='Enabled only - not proof of active usage';if($protected){$evidence='Protected / enabled only'}
        $rows+=@(Ex-Row $D 'ExchangeEnabled' $hash "Enabled: $services" $hash @() $evidence $false)
        # Explicit SMTP enable is selectable even if active usage is ambiguous. No false health claim.
        if(!$protected -and $services -match '(^|,\s*)SMTP(,|$)') {
            $rows+=@(Ex-Row $D 'ExchangeSMTP' $hash 'SMTP enable replacement (verify actual TLS separately)' $hash @() 'Candidate only - actual SMTP not verified' $true 'Node')
        }
        foreach($svc in @('POP','IMAP')) {
            if(!$protected -and $services -match "(^|,\s*)$svc(,|$)") {
                $rows+=@(Ex-Row $D 'ExchangeClient' "$svc|$hash" "$svc enable replacement" $hash @() 'Candidate only - endpoint verification required' $true 'Node' ([pscustomobject]@{Service=$svc}))
            }
        }
    }
    foreach($type in @('Receive','Send')) {
        $connectors=if($type -eq 'Receive'){$receive}else{$send}
        foreach($conn in $connectors){
            $tls=[string]$conn.TlsCertificateName
            $id=[string]$conn.Identity;$src=@();if($type -eq 'Send'){$src=@($conn.SourceTransportServers|ForEach-Object {if($_.Name){[string]$_.Name}else{[string]$_}})}
            $extra=[pscustomobject]@{TlsName=$tls;Sources=$src;Fqdn=[string]$conn.Fqdn}
            if(!$tls){$rows+=@(Ex-Row $D 'Unknown' "$type|$id" "$type connector $id" '' @() 'Implicit SMTP selection; protocol logs or live probe required' $false);continue}
            $match=@(Match-ExchangeCert $certs $tls)
            if($match.Count -ne 1){
                $rows+=@(Ex-Row $D 'Unknown' "$type|$id" "$type connector $id" '' @() "TLS issuer/subject matches $($match.Count) certificates; actual thumbprint unverified" $false);continue
            }
            $c=$match[0];$eligible=(!$c.IsSelfSigned -and (Normalize-Thumb $c.Thumbprint) -ne $internal -and (Normalize-Thumb $c.Thumbprint) -ne $auth)
            if($type -eq 'Send' -and !$src.Count){$eligible=$false}
            $ev='Configured issuer/subject - not live TLS';if($type -eq 'Send' -and $src.Count -ne 1){$ev+='; shared Send connector - complete source inventory required'}
            $rows+=@(Ex-Row $D "Exchange$type" $id "$type connector $id" $c.Thumbprint @() $ev $eligible $(if($type -eq 'Send'){'Organization connector'}else{'Node connector'}) $extra)
        }
    }
    # One inbound TCP/25 observation from this management host, not every connector.
    $probe=Invoke-LiveTlsProbe $(if($Node.Local){'127.0.0.1'}else{$Node.Name}) 25 $D.Fqdn -StartTls
    if($probe.Thumb){
        $obs=Ex-Row $D 'ObservedSMTP' 'ManagementPath25' 'SMTP STARTTLS observed (management route)' $probe.Thumb @() 'Live leaf observed on TCP/25; other routes unverified' $false 'Management network only'
        $obs.Subject=$probe.Subject;$obs.Expiry=$probe.Expiry;if($probe.Expiry){$obs.Days=[math]::Floor(($probe.Expiry-(Get-Date)).TotalDays)}
        $rows+=@($obs)
        foreach($r in @($rows|Where-Object {$_.Kind -eq 'ExchangeEnabled'})){
            if($r.Thumb -eq (Normalize-Thumb $probe.Thumb)){$r.Evidence+='; observed on management TCP/25'}
            else{$r.Evidence+='; not observed on management TCP/25 (not a deletion clearance)'}
        }
    }else{$issues+="SMTP live probe: $($probe.Detail)"}
    # Do not assume the IIS certificate is safely replaceable when Exchange inventory failed.
    $D.Rows+=@($rows);$D.Issues+=@($issues)
    $D|Add-Member -NotePropertyName Exchange -NotePropertyValue ([pscustomobject]@{Internal=$internal;OAuth=$auth;LiveSmtp=$probe;Certificates=@($certs|ForEach-Object {[pscustomobject]@{Thumb=(Normalize-Thumb $_.Thumbprint);Services=[string]$_.Services;Subject=[string]$_.Subject;Issuer=[string]$_.Issuer}})}) -Force
}
function Discover-One($Node,[switch]$Reconnect) {
    Say "Discovering $($Node.Name)..." Cyan
    try {
        if($Reconnect -and !$Node.Local -and (!$Node.Session -or $Node.Session.State -ne 'Opened')){Connect-Node $Node}
        $d=Invoke-Node $Node 'Discover' @{}
        if(!$d -or !$d.Computer){throw 'No discovery response.'}
        $d|Add-Member -NotePropertyName Target -NotePropertyValue $Node.Name -Force
        $d|Add-Member -NotePropertyName Online -NotePropertyValue $true -Force
        if($d.Roles -contains 'Exchange'){
            try{Discover-Exchange $Node $d}catch{
                $d.Issues+=@("Exchange management: $($_.Exception.Message)")
                foreach($r in @($d.Rows|Where-Object {$_.Kind -eq 'ExchangeIIS'})){$r.Eligible=$false;$r.Evidence+='; Exchange management unavailable'}
            }
        }
        Say "[OK] $($Node.Name): $($d.Roles -join ', '); $(@($d.Rows).Count) service records" Green
        return $d
    }catch{
        Say "[FAILED] $($Node.Name): $($_.Exception.Message)" Red
        return [pscustomobject]@{Target=$Node.Name;Computer='';Fqdn='';OS='';Online=$false;Roles=@();Rows=@();Certs=@();Issues=@($_.Exception.Message);Adfs=$null;Wap=$null}
    }
}
function Assert-UniqueDiscovery($Items) {
    $seen=@{}
    foreach($d in $Items){
        if(!$d.Online){continue}
        # Duplicate short names across domains also require manual disambiguation.
        $key=([string]$d.Computer).ToLowerInvariant()
        if($seen.ContainsKey($key)){
            $d.Online=$false;$d.Rows=@();$d.Certs=@();$d.Roles=@();$d.Adfs=$null;$d.Wap=$null
            $d.Issues+=@("Duplicate/ambiguous computer identity: $($d.Computer). Remove alias or duplicate server; renewal disabled for this entry.")
        }else{$seen[$key]=$d.Target}
    }
}
function Discover-All([switch]$Reconnect) {
    Section 'Read-only server discovery'
    $out=@(foreach($node in @($script:Nodes.Values)){Discover-One $node -Reconnect:$Reconnect})
    Assert-UniqueDiscovery $out
    $script:Discovery=$out
}
function Refresh-Peers($Names) {
    $out=@(foreach($d in $script:Discovery){if($Names -contains $d.Target){Discover-One $script:Nodes[$d.Target]}else{$d}})
    Assert-UniqueDiscovery $out
    $script:Discovery=$out
}
function Get-FlatRows($Discovery=$script:Discovery) {
    foreach($d in $Discovery) {foreach($r in @($d.Rows)) {
        if(!$r){continue}
        $obj=[ordered]@{Server=$d.Target;Computer=$d.Computer;Key=($d.Target+'|'+$r.Kind+'|'+$r.Id)}
        foreach($p in @('Role','Kind','Id','Label','Thumb','Subject','Expiry','Days','Names','Evidence','Eligible','Scope','Store','Extra')){$obj[$p]=$r.$p}
        [pscustomobject]$obj
    }}
}
function Get-StatusColor($Row) {
    if($Row.Kind -eq 'ObservedSMTP'){if($null -eq $Row.Days){return 'Yellow'};if($Row.Days -lt 7){return 'Red'};if($Row.Days -lt 30){return 'Yellow'};return 'Green'}
    if($Row.Kind -in @('Protected','ExchangeEnabled','ExchangeSMTP','ExchangeClient','Unknown') -or $Row.Evidence -match 'manual|unverified|Candidate only'){return 'DarkGray'}
    if($null -eq $Row.Days){return 'Yellow'}
    if($Row.Days -lt 7){return 'Red'};if($Row.Days -lt 30){return 'Yellow'};return 'Green'
}
function Short-Hash($Hash) {if(!$Hash){return '-'};if($Hash.Length -le 16){return $Hash};return $Hash.Substring(0,8)+'...'+$Hash.Substring($Hash.Length-6)}
function Format-Days($Days){if($null -eq $Days){return 'unknown'};if($Days -lt 0){return "EXPIRED ($Days d)"};return "$Days d"}
function Show-Status {
    Section 'Certificate status (fresh discovery)'
    foreach($d in $script:Discovery){
        Say "`n$($d.Target) [$($d.Computer)] $($d.OS)" Cyan
        if(!$d.Online){Say '  Unreachable / incomplete' Red}
        foreach($r in @($d.Rows|Sort-Object Role,Label)){
            $date=if($r.Expiry){([datetime]$r.Expiry).ToString('yyyy-MM-dd')}else{'-'}
            Say ('  {0,-12} {1,-17} {2,-10} {3,-17} {4}' -f $r.Role,(Format-Days $r.Days),$date,(Short-Hash $r.Thumb),$r.Label) (Get-StatusColor $r)
            Say "      $($r.Evidence) | $($r.Subject)" DarkGray
        }
        if($d.Exchange -and $d.Exchange.LiveSmtp){$p=$d.Exchange.LiveSmtp;Say "  SMTP probe: $($p.Address) | SNI [$($p.Name)] | $(Short-Hash $p.Thumb) | validation: $($p.Validation) | $($p.Detail)" DarkGray}
        if($d.Wap){Say "  WAP: $($d.Wap.Service); federation [$($d.Wap.Name)] => $($d.Wap.Https.Addresses); HTTPS $($d.Wap.Https.Status): $($d.Wap.Https.Detail)" $(if($d.Wap.Healthy -and $d.Wap.Https.Status -eq 'OK'){'Green'}else{'Yellow'})}
        if($d.Wap -and $d.Wap.Members){Say "  WAP connected servers: $($d.Wap.Members -join ', ')" DarkGray}
        if($d.Adfs){Say "  Federation: [$($d.Adfs.Name)] | $($d.Adfs.SyncRole) | Members: $($d.Adfs.Members -join ', ')" Cyan}
        foreach($i in @($d.Issues|Where-Object {$_})){Say "  [WARNING] $i" Yellow}
    }
    Say 'Gray = protected, enabled/candidate only, or manual verification. An old Exchange service flag does not prove it is still active.' DarkGray
    Say 'Configured/bound does not prove end-to-end authentication or SMTP certificate presentation.' DarkGray
}
function Get-Selection($InputText,$Items) {
    $n=@($Items).Count;if(!$n){return @()}
    $inputValue=$InputText.Trim().ToUpperInvariant()
    switch($inputValue){
        'ALL' {return @($Items)}
        'EXPIRED' {return @($Items|Where-Object {$null -ne $_.Days -and $_.Days -lt 0 -and $_.AutoSelect})}
        'CRITICAL' {return @($Items|Where-Object {$null -ne $_.Days -and $_.Days -lt 7 -and $_.AutoSelect})}
        'WARNING' {return @($Items|Where-Object {$null -ne $_.Days -and $_.Days -lt 30 -and $_.AutoSelect})}
        '0' {return @()}
        '' {return @()}
    }
    $numbers=@();foreach($part in @($inputValue -split ',')){
        $part=$part.Trim();if($part -match '^(\d+)-(\d+)$'){$a=[int]$Matches[1];$b=[int]$Matches[2];if($a -lt 1 -or $b -gt $n -or $a -gt $b){throw "Invalid range $part"};$numbers+=@($a..$b)}
        elseif($part -match '^\d+$'){$i=[int]$part;if($i -lt 1 -or $i -gt $n){throw "Invalid item $part"};$numbers+=$i}else{throw "Invalid selection $part"}
    }
    foreach($i in @($numbers|Sort-Object -Unique)){$Items[$i-1]}
}
function Choose-Items($Prompt,$Items) {
    while($true){try{return @(Get-Selection (Read-Host $Prompt) $Items)}catch{Say $_.Exception.Message Yellow}}
}
function Show-Inventory {
    Section 'Installed certificate inventory'
    foreach($d in $script:Discovery){Say "`n$($d.Target)" Cyan;foreach($c in @($d.Certs|Sort-Object NotAfter)){
        $days=[math]::Floor(($c.NotAfter-(Get-Date)).TotalDays);$refs=@($d.Rows|Where-Object {$_.Thumb -eq $c.Thumb -and $_.Kind -notin @('ExchangeEnabled','ExchangeSMTP','ExchangeClient')})
        Say "  $($c.Thumb)  $(Format-Days $days)  $($c.Store)  $($c.Subject)" $(if($refs.Count -eq 0){'DarkGray'}elseif($days -lt 7){'Red'}elseif($days -lt 30){'Yellow'}else{'Green'})
        Say "    Private key: $($c.PrivateKey) | Discovered references: $($refs.Label -join '; ') | DNS: $($c.Names -join ', ')" DarkGray
    }}
    Say 'No discovered reference does NOT mean safe to delete. No certificate deletion implemented.' Yellow
}
function Get-RenewalGroups {
    $rows=@(Get-FlatRows|Where-Object {$_.Eligible -and $_.Thumb})
    foreach($group in @($rows|Group-Object Server,Thumb)){
        $g=@($group.Group);$days=$g[0].Days
        [pscustomobject]@{Server=$g[0].Server;Thumb=$g[0].Thumb;Subject=$g[0].Subject;Days=$days;Rows=$g;AutoSelect=[bool](@($g|Where-Object {$_.Kind -notin @('ExchangeSMTP','ExchangeClient')}).Count)}
    }
}
function Read-Pfx($Path) {
    $file=Get-Item -LiteralPath $Path -ErrorAction Stop
    if($file.PSIsContainer -or $file.Extension -notin @('.pfx','.p12')){throw 'Select a PFX/P12 file.'}
    if($file.Length -gt 2MB){throw 'PFX exceeds 2 MB limit. Import manually on targets.'}
    if($script:PfxCache.ContainsKey($file.FullName)){
        $cached=$script:PfxCache[$file.FullName];if($cached.Hash -eq (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash){return $cached};$script:PfxCache.Remove($file.FullName)
    }
    $pass=Read-Host "PFX password for $($file.Name)" -AsSecureString
    $data=[IO.File]::ReadAllBytes($file.FullName)
    $pfx=Get-PfxData -FilePath $file.FullName -Password $pass -ErrorAction Stop
    $leaves=@($pfx.EndEntityCertificates);if($leaves.Count -ne 1){throw 'PFX must contain exactly one end-entity certificate.'}
    $meta=Get-CertMetadata $leaves[0]
    $sha=[Security.Cryptography.SHA256]::Create();try{$dataHash=[BitConverter]::ToString($sha.ComputeHash($data)).Replace('-','')}finally{$sha.Dispose()}
    if($dataHash -ne (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash){throw 'PFX changed while being read. Select again.'}
    $obj=[pscustomobject]@{Type='PFX';Path=$file.FullName;Hash=$dataHash;Data=$data;Password=$pass;Cert=$meta}
    $script:PfxCache[$file.FullName]=$obj;return $obj
}
function Select-Replacement($D,$Names,$OldThumbs) {
    Section "Replacement certificate for $($D.Target)"
    Say "Required DNS names: $($Names -join ', ')" Cyan
    $choices=@()
    foreach($c in @($D.Certs|Where-Object {$_.Store -eq 'My' -and $_.PrivateKey})){
        if(@($OldThumbs).Count -eq 1 -and $OldThumbs -contains $c.Thumb){continue}
        try {Assert-Metadata $c $Names -RequireKey;$choices+=[pscustomobject]@{Type='Installed';Cert=$c;Path='';Data=$null;Password=$null}} catch {}
    }
    $files=@(Get-ChildItem -LiteralPath $Root -File -ErrorAction SilentlyContinue|Where-Object {$_.Extension -in @('.pfx','.p12')}|Sort-Object Name)
    # Preview a file only when requested; do not ask passwords for unrelated PFXs.
    foreach($f in $files){
        $cached=$script:PfxCache[$f.FullName]
        if($cached -and $cached.Hash -eq (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash){
            try{Assert-Metadata $cached.Cert $Names;$choices+=[pscustomobject]@{Type='File';Path=$f.FullName;Cert=$cached.Cert}}catch{continue}
        }else{$choices+=[pscustomobject]@{Type='File';Path=$f.FullName;Cert=$null}}
    }
    for($i=0;$i -lt $choices.Count;$i++){
        $c=$choices[$i];if($c.Type -eq 'Installed'){Say "$($i+1). Installed: $($c.Cert.Subject) | $($c.Cert.NotAfter.ToString('yyyy-MM-dd')) | $($c.Cert.Thumb)" Green}elseif($c.Cert){Say "$($i+1). PFX: $($c.Path) | validated coverage | expires $($c.Cert.NotAfter.ToString('yyyy-MM-dd'))" Green}else{Say "$($i+1). PFX: $($c.Path) (password/coverage check on selection)"}
    }
    Say 'P. Enter PFX path manually';Say '0. Skip this certificate group'
    while($true){
        $sel=Read-Host 'Select replacement'
        if($sel -eq '0' -or !$sel){return $null}
        try {
            if($sel -eq 'P'){$path=(Read-Host 'Full PFX path').Trim('"');$candidate=Read-Pfx $path}
            elseif($sel -match '^\d+$' -and [int]$sel -ge 1 -and [int]$sel -le $choices.Count){$choice=$choices[[int]$sel-1];if($choice.Type -eq 'File'){$candidate=Read-Pfx $choice.Path}else{$candidate=$choice}}
            else{throw 'Invalid choice.'}
            Assert-Metadata $candidate.Cert $Names -RequireKey:($candidate.Type -eq 'Installed')
            $old=@($D.Certs|Where-Object {$OldThumbs -contains $_.Thumb})
            if($old.Count -and @($old|Where-Object {$_.NotAfter -ge $candidate.Cert.NotAfter -and $_.Thumb -ne $candidate.Cert.Thumb}).Count){if(!(Ask-Yes 'Replacement does not extend all selected certificate expiry dates. Continue anyway?')){continue}}
            Say "Selected: $($candidate.Cert.Subject) | $($candidate.Cert.Thumb) | expires $($candidate.Cert.NotAfter)" Green
            return $candidate
        } catch {Say "[BLOCKED] $($_.Exception.Message)" Yellow}
    }
}
function New-PlanItem($D,$Kind,$Rows,$Replacement) {
    $names=@($Rows|ForEach-Object {$_.Names}|Where-Object {$_}|Sort-Object -Unique)
    [pscustomobject]@{Server=$D.Target;Kind=$Kind;Rows=@($Rows);Names=$names;NewThumb=$Replacement.Cert.Thumb;Replacement=$Replacement;Label=($Rows.Label -join '; ');Scope=($Rows.Scope|Select-Object -First 1);Peers=@($D.Target);PeerRows=@();ApprovedMembers=@();FederationName='';SourceNames=@();Status='Planned';Detail=''}
}
function Get-NodeDiscovery($Name){$script:Discovery|Where-Object {$_.Target -eq $Name}|Select-Object -First 1}
function Build-Plan {
    $groups=@(Get-RenewalGroups)
    if(!$groups.Count){Say 'No eligible certificate groups. Check discovery issues and trust health.' Yellow;return @()}
    Section 'Select certificate groups'
    for($i=0;$i -lt $groups.Count;$i++){$g=$groups[$i];Say "$($i+1). $($g.Server) | $(Format-Days $g.Days) | $(Short-Hash $g.Thumb) | $($g.Subject)" $(if(!$g.AutoSelect){'DarkGray'}elseif($null -eq $g.Days){'Yellow'}elseif($g.Days -lt 7){'Red'}elseif($g.Days -lt 30){'Yellow'}else{'Green'});Say "    $($g.Rows.Label -join '; ')" DarkGray}
    Say 'Select 1,3-5 or EXPIRED / CRITICAL / WARNING / ALL. Automatic expiry shortcuts exclude enabled-only SMTP/POP/IMAP candidates.' Cyan
    $selected=@(Choose-Items 'Certificate groups (0=cancel)' $groups)
    $plan=@();$dedup=@{}
    foreach($g in $selected){
        $d=Get-NodeDiscovery $g.Server
        Section "$($g.Server) - $($g.Subject)"
        $rows=@($g.Rows)
        for($j=0;$j -lt $rows.Count;$j++){Say "$($j+1). $($rows[$j].Label) [$($rows[$j].Evidence)]"}
        $chosen=@(Choose-Items 'Service rows (ALL or numbers/ranges; 0=skip)' $rows)
        if(!$chosen.Count){continue}
        $expanded=@()
        foreach($r in $chosen){
            # Native AD FS/WAP SSL and Exchange IIS operations affect all relevant bindings.
            if($r.Kind -in @('AdfsSSL','WapSSL','ExchangeIIS')){
                $set=@(Get-FlatRows|Where-Object {$_.Server -eq $g.Server -and $_.Kind -eq $r.Kind})
                if(@($set|Where-Object {!$_.Eligible}).Count -or !$set.Count){Say "[BLOCKED] $($r.Kind) has unresolved or protected bindings." Yellow;continue}
                if($r.Kind -eq 'ExchangeIIS' -and @($set.Thumb|Sort-Object -Unique).Count -ne 1){Say '[BLOCKED] Exchange default website has multiple different HTTPS certificates. Manual review required.' Yellow;continue}
                $expanded+=@($set)
            }else{$expanded+=$r}
        }
        $expanded=@($expanded|Sort-Object Key -Unique)
        $expanded=@($expanded|Where-Object {!$dedup.ContainsKey($_.Key)})
        if(!$expanded.Count){continue}
        $names=@($expanded|ForEach-Object {$_.Names}|Where-Object {$_}|Sort-Object -Unique)
        Say 'Planned services (native whole-binding operations expanded):' Cyan;$expanded|ForEach-Object{Say "  $($_.Label)"}
        $replacement=Select-Replacement $d $names @($expanded.Thumb|Sort-Object -Unique)
        if(!$replacement){continue}
        foreach($kindGroup in @($expanded|Group-Object Kind)){
            if($kindGroup.Name -in @('AdfsSSL','WapSSL','ExchangeIIS')){$plan+=@(New-PlanItem $d $kindGroup.Name @($kindGroup.Group) $replacement)}
            else{foreach($r in @($kindGroup.Group)){$plan+=@(New-PlanItem $d $r.Kind @($r) $replacement)}}
            foreach($r in $kindGroup.Group){$dedup[$r.Key]=$true}
        }
    }
    return @($plan)
}

# Resolve shared scope from authoritative membership before deployment; never assume
# one discovered node means there are no other nodes. Explicit scope approval required.
function Resolve-Members($Names,$Candidates) {
    $result=@()
    foreach($name in @($Names|Where-Object {$_}|Sort-Object -Unique)){
        $n=([string]$name).TrimEnd('.')
        $match=@($Candidates|Where-Object {
            ([string]$_.Fqdn).TrimEnd('.') -eq $n -or ([string]$_.Target).TrimEnd('.') -eq $n -or ($n -notmatch '\.' -and $_.Computer -eq $n)
        })
        if($match.Count -ne 1){throw "Member [$n] not uniquely discovered. Add its exact server name and retry."}
        $result+=$match[0]
    }
    return @($result|Sort-Object Target -Unique)
}
function Confirm-Scopes($Plan) {
    $out=@();$seen=@{}
    foreach($p in $Plan){
        $d=Get-NodeDiscovery $p.Server
        if($p.Kind -in @('AdfsSSL','AdfsComm','WapApp','ExchangeSend')){
            $key=switch($p.Kind){
                'AdfsSSL' {'ADFS|'+$d.Adfs.Name+'|SSL'}
                'AdfsComm' {'ADFS|'+$d.Adfs.Name+'|COMM'}
                'WapApp' {'WAP|'+$d.Wap.Name+'|'+$p.Rows[0].Id}
                'ExchangeSend' {'SEND|'+$p.Rows[0].Id+'|'+$p.Rows[0].Extra.TlsName}
            }
            if($seen.ContainsKey($key)){
                $prior=$seen[$key]
                if($prior.NewThumb -ne $p.NewThumb){$prior.Status='Blocked';$prior.Detail='Conflicting replacement for shared operation';$p.Status='Blocked';$p.Detail=$prior.Detail;$out+=$p}
                continue
            }
            $seen[$key]=$p
        }
        try {
            if($p.Kind -in @('AdfsSSL','AdfsComm')){
                if(!$d.Adfs.FarmKnown -or !$d.Adfs.Name){throw 'AD FS farm membership unavailable; automatic change blocked.'}
                $p.ApprovedMembers=@($d.Adfs.Members);$p.FederationName=$d.Adfs.Name
                $farm=@($script:Discovery|Where-Object {$_.Online -and $_.Adfs -and $_.Adfs.Name -eq $d.Adfs.Name})
                $peers=@(Resolve-Members $p.ApprovedMembers $farm)
                if(!$peers.Count -or $peers.Count -ne $farm.Count -or $peers.Target -notcontains $d.Target){throw 'AD FS farm inventory does not match discovered membership.'}
                foreach($peer in $peers){
                    if(!$peer.Adfs.FarmKnown -or @(Compare-Object -ReferenceObject @($p.ApprovedMembers|Sort-Object -Unique) -DifferenceObject @($peer.Adfs.Members|Sort-Object -Unique)).Count){throw 'AD FS farm member reports inconsistent membership.'}
                }
                if($peers.Count -gt 1){
                    if([int]$d.Adfs.Behavior -lt 3){throw 'Multi-node AD FS changes require 2016+ farm behavior.'}
                    $primary=@($peers|Where-Object {$_.Adfs.SyncRole -eq 'PrimaryComputer'})
                    if($primary.Count -ne 1){throw 'AD FS primary is ambiguous (SQL farm or sync role unavailable). Use approved native procedure.'}
                    $owner=$primary[0]
                }else{$owner=$peers[0];if($owner.Adfs.SyncRole -eq 'SecondaryComputer'){throw 'Discovered AD FS node is secondary.'}}
                $p.Server=$owner.Target;$p.Peers=@($peers.Target)
                $p.PeerRows=@(Get-FlatRows|Where-Object {$p.Peers -contains $_.Server -and $_.Kind -eq $p.Kind})
                foreach($peer in $p.Peers){if(!@($p.PeerRows|Where-Object {$_.Server -eq $peer}).Count){throw "Missing AD FS binding on $peer"}}
                if(@($p.PeerRows|Where-Object {!$_.Eligible}).Count){throw 'Unresolved or ineligible AD FS binding in farm.'}
                $p.Rows=@($p.PeerRows|Where-Object {$_.Server -eq $p.Server});$p.Names=@($p.PeerRows|ForEach-Object {$_.Names}|Sort-Object -Unique)
                Assert-Metadata $p.Replacement.Cert $p.Names -RequireKey:($p.Replacement.Type -eq 'Installed')
                if($p.Peers.Count -gt 1){
                    Say "AD FS operation runs on $($p.Server) and affects farm: $($p.Peers -join ', ')" Yellow
                    Say 'Native AD FS remoting may require primary-local execution or existing approved delegation. The toolkit never enables CredSSP or changes delegation.' Yellow
                    if((Read-Host 'Type ALL FARM NODES to approve this shared scope') -cne 'ALL FARM NODES'){throw 'Shared AD FS scope not approved.'}
                }
            }
            if($p.Kind -eq 'WapApp'){
                $p.FederationName=$d.Wap.Name;$p.ApprovedMembers=@($d.Wap.Members)
                if(!$p.FederationName -or !$p.ApprovedMembers.Count){throw 'WAP ConnectedServersName unavailable. Cannot safely update shared publication.'}
                $farm=@($script:Discovery|Where-Object {$_.Online -and $_.Wap -and $_.Wap.Name -eq $d.Wap.Name})
                $peers=@(Resolve-Members $p.ApprovedMembers $farm)
                if(!$peers.Count -or $peers.Count -ne $farm.Count -or $peers.Target -notcontains $d.Target -or @($peers|Where-Object {!$_.Wap.Healthy}).Count){throw 'WAP farm incomplete or unhealthy.'}
                foreach($peer in $peers){if(!@($peer.Wap.Members).Count -or @(Compare-Object -ReferenceObject @($p.ApprovedMembers|Sort-Object -Unique) -DifferenceObject @($peer.Wap.Members|Sort-Object -Unique)).Count){throw 'WAP connected server lists disagree.'}}
                $p.Peers=@($peers.Target)
                $p.PeerRows=@(Get-FlatRows|Where-Object {$p.Peers -contains $_.Server -and $_.Kind -eq 'WapApp' -and $_.Id -eq $p.Rows[0].Id})
                if($p.PeerRows.Count -ne $peers.Count -or @($p.PeerRows|Where-Object {$_.Thumb -ne $p.Rows[0].Thumb -and $_.Thumb -ne $p.NewThumb}).Count){throw 'Publication configuration incomplete or inconsistent across proxies.'}
            }
            if($p.Kind -eq 'ExchangeSend'){
                $p.SourceNames=@($p.Rows[0].Extra.Sources)
                $sources=@(Resolve-Members $p.SourceNames @($script:Discovery|Where-Object {$_.Online -and $_.Exchange}))
                if(!$sources.Count -or $sources.Target -notcontains $d.Target){throw 'Send connector source membership unavailable.'}
                $p.Peers=@($sources.Target)
                $p.PeerRows=@(Get-FlatRows|Where-Object {$p.Peers -contains $_.Server -and $_.Kind -eq 'ExchangeSend' -and $_.Id -eq $p.Rows[0].Id})
                if($p.PeerRows.Count -ne $p.Peers.Count){throw 'Send connector does not resolve to a unique certificate on every source server.'}
                $p.Names=@($p.PeerRows|ForEach-Object {$_.Names}|Sort-Object -Unique)
                Assert-Metadata $p.Replacement.Cert $p.Names -RequireKey:($p.Replacement.Type -eq 'Installed')
                if($p.Peers.Count -gt 1){Say "Shared Send connector affects $($p.Peers -join ', ')" Yellow;if((Read-Host 'Type ALL SOURCES to approve shared connector scope') -cne 'ALL SOURCES'){throw 'Shared Exchange source scope not approved.'}}
            }
            if($p.Kind -eq 'RdsRole'){
                if(!$script:Nodes[$p.Server].Local){throw 'RDS deployment changes require local broker mode in this release (delegation/exportability).'}
                Import-Module RemoteDesktop -ErrorAction Stop
                if(!(Get-Command Set-RDCertificate -ErrorAction SilentlyContinue)){throw 'RDS management cmdlet unavailable.'}
                if($p.Replacement.Type -ne 'PFX' -and !(Get-Command Set-RDCertificate).Parameters.ContainsKey('Thumbprint')){throw 'Select a PFX on older RDS versions.'}
                Say 'RDS deployment certificate changes may affect all servers in the deployment, not just the broker.' Yellow
                if((Read-Host 'Type RDS DEPLOYMENT to approve shared scope') -cne 'RDS DEPLOYMENT'){throw 'Shared RDS deployment scope not approved.'}
            }
            if($p.Kind -in @('WapSSL','WapApp') -and (!$d.Wap -or !$d.Wap.Healthy)){throw 'WAP configuration unavailable; use explicit trust repair, then rediscover.'}
        }catch{$p.Status='Blocked';$p.Detail=$_.Exception.Message}
        $out+=$p
    }
    foreach($g in @($out|Where-Object {$_.Kind -eq 'ExchangeSMTP' -and $_.Status -eq 'Planned'}|Group-Object Server)){
        if(@($g.Group.NewThumb|Sort-Object -Unique).Count -gt 1){foreach($p in $g.Group){$p.Status='Blocked';$p.Detail='Multiple different SMTP replacements selected on same server; review explicitly.'}}
    }
    foreach($g in @($out|Where-Object {$_.Kind -eq 'WapApp' -and $_.Status -eq 'Planned'}|Group-Object FederationName)){
        Say "Shared WAP publication changes affect proxies: $($g.Group[0].Peers -join ', ')" Yellow
        if((Read-Host 'Type ALL PROXIES to approve the discovered WAP farm') -cne 'ALL PROXIES'){
            foreach($p in $g.Group){$p.Status='Blocked';$p.Detail='Shared WAP scope not approved.'}
        }
    }
    return @($out)
}
function Ensure-RunPath {
    if(!$script:RunPath){
        $base=Join-Path $env:LOCALAPPDATA 'CertificateOperationsToolkit\Reports'
        $script:RunPath=Join-Path $base ((Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
        $null=New-Item -ItemType Directory -Path $script:RunPath -Force -ErrorAction Stop
    }
}
function Save-Snapshot($Label,$Discovery) {
    Ensure-RunPath
    # Export only flattened public configuration metadata. Never serialize sessions,
    # credentials, PFX bytes/passwords, or raw role objects.
    $rows=@(Get-FlatRows $Discovery)
    $rows|Select-Object Server,Computer,Key,Role,Kind,Id,Label,Thumb,Subject,Expiry,Days,Evidence,Eligible,Scope,Store,@{n='Names';e={$_.Names -join ';'}},@{n='Configuration';e={if($_.Extra){$_.Extra | ConvertTo-Json -Depth 4 -Compress}}}|Export-Csv -LiteralPath (Join-Path $script:RunPath "$Label.csv") -NoTypeInformation -Encoding UTF8
}
function Record($Plan,$Status,$Detail) {
    $Plan.Status=$Status;$Plan.Detail=$Detail
    $script:Records.Add([pscustomobject]@{Time=Get-Date;Server=$Plan.Server;Operation=$Plan.Kind;Services=$Plan.Label;OldThumb=($Plan.Rows.Thumb -join ';');NewThumb=$Plan.NewThumb;Status=$Status;Detail=$Detail;Scope=$Plan.Scope;Peers=($Plan.Peers -join ';')})
    $color=switch($Status){'Verified'{'Green'} 'Already active'{'Green'} 'Failed'{'Red'} 'Blocked'{'Yellow'} 'Command completed - verification required'{'Yellow'} default{'Gray'}}
    Say "[$Status] $($Plan.Server) / $($Plan.Kind): $Detail" $color
    Ensure-RunPath
    $script:Records|Export-Csv -LiteralPath (Join-Path $script:RunPath 'operations.csv') -NoTypeInformation -Encoding UTF8
}
function Show-Plan($Plan) {
    Section 'Review deployment plan - no changes yet'
    foreach($p in $Plan){
        Say "$($p.Server) | $($p.Kind) | $($p.Status) | scope: $($p.Scope)" $(if($p.Status -eq 'Blocked'){'Yellow'}else{'Cyan'})
        Say "  $($p.Label)"
        Say "  Old: $($p.Rows.Thumb -join ', ')"
        Say "  New: $($p.NewThumb) | $($p.Replacement.Cert.Subject) | expires $($p.Replacement.Cert.NotAfter)"
        Say "  Stage on: $($p.Peers -join ', ')";if($p.ApprovedMembers.Count){Say "  Approved farm membership: $($p.ApprovedMembers -join ', ')"}
        if($p.Detail){Say "  $($p.Detail)" Yellow}
    }
    Say 'No certificates will be deleted. No automatic explicit service restart or reboot.' DarkGray
    Say 'Native role cmdlets may change live bindings immediately and affect active sessions. Use an approved change window.' Yellow
    Say 'Configuration snapshots are reference material, not a complete rollback or farm backup.' Yellow
}
function Stage-Plan($Plan) {
    foreach($name in @($Plan.Peers|Sort-Object -Unique)){
        $node=$script:Nodes[$name];$live=Get-NodeDiscovery $name;if(!$node -or !$live -or !$live.Online){throw "Missing or unavailable target $name"}
        $arg=@{Thumb=$Plan.NewThumb;Names=$Plan.Names;Data=$Plan.Replacement.Data;Password=$Plan.Replacement.Password}
        $result=Invoke-Node $node 'Stage' $arg
        Say "  $name - $result" Green
    }
}
function Apply-Exchange($Plan) {
    $node=$script:Nodes[$Plan.Server];$d=Get-NodeDiscovery $Plan.Server;$ctx=Get-ExchangeContext $node $d;$server=$ctx.Server
    $null=Invoke-Node $node 'Validate' @{Thumb=$Plan.NewThumb;Names=$Plan.Names}
    $new=Normalize-Thumb $Plan.NewThumb
    $certs=@(Ex $ctx 'Get-ExchangeCertificate' @{Server=$server})
    $cert=@($certs|Where-Object {(Normalize-Thumb $_.Thumbprint) -eq $new})
    if($cert.Count -ne 1){throw 'Replacement not visible to Exchange management. Import via Exchange Management Shell if required.'}
    $internal=Normalize-Thumb (Ex $ctx 'Get-TransportService' @{Identity=$server}).InternalTransportCertificateThumbprint
    if(!$internal){throw 'Internal transport certificate could not be identified; protect mail flow.'}
    if($d.Exchange -and $d.Exchange.Internal -ne $internal){throw 'Internal transport certificate changed since discovery.'}
    $r=$Plan.Rows[0]
    switch($Plan.Kind){
        'ExchangeIIS' {
            $fresh=Invoke-Node $node 'Discover' @{}
            $rows=@($fresh.Rows|Where-Object {$_.Kind -eq 'ExchangeIIS'})
            if($rows.Count -ne $Plan.Rows.Count){throw 'Exchange default web site bindings changed.'}
            foreach($b in $rows){$old=@($Plan.Rows|Where-Object {$_.Id -eq $b.Id});if($old.Count -ne 1 -or $b.Thumb -notin @($old[0].Thumb,$new)){throw 'Exchange IIS binding changed.'}}
            if(@($rows|Where-Object {$_.Thumb -ne $new}).Count){
                $null=Ex $ctx 'Enable-ExchangeCertificate' @{Server=$server;Thumbprint=$new;Services='IIS';DoNotRequireSsl=$true;Confirm=$false}
            }
        }
        'ExchangeSMTP' {
            if([string]$cert[0].Services -notmatch '(^|,\s*)SMTP(,|$)'){
                Say 'Exchange will ask whether to replace the INTERNAL SMTP certificate. Answer NO to preserve it.' Yellow
                if((Read-Host 'Type PRESERVE SMTP to open native Exchange confirmation') -cne 'PRESERVE SMTP'){throw 'SMTP enable not approved.'}
                # Never use -Force or suppress the native SMTP prompt.
                $null=Ex $ctx 'Enable-ExchangeCertificate' @{Server=$server;Thumbprint=$new;Services='SMTP'}
            }
        }
        'ExchangeClient' {
            $svc=[string]$r.Extra.Service;if($svc -notin @('POP','IMAP')){throw 'Unsupported client service'}
            if([string]$cert[0].Services -notmatch "(^|,\s*)$svc(,|$)"){$null=Ex $ctx 'Enable-ExchangeCertificate' @{Server=$server;Thumbprint=$new;Services=$svc;Confirm=$false}}
        }
        {$_ -in @('ExchangeReceive','ExchangeSend')} {
            if([string]$cert[0].Services -notmatch '(^|,\s*)SMTP(,|$)'){throw 'Replacement must first be enabled for SMTP on this server. Select SMTP enable separately.'}
            $type=if($Plan.Kind -eq 'ExchangeReceive'){'Receive'}else{'Send'}
            $current=Ex $ctx "Get-${type}Connector" @{Identity=$r.Id}
            if($type -eq 'Send'){
                $sources=@($current.SourceTransportServers|ForEach-Object {if($_.Name){[string]$_.Name}else{[string]$_}})
                if(!$sources.Count -or @(Compare-Object -ReferenceObject @($Plan.SourceNames|Sort-Object -Unique) -DifferenceObject @($sources|Sort-Object -Unique)).Count){throw 'Send connector source membership changed.'}
                foreach($peer in $Plan.Peers){
                    $pd=Get-NodeDiscovery $peer;$px=Get-ExchangeContext $script:Nodes[$peer] $pd
                    $pc=@(Ex $px 'Get-ExchangeCertificate' @{Server=$px.Server}|Where-Object {(Normalize-Thumb $_.Thumbprint) -eq $new})
                    if($pc.Count -ne 1 -or [string]$pc[0].Services -notmatch '(^|,\s*)SMTP(,|$)'){throw "Replacement is not SMTP-enabled on source $peer. Enable first and rerun."}
                }
            }
            $newTls='<I>'+[string]$cert[0].Issuer+'<S>'+[string]$cert[0].Subject
            if([string]$current.TlsCertificateName -ne $r.Extra.TlsName -and [string]$current.TlsCertificateName -ne $newTls){throw 'Connector TLS identity changed since discovery.'}
            if([string]$current.TlsCertificateName -ne $newTls){$null=Ex $ctx "Set-${type}Connector" @{Identity=$r.Id;TlsCertificateName=$newTls;Confirm=$false}}
            $after=Ex $ctx "Get-${type}Connector" @{Identity=$r.Id};if([string]$after.TlsCertificateName -ne $newTls){throw 'Connector configuration verification failed.'}
        }
        default {throw "Unsupported Exchange operation: $($Plan.Kind)"}
    }
    if($Plan.Kind -eq 'ExchangeIIS'){
        $after=Invoke-Node $node 'Discover' @{}
        foreach($protected in @($d.Rows|Where-Object {$_.Kind -in @('IIS','Protected') -and $_.Extra -and $_.Extra.Binding})){
            $current=@($after.Rows|Where-Object {$_.Kind -eq $protected.Kind -and $_.Id -eq $protected.Id})
            if($current.Count -ne 1 -or $current[0].Thumb -ne $protected.Thumb){throw 'UNRELATED IIS BINDING CHANGED (including protected 444); stop and investigate.'}
        }
    }
    $internalAfter=Normalize-Thumb (Ex $ctx 'Get-TransportService' @{Identity=$server}).InternalTransportCertificateThumbprint
    if($internalAfter -ne $internal){throw 'INTERNAL SMTP THUMBPRINT CHANGED. Stop and investigate immediately; no automatic rollback.'}
}
function Test-PlanResult($Plan,$After) {
    $flat=@(Get-FlatRows $After)
    if($Plan.Kind -in @('ExchangeSMTP','ExchangeClient','ExchangeReceive','ExchangeSend')){
        # Services/issuer-subject are configuration evidence, never actual SMTP TLS proof.
        $d=@($After|Where-Object {$_.Target -eq $Plan.Server -and $_.Online})
        if(!$d.Count -or !$d[0].Exchange){return 'Exchange rediscovery incomplete; verification required.'}
        $enabled=@($d[0].Exchange.Certificates|Where-Object {$_.Thumb -eq $Plan.NewThumb})
        $svc=if($Plan.Kind -eq 'ExchangeClient'){$Plan.Rows[0].Extra.Service}else{'SMTP'}
        if($enabled.Count -ne 1 -or $enabled[0].Services -notmatch "(^|,\s*)$svc(,|$)"){throw 'Replacement Exchange service enablement not verified.'}
        if($Plan.Kind -in @('ExchangeReceive','ExchangeSend')){
            $r=$Plan.Rows[0];$ctx=Get-ExchangeContext $script:Nodes[$Plan.Server] $d[0];$type=if($Plan.Kind -eq 'ExchangeReceive'){'Receive'}else{'Send'}
            $current=Ex $ctx "Get-${type}Connector" @{Identity=$r.Id};$wanted='<I>'+$enabled[0].Issuer+'<S>'+$enabled[0].Subject
            if([string]$current.TlsCertificateName -ne $wanted){throw 'Connector TLS configuration not verified.'}
            if($Plan.Kind -eq 'ExchangeSend'){
                foreach($peer in $Plan.Peers){$pd=@($After|Where-Object {$_.Target -eq $peer -and $_.Online});if(!$pd.Count -or !$pd[0].Exchange -or !@($pd[0].Exchange.Certificates|Where-Object {$_.Thumb -eq $Plan.NewThumb -and $_.Services -match '(^|,\s*)SMTP(,|$)'}).Count){throw "SMTP enablement not verified on source $peer"}}
            }
        }
        $probe=$d[0].Exchange.LiveSmtp
        if($Plan.Kind -ne 'ExchangeClient' -and $probe -and (Normalize-Thumb $probe.Thumb) -eq $Plan.NewThumb){return 'Configuration verified; replacement observed on management TCP/25. Other routes/outbound mail flow require testing.'}
        return 'Configuration verified; selected replacement not verified on all live paths. Test actual SMTP/POP/IMAP presentation and mail flow.'
    }
    $expected=if($Plan.Kind -in @('WapApp','AdfsSSL','AdfsComm')){@($Plan.PeerRows)}else{@($Plan.Rows)}
    foreach($r in $expected){
        $a=@($flat|Where-Object {$_.Key -eq $r.Key})
        if($a.Count -ne 1 -or $a[0].Thumb -ne $Plan.NewThumb -or !$a[0].Expiry -or $a[0].Expiry -le (Get-Date)){throw "Fresh discovery did not confirm a valid replacement for $($r.Server) / $($r.Label)."}
    }
    if($Plan.Kind -in @('WapSSL','WapApp')){
        foreach($peer in $Plan.Peers){$d=@($After|Where-Object {$_.Target -eq $peer});if(!$d.Count -or !$d[0].Wap.Healthy -or $d[0].Wap.Https.Status -ne 'OK'){throw "WAP health verification failed on $peer"}}
    }
    if($Plan.Kind -eq 'AdfsSSL'){
        $d=@($After|Where-Object {$_.Target -eq $Plan.Server})
        if(!$d.Count -or !$d[0].Adfs.Name){throw 'AD FS configuration unavailable after renewal.'}
        foreach($peer in $Plan.Peers){$check=Invoke-Node $script:Nodes[$peer] 'Probe' @{Name=$d[0].Adfs.Name};if($check.Status -ne 'OK'){throw "AD FS metadata HTTPS failed on ${peer}: $($check.Detail)"}}
    }
    return ''
}
function Export-Report($Before=$null) {
    Ensure-RunPath
    Save-Snapshot 'current' $script:Discovery
    $installed=@(foreach($d in $script:Discovery){foreach($c in @($d.Certs)){[pscustomobject]@{Server=$d.Target;Store=$c.Store;Thumb=$c.Thumb;Subject=$c.Subject;Issuer=$c.Issuer;NotBefore=$c.NotBefore;NotAfter=$c.NotAfter;Days=[math]::Floor(($c.NotAfter-(Get-Date)).TotalDays);HasPrivateKey=$c.PrivateKey;Names=$c.Names -join ';'}}})
    $installed|Export-Csv -LiteralPath (Join-Path $script:RunPath 'installed-certificates.csv') -NoTypeInformation -Encoding UTF8
    $rows=@(Get-FlatRows);$old=@{};if($Before){foreach($r in @(Get-FlatRows $Before)){$old[$r.Key]=$r}}
    $comparison=@(foreach($r in $rows){$b=$old[$r.Key];[pscustomobject]@{Server=$r.Server;Service=$r.Label;Role=$r.Role;BeforeDays=if($b){$b.Days}else{$null};AfterDays=$r.Days;BeforeThumb=if($b){$b.Thumb}else{''};AfterThumb=$r.Thumb;Expiry=$r.Expiry;Evidence=$r.Evidence}})
    if($Before){foreach($key in @($old.Keys)){if(@($rows|Where-Object {$_.Key -eq $key}).Count -eq 0){$b=$old[$key];$comparison+=[pscustomobject]@{Server=$b.Server;Service=$b.Label;Role=$b.Role;BeforeDays=$b.Days;AfterDays=$null;BeforeThumb=$b.Thumb;AfterThumb='';Expiry=$null;Evidence='Missing from fresh discovery; investigate'}}}}
    $comparison|Export-Csv -LiteralPath (Join-Path $script:RunPath 'comparison.csv') -NoTypeInformation -Encoding UTF8
    $nodes=@($script:Discovery|ForEach-Object {[pscustomobject]@{Server=$_.Target;Computer=$_.Computer;Online=$_.Online;Roles=$_.Roles -join ', ';Issues=$_.Issues -join '; '}})
    $nodes|Export-Csv -LiteralPath (Join-Path $script:RunPath 'servers-status.csv') -NoTypeInformation -Encoding UTF8
    $html=@('<h1>Certificate Operations Toolkit 2.0</h1>','<p>Configuration evidence only; end-to-end authentication and mail flow require independent tests.</p>','<h2>Servers</h2>')
    $html+=@($nodes|ConvertTo-Html -Fragment);$html+='<h2>Operations</h2>';$html+=@($script:Records|ConvertTo-Html -Fragment);$html+='<h2>Certificate status and comparison</h2>';$html+=@($comparison|ConvertTo-Html -Fragment)
    $css='body{font:14px Segoe UI,Arial;color:#162333;margin:24px}h1,h2{color:#174768}table{border-collapse:collapse;width:100%;margin-bottom:24px}th,td{border:1px solid #cbd5df;padding:7px;text-align:left;overflow-wrap:anywhere}th{background:#e4eef5}tr:nth-child(even){background:#f6f8fa}'
    ConvertTo-Html -Title 'Certificate Operations Toolkit - Report' -Head "<style>$css</style>" -Body ($html -join "`n")|Set-Content -LiteralPath (Join-Path $script:RunPath 'report.html') -Encoding UTF8
    Say "Reports: $script:RunPath" Cyan
}
function Execute-Plan($Plan) {
    $plan=@(Confirm-Scopes $Plan)
    Show-Plan $plan
    if(@($plan|Where-Object {$_.Status -eq 'Planned'}).Count -eq 0){Say 'Nothing eligible to apply.' Yellow;return}
    if((Read-Host 'Type APPLY to approve this exact deployment plan') -cne 'APPLY'){Say 'Cancelled; no deployment changes.' Yellow;return}
    $script:RunPath=$null;$script:Records.Clear();$before=@($script:Discovery)
    Save-Snapshot 'before' $before
    # Order: AD FS first, Exchange/IIS/RDS next, WAP last. Within Exchange, enable
    # SMTP before changing connectors. Never automatically continue after failure.
    $priority=@{AdfsSSL=10;AdfsComm=11;ExchangeIIS=20;ExchangeSMTP=21;ExchangeClient=22;ExchangeReceive=23;ExchangeSend=24;IIS=25;RdsRole=30;Rdp=31;WapSSL=40;WapApp=41}
    $ordered=@($plan|Sort-Object @{e={if($_.Kind -in @('AdfsSSL','AdfsComm')){0}elseif($_.Kind -eq 'WapSSL'){3}elseif($_.Kind -eq 'WapApp'){4}elseif($_.Kind -eq 'ExchangeSend' -and $_.Peers.Count -gt 1){2}else{1}}},Server,@{e={$priority[$_.Kind]}})
    $skip=@{};$all=$false;$abort=$false;$dependencyFailure=$false
    try {
        $step=0
        foreach($p in $ordered){
            $step++
            if($p.Status -eq 'Blocked'){Record $p 'Blocked' $p.Detail;if($p.Kind -in @('AdfsSSL','AdfsComm')){$dependencyFailure=$true};continue}
            if($abort){Record $p 'Skipped' 'Deployment stopped';continue}
            if(@($p.Peers|Where-Object {$skip.ContainsKey($_)}).Count){Record $p 'Skipped' 'Server skipped; shared operation skipped as a unit';if($p.Kind -in @('AdfsSSL','AdfsComm')){$dependencyFailure=$true};continue}
            if($dependencyFailure -and $p.Kind -in @('WapSSL','WapApp')){Record $p 'Blocked' 'Earlier AD FS operation did not complete; rediscover before WAP changes.';continue}
            Section "Operation $step of $($ordered.Count) | $($p.Server) - $($p.Kind)"
            Say "$($p.Label) -> $($p.NewThumb)"
            if(!$all){
                do{$choice=Read-Host '[Y] Apply [S] Skip service [N] Skip server [A] Apply remaining approved [Q] Stop'}until($choice -in @('Y','S','N','A','Q'))
                if($choice -in @('S','N','Q')){
                    if($choice -eq 'N'){$skip[$p.Server]=$true};if($choice -eq 'Q'){$abort=$true}
                    if($p.Kind -in @('AdfsSSL','AdfsComm')){$dependencyFailure=$true}
                    Record $p 'Skipped' 'Operator decision';continue
                }
                if($choice -eq 'A'){$all=$true}
            }
            try {
                Stage-Plan $p
                if($p.Kind -like 'Exchange*'){Apply-Exchange $p}else{
                    $arg=@{Kind=$p.Kind;Rows=$p.Rows;NewThumb=$p.NewThumb;Names=$p.Names;ApprovedMembers=$p.ApprovedMembers;FederationName=$p.FederationName}
                    if($p.Kind -eq 'RdsRole' -and $p.Replacement.Type -eq 'PFX'){$arg.PfxPath=$p.Replacement.Path;$arg.PfxHash=$p.Replacement.Hash;$arg.PfxPassword=$p.Replacement.Password}
                    $null=Invoke-Node $script:Nodes[$p.Server] 'Apply' $arg
                }
                # Fresh discovery immediately, independent of command output.
                Refresh-Peers $p.Peers
                $detail=Test-PlanResult $p $script:Discovery
                if($detail){Record $p 'Command completed - verification required' $detail}else{Record $p 'Verified' 'Configured certificate thumbprint matches the approved replacement.'}
            } catch {
                Record $p 'Failed' ($_.Exception.Message+'; changes may be partial, inspect fresh status before retrying.')
                $all=$false;if($p.Kind -in @('AdfsSSL','AdfsComm')){$dependencyFailure=$true};if($_.Exception.Message -match 'INTERNAL SMTP THUMBPRINT CHANGED|UNRELATED IIS BINDING CHANGED'){$abort=$true;continue}
                if(!(Ask-Yes 'Continue with independent operations? (dependent WAP work stays blocked)')){$abort=$true}
            }
        }
    } finally {
        Section 'Final independent rediscovery'
        Discover-All
        # Recheck all prior success records against final state, including shared changes.
        foreach($p in @($ordered|Where-Object {$_.Status -in @('Verified','Command completed - verification required')})){
            try{$null=Test-PlanResult $p $script:Discovery}catch{Record $p 'Failed' ('Final verification: '+$_.Exception.Message)}
        }
        Section 'Execution summary'
        $ordered|Group-Object Status|ForEach-Object{Say "$($_.Name): $($_.Count)"}
        $ordered|ForEach-Object{Say "$($_.Server) / $($_.Kind): $($_.Status) - $($_.Detail)"}
        $ordered|Select-Object Server,Kind,Label,Status,Detail,NewThumb,@{n='Peers';e={$_.Peers -join ';'}}|Export-Csv -LiteralPath (Join-Path $script:RunPath 'final-operations.csv') -NoTypeInformation -Encoding UTF8
        Show-Status
        Export-Report $before
        Say 'Manual tests: external OWA login, Outlook/ActiveSync sync, SMTP mail flow, RDS connection and relevant IIS applications.' Yellow
    }
}
function Repair-WapTrust {
    $choices=@($script:Discovery|Where-Object {$_.Online -and $_.Wap -and !$_.Wap.Healthy})
    if(!$choices.Count){Say 'No unhealthy WAP configuration discovered. Healthy trust is not reinitialized.' Green;return}
    for($i=0;$i -lt $choices.Count;$i++){Say "$($i+1). $($choices[$i].Target) | [$($choices[$i].Wap.Name)] | HTTPS $($choices[$i].Wap.Https.Status)"}
    $sel=@(Choose-Items 'Select one WAP node (0=cancel)' $choices);if($sel.Count -ne 1){return};$d=$sel[0]
    if(!$d.Wap.Name -or $d.Wap.Https.Status -ne 'OK'){Say "Blocked: verify exact federation hostname and HTTPS first: $($d.Wap.Https.Detail)" Red;return}
    if($d.Wap.Config -and $d.Wap.Service -ne 'Running' -and (Ask-Yes 'Configuration is readable but WAP service stopped. Try starting service before trust repair?')){
        try{Say (Invoke-Node $script:Nodes[$d.Target] 'StartWap' @{}) Green}catch{Say $_.Exception.Message Red}
        Discover-All;Show-Status;$d=Get-NodeDiscovery $d.Target;if($d.Wap.Healthy){return};if(!$d.Wap -or $d.Wap.Https.Status -ne 'OK'){return}
    }
    $names=@($d.Wap.Name)+@($d.Wap.Bindings|Where-Object {$_.HostName -and $_.HostName -ne 'localhost'}|ForEach-Object {$_.HostName})
    $replacement=Select-Replacement $d @($names|Sort-Object -Unique) @()
    if(!$replacement){return}
    Say "Reinitialize proxy trust on $($d.Target) against exact configured hostname [$($d.Wap.Name)]" Yellow
    Say 'This may change proxy trust and restart the proxy service through the native cmdlet. Existing app configuration cannot be backed up if currently unreadable.' Yellow
    if((Read-Host 'Type REPAIR TRUST to approve') -cne 'REPAIR TRUST'){return}
    $cred=Get-Credential -Message "AD FS server administrator (not WAP local account) for $($d.Wap.Name)";if(!$cred){return}
    $script:RunPath=$null;$script:Records.Clear();$before=@($script:Discovery);Save-Snapshot 'before' $before
    $p=New-PlanItem $d 'Trust' @((Get-FlatRows|Where-Object {$_.Server -eq $d.Target -and $_.Kind -eq 'WapSSL'})) $replacement
    $p.Names=@($names|Sort-Object -Unique);$p.Label='WAP proxy trust';$p.Scope='WAP node'
    try{Stage-Plan $p;$result=Invoke-Node $script:Nodes[$d.Target] 'Trust' @{Name=$d.Wap.Name;Thumb=$p.NewThumb;Credential=$cred};Record $p 'Verified' ([string]$result)}
    catch{Record $p 'Failed' $_.Exception.Message}
    finally{$cred=$null;Discover-All;Show-Status;Export-Report $before}
    Say 'If trust is now healthy, select published application certificates from refreshed discovery.' Cyan
}
function Show-Diagnostics {
    Section 'Read-only role health diagnostics'
    foreach($d in $script:Discovery){
        if(!$d.Online){continue}
        if($d.Adfs -and $d.Adfs.Name){$p=Invoke-Node $script:Nodes[$d.Target] 'Probe' @{Name=$d.Adfs.Name};Say "$($d.Target) AD FS service $($d.Adfs.Service); [$($p.Name)] -> $($p.Addresses); $($p.Status): $($p.Detail)"}
        if($d.Wap){$p=Invoke-Node $script:Nodes[$d.Target] 'Probe' @{Name=$d.Wap.Name};Say "$($d.Target) WAP $($d.Wap.Service); [$($p.Name)] -> $($p.Addresses); $($p.Status): $($p.Detail)"}
        if($d.Adfs -or $d.Wap){foreach($e in @(Invoke-Node $script:Nodes[$d.Target] 'Events' @{})){Say "  Event $($e.Id) [$($e.Time)] $($e.Message)" Yellow}}
        if($d.Exchange){Say "$($d.Target) internal transport: $($d.Exchange.Internal) (protected)";Say 'The management-route STARTTLS probe cannot prove which certificate other connectors or outbound routes use. Verify protocol logs/mail flow.' Yellow}
    }
    if(Ask-Yes 'Probe another HTTPS or SMTP endpoint from this administration machine?'){
        $address=Read-Host 'Host or IP address';$name=Read-Host 'TLS server name (SNI / certificate validation)';$mode=Read-Host 'Type HTTPS or SMTP';$port=Read-Host 'Port (blank = default)'
        if(!$port){$port=if($mode -eq 'SMTP'){25}else{443}}
        if($mode -in @('SMTP','HTTPS') -and $port -match '^\d+$'){
            $probe=Invoke-LiveTlsProbe $address ([int]$port) $name -StartTls:($mode -eq 'SMTP');$probe|Format-List|Out-Host
        }
    }
    Say 'No DNS, hosts file, trust store, GPO, TLS or authentication settings are changed.' DarkGray
}
function Read-Startup {
    Section 'Choose servers'
    if(Test-Path -LiteralPath $InventoryPath){Say "[OK] Inventory found: $InventoryPath" Green}else{Say "[INFO] No servers.txt found. Multi-server discovery is available: create $InventoryPath with one hostname per line or enter names directly." Yellow}
    Say '1. Discover local server';Say '2. Enter remote server names';if(Test-Path -LiteralPath $InventoryPath){Say '3. Load servers.txt inventory'};Say '0. Exit'
    switch(Read-Host 'Choice'){
        '1'{Add-Local}
        '2'{$names=@(Parse-Servers (Read-Host 'Server names (comma-separated)'));if($names.Count -and !(Test-Path -LiteralPath $InventoryPath) -and (Ask-Yes 'Save these hostnames to servers.txt?')){$names|Set-Content -LiteralPath $InventoryPath -Encoding UTF8};Add-Nodes $names}
        '3'{if(Test-Path -LiteralPath $InventoryPath){Add-Nodes @(Parse-Servers (Get-Content -LiteralPath $InventoryPath -Raw))}else{Say 'No inventory found.' Yellow}}
        '0'{return $false}
        default{Say 'Invalid selection.' Yellow}
    }
    return $true
}
function Manage-Nodes {
    Section 'Server inventory'
    foreach($n in $script:Nodes.Values){Say "$($n.Name) | $(if($n.Local){'Local'}elseif($n.Session){$n.Session.State}else{'Disconnected'})"}
    Say '1. Add local';Say '2. Add remote';Say '3. Remove selected server';Say '4. Retry / change credentials for selected remote server';Say '5. Save server names to inventory file';Say '0. Back'
    switch(Read-Host 'Choice'){
        '1'{Add-Local}
        '2'{Add-Nodes @(Parse-Servers (Read-Host 'Server names'))}
        '3'{$name=Read-Host 'Exact server name';if($script:Nodes.Contains($name)){Close-Node $script:Nodes[$name];$script:Nodes.Remove($name)}}
        '4'{$name=Read-Host 'Exact server name';if($script:Nodes.Contains($name) -and !$script:Nodes[$name].Local){Close-Node $script:Nodes[$name];$script:Nodes.Remove($name);Add-Nodes @($name)}}
        '5'{if(Ask-Yes "Write hostnames only to $InventoryPath (overwrite existing file)"){@($script:Nodes.Keys)|Set-Content -LiteralPath $InventoryPath -Encoding UTF8}}
    }
    Discover-All;Show-Status
}
function Invoke-SelfTest {
    $tests=@(
        @{Name='Exact DNS';Actual=(Test-NameCoverage 'mail.example.com' @('mail.example.com'));Expected=$true},
        @{Name='Wildcard one label';Actual=(Test-NameCoverage 'mail.example.com' @('*.example.com'));Expected=$true},
        @{Name='Wildcard nested reject';Actual=(Test-NameCoverage 'a.b.example.com' @('*.example.com'));Expected=$false},
        @{Name='Wildcard apex reject';Actual=(Test-NameCoverage 'example.com' @('*.example.com'));Expected=$false},
        @{Name='Wildcard replacement not narrower';Actual=(Test-NameCoverage '*.example.com' @('mail.example.com'));Expected=$false},
        @{Name='Normalize hash';Actual=(Normalize-Thumb ([byte[]]@(10,255)));Expected='0AFF'},
        @{Name='Inventory comments / duplicates';Actual=((Parse-Servers "A`n# test`nB,a") -join ',');Expected='A,B'},
        @{Name='Selection range';Actual=((Get-Selection '1,3-4' @('a','b','c','d')) -join ',');Expected='a,c,d'},
        @{Name='Expiry excludes enabled-only candidates';Actual=((Get-Selection 'CRITICAL' @([pscustomobject]@{Days=-5;AutoSelect=$false;Name='old flag'},[pscustomobject]@{Days=3;AutoSelect=$true;Name='active'})).Name -join ',');Expected='active'},
        @{Name='Protected wildcard does not cover apex';Actual=(Test-NameCoverage 'example.com' @('*.example.com','mail.example.net'));Expected=$false},
        @{Name='Worker construction';Actual=([bool]$Worker);Expected=$true}
    )
    $failed=0;foreach($t in $tests){if($t.Actual -eq $t.Expected){Say "PASS $($t.Name)" Green}else{Say "FAIL $($t.Name): $($t.Actual) != $($t.Expected)" Red;$failed++}}
    if($failed){throw "$failed self-tests failed."};Say 'Pure helper tests passed. No live Windows role tests performed.' Green
}

if($SelfTest){Invoke-SelfTest;return}
if($PSVersionTable.PSEdition -ne 'Desktop'){throw 'Use Windows PowerShell 5.1 (powershell.exe), not PowerShell 7.'}
$principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run Windows PowerShell as Administrator.'}
Clear-Host
Say '============================================================' Cyan
Say ' Certificate Operations Toolkit' White
Say " Version $Version | Microsoft Infrastructure" Gray
Say ' IIS | Exchange | AD FS | WAP | RDS' Gray
Say '============================================================' Cyan
Say ' Discovery first. No changes without an approved plan.' Green
try {
    while(!$script:Nodes.Count){if(!(Read-Startup)){return}}
    Discover-All;Show-Status
    if($DiscoveryOnly){Export-Report;return}
    while($true){
        Section 'Certificate Operations Toolkit - Main menu'
        Say '1. Current certificate status';Say '2. Select certificates for renewal';Say '3. Refresh discovery / reconnect';Say '4. Manage servers';Say '5. Read-only health diagnostics';Say '6. Repair unhealthy WAP trust';Say '7. Installed / enabled-only certificate inventory';Say '8. Export fresh certificate status report';Say '0. Exit'
        $choice=Read-Host 'Choice'
        try {
            switch($choice){
                '1'{Show-Status}
                '2'{Discover-All;Show-Status;$plan=@(Build-Plan);if($plan.Count){Execute-Plan $plan}}
                '3'{Discover-All -Reconnect;Show-Status}
                '4'{Manage-Nodes}
                '5'{Show-Diagnostics}
                '6'{Discover-All;Repair-WapTrust}
                '7'{Show-Inventory}
                '8'{Discover-All;Show-Status;$script:RunPath=$null;Export-Report}
                '0'{return}
                default{Say 'Invalid choice.' Yellow}
            }
        } catch {Say "[ERROR] $($_.Exception.Message)" Red;Say 'No automatic rollback. Refresh discovery if any changes were attempted.' Yellow}
    }
} finally {
    foreach($node in @($script:Nodes.Values)){Close-Node $node;$node.Credential=$null}
    foreach($pfx in @($script:PfxCache.Values)){if($pfx.Data){[Array]::Clear($pfx.Data,0,$pfx.Data.Length)};if($pfx.Password){$pfx.Password.Dispose()}}
    $script:PfxCache.Clear()
}
