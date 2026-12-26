# Wait until this domain controller serves the domain, then print its address.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$env:ADPS_LoadDefaultDrive = 0
# The promotion sets this too, unless it was interrupted.
Set-DnsServerForwarder -IPAddress 169.254.169.253
$deadline = [DateTime]::UtcNow.AddMinutes(10)
while ($true) {
    try {
        # Windows shares SYSVOL only after the first replication.
        [void](Get-SmbShare -Name SYSVOL -ErrorAction Stop)
        $domain = Get-ADDomain -Server localhost
        [void](Resolve-DnsName "_ldap._tcp.dc._msdcs.$($domain.DNSRoot)" -Type SRV -Server 127.0.0.1 -DnsOnly -ErrorAction Stop)
        break
    } catch {
        if ([DateTime]::UtcNow -gt $deadline) { throw "This domain controller did not become ready: $_" }
        Start-Sleep -Seconds 10
    }
}
(Get-NetIPConfiguration | Where-Object IPv4DefaultGateway).IPv4Address.IPAddress
