# Choose the DNS servers that this server asks, in this order.
[CmdletBinding()]
param([Parameter(Mandatory)][ipaddress[]]$Servers)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
foreach ($server in $Servers) {
    # A resolver that cannot find AWS would cut this server off from Systems Manager.
    [void](Resolve-DnsName -Name ssm.ap-northeast-1.amazonaws.com -Server $server -DnsOnly)
}
$adapter = Get-NetIPConfiguration | Where-Object IPv4DefaultGateway
Set-DnsClientServerAddress -InterfaceIndex $adapter.InterfaceIndex -ServerAddresses $Servers.IPAddressToString
"$env:COMPUTERNAME asks $($Servers.IPAddressToString -join ', ')"
