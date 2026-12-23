# Join this server to the lab domain without any credentials. Reboot it afterwards.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ipaddress]$DnsServer,
    [Parameter(Mandatory)][string]$Blob
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
# A resolver that cannot find AWS would cut this server off from Systems Manager.
[void](Resolve-DnsName -Name ssm.ap-northeast-1.amazonaws.com -Server $DnsServer -DnsOnly)
$adapter = Get-NetIPConfiguration | Where-Object IPv4DefaultGateway
Set-DnsClientServerAddress -InterfaceIndex $adapter.InterfaceIndex -ServerAddresses $DnsServer.ToString()

$file = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
try {
    [IO.File]::WriteAllBytes($file,[Convert]::FromBase64String($Blob))
    $log = djoin.exe /requestODJ /loadfile $file /windowspath $env:SystemRoot /localos
    if ($LASTEXITCODE -ne 0) { throw "djoin failed ($LASTEXITCODE): $log" }
} finally {
    Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
}
'The server joins the domain at the next start'
