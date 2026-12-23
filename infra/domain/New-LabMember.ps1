# Prepare the computer account of the member server and print what an offline join needs.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('\A[A-Za-z0-9-]{1,15}\z')][string]$Computer)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$deadline = [DateTime]::UtcNow.AddMinutes(10)
do {
    # The directory answers only some minutes after the first start.
    $domain = Get-ADDomain -ErrorAction SilentlyContinue
    $ready = $domain -and (Get-SmbShare -Name SYSVOL -ErrorAction SilentlyContinue)
    if (!$ready) {
        if ([DateTime]::UtcNow -gt $deadline) { throw 'The domain did not start in time.' }
        Start-Sleep -Seconds 10
    }
} until ($ready)

# Lab servers still need the names of the AWS services, so queries for other domains go to the VPC resolver.
Set-DnsServerForwarder -IPAddress 169.254.169.253
$unit = "OU=Servers,$($domain.DistinguishedName)"
if (!(Get-ADOrganizationalUnit -Filter "Name -eq 'Servers'")) {
    New-ADOrganizationalUnit -Name Servers -Path $domain.DistinguishedName
}
$file = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
try {
    $log = djoin.exe /provision /domain $domain.DNSRoot /machine $Computer /machineou $unit /savefile $file
    if ($LASTEXITCODE -ne 0) { throw "djoin failed ($LASTEXITCODE): $log" }
    $blob = [Convert]::ToBase64String([IO.File]::ReadAllBytes($file))
} finally {
    Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
}
$address = (Get-NetIPConfiguration | Where-Object IPv4DefaultGateway).IPv4Address.IPAddress
ConvertTo-Json -Compress -InputObject @{address=$address; blob=$blob}
