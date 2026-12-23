# Prepare the computer account of the member server and print what an offline join needs.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('\A[A-Za-z0-9-]{1,15}\z')][string]$Computer)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Systems Manager mixes warnings into the output, which the caller reads as JSON.
$WarningPreference = 'SilentlyContinue'
$env:ADPS_LoadDefaultDrive = 0

function Wait-Success([string]$What, [scriptblock]$Action) {
    # The directory answers only some minutes after the first start, and its errors end the pipeline.
    $deadline = [DateTime]::UtcNow.AddMinutes(8)
    while ($true) {
        try { return & $Action } catch {
            if ([DateTime]::UtcNow -gt $deadline) { throw "$What did not succeed in time: $_" }
            Start-Sleep -Seconds 10
        }
    }
}

$domain = Wait-Success 'Starting the directory' {
    [void](Get-SmbShare -Name SYSVOL -ErrorAction Stop)
    Get-ADDomain -Server localhost
}
$network = Get-NetIPConfiguration | Where-Object IPv4DefaultGateway
Set-DnsServerForwarder -IPAddress 169.254.169.253
Wait-Success 'Resolving AWS names' { [void](Resolve-DnsName ssm.ap-northeast-1.amazonaws.com -Server 127.0.0.1 -DnsOnly -ErrorAction Stop) }
Set-DnsClientServerAddress -InterfaceIndex $network.InterfaceIndex -ServerAddresses 127.0.0.1

$unit = "OU=Servers,$($domain.DistinguishedName)"
if (!(Get-ADOrganizationalUnit -Server localhost -Filter "Name -eq 'Servers'")) {
    New-ADOrganizationalUnit -Server localhost -Name Servers -Path $domain.DistinguishedName
}
$file = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
$join = '/provision','/domain',$domain.DNSRoot,'/machine',$Computer,'/machineou',$unit,'/reuse','/savefile',$file
try {
    Wait-Success 'Creating the computer account' {
        $log = djoin.exe @join
        if ($LASTEXITCODE -ne 0) { throw "djoin failed ($LASTEXITCODE): $log" }
    }
    $blob = [Convert]::ToBase64String([IO.File]::ReadAllBytes($file))
} finally {
    Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
}
ConvertTo-Json -Compress -InputObject @{address=$network.IPv4Address.IPAddress; blob=$blob}
